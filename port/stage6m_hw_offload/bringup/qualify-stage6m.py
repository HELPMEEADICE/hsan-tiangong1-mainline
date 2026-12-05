"""Verify the Stage 6m RAM boot, optionally exercising its cold WOE queues."""

import argparse
from contextlib import ExitStack
from getpass import getpass
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import re
from secrets import token_hex
import sys
import time
from types import SimpleNamespace
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[3]
OUT = ROOT / "analysis/stage6m_hw_offload"
TFTP = ROOT / "tftp"
BRINGUP = "/sys/bus/platform/devices/20000000.wifi/bringup"
BOOTARGS = "earlycon=pl011,mmio32,0x10119000 console=ttyAMA0,115200 rdinit=/init cma=0"
WOE_BOOTARG = "hsan_pie.woe_bench=1"
WOE_TX_CH1_BOOTARG = "hsan_pie.woe_tx_ch1=1"
WOE_RX_FULL_BOOTARG = "hsan_pie.woe_rx_full=1"
WOE_RX_CH1_BOOTARG = "hsan_pie.woe_rx_ch1=1"
WOE_RX_ALIGN_BOOTARG = "hsan_pie.woe_rx_align=1"
WOE_RX_POST_BOOTARG = "hsan_pie.woe_rx_stock_post=1"
RESERVED = (b"firmware@80000000", b"flash-info@80200000", b"wifi@8e000000",
            b"switch-queues@90000000", b"flow-table@99000000", b"fermion@99800000",
            b"npu@99c00000")
RX_REGIONS = (
    (0x12083008, 8), (0x15280b00, 16), (0x15280b80, 16), (0x164e1000, 16),
    (0x17401230, 4), (0x17801028, 4), (0x17802004, 4), (0x17802044, 4),
    (0x17802084, 4), (0x178020c4, 4), (0x17802104, 4), (0x17802144, 4),
    (0x17802184, 4), (0x178021c4, 4), (0x17802204, 4), (0x17802244, 4),
    (0x17802408, 8), (0x17802424, 4),
    (0x260660a8, 8), (0x26066108, 4), (0x26066c00, 12), (0x17000724, 16),
    (0x998b4380, 32),
    (0x17802160, 8), (0x178021a0, 8), (0x178021e0, 8), (0x160c0010, 16),
    (0x12083000, 8), (0x12083010, 8), (0x15280b10, 24), (0x16080704, 4), (0x16081000, 16),
    (0x16100020, 4), (0x16100118, 4), (0x16101000, 44),
    (0x16400070, 4), (0x164459b4, 12), (0x12081000, 4),
    (0x12083200, 12), (0x12083404, 8), (0x12083504, 8),
    (0x164000b0, 4), (0x164000c0, 4), (0x164001b4, 4), (0x16442880, 32),
    (0x1520047c, 4), (0x15202004, 8), (0x15202030, 4), (0x15206024, 4), (0x15206070, 4),
    (0x15280000, 8), (0x15282080, 36), (0x152820ac, 12), (0x152820e0, 4),
    (0x15282310, 36), (0x15283010, 4),
    (0x16300070, 4), (0x16400140, 8),
    (0x12082000, 32), (0x12082200, 4), (0x1508101c, 28), (0x15081344, 8),
    (0x1508135c, 4), (0x16301000, 8), (0x16301018, 4), (0x16401000, 8),
    (0x15080008, 4), (0x15080010, 4), (0x150800c0, 4), (0x15080400, 4),
    (0x15080428, 4), (0x15080580, 4),
    (0x15200018, 4), (0x15200038, 12), (0x152000a4, 4),
    (0x152002a4, 4), (0x152002b0, 16), (0x15200600, 64),
    (0x15202000, 48), (0x15202034, 12), (0x152023b0, 4),
    (0x16458000, 32), (0x16458fe0, 32),
    (0x17804160, 8), (0x178041e0, 8), (0x17804220, 8),
)
TX_MAC_REGIONS = (
    (0x26043074, 12), (0x260430b8, 4), (0x26044000, 12), (0x26044054, 32),
    (0x26044084, 8), (0x26044500, 8), (0x26063408, 4), (0x2308ef80, 4),
    (0x17804160, 8), (0x178041e0, 8), (0x17804220, 8),
    (0x998ac3fc, 4), (0x998ac434, 4), (0x998ac48c, 4),
    (0x998ba380, 32), (0x998ba460, 32), (0x17513ee0, 4),
    (0x17514f60, 4), (0x2308c700, 4), (0x2719e6f4, 4), (0x2305fe5c, 4),
    (0x272978fc, 4), (0x2305f8d0, 16),
    (0x998ac550, 8), (0x17800800, 12),
    (0x2305f0a8, 4), (0x27317274, 4), (0x10103044, 12), (0x10103120, 16),
    (0x10103308, 4), (0x10108220, 4), (0x10108420, 4), (0x10113180, 4),
    (0x17513eb0, 4), (0x2308c6d0, 4), (0x2308d780, 4), (0x24010948, 16),
    (0x2719e6f0, 4), (0x272978ac, 4),
    (0x998c3380, 48),
)

sys.dont_write_bytecode = True
spec = spec_from_file_location("stage6l_qualify", ROOT / "port/stage6l_hw_offload/bringup/qualify-mainline.py")
qualification = module_from_spec(spec)
spec.loader.exec_module(qualification)
stock, previous, control = qualification.stock, qualification.previous, qualification.control


def pace_console(console):
    send = console.send

    def paced(data, label):
        if len(data) <= 400:
            return send(data, label)
        console.note(f"TX {label}")
        for offset in range(0, len(data), 64):
            console.port.write(data[offset:offset + 64])
            console.port.flush()
            time.sleep(0.012)

    return patch.object(console, "send", paced)


def boot_image(console, image, woe, woe_tx_ch1, woe_rx_full=False, woe_rx_ch1=False,
               woe_rx_align=False, woe_rx_stock_post=False):
    uboot = console.uboot

    def with_bootargs(command, timeout=5):
        if woe and command == "setenv bootargs ":
            command += f"{BOOTARGS} {WOE_BOOTARG}"
            if woe_tx_ch1:
                command += f" {WOE_TX_CH1_BOOTARG}"
            if woe_rx_full:
                command += f" {WOE_RX_FULL_BOOTARG}"
            if woe_rx_ch1:
                command += f" {WOE_RX_CH1_BOOTARG}"
            if woe_rx_align:
                command += f" {WOE_RX_ALIGN_BOOTARG}"
            if woe_rx_stock_post:
                command += f" {WOE_RX_POST_BOOTARG}"
        return uboot(command, timeout)

    with (patch.object(console, "uboot", with_bootargs),
          patch.object(console, "transfer", lambda address, file: previous.transfer(console, address, file))):
        return stock.boot(console, image, previous.MAIN_FILES, rb"(?m)^" + stock.SHELL)


def common_checks(console, boot, woe, woe_tx_ch1, woe_rx_full=False, woe_rx_ch1=False,
                  woe_rx_align=False, woe_rx_stock_post=False):
    output = control.guarded(console,
        'case "$(uname -r)" in 6.18.65|6.18.65-*) true;; *) false;; esac && '
        'test "$(cat /sys/devices/system/cpu/online)" = 0-1 && '
        "cat /proc/cmdline /proc/mounts /proc/mtd")
    live_args = next((line for line in output.splitlines() if line.startswith(b"earlycon=")), b"").split()
    if (not set(BOOTARGS.encode().split()) <= set(live_args)
            or (WOE_BOOTARG.encode() in live_args) != woe
            or (WOE_TX_CH1_BOOTARG.encode() in live_args) != woe_tx_ch1
            or (WOE_RX_FULL_BOOTARG.encode() in live_args) != woe_rx_full
            or (WOE_RX_CH1_BOOTARG.encode() in live_args) != woe_rx_ch1
            or (WOE_RX_ALIGN_BOOTARG.encode() in live_args) != woe_rx_align
            or (WOE_RX_POST_BOOTARG.encode() in live_args) != woe_rx_stock_post):
        raise RuntimeError("Unexpected live kernel command line")
    if not all(region in boot for region in RESERVED):
        raise RuntimeError("The Linux boot log is missing an expected reserved-memory node")
    if re.search(rb"(?m)^(?:/dev/(?:mtd|ubi)|ubi\d+:)", output):
        raise RuntimeError("The RAM boot has a flash-backed mount")
    phy = stock.shell(console, "printf . >&9; dmesg | grep -E 'PIE port (10|11), MDIO0 PHY (3|4) id 20669a22'")
    if not all(marker in phy for marker in (b"PIE port 10, MDIO0 PHY 3", b"PIE port 11, MDIO0 PHY 4")):
        raise RuntimeError("Both HBMB PHYs must be present")


def qualify_baseline(console):
    previous.bench.load_stage5_bench().test_leds(console)
    stock.shell(console, "printf . >&9; ip link set eth1 up && sleep 3")
    if not previous.bench.gigabit_link(console, "eth1"):
        raise RuntimeError("GEMAC2 did not negotiate 1000/Full")
    control.guarded(console, "cat /sys/class/net/eth1/carrier /sys/class/net/eth1/speed /sys/class/net/eth1/duplex")


def sync_linux_prompt(console):
    prompt = rb"(?m)^" + stock.SHELL
    continuation = rb"(?m:^)> "
    console.send(b"\x03\r", "Synchronize the Linux RAM prompt")
    output = console.wait_for(prompt + b"|" + continuation, 5, stop_autoboot=True)
    for quote in (b'"', b"'"):
        if not re.search(continuation + rb"$", output):
            return
        console.send(quote + b"\r", "Finish the interrupted diagnostic line")
        output = console.wait_for(prompt + b"|" + continuation, 5, stop_autoboot=True)
    if re.search(continuation + rb"$", output):
        raise RuntimeError("The Linux RAM shell still expects a continuation")


def check_woe(log, skip_empty):
    launched = b"WOE published=0xff live=0xff"
    ready = b"WCPU transport completed WID 800 and WOE host-ready"
    if not all(marker in log for marker in (launched, ready)):
        raise RuntimeError("All eight Fermion launches and WCPU publication must be recorded")
    expected_pcs = {0: 0x977, 1: 0x08d, 2: 0x14fe, 3: 0x15d7, 4: 0xd5a, 5: 0x15d7, 6: 0x10ee, 7: 0x16e}
    samples = re.findall(rb"WOE steady thread=(\d+) status=([0-9a-f]{8}) npc=([0-9a-f]{4})", log)
    states = [(int(thread), int(status, 16)) for thread, status, _ in samples]
    # Refill and mailbox work can run between the sequential thread reads.
    waiting = {(thread, status & 0x7fff) for thread, status in states if (status >> 18) & 3 == 2}
    missing = sorted(set(expected_pcs.items()) - waiting)
    if missing:
        raise RuntimeError(f"Fermion threads did not reach their stock wait PCs: {missing}")

    queues = (rb"normal=(0x[0-9a-f]+|0)/(0x[0-9a-f]+|0) ([0-9a-f]{8}):([0-9a-f]{8}) "
              rb"small=(0x[0-9a-f]+|0)/(0x[0-9a-f]+|0) ([0-9a-f]{8}):([0-9a-f]{8})")
    cold = re.findall(rb"WOE Band 1 cold " + queues, log)
    running = re.findall(rb"WOE Band 1 " + queues, log)
    if not cold or not running:
        raise RuntimeError("Band 1 ring evidence is incomplete")
    for queue, offset, lower, upper in (("normal", 0, 0x90400000, 0x92400000),
                                       ("small", 4, 0x90000000, 0x90400000)):
        before = cold[-1][offset:offset + 4]
        after = running[-1][offset:offset + 4]
        if (int(before[0], 0) == int(after[0], 0) or before[2:] == after[2:]
                or not lower <= int(after[2], 16) < upper):
            raise RuntimeError(f"Thread 2 fill was not established for the Band 1 {queue} ring")
    if not skip_empty and not re.search(rb"WOE empty 2/5 ret=0 cmd=82000080/85000080 "
                                       rb"final=00000000/00000000 consumed_ns=[1-9]\d*/[1-9]\d*", log):
        raise RuntimeError("Both Quark notifications must reach scratch zero with consumption timestamps")


def qualify_woe(console, skip_empty):
    commands = ("start", "calibrate", "woe-host-ready", "woe-verify")
    try:
        for command in commands:
            control.guarded(console, f"printf '%s\\n' {command} >{BRINGUP}")
        stock.shell(console, "sleep 1")
        control.guarded(console, f"printf '%s\\n' woe-verify >{BRINGUP}")
        control.guarded(console, "/bin/tx-peek 0x15100098 4 && /bin/tx-peek 0x151000a4 4 && "
                        "/bin/tx-peek 0x15100610 4 && /bin/tx-peek 0x151060d4 4 && /bin/tx-peek 0x151061ac 4")
    except Exception:
        sync_linux_prompt(console)
        stock.shell(console, "printf . >&9; dmesg", timeout=25)
        raise
    output = stock.shell(console, "printf . >&9; dmesg", timeout=25)
    if re.search(rb"external abort|Oops:|Kernel panic|RCU.*stall|TX timeout", output, re.I):
        raise RuntimeError("The kernel logged a bus, scheduling or TX error")
    check_woe(output, True)
    console.note("Eight Fermion wait PCs and Band 1 refill verified")
    if not skip_empty:
        try:
            control.guarded(console, f"printf '%s\\n' woe-empty >{BRINGUP}")
        finally:
            sync_linux_prompt(console)
            output = stock.shell(console, "printf . >&9; dmesg", timeout=25)
        check_woe(output, False)
        console.note("Empty Quark 2/5 consumption verified")


def qualify_woe_ap(console, image, tag, snap_cpu_queues, a9_ping, a9_action, a9_capture):
    spec = spec_from_file_location("woe_ap_profile", ROOT / "port/stage6f_wifi/profile.py")
    profile = module_from_spec(spec)
    spec.loader.exec_module(profile)
    control.guarded(console, "ip link set eth1 up")
    if not previous.bench.gigabit_link(console, "eth1"):
        raise RuntimeError("GEMAC2 did not establish the PIE host rings")
    control.guarded(console, f"printf '%s\\n' woe-register >{BRINGUP}")
    snapshot_regions(console, RX_REGIONS)
    snapshot_woe_counters(console)
    if snap_cpu_queues:
        control.guarded(console, f"printf '%s\\n' woe-cpu-queues >{BRINGUP}")
    stock.shell(console, "(while printf . >&9; do sleep 1; done) </dev/null >/dev/null 2>&1 & "
                         "echo $! >/tmp/stage6m-wdt.pid")
    args = SimpleNamespace(native_tx=False, buttons=False, open=False, band="5g", width=80,
                           reference_hostapd=False, directory=image, ap_only=False, he=True,
                           test_data=True, init_tx_schedule=False, dump_tx=False, mib=1)

    def read(tty, command):
        return stock.shell(tty, "printf . >&9 && " + command, timeout=25)

    def trial(tty, interface_status, *_):
        if a9_ping:
            capture = OUT / f"{tag}-icmp.txt" if a9_capture else None
            probe_already_associated(tty, profile, read, a9_action, interface_status, capture)
        return profile.measure(tty, read, tag, 1, False, direction_choice="board-to-host")

    try:
        with patch.object(profile, "OUT", OUT), patch.object(profile.bench, "test_wireless_data", trial):
            if not profile.stage6b.test_ap(console, args):
                raise RuntimeError("WOE AP association or A9 transfer failed")
    finally:
        sync_linux_prompt(console)
        try:
            stock.shell(console, "printf . >&9; cat /sys/bus/platform/devices/20000000.wifi/tx_flow "
                        "/proc/net/dev /proc/net/arp /tmp/wlan-dhcp.log; true")
            snapshot_regions(console, RX_REGIONS)
            snapshot_woe_counters(console)
            snapshot_band1_small_cells(console)
            if snap_cpu_queues:
                control.guarded(console, f"printf '%s\\n' woe-cpu-queues >{BRINGUP}")
        finally:
            stock.shell(console, "kill $(cat /tmp/stage6m-wdt.pid) 2>/dev/null || true; printf . >&9; dmesg",
                        timeout=30)


def snapshot_regions(console, regions):
    for offset in range(0, len(regions), 5):
        values = regions[offset:offset + 5]
        registers = " && ".join(f"/bin/tx-peek {address:#x} {length:#x}" for address, length in values)
        control.guarded(console, registers)


def snapshot_wcpu_peer(console):
    table = control.guarded(console, "/bin/tx-peek 0x2306206c 0x18")
    words = {int(address, 16): int(value, 16) for address, value in
             re.findall(rb"(?mi)^([0-9a-f]{8}) ([0-9a-f]{8})\r?$", table)}
    stride = words[0x23062070]
    if stride < 0x2c8 or stride > 0x4000 or stride % 4:
        console.note(f"WCPU peer context reports unexpected stride {stride:#x}")
        return
    start = words[0x23062080] + 32 * stride
    end = start + 0x2c8
    if 0 < start < end <= 0xb0000:
        physical = 0x23000000 + start
    elif 0x800000 <= start < end <= 0xc00000:
        physical = 0x27000000 + start - 0x800000
    else:
        console.note(f"WCPU peer 32 context {start:#x} is outside the TCM and DDR windows")
        return
    control.guarded(console, " && ".join(f"/bin/tx-peek {physical + offset:#x} 4"
                                         for offset in (0x1a8, 0x288, 0x2c4)))


def ax211_guid(interface_status):
    blocks = re.split(rb"(?mi)^\s*Name\s*:", interface_status)
    active = [block for block in blocks if b"AX211" in block.upper() and
              re.search(rb"(?mi)^\s*State\s*:\s*connected\s*$", block)]
    if len(active) == 1:
        guid = re.search(rb"(?mi)^\s*GUID\s*:\s*([0-9a-f-]{36})\s*$", active[0])
        if guid:
            return guid[1].decode("ascii")
    return None


def snapshot_ax211(console, guid, phase):
    if not guid:
        console.note(f"AX211 {phase} WLAN counters skipped for missing or ambiguous interface GUID")
        return
    spec = spec_from_file_location("ax211_stats", ROOT / "port/stage6i_hw_offload/ax211-stats.py")
    stats = module_from_spec(spec)
    spec.loader.exec_module(stats)
    result = stats.query_stats(guid)
    console.note(f"AX211 {phase} WLAN counters {json.dumps(result, sort_keys=True)}")


def probe_a9_tcp(console, profile, read):
    port = 40107
    payload = (token_hex(16) * 4).encode("ascii")
    read(console, f"(printf %s {payload.decode('ascii')} | timeout 18 nc -l -p {port}) "
                  "</dev/null >/dev/null 2>/tmp/woe-a9-tcp.log & true")
    received = bytearray()
    phase = "connect"
    try:
        with profile.stage6b.connect_board(port) as connection:
            phase = "receive"
            connection.settimeout(6)
            while len(received) < len(payload):
                chunk = connection.recv(len(payload) - len(received))
                if not chunk:
                    break
                received.extend(chunk)
    except OSError as err:
        console.note(f"AX211 A9 small TCP {phase} stopped after {len(received)} bytes ({err})")
    else:
        console.note(f"AX211 A9 small TCP bytes={len(received)} payload_match={received == payload}")


def probe_already_associated(console, profile, read, action, interface_status, capture):
    profile.previous.wait_for_lease(console, read)
    stations = read(console, "hostapd_cli -p /tmp/hostapd all_sta")
    peers = re.findall(rb"(?mi)^([0-9a-f]{2}(?::[0-9a-f]{2}){5})\r?$", stations)
    if len(peers) != 1 or not re.search(rb"(?m)^flags=.*\[AUTHORIZED\]", stations):
        raise RuntimeError("The A9 probe requires exactly one authorized AX211 station")
    target = profile.stage6b.CLIENT
    guid = ax211_guid(interface_status)
    registers = " && ".join(f"/bin/tx-peek {base:#x} {size:#x}" for base, size in (
        (0x1508101c, 28), (0x15202000, 64), (0x15206024, 4), (0x15206070, 4),
        (0x152820e0, 4), (0x17804160, 8), (0x12082008, 8), (0x12082018, 8),
    ))
    console.note("A9 IPv4 probe counters before echo")
    control.guarded(console, registers)
    snapshot_regions(console, TX_MAC_REGIONS)
    snapshot_wcpu_peer(console)
    snapshot_ax211(console, guid, "before echo")
    if action:
        read(console, f"ping -I wlan0 -s 256 -c 3 -W 8 {target} </dev/null "
                      ">/tmp/woe-a9-ping.log 2>&1 & sleep 3")
        console.note(f"A9 IPv4 probe counters before {action}")
        snapshot_regions(console, TX_MAC_REGIONS)
        control.guarded(console, f"printf '%s\\n' {action} >{BRINGUP}")
        read(console, "sleep 8; cat /tmp/woe-a9-ping.log")
    elif capture:
        ap = re.findall(rb"(?mi)^\s*(?:AP )?BSSID\s*:\s*([0-9a-f]{2}(?::[0-9a-f]{2}){5})\s*$",
                        interface_status)
        if len(ap) != 1 or not guid:
            raise RuntimeError("The A9 capture requires the authorized AX211 GUID and its AP BSSID")
        spec = spec_from_file_location("ax211_a9_icmp", Path(__file__).with_name("ax211-a9-icmp.py"))
        icmp = module_from_spec(spec)
        spec.loader.exec_module(icmp)
        with capture.open("xb") as report:
            result = icmp.measure(guid, ap[0].decode("ascii"), peers[0].decode("ascii"), report,
                                  send=lambda: read(console, f"ping -I wlan0 -s 256 -c 3 -W 1 {target} || true"),
                                  timeout=5)
        console.note(f"AX211 A9 ICMP capture {json.dumps(result, sort_keys=True)}")
    else:
        read(console, f"ping -I wlan0 -s 256 -c 3 -W 1 {target} || true")
    read(console, "cat /proc/net/arp")
    console.note("A9 IPv4 probe counters after echo")
    control.guarded(console, registers)
    snapshot_regions(console, TX_MAC_REGIONS)
    snapshot_wcpu_peer(console)
    snapshot_ax211(console, guid, "after echo")
    if not action:
        probe_a9_tcp(console, profile, read)


def snapshot_band1_small_cells(console):
    completed = control.guarded(console, "/bin/tx-peek 0x998b4380 0x20")
    rows = re.findall(rb"(?mi)^(998b43(?:80|88|90|98)) ([0-9a-f]{8})\r?$", completed)
    cells = dict.fromkeys(int(word, 16) & ~0x1ff for _, word in rows)
    for cell in cells:
        if 0x90000000 <= cell < 0x90400000:
            control.guarded(console, f"/bin/tx-peek {cell + 0xa0:#x} 0xe0")


def snapshot_woe_counters(console):
    for offset in range(0, 0x280, 0x100):
        control.guarded(console, f"/bin/tx-peek {0x998ac380 + offset:#x} {min(0x100, 0x280 - offset):#x}")


def sample_static_path(console, phase):
    if phase not in ("after-add", "before-remove", "after-remove"):
        return
    console.note(f"Static WOE hardware state {phase}")
    snapshot_regions(console, (
        (0x15202000, 12), (0x152820a8, 4), (0x152820e0, 4),
        (0x17804160, 8), (0x178041e0, 8), (0x17804220, 8),
        (0x17800800, 12), (0x17000630, 8), (0x17000700, 8),
        (0x17000820, 8), (0x17000850, 8), (0x170010c8, 12),
        (0x26044504, 4), (0x26044088, 4),
        (0x26066c00, 12), (0x998ac3fc, 4), (0x998ac434, 4),
        (0x998ac48c, 4), (0x998ac4d8, 8), (0x998ac504, 4),
        (0x998ac540, 24), (0x998ac56c, 4),
        (0x998ba388, 16), (0x2401094c, 12),
    ))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True, help="revision directory under tftp/stage6m_hw_offload")
    parser.add_argument("--run", type=int, required=True)
    parser.add_argument("--woe", action="store_true")
    ap_test = parser.add_mutually_exclusive_group()
    ap_test.add_argument("--woe-ap", action="store_true", help="verify the single-station A9 TX path after cold WOE")
    ap_test.add_argument("--static-tcp", action="store_true", help="qualify fixed hardware rules over both 100 MiB directions")
    ap_test.add_argument("--static-cut", action="store_true", help="remove the static pair after 50 MiB of live downlink")
    ap_test.add_argument("--static-canary", action="store_true", help="verify one live TCP BA completion and DMA retirement")
    ap_test.add_argument("--static-reconnect", action="store_true", help="verify canary then rejoin the same AP and rebuild the static flow")
    ap_test.add_argument("--woe-bootstrap", action="store_true", help="trace initial routed TCP and one data segment before hardware flow installation")
    ap_test.add_argument("--nft-ft", action="store_true", help="qualify the standard nft hardware flowtable lifecycle")
    parser.add_argument("--password-stdin", action="store_true", help="read the static Linux fixture credential from stdin")
    parser.add_argument("--woe-tx-ch1", action="store_true", help="select PIE TX channel 1 in WOE mode")
    parser.add_argument("--woe-rx-full", action="store_true", help="probe the stock PIE RX control mode")
    parser.add_argument("--woe-rx-ch1", action="store_true", help="probe stock PIE RX channel 1 format 1")
    parser.add_argument("--woe-rx-align", action="store_true", help="probe the 130-byte stock PIE RX buffer headroom")
    parser.add_argument("--woe-rx-stock-post", action="store_true", help="probe stock address-only RX descriptor posting")
    parser.add_argument("--snap-cpu-queues", action="store_true", help="query the WOE CPU queue counters")
    parser.add_argument("--a9-ping", action="store_true", help="send three A9 IPv4 frames after WPA2")
    parser.add_argument("--a9-capture", action="store_true", help="capture the three A9 IPv4 probes on AX211")
    scheduler = parser.add_mutually_exclusive_group()
    scheduler.add_argument("--a9-kick", dest="a9_action", action="store_const", const="woe-notify-band1-tx",
                           help="send one guarded WCPU scheduler notification")
    scheduler.add_argument("--a9-sched-enable", dest="a9_action", action="store_const",
                           const="woe-enable-band1-schedule", help="enable the guarded Band 1 WCPU scheduler")
    parser.add_argument("--skip-empty", action="store_true", help="stop after cold WOE verification")
    args = parser.parse_args()
    args.routed_test = (args.static_tcp or args.static_cut or args.static_canary or
                        args.static_reconnect or args.woe_bootstrap or args.nft_ft)
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,31}", args.image) or args.run < 1:
        parser.error("use a Stage 6m revision directory name and a positive run number")
    if (args.woe_ap or args.routed_test) and (not args.woe or args.skip_empty):
        parser.error("AP tests require WOE cold qualification and the empty probe")
    if args.password_stdin and not args.routed_test:
        parser.error("--password-stdin requires a routed flow test")
    if args.woe_tx_ch1 and not args.woe:
        parser.error("--woe-tx-ch1 requires --woe")
    if args.woe_rx_full and not args.woe:
        parser.error("--woe-rx-full requires --woe")
    if args.woe_rx_ch1 and not args.woe:
        parser.error("--woe-rx-ch1 requires --woe")
    if args.woe_rx_align and not args.woe:
        parser.error("--woe-rx-align requires --woe")
    if args.woe_rx_stock_post and not args.woe:
        parser.error("--woe-rx-stock-post requires --woe")
    if args.skip_empty and not args.woe:
        parser.error("--skip-empty requires --woe")
    if (args.snap_cpu_queues or args.a9_ping) and not args.woe_ap:
        parser.error("--snap-cpu-queues and --a9-ping require --woe-ap")
    if args.a9_action and not args.a9_ping:
        parser.error("WCPU scheduler controls require --a9-ping")
    if args.a9_capture and (not args.a9_ping or args.a9_action):
        parser.error("--a9-capture requires the unassisted --a9-ping probe")
    image = TFTP / "stage6m_hw_offload" / args.image
    log = OUT / f"{args.image}-{args.run}-board.log"
    recheck = OUT / f"{args.image}-{args.run}-uboot-confirmed.log"
    if any(path.exists() for path in (log, recheck)):
        parser.error("use an unused run number to preserve the board logs")
    manifest = stock.verify_manifest(image, "SHA256SUMS")
    if not set(previous.MAIN_FILES) <= manifest.keys():
        raise RuntimeError("The Stage 6m manifest must cover kernel, DTB and initrd")
    if args.woe and BOOTARGS.encode() + b"\0" not in (image / previous.MAIN_FILES[1]).read_bytes():
        raise RuntimeError("The WOE DTB has a different inherited bootargs string")
    control.verify_backups()

    with ExitStack() as context:
        static = client = password = None
        if args.routed_test:
            spec = spec_from_file_location("stage6m_static", Path(__file__).with_name("qualify-static-stage6m.py"))
            static = module_from_spec(spec)
            spec.loader.exec_module(static)
            password = (sys.stdin.readline().rstrip("\r\n") if args.password_stdin else
                        getpass("Linux fixture SSH password: "))
            remote = static.routed.remote
            client = context.enter_context(remote.connect(password))
            remote.PinnedHostKey().missing_host_key(client, remote.HOST, client.get_transport().get_remote_server_key())
        run_revision(args, image, log, recheck, static, client, password)


def run_revision(args, image, log, recheck, static, client, password):
    try:
        with (stock.ram_session(TFTP, log) as console, patch.object(previous, "TFTP", TFTP),
              pace_console(console)):
            previous.return_to_bootloader(console)
            boot = b""
            try:
                boot = boot_image(console, image, args.woe, args.woe_tx_ch1,
                                  args.woe_rx_full, args.woe_rx_ch1, args.woe_rx_align, args.woe_rx_stock_post)
                stock.watchdog_open(console)
                stock.shell(console, "printf . >&9; dmesg -n 3")
                common_checks(console, boot, args.woe, args.woe_tx_ch1,
                              args.woe_rx_full, args.woe_rx_ch1, args.woe_rx_align, args.woe_rx_stock_post)
                if args.woe:
                    qualify_woe(console, args.skip_empty)
                    if args.woe_ap:
                        qualify_woe_ap(console, image, f"{args.image}-{args.run}-a9",
                                       args.snap_cpu_queues, args.a9_ping, args.a9_action, args.a9_capture)
                    elif args.routed_test:
                        mode_options = {}
                        if args.static_cut:
                            mode_options["remove_in_flight"] = ("lan-to-wlan", 50 * 1024 * 1024)
                        if args.static_canary or args.static_reconnect:
                            mode_options["canary"] = True
                        if args.static_reconnect:
                            mode_options["reconnect"] = True
                        if args.woe_bootstrap:
                            mode_options["bootstrap"] = True
                        try:
                            tag = f"{args.image}-{args.run}"
                            if args.nft_ft:
                                nft = static.load("stage6m_nft", Path(__file__).with_name("qualify-ft-stage6m.py"))
                                result = nft.qualify_nft_ap(console, image, tag, client, password)
                            else:
                                result = static.qualify_static_ap(console, image, tag, client, password,
                                                                  pin_neighbor=True,
                                                                  sample=lambda _guard, _topology, phase:
                                                                  sample_static_path(console, phase), **mode_options)
                        finally:
                            sync_linux_prompt(console)
                            if args.woe_rx_full or args.woe_rx_ch1 or args.woe_rx_align:
                                snapshot_regions(console, ((0x12083200, 4), (0x12083210, 8),
                                                           (0x12083404, 8), (0x12083504, 0x14)))
                            stock.shell(console, "printf . >&9; dmesg | grep -Ei 'WOE|WCPU TX software queue|Quark|"
                                        "WID 2007|TX ADDBA' || true",
                                        timeout=25)
                        if args.static_tcp:
                            for direction, measurement in result.items():
                                counts = measurement["hardware_delta"].get(direction, {})
                                if counts.get("napt_frames", 0) < 1 or counts.get("ifc_frames", 0) < 1:
                                    raise RuntimeError(f"Static WOE {direction} did not advance the fixed NAPT and IFC counters")
                else:
                    qualify_baseline(console)
            finally:
                try:
                    if boot:
                        sync_linux_prompt(console)
                        stock.shell(console, 'if ! test -e "/proc/$$/fd/9"; then exec 9>/dev/watchdog; fi; printf . >&9')
                        stock.nand_audit(console)
                finally:
                    previous.return_to_bootloader(console)
    finally:
        with stock.ram_session(TFTP, recheck) as console:
            console.send(b"\x03", "Independently verify the U-Boot prompt")
            console.wait_for(stock.UBOOT, 5, stop_autoboot=True)


if __name__ == "__main__":
    main()
