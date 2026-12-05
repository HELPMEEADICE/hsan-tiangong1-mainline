"""Qualify NAPT base registers and a CPU-only IFC rule on the HBMB RAM bench."""

import argparse
from getpass import getpass
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import re
import secrets
import shlex
import struct
import sys
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[3]
OUT = ROOT / "analysis/stage6h_hw_offload"
TFTP = ROOT / "tftp"
IMAGE = TFTP / "stage6h_hw_offload/stage1"
CAPTURE = "ifc-capture"
DEBUGFS = "/sys/kernel/debug/hsan-pie-stage1"
WATCHDOG = "/sys/class/watchdog/watchdog0"
PROBE_COUNT = 32
MASK_36 = (1 << 36) - 1

sys.path.insert(0, str(ROOT / "tools"))
import remote
from ram_boot import BOARD

spec = spec_from_file_location("stage6f_profile", ROOT / "port/stage6f_wifi/profile.py")
profile = module_from_spec(spec)
spec.loader.exec_module(profile)
previous, stock = profile.previous, profile.stock

NAPT_RESET = {0x68: 0x00010000, 0x130: 0, 0x134: 0, 0x138: 0, 0x13C: 0}
NAPT_READY = {0x68: 0x00010404, 0x130: 0x99000000, 0x134: 0x991AA000,
              0x138: 0x99010000, 0x13C: 0x991BA000}
CPU_TEST_ACTION = (0x00100800, 127 << 13, 0, 0, 0, 0, 0, 0)

SEND = r"""
import socket
import struct
import sys
import time

interface, token, destination, count = sys.argv[1:]
destination = bytes.fromhex('0200000608') + bytes([int(destination)])
with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x88b5)) as conn:
    conn.bind((interface, 0))
    source = conn.getsockname()[4]
    if len(source) != 6:
        raise RuntimeError('Expected an Ethernet source MAC')
    for sequence in range(int(count)):
        frame = (destination + source + b'\x88\xb5HSAN6H1!' + token.encode('ascii') +
                 struct.pack('!I', sequence)).ljust(60, b'\0')
        if conn.send(frame) != len(frame):
            raise RuntimeError('Short AF_PACKET write')
        time.sleep(0.002)
print(f'IFC_SEND_OK iface={interface} src={source.hex(":")} dst={destination.hex(":")} count={count}')
"""

CONTROL = r"""
import errno
import socket
import struct
import sys
import time

board, source, interface = sys.argv[1:]
board_ip, source_ip = socket.inet_aton(board), socket.inet_aton(source)
ether_arp = b'\x08\x06'
request = '!HHBBH6s4s6s4s'
with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806)) as conn:
    conn.bind((interface, 0))
    mac = conn.getsockname()[4]
    frame = (b'\xff' * 6 + mac + ether_arp +
             struct.pack(request, 1, 0x0800, 6, 4, 1, mac, source_ip, b'\0' * 6, board_ip))
    frame = frame.ljust(60, b'\0')
    if conn.send(frame) != len(frame):
        raise RuntimeError('Short ARP request write')
    deadline = time.monotonic() + 2
    while (remaining := deadline - time.monotonic()) > 0:
        conn.settimeout(remaining)
        reply = conn.recv(2048)
        if len(reply) < 42 or reply[:6] != mac or reply[12:14] != ether_arp:
            continue
        hw, proto, hwlen, plen, op, sender, sender_ip, target, target_ip = struct.unpack(request, reply[14:42])
        if (hw, proto, hwlen, plen, op, sender_ip, target, target_ip) == (1, 0x0800, 6, 4, 2, board_ip, mac, source_ip):
            print(f'IFC_ARP_OK {board} is-at {sender.hex(":")}')
            break
    else:
        raise RuntimeError(f'No board ARP reply on {interface}')

with socket.socket() as conn:
    conn.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, interface.encode('ascii') + b'\0')
    conn.bind((source, 0))
    conn.settimeout(2)
    result = conn.connect_ex((board, 22))
    if result not in (0, errno.ECONNREFUSED):
        raise RuntimeError(f'Expected a TCP/22 SYN-ACK or RST from the DUT, got {result}')
    print(f'IFC_TCP22_OK connect_ex={result}')
"""


def board_command(console, command):
    guard = (f'printf . >&9 && test "$(cat {WATCHDOG}/state)" = active && '
             f'test "$(cat {WATCHDOG}/timeout)" = 42 && '
             f'grep -qx DRIVER=dw_wdt {WATCHDOG}/device/uevent')
    return stock.shell(console, f"{guard} && ( {command} )", 16)


def endpoint_command(client, password, command):
    select = (f'iface=$(/usr/bin/ip -o -4 addr show to {remote.HOST}/32 | '
              '/usr/bin/awk \'{print $2}\'); '
              'test -n "$iface"; test -d "/sys/class/net/$iface/device"; '
              'test "$(cat /sys/class/net/$iface/type)" = 1; '
              'test "$(cat /sys/class/net/$iface/carrier)" = 1; '
              'cat /sys/class/net/"$iface"/address; ')
    cmd = shlex.join(("/usr/bin/timeout", "8", "/usr/bin/sudo", "-S", "-p", "", "--",
                      "/bin/bash", "-ec", select + command))
    with client.get_transport().open_session(timeout=5) as channel:
        channel.settimeout(10)
        channel.set_combine_stderr(True)
        channel.exec_command(cmd)
        channel.sendall((password + "\n").encode())
        channel.shutdown_write()
        result = bytearray()
        while data := channel.recv(8192):
            result.extend(data)
        status = channel.recv_exit_status()
    return status, bytes(result)


def record(report, label, output):
    report.write(f"\n[{label}]\n".encode() + output + b"\n")
    report.flush()


def snapshot(console, report, label):
    output = board_command(console, f"cat {DEBUGFS}/status")
    record(report, label, output)
    napt = {int(reg, 16): int(word, 16) for reg, word in
            re.findall(rb"(?m)^NAPT\+([0-9a-f]+) ([0-9a-f]{8})\r?$", output)}
    actions = {int(index): tuple(int(word, 16) for word in values.split()) for index, values in
               re.findall(rb"(?m)^IFC_ACTION (\d+) ((?:[0-9a-f]{8} ?){8})\r?$", output)}
    stat = re.search(rb"(?m)^IFC_STAT 127 .* frames=(\d+) raw_octets=(\d+)\r?$", output)
    state = re.search(rb"(?m)^ifc_state=([a-z]+) ", output)
    if set(napt) != set(NAPT_RESET) or set(actions) != {0, 1, 12} or not stat or not state:
        raise RuntimeError(f"Incomplete Stage 1 register evidence during {label}")
    return napt, actions, int(stat[1]), state[1].decode()


def connected_port(console, report):
    output = board_command(console, 'ip link set eth0 up && ip link set eth1 up && sleep 3 && '
                           'for p in eth0 eth1; do '
                           'phy=$(/bin/ifc-capture --phy "$p") || exit 1; '
                           'printf "%s %s %s %s %s\\n" "$p" "$phy" '
                           '"$(cat /sys/class/net/$p/carrier)" '
                           '"$(cat /sys/class/net/$p/speed 2>/dev/null)" '
                           '"$(cat /sys/class/net/$p/duplex 2>/dev/null)"; done')
    record(report, "PHY devices", output)
    links = re.findall(rb"(?m)^(eth[01]) (\S+) 1 (\d+) (\w+)\r?$", output)
    if len(links) != 1 or links[0][1:] != (b"3", b"1000", b"full"):
        raise RuntimeError("Expected exactly one connected 1000/Full GEMAC2 port at PHY address 3")
    return links[0][0].decode()


def ether_burst(console, report, client, password, port, label, destination):
    token = secrets.token_hex(8)
    path = f"/tmp/stage6h-ifc-{token}"
    ready = (f"timeout 12 /bin/{CAPTURE} {port} {token} {destination} >{path} 2>&1 & "
             f"for i in 1 2 3 4; do grep -qx IFC_CAPTURE_READY {path} && break; sleep 1; done; "
             f"cat {path}; grep -qx IFC_CAPTURE_READY {path}")
    board_command(console, ready)
    command = (f'/usr/bin/python -c {shlex.quote(SEND)} "$iface" '
               f"{token} {destination} {PROBE_COUNT}")
    status, output = endpoint_command(client, password, command)
    record(report, f"{label} sender", output)
    if status or not re.search(rb"(?m)^IFC_SEND_OK .* count=32\r?$", output):
        raise RuntimeError(f"The wired fixture did not send all probes during {label}")
    captured = board_command(console, f"for i in 1 2 3 4; do grep -q IFC_CAPTURE_OK {path} && break; "
                             f"sleep 1; done; cat {path}")
    record(report, f"{label} CPU AF_PACKET capture", captured)
    if not re.search(rb"(?m)^IFC_CAPTURE_OK frames=32 sequences=ffffffff\r?$", captured):
        raise RuntimeError(f"Missing numbered frames at the board CPU during {label}")


def control_probe(report, client, password, label):
    command = (f'/usr/bin/ip route get {BOARD}; '
               f'/usr/bin/ping -I "$iface" -c 2 -W 1 {BOARD}; '
               f'/usr/bin/python -c {shlex.quote(CONTROL)} {BOARD} {remote.HOST} "$iface"')
    status, output = endpoint_command(client, password, command)
    record(report, label, output)
    if status or any(marker not in output for marker in (b"IFC_ARP_OK", b"IFC_TCP22_OK")):
        raise RuntimeError(f"The board's ordinary control path did not respond during {label}")


def run_trial(console, report, client, password, stem, regression, boot):
    stock.watchdog_open(console)
    locks = board_command(console, "cat /proc/mounts; for i in 0 1 2 3 4 5 6 7 8 9 10; do "
                          "cat /sys/class/mtd/mtd$i/flags || exit 1; done")
    record(report, "RAM mounts and NAND flags", locks)
    flags = re.findall(rb"(?m)^0x([0-9a-f]+)\r?$", locks)
    if (len(flags) != 11 or any(int(value, 16) & 0x400 for value in flags) or
            re.search(rb"(?m)^(?:/dev/(?:mtd|ubi)|ubi\d+:)", locks)):
        raise RuntimeError("Stage 1 requires exactly 11 read-only MTD partitions and RAM mounts")
    helper = board_command(console, f"sha256sum /bin/{CAPTURE}")
    digest = sha256((IMAGE / CAPTURE).read_bytes()).hexdigest().encode()
    if not re.search(rb"(?m)^" + digest + rb"\s+/bin/ifc-capture\r?$", helper):
        raise RuntimeError("The RAM capture helper differs from the archived artifact")
    port = connected_port(console, report)
    board_command(console, f"ifconfig {port} {BOARD} netmask 255.255.255.0 up")
    mount_debugfs = not re.search(rb"(?m)^debugfs /sys/kernel/debug debugfs ", locks)
    if mount_debugfs:
        board_command(console, "mount -t debugfs debugfs /sys/kernel/debug")
    initial = snapshot(console, report, "Before NAPT initialization")
    if initial[0] != NAPT_RESET or initial[3] != "pristine":
        raise RuntimeError("The Stage 1 test did not boot with pristine NAPT/IFC state")
    control_probe(report, client, password, "CPU controls before NAPT")
    board_command(console, f"echo napt-init >{DEBUGFS}/control")
    napt_only = snapshot(console, report, "NAPT initialized with no IFC rule")
    if napt_only[0] != NAPT_READY or napt_only[1] != initial[1]:
        raise RuntimeError("NAPT BAR/CFG readbacks or unchanged IFC action check failed")
    control_probe(report, client, password, "CPU controls after NAPT initialization")
    ether_burst(console, report, client, password, port, "Before installing dynamic IFC", 1)
    before = snapshot(console, report, "After inactive IFC probe")
    if before[2] != napt_only[2]:
        raise RuntimeError("The reserved IFC test counter changed before installing a test rule")

    try:
        try:
            board_command(console, f"echo ifc-install >{DEBUGFS}/control")
        except RuntimeError:
            snapshot(console, report, "Readback after IFC install failure")
            raise
        installed = snapshot(console, report, "IFC rule installed")
        if installed[3] != "active" or installed[1][12] != CPU_TEST_ACTION:
            raise RuntimeError("IFC did not retain the exact CPU trap candidate action")
        current = struct.pack("<8I", *installed[1][12])
        (OUT / f"{stem}-ifc-12.bin").write_bytes(current)
        reference = (ROOT / "analysis/stage6_hw_offload/stock-ifc/ifc-12.bin").read_bytes()
        diff = ["byte_offset\tstock_active\tmainline_cpu_trap\txor"]
        diff.extend(f"0x{i:02x}\t{old:02x}\t{new:02x}\t{old ^ new:02x}"
                    for i, (old, new) in enumerate(zip(reference, current, strict=True)))
        (OUT / f"{stem}-ifc-12-vs-stock.tsv").write_text("\n".join(diff) + "\n", encoding="ascii")
        ether_burst(console, report, client, password, port, "Matching active IFC", 1)
        matched = snapshot(console, report, "After matching burst")
        quiet = snapshot(console, report, "Second read after matching burst, without new probes")
        if quiet[2] not in (0, matched[2]):
            raise RuntimeError("The idle IFC counter read has an unexpected value")
        sample_mode = "cleared by sampling" if matched[2] and quiet[2] == 0 else "cumulative"
        ether_burst(console, report, client, password, port, "Repeated matching active IFC", 1)
        matched_again = snapshot(console, report, "After repeated matching burst")
        quiet_again = snapshot(console, report, "Second read after repeated burst, without new probes")
        expected_idle = 0 if sample_mode == "cleared by sampling" else matched_again[2]
        if quiet_again[2] != expected_idle:
            raise RuntimeError("Inconsistent repeat IFC counter sampling")
        ether_burst(console, report, client, password, port, "Changed destination on active IFC", 2)
        control_probe(report, client, password, "Control traffic with active IFC")
        unmatched = snapshot(console, report, "After changed DMAC and ordinary controls")
    finally:
        try:
            board_command(console, f"echo ifc-remove >{DEBUGFS}/control")
        except RuntimeError:
            snapshot(console, report, "Readback after IFC removal failure")
            raise

    removed = snapshot(console, report, "IFC rule removed")
    ether_burst(console, report, client, password, port, "Former match after removal", 1)
    control_probe(report, client, password, "CPU controls after IFC removal")
    final = snapshot(console, report, "After removed-rule replay")
    delta = (matched[2] - installed[2]) & MASK_36
    repeat_delta = (matched_again[2] - quiet[2]) & MASK_36
    record(report, "Measured dedicated counter deltas",
           f"sampling={sample_mode}; matched={delta} repeated_match={repeat_delta} "
           f"changed_dmac_and_controls={(unmatched[2] - quiet_again[2]) & MASK_36} "
           f"after_remove={(final[2] - removed[2]) & MASK_36}\n".encode())
    defaults = {index: initial[1][index] for index in (0, 1)}
    snapshots = (installed, matched, quiet, matched_again, quiet_again, unmatched, removed, final)
    if any(snap[0] != NAPT_READY or any(snap[1][i] != value for i, value in defaults.items())
           for snap in snapshots):
        raise RuntimeError("NAPT bases or the CPU default actions changed during IFC testing")
    if (delta != PROBE_COUNT or repeat_delta != PROBE_COUNT or
            unmatched[2] != quiet_again[2] or removed[2] != unmatched[2] or
            final[2] != removed[2] or final[3] != "removed"):
        raise RuntimeError("Dynamic IFC selection or clean fallback was not demonstrated")
    if regression:
        if mount_debugfs:
            board_command(console, "umount /sys/kernel/debug")
        reservations = (b"firmware@80000000", b"flash-info@80200000", b"wifi@8e000000",
                        b"switch-queues@90000000", b"flow-table@99000000",
                        b"fermion@99800000", b"npu@99c00000")
        if any(region not in boot for region in reservations):
            raise RuntimeError("Missing reserved-memory boot evidence")
        phy = board_command(console, "dmesg | grep -E 'PIE port (10|11), MDIO0 PHY (3|4) id 20669a22'")
        bench = previous.bench
        bench.test_stage5_regression(console, boot, phy, bench.load_stage5_bench(), False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=int, default=1)
    parser.add_argument("--password-stdin", action="store_true")
    parser.add_argument("--regression", action="store_true")
    args = parser.parse_args()
    stem = f"stage1-{args.run}"
    report_path = OUT / f"{stem}.txt"
    logfile = OUT / f"{stem}-board.log"
    if args.run < 1 or report_path.exists() or logfile.exists():
        parser.error("use a positive, unused --run to preserve existing evidence")
    stock.verify_manifest(IMAGE, "SHA256SUMS")
    password = sys.stdin.readline().rstrip("\r\n") if args.password_stdin else getpass("Linux fixture SSH password: ")
    with remote.connect(password) as client, report_path.open("xb") as report:
        remote.PinnedHostKey().missing_host_key(client, remote.HOST, client.get_transport().get_remote_server_key())
        try:
            with stock.ram_session(TFTP, logfile) as console, patch.object(previous, "TFTP", TFTP):
                previous.return_to_bootloader(console)
                console.transfer = lambda address, image: previous.transfer(console, address, image)
                boot = stock.boot(console, IMAGE, previous.MAIN_FILES, rb"(?m)^" + stock.SHELL)
                try:
                    run_trial(console, report, client, password, stem, args.regression, boot)
                finally:
                    try:
                        stock.nand_audit(console)
                    finally:
                        previous.return_to_bootloader(console)
        finally:
            with stock.ram_session(TFTP, OUT / f"{stem}-uboot-confirmed.log") as console:
                console.send(b"\x03", "Independently verify the U-Boot prompt")
                console.wait_for(stock.UBOOT, 5, stop_autoboot=True)


if __name__ == "__main__":
    main()
