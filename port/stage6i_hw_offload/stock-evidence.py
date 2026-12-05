"""Collect guarded WOE metadata from the NAND-isolated factory RAM image."""

import argparse
from getpass import getpass
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import re
import shlex
import subprocess
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
TFTP = ROOT / "tftp"
OUT = ROOT / "analysis/stage6i_hw_offload"
STOCK = TFTP / "stage6i_hw_offload/stock-observe"
AUDIT = TFTP / "stage6h_hw_offload/stage1"
TRACE = "/sys/kernel/tracing"

spec = spec_from_file_location("stage6g_reference", ROOT / "port/stage6_hw_offload/stock-reference.py")
reference = module_from_spec(spec)
spec.loader.exec_module(reference)
stock, previous, forward = reference.stock, reference.previous, reference.forward
stock_shell = stock.stock_shell


def local_module(filename):
    module_spec = spec_from_file_location(filename, Path(__file__).with_name(filename + ".py"))
    module = module_from_spec(module_spec)
    module_spec.loader.exec_module(module)
    return module


pn = local_module("pn-readback")
ax211 = local_module("ax211-stats")
pulse = local_module("bridge-pulse")
STA = "70:1a:b8:e7:15:3a"
AX_GUID = "6475ea7e-b9b7-498a-be71-42009ecac369"


# Read the watchdog block itself before any offload register access.
WDT_MAX = (
    'wd_cr=$(devmem 0x10128000 32) && wd_torr=$(devmem 0x10128004 32) && '
    'test "$((wd_cr & 1))" -eq 1 && test "$((wd_torr & 15))" -eq 15'
)


def read(console, command, timeout=18, required=True):
    guard = (
        f"{WDT_MAX} && printf . >&9 && "
        'test "$(cat /sys/firmware/devicetree/base/fmc@102a0000/status)" = disabled && '
        "test \"$(cat /proc/mtd)\" = 'dev:    size   erasesize  name'"
    )
    return stock_shell(console, f"{guard} && {{ {command}; }}", timeout, required)


def stock_preflight(console, image):
    console.send(b"export PS1='HBMB-stock510# '; export PATH=/bin:/usr/bin\r", "Select the RAM shell prompt")
    console.wait_for(rb"(?m)^" + stock.STOCK_SHELL, 5, stop_autoboot=True)
    preflight = stock_shell(console, "mount -t proc proc /proc && mount -t sysfs sysfs /sys && "
                           "mount -t devtmpfs devtmpfs /dev && "
                           "cat /proc/version /proc/cmdline /proc/mtd /proc/mounts && "
                           "hexdump -C /sys/firmware/devicetree/base/fmc@102a0000/status")
    if (not all(marker in preflight for marker in (b"Linux version 5.10.", b"rdinit=/bin/sh", b"disabled")) or
            re.search(rb"(?m)^(?:mtd\d+:|/dev/(?:mtd|ubi)|\S+ \S+ (?:ubifs|jffs2|squashfs) )", preflight)):
        raise RuntimeError("Stock RAM and NAND isolation were not established")
    stock_shell(console, "/bin/stock-wifi base", timeout=18)
    helper = stock_shell(console, "sha256sum /bin/watchdog-proof; cat /sys/class/watchdog/watchdog0/device/uevent")
    digest = sha256((image / "watchdog-proof").read_bytes()).hexdigest().encode()
    if not re.search(rb"(?m)^" + digest + rb"\s+/bin/watchdog-proof\r?$", helper):
        raise RuntimeError("The watchdog helper does not match the verified RAM image")
    if not re.search(rb"(?m)^DRIVER=dw_wdt\r?$", helper):
        raise RuntimeError("The watchdog is not bound to dw_wdt")
    observer = stock_shell(console, "sha256sum /bin/stock-tx-queue-empty")
    digest = sha256((image / "stock-tx-queue-empty").read_bytes()).hexdigest().encode()
    if not re.search(rb"(?m)^" + digest + rb"\s+/bin/stock-tx-queue-empty\r?$", observer):
        raise RuntimeError("The queue observer does not match the verified RAM image")
    stock_shell(console, "test -c /dev/watchdog && exec 9>/dev/watchdog && printf . >&9")
    stock_shell(console, f'{WDT_MAX} && echo control=$wd_cr top_register=$wd_torr && sleep 2 && '
                'wd_before=$(devmem 0x10128008 32) && printf . >&9 && '
                'wd_after=$(devmem 0x10128008 32) && echo counter=$wd_before,$wd_after && '
                'test "$((wd_after))" -gt "$((wd_before))" && '
                'test "$((wd_after))" -gt 2000000000 && test "$((wd_after))" -le 2147483647')
    read(console, "dmesg -n 1")


def probe(console, name, expression, event_filter=None, *, required=True):
    record = expression.replace("@EVENT@", f"stage6i/{name}")
    command = f"printf '%s\\n' {shlex.quote(record)} >>{TRACE}/kprobe_events"
    result = read(console, command, required=required)
    if re.search(stock.STATUS, result)[1] != b"0":
        console.note(f"Stock probe unavailable: {name}")
        return
    if event_filter:
        read(console, f"echo {shlex.quote(event_filter)} >{TRACE}/events/stage6i/{name}/filter")
    read(console, f"echo 1 >{TRACE}/events/stage6i/{name}/enable")


def reset_trace(console):
    read(console, f"echo 0 >{TRACE}/tracing_on && : >{TRACE}/trace && echo 1 >{TRACE}/tracing_on")


def dump_trace(console, output, limit=110):
    trace = read(console, f"echo 0 >{TRACE}/tracing_on && cat {TRACE}/kprobe_profile && "
                 f"head -n {limit} {TRACE}/trace && tail -n 35 {TRACE}/trace", timeout=25)
    output.write_bytes(trace)
    return trace


def install_cold_probes(console):
    read(console, f"mount -t tracefs tracefs {TRACE} && echo global >{TRACE}/trace_clock && "
         f"echo 512 >{TRACE}/buffer_size_kb && echo 0 >{TRACE}/tracing_on")
    probe(console, "reloc", "p:@EVENT@ hi_kfermion:hi_firmware_assign_redirect_symbol_value "
          "symbol=+0(%r0):string value=%r1:x32", required=False)
    probe(console, "reloc_load", "p:@EVENT@ hi_kfermion:hi_firmware_load_redirect_symbol "
          "prefix=+0(%r0):string", required=False)
    probe(console, "threads", "p:@EVENT@ hi_kfermion:hi_quk_start_module_threads selector=%r0:u32",
          required=False)
    probe(console, "imem_write", "p:@EVENT@ hi_kfermion:hi_core_imem_write off=%r0:x32 word=%r1:x32",
          "(off >= 0xb940 && off <= 0xb97c) || (off >= 0xb9a0 && off <= 0xb9bc)", required=False)
    reset_trace(console)


def install_session_probes(console):
    probe(console, "key", "p:@EVENT@ wifi_host:hmac_config_11i_add_key "
          "key_id=+0(%r2):u8 pairwise=+1(%r2):u8")
    probe(console, "key_result", "r:@EVENT@ wifi_host:hmac_config_11i_add_key result=$retval:s32")
    probe(console, "peer_caps", "p:@EVENT@ wifi_plat:ete_s_tx_queue_handle+0x1d0 "
          "vap=+3(%r6):u8 length=+4(%r6):u16 id=+6(%r6):u16 "
          "wid=+20(%r6):u16 peer=+40(%r6):u16", "id == 3 && wid == 2007 && length == 52")
    probe(console, "host_woe_tx", "p:@EVENT@ hi_lsw_woe:hi_woe_dpu_fw_fill_tx_desc "
          "tid_raw=+6(%r1):u8 user_raw=+2(%r2):x16", required=False)
    probe(console, "pnsn_event", "p:@EVENT@ wifi_host:hmac_config_queue_empty_pnsn_rpt_event "
          "vap=+0(%r0):u8 mac_lo=+0(%r2):x32 mac_hi=+4(%r2):x16", required=False)
    probe(console, "wcpu_empty", "p:@EVENT@ wifi_host:hmac_vrn_get_queue_empty_state "
          "vap=+0(%r0):u8 empty=+6(%r2):u8 mac_lo=+0(%r2):x32 mac_hi=+4(%r2):x16", required=False)
    probe(console, "priv_ioctl", "p:@EVENT@ wifi_host:wal_net_device_ioctl ioctl=%r2:x32",
          "ioctl == 0x89f0", required=False)
    probe(console, "queue_ioctl", "p:@EVENT@ wifi_host:wal_ioctl_get_hal_tx_queue_empty_state",
          required=False)
    probe(console, "queue_ioctl_result", "r:@EVENT@ wifi_host:wal_ioctl_get_hal_tx_queue_empty_state result=$retval:s32",
          required=False)
    probe(console, "vrn_user_init", "p:@EVENT@ wifi_host:hmac_user_add_vrn_init vrn=+1240(%r0):u8",
          required=False)
    probe(console, "user_flush", "p:@EVENT@ wifi_host:hmac_h2n_user_flush "
          "user=+3740(%r0):u16 vap=+3745(%r0):u8 chip=+3747(%r0):u8", required=False)
    probe(console, "quark_send", "p:@EVENT@ hi_lsw_woe:hi_woe_send_msg "
          "command=+0(%r0):x32 route=+4(%r0):x32", required=False)
    probe(console, "quark_scratch", "p:@EVENT@ hi_kfermion:hi_quk_write_scratch "
          "idx=%r0:u32 word=%r1:x32", "idx == 1", required=False)
    probe(console, "release_read", "p:@EVENT@ hi_lsw_woe:hi_woe_wifi_get_tx_msdu_rel_ptr "
          "index=%r0:u32", required=False)
    probe(console, "release_value", "p:@EVENT@ hi_lsw_woe:hi_woe_wifi_get_tx_msdu_rel_ptr+0x54 "
          "value=%r3:x32 status=%r0:s32", required=False)
    probe(console, "cfe_dev_flush", "p:@EVENT@ hi_kcfe_lrn:hi_cfe_flush_by_devname reason=%r1:x32",
          required=False)
    probe(console, "cfe_notify", "p:@EVENT@ hi_kcfe_lrn:hi_cfe_notify_callback event=%r1:u32",
          "event == 2 || event == 4", required=False)
    probe(console, "capa_del", "p:@EVENT@ hi_kcapa:hi_capa_flow_del flow_id=%r0:x32",
          "flow_id == 0x4000000c || flow_id == 0x4000000d", required=False)
    probe(console, "ifc_del", "p:@EVENT@ hi_lsw_pfe:ifc_del", required=False)
    probe(console, "ifc_del_result", "r:@EVENT@ hi_lsw_pfe:ifc_del result=$retval:s32", required=False)
    reset_trace(console)


def read_ptk_selector(console, trace, report):
    peers = {int(n) for n in re.findall(rb"\bpeer_caps:.*\bpeer=(\d+)", trace)}
    if len(peers) != 1 or not 0 <= next(iter(peers)) < 160:
        raise RuntimeError("Expected one original single-link peer from WID 2007")
    peer = next(iter(peers))
    cipher = 0x2404C5EA + 44 * peer
    slot = 0x2404C5F4 + 44 * peer
    selectors = " ".join(hex(slot + 2 * index) for index in range(4))
    report.write(read(console, f"echo mac_cipher_peer={peer}; devmem {cipher:#x} 8; "
                     f"for addr in {selectors}; do echo $addr:$(devmem $addr 16); done"))
    report.flush()
    return peer


def marker(console, label):
    read(console, f"echo {shlex.quote(label)} >{TRACE}/trace_marker")


def mmio(console, fields):
    commands = [f"r=$(devmem {address} {width}) && echo S6I_{name}=$r"
                for name, (address, width) in fields.items()]
    output = read(console, " && ".join(commands))
    values = {name.decode(): int(value, 16) for name, value in
              re.findall(rb"(?m)^S6I_([a-z0-9_]+)=(0x[0-9a-fA-F]+)\r?$", output)}
    if fields.keys() != values.keys():
        raise RuntimeError("A bounded stock MMIO readback was incomplete")
    return values


def observe(console, report, label, cold, peer):
    report.write(f"\n[{label}]\n".encode())
    base = pn.pn_read_plan(cold, peer=peer, woe_user=0, tid=0)["reads"]
    mapped = mmio(console, {"wcpu_map": (base["wcpu_map_le16"], 16)})["wcpu_map"]
    plan = pn.pn_read_plan(cold, peer=peer, woe_user=0, tid=0, wcpu_map=mapped)
    counters = plan["reads"]
    release = int(counters["woe_release_row"], 16) + 12
    quark = counters["quark_candidates"][0]
    wcpu = counters["wcpu_pn"]
    fields = {
        **{f"pfe_{i}": (address, 32) for i, address in enumerate(counters["pfe_row"])},
        "wcpu_hi_first": (wcpu["high16"], 16),
        "wcpu_lo": (wcpu["low32"], 32),
        "wcpu_hi_last": (wcpu["high16"], 16),
        "tx_pn_word0": (quark["pn_words32"][0], 32),
        "tx_pn_word1": (quark["pn_words32"][1], 32),
        "tx_sn": (quark["sn_aligned_word32"], 32),
        "release": (hex(release), 32),
        "mailbox": ("0x17000634", 32),
        "mac_ba_prod": ("0x26044504", 32),
        "mac_ba_cons": ("0x26044088", 32),
        "mac_ppdu_0": ("0x26064528", 32),
        "mac_ppdu_1": ("0x2606452c", 32),
        "ifc_stat_2_frames": ("0x16160020", 32),
        "ifc_stat_1_frames": ("0x16160010", 32),
    }
    values = mmio(console, fields)
    report.write(json.dumps({"wcpu_map": hex(mapped), "wcpu_idx": wcpu["index"],
                             "mmio": {name: hex(value) for name, value in values.items()},
                             "ax211": ax211.query_stats(AX_GUID)}, sort_keys=True).encode() + b"\n")
    report.flush()
    return values


def query_empty(console, report, phase):
    marker(console, "queue_" + phase)
    output = read(console, f"/bin/stock-tx-queue-empty wlan0 {STA}", required=False)
    report.write(f"\n[queue {phase}]\n".encode() + output)
    report.flush()
    result = re.search(rb"(?m)^WCPU_TX_QUEUE .*\bempty=([01])\b", output)
    return int(result[1]) if result is not None else None


def record_imem(console, report, cold):
    pcs = {"pn_lo": 0x172B, "pn_hi": 0x172C, "sn_lo": 0x1736, "sn_hi": 0x1737}
    fields = {}
    for name, pc in pcs.items():
        address = 0x17100000 + 32 * (pc >> 2) + 8 * (pc & 3)
        fields[name + "_0"] = (hex(address), 32)
        fields[name + "_1"] = (hex(address + 4), 32)
    words = mmio(console, fields)
    immediate = {name: ((words[name + "_0"] & 0x7FFF) << 1) | (words[name + "_1"] >> 31)
                 for name in pcs}
    relocated = {table: immediate[prefix + "_lo"] | (immediate[prefix + "_hi"] << 16)
                 for table, prefix in (("tx_pn", "pn"), ("tx_sn", "sn"))}
    bases = pn.parse_tables(cold)
    expected = {table: bases[table] - pn.COP_BASE + pn.COP_COMMAND_BASE for table in relocated}
    report.write(json.dumps({
        "imem_words": {name: f"{value:#010x}" for name, value in words.items()},
        "imem_commands": {name: hex(value) for name, value in relocated.items()},
        "expected_cold_commands": {name: hex(value) for name, value in expected.items()},
        "match": relocated == expected,
    }, sort_keys=True).encode() + b"\n")
    report.flush()


def disconnect_ax211():
    station = subprocess.check_output(("netsh", "wlan", "show", "interfaces"), timeout=8).lower()
    if not all(identity.encode() in station for identity in ("ax211", AX_GUID, STA, "tiangong1-stock510-")):
        raise RuntimeError("Could not identify the temporary AX211 test profile")
    subprocess.run(("netsh", "wlan", "disconnect", "interface=WLAN"),
                   timeout=8, check=True, capture_output=True)


def bridge_trial(console, report, password, cold, peer):
    lan = forward.select_port(console, read)
    report.write(f"stock bridge ports: {lan}, wlan0\n".encode())
    read(console, "(set -e; kill $(cat /tmp/stage6g-dhcp.pid); ip addr del 192.168.77.1/24 dev wlan0; "
         f"brctl-stock addbr offlab; brctl-stock addif offlab {lan}; brctl-stock addif offlab wlan0; "
         "ip link set offlab up; brctl-stock show)")
    with pulse.open_fixture(forward, report, password) as (_, receiver, nonce):
        for burst in (0, 1):
            marker(console, f"pfe_before_pulse_{burst}")
            observe(console, report, f"before PFE pulse {burst}", cold, peer)
            count, _ = pulse.receive_pulse(receiver, nonce, burst)
            report.write(f"pulse {burst}: {count}/{pulse.COUNTS[burst]} verified UDP payloads\n".encode())
            observe(console, report, f"after PFE pulse {burst}", cold, peer)
            report.write(read(console, "head -n 16 /proc/hsan/cfe/table/flow && "
                              r"grep -E '^\[(key|act)\]:id=(12|13),' /proc/hsan/lsw/table/ifc"))
        query_empty(console, report, "before_active")

        def remove_port():
            marker(console, "pfe_active")
            observe(console, report, "active PFE pulse 2 before ingress removal", cold, peer)
            marker(console, "wired_netdev_down")
            report.write(read(console, f"ip link set dev {lan} down && "
                              "head -n 16 /proc/hsan/cfe/table/flow"))
            query_empty(console, report, "after_netdev_down")
            marker(console, "ax211_disconnect")
            disconnect_ax211()
            marker(console, "ax211_disconnect_returned")
            observe(console, report, "immediately after AX211 disconnect", cold, peer)
            return True

        count, _ = pulse.receive_pulse(receiver, nonce, 2, on_active=remove_port)
        report.write(f"pulse 2: {count} verified UDP payloads before teardown callback\n".encode())
        read(console, "sleep 2")
        observe(console, report, "settled after AX211 disconnect", cold, peer)
        report.write(read(console, "head -n 16 /proc/hsan/cfe/table/flow"))


def trial(console, run, password, queue_only, cold_only, *, prepare=None, measure=None, host_mode="woe"):
    modules = ("hi_kpie hi_kcfe_pub hi_kcfe_lrn hi_khslink hi_cryp hi_lsw_pub hi_lsw_dp "
               "hi_lsw_pfe hi_kfermion hi_lsw_xoe hi_lsw_woe hi_woe_wifi_tg hi_kwoe_dev wifi_plat")
    for module in modules.split():
        read(console, f"insmod /lib/hisilicon/ko/{module}.ko && test -d /sys/module/{module}")
        if module == "hi_kfermion":
            install_cold_probes(console)
    with patch.object(previous, "stock_read", read):
        reference.load_stock_lan(console)
    read(console, f"/bin/stock-wifi host {host_mode}", timeout=32)
    read(console, f'test "$(cat /sys/module/wifi_host/parameters/g_close_np_flag)" = {int(host_mode == "cpu")}')
    cold = dump_trace(console, OUT / f"stock-{run}-cold-start.trace", limit=140).decode(errors="replace")
    if cold_only:
        image_writes = read(console, f"grep -E ': (imem_write|threads|reloc_load):' {TRACE}/trace", timeout=26)
        (OUT / f"stock-{run}-imem-writes.trace").write_bytes(image_writes)
        return
    install_session_probes(console)

    def ap_shell(tty, command, *args, **kwargs):
        command = command.replace("create wlan0 ap 2g", "create wlan0 ap 5g")
        command = command.replace("'hw_mode=g' 'channel=6'", "'hw_mode=a' 'channel=149' 'country_code=CN' "
                                  "'ieee80211d=1' 'ieee80211ac=1' 'ht_capab=[HT40+]' 'vht_oper_chwidth=1' "
                                  "'vht_oper_centr_freq_seg0_idx=155' 'he_oper_chwidth=1' "
                                  "'he_oper_centr_freq_seg0_idx=155'")
        command = command.replace(" hostapd -d /tmp/hostapd.conf", " /bin/hostapd-stock -d /tmp/hostapd.conf")
        command = command.replace("/tmp/wlan-dhcp.log 2>&1 &)", "/tmp/wlan-dhcp.log 2>&1 & "
                                  "echo $! >/tmp/stage6g-dhcp.pid)")
        return read(tty, command, *args, **kwargs)

    def measurements(tty, ssid, bssid):
        with (OUT / f"stock-{run}-evidence.txt").open("xb") as report:
            generation = dump_trace(tty, OUT / f"stock-{run}-association.trace")
            if queue_only:
                reset_trace(tty)
                report.write(read(tty, "grep '^CapEff:' /proc/self/status"))
                query_empty(tty, report, "associated_vrn")
                read(tty, "sleep 1")
                query_empty(tty, report, "associated_vrn_repeat")
                dump_trace(tty, OUT / f"stock-{run}-queue.trace")
                return True
            peer = read_ptk_selector(tty, generation, report)
            if measure is not None:
                return measure(tty, report, cold, peer, ssid, bssid)
            previous.wait_for_lease(tty, read)
            record_imem(tty, report, cold)
            report.write(read(tty, "grep '^CapEff:' /proc/self/status && "
                              "head -n 12 /proc/hsan/lsw/table/wlan_pfe_user_info", required=False))
            reset_trace(tty)
            observe(tty, report, "associated before A9-origin test", cold, peer)
            query_empty(tty, report, "associated")
            marker(tty, "a9_origin")
            size = previous.stock_tcp(tty, read, 1024 * 1024)
            report.write(f"A9 origin byte count {size}\n".encode())
            if size != 1024 * 1024:
                raise RuntimeError("Failed to deliver the AP-originated test traffic")
            observe(tty, report, "after A9-origin transfer", cold, peer)
            a9_trace = dump_trace(tty, OUT / f"stock-{run}-host-tx.trace")
            if not re.search(rb"host_woe_tx:.*tid_raw=0 user_raw=0x400\b", a9_trace):
                raise RuntimeError("The active host TX trace did not confirm hardware user 0 and TID 0")
            reset_trace(tty)
            try:
                bridge_trial(tty, report, password, cold, peer)
            finally:
                dump_trace(tty, OUT / f"stock-{run}-transit-drain.trace", limit=150)
        return True

    associate = stock.stock_windows_session

    def connect(tty, ssid, bssid, key, _):
        if queue_only:
            read(tty, "echo 'wlan0 vrn enable 1' >/sys/hisys/hipriv")
        if prepare is not None:
            prepare(tty)
        return associate(tty, ssid, bssid, key, lambda console: measurements(console, ssid, bssid))

    with patch.object(stock, "stock_shell", ap_shell), patch.object(
            stock, "stock_windows_session", side_effect=connect):
        stock.stock_ap(console, False, False, False)


def audit_nand(console):
    stock.boot(console, AUDIT, previous.MAIN_FILES, rb"(?m)^" + stock.SHELL)
    try:
        stock.watchdog_open(console)
        stock.shell(console, "cat /proc/mounts && cat /sys/class/watchdog/watchdog0/device/uevent")
        stock.nand_audit(console)
    finally:
        stock.reboot(console)


def run_stock(run, experiment=None):
    tag = f"stock-{run}"
    logfile = OUT / f"{tag}-board.log"
    if run < 1 or logfile.exists():
        raise ValueError("use a positive unused run number")
    stock.verify_manifest(STOCK, "SHA256SUMS")
    stock.verify_manifest(AUDIT, "SHA256SUMS")
    expected = TFTP / "stage6_hw_offload/stock510-lan"
    for name in previous.STOCK_FILES[:2]:
        if (STOCK / name).read_bytes() != (expected / name).read_bytes():
            raise RuntimeError("The original kernel or NAND-isolated DTB changed")
    try:
        with stock.ram_session(TFTP, logfile) as console, patch.object(previous, "TFTP", TFTP):
            previous.return_to_bootloader(console)
            console.transfer = lambda address, path: previous.transfer(console, address, path)
            stock.boot(console, STOCK, previous.STOCK_FILES, stock.STOCK_INITIAL, stock=True)
            try:
                stock_preflight(console, STOCK)
                if experiment is not None:
                    experiment(console)
            finally:
                stock.stop_stock(console)
                audit_nand(console)
    finally:
        with stock.ram_session(TFTP, OUT / f"{tag}-uboot-confirmed.log") as console:
            console.send(b"\x03", "Independently verify the U-Boot prompt")
            console.wait_for(stock.UBOOT, 5, stop_autoboot=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=int, required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--preflight", action="store_true")
    mode.add_argument("--vrn-observer", action="store_true", help="Separate stock VRN-mode queue experiment")
    mode.add_argument("--imem-cold", action="store_true", help="Trace selected stock Quark loader writes")
    args = parser.parse_args()
    password = None if args.preflight or args.vrn_observer or args.imem_cold else getpass("Linux fixture SSH password: ")
    if args.preflight:
        run_stock(args.run)
    else:
        run_stock(args.run, lambda console: trial(console, args.run, password, args.vrn_observer, args.imem_cold))


if __name__ == "__main__":
    main()
