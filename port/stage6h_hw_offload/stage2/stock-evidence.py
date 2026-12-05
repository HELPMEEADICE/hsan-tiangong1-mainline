"""Collect guarded WOE metadata from the NAND-isolated factory RAM image."""

import argparse
from getpass import getpass
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import re
import shlex
import subprocess
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[3]
TFTP = ROOT / "tftp"
OUT = ROOT / "analysis/stage6h_hw_offload/stage2"
STOCK = TFTP / "stage6h_hw_offload/stage2/stock-evidence"
AUDIT = TFTP / "stage6h_hw_offload/stage1"
TRACE = "/sys/kernel/tracing"

spec = spec_from_file_location("stage6g_reference", ROOT / "port/stage6_hw_offload/stock-reference.py")
reference = module_from_spec(spec)
spec.loader.exec_module(reference)
stock, previous, forward = reference.stock, reference.previous, reference.forward
stock_shell = stock.stock_shell


def read(console, command, timeout=18, required=True):
    guard = (
        "/bin/watchdog-proof >/dev/null && printf . >&9 && "
        'test "$(cat /sys/firmware/devicetree/base/fmc@102a0000/status)" = disabled && '
        '''test "$(cat /proc/mtd)" = 'dev:    size   erasesize  name' '''
    )
    return stock_shell(console, f"{guard} && {{ {command}; }}", timeout, required)


def stock_preflight(console, image, calibrate=False):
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
    if calibrate:
        stock_shell(console, "test -c /dev/watchdog && exec 9>/dev/watchdog && "
                    "/bin/watchdog-proof --calibrate && printf . >&9", timeout=32)
        return
    wd = stock_shell(console, "test -c /dev/watchdog && exec 9>/dev/watchdog && "
                     "/bin/watchdog-proof --arm && sleep 2 && /bin/watchdog-proof && "
                     "printf . >&9 && /bin/watchdog-proof")
    observations = [int(n) for n in re.findall(rb"(?m)^watchdog_timeout=42 watchdog_timeleft=(\d+)\r?$", wd)]
    if len(observations) != 3 or not observations[1] < observations[2] <= 42:
        raise RuntimeError("The 42-second watchdog did not demonstrate a live keepalive")
    read(console, "dmesg -n 1")


def probe(console, name, expression, event_filter=None, *, required=True):
    record = expression.replace("@EVENT@", f"stage6h/{name}")
    command = f"printf '%s\\n' {shlex.quote(record)} >>{TRACE}/kprobe_events"
    result = read(console, command, required=required)
    if re.search(stock.STATUS, result)[1] != b"0":
        console.note(f"Stock probe unavailable: {name}")
        return
    if event_filter:
        read(console, f"echo {shlex.quote(event_filter)} >{TRACE}/events/stage6h/{name}/filter")
    read(console, f"echo 1 >{TRACE}/events/stage6h/{name}/enable")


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
    probe(console, "user_flush", "p:@EVENT@ wifi_host:hmac_h2n_user_flush "
          "user=+3740(%r0):u16 vap=+3745(%r0):u8 chip=+3747(%r0):u8", required=False)
    probe(console, "quark_send", "p:@EVENT@ hi_lsw_woe:hi_woe_send_msg "
          "command=+0(%r0):x32 route=+4(%r0):x32", required=False)
    probe(console, "quark_scratch", "p:@EVENT@ hi_kfermion:hi_quk_write_scratch "
          "idx=%r0:u32 word=%r1:x32", "idx == 1", required=False)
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


def marker(console, label):
    read(console, f"echo {shlex.quote(label)} >{TRACE}/trace_marker")


def rings(console, report, label):
    # Read the known ring-control words and mailbox only. No frame or key buffers.
    report.write(f"\n[{label}]\n".encode())
    report.write(read(console, "for a in 0x26043074 0x2604307c 0x260430b8 "
                      "0x26044060 0x26044064 0x26044068 0x2604406c 0x26044070 0x26063408 "
                      "0x17000634; do echo $a:$(devmem $a 32); done"))
    report.flush()


def trial(console, run, password, mib):
    modules = ("hi_kpie hi_kcfe_pub hi_kcfe_lrn hi_khslink hi_cryp hi_lsw_pub hi_lsw_dp "
               "hi_lsw_pfe hi_kfermion hi_lsw_xoe hi_lsw_woe hi_woe_wifi_tg hi_kwoe_dev wifi_plat")
    for module in modules.split():
        read(console, f"insmod /lib/hisilicon/ko/{module}.ko && test -d /sys/module/{module}")
        if module == "hi_kfermion":
            install_cold_probes(console)
    with patch.object(previous, "stock_read", read):
        reference.load_stock_lan(console)
    read(console, "/bin/stock-wifi host woe", timeout=32)
    read(console, 'test "$(cat /sys/module/wifi_host/parameters/g_close_np_flag)" = 0')
    dump_trace(console, OUT / f"stock-{run}-cold-start.trace", limit=140)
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

    def measurements(tty):
        previous.wait_for_lease(tty, read)
        with (OUT / f"stock-{run}-evidence.txt").open("xb") as report:
            generation = dump_trace(tty, OUT / f"stock-{run}-association.trace")
            read_ptk_selector(tty, generation, report)
            reset_trace(tty)
            rings(tty, report, "associated before A9-origin test")
            marker(tty, "a9_origin")
            size = previous.stock_tcp(tty, read, 1024 * 1024)
            report.write(f"A9 origin byte count {size}\n".encode())
            if size != 1024 * 1024:
                raise RuntimeError("Failed to deliver the AP-originated test traffic")
            rings(tty, report, "after A9-origin transfer")
            dump_trace(tty, OUT / f"stock-{run}-host-tx.trace")
            reset_trace(tty)
            marker(tty, "pfe_bridge_transit")
            forward.measure(tty, read, report, mib, password)
            marker(tty, "after_transit")
            rings(tty, report, "after bridge transfer")
            read_ptk_selector(tty, generation, report)
            station = subprocess.check_output(("netsh", "wlan", "show", "interfaces"), timeout=8)
            name = re.search(rb"(?m)^\s*Name\s*:\s*([^\r\n]+)", station)
            if not name or b"AX211" not in station or b"Tiangong1-Stock510-" not in station:
                raise RuntimeError("Could not identify the temporary AX211 test profile")
            marker(tty, "ax211_disconnect")
            subprocess.run(("netsh", "wlan", "disconnect", f"interface={name[1].strip().decode()}"),
                           timeout=8, check=True, capture_output=True)
            read(tty, "sleep 2")
            rings(tty, report, "after AX211 disconnect")
            dump_trace(tty, OUT / f"stock-{run}-transit-drain.trace")
        return True

    associate = stock.stock_windows_session
    with patch.object(stock, "stock_shell", ap_shell), patch.object(
            stock, "stock_windows_session", side_effect=lambda tty, ssid, bssid, key, _: associate(
                tty, ssid, bssid, key, measurements)):
        stock.stock_ap(console, False, False, False)


def mainline_calibration(console, image):
    stock.boot(console, image, previous.MAIN_FILES, rb"(?m)^" + stock.SHELL)
    try:
        stock.watchdog_open(console)
        reference.profile.stage6b.check_watchdog(console)
        output = previous.main_read(console, "cat /proc/mounts; "
                                    "for i in 0 1 2 3 4 5 6 7 8 9 10; do "
                                    "cat /sys/class/mtd/mtd$i/flags || exit 1; done; "
                                    "sha256sum /bin/watchdog-proof")
        flags = re.findall(rb"(?m)^0x([0-9a-f]+)\r?$", output)
        digest = sha256((image / "watchdog-proof").read_bytes()).hexdigest().encode()
        if (len(flags) != 11 or any(int(value, 16) & 0x400 for value in flags) or
                re.search(rb"(?m)^(?:/dev/(?:mtd|ubi)|\S+ \S+ (?:ubifs|jffs2|squashfs) )", output) or
                not re.search(rb"(?m)^" + digest + rb"\s+/bin/watchdog-proof\r?$", output)):
            raise RuntimeError("Mainline RAM identity or NAND isolation was not established")
        stock.shell(console, "/bin/watchdog-proof --calibrate && printf . >&9", timeout=33)
        reference.profile.stage6b.check_watchdog(console)
    finally:
        try:
            stock.nand_audit(console)
        finally:
            stock.reboot(console)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=int, required=True)
    parser.add_argument("--mib", type=int, default=16)
    parser.add_argument("--preflight", action="store_true")
    calibration = parser.add_mutually_exclusive_group()
    calibration.add_argument("--calibration", action="store_true", help="measure only the stock watchdog countdown")
    calibration.add_argument("--mainline-calibration", action="store_true",
                             help="measure the accepted mainline watchdog without running the flow test")
    args = parser.parse_args()
    tag = f"{'mainline' if args.mainline_calibration else 'stock'}-{args.run}"
    logfile = OUT / f"{tag}-board.log"
    if min(args.run, args.mib) < 1 or logfile.exists():
        parser.error("use a positive unused run number")
    image = STOCK.with_name("stock-watchdog-calibration") if args.calibration else STOCK
    if args.mainline_calibration:
        image = STOCK.with_name("mainline-watchdog-calibration")
    stock.verify_manifest(image, "SHA256SUMS")
    stock.verify_manifest(AUDIT, "SHA256SUMS")
    expected_dtb = TFTP / "stage6_hw_offload/stock510-lan/stock510-isolated.dtb"
    if args.mainline_calibration:
        for name in previous.MAIN_FILES[:2]:
            if (image / name).read_bytes() != (AUDIT / name).read_bytes():
                raise RuntimeError("The mainline kernel or DTB differs from the accepted Stage 1 image")
    elif (image / expected_dtb.name).read_bytes() != expected_dtb.read_bytes():
        raise RuntimeError("The original NAND-isolated DTB changed")
    preflight = args.preflight or args.calibration or args.mainline_calibration
    password = None if preflight else getpass("Linux fixture SSH password: ")
    try:
        with stock.ram_session(TFTP, logfile) as console, patch.object(previous, "TFTP", TFTP):
            previous.return_to_bootloader(console)
            console.transfer = lambda address, path: previous.transfer(console, address, path)
            if args.mainline_calibration:
                mainline_calibration(console, image)
                return
            stock.boot(console, image, previous.STOCK_FILES, stock.STOCK_INITIAL, stock=True)
            try:
                stock_preflight(console, image, args.calibration)
                if not preflight:
                    trial(console, args.run, password, args.mib)
            finally:
                stock.stop_stock(console)
                reference.audit_nand(console, AUDIT, False)
    finally:
        with stock.ram_session(TFTP, OUT / f"{tag}-uboot-confirmed.log") as console:
            console.send(b"\x03", "Independently verify the U-Boot prompt")
            console.wait_for(stock.UBOOT, 5, stop_autoboot=True)


if __name__ == "__main__":
    main()
