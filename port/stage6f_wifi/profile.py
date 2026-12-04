"""Measure Wi-Fi TCP in RAM and preserve evidence in the Stage 6f directory."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import re
import subprocess
from types import SimpleNamespace
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "analysis/stage6f_wifi"
TFTP = ROOT / "tftp"
STAGE6E = TFTP / "stage6e_wifi"
spec = spec_from_file_location("stage6e_capture", ROOT / "port/stage6e_wifi/capture.py")
stage6e = module_from_spec(spec)
spec.loader.exec_module(stage6e)
previous, stock = stage6e.previous, stage6e.stock
stage6b, bench = stage6e.stage6b, stage6e.bench

DATA = "/tmp/stage6f-data"
MARKER = "/tmp/stage6f-done"
TRACE = "/sys/kernel/tracing"
PROC_STATS = "grep '^cpu[01] ' /proc/stat; cat /proc/interrupts"


def measure(console, read, tag, mib, native, snapshot_active=False, direction_choice="both"):
    previous.wait_for_lease(console, read)
    status = subprocess.check_output(("netsh", "wlan", "show", "interfaces"), timeout=8)
    if b"AX211" not in status:
        raise RuntimeError("AX211 is required for this run")
    raw = OUT / f"{tag}.txt"
    raw.write_bytes(status)

    def save(label, output):
        with raw.open("ab") as report:
            report.write(f"\n[{label}]\n".encode() + output + b"\n")

    flow = f"; cat {stage6b.FLOW}" if native else ""
    snapshot = PROC_STATS + flow
    save("association", read(console, "iw dev wlan0 info" + ("; iw dev wlan0 station dump" if native else "")))
    save("memory before", read(console, "free; cat /proc/slabinfo"))
    before = read(console, snapshot)
    save("idle before", before)
    size = mib * 1024 * 1024
    deadline = 320 if "-2g" in tag else 175
    directions = ("host-to-board", "board-to-host") if direction_choice == "both" else (direction_choice,)
    for direction in directions:
        if direction == "board-to-host":
            read(console, f"dd if=/dev/urandom of={DATA} bs=1M count={mib}")
        save(f"{direction} start", read(console, snapshot))
        command = f"nc -l -p {stage6b.PORT} {'>' if direction == 'host-to-board' else '<'}{DATA}"
        read(console, f": >{MARKER}; (timeout {deadline + 5} {command}; echo $? >{MARKER}) "
                      "</dev/null >/dev/null 2>/tmp/stage6f-nc.log & true")
        with ThreadPoolExecutor(max_workers=1) as worker:
            run = worker.submit(stage6b.transfer, direction, size, deadline)
            if snapshot_active and direction == "board-to-host":
                if native:
                    save("active MAC", read(console, f"sleep 1; echo dump-tx >{bench.BRINGUP}; "
                                                     "dmesg | grep -Ei 'Native TX MAC queue|BA window|HE peer|ADDBA' || true"))
                else:
                    save("active MAC", read(console, "sleep 1; /bin/tx-peek 0x2606409c 0x18 >/tmp/6f-queues; "
                         "cat /tmp/6f-queues; while read reg ptr; do case $ptr in 230[0-9a]????) "
                         "/bin/tx-peek 0x$ptr 0xd4 ;; esac; done </tmp/6f-queues; "
                         "/bin/tx-peek 0x26064528 8; /bin/tx-peek 0x2720b360 0x20; "
                         "/bin/tx-peek 0x26044060 0x24; /bin/tx-peek 0x2306206c 0x18"))
            while not run.done():
                sample = read(console, "sleep 1; " + snapshot)
                save(f"{direction} sample", sample)
            count, digest, elapsed = run.result()
        save(f"{direction} end", read(console, snapshot))
        digest_out = read(console, f"for i in 1 2 3 4 5; do test -s {MARKER} && break; sleep 1; done; "
                                   f"cat {MARKER}; set -- $(ls -ln {DATA}); echo \"$5\"; "
                                   f"sha256sum {DATA}; cat /tmp/stage6f-nc.log")
        save(f"{direction} board result", digest_out)
        if not re.search(rb"(?m)^0\r?$", digest_out):
            raise RuntimeError(f"Board TCP job did not exit cleanly for {direction}")
        if (count != size or not re.search(rb"(?m)^\s*" + str(size).encode() + rb"\r?$", digest_out) or
                not re.search(rb"(?m)^" + digest.encode() + rb"\s", digest_out)):
            raise RuntimeError(f"Board byte count or SHA-256 differed for {direction}")
        result = (f"{direction} {count} bytes SHA-256 {digest} {elapsed:.3f} s "
                  f"{count * 8 / elapsed / 1e6:.3f} Mb/s")
        console.note(result)
        save("TCP result", result.encode())
        save("link after TCP", subprocess.check_output(("netsh", "wlan", "show", "interfaces"), timeout=8))

    after = read(console, f": >{DATA}; sleep 2; " + snapshot)
    save("idle after", after)
    save("memory after", read(console, "free; cat /proc/slabinfo"))
    save("AP events", read(console, "grep -Ei 'ADDBA|DELBA|AP-STA-(DIS)?CONNECTED' /tmp/hostapd.log || true"))
    if native:
        read(console, f"echo dump-tx >{bench.BRINGUP}")
        save("firmware and MAC", read(console, "dmesg | grep -Ei 'ADDBA|DELBA|WCPU HE peer|TX WCPU TID|BA first|Native TX MAC queue|ampdu|exception|timeout' || true"))
        _, posted_before, _, _, _, _, timeout_before = stage6b.native_counters(before)
        pending, posted, reclaimed, _, queued, inflight, timeouts = stage6b.native_counters(after)
        if posted <= posted_before or posted != reclaimed or pending or queued or inflight or timeouts != timeout_before:
            raise RuntimeError("Native TX failed DMA or queue drain verification")
    return True


def mainline_run(console, directory, options, tag, hashes):
    boot = stock.boot(console, options, directory, previous.MAIN_FILES, rb"(?m)^" + stock.SHELL)
    try:
        stock.watchdog_open(console)
        stage6b.check_watchdog(console)
        read = previous.main_read
        read(console, "cat /sys/class/watchdog/watchdog0/identity /sys/class/watchdog/watchdog0/state "
                      "/sys/class/watchdog/watchdog0/timeout; dmesg -n 1")
        locks = read(console, "cat /proc/mounts; for i in 0 1 2 3 4 5 6 7 8 9 10; do "
                               "cat /sys/class/mtd/mtd$i/flags || break; done")
        flags = re.findall(rb"(?m)^0x([0-9a-fA-F]+)\r?$", locks)
        if (len(flags) != 11 or any(int(value, 16) & 0x400 for value in flags) or
                re.search(rb"(?m)^(?:/dev/(?:mtd|ubi)|ubi\d+:)", locks)):
            raise RuntimeError("Mainline RAM run requires eleven read-only partitions and RAM mounts")
        if options.nand_only:
            stock.nand_audit(console, hashes)
            stage6b.check_watchdog(console)
            return
        regression = SimpleNamespace(mode="regression", host_ip=options.host_ip, board_ip=options.board_ip)
        if options.regression_only:
            previous.audit_and_regress(console, boot, hashes, regression)
            return
        for operation in ("start", "calibrate", "host-ready", "version", "register"):
            read(console, f"echo {operation} >{bench.BRINGUP}")
        for operation in options.diagnostic:
            read(console, f"echo {operation} >{bench.BRINGUP}")
        if options.split_irq:
            rx = b"mac-rx-1" if options.band == "5g" else b"mac-rx-0"
            interrupts = read(console, "cat /proc/interrupts")
            match = re.search(rb"(?m)^ *(\d+):[^\r\n]* " + rx + rb"\r?$", interrupts)
            if not match:
                raise RuntimeError("MAC RX IRQ is missing from /proc/interrupts")
            path = f"/proc/irq/{int(match[1])}"
            read(console, f"echo 2 >{path}/smp_affinity && cat {path}/smp_affinity_list")
        options.native_tx = options.buttons = options.open = options.ap_only = False
        options.init_tx_schedule = options.dump_tx = options.skip_scan = False
        options.he = options.test_data = True
        options.reference_hostapd = None
        options.width = 80 if options.band == "5g" else 20
        with patch.object(bench, "test_wireless_data", side_effect=lambda tty, *_: measure(
                tty, read, tag, options.mib, True, options.snapshots, options.direction)):
            if not stage6b.test_ap(console, options):
                raise RuntimeError("Mainline AP association or TCP measurement failed")
        if options.regression:
            previous.audit_and_regress(console, boot, hashes, regression)
    finally:
        previous.return_to_bootloader(console)


def stock_trace(console, read):
    target = "wifi_plat:ete_s_tx_queue_handle+0x1d0"
    header = "kind=+0(%r6):u8 vap=+3(%r6):u8 len=+4(%r6):u16 id=+6(%r6):u16"
    read(console, f"mount -t tracefs tracefs {TRACE} && echo global >{TRACE}/trace_clock && "
                  f"echo 512 >{TRACE}/buffer_size_kb && echo 0 >{TRACE}/tracing_on")
    for name, start, end, filter_expr in (
            ("station1", 24, 124, "id == 3 && len == 228 && wid == 2005"),
            ("user", 24, 36, "id == 3 && ((wid == 2007 && len == 52) || (wid == 2001 && len == 44) || (wid == 524 && len == 36))"),
            ("station2", 124, 224, "id == 3 && wid == 2005"),
            ("ba_sync", 12, 36, "kind == 0 && (id == 15 || id == 32) && len >= 36"),
            ("tid_agg", 12, 20, "kind == 0 && id == 16 && len >= 20"),
            ("peer_start", 12, 28, "kind == 0 && (id == 9 || id == 12) && len == 276"),
            ("peer_tail", 208, 252, "kind == 0 && (id == 9 || id == 12) && len == 276"),
            ("action", 12, 124, "id == 8 && len >= 124 && fc == 208 && cat == 3"),
    ):
        words = " ".join(f"w{off}=+{off}(%r6):x32" for off in range(start, end, 4))
        fields = "fc=+60(%r6):u8 cat=+84(%r6):u8" if name == "action" else "wid=+20(%r6):u16"
        read(console, f"echo 'p:stage6f/{name} {target} {header} {fields} {words}' >>{TRACE}/kprobe_events && "
                      f"echo '{filter_expr}' >{TRACE}/events/stage6f/{name}/filter")
    for name in ("hmac_mgmt_tx_addba_req", "hmac_mgmt_rx_addba_req", "hmac_mgmt_rx_addba_rsp",
                 "hmac_mgmt_rx_delba", "hmac_ba_rx_add", "hmac_ba_tx_add"):
        read(console, f"echo 'p:stage6f/{name} wifi_host:{name}' >>{TRACE}/kprobe_events")
    read(console, f"echo 1 >{TRACE}/events/stage6f/enable && echo 1 >{TRACE}/tracing_on")


def stock_run(console, directory, options, tag):
    stock.boot(console, options, directory, previous.STOCK_FILES, stock.STOCK_INITIAL, stock=True)
    try:
        stock.stock_checks(console)
        stock.stock_shell(console, "/bin/stock-wifi base", timeout=17)
        stock.stock_shell(console, "test -c /dev/watchdog && exec 9>/dev/watchdog && printf . >&9")
        stock.stock_shell(console, "printf . >&9 && /bin/stock-wifi transport", timeout=29)
        read = previous.stock_read
        stock.stock_shell(console, "printf . >&9 && /bin/stock-wifi host cpu", timeout=32)
        read(console, 'test "$(cat /sys/module/wifi_host/parameters/g_close_np_flag)" = 1 && dmesg -n 1')
        if options.trace_stock:
            stock_trace(console, read)
        original_shell = stock.stock_shell
        associate = stock.stock_windows_session

        def stock_5g(tty, command, *args, **kwargs):
            command = command.replace("create wlan0 ap 2g", "create wlan0 ap 5g")
            command = command.replace("'hw_mode=g' 'channel=6'", "'hw_mode=a' 'channel=149' "
                                      "'country_code=CN' 'ieee80211d=1' 'ieee80211ac=1' "
                                      "'ht_capab=[HT40+]' 'vht_oper_chwidth=1' "
                                      "'vht_oper_centr_freq_seg0_idx=155' "
                                      "'he_oper_chwidth=1' 'he_oper_centr_freq_seg0_idx=155'")
            command = command.replace(" hostapd -d /tmp/hostapd.conf", " /bin/hostapd-stock -d /tmp/hostapd.conf")
            return original_shell(tty, command, *args, **kwargs)

        def collect(tty):
            try:
                return measure(tty, read, tag, options.mib, False, options.snapshots)
            finally:
                if options.trace_stock:
                    read(tty, f"/bin/busybox-stage6e mkdir -p {stage6e.REMOTE}; echo 0 >{TRACE}/tracing_on && "
                              f"cat {TRACE}/trace >{stage6e.REMOTE}/ipc.txt && "
                              f"cat {TRACE}/per_cpu/cpu*/stats >{stage6e.REMOTE}/trace-stats.txt")
                    for name in ("ipc.txt", "trace-stats.txt"):
                        (OUT / f"{tag}-{name}").write_bytes(stage6e.retrieve(tty, read, name, False))

        with patch.object(stock, "stock_shell", stock_5g), patch.object(
                stock, "stock_windows_session", side_effect=lambda tty, ssid, bssid, key, _:
                associate(tty, ssid, bssid, key, collect)):
            stock.stock_ap(console, True, False, False, OUT)
    finally:
        stock.stop_stock(console)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    previous.add_connection_arguments(parser)
    parser.add_argument("mode", choices=("baseline", "stock", "candidate"))
    parser.add_argument("--directory", type=Path)
    parser.add_argument("--backup", type=Path, default=ROOT / "backup",
                        help="directory containing the local NAND SHA256SUMS.txt")
    parser.add_argument("--band", choices=("2g", "5g"), default="5g")
    parser.add_argument("--mib", type=int, choices=range(1, 101), default=50, metavar="1..100")
    parser.add_argument("--trace-stock", action="store_true")
    checks = parser.add_mutually_exclusive_group()
    checks.add_argument("--regression", action="store_true")
    checks.add_argument("--regression-only", action="store_true")
    checks.add_argument("--nand-only", action="store_true")
    parser.add_argument("--snapshots", action="store_true")
    parser.add_argument("--split-irq", action="store_true")
    parser.add_argument("--direction", choices=("both", "host-to-board", "board-to-host"), default="both")
    parser.add_argument("--diagnostic", action="append", default=[],
                        choices=("generic-tx-notify", "rx-ba-only", "fixed-ampdu-count"))
    parser.add_argument("--label", help="append a lowercase alphanumeric label with optional hyphens")
    args = parser.parse_args()
    if args.host_ip == args.board_ip:
        parser.error("--host-ip and --board-ip must be distinct")
    if args.label and not re.fullmatch(r"[a-z0-9-]+", args.label):
        parser.error("--label must contain only lowercase letters, digits, or hyphens")
    if args.mode == "candidate" and args.directory is None:
        parser.error("candidate requires --directory")
    if args.mode == "stock" and (args.band != "5g" or args.directory or args.regression or args.regression_only
                                or args.nand_only or args.direction != "both" or args.diagnostic or args.split_irq):
        parser.error("stock is the 5 GHz RAM reference")
    if args.trace_stock and args.mode != "stock":
        parser.error("--trace-stock requires stock mode")
    directory = (args.directory or (STAGE6E / ("stock" if args.mode == "stock" else "release"))).resolve()
    if not directory.is_relative_to(TFTP):
        parser.error(f"image directory must be inside {TFTP}")
    required = previous.STOCK_FILES if args.mode == "stock" else previous.MAIN_FILES
    if not set(required).issubset(stock.verify_manifest(directory, "SHA256SUMS")):
        parser.error(f"Incomplete image manifest in {directory}")
    hashes = {}
    if args.regression or args.regression_only or args.nand_only:
        manifest = args.backup / "SHA256SUMS.txt"
        hashes = {name: digest for digest, name in (line.split() for line in manifest.read_text().splitlines())}
        if any(not re.fullmatch(r"[0-9a-f]{64}", hashes.get(name + ".bin", ""))
               for name, _, _ in stock.PARTITIONS):
            parser.error(f"Missing or invalid partition SHA-256 in {manifest}")
    stage = directory.name if args.mode == "candidate" else args.mode
    tag = f"{stage}-{args.band}" + ("-trace" if args.trace_stock else "")
    if args.label:
        tag += f"-{args.label}"
    OUT.mkdir(parents=True, exist_ok=True)
    with stock.ram_session(TFTP, OUT / "board.log", args.serial_port, args.host_ip) as console:
        previous.return_to_bootloader(console)
        console.transfer = lambda address, image: previous.transfer(console, address, image)
        if args.mode == "stock":
            stock_run(console, directory, args, tag)
        else:
            mainline_run(console, directory, args, tag, hashes)


if __name__ == "__main__":
    main()
