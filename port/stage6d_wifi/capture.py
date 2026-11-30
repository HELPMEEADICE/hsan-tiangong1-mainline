"""Compare RAM-only stock WOE/CPU TX with mainline on the HBMB bench."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import re
import socket
import subprocess
import sys
from unittest.mock import patch
from zlib import crc32


ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "analysis/stage6d_wifi"
TFTP = ROOT / "tftp"
STAGE = TFTP / "stage6d_wifi"
STOCK = STAGE / "stock"
MAIN_FILES = ("uImage-hbmb-stage6b-wifi", "hsan-tiangong1-hbmb-stage6b-wifi.dtb",
              "uInitrd-hbmb-stage6b-wifi")
STOCK_FILES = ("stock510.uImage", "stock510-isolated.dtb", "stock510.uInitrd")
NATIVE_MODES = ("mainline", "coherent", "coherent-offset")
GLOBAL_CONTROL = ((0x2605333c, 0x800, 0x800), (0x26053340, 0x80, 0))


def load(name, path):
    spec = spec_from_file_location(name, path)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "port/stage6c_wifi"))
from ram_boot import add_connection_arguments
import tx_snapshot as tx


stock = load("stage6c_stock", ROOT / "port/stage6c_wifi/stock-probe.py")
stage6b = load("stage6b_bench", ROOT / "port/stage6b_wifi/bench.py")
bench = stage6b.baseline
shell = stock.shell

BANKS = (
    (0x26040000, "WCPU and subsystem"),
    (0x26043000, "MAC common"),
    (0x26044000, "MAC LUT"),
    (0x26045000, "MAC PPU"),
    (0x26046000, "MAC crypto"),
    (0x26053000, "Band 0 global"),
    (0x26054000, "Band 0 control"),
    (0x26055000, "Band 0 TPU"),
    (0x26056000, "Band 0 RPU"),
    (0x26057000, "Band 0 timing"),
    (0x26063000, "Band 1 global"),
    (0x26064000, "Band 1 control"),
    (0x26065000, "Band 1 TPU"),
    (0x26066000, "Band 1 RPU"),
    (0x26067000, "Band 1 timing"),
)
BRIDGE = ((0x10100800, 4), (0x10100c50, 4), (0x10113600, 4),
          (0x2600a300, 0x20), (0x24010924, 0x30))


def transfer(console, address, image):
    data = image.read_bytes()
    name = image.relative_to(TFTP).as_posix()
    output = console.uboot(f"tftpboot 0x{address:08x} {name}", 35)
    if not re.search(rb"Bytes transferred = " + str(len(data)).encode() + rb"\b", output):
        raise RuntimeError(f"TFTP length mismatch for {name}")
    output = console.uboot(f"crc32 0x{address:08x} 0x{len(data):x}")
    if not re.search(rb"==> " + f"{crc32(data):08x}".encode() + rb"\b", output, re.I):
        raise RuntimeError(f"RAM CRC32 mismatch for {name}")


def stock_read(console, command):
    return stock.stock_shell(console, "printf . >&9 && " + command, 16)


def main_read(console, command):
    stage6b.check_watchdog(console)
    return shell(console, command, 16)


def check_reader(console, read, reader):
    digest = sha256(reader.read_bytes()).hexdigest().encode()
    output = read(console, "sha256sum /bin/tx-peek")
    if not re.search(rb"(?m)^" + digest + rb"\s+/bin/tx-peek\r?$", output):
        raise RuntimeError("Board TX reader does not match the archived RAM artifact")


def return_to_bootloader(console):
    console.send(b"\x03\r", "Cancel the pending console line and check the prompt")
    continuation = rb"(?m:^)> "
    prompt = stock.UBOOT + rb"|(?m:^)" + stock.SHELL + b"|" + continuation
    try:
        output = console.wait_for(prompt, 5, stop_autoboot=True)
    except TimeoutError:
        return console.wait_for(stock.UBOOT, 46, stop_autoboot=True)
    if re.search(continuation + rb"$", output):
        # The initramfs shell can lack a foreground process group. Close the
        # interrupted, locally generated command before asking it to reboot.
        for quote in (b'"', b"'"):
            console.send(quote + b"\r", "Finish a truncated serial command")
            output = console.wait_for(prompt, 5, stop_autoboot=True)
            if not re.search(continuation + rb"$", output):
                break
    if re.search(continuation + rb"$", output):
        raise RuntimeError("Serial shell still expects a continuation")
    if stock.UBOOT not in output:
        return stock.reboot(console)


def pointer_snapshot(report, console, read, phase):
    report.write(f"\n=== {phase} ===\n")
    common = tx.read_words(report, console, read, "MAC common ring configuration", 0x26043070, 0x10)
    tx.read_words(report, console, read, "MAC common interrupt state", 0x26043218, 8)
    tx.read_words(report, console, read, "MAC LUT ring controls", 0x26044048, 0x3c)
    tx.read_words(report, console, read, "MAC BA producer", 0x26044500, 4)
    table = common[0x26043074] | common[0x26043078] << 32
    ranges = (("requested ACP cell", 0x2720d360), ("stock CPU cell", 0x2720b360))
    if table != 0x2720b360 and table in tx.FERMION_DDR:
        ranges += (("active WOE peer 0 cell", table),)
    cells = {}
    for label, address in ranges:
        words = tx.read_words(report, console, read, label, address, 32)
        control, pointers, meta, _, consumer, *_ = words.values()
        order = (meta >> 16) & 15
        producer = meta & 0xffff
        report.write(f"producer={producer:04x} consumer0={consumer & 0xffff:04x} "
                     f"consumer_word={consumer:08x} order={order}\n")
        cells[address] = (producer, consumer & 0xffff, order)
        if not producer or not 1 <= order <= 14 or control & 3 or pointers & 3:
            continue
        for prior in (1, 2, 3):
            index = (producer - prior) & ((1 << order) - 1)
            slot_ctl, slot_ptr = control + index * 4, pointers + index * 4
            if not all(address in tx.DDR or address in tx.WIFI_DDR
                       for address in (slot_ctl, slot_ptr)):
                continue
            tx.read_words(report, console, read, f"TX control slot {index}", slot_ctl, 4)
            tx.read_words(report, console, read, f"TX payload address slot {index}", slot_ptr, 4)
    report.flush()
    return cells


def register_dump(stem, console, read):
    with (OUT / f"{stem}-registers.txt").open("w", encoding="ascii") as report:
        for address, name in BANKS:
            tx.read_words(report, console, read, name, address, 0x1000)
        for address, size in BRIDGE:
            tx.read_words(report, console, read, "Wi-Fi bridge", address, size)


def wait_for_lease(console, read):
    for _ in range(17):
        with socket.socket() as peer:
            try:
                peer.bind((stage6b.CLIENT, 0))
                return
            except OSError:
                read(console, "sleep 1")
    read(console, "cat /tmp/wlan-dhcp.log; ip link show dev wlan0")
    raise RuntimeError("AX211 has no isolated WLAN IPv4 binding")


def send_ping(console, read, count):
    result = read(console, f"ping -I wlan0 -s 256 -c {count} -W 1 {stage6b.CLIENT} || true")
    if not re.search(rb"(?m)^" + str(count).encode() + rb" packets transmitted", result):
        raise RuntimeError("Board ping did not emit its requested number of unicast requests")


def stock_tcp(console, read, size):
    ap = stage6b.AP
    port = stage6b.PORT + (size == 1024)
    read(console, f"dd if=/dev/zero of=/tmp/stock-tx.bin bs=1024 count={size // 1024} && "
         f"(timeout 35 bench-tcp {ap} {port} /tmp/stock-tx.bin 5 </dev/null >/tmp/bench-tcp.log 2>&1 &)")

    def receive():
        with socket.create_connection((ap, port), 12, (stage6b.CLIENT, 0)) as peer:
            peer.settimeout(12)
            total = 0
            while data := peer.recv(65536):
                total += len(data)
            return total

    with ThreadPoolExecutor(max_workers=1) as worker:
        result = worker.submit(receive)
        while not result.done():
            read(console, "sleep 2")
        return result.result()


def stock_run(console, options):
    mode = options.mode
    stock.boot(console, options, STOCK, STOCK_FILES, stock.STOCK_INITIAL, stock=True)
    try:
        stock.stock_checks(console)
        stock.stock_shell(console, "/bin/stock-wifi base", timeout=17)
        stock.stock_shell(console, "test -c /dev/watchdog && exec 9>/dev/watchdog && printf . >&9")
        stock.stock_shell(console, f"printf . >&9 && /bin/stock-wifi wifi {mode}", timeout=32)
        expected = 1 if mode == "cpu" else 0
        stock_read(console, "cat /sys/module/wifi_host/parameters/g_close_np_flag; "
                   f'test "$(cat /sys/module/wifi_host/parameters/g_close_np_flag)" = {expected} && dmesg -n 1')
        check_reader(console, stock_read, STOCK / "tx-peek")
        stem = f"stock-{mode}"
        with (OUT / f"{stem}-pointers.txt").open("w", encoding="ascii") as report:
            pointer_snapshot(report, console, stock_read, "initialized before AP")

            def collect(tty):
                wait_for_lease(tty, stock_read)
                pointer_snapshot(report, tty, stock_read, "associated before directed traffic")
                short = stock_tcp(tty, stock_read, 1024)
                report.write(f"AX211 short TCP bytes={short}\n")
                pointer_snapshot(report, tty, stock_read, "after short 1 KiB TCP transfer")
                if short != 1024:
                    raise RuntimeError("Stock short TCP transfer count mismatch")
                count = stock_tcp(tty, stock_read, 4 * 1024 * 1024)
                report.write(f"AX211 TCP bytes={count}\n")
                pointer_snapshot(report, tty, stock_read, "after 4 MiB TCP drain")
                if count != 4 * 1024 * 1024:
                    raise RuntimeError("Stock AX211 TCP transfer count mismatch")
                if not options.pointers_only:
                    register_dump(stem, tty, stock_read)
                    register_dump(f"{stem}-repeat", tty, stock_read)

            associate = stock.stock_windows_session
            with patch.object(stock, "stock_windows_session",
                              side_effect=lambda tty, ssid, bssid, key, _:
                              associate(tty, ssid, bssid, key, collect)):
                stock.stock_ap(console, mode == "cpu", False, False, OUT)
    finally:
        stock.stop_stock(console)


def align_global_control(report, console):
    helper = STAGE / "mainline-stock-global/mac-global-probe"
    expected = sha256(helper.read_bytes()).hexdigest().encode()
    installed = main_read(console, "sha256sum /bin/mac-global-probe")
    if not re.search(rb"(?m)^" + expected + rb"\s+/bin/mac-global-probe\r?$", installed):
        raise RuntimeError("MAC Global helper does not match the archived RAM artifact")
    output = main_read(console, "/bin/mac-global-probe")
    report.write("\n[MAC Global masked writes and readback]\n")
    report.write(output.decode("ascii", "replace"))
    for address, mask, value in GLOBAL_CONTROL:
        words = tx.read_words(report, console, main_read, "MAC Global after masked write", address, 4)
        if words[address] & mask != value:
            raise RuntimeError(f"Stock control bit did not read back at {address:#x}")


def mainline_capture(console, directory, args):
    args.native_tx = True
    args.band, args.width = "2g", 20
    args.he = args.test_data = True
    args.buttons = args.open = args.ap_only = args.dump_tx = args.init_tx_schedule = False
    args.reference_hostapd = None
    for name in ("start", "calibrate", "host-ready", "version", "register"):
        stage6b.check_watchdog(console)
        shell(console, f"echo {name} >{bench.BRINGUP}", timeout=19)
    check_reader(console, main_read, args.reader)
    stem = directory.name
    with (OUT / f"{stem}-pointers.txt").open("w", encoding="ascii") as report:
        pointer_snapshot(report, console, main_read, "initialized before AP")

        def collect(tty, status, options):
            if b"AX211" not in status:
                raise RuntimeError("Expected Intel AX211")
            wait_for_lease(tty, main_read)
            if options.stock_global_control:
                align_global_control(report, tty)
            pointer_snapshot(report, tty, main_read, "associated before directed traffic")
            with subprocess.Popen(("ping", "-4", "-n", "5", "-w", "500", stage6b.AP),
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                  creationflags=subprocess.CREATE_NO_WINDOW) as traffic:
                send_ping(tty, main_read, 3)
                tty.record(traffic.communicate(timeout=8)[0])
            pointer_snapshot(report, tty, main_read, "after three directed ICMP requests")
            send_ping(tty, main_read, 12)
            stage6b.check_watchdog(tty)
            stage6b.take_snapshot(tty, "Stage 6d native short test")
            report.write(main_read(tty, f"cat {stage6b.FLOW}").decode("ascii", "replace"))
            pointer_snapshot(report, tty, main_read, "after sustained native requests")
            flow = main_read(tty, f"cat {stage6b.FLOW}")
            if options.stock_global_control:
                for address, _, _ in GLOBAL_CONTROL:
                    tx.read_words(report, tty, main_read, "MAC Global after native requests", address, 4)
            stage6b.check_watchdog(tty)
            shell(tty, f"echo pause-native-tx >{bench.BRINGUP}")
            report.write(main_read(tty, "dmesg | grep -E 'Native TX coherent|Native TX MSDU publish|Native TX BA sample' || true")
                         .decode("ascii", "replace"))
            if stem == "mainline":
                register_dump(stem, tty, main_read)
                register_dump(f"{stem}-repeat", tty, main_read)
            tty.note(f"Native short test counters {flow.splitlines()[-1].decode('ascii', 'replace')}")
            return True

        with patch.object(bench, "test_wireless_data", side_effect=collect):
            if not stage6b.test_ap(console, args):
                raise RuntimeError("Mainline AP or AX211 short test failed")


def audit_and_regress(console, boot, hashes, options):
    stock.nand_audit(console, hashes)
    if options.mode != "regression":
        return
    for reserve in (b"firmware@80000000", b"flash-info@80200000", b"wifi@8e000000",
                    b"switch-queues@90000000", b"flow-table@99000000", b"fermion@99800000",
                    b"npu@99c00000"):
        if reserve not in boot:
            raise RuntimeError(f"Missing reserved-memory boot evidence for {reserve.decode()}")
    phy = main_read(console, "dmesg | grep -E 'PIE port (10|11), MDIO0 PHY (3|4) id 20669a22'")
    options.physical_regression = False
    options.enva_sha256 = hashes["enva.bin"]
    bench.test_stage5_regression(console, boot, phy, options)
    main_read(console, "free -m; cat /proc/interrupts; grep -E '^skbuff_' /proc/slabinfo")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    add_connection_arguments(parser)
    parser.add_argument("mode", choices=("cpu", "woe", *NATIVE_MODES, "audit", "regression"))
    parser.add_argument("--backup", type=Path, default=ROOT / "backup",
                        help="directory containing the local NAND SHA256SUMS.txt")
    parser.add_argument("--reader", type=Path, default=STOCK / "tx-peek",
                        help="local ARM tx-peek binary used to verify the mainline RAM copy")
    parser.add_argument("--pointers-only", action="store_true")
    parser.add_argument("--stock-global-control", action="store_true")
    options = parser.parse_args()
    mode = options.mode
    if options.host_ip == options.board_ip:
        parser.error("--host-ip and --board-ip must be distinct")
    if options.stock_global_control and mode != "mainline":
        parser.error("--stock-global-control requires mainline")
    if options.pointers_only and mode not in ("cpu", "woe"):
        parser.error("--pointers-only requires cpu or woe")
    directory = STAGE / (mode if mode in NATIVE_MODES else "baseline")
    if options.stock_global_control:
        directory = STAGE / "mainline-stock-global"
    required = set(MAIN_FILES)
    if options.stock_global_control:
        required.add("mac-global-probe")
    if not required.issubset(stock.verify_manifest(directory, "SHA256SUMS")):
        parser.error(f"Incomplete artifact manifest in {directory}")
    if mode in ("cpu", "woe"):
        if not set(STOCK_FILES + ("tx-peek",)).issubset(stock.verify_manifest(STOCK, "SHA256SUMS")):
            parser.error(f"Incomplete stock artifact manifest in {STOCK}")
    if mode in NATIVE_MODES and not options.reader.is_file():
        parser.error(f"Missing local tx-peek reference at {options.reader}")
    hashes = {}
    if mode not in NATIVE_MODES:
        manifest = options.backup / "SHA256SUMS.txt"
        hashes = {name: digest for digest, name in (line.split() for line in manifest.read_text().splitlines())}
        if any(not re.fullmatch(r"[0-9a-f]{64}", hashes.get(name + ".bin", ""))
               for name, _, _ in stock.PARTITIONS):
            parser.error(f"Missing or invalid partition SHA-256 in {manifest}")

    OUT.mkdir(parents=True, exist_ok=True)
    with stock.ram_session(TFTP, OUT / "board.log", options.serial_port, options.host_ip) as console:
        return_to_bootloader(console)
        console.transfer = lambda address, image: transfer(console, address, image)
        error = None
        if mode in ("cpu", "woe"):
            try:
                stock_run(console, options)
            except Exception as failure:
                console.note(f"Stock capture failed: {failure}")
                error = failure
                console.send(b"\x03\r", "Recover Stage 6d U-Boot prompt")
                console.wait_for(stock.UBOOT, 48, stop_autoboot=True)
        boot = stock.boot(console, options, directory, MAIN_FILES, rb"(?m)^" + stock.SHELL)
        try:
            stock.watchdog_open(console)
            stage6b.check_watchdog(console)
            shell(console, "dmesg -n 1")
            if mode in NATIVE_MODES:
                mainline_capture(console, directory, options)
            else:
                audit_and_regress(console, boot, hashes, options)
        finally:
            return_to_bootloader(console)
        if error:
            raise error


if __name__ == "__main__":
    main()
