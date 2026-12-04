"""Run the HBMB Stage 6e RAM-only snapshot and IPC capture."""

import argparse
from base64 import b64decode
from datetime import datetime
import gzip
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import re
import socket
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "analysis/stage6e_wifi"
TFTP = ROOT / "tftp"
STAGE = TFTP / "stage6e_wifi"
BASELINE = TFTP / "stage6d_wifi/baseline"
BOARD_LOG = OUT / "board.log"
REMOTE = "/tmp/stage6e"
IPC = "/bin/stage6e-ipc-trace.sh"
TRACE = "/sys/kernel/tracing"
PART = 8192

spec = spec_from_file_location("stage6d_capture", ROOT / "port/stage6d_wifi/capture.py")
previous = module_from_spec(spec)
spec.loader.exec_module(previous)
stock, stage6b, bench = previous.stock, previous.stage6b, previous.bench


def ethernet_receive(console, read, source, length, options):
    port = 41846
    read(console, f"(timeout 12 nc -l -p {port} <{source} >/dev/null 2>&1 &) ")
    with socket.create_connection((str(options.board_ip), port), 2, (str(options.host_ip), 0)) as peer:
        peer.settimeout(3)
        with peer.makefile("rb") as stream:
            data = stream.read(length)
    if len(data) != length:
        raise OSError(f"Wired transfer truncated for {source}")
    return data


def retrieve(console, read, name, options, *, wired=False):
    """Copy a RAM file over UART and verify SHA-256 against the board."""
    if not re.fullmatch(r"[a-z0-9-]+\.(?:bin|txt)", name):
        raise ValueError(name)
    source = f"{REMOTE}/{name}"
    bb = "/bin/busybox-stage6e"
    measured = read(console, f"sha256sum {source} && {bb} gzip -c {source} >{source}.gz && "
                    f"ls -ln {source}.gz")
    digest = re.search(rb"(?m)^([0-9a-f]{64})\s+" + source.encode() + rb"\r?$", measured)
    size = re.search(rb"(?m)^-\S+\s+\d+\s+\d+\s+\d+\s+(\d+)\s+(?:[^\r\n]* )?" +
                     re.escape(source.encode()) + rb"\.gz\r?$", measured)
    if not digest or not size:
        raise RuntimeError(f"Board did not report hash and transfer size for {name}")
    length = int(size[1])
    compressed = bytearray()
    if wired and length > PART:
        try:
            compressed.extend(ethernet_receive(console, read, f"{source}.gz", length, options))
        except OSError as error:
            console.note(f"Wired transfer unavailable for {name}: {error}; using UART")
    for block in range(0 if compressed else (length + PART - 1) // PART):
        command = (f"printf '%s\\n' HBMB6E_BEGIN; dd if={source}.gz bs={PART} skip={block} count=1 "
                   f"2>/dev/null | {bb} base64; printf '%s\\n' HBMB6E_END")
        with patch.object(console, "record", lambda data: None):
            raw = read(console, command)
        encoded = re.search(rb"(?m)^HBMB6E_BEGIN\r?\n([A-Za-z0-9+/=\r\n]+)^HBMB6E_END\r?$", raw)
        if not encoded:
            raise RuntimeError(f"UART transfer block {block} incomplete for {name}")
        compressed.extend(b64decode(b"".join(encoded[1].splitlines()), validate=True))
    if len(compressed) != length:
        raise RuntimeError(f"UART transfer length mismatch for {name}")
    result = gzip.decompress(compressed)
    if sha256(result).hexdigest().encode() != digest[1]:
        raise RuntimeError(f"UART transfer SHA-256 mismatch for {name}")
    console.note(f"Stage 6e verified RAM transfer {name} {len(result)} bytes SHA-256 {digest[1].decode()}")
    return result


def archive(console, read, mode, ipc_mode, options):
    directory = OUT / f"sram-{mode}.sections"
    directory.mkdir(exist_ok=True)
    read(console, f"{IPC} stop && cat {TRACE}/trace >{REMOTE}/ipc.txt && "
         f"cat {TRACE}/per_cpu/cpu*/stats >{REMOTE}/trace-stats.txt")
    listing = read(console, f"ls -1 {REMOTE}")
    names = [line.decode() for line in listing.splitlines()
             if re.fullmatch(rb"[a-z0-9-]+\.(?:bin|txt)", line)]
    if "wifi-ddr.bin" not in names:
        raise RuntimeError("No complete wireless DDR capture is present in RAM")
    output = read(console, "for dev in eth0 eth1; do ip link set $dev up 2>/dev/null || continue; done; "
                  "sleep 1; for dev in eth0 eth1; do "
                  'if test "$(cat /sys/class/net/$dev/carrier 2>/dev/null)" = 1; then '
                  f"ip addr replace {options.board_ip}/24 dev $dev && echo STAGE6E_WIRED; break; fi; done; true")
    wired = re.search(rb"(?m)^STAGE6E_WIRED\r?$", output) is not None
    for name in sorted(names, key=lambda name: (name == "wifi-ddr.bin", name != "ipc.txt")):
        data = retrieve(console, read, name, options, wired=wired)
        target = directory / name
        if name == "wifi-ddr.bin":
            if len(data) != 0x400000:
                raise RuntimeError(f"Truncated 4 MiB wireless DDR capture in {mode}")
            target = OUT / f"sram-{mode}.bin"
        elif name == "ipc.txt":
            target = OUT / f"ipc-{ipc_mode}.txt"
        target.write_bytes(data)


def trace_marker(console, read, phase):
    read(console, f"printf '%s\\n' {phase} >{TRACE}/trace_marker")


def verify_helpers(console, read):
    installed = read(console, "sha256sum /bin/wcpu-mem /bin/busybox-stage6e "
                     "/bin/stage6e-snapshot.sh /bin/stage6e-ipc-trace.sh")
    local = (STAGE / "wcpu-mem", STAGE / "wcpu-transfer",
             Path(__file__).with_name("snapshot.sh"), Path(__file__).with_name("ipc-trace.sh"))
    for path in local:
        data = path.read_bytes()
        if path.suffix == ".sh":
            data = data.replace(b"\r\n", b"\n")
        if sha256(data).hexdigest().encode() not in installed:
            raise RuntimeError(f"RAM helper SHA-256 mismatch for {path.name}")


def segmented_stock_tcp(console, read):
    port = stage6b.PORT + 2
    read(console, f"( (dd if=/dev/zero bs=512 count=1; sleep 2; dd if=/dev/zero bs=512 count=1) "
         f"2>/dev/null | timeout 25 nc -l -p {port} >/tmp/stage6e-short-rx & )")

    def receive():
        with socket.create_connection((stage6b.AP, port), 8, (stage6b.CLIENT, 0)) as peer:
            peer.settimeout(8)
            total = 0
            while total < 1024 and (data := peer.recv(1024 - total)):
                total += len(data)
            peer.shutdown(socket.SHUT_WR)
            if peer.recv(1):
                raise RuntimeError("Stock short test exceeded 1024 TCP bytes")
            return total

    with ThreadPoolExecutor(max_workers=1) as worker:
        result = worker.submit(receive)
        while not result.done():
            read(console, "sleep 1")
        return result.result()


def mainline_short_tcp(console, read):
    port = stage6b.PORT + 1
    read(console, f"dd if=/dev/zero of=/tmp/short-tx.bin bs=1024 count=1 && "
         f"(timeout 30 bench-tcp {stage6b.AP} {port} /tmp/short-tx.bin 5 </dev/null >/tmp/short-tcp.log 2>&1 &)")

    def receive():
        data = bytearray()
        try:
            with socket.create_connection((stage6b.AP, port), 10, (stage6b.CLIENT, 0)) as peer:
                peer.settimeout(10)
                while len(data) < 1024 and (block := peer.recv(1024 - len(data))):
                    data.extend(block)
        except OSError as error:
            return len(data), error
        if data != bytes(len(data)):
            raise RuntimeError("Mainline short TCP payload mismatch")
        return len(data), None

    with ThreadPoolExecutor(max_workers=1) as worker:
        result = worker.submit(receive)
        while not result.done():
            read(console, "sleep 1")
        count, error = result.result()
    console.note(f"Mainline AX211 TCP bytes={count}" + (f" ({error})" if error else ""))
    return count


def stock_capture(console, options, ete=False):
    stock.boot(console, options, STAGE / "stock", previous.STOCK_FILES, stock.STOCK_INITIAL, stock=True)
    try:
        stock.stock_checks(console)
        stock.stock_shell(console, "/bin/stock-wifi base", timeout=17)
        stock.stock_shell(console, "test -c /dev/watchdog && exec 9>/dev/watchdog && printf . >&9")
        read = previous.stock_read
        verify_helpers(console, read)
        stock.stock_shell(console, "printf . >&9 && /bin/stock-wifi transport", timeout=29)
        read(console, f"{IPC} {'stock-ete' if ete else 'stock'}")
        trace_marker(console, read, "before_stock_host_WCPU_ready")
        stock.stock_shell(console, "printf . >&9 && /bin/stock-wifi host cpu", timeout=32)
        read(console, 'test "$(cat /sys/module/wifi_host/parameters/g_close_np_flag)" = 1 && dmesg -n 1')
        read(console, f"{IPC} stock-enqueue")
        trace_marker(console, read, "before_stock_AP")

        def collect(tty):
            previous.wait_for_lease(tty, read)
            trace_marker(tty, read, "stock_AX211_authorized_before_TCP")
            count = segmented_stock_tcp(tty, read)
            trace_marker(tty, read, "stock_first_TCP_finished")
            result = read(tty, f"/bin/stage6e-snapshot.sh 0 && cat {REMOTE}/slots.txt")
            tty.note(f"Stock AX211 TCP bytes={count}")
            if count != 1024 or b"producer=0005 consumer0=0005" not in result:
                raise RuntimeError("Stock transport completed outside the requested 0005/0005 capture state")
            archive(tty, read, "stock510", "stock510-ete" if ete else "stock510", options)

        associate = stock.stock_windows_session
        with patch.object(stock, "stock_windows_session",
                          side_effect=lambda tty, ssid, bssid, key, _:
                          associate(tty, ssid, bssid, key, collect)):
            stock.stock_ap(console, True, False, False, OUT)
    finally:
        stock.stop_stock(console)


def mainline_capture(console, directory, options, candidate=False, band="2g", qualify=False):
    read = previous.main_read
    verify_helpers(console, read)
    read(console, f"{IPC} mainline")
    trace_marker(console, read, "before_mainline_WCPU_ready")
    for operation in ("start", "calibrate", "host-ready", "version", "register"):
        read(console, f"echo {operation} >{bench.BRINGUP}")
    trace_marker(console, read, "before_mainline_AP")
    default_native = directory.name == "release"
    options.native_tx = not default_native
    options.band, options.width = band, 20 if band == "2g" else 80
    options.he = options.test_data = True
    options.buttons = options.open = options.ap_only = False
    options.init_tx_schedule = options.dump_tx = False
    options.queue_stress = options.pause_native_tx = False
    options.reference_hostapd = None
    options.mib, options.timeout = 50, 500

    def collect(tty, status, options):
        if b"AX211" not in status:
            raise RuntimeError("Intel AX211 required for the comparison")
        previous.wait_for_lease(tty, read)
        before = read(tty, f"cat {stage6b.FLOW}") if candidate else b""
        if default_native and b"native active 1 " not in before:
            raise RuntimeError("Release AP did not enable native TX through the default path")
        trace_marker(tty, read, "mainline_AX211_authorized_before_TCP")
        count = mainline_short_tcp(tty, read)
        trace_marker(tty, read, "mainline_first_TCP_attempt_finished")
        if count != 1024 or not candidate:
            previous.send_ping(tty, read, 5)
        if candidate:
            control = 0x2605409c if band == "2g" else 0x2606409c
            flow = read(tty, f"cat {stage6b.FLOW}; /bin/tx-peek 0x2720d360 32; cat /proc/interrupts; "
                        f"/bin/tx-peek {control:#x} 0x38; /bin/tx-peek 0x26044060 0x20; "
                        "/bin/tx-peek 0x26044500 0x8; /bin/tx-peek 0x24010948 0x8")
            quiet = read(tty, f"sleep 1; cat {stage6b.FLOW}")
            tag = f"{directory.name}-{band}"
            (OUT / f"{tag}-short.txt").write_bytes(
                b"Before TCP\n" + before + b"\nAfter TCP\n" + flow + b"\nAfter one second without test traffic\n" + quiet)
            read(tty, f"/bin/busybox-stage6e mkdir -p {REMOTE} && {IPC} stop && cat {TRACE}/trace >{REMOTE}/ipc.txt")
            (OUT / f"ipc-{tag}.txt").write_bytes(retrieve(tty, read, "ipc.txt", options))
            native = rb"(?m)^native active 1 pending (\d+) posted (\d+) reclaimed (\d+) .* no_progress (\d+)\r?$"
            match, later = re.search(native, flow), re.search(native, quiet)
            timeout_pattern = rb"(?m)^queued .* timeouts (\d+) "
            start, end = re.search(timeout_pattern, before), re.search(timeout_pattern, quiet)
            consumer_address = b"2720d374" if band == "5g" else b"2720d370"
            cursors = re.search(rb"(?m)^2720d368 [0-9a-f]{4}([0-9a-f]{4})\r?$", flow), re.search(
                rb"(?m)^" + consumer_address + rb" [0-9a-f]{4}([0-9a-f]{4})\r?$", flow)
            passed = (match and int(match[1]) == 0 and int(match[2]) > 0 and match[2] == match[3] and
                      later and match[4] == later[4] and all(cursors) and cursors[0][1] == cursors[1][1] and
                      count == 1024 and start and end and start[1] == end[1])
            tty.note(f"{tag} short-test qualification: {bool(passed)}")
            if passed and qualify:
                options.native_tx = True  # Measure the native counters without enabling the path manually.
                before = read(tty, "free -m; cat /proc/slabinfo")
                try:
                    return stage6b.test_wireless_data(tty, status, options)
                finally:
                    after = read(tty, "free -m; cat /proc/slabinfo")
                    (OUT / f"{tag}-memory.txt").write_bytes(b"Before TCP\n" + before + b"\nAfter TCP\n" + after)
            read(tty, f"echo pause-native-tx >{bench.BRINGUP}")
            return bool(passed)
        read(tty, f"/bin/stage6e-snapshot.sh 32 && cat {REMOTE}/slots.txt && "
             f"cat {stage6b.FLOW} >{REMOTE}/tx-flow.txt")
        read(tty, f"echo pause-native-tx >{bench.BRINGUP}")
        archive(tty, read, "mainline618", "mainline618", options)
        return True

    with patch.object(bench, "test_wireless_data", side_effect=collect):
        if not stage6b.test_ap(console, options):
            raise RuntimeError("Mainline AP, AX211 association or requested traffic qualification failed")


def run(options, hashes):
    mode = options.mode
    candidate = mode in ("link-peer", "release-2g", "release-5g")
    main_capture = mode in ("both", "mainline") or candidate
    use_stock = mode in ("both", "stock", "stock-ete")
    flavor = "release" if mode.startswith("release-") else "link-peer" if candidate else "mainline"
    if main_capture:
        directory = STAGE / flavor
    elif mode == "regression":
        directory = STAGE / "release"
    else:
        directory = BASELINE
    if not set(previous.MAIN_FILES).issubset(stock.verify_manifest(directory, "SHA256SUMS")):
        raise RuntimeError(f"Incomplete mainline artifact manifest in {directory}")
    if use_stock and not set(previous.STOCK_FILES).issubset(stock.verify_manifest(STAGE / "stock", "SHA256SUMS")):
        raise RuntimeError("Incomplete stock artifact manifest")
    with stock.ram_session(TFTP, BOARD_LOG, options.serial_port, options.host_ip) as console:
        previous.return_to_bootloader(console)
        console.transfer = lambda address, image: previous.transfer(console, address, image)
        stock_failure = None
        if use_stock:
            try:
                stock_capture(console, options, ete=mode != "stock")
            except Exception as error:
                stock_failure = error
                console.note(f"Stage 6e stock capture failed: {error}")
                console.send(b"\x03\r", "Recover Stage 6e U-Boot prompt")
                console.wait_for(stock.UBOOT, 55, stop_autoboot=True)
        boot = stock.boot(console, options, directory, previous.MAIN_FILES, rb"(?m)^" + stock.SHELL)
        try:
            stock.watchdog_open(console)
            stage6b.check_watchdog(console)
            previous.main_read(console, "cat /sys/class/watchdog/watchdog0/identity "
                               "/sys/class/watchdog/watchdog0/state /sys/class/watchdog/watchdog0/timeout && dmesg -n 1")
            previous.audit_and_regress(console, boot, hashes, options)
            if main_capture:
                mainline_capture(console, directory, options, candidate, "5g" if mode.endswith("-5g") else "2g",
                                 mode.startswith("release-"))
        finally:
            previous.return_to_bootloader(console)
        if stock_failure:
            raise stock_failure


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    previous.add_connection_arguments(parser)
    parser.add_argument("mode", choices=("both", "stock", "stock-ete", "mainline", "link-peer",
                                         "release-2g", "release-5g", "regression"))
    parser.add_argument("--backup", type=Path, default=ROOT / "backup",
                        help="directory containing the local NAND SHA256SUMS.txt")
    options = parser.parse_args()
    if options.host_ip == options.board_ip:
        parser.error("--host-ip and --board-ip must be distinct")
    manifest = options.backup / "SHA256SUMS.txt"
    hashes = {name: digest for digest, name in (line.split() for line in manifest.read_text().splitlines())}
    if any(not re.fullmatch(r"[0-9a-f]{64}", hashes.get(name + ".bin", ""))
           for name, _, _ in stock.PARTITIONS):
        parser.error(f"Missing or invalid partition SHA-256 in {manifest}")
    OUT.mkdir(parents=True, exist_ok=True)
    try:
        run(options, hashes)
    except Exception as error:
        with BOARD_LOG.open("a", encoding="utf-8") as log:
            log.write(f"\n[{datetime.now().astimezone().isoformat(timespec='seconds')} Stage 6e {options.mode}] {error}\n")
        raise


if __name__ == "__main__":
    main()
