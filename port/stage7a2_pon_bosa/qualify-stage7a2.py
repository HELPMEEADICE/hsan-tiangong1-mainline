"""Qualify the Stage 7a-2 RAM candidate on the HBMB and AX211 bench."""

import argparse
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from inspect import getsource
import json
from os import urandom
from pathlib import Path
import re
from shlex import join
import socket
import sys
from types import SimpleNamespace
from unittest.mock import patch


sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "analysis/stage7a2_pon_bosa"
TFTP = ROOT / "tftp"
IMAGE = TFTP / "stage7a2_pon_bosa/pon-bosa-ro-3"
BASE = TFTP / "stage6v_multiflow/multiflow-woe-6"
CASES = (("down", 4), ("up", 4))
MIB = 1024 * 1024
TOTAL = 100 * MIB
INTEGRITY_PORT = 5452
FLOW = "/sys/bus/platform/devices/20000000.wifi/tx_flow"


def load(name, path):
    spec = spec_from_file_location(name, ROOT / path)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def verify_image(regression_only):
    if regression_only:
        verify = load("stage7a2_image_validation", "port/stage7a2_pon_bosa/verify-images.py")
        verify.main()
        return
    verify = load("stage7a_image_validation", "port/stage7a_pon_bosa/verify-images.py")
    expected = verify.manifest(BASE, "SHA256SUMS", verify=True)
    actual = verify.manifest(IMAGE, "SHA256SUMS", verify=True)
    if not expected.keys() <= actual.keys():
        raise RuntimeError("The candidate is missing sealed Stage 6v image fixtures")
    for name in ("flash-layout.tsv", "reserved-memory.txt", "stage6m-arp", "uInitrd-hbmb-stage6b-wifi"):
        if actual[name] != expected[name]:
            raise RuntimeError(f"Candidate changed sealed fixture {name}")
    if actual[verify.KERNEL] == expected[verify.KERNEL]:
        raise RuntimeError("The candidate kernel must differ from Stage 6v")
    old_ranges, old_nodes = verify.read_fdt(BASE / verify.DTB)
    ranges, nodes = verify.read_fdt(IMAGE / verify.DTB)
    if (ranges != old_ranges or
            any(nodes.get(name) != properties for name, properties in old_nodes.items())):
        raise RuntimeError("The candidate changed an inherited FDT node or reservation")
    for path in (verify.BUS, verify.OPTIC):
        if nodes.get(path, {}).get("status") != b"okay\0":
            raise RuntimeError(f"{path} must have status okay")
    if "tx-off-gpios" not in nodes[verify.OPTIC]:
        raise RuntimeError("The enabled DTB is missing the board-qualified TX OFF GPIO")


def watchdog_uboot(console):
    output = console.uboot("md.l 0x10128000 5")
    values = re.search(rb"(?mi)^10128000:\s+([a-f\d]{8})\s+([a-f\d]{8})\s+([a-f\d]{8})\b", output)
    if not values:
        raise RuntimeError("Missing U-Boot DesignWare watchdog register readback")
    control, torr, counter = (int(value, 16) for value in values.groups())
    if not control & 1 or torr != 0x0f or not counter:
        raise RuntimeError("U-Boot watchdog must be active at TOP 15 before boot")
    console.note(f"U-Boot watchdog CR={control:#x} TORR={torr:#x} CCVR={counter:#x}")


def save(path, data):
    with path.open("xb") as output:
        output.write(data)


def optical_evidence(guard, tag, regression_only):
    path = OUT / f"{tag}-optical.log"
    if regression_only:
        guard("test ! -L /sys/bus/platform/drivers/i2c_designware/10106000.i2c && "
              "test ! -L /sys/bus/platform/devices/10106000.i2c/driver")
        save(path, b"Optical tests skipped. Both optical DT nodes are disabled and I2C0 has no bound driver.\n")
        return []
    messages = guard("dmesg | grep -Ei '10106000|GN25L95D|TX locks verified' || true")
    save(path, messages)
    if (not re.search(rb"TX locks verified: GPIO A\[2\] burst gate off; A2 0x6e=", messages)
            or re.search(rb"timed? ?out|arbitration|abort|failed", messages, re.I)):
        raise RuntimeError("The optical boot log lacks both verified locks or reports a bus error")
    optic = '/sys/kernel/debug/[0-9]*-0051'
    detect = f'set -- {optic}; test "$#" = 1 && test -r "$1" && '
    diag = guard(detect + 'cat "$1"')
    with path.open("ab") as output:
        output.write(b"\n[Cold DDM]\n" + diag)
    issues = []
    fields = dict(re.findall(rb"(?m)^([a-z][a-z0-9_]+)=([^\r\n]+)\r?$", diag))
    if fields.get(b"soft_tx_disable") != b"1" or fields.get(b"gpio_tx_off_raw") not in (b"0", b"1"):
        raise RuntimeError("The live diagnostics failed the two TX lock checks")
    for suffix in ("a0", "a2"):
        output = guard(detect + f'cat "$1-{suffix}"')
        rows = re.findall(rb"(?m)^([0-9a-f]{2}):((?: [0-9a-f]{2}){16})\r?$", output)
        payload = b"".join(bytes.fromhex(row.decode()) for _, row in rows)
        with path.open("ab") as log:
            log.write(f"\n[{suffix.upper()} raw dump]\n".encode() + output)
        if [int(address, 16) for address, _ in rows] != list(range(0, 256, 16)):
            issues.append(f"{suffix.upper()} dump is incomplete")
        else:
            save(OUT / f"{tag}-{suffix}.bin", payload)
    if fields.get(b"silicon_id", b"unavailable") == b"unavailable":
        issues.append("GN25L95D silicon ID unverified")
    if fields.get(b"los") != b"1":
        issues.append("LOS=1 unverified")
    if fields.get(b"ddm_ready") != b"1" or b"ddm_error" in fields:
        issues.append("Live DDM is unavailable")
    required = ("temperature_millicelsius", "vcc_microvolts", "tx_bias_microamps", "tx_power_nanowatts")
    try:
        temp, vcc, bias, tx = (int(fields[key.encode()]) for key in required)
    except (KeyError, ValueError):
        issues.append("Live DDM conversion unverified")
    else:
        if not 25_000 <= temp <= 65_000 or not 3_000_000 <= vcc <= 3_600_000:
            issues.append("Temperature or VCC outside cold bench bounds")
        if bias > 20 or tx != 0:
            issues.append("TX bias or TX optical power above the cold bench limits")
    if fields.get(b"rx_power_millidbm", b"unknown") in (b"unknown", b"not_average_power"):
        issues.append("RX floor conversion unverified")
    return issues


def move_payload(connection, sending, size, digest):
    left = size
    while left:
        if sending:
            block = urandom(min(left, 256 * 1024))
            connection.sendall(block)
        else:
            block = connection.recv(min(left, 256 * 1024))
            if not block:
                raise RuntimeError("TCP reached EOF inside the integrity payload")
        digest.update(block)
        left -= len(block)


def wired_integrity(bind, allowed, port, direction):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((bind, int(port)))
        listener.listen(1)
        listener.settimeout(15)
        print("READY", flush=True)
        connection, remote = listener.accept()
        with connection:
            if remote[0] != allowed:
                raise RuntimeError("Unrecognized integrity test peer")
            connection.settimeout(30)
            digest = sha256()
            for size in (MIB, TOTAL - MIB):
                move_payload(connection, direction == "down", size, digest)
                if connection.recv(1) != b"B":
                    raise RuntimeError("Missing wireless integrity barrier")
                connection.sendall(b"B")
                if connection.recv(1) != b"G":
                    raise RuntimeError("Missing wireless integrity continuation")
            print(json.dumps({"bytes": TOTAL, "sha256": digest.hexdigest()}), flush=True)


def integrity_traffic(multiflow, perf, snapshot, parameters):
    console, guard, report, client, _, _, _, _, guid, *_ = parameters
    remote_code = "\n".join(("import json, socket, sys", "from hashlib import sha256",
                             "from os import urandom", f"MIB = {MIB}", f"TOTAL = {TOTAL}",
                             getsource(move_payload), getsource(wired_integrity),
                             "wired_integrity(*sys.argv[1:])"))
    before_ax = perf.static.ax211.query_stats(guid)
    before = snapshot(guard, report, "Before 100 MiB bidirectional integrity", INTEGRITY_PORT)
    for port, direction in enumerate(("up", "down"), start=INTEGRITY_PORT):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as connection:
            connection.settimeout(30)
            connection.bind((perf.tcp.WLAN_ADDRESS, 0))
            source = connection.getsockname()[1]
            rules = perf.ft.RULESET.replace(perf.ft.TABLE, perf.TABLE).replace("42778", str(port))
            rules, changes = re.subn(r"\{ 42779, 42780(?:, 42781)? \}", str(source), rules)
            if changes != 2:
                raise RuntimeError("Could not scope integrity nftables rules to the selected socket")
            command = join(("timeout", "90", "python3", "-u", "-c", remote_code,
                            perf.tcp.LAN_ADDRESS, perf.tcp.WLAN_ADDRESS, str(port), direction))
            with (patch.multiple(perf.ft, TABLE=perf.TABLE, PRESENT=rb"(?m)^table inet hsan_stage6p\r?$",
                                 RULESET=rules),
                  perf.ft.nft_table(guard, report),
                  client.get_transport().open_session(timeout=5) as channel):
                channel.set_combine_stderr(True)
                channel.exec_command(command)
                channel.settimeout(10)
                wire = channel.makefile("rb")
                ready = wire.readline().strip()
                if ready != b"READY":
                    raise RuntimeError(f"The wired integrity endpoint failed to listen: {ready!r}")
                connection.connect((perf.tcp.LAN_ADDRESS, port))
                digest = sha256()
                active = None
                for barrier, size in enumerate((MIB, TOTAL - MIB), start=1):
                    perf.routed.profile.bench.keep_watchdog_alive(
                        console, move_payload, connection, direction == "up", size, digest)
                    connection.sendall(b"B")
                    if connection.recv(1) != b"B":
                        raise RuntimeError("Missing wired integrity barrier")
                    active = multiflow.wait_flows(
                        snapshot, guard, report, f"{direction} integrity barrier {barrier}",
                        port, {source}, {source}, previous=active)
                    connection.sendall(b"G")
                result = json.loads(wire.readline())
                if channel.recv_exit_status() or result != {"bytes": TOTAL, "sha256": digest.hexdigest()}:
                    raise RuntimeError(f"{direction} 100 MiB end-to-end SHA-256 mismatch")
                perf.ft.log_json(report, f"{direction} 100 MiB integrity verified", result)
        multiflow.wait_flows(snapshot, guard, report, f"{direction} integrity retired", port,
                             {source}, set())
    after = snapshot(guard, report, "After 100 MiB bidirectional integrity", port)
    errors = perf.static.ax211_delta(before_ax, perf.static.ax211.query_stats(guid))
    delta = perf.fixture.base.tx_timeouts(after) - perf.fixture.base.tx_timeouts(before)
    perf.ft.log_json(report, "Integrity error counter deltas", {"ax211": errors, "tx_timeout_delta": delta})
    if errors.get("ccmp_replays") != 0 or errors.get("ccmp_decrypt_errors") != 0 or delta != 0:
        raise RuntimeError("CCMP or TX timeout counters changed during integrity traffic")


def qualify_he20(args):
    regression = load("stage7a2_cpu_regression", "port/stage6t_he160/qualify-regression.py")
    with patch.object(regression, "OUT", OUT):
        regression.run_he20(args, IMAGE)


def qualify_board(board, perf, config, client, password, tag, args):
    board.control.verify_backups()
    preflight = False
    optic_issues = []
    try:
        with (board.stock.ram_session(TFTP, OUT / f"{tag}-board.log") as console,
              patch.object(board.previous, "TFTP", TFTP), board.pace_console(console)):
            console.send(b"\r", "Confirm U-Boot before RAM boot")
            console.wait_for(board.stock.UBOOT, 5)
            preflight = True
            watchdog_uboot(console)
            booted = audit_ready = False
            guard = lambda command: board.control.guarded(console, command)
            try:
                boot = board.boot_image(console, IMAGE, True, False)
                booted = True
                board.stock.watchdog_open(console)
                guard("true")
                board.stock.shell(console, "printf . >&9; dmesg -n 3")
                board.common_checks(console, boot, True, False)
                flags = guard('for n in 0 1 2 3 4 5 6 7 8 9 10; do cat "/sys/class/mtd/mtd$n/flags" || exit; done')
                values = re.findall(rb"(?m)^0x([0-9a-f]+)\r?$", flags, re.I)
                if len(values) != 11 or any(int(value, 16) & 0x400 for value in values):
                    raise RuntimeError("Expected eleven read-only MTD partitions")
                audit_ready = True
                optic_issues = optical_evidence(guard, tag, args.regression_only)
                version = guard("/bin/nft --version")
                if not re.search(rb"(?m)^nftables v1\.1\.7(?:[ \r\n]|$)", version):
                    raise RuntimeError("Expected nftables 1.1.7")
                board.qualify_woe(console, False)
                board.qualify_baseline(console)
                with patch.object(perf.fixture.qualify, "OUT", OUT):
                    perf.fixture.qualify_nft_ap(console, IMAGE, tag, client, password,
                                                receive_window_mib=config.receive_window_mib)
                guard("true")
            finally:
                failure = sys.exception()
                try:
                    if audit_ready:
                        try:
                            board.sync_linux_prompt(console)
                            board.stock.nand_audit(console)
                        except Exception as error:
                            if failure is None:
                                raise
                            failure.add_note(f"Read-only NAND audit could not finish: {error}")
                finally:
                    if booted or failure is not None:
                        active_failure = sys.exception()
                        try:
                            board.previous.return_to_bootloader(console)
                        except Exception as error:
                            if active_failure is None:
                                raise
                            active_failure.add_note(f"Return to U-Boot failed: {error}")
    finally:
        if preflight:
            failure = sys.exception()
            try:
                with board.stock.ram_session(TFTP, OUT / f"{tag}-uboot-confirmed.log") as console:
                    console.send(b"\x03", "Independently reopen COM4 and verify the U-Boot prompt")
                    console.wait_for(board.stock.UBOOT, 5, stop_autoboot=True)
            except Exception as error:
                if failure is None:
                    raise
                failure.add_note(f"Independent COM4 prompt confirmation failed: {error}")
    if optic_issues:
        raise RuntimeError("; ".join(optic_issues))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=int, default=1)
    parser.add_argument("--guid", default="6475ea7e-b9b7-498a-be71-42009ecac369")
    parser.add_argument("--password-stdin", action="store_true", help="read the wired fixture SSH password")
    parser.add_argument("--he20-only", action="store_true", help="run the sealed CPU-only CH6 fixture")
    parser.add_argument("--preflight-only", action="store_true", help="verify staged image files without board access")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--regression-only", action="store_true", help="require the candidate I2C0 and optics DT nodes disabled")
    mode.add_argument("--no-fiber-confirmed", action="store_true", help="authorize the statically qualified cold optical test")
    args = parser.parse_args()
    if not 1 <= args.run <= 300 or not re.fullmatch(r"[0-9a-fA-F-]{36}", args.guid):
        parser.error("use a run number from 1 to 300 and the isolated AX211 GUID")
    if args.he20_only and not args.regression_only:
        parser.error("the CPU-only fixture requires the optical nodes disabled")
    verify_image(args.regression_only)
    if args.preflight_only:
        print("Stage 7a-2 candidate manifest, DT and sealed Stage 6v fixtures verified")
        return
    if args.he20_only:
        qualify_he20(args)
        return
    tag = f"{IMAGE.name}-perf-{args.run}"
    if any(OUT.glob(f"{tag}-*")):
        parser.error("choose a fresh run number to preserve existing evidence")
    OUT.mkdir(parents=True, exist_ok=True)
    multiflow = load("stage6v_multiflow", "port/stage6v_multiflow/qualify-multiflow.py")
    perf = multiflow.load("stage7a2_perf", "port/stage6p_wifi_perf/qualify-perf.py")
    board = perf.bench.load("stage7a2_board", perf.bench.LEGACY / "qualify-stage6m.py")
    original_load = multiflow.load
    hardware_capacity = multiflow.capacity

    def fixture(name, path):
        return perf if name == "stage6v_perf" else original_load(name, path)

    def capacity_and_integrity(perf, snapshot, parameters, replay=False):
        capacity = hardware_capacity(perf, snapshot, parameters, replay=False)
        integrity_traffic(multiflow, perf, snapshot, parameters)
        if (not capacity["full_64_observed"] or capacity["tcp_pairs"] != 1 or capacity["udp_pairs"] != 63
                or len(capacity["echo_only_ports"]) != 2):
            raise RuntimeError("Expected 64 simultaneous hardware pairs and two successful software echoes")
        return capacity

    def board_callback(_bench, config, _image, tag, client, password, audit_after_traffic=False):
        qualify_board(board, perf, config, client, password, tag, args)

    options = SimpleNamespace(mode="he80", run=args.run, guid=args.guid, password_stdin=args.password_stdin,
                              audit=True, capacity=True, capacity_only=False, ddr_replay=False,
                              lifecycle=False, lifecycle_only=False, aging=False)
    with (patch.multiple(multiflow, OUT=OUT, CASES=CASES, load=fixture, capacity=capacity_and_integrity),
          patch.object(board, "OUT", OUT)):
        multiflow.traffic(options, IMAGE, None, SimpleNamespace(qualify_board=board_callback), board)
    if args.regression_only:
        qualify_he20(args)


if __name__ == "__main__":
    main()
