"""Qualify the Stage 7a-3 HBMB RAM image with the fiber disconnected."""

import argparse
from contextlib import nullcontext
from getpass import getpass
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import re
import sys
import time
from unittest.mock import patch


sys.dont_write_bytecode = True
STAGE = Path(__file__).resolve().parent
ROOT = STAGE.parents[1]
OUT = ROOT / "analysis" / STAGE.name
IMAGE = ROOT / "tftp" / STAGE.name / "pon-bosa-ro-4"
CONTROLLER = "/sys/bus/platform/devices/10106000.i2c"
OPTIC = "/sys/kernel/debug/[0-9]*-0051"
OPTICAL_ERROR = rb"timed?[- ]?out|timeout|arbitration|abort|failed|incomplete|error"


def load(name, path):
    spec = spec_from_file_location(name, ROOT / path)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def uboot_words(console, address, count):
    output = console.uboot(f"md.l 0x{address:08x} {count}")
    row = re.search(rb"(?mi)^" + f"{address:08x}".encode() + rb":(.*)$", output)
    if not row:
        raise RuntimeError(f"U-Boot returned no memory words at 0x{address:08x}")
    words = row[1].split()[:count]
    if len(words) != count or any(not re.fullmatch(rb"[a-f0-9]{8}", word, re.I) for word in words):
        raise RuntimeError(f"U-Boot returned invalid memory words at 0x{address:08x}")
    return tuple(int(word, 16) for word in words)


def preflight(console):
    for name, value in (("boardid", "600"), ("boardname", "HBMB")):
        output = console.uboot(f"printenv {name}")
        if f"{name}={value}".encode() not in output.splitlines():
            raise RuntimeError(f"Unexpected U-Boot {name}, expected {value}")

    counters = []
    for _ in range(8):
        control, torr, counter = uboot_words(console, 0x10128000, 3)
        if not control & 1 or torr != 0x0f or not counter:
            raise RuntimeError("Expected the U-Boot watchdog active at TORR=0x0f")
        counters.append(counter)
        if len(counters) >= 4 and any(after > before for before, after in zip(counters, counters[1:])):
            break
        time.sleep(0.22)
    else:
        raise RuntimeError("The U-Boot watchdog counter did not show a reload between samples")
    console.note(f"U-Boot watchdog CR={control:#x} TORR={torr:#x}, CCVR reload observed")

    a1_mux, a2_mux = uboot_words(console, 0x11815004, 2)
    _, direction = uboot_words(console, 0x10109000, 2)
    level, = uboot_words(console, 0x10109050, 1)
    console.note(f"U-Boot GPIO A[2] mux={a2_mux & 7} direction={'output' if direction & 4 else 'input'} "
                 f"level={int(bool(level & 4))}; A[1] mux={a1_mux & 7} "
                 f"direction={'output' if direction & 2 else 'input'} level={int(bool(level & 2))}")
    if a2_mux & 7 != 1 or direction & 4:
        raise RuntimeError("GPIO A[2] is not a pure GPIO input in U-Boot")
    if a1_mux & 7 != 1 or level & 2:
        raise RuntimeError("GPIO A[1] did not show the active-low BOB supply state in U-Boot")


def optical_command(suffix=""):
    return (f'set -- {OPTIC}; test "$#" = 1 && test -r "$1{suffix}" && '
            f'cat "$1{suffix}"')


def ddm_fields(payload):
    return dict(re.findall(rb"(?m)^([a-z][a-z0-9_]+)=([^\r\n]+)\r?$", payload))


def check_ddm(fields):
    expected = {
        b"ddm_ready": b"1", b"a0_checksum_valid": b"1",
        b"a2_cc_dmi_valid": b"1", b"los": b"1",
    }
    issues = [f"Live {key.decode()}={value.decode()} unverified"
              for key, value in expected.items() if fields.get(key) != value]
    if fields.get(b"silicon_id", b"unavailable") == b"unavailable":
        issues.append("GN25L95D silicon ID unverified")
    keys = (b"temperature_millicelsius", b"vcc_microvolts", b"tx_bias_microamps", b"tx_power_nanowatts")
    try:
        temp, vcc, bias, tx = (int(fields[key]) for key in keys)
    except (KeyError, ValueError):
        issues.append("Live DDM physical-unit conversion unverified")
    else:
        if not 25_000 <= temp <= 65_000 or not 3_000_000 <= vcc <= 3_600_000:
            issues.append("Temperature or VCC is outside the cold-bench acceptance window")
        if not 0 <= bias <= 20 or tx != 0:
            issues.append("TX bias or TX optical power is above the cold-bench acceptance limit")
    rx = fields.get(b"rx_power_millidbm", b"")
    if rx != b"below_floor" and not re.fullmatch(rb"-?\d+", rx):
        issues.append("RX average-power conversion unverified")
    return issues


def read_pages(guard, report, out, tag):
    issues = []
    for suffix in ("a0", "a2"):
        report.write(f"\n[{suffix.upper()} raw dump]\n".encode())
        try:
            output = guard(optical_command(f"-{suffix}"))
        except RuntimeError as error:
            report.write(f"{error}\n".encode())
            issues.append(f"{suffix.upper()} dump read failed")
            continue
        report.write(output)
        rows = re.findall(rb"(?m)^([0-9a-f]{2}):((?: [0-9a-f]{2}){16})\r?$", output)
        if [int(address, 16) for address, _ in rows] != list(range(0, 256, 16)):
            issues.append(f"{suffix.upper()} dump is incomplete")
            continue
        with (out / f"{tag}-{suffix}.bin").open("xb") as page:
            page.write(b"".join(bytes.fromhex(row.decode()) for _, row in rows))
    return issues


def optical_registry(guard):
    controller = f"base={CONTROLLER}"
    verify = (
        'test -L /sys/bus/platform/drivers/i2c_designware/10106000.i2c && '
        'set -- "$base"/i2c-* && test "$#" = 1 && test -d "$1" && '
        'adapter=${1##*/} && bus=${adapter#i2c-} && '
        'a2="/sys/bus/i2c/devices/$bus-0051" && '
        'test -L "/sys/bus/i2c/drivers/hsan-bosa-ro/$bus-0051" && '
        'a0="/sys/bus/i2c/devices/$bus-0050" && test -d "$a0" && '
        'echo "i2c0_controller=${base##*/} i2c_driver=i2c_designware" && '
        'echo "adapter=$adapter a2=${a2##*/} a0=${a0##*/}" && '
        'cat "$1/name" "$a2/name" "$a0/name" && (ls /dev/i2c-* 2>/dev/null || true) && '
        'set -- /dev/i2c-*; test ! -e "$1" && echo I2C0_REGISTRY_OK'
    )
    output = guard(f"{controller}; {verify}")
    if b"I2C0_REGISTRY_OK" not in output.splitlines():
        raise RuntimeError("DesignWare I2C0 or optical client registration unverified")
    return output


def optical_log(guard):
    return guard("dmesg | grep -Ei '10106000|hsan-bosa|bosa-diagnostics|GN25L95D|GPIO A\\[2\\]' || true")


def optical_errors(messages):
    return [line for line in messages.splitlines()
            if re.match(rb"^(?:<\d+>)?\[\s*\d+\.\d+\]", line) and re.search(OPTICAL_ERROR, line, re.I)]


def optical_evidence(guard, out, tag):
    with (out / f"{tag}-optical.log").open("xb") as report:
        messages = optical_log(guard)
        report.write(messages)
        lock = re.search(rb"GPIO A\[2\] pure input verified; A2 0x6e=0x[0-9a-f]{2} -> "
                         rb"0x([0-9a-f]{2}) \(soft TX_DISABLE=1\)", messages, re.I)
        if not lock or not int(lock[1], 16) & 0x40:
            raise RuntimeError("Optical boot evidence is missing the GPIO-input and soft TX_DISABLE readback")
        if optical_errors(messages):
            raise RuntimeError("The optical boot log reported an I2C0 or BOSA error")
        report.write(b"\n[DesignWare I2C0 and optical clients]\n" + optical_registry(guard))
        report.write(b"\n[Cold DDM]\n")
        diag = guard(optical_command())
        report.write(diag)
        fields = ddm_fields(diag)
        if (fields.get(b"soft_tx_disable") != b"1" or fields.get(b"gpio_a2_mux") != b"1" or
                fields.get(b"gpio_a2_direction") != b"input"):
            raise RuntimeError("The live DDM read did not confirm the GPIO input and soft TX_DISABLE gates")
        issues = check_ddm(fields)
        if not re.search(rb"GPIO A\[2\] mux=1 input level=1\b", messages):
            issues.append("Linux GPIO A[2] input-high observation unverified")
        issues.extend(read_pages(guard, report, out, tag))
        report.write(b"\n[Read-only hwmon attributes]\n")
        hwmon = guard('for h in /sys/class/hwmon/hwmon*; do '
                      'if grep -qx gn25l95d "$h/name"; then '
                      'ls -l "$h"/temp1_input "$h"/in0_input "$h"/curr1_input '
                      '"$h"/power1_input "$h"/power2_input; cat "$h"/temp1_input; fi; done; true')
        report.write(hwmon)
    return issues


def qualify_network(perf, console, tag, client, password):
    multiflow = load("stage7a3_flow_evidence", "port/stage6v_multiflow/qualify-multiflow.py")
    samples = []
    polls = []

    def snapshot(guard, report, label, port):
        active = label.startswith("active ")
        sample = guard(f"cat /proc/uptime; grep '^cpu[01] ' /proc/stat; cat {perf.FLOW}; "
                       f"awk '/^(NAPT_PIPE|WOE_FLOW_TABLE|WOE_IFC|WOE_FLOW) /' {perf.PIE}; "
                       "grep -F 'src=192.168.77.2 dst=192.0.2.2' /proc/net/nf_conntrack | "
                       f"grep -F 'dport={port} ' || true")
        perf.routed.save(report, label, sample)
        if active:
            samples.append(sample)
            poll = guard(f"if {optical_command()}; then echo DDM_POLL_OK; else echo DDM_POLL_FAILED; fi")
            perf.routed.save(report, "DDM poll during " + label, poll)
            polls.append(b"DDM_POLL_OK" in poll.splitlines() and ddm_fields(poll).get(b"soft_tx_disable") == b"1")
        return sample

    def exercise(*parameters):
        _, guard, report = parameters[:3]
        ap = guard("iw dev wlan0 info && hostapd_cli -p /tmp/hostapd status")
        perf.routed.save(report, "CH149 HE80 AP readiness", ap)
        if any(marker not in ap for marker in (b"channel 149 (5745 MHz), width: 80 MHz", b"state=ENABLED",
                                                b"ieee80211ax=1")):
            raise RuntimeError("CH149 HE80 AP readiness unverified")
        return perf.run_perf((("down", 1),), *parameters)

    with (patch.multiple(perf, OUT=OUT, snapshot=snapshot),
          patch.object(perf.static, "parse_hardware_stats", multiflow.hardware_rows),
          patch.object(perf.fixture.qualify, "OUT", OUT),
          patch.multiple(perf.fixture, perform_lifecycle=exercise, require_results=lambda *_: None)):
        results = perf.fixture.qualify_nft_ap(console, IMAGE, tag, client, password,
                                              receive_window_mib=8, reuse_test_route=True)

    if len(results) != 1:
        raise RuntimeError("The single CH149 HE80 test flow did not complete")
    row, = results
    expected = set(row["data_ports"])
    if (len(expected) != 1 or row["receiver_mbps"] <= 0 or set(row["hw_ports"]) != expected or
            not any(ct == expected == rows.keys() for ct, rows in
                    (multiflow.flow_records(sample, expected) for sample in samples)) or
            row["tx_timeout_delta"] or row["ax211_delta"].get("ccmp_replays") != 0 or
            row["ax211_delta"].get("ccmp_decrypt_errors") != 0):
        raise RuntimeError("Single-flow hardware NAPT forwarding or WLAN error checks failed")
    if len(polls) < 2 or not all(polls):
        raise RuntimeError("Repeated DDM polling during active hardware forwarding was not verified")


def verify_partitions(board, console, guard):
    board.stock.verify_partitions(console)
    flags = guard('for n in 0 1 2 3 4 5 6 7 8 9 10; do cat "/sys/class/mtd/mtd$n/flags" || exit; done')
    values = re.findall(rb"(?mi)^0x([0-9a-f]+)\r?$", flags)
    if len(values) != 11 or any(int(value, 16) & 0x400 for value in values):
        raise RuntimeError("Expected eleven read-only MTD partitions")


def check_uboot_again(board, log_path):
    ram = load("stage7a3_ram_console", "tools/ram_boot.py")
    with (log_path.open("xb", buffering=0) as log,
          ram.serial.Serial(port=None, baudrate=115200, bytesize=8, parity="N", stopbits=1,
                            timeout=0.15, write_timeout=2, xonxoff=False, rtscts=False,
                            dsrdtr=False) as port):
        port.port = "COM4"
        port.dtr = port.rts = False
        port.open()
        console = ram.Console(port, log)
        console.send(b"\x03", "Independently reopen COM4 and verify the U-Boot prompt")
        console.wait_for(board.stock.UBOOT, 5, stop_autoboot=True)
    print("U-Boot prompt confirmed after reopening COM4. COM4 is released.", flush=True)


def return_to_uboot(board, console, failure):
    if failure is None:
        try:
            board.stock.reboot(console)
            return
        except Exception as error:
            try:
                board.previous.return_to_bootloader(console)
            except Exception as recovery:
                error.add_note(f"U-Boot return recovery failed: {recovery}")
            raise
    try:
        board.previous.return_to_bootloader(console)
    except Exception as error:
        failure.add_note(f"Return to U-Boot failed: {error}")


def qualify_board(board, perf, tag, client, password):
    prompt_confirmed = False
    try:
        with (board.stock.ram_session(IMAGE, OUT / f"{tag}-board.log") as console,
              patch.object(board.previous, "TFTP", IMAGE), board.pace_console(console)):
            console.note("Cold, fiber-disconnected bench asserted from operator handoff; COM4 115200 8N1, no flow control")
            console.send(b"\r", "Confirm U-Boot before RAM boot")
            console.wait_for(board.stock.UBOOT, 5, stop_autoboot=True)
            prompt_confirmed = True
            preflight(console)

            audit_ready = False
            guard = lambda command: board.control.guarded(console, command)
            try:
                boot = board.boot_image(console, IMAGE, True, False)
                board.stock.watchdog_open(console)
                guard("true")
                board.stock.shell(console, "printf . >&9; dmesg -n 3")
                board.common_checks(console, boot, True, False)
                verify_partitions(board, console, guard)
                audit_ready = True
                optical_issues = optical_evidence(guard, OUT, tag)
                version = guard("/bin/nft --version")
                if not re.search(rb"(?m)^nftables v1\.1\.7(?:[ \r\n]|$)", version):
                    raise RuntimeError("Expected nftables 1.1.7")
                if client is not None:
                    board.qualify_woe(console, False)
                board.qualify_baseline(console)
                if client is not None:
                    qualify_network(perf, console, tag, client, password)
                final_optical = optical_log(guard)
                with (OUT / f"{tag}-optical.log").open("ab") as report:
                    optical_issues.extend(read_pages(guard, report, OUT, f"{tag}-repeat"))
                    report.write(b"\n[Final I2C0 logs]\n" + final_optical)
                if optical_errors(final_optical):
                    optical_issues.append("The final I2C0/BOSA log reports an error")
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
                    return_to_uboot(board, console, sys.exception())
    finally:
        if prompt_confirmed:
            failure = sys.exception()
            try:
                check_uboot_again(board, OUT / f"{tag}-uboot-confirmed.log")
            except Exception as error:
                if failure is None:
                    raise
                failure.add_note(f"Independent COM4 prompt confirmation failed: {error}")

    if optical_issues:
        raise RuntimeError("; ".join(optical_issues))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=int, default=1)
    parser.add_argument("--preflight-only", action="store_true", help="validate staged image files without board access")
    parser.add_argument("--no-fiber-confirmed", action="store_true", help="assert the test bench is cold and fiber-free")
    parser.add_argument("--board-only", action="store_true", help="collect optical and board evidence without AX211 traffic")
    parser.add_argument("--password-stdin", action="store_true", help="read the dedicated wired fixture SSH password")
    args = parser.parse_args()
    if not 1 <= args.run <= 300:
        parser.error("use a run number from 1 to 300")
    if not args.preflight_only and not args.no_fiber_confirmed:
        parser.error("a live test requires --no-fiber-confirmed")

    load("stage7a3_image_validation", STAGE / "verify-images.py").verify(IMAGE)
    if args.preflight_only:
        return
    tag = f"{IMAGE.name}-qualify-{args.run}"
    if any(OUT.glob(f"{tag}-*")):
        parser.error("choose a fresh run number to preserve earlier evidence")
    OUT.mkdir(parents=True, exist_ok=True)
    board = load("stage7a3_board", "port/stage6m_hw_offload/bringup/qualify-stage6m.py")
    board.control.verify_backups()
    if args.board_only:
        perf, password, connection = None, None, nullcontext()
    else:
        perf = load("stage7a3_perf", "port/stage6p_wifi_perf/qualify-perf.py")
        password = sys.stdin.readline().rstrip("\r\n") if args.password_stdin else getpass("Wired fixture SSH password: ")
        connection = perf.remote.connect(password)
    with connection as client:
        if client is not None:
            perf.remote.PinnedHostKey().missing_host_key(client, perf.remote.HOST,
                                                         client.get_transport().get_remote_server_key())
        qualify_board(board, perf, tag, client, password)


if __name__ == "__main__":
    main()
