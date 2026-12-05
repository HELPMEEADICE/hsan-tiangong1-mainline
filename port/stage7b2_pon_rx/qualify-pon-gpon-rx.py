"""Qualify the HBMB GPON RX RAM image on the fiber-disconnected bench."""

import argparse
from getpass import getpass
from pathlib import Path
import re
from runpy import run_path
import sys
from unittest.mock import patch


sys.dont_write_bytecode = True
STAGE = Path(__file__).resolve().parent
ROOT = STAGE.parents[1]
OUT = ROOT / "analysis" / STAGE.name
IMAGE = ROOT / "tftp" / STAGE.name / "pon-gpon-rx-1"
GATE_FIELDS = {
    b"gpio_a2_mux": b"1", b"gpio_a2_direction": b"input", b"gpio_a2_level": b"1",
    b"soft_tx_disable": b"1", b"a2_status": b"0x40",
    b"tx_bias_raw": b"0x0000", b"tx_power_raw": b"0x0000", b"sds_tx_reset": b"1",
}
DDM_FIELDS = {
    b"a2_status": b"0x40", b"ddm_ready": b"1", b"tx_bias_zero_code": b"1",
    b"tx_power_zero_code": b"1", b"rx_sd_raw": b"0", b"los_board_active_low": b"1",
    b"rx_rssi_adc": b"0x0001",
}
RX_FIELDS = {
    b"pon_rx_active": b"1", b"mac_los": b"1", b"mac_lof": b"1", b"mac_bip8": b"0",
    b"ploamd_irq_quarantined": b"0", b"ploamd_irqs": b"0", b"ploamd_empty_irqs": b"0",
    b"ploamd_unattributed_irqs": b"0",
    b"ploamd_deferred_drains": b"0", b"ploamd_frames": b"0", b"ploamd_broadcasts": b"0",
    b"ploamd_hw_rx": b"0", b"ploamd_hw_crc_errors": b"0", b"ploamd_hw_errors": b"0",
    b"mac_sfc": b"unavailable", b"cdr_lock": b"unavailable", b"serdes_rate_bps": b"2488320000",
}
PHASE_PATTERN = re.compile(
    rb"PON TX gates ([^:\r\n]+): GPIO A\[2\] mux=1 input high, A2 0x6e=0x40, "
    rb"bias=0000, power=0000, NNI reset=0x([0-9a-f]{8}) sds_tx=asserted"
)
KERNEL_FAILURE = re.compile(
    rb"Data Abort|external abort|Unhandled fault|irq \d+: nobody cared|"
    rb"Disabling IRQ #\d+|interrupt storm|Kernel panic|watchdog[^\r\n]*(?:hard lockup|soft lockup)", re.I
)


def require_fields(prev, data, expected, source):
    actual = prev.ddm_fields(data)
    differences = [f"{key.decode()}={actual.get(key, b'missing').decode(errors='replace')}"
                   for key, value in expected.items() if actual.get(key) != value]
    if differences:
        raise RuntimeError(f"Unexpected {source} values: {', '.join(differences)}")
    return actual


def kernel_log(guard):
    data = guard("dmesg | grep -Ei '10106000|hsan-bosa|bosa-diagnostics|GN25L95D|GPIO A\\[2\\]|"
                 "GPON RX|PON TX gates|Data Abort|external abort|Unhandled fault|nobody cared|"
                 "Disabling IRQ|interrupt storm|Kernel panic|lockup' || true")
    lines = [line for line in data.splitlines() if re.match(rb"^(?:<\d+>)?\[\s*\d+\.\d+\]", line)]
    return b"\n".join(lines) + b"\n"


def check_log(prev, data):
    phases = PHASE_PATTERN.findall(data)
    expected = [b"pre", b"mid", b"after SerDes", b"before MAC", b"before IRQ", b"post"]
    if ([name for name, _ in phases] != expected or
            any(int(reset, 16) & 0x1000 for _, reset in phases) or b"GPON RX active" not in data):
        raise RuntimeError("Incomplete PON gate checkpoint or GPON RX activation evidence")
    if prev.optical_errors(data) or KERNEL_FAILURE.search(data):
        raise RuntimeError("Kernel log reported an optical or GPON fault")


def collect_cold(prev, guard, pause=False):
    commands = [f"({prev.optical_command('-tx-gates')})", "echo GPON_RX_SNAPSHOT",
                f"({prev.optical_command('-gpon-rx')})", "echo BOSA_DDM_SNAPSHOT",
                f"({prev.optical_command()})"]
    if pause:
        commands.insert(0, "sleep 1")
    return guard(" && ".join(commands))


def check_cold(prev, data):
    sections = re.split(rb"(?m)^(?:GPON_RX|BOSA_DDM)_SNAPSHOT\r?$", data)
    if len(sections) != 3:
        raise RuntimeError("Incomplete gate, MAC or DDM snapshot")
    gates, pon, ddm = sections
    require_fields(prev, gates, GATE_FIELDS, "live TX gate")
    require_fields(prev, ddm, DDM_FIELDS, "cold optical diagnostics")
    actual = require_fields(prev, pon, GATE_FIELDS | RX_FIELDS, "cold GPON RX")
    masks = (
        (b"nni_reset", 0x02001c03, 0x02000c03),
        (b"nni_clock", 0x30000001, 0x30000001),
        (b"nni_mode", 0x000000f0, 0),
        (b"ponlink_top_reset", 0x00000003, 3),
        (b"ponlink_top_enable", 0x00000007, 7),
        (b"serdes_0x51888104", 0x00008180, 0x00008000),
        (b"serdes_0x51888000", 0x00004000, 0),
        (b"serdes_0x518a7ffc", 0x00008000, 0x00008000),
        (b"mac_line_state", 0x00000003, 3),
        (b"ploamd_irq_status", 0x00000040, 0),
        (b"ploamd_irq_mask", 0x00000040, 0),
    )
    for key, mask, expected in masks:
        if key not in actual or (int(actual[key], 16) & mask) != expected:
            raise RuntimeError(f"Unexpected cold {key.decode()} register: {actual.get(key)!r}")


def optical(prev, guard, out, tag):
    with (out / f"{tag}-optical.log").open("xb") as report:
        messages = kernel_log(guard)
        report.write(messages)
        check_log(prev, messages)
        report.write(prev.optical_registry(guard))
        for index in range(6):
            sample = collect_cold(prev, guard, pause=index > 0)
            report.write(f"\n[COLD PON/DDM {index + 1}]\n".encode() + sample)
            check_cold(prev, sample)
        return prev.read_pages(guard, report, out, tag)


def network(gate_stage, prev, base_network, board, perf, console, tag, client, password):
    def active_cold(_prev, guard):
        # The inherited harness calls this once per active traffic snapshot.
        sample = collect_cold(prev, guard)
        check_cold(prev, sample)
        return sample

    with patch.multiple(gate_stage, OUT=OUT, gates=active_cold):
        gate_stage.network(prev, base_network, perf, console, tag, client, password)

    guard = lambda command: board.control.guarded(console, command)
    with (OUT / f"{tag}-optical.log").open("ab") as report:
        sample = collect_cold(prev, guard)
        report.write(b"\n[Cold PON/DDM after Wi-Fi]\n" + sample)
        check_cold(prev, sample)
        messages = kernel_log(guard)
        report.write(b"\n[Final PON/DDM kernel log]\n" + messages)
        check_log(prev, messages)


def uboot_check(prev, base_preflight, console):
    base_preflight(console)
    level, = prev.uboot_words(console, 0x10109050, 1)
    if not level & 4:
        raise RuntimeError("U-Boot GPIO A[2] input level is low")
    reset, = prev.uboot_words(console, 0x51001018, 1)
    console.note(f"U-Boot NNI reset={reset:#010x}, sds_tx reset={int(not (reset & 0x1000))}")


def postflight(prev, board, log_path):
    ram = prev.load("stage7b2_ram_console", "tools/ram_boot.py")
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
        prev.preflight(console)
    print("U-Boot prompt, GPIO and watchdog verified after reopening COM4. COM4 is released.", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=int, default=1)
    parser.add_argument("--no-fiber-confirmed", action="store_true", required=True)
    parser.add_argument("--password-stdin", action="store_true")
    args = parser.parse_args()
    tag = f"{IMAGE.name}-qualify-{args.run}"
    if not 1 <= args.run <= 300 or any(OUT.glob(f"{tag}-*")):
        parser.error("choose an unused run number from 1 through 300")

    run_path(str(STAGE / "build-pon-gpon-rx.py"))["verify"]()
    load = run_path(str(ROOT / "port/stage7a4_pon_bosa/qualify-stage7a4.py"))["load"]
    gate_stage = load("stage7b_network_gate", ROOT / "port/stage7b_pon_rx/qualify-pon-gpon-gate.py")
    prev = load("stage7b2_qualification", ROOT / "port/stage7a3_pon_bosa/qualify-stage7a3.py")
    board = prev.load("stage7b2_board", "port/stage6m_hw_offload/bringup/qualify-stage6m.py")
    perf = prev.load("stage7b2_network", "port/stage6p_wifi_perf/qualify-perf.py")
    board.control.verify_backups()
    base_preflight = prev.preflight
    base_network = prev.qualify_network
    OUT.mkdir(parents=True, exist_ok=True)

    password = (sys.stdin.readline().rstrip("\r\n") if args.password_stdin
                else getpass("Wired fixture SSH password: "))
    with (perf.remote.connect(password) as client,
          patch.multiple(prev, OUT=OUT, IMAGE=IMAGE,
                         preflight=lambda console: uboot_check(prev, base_preflight, console),
                         optical_evidence=lambda *p: optical(prev, *p),
                         optical_log=kernel_log,
                         qualify_network=lambda *p: network(gate_stage, prev, base_network, board, *p),
                         check_uboot_again=lambda *p: postflight(prev, *p))):
        perf.remote.PinnedHostKey().missing_host_key(client, perf.remote.HOST,
                                                     client.get_transport().get_remote_server_key())
        prev.qualify_board(board, perf, tag, client, password)


if __name__ == "__main__":
    main()
