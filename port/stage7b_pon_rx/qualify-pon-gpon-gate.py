"""Qualify the TX-gate diagnostic RAM image on the HBMB bench with the fiber removed."""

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
IMAGE = ROOT / "tftp" / STAGE.name / "pon-gpon-gate-1"


def gates(prev, guard):
    sample = guard(prev.optical_command("-tx-gates"))
    fields = prev.ddm_fields(sample)
    must_match = {b"gpio_a2_mux": b"1", b"gpio_a2_direction": b"input", b"gpio_a2_level": b"1",
                  b"soft_tx_disable": b"1", b"tx_bias_raw": b"0x0000", b"tx_power_raw": b"0x0000"}
    if any(fields.get(name) != value for name, value in must_match.items()):
        raise RuntimeError("Live GPIO, soft TX_DISABLE or TX diagnostic zero-code check failed")
    return sample


def optical(prev, guard, out, tag):
    with (out / f"{tag}-optical.log").open("xb") as report:
        messages = prev.optical_log(guard)
        report.write(messages)
        phases = re.findall(rb"TX gates ([^:]+): GPIO A\[2\] mux=1 input high, "
                            rb"A2 0x6e=0x([0-9a-f]{2}), bias=0000, power=0000", messages)
        expected = [b"before DDM", b"after table 2", b"before publishing telemetry"]
        if [phase for phase, _ in phases] != expected or any(not int(status, 16) & 0x40 for _, status in phases):
            raise RuntimeError("Missing one or more probe gate samples")
        if prev.optical_errors(messages):
            raise RuntimeError("I2C or BOSA error in the boot log")
        report.write(prev.optical_registry(guard))
        report.write(gates(prev, guard))
        for _ in range(6):
            sample = guard(prev.optical_command())
            report.write(sample)
            fields = prev.ddm_fields(sample)
            if (fields.get(b"tx_bias_zero_code") != b"1" or fields.get(b"tx_power_zero_code") != b"1" or
                    fields.get(b"rx_sd_raw") != b"0" or fields.get(b"los_board_active_low") != b"1" or
                    fields.get(b"rx_rssi_adc") in (None, b"0xffff")):
                raise RuntimeError("Missing cold BOSA readings or TX diagnostic zero codes")
        issues = prev.read_pages(guard, report, out, tag)
    return issues


def network(prev, base_network, perf, console, tag, client, password):
    flow = prev.load("stage7b_flows", "port/stage6v_multiflow/qualify-multiflow.py")
    run_perf = perf.run_perf

    def verify_parallel(_cases, *parameters):
        snapshot = perf.snapshot
        parallel_samples = []

        def capture(guard, report, label, port):
            result = snapshot(guard, report, label, port)
            if label.startswith("active ") and f"{tag}-down-p4" in label:
                parallel_samples.append(result)
            if label.startswith("active "):
                perf.routed.save(report, "TX gates during " + label, gates(prev, guard))
            return result

        with patch.object(perf, "snapshot", capture):
            results = run_perf((("down", 1), ("down", 4)), *parameters)
        if [row["parallel"] for row in results] != [1, 4]:
            raise RuntimeError("Both CH149 HE80 traffic cases must finish")
        multi = results[1]
        ports = set(multi["data_ports"])
        if (len(ports) != 4 or multi["receiver_mbps"] <= 0 or set(multi["hw_ports"]) != ports or
                not any(ct == ports == rows.keys() for ct, rows in
                        (flow.flow_records(sample, ports) for sample in parallel_samples)) or
                multi["tx_timeout_delta"] or multi["ax211_delta"].get("ccmp_replays") != 0 or
                multi["ax211_delta"].get("ccmp_decrypt_errors") != 0):
            raise RuntimeError("Four simultaneous hardware flows or WLAN error checks failed")
        return results[:1]

    with patch.object(perf, "run_perf", verify_parallel):
        base_network(perf, console, tag, client, password)
    report = (OUT / f"{tag}-nft-ft.txt").read_bytes()
    if len(re.findall(rb"(?m)^DDM_POLL_OK\r?$", report)) < 5:
        raise RuntimeError("Expected at least five successful DDM polls while forwarding")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=int, default=1)
    parser.add_argument("--no-fiber-confirmed", action="store_true", required=True)
    parser.add_argument("--password-stdin", action="store_true")
    args = parser.parse_args()
    tag = f"{IMAGE.name}-qualify-{args.run}"
    if not 1 <= args.run <= 300 or any(OUT.glob(f"{tag}-*")):
        parser.error("choose an unused run number from 1 through 300")

    run_path(str(STAGE / "build-pon-gpon-gate.py"))["verify"]()
    load = run_path(str(ROOT / "port/stage7a4_pon_bosa/qualify-stage7a4.py"))["load"]
    prev = load("stage7b_qualification", ROOT / "port/stage7a3_pon_bosa/qualify-stage7a3.py")
    board = prev.load("stage7b_board", "port/stage6m_hw_offload/bringup/qualify-stage6m.py")
    perf = prev.load("stage7b_network", "port/stage6p_wifi_perf/qualify-perf.py")
    board.control.verify_backups()
    base_preflight = prev.preflight
    base_network = prev.qualify_network

    def preflight(console):
        base_preflight(console)
        level, = prev.uboot_words(console, 0x10109050, 1)
        if not level & 4:
            raise RuntimeError("U-Boot GPIO A[2] input level is low")

    password = (sys.stdin.readline().rstrip("\r\n") if args.password_stdin
                else getpass("Wired fixture SSH password: "))
    with (perf.remote.connect(password) as client,
          patch.multiple(prev, OUT=OUT, IMAGE=IMAGE, preflight=preflight,
                         optical_evidence=lambda *p: optical(prev, *p),
                         qualify_network=lambda *p: network(prev, base_network, *p))):
        perf.remote.PinnedHostKey().missing_host_key(client, perf.remote.HOST,
                                                     client.get_transport().get_remote_server_key())
        prev.qualify_board(board, perf, tag, client, password)


if __name__ == "__main__":
    main()
