"""Qualify pon-bosa-ro-5 on the no-fiber HBMB bench using RAM boot only."""

import argparse
from getpass import getpass
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import re
import sys
from unittest.mock import patch


sys.dont_write_bytecode = True
STAGE = Path(__file__).resolve().parent
ROOT = STAGE.parents[1]
OUT = ROOT / "analysis" / STAGE.name
IMAGE = ROOT / "tftp" / STAGE.name / "pon-bosa-ro-5"


def load(name, path):
    spec = spec_from_file_location(name, path)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def check_sample(fields):
    gate = {b"gpio_a2_level": b"1", b"gpio_a2_mux": b"1", b"gpio_a2_direction": b"input",
            b"soft_tx_disable": b"1"}
    if any(fields.get(key) != value for key, value in gate.items()):
        raise RuntimeError("The live DDM sample did not confirm the input-high and software shutdown gates")

    issues = []
    if fields.get(b"silicon_id", b"unavailable") == b"unavailable":
        issues.append("Immutable GN25L95D silicon ID and expected value unavailable")
    if fields.get(b"tx_bias_zero_code") != b"1" or fields.get(b"tx_power_zero_code") != b"1":
        issues.append("Both A2 TX diagnostic words must read zero")
    if fields.get(b"los") != b"1" or fields.get(b"rx_sd_raw") != b"0":
        issues.append("Live active-low logical LOS is unverified")
    try:
        temp = int(fields[b"temperature_adc_millicelsius"])
        vcc = int(fields[b"vcc_rx_adc_microvolts"])
        rssi = int(fields[b"rx_rssi_adc"], 16)
    except (KeyError, ValueError):
        issues.append("Live table 2 temperature, VCC or RSSI ADC format is unverified")
    else:
        if not (25_000 <= temp <= 65_000 and 3_150_000 <= vcc <= 3_450_000):
            issues.append(f"Cold ADC outside acceptance windows (temp {temp} m°C, VCC {vcc} µV)")
        if rssi == 0xffff:
            issues.append("RX ADC returned all ones")
    return issues


def collect_series(previous, guard, tag):
    command = (f'for n in 1 2 3 4 5 6; do echo SAMPLE_"$n"; '
               f'({previous.optical_command()}) || exit 1; '
               'if [ "$n" != 6 ]; then sleep 1; fi; done')
    payload = guard(command)
    with (OUT / f"{tag}-ddm-series.log").open("xb") as log:
        log.write(payload)
    samples = re.split(rb"(?m)^SAMPLE_[1-6]\r?\n", payload)[1:]
    if len(samples) != 6:
        raise RuntimeError("Incomplete six-sample optical series")
    fields_series = [previous.ddm_fields(sample) for sample in samples]
    issues = dict.fromkeys(issue for fields in fields_series for issue in check_sample(fields))
    temperatures = [int(fields[b"temperature_adc_millicelsius"])
                    for fields in fields_series if b"temperature_adc_millicelsius" in fields]
    if temperatures and max(temperatures) - min(temperatures) > 5000:
        issues["Cold table 2 temperature series moved by more than 5°C"] = None
    return list(issues)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=int, default=1)
    parser.add_argument("--no-fiber-confirmed", action="store_true", required=True)
    parser.add_argument("--password-stdin", action="store_true")
    args = parser.parse_args()
    if args.run < 1:
        parser.error("use a positive run number")
    tag = f"{IMAGE.name}-qualify-{args.run}"
    if any(OUT.glob(f"{tag}-*")):
        parser.error("choose a fresh run number")

    build = load("stage7a4_build", STAGE / "build-pon-bosa.py")
    build.verify()
    prev = load("stage7a3_qualify", ROOT / "port/stage7a3_pon_bosa/qualify-stage7a3.py")
    board = prev.load("stage7a4_board", "port/stage6m_hw_offload/bringup/qualify-stage6m.py")
    board.control.verify_backups()
    perf = prev.load("stage7a4_perf", "port/stage6p_wifi_perf/qualify-perf.py")
    password = (sys.stdin.readline().rstrip("\r\n") if args.password_stdin
                else getpass("Wired fixture SSH password: "))
    old_preflight = prev.preflight
    old_optical = prev.optical_evidence
    old_network = prev.qualify_network

    def preflight(console):
        old_preflight(console)
        level, = prev.uboot_words(console, 0x10109050, 1)
        if not level & 4:
            raise RuntimeError("U-Boot GPIO A[2] input did not read high")

    def optical(guard, out, run_tag):
        issues = old_optical(guard, out, run_tag)
        issues.extend(collect_series(prev, guard, run_tag))
        return list(dict.fromkeys(issues))

    def network(*arguments):
        old_network(*arguments)
        report = (OUT / f"{tag}-nft-ft.txt").read_bytes()
        polls = re.findall(rb"(?m)^DDM_POLL_OK\r?$", report)
        if len(polls) < 5:
            raise RuntimeError(f"Expected five concurrent DDM polls, captured {len(polls)}")

    with (perf.remote.connect(password) as client,
          patch.multiple(prev, OUT=OUT, IMAGE=IMAGE, preflight=preflight,
                         check_ddm=check_sample, optical_evidence=optical,
                         qualify_network=network)):
        perf.remote.PinnedHostKey().missing_host_key(client, perf.remote.HOST,
                                                     client.get_transport().get_remote_server_key())
        prev.qualify_board(board, perf, tag, client, password)


if __name__ == "__main__":
    main()
