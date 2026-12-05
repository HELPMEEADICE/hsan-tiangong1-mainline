"""Run the Stage 6j CPU-only radio and board regression on a mainline RAM image."""

import argparse
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import re
import sys
from unittest.mock import patch


STAGE = Path(__file__).resolve().parent
ROOT = STAGE.parents[1]
OUT = ROOT / "analysis/stage6j_hw_offload"
TFTP = ROOT / "tftp"
IMAGE = TFTP / "stage6j_hw_offload/napt-queue-probe"


def load(name, path):
    spec = spec_from_file_location(name, path)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


control = load("stage6j_ifc", STAGE / "qualify-ifc.py")
legacy = load("stage6i_cpu", ROOT / "port/stage6i_hw_offload/qualify-cpu.py")


def routed(args):
    path = ROOT / "port/stage6h_hw_offload/stage0/routed-baseline.py"
    route = load("stage6j_route", path)
    original_measure = route.measure

    def measure(console, read, report, client, password):
        if args.queue_probe:
            route.previous.wait_for_lease(console, read)
            output = read(console, "hostapd_cli -p /tmp/hostapd all_sta")
            station = re.findall(rb"(?mi)^((?:[\da-f]{2}:){5}[\da-f]{2})\r?$", output)
            if len(station) != 1:
                raise RuntimeError("Expected one associated AX211 for the WCPU queue query")
            before = control.guarded(console, f"( printf 'query-wcpu-tx-empty %s\\n' {station[0].decode()} "
                                     f">{route.profile.bench.BRINGUP} ); status=$?; "
                                     "echo wcpu_queue_query_status=$status; "
                                     "dmesg | grep 'WCPU TX software queue' || true")
            route.save(report, "WCPU software-queue query on CPU baseline", before)
        return original_measure(console, read, report, client, password)

    argv = [str(path), "--run", str(args.run)]
    if args.password_stdin:
        argv.append("--password-stdin")
    with (patch.object(sys, "argv", argv),
          patch.multiple(route, OUT=OUT, IMAGE=args.image, measure=measure),
          patch.object(route.profile.stage6b, "check_watchdog", legacy.max_watchdog)):
        route.main()


def he20(args):
    tag = f"cpu-2g-{args.run}"
    board_log = OUT / f"{tag}-board.log"
    boot_log = OUT / f"{tag}-uboot-confirmed.log"
    if any(OUT.glob(f"{tag}*")):
        raise ValueError("Use a new 2 GHz run number")
    profile, previous, stock = legacy.profile, legacy.previous, legacy.stock
    try:
        with (stock.ram_session(TFTP, board_log) as console,
              patch.object(previous, "TFTP", TFTP), patch.object(legacy.qualify, "OUT", OUT),
              patch.multiple(profile, OUT=OUT, measure=legacy.qualify.verify_radio),
              patch.object(profile.stage6b, "check_watchdog", legacy.max_watchdog)):
            previous.return_to_bootloader(console)
            console.transfer = lambda address, image: previous.transfer(console, address, image)
            profile.mainline_run(console, args.image, "2g", 16, tag, True, False, False,
                                 (), False, False, "both")
    finally:
        with stock.ram_session(TFTP, boot_log) as console:
            console.send(b"\x03", "Independently verify the U-Boot prompt")
            console.wait_for(stock.UBOOT, 5, stop_autoboot=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("band", choices=("5g", "2g"))
    parser.add_argument("--run", type=int, required=True)
    parser.add_argument("--image", type=Path, default=IMAGE)
    parser.add_argument("--password-stdin", action="store_true")
    parser.add_argument("--queue-probe", action="store_true", help="query association on the probe build")
    args = parser.parse_args()
    args.image = args.image.resolve()
    if args.run < 1 or not args.image.is_relative_to(TFTP) or (args.queue_probe and args.band != "5g"):
        parser.error("use a positive run, a RAM image under TFTP and query only on an associated 5 GHz AP")
    control.verify_backups()
    legacy.stock.verify_manifest(args.image, "SHA256SUMS")
    if args.band == "5g":
        routed(args)
    else:
        he20(args)


if __name__ == "__main__":
    main()
