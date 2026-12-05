"""Repeat CPU-only Wi-Fi and board regressions from Stage 6h RAM images."""

import argparse
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import sys
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "analysis/stage6i_hw_offload"
TFTP = ROOT / "tftp"
IMAGE = TFTP / "stage6h_hw_offload/stage0"
spec = spec_from_file_location("stage6h_qualify", ROOT / "port/stage6h_hw_offload/stage0/qualify.py")
qualify = module_from_spec(spec)
spec.loader.exec_module(qualify)
profile, previous, stock = qualify.profile, qualify.previous, qualify.stock


def max_watchdog(console):
    # With the mainline 50 MHz conversion and the calibrated ~48 MHz counter,
    # an immediate >=40-second read can only come from the maximum TOP.
    directory = "/sys/class/watchdog/watchdog0"
    stock.shell(console, f'printf . >&9 && test "$(cat {directory}/state)" = active && '
                f'grep -qx DRIVER=dw_wdt {directory}/device/uevent && '
                f'left=$(cat {directory}/timeleft) && test "$left" -ge 40 && echo max_top_timeleft=$left')


def routed_test(run):
    path = ROOT / "port/stage6h_hw_offload/stage0/routed-baseline.py"
    module_spec = spec_from_file_location("stage6h_route", path)
    route = module_from_spec(module_spec)
    module_spec.loader.exec_module(route)
    with (patch.object(route, "OUT", OUT), patch.object(sys, "argv", [str(path), "--run", str(run)]),
          patch.object(route.profile.stage6b, "check_watchdog", max_watchdog)):
        route.main()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=int, required=True)
    parser.add_argument("--mib", type=int, default=16)
    parser.add_argument("--routed", action="store_true", help="5 GHz CPU routing, fixed 100 MiB each direction")
    args = parser.parse_args()
    if args.routed:
        routed_test(args.run)
        return
    tag = f"cpu-2g-{args.run}"
    logfile = OUT / f"{tag}-board.log"
    if min(args.run, args.mib) < 1 or logfile.exists():
        parser.error("use a positive unused run number and transfer size")
    stock.verify_manifest(IMAGE, "SHA256SUMS")
    try:
        with stock.ram_session(TFTP, logfile) as console:
            previous.return_to_bootloader(console)
            console.transfer = lambda address, image: previous.transfer(console, address, image)
            with (patch.object(previous, "TFTP", TFTP), patch.object(qualify, "OUT", OUT),
                  patch.object(profile, "OUT", OUT), patch.object(profile, "measure", qualify.verify_radio),
                  patch.object(profile.stage6b, "check_watchdog", max_watchdog)):
                profile.mainline_run(console, IMAGE, "2g", args.mib, tag, True, False, False,
                                     (), False, False, "both")
    finally:
        with stock.ram_session(TFTP, OUT / f"{tag}-uboot-confirmed.log") as console:
            console.send(b"\x03", "Independently verify the U-Boot prompt")
            console.wait_for(stock.UBOOT, 5, stop_autoboot=True)


if __name__ == "__main__":
    main()
