"""Qualify the isolated Stage 6h CPU path using the existing RAM bench."""

import argparse
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import re
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[3]
OUT = ROOT / "analysis/stage6h_hw_offload"
TFTP = ROOT / "tftp/stage6h_hw_offload"
IMAGE = TFTP / "stage0"
BASE = ROOT / "tftp/stage6f_wifi/compat"

spec = spec_from_file_location("stage6f_profile", ROOT / "port/stage6f_wifi/profile.py")
profile = module_from_spec(spec)
spec.loader.exec_module(profile)
previous, stock = profile.previous, profile.stock


def verify_radio(console, read, tag, mib, native, snapshot_active, direction):
    result = profile_measure(console, read, tag, mib, native, snapshot_active, direction)
    raw = (OUT / f"{tag}.txt").read_bytes()
    timeouts = re.findall(rb"(?m)^queued \d+ inflight \d+ sent \d+ failed \d+ timeouts (\d+)", raw)
    if not timeouts:
        raise RuntimeError(f"No TX timeout counters for {tag}")
    diagnostics = read(console, "dmesg | grep -Ei 'WID 2007|HCC data .*timeout|TX ADDBA' || true")
    (OUT / f"{tag}-timing.txt").write_bytes(diagnostics)
    if any(int(value) for value in timeouts):
        raise RuntimeError(f"Nonzero absolute TX timeout counter in {tag}")
    if "-5g" in tag:
        replay = re.search(rb"(?m)^<\d+>.*WID 2007 submitted after CCMP data RX for peer (\d+)", diagnostics)
        ba = re.search(rb"(?m)^<\d+>.*TX ADDBA peer (\d+) TID 0 window 256 status 0", diagnostics)
        if not replay or not ba or replay[1] != ba[1] or replay.start() >= ba.start():
            raise RuntimeError(f"Missing ordered post-CCMP WID 2007 and TX BA evidence in {tag}")
    return result


profile_measure = profile.measure


def audit(console):
    boot = stock.boot(console, BASE, previous.MAIN_FILES, rb"(?m)^" + stock.SHELL)
    try:
        stock.watchdog_open(console)
        profile.stage6b.check_watchdog(console)
        locks = previous.main_read(console, "cat /proc/mounts")
        if re.search(rb"(?m)^(?:/dev/(?:mtd|ubi)|ubi\d+:)", locks):
            raise RuntimeError("The audit image mounted a flash filesystem")
        previous.audit_and_regress(console, boot, True)
    finally:
        previous.return_to_bootloader(console)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("5g", "2g", "audit"))
    parser.add_argument("--mib", type=int)
    parser.add_argument("--run", type=int, default=1)
    args = parser.parse_args()
    mib = args.mib if args.mib is not None else (100 if args.mode == "5g" else 50)
    if min(mib, args.run) < 1:
        parser.error("--mib and --run must be positive")
    tag = f"stage0-{args.mode}-{args.run}"
    logfile = OUT / f"{tag}-board.log"
    if logfile.exists():
        parser.error("use a new --run to preserve the existing evidence")
    stock.verify_manifest(BASE if args.mode == "audit" else IMAGE, "SHA256SUMS")
    # Serve the existing baseline for audit without copying or writing it.
    tftp_root = TFTP.parent
    try:
        with stock.ram_session(tftp_root, logfile) as console:
            previous.return_to_bootloader(console)
            with patch.object(previous, "TFTP", tftp_root), patch.object(profile, "OUT", OUT):
                console.transfer = lambda address, image: previous.transfer(console, address, image)
                if args.mode == "audit":
                    audit(console)
                else:
                    five_ghz = args.mode == "5g"
                    diagnostics = ("replay-sta-caps-2007",) if five_ghz else ()
                    with patch.object(profile, "measure", verify_radio):
                        profile.mainline_run(console, IMAGE, args.mode, mib, tag, False, False,
                                             False, diagnostics, five_ghz, five_ghz, "both")
    finally:
        with stock.ram_session(tftp_root, OUT / "uboot-confirmed.log") as console:
            console.send(b"\x03", "Independently verify the U-Boot prompt")
            console.wait_for(stock.UBOOT, 5, stop_autoboot=True)


if __name__ == "__main__":
    main()
