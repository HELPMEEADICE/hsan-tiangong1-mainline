"""Repeat the Stage 6g WID 2007 CPU-path tests on a Windows HBMB bench."""

import argparse
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import re
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
TFTP = ROOT / "tftp/stage6_hw_offload"
OUT = ROOT / "analysis/stage6_hw_offload"
READER = "ifc-preflight"


def load_profile():
    spec = spec_from_file_location("stage6f_profile", ROOT / "port/stage6f_wifi/profile.py")
    profile = module_from_spec(spec)
    spec.loader.exec_module(profile)
    return profile


def main():
    profile = load_profile()
    previous, stock = profile.previous, profile.stock
    parser = argparse.ArgumentParser(description=__doc__)
    previous.add_connection_arguments(parser)
    parser.add_argument("mode", choices=("control", "replay", "fallback-2g"))
    parser.add_argument("--mib", type=int, choices=range(1, 101), metavar="1..100")
    parser.add_argument("--backup", type=Path, default=ROOT / "backup",
                        help="directory containing the local NAND SHA256SUMS.txt")
    parser.add_argument("--regression", action="store_true")
    parser.add_argument("--ifc-preflight", action="store_true")
    options = parser.parse_args()
    if options.host_ip == options.board_ip:
        parser.error("--host-ip and --board-ip must be distinct")
    options.band = "2g" if options.mode == "fallback-2g" else "5g"
    options.mib = options.mib or (50 if options.band == "2g" else 100)
    options.diagnostic = ("replay-sta-caps-2007",) if options.mode == "replay" else ()
    options.snapshots = options.split_irq = options.band == "5g"
    options.nand_only = options.regression_only = False
    options.direction = "both"

    directory = TFTP / ("wid2007-preflight" if options.ifc_preflight else "wid2007")
    manifest = stock.verify_manifest(directory, "SHA256SUMS")
    required = set(previous.MAIN_FILES)
    if options.ifc_preflight:
        required.add(READER)
    if not required.issubset(manifest):
        parser.error(f"Incomplete RAM image manifest in {directory}")

    hashes = {}
    if options.regression:
        hashes = dict(reversed(line.split()) for line in
                      (options.backup / "SHA256SUMS.txt").read_text(encoding="ascii").splitlines())
        if any(not re.fullmatch(r"[0-9a-f]{64}", hashes.get(name + ".bin", ""))
               for name, _, _ in stock.PARTITIONS):
            parser.error("Missing or invalid partition SHA-256 in the NAND backup manifest")

    tag = f"wid2007-{options.mode}-{options.mib}mib"
    original_measure = profile.measure

    def measure(console, read, *values):
        if options.ifc_preflight:
            reader = f"/bin/{READER}"
            identity = read(console, f"sha256sum {reader}")
            expected = rf"(?m)^{manifest[READER]}\s+{reader}\r?$".encode("ascii")
            if not re.search(expected, identity):
                raise RuntimeError("IFC preflight binary differs from the verified RAM artifact")
            profile.stage6b.check_watchdog(console)
            output = read(console, f"{reader}; echo IFC_PREFLIGHT_STATUS=$?")
            (OUT / f"{tag}-ifc-preflight.txt").write_bytes(output)
            if not re.search(rb"(?m)^IFC_PREFLIGHT_STATUS=0\r?$", output):
                raise RuntimeError("IFC preflight did not complete")
        result = original_measure(console, read, *values)
        if options.mode == "replay":
            evidence = read(console, "dmesg | grep 'WID 2007 replay submitted for peer'")
            (OUT / f"{tag}-submission.txt").write_bytes(evidence)
            if not re.search(rb"(?m)^<\d>.*hsan-tg1-wifi.*WID 2007 replay submitted for peer \d+", evidence):
                raise RuntimeError("No WID 2007 submission was observed in the mainline kernel log")
        return result

    OUT.mkdir(parents=True, exist_ok=True)
    with stock.ram_session(TFTP, OUT / "board.log", options.serial_port, options.host_ip) as console:
        previous.return_to_bootloader(console)
        with patch.object(previous, "TFTP", TFTP), patch.object(profile, "OUT", OUT), \
                patch.object(profile, "measure", measure):
            console.transfer = lambda address, image: previous.transfer(console, address, image)
            profile.mainline_run(console, directory, options, tag, hashes)
    with stock.ram_session(TFTP, OUT / "uboot-confirmed.log", options.serial_port, options.host_ip) as console:
        console.send(b"\x03", "Independently verify the U-Boot prompt")
        console.wait_for(stock.UBOOT, 5, stop_autoboot=True)


if __name__ == "__main__":
    main()
