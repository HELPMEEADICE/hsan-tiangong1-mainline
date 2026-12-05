"""Verify the relocated IMEM on the 6.18.65 RAM bench with threads paused."""

import argparse
import importlib.util
from pathlib import Path
import re
import sys
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[3]
TFTP = ROOT / "tftp"
OUT = ROOT / "analysis/stage6l_hw_offload"
IMAGE = TFTP / "stage6l_hw_offload/mainline-reloc"
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location(
    "stage6k_fermion", ROOT / "port/stage6k_hw_offload/woe/qualify-fermion.py")
preflight = importlib.util.module_from_spec(spec)
spec.loader.exec_module(preflight)
stock, previous, control = preflight.stock, preflight.previous, preflight.control
EXPECTED = {
    "relocated": b"1872f64479620ca2d1a7c9b27496e0b058084ce91b5da63b2d954b7d6a23145a",
    "visible": b"80d450ae5b6a2e39eddb1c2dd97f43bb80ad103de4be1af35d616953a6076035",
}


def qualify(console, image, probe_cop):
    for name in ("fermion-status", "fermion-prepare", "mainline-reloc-imem",
                 "fermion-unrelocated-imem.bin"):
        preflight.verify_fixture(console, image, name)
    if preflight.sample(console) != b"INIT_INCOMPLETE":
        raise RuntimeError("The cold Quark state was not observed")
    prepared = control.guarded(console, "/bin/fermion-prepare --cold-prepare")
    if not re.search(rb"(?m)^FERMION_INIT_READY_ALL\r?$", prepared):
        raise RuntimeError("Quark cold init was not acknowledged")
    output = control.guarded(console, "/bin/mainline-reloc-imem")
    if not re.search(rb"(?m)^STAGE6L_IMEM visible_rows=2268 word_mismatches=0\r?$", output):
        raise RuntimeError("The IMEM instruction/parity comparison failed")
    threads = re.findall(rb"(?m)^STAGE6L_THREAD ([0-7]) status=0x0*c7fff npc=0\r?$", output)
    if threads != [str(i).encode() for i in range(8)] * 2:
        raise RuntimeError("All eight thread states must remain at cold wait_npkt")
    hashes = control.guarded(console,
        "sha256sum /tmp/stage6l-fermion-relocated.bin /tmp/stage6l-fermion-visible.bin")
    for name, digest in EXPECTED.items():
        path = f"/tmp/stage6l-fermion-{name}.bin".encode()
        if not re.search(rb"(?m)^" + digest + rb"  " + re.escape(path) + rb"\r?$", hashes):
            raise RuntimeError(f"Independent SHA-256 mismatch for {name}")
    console.note("Runtime relocation and all 2,268 bus-visible IMEM rows verified")
    if probe_cop:
        preflight.verify_fixture(console, image, "mainline-cop-probe")
        output = control.guarded(console, "/bin/mainline-cop-probe")
        if b"STAGE6L_COP_SRAM_MATCH 8 words verified and restored; Quark paused" not in output:
            raise RuntimeError("The COP payload window did not deliver the expected SRAM data")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=int, required=True)
    parser.add_argument("--cop", action="store_true")
    parser.add_argument("--revision", type=int, default=1)
    args = parser.parse_args()
    if args.revision < 1 or (args.revision > 1 and not args.cop):
        parser.error("revision must be positive and requires --cop when greater than 1")
    suffix = f"-v{args.revision}" if args.revision > 1 else ""
    image = IMAGE.with_name("mainline-cop" + suffix) if args.cop else IMAGE
    stem = f"{image.name}-{args.run}"
    logs = [OUT / f"{stem}-{suffix}.log" for suffix in ("board", "uboot-confirmed")]
    if args.run < 1 or any(log.exists() for log in logs):
        parser.error("use a positive, unused run number")
    control.verify_backups()
    stock.verify_manifest(image, "SHA256SUMS")
    try:
        with stock.ram_session(TFTP, logs[0]) as console, patch.object(previous, "TFTP", TFTP):
            previous.return_to_bootloader(console)
            console.transfer = lambda address, image: previous.transfer(console, address, image)
            stock.boot(console, image, previous.MAIN_FILES, rb"(?m)^" + stock.SHELL)
            try:
                stock.watchdog_open(console)
                stock.shell(console, "dmesg -n 4; uname -r")
                qualify(console, image, args.cop)
            finally:
                try:
                    stock.nand_audit(console)
                finally:
                    previous.return_to_bootloader(console)
    finally:
        with stock.ram_session(TFTP, logs[1]) as console:
            console.send(b"\x03", "Independently verify the U-Boot prompt")
            console.wait_for(stock.UBOOT, 5, stop_autoboot=True)


if __name__ == "__main__":
    main()
