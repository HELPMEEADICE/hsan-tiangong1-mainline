"""Repeat the calibrated mainline NAPT BAR/IFC control on the Stage 6j bench."""

import argparse
from hashlib import file_digest
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import sys
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "analysis/stage6j_hw_offload"
TFTP = ROOT / "tftp"
CONTROL_IMAGE = TFTP / "stage6h_hw_offload/stage2/mainline-watchdog-calibration"
PARTITIONS = ("enva.bin", "rootfsa.bin", "pstore.bin", "exapp.bin")
WATCHDOG = "/sys/class/watchdog/watchdog0"
REGISTERS = "/sys/kernel/debug/10128000.watchdog/registers"
IFC = ROOT / "port/stage6h_hw_offload/stage1/qualify.py"

spec = spec_from_file_location("stage6h_ifc", IFC)
bench = module_from_spec(spec)
spec.loader.exec_module(bench)


def guarded(console, command):
    guard = (
        f'grep -qx DRIVER=dw_wdt {WATCHDOG}/device/uevent && '
        f'test "$(cat {WATCHDOG}/state)" = active && '
        f'test "$(cat {WATCHDOG}/timeout)" = 42 && '
        f'before=$(cat {WATCHDOG}/timeleft) && printf . >&9 && '
        f'after=$(cat {WATCHDOG}/timeleft) && '
        f'(test -r {REGISTERS} || mount -t debugfs debugfs /sys/kernel/debug) && '
        'cr= torr= && '
        'while read -r name equals word; do '
        'case "$name:$equals" in cr:=) cr=$word;; torr:=) torr=$word;; esac; '
        f'done <{REGISTERS} && '
        'echo "dw_wdt CR=$cr TORR=$torr timeleft=$before,$after" && '
        '{ case "$cr" in 0x*[13579bBdDfF]) true;; *) false;; esac; } && '
        '{ case "$torr" in 0x0000000[fF]) true;; *) false;; esac; } && '
        'test "$after" -ge 40 && test "$after" -ge "$before"'
    )
    return bench.stock.shell(console, f"{guard} && ( {command} )", 16)


def verify_backups():
    entries = dict(reversed(line.split()) for line in
                   (ROOT / "backup/SHA256SUMS.txt").read_text(encoding="ascii").splitlines())
    for name in PARTITIONS:
        with (ROOT / "backup" / name).open("rb") as source:
            digest = file_digest(source, "sha256").hexdigest()
        if digest != entries[name]:
            raise RuntimeError(f"Backup SHA-256 differs for {name}")


def boot_checks(console, *args, **kwargs):
    bench.stock.shell(console, f"if test -r {REGISTERS}; then umount /sys/kernel/debug; fi")
    return original_boot_checks(console, *args, **kwargs)


original_boot_checks = bench.previous.bench.boot_checks


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=int, required=True)
    parser.add_argument("--image", type=Path, default=CONTROL_IMAGE)
    parser.add_argument("--password-stdin", action="store_true")
    parser.add_argument("--regression", action="store_true")
    args = parser.parse_args()
    args.image = args.image.resolve()
    if args.run < 1 or not args.image.is_relative_to(TFTP):
        parser.error("use a positive run and an image directory under TFTP")
    verify_backups()
    OUT.mkdir(parents=True, exist_ok=True)
    stem = f"stage1-{args.run}"
    if any(OUT.glob(f"{stem}.*")) or any(OUT.glob(f"{stem}-*")):
        parser.error("use a new run number to retain existing evidence")
    argv = [str(IFC), "--run", str(args.run)]
    if args.password_stdin:
        argv.append("--password-stdin")
    if args.regression:
        argv.append("--regression")
    with (patch.object(sys, "argv", argv),
          patch.object(bench.previous.bench, "boot_checks", boot_checks),
          patch.multiple(bench, OUT=OUT, TFTP=TFTP, IMAGE=args.image, board_command=guarded)):
        bench.main()


if __name__ == "__main__":
    main()
