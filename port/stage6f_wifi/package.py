"""Package a Stage 6f kernel and DTB with the verified Stage 6e RAM initramfs."""

import argparse
from hashlib import sha256
from pathlib import Path
import shutil


ROOT = Path(__file__).resolve().parents[2]
TFTP = ROOT / "tftp/stage6f_wifi"
BASELINE = ROOT / "tftp/stage6e_wifi/release"
INITRD = "uInitrd-hbmb-stage6b-wifi"
IMAGES = ("uImage-hbmb-stage6b-wifi", "hsan-tiangong1-hbmb-stage6b-wifi.dtb", INITRD)


def manifest(directory, paths):
    lines = [f"{sha256(path.read_bytes()).hexdigest()}  {path.relative_to(directory).as_posix()}\n"
             for path in paths]
    (directory / "SHA256SUMS").write_text("".join(lines), encoding="ascii", newline="\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    directory = args.directory.resolve()
    if not directory.is_relative_to(TFTP.resolve()) or directory == TFTP.resolve():
        parser.error("package directory must be inside tftp/stage6f_wifi")
    expected = dict(reversed(line.split()) for line in (BASELINE / "SHA256SUMS").read_text().splitlines())
    source = BASELINE / INITRD
    if sha256(source.read_bytes()).hexdigest() != expected[INITRD]:
        raise RuntimeError("Stage 6e initramfs failed SHA-256 verification")
    shutil.copyfile(source, directory / INITRD)
    manifest(directory, [directory / name for name in IMAGES])
    manifest(TFTP, sorted(path for path in TFTP.rglob("*") if path.is_file() and path != TFTP / "SHA256SUMS"))


if __name__ == "__main__":
    main()
