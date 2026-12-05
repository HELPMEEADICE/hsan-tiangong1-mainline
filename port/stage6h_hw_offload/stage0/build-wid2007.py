"""Build and package the WID 2007 RAM diagnostic on the pinned build host."""

import argparse
from getpass import getpass
from hashlib import sha256
from pathlib import Path
import shutil
import sys


ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
import remote


STAGE = Path(__file__).parent
BASE = ROOT / "tftp/stage6f_wifi/compat"
TARGET = ROOT / "tftp/stage6h_hw_offload/stage0"
REMOTE_RESULT = "build/stage6h_hw_offload/stage0/wid2007-images"
RAMDISK = "uInitrd-hbmb-stage6b-wifi"


def check_manifest(directory):
    for line in (directory / "SHA256SUMS").read_text(encoding="ascii").splitlines():
        expected, name = line.split()
        if sha256((directory / name).read_bytes()).hexdigest() != expected:
            raise RuntimeError(f"Image SHA-256 mismatch for {directory / name}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--password-stdin", action="store_true")
    args = parser.parse_args()
    check_manifest(BASE)
    inputs = [STAGE / "build-wid2007.sh", STAGE / "wid2007.patch",
              ROOT / "port/stage6f_wifi/compat/boot.c",
              ROOT / "port/stage6f_wifi/hsan-tiangong1-hbmb-stage6f-wifi.dts",
              BASE / "kernel-hbmb-stage6f.config"]
    files = ("uImage-hbmb-stage6b-wifi", "hsan-tiangong1-hbmb-stage6b-wifi.dtb",
             "kernel-hbmb-stage6f.config", "SHA256SUMS")
    password = sys.stdin.readline().rstrip("\r\n") if args.password_stdin else getpass("Build server SSH password: ")
    with remote.connect(password) as client:
        if remote.run(client, "cd ~/tiangong1-mainline && mkdir -p port/stage6h_hw_offload/stage0"):
            raise RuntimeError("Stage 6h remote build directory setup failed")
        remote.upload(client, inputs, "port/stage6h_hw_offload/stage0")
        if remote.run(client, "cd ~/tiangong1-mainline && bash port/stage6h_hw_offload/stage0/build-wid2007.sh"):
            raise RuntimeError("Remote WID 2007 build failed")
        remote.download(client, [f"{REMOTE_RESULT}/{name}" for name in files], TARGET)
    check_manifest(TARGET)
    shutil.copyfile(BASE / RAMDISK, TARGET / RAMDISK)
    with (TARGET / "SHA256SUMS").open("a", encoding="ascii", newline="\n") as manifest:
        manifest.write(f"{sha256((BASE / RAMDISK).read_bytes()).hexdigest()}  {RAMDISK}\n")
    check_manifest(TARGET)


if __name__ == "__main__":
    main()
