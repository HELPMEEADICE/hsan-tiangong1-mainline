"""Build the Stage 6h NAPT/IFC RAM image and packet capture helper."""

from getpass import getpass
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import sys


STAGE = Path(__file__).resolve().parent
ROOT = STAGE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import remote


TFTP = ROOT / "tftp/stage6h_hw_offload"
TARGET = TFTP / "stage1"
BASE = TFTP / "stage0"
INITRD = "uInitrd-hbmb-stage6b-wifi"
CAPTURE = "ifc-capture"
REMOTE_STAGE = "port/stage6h_hw_offload/stage1"
REMOTE_IMAGES = "build/stage6h_hw_offload/stage1/images"
FILES = ("uImage-hbmb-stage6b-wifi", "hsan-tiangong1-hbmb-stage6b-wifi.dtb",
         "kernel-hbmb-stage6f.config", CAPTURE, "SHA256SUMS")


def verify(directory):
    for line in (directory / "SHA256SUMS").read_text(encoding="ascii").splitlines():
        expected, name = line.split()
        if sha256((directory / name).read_bytes()).hexdigest() != expected:
            raise RuntimeError(f"SHA-256 mismatch for {directory / name}")


def package():
    spec = spec_from_file_location("ram_pack", ROOT / "port/stage6_hw_offload/package-stock-lan.py")
    pack = module_from_spec(spec)
    spec.loader.exec_module(pack)
    header, archive = pack.unpack_image((BASE / INITRD).read_bytes())
    entries = list(pack.unpack_entries(archive))
    helper = (TARGET / CAPTURE).read_bytes()
    name = f"bin/{CAPTURE}"
    if any(path == name for path, _, _ in entries):
        raise RuntimeError("The capture helper already exists in the baseline initramfs")
    trailer = entries[-1][1]
    updated = archive[:trailer] + pack.newc_file(name, helper, 10000, 0o100755) + archive[trailer:]
    if {path: data for path, _, data in pack.unpack_entries(updated)}.get(name) != helper:
        raise RuntimeError("Could not verify the added capture helper in the initramfs")
    payload = pack.pack_image(header, updated)
    (TARGET / INITRD).write_bytes(payload)
    with (TARGET / "SHA256SUMS").open("a", encoding="ascii", newline="\n") as manifest:
        manifest.write(f"{sha256(payload).hexdigest()}  {INITRD}\n")


def main():
    verify(BASE)
    inputs = tuple(STAGE / name for name in ("build.sh", "hsan-pie-stage1.patch",
                   "hsan-tiangong1-hbmb-stage6h-stage1.dts", f"{CAPTURE}.c"))
    with remote.connect(getpass("Build server SSH password: ")) as client:
        if remote.run(client, f"cd ~/tiangong1-mainline && mkdir -p {REMOTE_STAGE}"):
            raise RuntimeError("Could not create the Stage 6h remote build directory")
        remote.upload(client, inputs, REMOTE_STAGE)
        if remote.run(client, f"cd ~/tiangong1-mainline && bash {REMOTE_STAGE}/build.sh"):
            raise RuntimeError("Stage 6h NAPT/IFC RAM image failed to build")
        remote.download(client, [f"{REMOTE_IMAGES}/{name}" for name in FILES], TARGET)
    verify(TARGET)
    package()
    verify(TARGET)


if __name__ == "__main__":
    main()
