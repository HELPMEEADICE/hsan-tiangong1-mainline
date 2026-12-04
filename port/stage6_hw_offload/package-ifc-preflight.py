"""Build the read-only probe and add it to the local WID 2007 RAM image."""

import argparse
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory


STAGE = Path(__file__).resolve().parent
TFTP = STAGE.parents[1] / "tftp/stage6_hw_offload"
SOURCE = TFTP / "wid2007"
TARGET = TFTP / "wid2007-preflight"
INITRD = "uInitrd-hbmb-stage6b-wifi"
READER = "ifc-preflight"
FILES = (INITRD, "uImage-hbmb-stage6b-wifi", "hsan-tiangong1-hbmb-stage6b-wifi.dtb",
         "kernel-hbmb-stage6f.config")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cc", default=os.environ.get("BUSYBOX_CC", "arm-linux-musleabi-gcc"),
                        help="Path to a compiler that links static ARM EABI user programs")
    args = parser.parse_args()

    spec = spec_from_file_location("ram_pack", STAGE / "package-stock-lan.py")
    pack = module_from_spec(spec)
    spec.loader.exec_module(pack)
    manifest = dict(reversed(line.split()) for line in
                    (SOURCE / "SHA256SUMS").read_text(encoding="ascii").splitlines())
    files = {}
    for name in FILES:
        data = (SOURCE / name).read_bytes()
        if sha256(data).hexdigest() != manifest.get(name):
            raise RuntimeError(f"WID 2007 RAM baseline hash mismatch for {name}")
        files[name] = data

    with TemporaryDirectory(prefix="hbmb-ifc-") as scratch:
        binary = Path(scratch) / READER
        subprocess.run((args.cc, "-D_FILE_OFFSET_BITS=64", "-march=armv7-a", "-mtune=cortex-a9",
                        "-static", "-Os", "-Wall", "-Wextra", "-Werror", str(STAGE / f"{READER}.c"),
                        "-o", str(binary)), check=True)
        files[READER] = binary.read_bytes()
    data = files[READER]
    if not data.startswith(b"\x7fELF\x01\x01\x01") or int.from_bytes(data[18:20], "little") != 40:
        raise RuntimeError("IFC probe compiler did not produce a little-endian ARM ELF")

    header, archive = pack.unpack_image(files[INITRD])
    entries = list(pack.unpack_entries(archive))
    name = f"bin/{READER}"
    if name in {path for path, _, _ in entries}:
        raise RuntimeError("IFC probe pathname already exists in the verified RAM image")
    trailer = entries[-1][1]
    entry = pack.newc_file(name, data, 10000, 0o100755)
    updated = archive[:trailer] + entry + archive[trailer:]
    updated_paths = {path: payload for path, _, payload in pack.unpack_entries(updated)}
    if updated_paths.get(name) != data:
        raise RuntimeError("IFC probe did not survive initramfs packaging")
    files[INITRD] = pack.pack_image(header, updated)
    TARGET.mkdir(parents=True, exist_ok=True)
    for name, data in files.items():
        (TARGET / name).write_bytes(data)
    (TARGET / "SHA256SUMS").write_text(
        "".join(f"{sha256(data).hexdigest()}  {name}\n" for name, data in sorted(files.items())),
        encoding="ascii", newline="\n",
    )


if __name__ == "__main__":
    main()
