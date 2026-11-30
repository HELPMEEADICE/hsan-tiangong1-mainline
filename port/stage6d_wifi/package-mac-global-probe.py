"""Append the fixed-mask MAC Global helper to the diagnostic RAM initrd."""

import argparse
import gzip
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct
from zlib import crc32


ROOT = Path(__file__).resolve().parents[2]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path, help="Stage 6d mainline diagnostic artifacts")
    parser.add_argument("helper", type=Path, help="ARM mac-global-probe executable")
    parser.add_argument("target", type=Path, help="separate output directory")
    args = parser.parse_args()
    if args.target.resolve() == args.baseline.resolve():
        parser.error("the output directory must be separate from the inputs")

    spec = spec_from_file_location("cpio_stage6c", ROOT / "port/stage6c_wifi/package-mainline-probe.py")
    cpio = module_from_spec(spec)
    spec.loader.exec_module(cpio)
    helper = args.helper.read_bytes()
    if helper[:6] != b"\x7fELF\x01\x01" or helper[18:20] != b"\x28\x00":
        raise ValueError("Expected a little-endian ARM executable")
    inputs = cpio.verified_inputs(args.baseline, (cpio.KERNEL, cpio.DTB, cpio.INITRD))
    header, data = bytearray(inputs[cpio.INITRD][:64]), inputs[cpio.INITRD][64:]
    if header[:4] != b"\x27\x05\x19\x56" or header[28:32] != b"\x05\x02\x03\x01":
        raise ValueError("Expected a gzip legacy ARM ramdisk")
    archive = cpio.cpio_entry("bin/mac-global-probe", helper, 0o100755, 1)
    archive += cpio.cpio_entry("TRAILER!!!", b"", 0, 2)
    data += gzip.compress(archive, mtime=0)
    header[4:8] = bytes(4)
    struct.pack_into(">I", header, 12, len(data))
    struct.pack_into(">I", header, 24, crc32(data))
    struct.pack_into(">I", header, 4, crc32(header))
    inputs[cpio.INITRD] = bytes(header) + data
    inputs["mac-global-probe"] = helper
    args.target.mkdir(parents=True, exist_ok=True)
    for name, content in inputs.items():
        (args.target / name).write_bytes(content)
    manifest = "".join(f"{sha256(content).hexdigest()}  {name}\n" for name, content in inputs.items())
    (args.target / "SHA256SUMS").write_text(manifest, encoding="ascii", newline="\n")


if __name__ == "__main__":
    main()
