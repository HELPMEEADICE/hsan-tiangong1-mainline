"""Add the read-only TX sampler to a Stage 6b diagnostic initrd copy."""

import argparse
import gzip
from hashlib import sha256
from pathlib import Path
import struct
from zlib import crc32


KERNEL = "uImage-hbmb-stage6b-wifi"
DTB = "hsan-tiangong1-hbmb-stage6b-wifi.dtb"
INITRD = "uInitrd-hbmb-stage6b-wifi"


def cpio_entry(name, data, mode, inode):
    path = name.encode("ascii") + b"\0"
    fields = (inode, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(path), 0)
    header = b"070701" + b"".join(f"{value:08x}".encode() for value in fields) + path
    return header + bytes(-len(header) % 4) + data + bytes(-len(data) % 4)


def verified_inputs(directory, names):
    manifest = (directory / "SHA256SUMS").read_text(encoding="ascii")
    expected = {name: digest for digest, name in (line.split() for line in manifest.splitlines())}
    inputs = {name: (directory / name).read_bytes() for name in names}
    for name, data in inputs.items():
        if sha256(data).hexdigest() != expected[name]:
            raise ValueError(f"Input SHA-256 mismatch for {directory / name}")
    return inputs


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path, help="Stage 6b artifact directory")
    parser.add_argument("reader", type=Path, help="ARM tx-peek binary")
    parser.add_argument("target", type=Path, help="new output directory")
    parser.add_argument("--kernel-dir", type=Path, help="replace the baseline kernel and DTB with a probe build")
    args = parser.parse_args()
    if args.target.resolve() == args.baseline.resolve() or (
            args.kernel_dir and args.target.resolve() == args.kernel_dir.resolve()):
        parser.error("the output directory must be separate from the inputs")

    inputs = verified_inputs(args.baseline, (KERNEL, DTB, INITRD))
    if args.kernel_dir:
        inputs.update(verified_inputs(args.kernel_dir, (KERNEL, DTB)))
    header, data = bytearray(inputs[INITRD][:64]), inputs[INITRD][64:]
    if header[:4] != b"\x27\x05\x19\x56" or header[28:32] != b"\x05\x02\x03\x01":
        raise ValueError("Stage 6b initrd is not a legacy ARM Linux gzip ramdisk")
    reader = args.reader.read_bytes()
    archive = cpio_entry("bin/tx-peek", reader, 0o100755, 1) + cpio_entry("TRAILER!!!", b"", 0, 2)
    data += gzip.compress(archive, mtime=0)
    header[4:8] = bytes(4)
    struct.pack_into(">I", header, 12, len(data))
    struct.pack_into(">I", header, 24, crc32(data))
    struct.pack_into(">I", header, 4, crc32(header))
    inputs[INITRD] = bytes(header) + data
    args.target.mkdir(parents=True, exist_ok=True)
    for name, content in inputs.items():
        (args.target / name).write_bytes(content)
    manifest = "".join(f"{sha256(content).hexdigest()}  {name}\n" for name, content in inputs.items())
    (args.target / "SHA256SUMS").write_text(manifest, encoding="ascii", newline="\n")


if __name__ == "__main__":
    main()
