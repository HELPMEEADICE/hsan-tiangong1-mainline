"""Append the Stage 6e probes to known RAM-only images and record hashes."""

import argparse
import gzip
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct
from zlib import crc32


PORT = Path(__file__).resolve().parent
ROOT = PORT.parents[1]
TFTP = ROOT / "tftp"
SOURCE = TFTP / "stage6d_wifi"
TARGET = TFTP / "stage6e_wifi"
MAIN = ("uImage-hbmb-stage6b-wifi", "hsan-tiangong1-hbmb-stage6b-wifi.dtb",
        "uInitrd-hbmb-stage6b-wifi")
STOCK = ("stock510.uImage", "stock510-isolated.dtb", "stock510.uInitrd")

spec = spec_from_file_location("ram_cpio", ROOT / "port/stage6c_wifi/package-mainline-probe.py")
ram_cpio = module_from_spec(spec)
spec.loader.exec_module(ram_cpio)


def write_manifest(path, files):
    path.write_text("".join(f"{sha256(file.read_bytes()).hexdigest()}  "
                            f"{file.relative_to(path.parent).as_posix()}\n" for file in files),
                    encoding="ascii", newline="\n")


def extend_initrd(image, extras):
    header, data = bytearray(image[:64]), image[64:]
    if (header[:4] != b"\x27\x05\x19\x56" or header[28:32] != b"\x05\x02\x03\x01" or
            struct.unpack_from(">I", header, 12)[0] != len(data) or
            struct.unpack_from(">I", header, 24)[0] != crc32(data)):
        raise ValueError("Invalid original ARM Linux gzip ramdisk")
    archive = b"".join(ram_cpio.cpio_entry(f"bin/{name}", body, 0o100755, inode)
                       for inode, (name, body) in enumerate(extras.items(), 1))
    archive += ram_cpio.cpio_entry("TRAILER!!!", b"", 0, len(extras) + 1)
    data += gzip.compress(archive, mtime=0)
    struct.pack_into(">I", header, 4, 0)
    struct.pack_into(">I", header, 12, len(data))
    struct.pack_into(">I", header, 24, crc32(data))
    struct.pack_into(">I", header, 4, crc32(header))
    return bytes(header) + data


def package(source, destination, names, trace_kernel=None):
    expected = dict(reversed(line.split()) for line in (source / "SHA256SUMS").read_text().splitlines())
    images = {name: (source / name).read_bytes() for name in names}
    for name, data in images.items():
        if sha256(data).hexdigest() != expected[name]:
            raise ValueError(f"Input SHA-256 mismatch for {source.name}/{name}")
    extras = {"wcpu-mem": (TARGET / "wcpu-mem").read_bytes(),
              "busybox-stage6e": (TARGET / "wcpu-transfer").read_bytes()}
    extras.update({f"stage6e-{name}": (PORT / name).read_bytes().replace(b"\r\n", b"\n")
                   for name in ("snapshot.sh", "ipc-trace.sh")})
    images[names[2]] = extend_initrd(images[names[2]], extras)
    if trace_kernel:
        images[names[0]] = trace_kernel.read_bytes()

    destination.mkdir(exist_ok=True)
    for name, data in images.items():
        (destination / name).write_bytes(data)
    write_manifest(destination / "SHA256SUMS", [destination / name for name in images])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--trace-kernel", type=Path)
    parser.add_argument("--link-peer-kernel", type=Path)
    parser.add_argument("--release-kernel", type=Path)
    args = parser.parse_args()
    package(SOURCE / "stock", TARGET / "stock", STOCK)
    package(SOURCE / "mainline", TARGET / "mainline", MAIN, args.trace_kernel)
    if args.link_peer_kernel:
        package(SOURCE / "mainline", TARGET / "link-peer", MAIN, args.link_peer_kernel)
    if args.release_kernel:
        package(SOURCE / "mainline", TARGET / "release", MAIN, args.release_kernel)
    write_manifest(TARGET / "SHA256SUMS", sorted(path for path in TARGET.rglob("*") if path.is_file()
                                                and path != TARGET / "SHA256SUMS"))


if __name__ == "__main__":
    main()
