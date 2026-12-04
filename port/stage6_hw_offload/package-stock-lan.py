"""Add the LAN and CFE modules to the verified isolated stock RAM image."""

from hashlib import sha256
from pathlib import Path
import gzip
import struct
import subprocess
from zlib import crc32


ROOT = Path(__file__).resolve().parents[2]
BASE = ROOT / "tftp/stage6e_wifi/stock"
TARGET = ROOT / "tftp/stage6_hw_offload/stock510-lan"
SQUASHFS = ROOT / "analysis/rootfsa-squashfs.squashfs"
ARCHIVE = "stock510.uInitrd"
MODULES = (
    "hi_kmdio", "hi_kphy", "hi_kmac", "hi_kmii_misc", "hi_kpcs",
    "hi_kcapa", "hi_netif", "hi_kcfe_lrn_l2", "hi_kcfe_lrn_l3", "hi_kcfe_lrn_l4",
)


def newc_file(name, data, inode, mode):
    path = name.encode("ascii") + b"\0"
    fields = (inode, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(path), 0)
    header = b"070701" + b"".join(f"{field:08x}".encode() for field in fields) + path
    return header + bytes(-len(header) % 4) + data + bytes(-len(data) % 4)


def unpack_entries(archive):
    offset = 0
    name = None
    while offset < len(archive):
        if archive[offset:offset + 6] != b"070701":
            raise ValueError("Invalid newc header")
        size = int(archive[offset + 54:offset + 62], 16)
        name_size = int(archive[offset + 94:offset + 102], 16)
        name_start = offset + 110
        name_end = name_start + name_size
        name = archive[name_start:name_end - 1].decode("ascii")
        if archive[name_end - 1] != 0:
            raise ValueError("Invalid initramfs pathname")
        data_start = (name_end + 3) & ~3
        yield name, offset, archive[data_start:data_start + size]
        offset = (data_start + size + 3) & ~3
        if name == "TRAILER!!!":
            if size:
                raise ValueError("Invalid initramfs trailer")
            while offset < len(archive) and archive[offset] == 0:
                offset += 1
            if offset % 4:
                raise ValueError("Unaligned concatenated initramfs archive")
    if name != "TRAILER!!!":
        raise ValueError("Missing initramfs trailer")


def read_squashfs(path):
    result = subprocess.run(("7z", "x", "-so", str(SQUASHFS), path),
                            capture_output=True, check=True)
    if not result.stdout.startswith(b"\x7fELF\x01\x01\x01"):
        raise ValueError(f"Expected a little-endian ARM ELF file for {path}")
    if int.from_bytes(result.stdout[18:20], "little") != 40:
        raise ValueError(f"Expected ARM machine for {path}")
    return result.stdout


def unpack_image(original):
    magic, header_crc, _, size, _, _, data_crc = struct.unpack_from(">7I", original)
    header = bytearray(original[:64])
    header[4:8] = bytes(4)
    payload = original[64:]
    if (magic != 0x27051956 or size != len(payload) or header[28:32] != bytes((5, 2, 3, 1))
            or crc32(header) != header_crc or crc32(payload) != data_crc):
        raise ValueError("Original stock uInitrd header or CRC mismatch")
    return header, gzip.decompress(payload)


def pack_image(header, archive):
    compressed = gzip.compress(archive, compresslevel=9, mtime=0)
    struct.pack_into(">I", header, 12, len(compressed))
    struct.pack_into(">I", header, 24, crc32(compressed))
    struct.pack_into(">I", header, 4, crc32(header))
    return header + compressed


def update_image(original):
    header, archive = unpack_image(original)
    entries = list(unpack_entries(archive))
    paths = {name: data for name, _, data in entries}
    if any(paths.get(name, b"").rstrip(b"\0") != b"/bin/sh" for name in ("init", "sbin/init")):
        raise ValueError("The original stock RAM init must be a shell")
    additions = {f"lib/hisilicon/ko/{name}.ko": (f"lib/hisilicon/ko/{name}.ko", 0o100644)
                 for name in MODULES}
    additions["bin/brctl-stock"] = ("sbin/brctl", 0o100755)
    if paths.keys() & additions.keys():
        raise ValueError("An extension entry would replace a baseline initramfs pathname")
    _, trailer, _ = entries[-1]
    result = bytearray(archive[:trailer])
    for inode, (target, (source, mode)) in enumerate(additions.items(), start=10000):
        data = read_squashfs(source)
        print(f"{sha256(data).hexdigest()}  {target}")
        result.extend(newc_file(target, data, inode, mode))
    result.extend(archive[trailer:])
    if {name for name, _, _ in unpack_entries(result)} != paths.keys() | additions.keys():
        raise ValueError("Updated initramfs did not preserve the expected path set")
    return pack_image(header, result)


def main():
    source = {}
    for line in (BASE / "SHA256SUMS").read_text(encoding="ascii").splitlines():
        digest, name = line.split()
        data = (BASE / name).read_bytes()
        if sha256(data).hexdigest() != digest:
            raise ValueError(f"Stock RAM baseline checksum mismatch for {name}")
        source[name] = data
    source[ARCHIVE] = update_image(source[ARCHIVE])
    TARGET.mkdir(parents=True, exist_ok=True)
    for name, data in source.items():
        (TARGET / name).write_bytes(data)
    (TARGET / "SHA256SUMS").write_text(
        "".join(f"{sha256(data).hexdigest()}  {name}\n" for name, data in sorted(source.items())),
        encoding="ascii", newline="\n",
    )


if __name__ == "__main__":
    main()
