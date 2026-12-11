"""Add the HBMB packet steering hook to the sealed OpenWrt newc archive."""

from argparse import ArgumentParser
from gzip import GzipFile, decompress
from io import BytesIO
from pathlib import Path
from stat import S_IFDIR, S_IFMT, S_IFREG
from struct import Struct
from zlib import crc32


HEADER = Struct(">7I4B32s")
CRC = Struct(">I")
MAGIC = 0x27051956
FORMAT = (5, 2, 3, 1)  # Linux, ARM, ramdisk, gzip
PLATFORM = b"usr/libexec/platform"
HOOK = PLATFORM + b"/packet-steering.sh"


def unpack_image(image):
    header = HEADER.unpack_from(image)
    magic, checksum, _, size, load, entry, data_crc = header[:7]
    payload = image[HEADER.size:]
    blank_crc = image[:4] + bytes(4) + image[8:HEADER.size]
    if (magic != MAGIC or size != len(payload) or load or entry or header[7:11] != FORMAT
            or crc32(blank_crc) != checksum or crc32(payload) != data_crc):
        raise ValueError("Invalid legacy ARM gzip ramdisk header or CRC32")
    return header, decompress(payload)


def align(offset, block):
    return (offset + block - 1) & -block


def newc_entry(name, inode, mode, contents):
    fields = (inode, mode, 0, 0, 1, 0, len(contents), 0, 0, 0, 0, len(name) + 1, 0)
    entry = b"070701" + "".join(f"{field:08x}" for field in fields).encode() + name + b"\0"
    entry = entry.ljust(align(len(entry), 4), b"\0") + contents
    return entry.ljust(align(len(entry), 4), b"\0")


def add_hook(archive, script):
    paths = {}
    offset = inode = 0
    while archive[offset:offset + 6] == b"070701":
        fields = [int(archive[offset + i:offset + i + 8], 16) for i in range(6, 110, 8)]
        start = offset + 110
        end = start + fields[11]
        next_entry = align(align(end, 4) + fields[6], 4)
        if start == end or archive[end - 1:end] != b"\0" or next_entry > len(archive):
            break
        name = archive[start:end - 1]
        if name == b"TRAILER!!!":
            if fields[6] or any(archive[next_entry:]) or HOOK in paths:
                break
            addition = b""
            if PLATFORM not in paths:
                inode += 1
                addition = newc_entry(PLATFORM, inode, S_IFDIR | 0o755, b"")
            elif S_IFMT(paths[PLATFORM]) != S_IFDIR:
                break
            addition += newc_entry(HOOK, inode + 1, S_IFREG | 0o755, script)
            result = archive[:offset] + addition + archive[offset:next_entry]
            return result.ljust(align(len(result), 512), b"\0")
        paths[name] = fields[1]
        inode = max(inode, fields[0])
        offset = next_entry
    raise ValueError("Unexpected sealed newc archive layout")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("sealed_image", type=Path)
    parser.add_argument("hook", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args()

    header, archive = unpack_image(args.sealed_image.read_bytes())
    script = args.hook.read_bytes().replace(b"\r\n", b"\n")
    updated = add_hook(archive, script)
    if not args.verify:
        compressed = BytesIO()
        with GzipFile(filename="", mode="wb", fileobj=compressed, mtime=0) as stream:
            stream.write(updated)
        data = compressed.getvalue()
        ram_header = HEADER.pack(MAGIC, 0, header[2], len(data), 0, 0, crc32(data),
                                 *FORMAT, b"OpenWrt HSAN Stage 8a-5 R41 RAM")
        with args.output.open("xb") as stream:
            stream.write(ram_header[:4] + CRC.pack(crc32(ram_header)) + ram_header[8:] + data)
    if unpack_image(args.output.read_bytes())[1] != updated:
        raise ValueError("Unpacked RAM image differs from the expected single hook addition")
    print(len(updated))


if __name__ == "__main__":
    main()
