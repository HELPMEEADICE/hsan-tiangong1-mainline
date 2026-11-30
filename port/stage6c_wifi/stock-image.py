"""Extract the unchanged legacy uImage from the board's validated NAND backup."""

import argparse
import hashlib
from pathlib import Path
import struct
import zlib


def extract(source, expected):
    if hashlib.sha256(source).hexdigest() != expected:
        raise ValueError("kernela.bin differs from the HBMB 600 backup manifest")
    if source[:4] != b"ytcs":
        raise ValueError("missing stock envelope")
    offset = int.from_bytes(source[4:8], "little") + int.from_bytes(source[12:16], "little")
    header = bytearray(source[offset:offset + 64])
    magic, header_crc, _, size, load, entry, data_crc = struct.unpack_from(">7I", header)
    header[4:8] = b"\0" * 4
    data = source[offset + 64:offset + 64 + size]
    if (magic, load, entry, header[28:32]) != (0x27051956, 0x80208000, 0x80208000, b"\x05\x02\x02\x00"):
        raise ValueError("unexpected legacy ARM Linux image header")
    if zlib.crc32(header) != header_crc or len(data) != size or zlib.crc32(data) != data_crc:
        raise ValueError("stock legacy uImage CRC validation failed")
    return source[offset:offset + 64 + size]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    manifest = args.source.with_name("SHA256SUMS.txt")
    hashes = {name: digest for digest, name in (line.split() for line in manifest.read_text().splitlines())}
    args.output.write_bytes(extract(args.source.read_bytes(), hashes[args.source.name]))


if __name__ == "__main__":
    main()
