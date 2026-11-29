"""Extract and index FDTs and SquashFS images from read-only firmware backups."""

import argparse
import json
import pathlib
import struct
import zlib
from collections import defaultdict


FDT_MAGIC = b"\xd0\x0d\xfe\xed"
SQUASHFS_MAGIC = b"hsqs"
PEB_SIZE = 0x20000
LAYOUT_VOLUME = 0x7FFFEFFF


def fdt_images(blob):
    offset = blob.find(FDT_MAGIC)
    while offset != -1:
        if offset + 40 <= len(blob):
            _, size, tree, strings, reservations, version, compatible, _, strings_size, tree_size = (
                struct.unpack_from(">10I", blob, offset)
            )
            if (
                40 <= reservations < tree < strings < size <= len(blob) - offset
                and version == 17 and compatible == 16
                and tree + tree_size <= strings and strings + strings_size <= size
                and blob[offset + tree : offset + tree + 4] == b"\0\0\0\x01"
            ):
                yield offset, size
        offset = blob.find(FDT_MAGIC, offset + 1)


def ubi_crc(data):
    return zlib.crc32(data) ^ 0xFFFFFFFF


def ubi_header_valid(header, magic):
    return header[:5] == magic + b"\x01" and ubi_crc(header[:60]) == struct.unpack_from(">I", header, 60)[0]


def squashfs_volumes(blob):
    volumes = defaultdict(dict)
    for start in range(0, len(blob), PEB_SIZE):
        ec = blob[start : start + 64]
        if not ubi_header_valid(ec, b"UBI#"):
            continue
        vid_offset, data_offset = struct.unpack_from(">II", ec, 16)
        if not 64 <= vid_offset <= data_offset - 64 < PEB_SIZE - 64:
            continue
        vid = blob[start + vid_offset : start + vid_offset + 64]
        if not ubi_header_valid(vid, b"UBI!"):
            continue
        vol, leb, _, data_size, _, pad, crc = struct.unpack_from(">7I", vid, 8)
        seq = struct.unpack_from(">Q", vid, 40)[0]
        length = PEB_SIZE - data_offset - pad
        if length <= 0 or data_size > length:
            raise ValueError(f"Invalid UBI block size at {start:#x}")
        payload = blob[start + data_offset : start + data_offset + length]
        if (vid[5] == 2 or vid[6]) and ubi_crc(payload[:data_size]) != crc:
            continue
        if vid[5] == 2:
            payload = payload[:data_size]
        old = volumes[vol].get(leb)
        if old is None or seq > old[0]:
            volumes[vol][leb] = seq, start + data_offset, payload

    layout = volumes.pop(LAYOUT_VOLUME)
    table = layout[0][2]
    for vol, lebs in sorted(volumes.items()):
        if 0 not in lebs or lebs[0][2][:4] != SQUASHFS_MAGIC:
            continue
        record = table[vol * 172 : (vol + 1) * 172]
        if ubi_crc(record[:168]) != struct.unpack_from(">I", record, 168)[0]:
            raise ValueError(f"Invalid UBI volume table entry {vol}")
        name_length = struct.unpack_from(">H", record, 14)[0]
        name = record[16 : 16 + name_length].decode("ascii")
        if not name.isalnum():
            raise ValueError(f"Unexpected UBI volume name {name!r}")
        if sorted(lebs) != list(range(len(lebs))):
            raise ValueError(f"Missing logical blocks in UBI volume {name}")
        size = struct.unpack_from("<Q", lebs[0][2], 40)[0]
        image = b"".join(lebs[i][2] for i in sorted(lebs))
        if not 96 <= size <= len(image):
            raise ValueError(f"Invalid SquashFS size in UBI volume {name}")
        yield vol, name, lebs[0][1], image[:size]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dump", type=pathlib.Path)
    parser.add_argument("out", type=pathlib.Path)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    index = []
    for source in ("uboota.bin", "kernela.bin"):
        blob = (args.dump / source).read_bytes()
        for offset, size in fdt_images(blob):
            name = "base.dtb" if (source, offset) == ("uboota.bin", 0x664F4) else (
                f"{pathlib.Path(source).stem}-{offset:08x}.dtb"
            )
            (args.out / name).write_bytes(blob[offset : offset + size])
            index.append(dict(source=source, offset=f"0x{offset:x}", size=size, output=name))

    for source in ("rootfsa.bin", "exapp.bin"):
        blob = (args.dump / source).read_bytes()
        for vol, volume_name, offset, image in squashfs_volumes(blob):
            name = f"{pathlib.Path(source).stem}-{volume_name}.squashfs"
            (args.out / name).write_bytes(image)
            index.append(dict(source=source, offset=f"0x{offset:x}", size=len(image), output=name,
                              ubi_volume=vol, ubi_volume_name=volume_name))

    (args.out / "firmware-index.json").write_text(json.dumps(index, indent=2) + "\n", encoding="utf-8")
    for image in index:
        print("{source:12} {offset:>10} {size:>10} {output}".format(**image))
    if sum(item["source"] == "kernela.bin" for item in index) != 17:
        raise SystemExit("Expected 17 validated FDT headers in kernela.bin")
    if not any(item["output"] == "base.dtb" for item in index):
        raise SystemExit("The expected base DTB was not found at offset 0x664f4")


if __name__ == "__main__":
    main()
