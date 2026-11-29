"""RAM-boot HBMB, verify the read-only SPI-NAND, and return to U-Boot."""

import argparse
import hashlib
import pathlib
import re
import struct
import zlib

from ram_boot import SHELL, UBOOT, add_connection_arguments, load_and_boot, ram_session
from stage2 import boot_checks, reboot


IMAGE = "uImage-hbmb-stage3"
DTB = "hsan-tiangong1-hbmb-stage3.dtb"
STATUS = rb"(?m)^HBMB_STAGE3_STATUS:(\d+)\r?\n"
PARTITIONS = (
    ("esbc0_a", 0x0000000, 0x0080000),
    ("uboota",  0x0080000, 0x0100000),
    ("ubootb",  0x0180000, 0x0100000),
    ("enva",    0x0280000, 0x0080000),
    ("envb",    0x0300000, 0x0080000),
    ("kernela", 0x0380000, 0x0800000),
    ("kernelb", 0x0b80000, 0x0800000),
    ("rootfsa", 0x1380000, 0x2000000),
    ("rootfsb", 0x3380000, 0x2000000),
    ("pstore",  0x5380000, 0x0080000),
    ("exapp",   0x5400000, 0xac00000),
)


def verify_manifest(directory, manifest):
    hashes = {}
    for line in (directory / manifest).read_text(encoding="ascii").splitlines():
        expected, filename = line.split()
        with (directory / filename).open("rb") as handle:
            actual = hashlib.file_digest(handle, "sha256").hexdigest()
        if actual != expected:
            raise RuntimeError(f"SHA-256 mismatch in {directory / filename}")
        hashes[filename] = expected
    return hashes


def shell(console, command, timeout=30):
    console.send((command + "; printf 'HBMB_%s:%d\\n' STAGE3_STATUS \"$?\"\r").encode(), command)
    result = console.wait_for(STATUS + SHELL, timeout, stop_autoboot=True)
    match = re.search(STATUS, result)
    if match.group(1) != b"0":
        raise RuntimeError(f"Board command exited {match.group(1).decode()}: {command}")
    return result[:match.start()]


def verify_partitions(console):
    proc_mtd = shell(console, "cat /proc/mtd")
    rows = re.findall(rb'(?m)^mtd(\d+): ([0-9a-f]+) ([0-9a-f]+) "([^"]+)"\r?$', proc_mtd)
    observed = [(int(index), name.decode(), int(size, 16), int(erase, 16))
                for index, size, erase, name in rows]
    expected = [(index, name, size, 0x20000) for index, (name, _, size) in enumerate(PARTITIONS)]
    if observed != expected:
        raise RuntimeError(f"Unexpected /proc/mtd table: {observed}")
    for index, (name, offset, _) in enumerate(PARTITIONS):
        path = f"/sys/class/mtd/mtd{index}/offset"
        data = shell(console, f"cat {path}")
        observed = re.search(rb"(?m)^([0-9]+)\r?$", data)
        if not observed or int(observed.group(1)) != offset:
            raise RuntimeError(f"Wrong offset for {name}: {data!r}")


def read_ecc_stats(console):
    data = shell(console, "for n in 0 1 2 3 4 5 6 7 8 9 10; do "
                 "d=/sys/class/mtd/mtd$n; "
                 "printf 'mtd%s corrected=%s failed=%s\\n' \"$n\" \"$(cat \"$d/corrected_bits\")\" "
                 "\"$(cat \"$d/ecc_failures\")\"; done")
    stats = {int(index): (int(corrected), int(failed)) for index, corrected, failed in
             re.findall(rb"(?m)^mtd(\d+) corrected=(\d+) failed=(\d+)\r?$", data)}
    if len(stats) != len(PARTITIONS):
        raise RuntimeError("Missing per-partition ECC statistics")
    return stats


def verify_hashes(console, hashes):
    failures = []
    for index, (name, _, _) in enumerate(PARTITIONS):
        path = f"/dev/mtd{index}ro"
        output = shell(console, f"sha256sum {path}", 90)
        found = re.search(rb"(?m)^([0-9a-f]{64})\s+" + path.encode() + rb"\r?$", output)
        if not found or found.group(1).decode() != hashes[name + ".bin"]:
            failures.append(name)
        else:
            console.note(f"SHA-256 matched backup for mtd{index} {name}")
    if failures:
        raise RuntimeError(f"Partition digest mismatch: {', '.join(failures)}")


def verify_filesystems(console, output, backup):
    headers = {int(offset, 16): bytes.fromhex(data.decode()) for offset, data in
               re.findall(rb"(?m)^rootfsa header (0x[0-9a-f]+) ([0-9a-f]+)\r?$", output)}
    with (backup / "rootfsa.bin").open("rb") as handle:
        for offset, size in ((0, 64), (0x800, 64), (0x41000, 96)):
            handle.seek(offset)
            if headers.get(offset) != handle.read(size):
                raise RuntimeError(f"rootfsa header mismatch at {offset:#x}")
    for offset, magic in ((0, b"UBI#"), (0x800, b"UBI!")):
        header = headers[offset]
        stored_crc = int.from_bytes(header[60:], "big")
        if header[:4] != magic or stored_crc != (zlib.crc32(header[:60]) ^ 0xffffffff):
            raise RuntimeError(f"Invalid UBI header at {offset:#x}")
    if struct.unpack_from(">II", headers[0], 16) != (0x800, 0x1000):
        raise RuntimeError("Unexpected UBI VID and data offsets")
    magic, inodes, _, blocksize, _, comp, _, _, _, major, minor = struct.unpack_from(
        "<5I6H", headers[0x41000])
    if (magic, blocksize, comp, major, minor) != (0x73717368, 131072, 4, 4, 0):
        raise RuntimeError("Invalid or unexpected SquashFS superblock")
    console.note(f"UBI EC/VID CRCs valid, SquashFS 4.0 XZ at 0x41000, {inodes} inodes")


def verify_raw_layout(console, output, backup):
    sample = re.search(rb"raw /dev/mtd5ro bytes=2176\r?\n((?:[0-9a-f]{64}\r?\n){68})", output)
    if not sample or b"raw erased page all_ff=yes" not in output:
        raise RuntimeError("Missing programmed or erased RAW page sample")
    raw = bytes.fromhex(sample.group(1).decode())
    with (backup / "kernela.bin").open("rb") as handle:
        if raw[:0x404] + raw[0x420:0x800] + raw[0x802:0x81e] != handle.read(2048):
            raise RuntimeError("RAW page data does not match the logical reference")
    if raw[0x800:0x802] != b"\xff\xff" or raw[0x840:] != b"\xff" * 64:
        raise RuntimeError("Unexpected RAW bad-block marker or unused spare bytes")
    for offset in (0x404, 0x81e):
        if raw[offset:offset + 28] == b"\xff" * 28:
            raise RuntimeError(f"Missing RAW parity at {offset:#x}")
    console.note("RAW page reconstructed from data segments around two 28-byte BCH parity areas")


def verify_board(console, boot_output, hashes, backup):
    boot_checks(console, boot_output, full_memory=True)
    if not re.search(rb"UNIM UM19A1HISW b0:24.*\r?\n", boot_output):
        raise RuntimeError("FMC probe did not identify b0:24")
    verify_partitions(console)
    before = read_ecc_stats(console)
    verify_hashes(console, hashes)
    output = shell(console, "stage3-mtd-check", 40)
    if b"pstore bytes=524288 all_ff=yes crc32=504bf849" not in output:
        raise RuntimeError("Wrong pstore contents")
    verify_filesystems(console, output, backup)
    verify_raw_layout(console, output, backup)
    after = read_ecc_stats(console)
    for index, (name, _, _) in enumerate(PARTITIONS):
        corrected, failed = after[index]
        if before[index][1] or failed:
            raise RuntimeError(f"Uncorrectable ECC error in {name}: {before[index]} → {after[index]}")
        console.note(f"mtd{index} {name}: corrected {before[index][0]} -> {corrected}, failed {failed}")
    dmesg = shell(console, "dmesg")
    if re.search(rb"DMA (?:timed out|read failed)|external abort|Oops:|Kernel panic", dmesg, re.I):
        raise RuntimeError("Board logged a DMA, bus, or kernel error")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    add_connection_arguments(parser)
    parser.add_argument("--directory", type=pathlib.Path, default=pathlib.Path("build/stage3/artifacts"))
    parser.add_argument("--backup", type=pathlib.Path, default=pathlib.Path("backup"))
    parser.add_argument("--log", type=pathlib.Path, default=pathlib.Path("stage3.log"))
    args = parser.parse_args()
    if args.host_ip == args.board_ip:
        parser.error("--host-ip and --board-ip must be distinct")
    artifacts = verify_manifest(args.directory, "SHA256SUMS")
    if IMAGE not in artifacts or DTB not in artifacts:
        parser.error("Artifact manifest must include both the kernel and DTB")
    hashes = verify_manifest(args.backup, "SHA256SUMS.txt")
    for name, _, size in PARTITIONS:
        filename = name + ".bin"
        if filename not in hashes or (args.backup / filename).stat().st_size != size:
            parser.error(f"Missing or invalid reference for {name}")

    with ram_session(args.directory, args.log, args.serial_port, args.host_ip) as console:
        console.send(b"\x03", "prompt probe")
        console.wait_for(UBOOT, 5, stop_autoboot=True)
        boot_output = load_and_boot(console, args.directory, IMAGE, DTB,
                                    args.host_ip, args.board_ip, fdt_high="0xffffffff")
        try:
            verify_board(console, boot_output, hashes, args.backup)
        finally:
            reboot(console)


if __name__ == "__main__":
    main()
