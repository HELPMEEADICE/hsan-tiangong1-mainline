"""Compare complete matched MMIO dumps and classify each changed bit."""

import argparse
import csv
from pathlib import Path
import re


WORDS = re.compile(rb"(?m)^([0-9a-f]{8}) ([0-9a-f]{8})\r?$")


def words(path):
    entries = [(int(address, 16), int(value, 16)) for address, value in WORDS.findall(path.read_bytes())]
    registers = dict(entries)
    if not registers or len(registers) != len(entries):
        raise ValueError(f"Missing or duplicate register words in {path}")
    return registers


def known_dynamic(address):
    if 0x24010924 <= address < 0x24010954 or address in (0x10113600, 0x26040110, 0x26040114, 0x2600a314):
        return 0xffffffff
    if address in (0x260430b4, 0x26043218, 0x2604321c, 0x26044084, 0x26044088,
                   0x26044500, 0x26044504, 0x26044508,
                   0x26053404, 0x26053504, 0x26063404, 0x26063504):
        return 0xffffffff
    offset = address & 0xffff
    if offset in (0x5300, 0x4528, 0x452c, 0x60a8, 0x60ac, 0x6108, 0x6c08):
        return 0xffffffff
    if 0x409c <= offset < 0x40d4:
        return 0xffffffff
    return 0


def compare(first, duplicate_first, second, duplicate_second, output):
    snapshots = [words(path) for path in (first, duplicate_first, second, duplicate_second)]
    if any(snapshot.keys() != snapshots[0].keys() for snapshot in snapshots[1:]):
        raise ValueError("Register coverage differs across captures")
    changed = stable = varying = 0
    with output.open("w", encoding="ascii", newline="") as target:
        report = csv.writer(target, delimiter="\t", lineterminator="\n")
        report.writerow(("address", "first", "first_repeat", "second", "second_repeat", "xor",
                         "observed_or_known_dynamic", "repeat_stable_xor", "repeat_stable_bits"))
        for address in sorted(snapshots[0]):
            a, ar, b, br = (snapshot[address] for snapshot in snapshots)
            difference = a ^ b
            dynamic = (a ^ ar) | (b ^ br) | known_dynamic(address)
            candidate = difference & ~dynamic
            if not (difference or a ^ ar or b ^ br):
                continue
            changed += bool(difference)
            stable += bool(candidate)
            varying += bool(difference & dynamic)
            row = [f"{value:08x}" for value in (address, a, ar, b, br, difference, dynamic, candidate)]
            report.writerow([*row, ",".join(str(i) for i in range(32) if candidate & (1 << i))])
    print(f"{first.stem} vs {second.stem} | {len(snapshots[0])} words, {changed} changed, "
          f"{stable} repeat-stable differences, {varying} dynamic differences")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("first")
    parser.add_argument("second")
    args = parser.parse_args()
    stems = (args.first, args.first + "-repeat", args.second, args.second + "-repeat")
    captures = [args.directory / f"{name}-registers.txt" for name in stems]
    compare(*captures, args.directory / f"{args.first}-vs-{args.second}.tsv")


if __name__ == "__main__":
    main()
