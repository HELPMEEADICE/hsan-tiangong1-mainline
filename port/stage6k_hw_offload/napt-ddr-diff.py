#!/usr/bin/env python3
"""Compare two complete read-only snapshots of HBMB's IPv4 NAPT DDR area."""

import argparse
from pathlib import Path

BLOCK_BYTES = 2048
HEAD_BLOCKS = 32
DATA_BLOCKS = 1171
BASE = 0x991AA000
SIZE = (HEAD_BLOCKS + DATA_BLOCKS) * BLOCK_BYTES


def snapshot(path):
    data = path.read_bytes()
    if len(data) != SIZE:
        raise ValueError(f"{path} has {len(data)} bytes, expected {SIZE}")
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before", type=Path)
    parser.add_argument("after", type=Path)
    args = parser.parse_args()
    try:
        before, after = snapshot(args.before), snapshot(args.after)
    except (ValueError, OSError) as error:
        parser.error(str(error))

    print("region\tblock\tphysical_address\tbefore\tafter\txor")
    for block in range(HEAD_BLOCKS + DATA_BLOCKS):
        start = block * BLOCK_BYTES
        stop = start + BLOCK_BYTES
        if before[start:stop] == after[start:stop]:
            continue
        region = "header" if block < HEAD_BLOCKS else "data"
        region_block = block if block < HEAD_BLOCKS else block - HEAD_BLOCKS
        for offset in range(start, stop, 16):
            previous, current = before[offset:offset + 16], after[offset:offset + 16]
            if previous != current:
                diff = bytes(left ^ right for left, right in zip(previous, current))
                print(f"{region}\t{region_block}\t0x{BASE + offset:08x}\t"
                      f"{previous.hex(' ')}\t{current.hex(' ')}\t{diff.hex(' ')}")


if __name__ == "__main__":
    main()
