"""Export byte and bit differences between two captured TX phases."""

import argparse
from pathlib import Path
import re
from struct import pack


PHASE = re.compile(r"^=== (.+) \d{4}-\d\d-\d\d \d\d:\d\d:\d\d ===$")
BLOCK = re.compile(r"^\[(.+)\] base=0x([0-9a-f]+) size=0x([0-9a-f]+)$")
WORD = re.compile(r"^([0-9a-f]{8}) ([0-9a-f]{8})$")
BUFFER = re.compile(r"^buffer_pointer=([0-9a-f]{8}) offset=(\d+)$")


def sections(path, phase):
    blocks = {}
    active = False
    block = None
    pointer = None
    is_buffer = False
    for line in path.read_text(encoding="ascii").splitlines():
        if match := PHASE.fullmatch(line):
            active = match[1] == phase
            block = None
        elif active and (match := BLOCK.fullmatch(line)):
            block = {}
            base = int(match[2], 16)
            is_buffer = match[1].endswith(" buffer")
            if is_buffer and pointer is not None:
                base = pointer
            pointer = None
            blocks[match[1]] = base, block
        elif active and (match := BUFFER.fullmatch(line)):
            pointer = int(match[1], 16)
        elif block is not None and (match := WORD.fullmatch(line)):
            address, word = (int(value, 16) for value in match.groups())
            for offset, value in enumerate(pack("<I", word)):
                index = address - base + offset
                if not is_buffer or 0 <= index < 64:
                    block[index] = value
    if not blocks:
        raise ValueError(f"Phase {phase!r} is absent from {path}")
    return blocks


def associate_peer(blocks, peer, tid):
    prefix = f"peer {peer} tid {tid}"
    slot_pattern = re.compile(rf"^{prefix} slot (\d+) (.+)$")
    slots = {}
    result = {}
    for name, data in blocks.items():
        if name == f"{prefix} cell recheck":
            name = "Associated peer/TID LUT cell recheck"
        elif match := slot_pattern.fullmatch(name):
            ordinal = slots.setdefault(match[1], len(slots) + 1)
            name = f"Associated peer/TID recent MSDU {ordinal} {match[2]}"
        result[name] = data
    return result


def compare(stock, mainline, stream):
    stream.write("window\toffset\tstock_phys\tmainline_phys\tstock_byte\tmainline_byte\txor\tchanged_bits\n")
    for name in sorted(stock.keys() | mainline.keys()):
        stock_base, old = stock.get(name, (0, {}))
        mainline_base, new = mainline.get(name, (0, {}))
        for offset in sorted(old.keys() | new.keys()):
            a, b = old.get(offset), new.get(offset)
            if a == b:
                continue
            stock_address = f"{stock_base + offset:08x}" if a is not None else ""
            mainline_address = f"{mainline_base + offset:08x}" if b is not None else ""
            a_text = f"{a:02x}" if a is not None else ""
            b_text = f"{b:02x}" if b is not None else ""
            changed = a ^ b if a is not None and b is not None else None
            xor = f"{changed:02x}" if changed is not None else ""
            bits = ",".join(str(i) for i in range(8) if changed & (1 << i)) if changed else ""
            stream.write(f"{name}\t0x{offset:x}\t{stock_address}\t{mainline_address}\t"
                         f"{a_text}\t{b_text}\t{xor}\t{bits}\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stock", type=Path)
    parser.add_argument("mainline", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--stock-phase", default="board to AX211 TCP active")
    parser.add_argument("--mainline-phase", default="board to AX211 traffic submitted")
    parser.add_argument("--stock-peer", type=int, default=0)
    parser.add_argument("--mainline-peer", type=int, default=32)
    parser.add_argument("--tid", type=int, default=0)
    args = parser.parse_args()
    stock = sections(args.stock, args.stock_phase)
    mainline = sections(args.mainline, args.mainline_phase)
    with args.output.open("w", encoding="ascii") as stream:
        compare(associate_peer(stock, args.stock_peer, args.tid),
                associate_peer(mainline, args.mainline_peer, args.tid), stream)


if __name__ == "__main__":
    main()
