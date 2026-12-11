"""Summarize CPU-clock TSV against same-boot kallsyms or a verified System.map.

Pass --anchors with two or more live kallsyms lines when using System.map.
The user-space sampler requires root or CAP_PERFMON and a writable perf mmap.
Keep the raw sample and symbol inputs on the RAM test session or the host.
"""

import argparse
from bisect import bisect_right
from collections import Counter, defaultdict
from pathlib import Path
import sys


FIELDS = {
    "cpu", "period_ns", "elapsed_ns", "enabled_ns", "running_ns", "clock_ns",
    "samples", "lost", "lost_records", "lost_sample_records", "throttle_records",
    "other_records", "ring_bytes",
}


def read_symbols(path):
    names = {}
    addresses = defaultdict(list)
    for line in path.read_text(encoding="utf-8").splitlines():
        fields = line.split()
        if len(fields) < 3:
            continue
        address, kind, name = fields[:3]
        address = int(address, 16)
        if address and kind in ("T", "t", "W", "w") and not name.startswith("$"):
            names.setdefault(name, address)
            addresses[address].append(name)
    if not addresses:
        raise ValueError(f"no visible text addresses in {path}")
    return names, addresses


def verified_slide(names, anchors):
    if anchors is None:
        return 0
    live, _ = read_symbols(anchors)
    differences = {name: address - names[name] for name, address in live.items() if name in names}
    if len(differences) < 2 or len(set(differences.values())) != 1:
        raise ValueError("require at least two matching anchors with one address offset")
    if len({live[name] for name in differences}) < 2:
        raise ValueError("require kernel anchors at two distinct addresses")
    return next(iter(differences.values()))


def read_sample(path):
    with path.open(encoding="ascii") as stream:
        header = stream.readline().split()
        if header[:2] != ["#", "cpu_clock_sample_v1"]:
            raise ValueError("unknown sampler header")
        metadata = {key: int(value, 0) for key, value in (part.split("=", 1) for part in header[2:])}
        if set(metadata) != FIELDS or len(header) != len(FIELDS) + 2:
            raise ValueError("missing, duplicate, or unexpected metadata")
        if stream.readline().rstrip("\r\n") != "time_offset_ns\tip":
            raise ValueError("unexpected sample columns")
        ips = []
        last_time = 0
        for line in stream:
            time, ip = (int(value, 16) for value in line.split())
            if time < last_time or time > metadata["elapsed_ns"] or not 0 < ip < 2**32:
                raise ValueError("sample time or instruction address out of range")
            ips.append(ip)
            last_time = time
    if len(ips) != metadata["samples"] or metadata["cpu"] not in (0, 1):
        raise ValueError("sample count or CPU does not match metadata")
    return metadata, ips


def summarize(metadata, ips, names, addresses, slide, top):
    symbol_addresses = sorted(addresses)
    code_end = names.get("_etext", symbol_addresses[-1] + 1)
    code_start = names.get("_stext", symbol_addresses[0])
    counts = Counter()
    unknown = 0
    for ip in ips:
        address = ip - slide
        index = bisect_right(symbol_addresses, address) - 1
        if index < 0 or not code_start <= address < code_end:
            unknown += 1
            continue
        symbol = "|".join(dict.fromkeys(addresses[symbol_addresses[index]]))
        counts[symbol] += 1

    print(f"CPU{metadata['cpu']}   window {metadata['elapsed_ns'] / 1e6:.1f} ms   "
          f"{len(ips)} samples   {unknown} outside kernel text   address offset {slide:+#x}")
    print("samples\tpercent\tsymbol")
    for symbol, count in counts.most_common(top):
        print(f"{count}\t{100 * count / len(ips):.2f}\t{symbol}")
    if unknown:
        print(f"{unknown}\t{100 * unknown / len(ips):.2f}\t[unresolved]")
    if len(counts) > top:
        count = sum(count for _, count in counts.most_common()[top:])
        print(f"{count}\t{100 * count / len(ips):.2f}\t[remaining symbols]")

    lost = max(metadata["lost"], metadata["lost_records"], metadata["lost_sample_records"])
    if (len(ips) < 32 or lost or metadata["throttle_records"] or metadata["other_records"] or
            not (0 < metadata["running_ns"] <= metadata["enabled_ns"] <=
                 metadata["elapsed_ns"] + metadata["period_ns"]) or
            metadata["running_ns"] * 10 < metadata["elapsed_ns"] * 9 or
            metadata["running_ns"] * 100 < metadata["enabled_ns"] * 99 or
            unknown > len(ips) // 20):
        print(f"Profile quality check failed (lost={lost}, "
              f"throttle records={metadata['throttle_records']}, "
              f"other records={metadata['other_records']}, unresolved={unknown})",
              file=sys.stderr)
        return 2
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("samples", type=Path, help="TSV emitted by cpu-clock-sample.arm")
    parser.add_argument("symbols", type=Path, help="same-boot kallsyms or exact kernel System.map")
    parser.add_argument("--anchors", type=Path, help="live kallsyms lines to verify System.map alignment")
    parser.add_argument("--top", type=int, default=25)
    args = parser.parse_args()
    if args.top < 1:
        parser.error("--top must be positive")
    try:
        metadata, ips = read_sample(args.samples)
        names, addresses = read_symbols(args.symbols)
        return summarize(metadata, ips, names, addresses, verified_slide(names, args.anchors), args.top)
    except (OSError, ValueError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    sys.exit(main())
