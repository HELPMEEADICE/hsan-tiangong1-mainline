#!/usr/bin/env python3
"""Check the HBMB XOE pool allocator against two independent stock boots."""

import argparse
import csv
import importlib.util
import json
import re
import sys
from pathlib import Path


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SPEC = importlib.util.spec_from_file_location("woe_layout", HERE / "woe-layout.py")
MODULE = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MODULE
SPEC.loader.exec_module(MODULE)


def stock_assignments(boot):
    path = ROOT / "analysis" / "stage6i_hw_offload" / f"stock-{boot}-cold-start.trace"
    text = path.read_text(encoding="utf-8")
    return {name: int(value, 16) for name, value in re.findall(
        r'symbol="([A-Z0-9_]+)" value=(0x[0-9a-f]+)', text,
    )}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--snapshot", type=Path, help="compare stable fields in a stock MMIO TSV")
    args = parser.parse_args()
    base = (0x17500000, 0x25800, 0x99800000, 0x400000)
    layout = MODULE.build_layout(*base)
    symbols = layout["symbols"]
    required = ROOT / "analysis" / "stage6h_hw_offload" / "stage2" / "fermion-woe.json"
    assert symbols.keys() == json.loads(required.read_text(encoding="utf-8"))["required_symbols"].keys()
    print(f"Firmware symbol set: {len(symbols)} exact")
    for boot in (7, 14):
        assignments = stock_assignments(boot)
        mismatches = {
            name: (hex(value), hex(assignments.get(name, 0)))
            for name, value in symbols.items() if assignments.get(name) != value
        }
        assert not mismatches, mismatch_message(boot, mismatches)
        print(f"Stock boot {boot}: {len(symbols)} identical symbol values")

    assert layout["wid800_physical"] == 0x17513eb0
    assert layout["dispatch_cache"]["physical"] == 0x17500100
    assert layout["tables"][1024]["physical"] == 0x998b8380
    assert layout["tables"][1026]["physical"] == 0x998c3380
    assert layout["tables"][1028]["physical"] == 0x998b4380
    assert layout["tables"][1031]["physical"] == 0x998c6380
    assert layout["tables"][1032]["physical"] == 0x998ca380
    for pool_id, pool in layout["pools"].items():
        tables = list(layout["tables"].values()) + [layout["dispatch_cache"]]
        intervals = sorted(
            (t["offset"], t["offset"] + t["length"]) for t in tables if t["pool"] == pool_id
        )
        assert all(end <= start for (_, end), (start, _) in zip(intervals, intervals[1:]))
        assert intervals[-1][-1] == pool["used"] <= pool["capacity"]
        print(f"Pool {pool_id}: {pool['used']:#x}/{pool['capacity']:#x} bytes, disjoint allocations")

    moved = MODULE.build_layout(0x17600000, base[1], 0x99900000, base[3])
    for name, value in symbols.items():
        delta = 0x100000 if value >= base[2] else 0
        assert moved["symbols"][name] - value == delta, name
    assert moved["wid800_physical"] - layout["wid800_physical"] == 0x100000
    for invalid in ((base[0], 0x1000, *base[2:]), (*base[:3], 0x1000),
                    (*base[:2], 0xfffff000, base[3]), (base[0] + 8, *base[1:])):
        try:
            MODULE.build_layout(*invalid)
        except ValueError:
            continue
        raise AssertionError(f"accepted invalid resource range {invalid}")
    print("Address-domain shift, alignment, size, and overflow checks passed")

    stock_plan = MODULE.register_plan(layout)
    values = {}
    for sequence in stock_plan["write_sequences"].values():
        for op in sequence:
            key = (op["bank"], op["offset"])
            assert op["value"] & ~op["mask"] == 0
            values[key] = (values.get(key, 0) & ~op["mask"]) | op["value"]
    assert values["cop", 0x1008] == 0x19800000
    assert values["cop", 0x100c] == 0x19c00000
    assert [values["cop", off] for off in range(0x1440, 0x1450, 4)] == [
        0x40, 0x10001002, 8192, 0x99842000,
    ]
    assert [values["cop", off] for off in range(0x1480, 0x1490, 4)] == [
        0x40, 1, 512, 0x99800000,
    ]
    assert values["cop", 0x1628] == values["cop", 0x1638] == 4
    assert all(values["eps-dcp-map", off] == 0x88888888 for off in range(0, 0x100, 4))
    assert all(values["eps-dcp-map", off] == 0x99999999 for off in range(0x100, 0x200, 4))
    assert values["mqoe", 0x2020] == 0x99862000
    assert values["mqoe", 0x2024] == 0x99872000
    assert values["mqoe", 0x4020] == 0x99802000
    assert values["mqoe", 0x4024] == 0x99822000
    assert values["mqoe", 0x2004] == 0x998b4380
    assert values["mqoe", 0x4004] == 0x998c3380
    assert values["mqoe", 0x2244] == 0x10066c08
    assert values["mqoe", 0x42c4] == 0x10044504
    assert values["mqoe", 0x2084] == 0x00020006
    assert values["mqoe", 0x4084] == 0x00040000
    assert values["mqoe", 0x2408] == values["mqoe", 0x4400] == 0x000a000f
    assert values["mqoe", 0x1028] == 0xfffcfffc
    print("COP profile encoding, EPS map and both MQOE channel modes validated offline")
    if args.snapshot:
        verify_snapshot(stock_plan, args.snapshot)


def verify_snapshot(plan, snapshot):
    expected = {}
    for name, sequence in plan["write_sequences"].items():
        if name.endswith("_reset_request"):
            continue
        for op in sequence:
            address = plan["bases"][op["bank"]] + op["offset"]
            previous_value, previous_mask = expected.get(address, (0, 0))
            expected[address] = ((previous_value & ~op["mask"]) | op["value"], previous_mask | op["mask"])
    expected.update({plan["bases"][bank] + 0x1000: (0, 1) for bank in ("cop", "mqoe")})
    with snapshot.open(encoding="utf-8-sig", newline="") as stream:
        seen = {int(row["register"], 16): int(row["value"], 16)
                for row in csv.DictReader(stream, delimiter="\t")}
    compared = expected.keys() & seen.keys()
    assert compared, "no planned registers found in the snapshot"
    differences = {}
    for address in compared:
        value, mask = expected[address]
        if seen[address] & mask != value:
            differences[f"{address:#010x}"] = (hex(value), hex(seen[address]), hex(mask))
    assert not differences, f"stock MMIO differences (expected, read, mask): {differences}"
    print(f"{snapshot.name}: {len(compared)} matching registers, {len(seen) - len(compared)} unmodeled")


def mismatch_message(boot, mismatches):
    return f"stock {boot} differences (computed, traced): {mismatches}"


if __name__ == "__main__":
    main()
