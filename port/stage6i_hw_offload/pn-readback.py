"""Plan bounded PN/SN register reads from one captured stock WOE boot."""

import argparse
import json
from pathlib import Path
import re


COP_BASE = 0x17500000
COP_SIZE = 0x25800
COP_COMMAND_BASE = 0x01000000
WCPU_PACKET_BUS = 0x24000000
WCPU_USER_META = WCPU_PACKET_BUS + 0x4C5E0
WCPU_PN_ARRAY = WCPU_PACKET_BUS + 0x48000
WOE_USERS = 160
TIDS = 8

TABLES = {
    "pfe_user_info": ("HI_TAB_WLAN_PFE_USER_INFO_BASE", 16, WOE_USERS),
    "rx_pn": ("HI_TAB_WLAN_RX_PN_BASE", 8, WOE_USERS),
    "tx_pn": ("HI_TAB_WLAN_TX_PN_BASE", 8, WOE_USERS),
    "tx_sn": ("HI_TAB_WLAN_TX_SEQ_BASE", 2, WOE_USERS * TIDS),
    "release": ("HI_TAB_WLAN_TX_MSDU_REL_PTR_BASE", 16, WOE_USERS * TIDS),
}
TRACE_RELOCATION = re.compile(r'\breloc:.*?\bsymbol="(HI_TAB_WLAN_[A-Z_]+)"\s+value=(0x[0-9a-fA-F]+)\b')


def parse_tables(trace):
    table_by_symbol = {symbol: table for table, (symbol, _, _) in TABLES.items()}
    bases = {}
    for symbol, value in TRACE_RELOCATION.findall(trace):
        table = table_by_symbol.get(symbol)
        if table is None:
            continue
        command_address = int(value, 16)
        _, stride, count = TABLES[table]
        offset = command_address - COP_COMMAND_BASE
        if offset < 0 or offset % max(stride, 8) or offset + stride * count > COP_SIZE:
            raise ValueError(f"{symbol} does not describe a bounded COP SRAM allocation")
        physical = COP_BASE + offset
        if bases.setdefault(table, physical) != physical:
            raise ValueError(f"conflicting {symbol} addresses in the input trace")

    absent = TABLES.keys() - bases.keys()
    if absent:
        raise ValueError(f"missing stock relocation records: {', '.join(sorted(absent))}")
    ranges = []
    for table, base in bases.items():
        _, stride, count = TABLES[table]
        ranges.append((base, base + stride * count, table))
    ranges.sort()
    for (_, first_end, first), (second_start, _, second) in zip(ranges, ranges[1:]):
        if first_end > second_start:
            raise ValueError(f"overlapping COP allocations: {first} and {second}")
    return bases


def row_address(bases, table, row):
    _, stride, count = TABLES[table]
    if not 0 <= row < count:
        raise ValueError(f"{table} index {row} is outside 0..{count - 1}")
    return bases[table] + stride * row


def pn_read_plan(trace, *, peer, woe_user, tid, pfe_user=None, wcpu_map=None):
    if not 0 <= peer < WOE_USERS or not 0 <= tid < TIDS:
        raise ValueError("use the active single-link main peer (0..159) and TID (0..7)")
    bases = parse_tables(trace)
    user_row = row_address(bases, "pfe_user_info", woe_user)
    candidates = {woe_user}
    if pfe_user is not None:
        row_address(bases, "tx_pn", pfe_user)
        candidates.add(pfe_user)

    reads = {
        "pfe_row": [f"{user_row + offset:#x}" for offset in (0, 4, 8, 12)],
        "woe_release_row": f"{row_address(bases, 'release', woe_user * TIDS + tid):#x}",
        "wcpu_map_le16": f"{WCPU_USER_META + 44 * peer + 16:#x}",
        "quark_candidates": {},
    }
    if wcpu_map is not None:
        index = wcpu_map & 0xFFF
        if not 0 <= wcpu_map <= 0xFFFF or index >= 320:
            raise ValueError("WCPU map word is invalid for the firmware's 320-row MAC peer context")
        low = WCPU_PN_ARRAY + 56 * index
        reads["wcpu_pn"] = {"high16": f"{low + 4:#x}", "low32": f"{low:#x}", "index": index}

    for user in sorted(candidates):
        pn = row_address(bases, "tx_pn", user)
        sn = row_address(bases, "tx_sn", user * TIDS + tid)
        reads["quark_candidates"][user] = {
            "pn_words32": [f"{pn:#x}", f"{pn + 4:#x}"],
            "sn_aligned_word32": f"{sn & ~3:#x}",
            "sn_halfword_offset": sn & 3,
        }
    return {"physical_tables": {table: f"{base:#x}" for table, base in sorted(bases.items())}, "reads": reads}


def integer(value):
    return int(value, 0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cold-trace", type=Path, required=True)
    parser.add_argument("--peer", type=integer, required=True)
    parser.add_argument("--woe-user", type=integer, required=True)
    parser.add_argument("--tid", type=integer, required=True)
    parser.add_argument("--pfe-user", type=integer, help="Mapped user ID decoded from table 778")
    parser.add_argument("--wcpu-map", type=integer, help="Current 16-bit WCPU map readback")
    args = parser.parse_args()
    try:
        plan = pn_read_plan(
            args.cold_trace.read_text(encoding="utf-8", errors="replace"),
            peer=args.peer, woe_user=args.woe_user, tid=args.tid,
            pfe_user=args.pfe_user, wcpu_map=args.wcpu_map,
        )
    except (OSError, ValueError) as error:
        parser.error(str(error))
    print(json.dumps(plan, indent=2))


if __name__ == "__main__":
    main()
