#!/usr/bin/env python3
"""Allocate HBMB 600 XOE tables and emit the boot's relocation symbols."""

import argparse
import json
from dataclasses import asdict, dataclass
from pathlib import Path


COP_COMMAND = 0x01000000
WMAC_COMMAND = 0x10000000

# Table ID, pool, entries, bytes per entry, alignment, used relocation suffix.
# Origin: XOE 1536/1537, g_woe_profs, then g_wifi_profs, in allocation order.
PROFILES = (
    (1536, 0, 64, 4, 32, "XOE_MSG_BUF"),
    (1537, 2, 512, 16, 16, ""),
    (768, 2, 16384, 16, 16, ""),
    (794, 2, 8192, 16, 16, ""),
    (769, 2, 8192, 16, 16, "WLAN_RX_DCP_RING"),
    (774, 0, 1024, 16, 16, ""),
    (773, 0, 1856, 8, 8, ""),
    (770, 2, 16384, 4, 4, ""),
    (771, 2, 16384, 4, 4, ""),
    (772, 2, 4096, 4, 4, ""),
    (775, 0, 160, 8, 8, "WLAN_RX_PN"),
    (776, 0, 1280, 16, 16, "WLAN_TX_MSDU_REL_PTR"),
    (777, 0, 288, 4, 4, "WLAN_MLD_LINK_INFO"),
    (778, 0, 160, 16, 16, "WLAN_PFE_USER_INFO"),
    (779, 0, 1280, 1, 1, "WLAN_TX_TID_PKTS"),
    (780, 0, 160, 8, 8, "WLAN_TX_PN"),
    (781, 0, 1280, 2, 2, "WLAN_TX_SEQ"),
    (782, 2, 3000, 8, 8, ""),
    (783, 2, 160, 4, 4, "WLAN_USER_TX_CNT"),
    (784, 2, 128, 4, 4, "WLAN_USER_RX_CNT"),
    (785, 2, 32, 8, 8, ""),
    (786, 2, 8, 8, 8, "WLAN_BAND_CNT"),
    (787, 2, 256, 4, 4, "WLAN_DFX_CNT"),
    (788, 0, 1024, 2, 2, ""),
    (789, 0, 1024, 16, 16, "WLAN_RX_REORDER_HEAD"),
    (790, 2, 64, 16, 16, "WLAN_VAP_TX_DFX_CNT"),
    (791, 2, 64, 8, 8, "WLAN_VAP_RX_DFX_CNT"),
    (792, 2, 640, 4, 4, "WLAN_USER_TX_DFX_CNT"),
    (793, 0, 256, 2, 2, ""),
    (795, 2, 1280, 8, 8, "WLAN_TX_MSDU_RING_PTR"),
    (796, 2, 256, 4, 4, "WLAN_USER_RX_DFX_CNT"),
    (1027, 2, 2048, 8, 8, "WLAN_RX_COMP_RING"),
    (1028, 2, 2048, 8, 8, "WLAN_RX_COMP_RING_1"),
    (1024, 2, 1280, 32, 32, "WLAN_TX_MSDU_RING_HEAD"),
    (1025, 2, 256, 16, 16, "WLAN_TX_BA_INFO"),
    (1026, 2, 256, 16, 16, "WLAN_TX_BA_INFO_1"),
    (1034, 0, 1, 32, 32, "WLAN_SOFT_BA_INFO"),
    (1029, 2, 512, 8, 8, "WLAN_RX_FREE_RING_NORMAL"),
    (1030, 2, 512, 8, 8, "WLAN_RX_FREE_RING_SMALL"),
    (1031, 2, 2048, 8, 8, "WLAN_RX_FREE_RING_1_NORMAL"),
    (1032, 2, 2048, 8, 8, "WLAN_RX_FREE_RING_1_SMALL"),
    (1033, 0, 326, 32, 32, ""),
)


@dataclass
class Pool:
    physical: int
    command: int
    capacity: int
    used: int = 0

    def reserve(self, depth, stride, alignment):
        # Stock gen_pool has an 8-byte minimum allocation unit. These profile
        # sizes and their order produce no gaps, so a cursor gives the same layout.
        alignment = max(alignment, 8)
        length = depth * stride
        offset = (self.used + alignment - 1) & -alignment
        end = offset + ((length + 7) & -8)
        if end > self.capacity:
            raise ValueError(f"pool {self.physical:#x} requires {end:#x} bytes")
        self.used = end
        return {
            "offset": offset, "physical": self.physical + offset,
            "command": self.command + offset, "length": length,
            "depth": depth, "stride": stride,
        }


def build_layout(cop_start, cop_size, ddr_start, ddr_size):
    if (cop_start % 32 or not 0 < cop_start < 0x80000000 or
            not 0 < cop_size <= min(0x80000, 0x80000000 - cop_start)):
        raise ValueError("invalid COP SRAM range")
    if (ddr_start % 32 or not 0x80000000 <= ddr_start < 0xffffffff or
            not 0 < ddr_size <= 0xffffffff - ddr_start):
        raise ValueError("invalid Fermion DDR range")
    pools = {0: Pool(cop_start, COP_COMMAND, cop_size),
             2: Pool(ddr_start, ddr_start, ddr_size)}
    tables = {}
    symbols = {}
    for table_id, pool_id, depth, stride, alignment, suffix in PROFILES:
        table = pools[pool_id].reserve(depth, stride, alignment)
        tables[table_id] = {"pool": pool_id, **table}
        if suffix:
            symbols[f"HI_TAB_{suffix}_BASE"] = table["command"]
        if table_id == 794:
            dispatch_cache = pools[0].reserve(32, 16, 16)

    txq = tables[1033]
    txq_header_offset = 16
    txq_row_offset = txq_header_offset + 16 + 160
    symbols["HI_TAB_WLAN_TX_QUEUE_HEAD_BASE"] = txq["command"] + txq_header_offset
    symbols["HI_TAB_WLAN_TX_QUE_INFO_BASE"] = txq["command"] + txq_row_offset
    wmac = {}
    for band in (0, 1):
        rx = 0x56000 + 0x10000 * band
        offsets = {
            f"TX_BANDIDX{band}_BA_INFO_RPTR_ADDR": 0x44084 + 4 * band,
            f"COMP_{band}_RPTR_ADDR": rx + 0x108,
            f"NORMAL_FREE_{band}_RPTR_ADDR": rx + 0xc00,
            f"NORMAL_FREE_{band}_WPTR_ADDR": rx + 0x0a8,
            f"SMALL_FREE_{band}_RPTR_ADDR": rx + 0xc04,
            f"SMALL_FREE_{band}_WPTR_ADDR": rx + 0x0ac,
        }
        wmac.update({f"HI_DEF_WLAN_{k}": WMAC_COMMAND + v for k, v in offsets.items()})
    symbols.update(wmac)
    for kind, depth in (("TID0", 0x4000), ("BE", 0x1000), ("BK", 0x0400), ("TID7", 0x0080)):
        symbols[f"HI_DEF_WLAN_{kind}_RING_DEPTH_MASK"] = 0x8000 | (depth - 1)
        symbols[f"HI_DEF_WLAN_{kind}_RING_PTR_ADD"] = 0x8001 - depth

    if len(symbols) != 51:
        raise ValueError(f"expected 51 relocation symbols, found {len(symbols)}")
    return {
        "pools": {pool_id: asdict(pool) for pool_id, pool in pools.items()},
        "tables": tables, "dispatch_cache": {"pool": 0, **dispatch_cache},
        "wid800_physical": txq["physical"] + txq_header_offset,
        "symbols": symbols,
    }


def register_plan(layout):
    """Encode the COP, EPS and MQOE subset recovered from the stock modules."""
    tables = layout["tables"]
    phases = {}

    def phase(name):
        writes = []
        phases[name] = writes

        def emit(bank, offset, value, mask=0xffffffff):
            if value & ~mask:
                raise ValueError(f"invalid {bank} register mask at {offset:#x}")
            writes.append({"bank": bank, "offset": offset, "value": value, "mask": mask})

        return emit

    # Use the original relative order. The reset poll and IRQ registration are
    # explicit external stages between these data-only write sequences.
    mqoe = phase("mqoe_reset_request")
    mqoe("mqoe", 0x1000, 1)
    mqoe = phase("mqoe_defaults_after_reset_clear")
    for offset, value in ((0x1010, 0), (0x1004, 58), (0x100c, 16),
                          (0x1020, 1), (0x1020, 0), (0x780, 100), (0x1028, 0xffffffff)):
        mqoe("mqoe", offset, value)
    for channel in range(16):
        step = 4 * channel
        mode_mask = 3 << (2 * channel)
        mode = (channel & 3) << (2 * channel)
        mqoe("mqoe", 0x180 + step, 1)
        mqoe("mqoe", 0x200 + step, 1)
        mqoe("mqoe", 0x300, mode, mode_mask)
        mqoe("mqoe", 0x380 + step, 0)
        mqoe("mqoe", 0x480 + step, 1)
        mqoe("mqoe", 0x500 + step, 1)
        mqoe("mqoe", 0x784, mode, mode_mask)
        mqoe("mqoe", 0x600 + step, 0)
        mqoe("mqoe", 0x700 + step, 0)
        mqoe("mqoe", 0x700 + step, 0)
    mqoe("mqoe", 0x2400, 0x0805e000, (~0xe0b81ffe & 0xffffffff) | 0x0805e000)

    cop = phase("cop_reset_request")
    cop("cop", 0x1000, 1)
    cop = phase("cop_defaults_after_reset_clear")
    ddr = layout["pools"][2]
    bus_start = ddr["physical"] & 0x7fffffff
    for offset, value in ((0x1224, 0x80000000), (0x1220, 0), (0x1228, 1), (0x161c, 0),
                          (0x1008, bus_start), (0x100c, bus_start + ddr["capacity"])):
        cop("cop", offset, value)

    cop = phase("cop_profiles_after_memory_initialization")
    for index, table_id in ((8, 1537), (1, 774), (0, 773), (2, 788), (3, 793), (4, 794)):
        table = tables[table_id]
        width = (0, 16, 32, 64, 128, 256).index(8 * table["stride"]) << 4
        flags = int(table["pool"] == 2)
        if table_id == 794:
            # Prefetch depth 32 sets bits [28:24] to 16, COP address bits [18:0]
            # are placed in [22:4], and mode 2 occupies [1:0].
            cache = layout["dispatch_cache"]["command"] & 0x7ffff
            flags = (16 << 24) | (cache << 4) | 2
        for word, value in enumerate((width, flags, table["depth"], table["command"])):
            cop("cop", 0x1400 + 16 * index + 4 * word, value)
    cop = phase("cop_dispatch_access_and_eps_mqoe_mode2")
    cop("cop", 0x1628, 4)
    cop("cop", 0x1638, 4)
    for channel in (8, 9):
        for row in range(64):
            cop("eps-dcp-map", 0x100 * (channel - 8) + 4 * row, channel * 0x11111111)
        for transmit, table_id in ((True, 769), (False, 768)):
            table = tables[table_id]
            depth = table["depth"] // 2
            command = table["command"] + depth * table["stride"] * (channel - 8)
            _channel(cop, channel, transmit, command, depth, 2)

    mqoe = phase("mqoe_band_dma_after_mac_ring_and_pointer_setup")
    for band in (0, 1):
        ba, completion = tables[1025 + band], tables[1027 + band]
        ba_producer = WMAC_COMMAND + 0x44500 + 4 * band
        completion_producer = WMAC_COMMAND + 0x56c08 + 0x10000 * band
        _channel(mqoe, band, False, ba["command"], ba["depth"], 3, ba_producer)
        _channel(mqoe, band, True, completion["command"], completion["depth"], 3, completion_producer)

    return {"bases": {"cop": 0x17400000, "mqoe": 0x17800000, "eps-dcp-map": 0x152ed000},
            "write_sequences": phases}


def _channel(emit, channel, tx, command, depth, mode, producer=0):
    base = 0x2000 if tx else 0x4000
    fields = (0x2408, 0x240c) if tx else (0x4400, 0x4404)
    lane = 4 * channel
    bit = 1 << channel
    field = 2 * channel
    emit("mqoe", base + lane, command)
    emit("mqoe", base + 0x100 + lane, depth.bit_length() - 1)
    emit("mqoe", fields[0], mode << field, 3 << field)
    emit("mqoe", fields[1], int(tx and mode == 3) * bit, bit)
    if mode == 3:
        emit("mqoe", (0x2240 if tx else 0x42c0) + lane, producer)
        emit("mqoe", base + 0x40 + lane, 8 if tx else 0)
        emit("mqoe", 0x1028, 0, bit << (16 if tx else 0))
        emit("mqoe", (0x2424 if tx else 0x4424), bit, bit)
    emit("mqoe", base + 0xc0 + lane, 0 if tx and mode == 2 else 12)
    size_field = 0x00020006 if tx and mode == 3 else 0 if tx else 0x00040000
    emit("mqoe", base + 0x80 + lane, size_field)
    if tx:
        emit("mqoe", base + 0x200 + lane, 0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("cop-start", "cop-size", "ddr-start", "ddr-size"):
        parser.add_argument(f"--{field}", type=lambda value: int(value, 0), required=True)
    parser.add_argument("--layout", type=Path, help="write full layout alongside symbol JSON")
    parser.add_argument("--register-plan", type=Path, help="write offline register sequences")
    args = parser.parse_args()
    try:
        layout = build_layout(args.cop_start, args.cop_size, args.ddr_start, args.ddr_size)
        if args.layout:
            args.layout.write_text(json.dumps(layout, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        if args.register_plan:
            args.register_plan.write_text(json.dumps(register_plan(layout), indent=2) + "\n", encoding="utf-8")
        print(json.dumps(layout["symbols"], indent=2, sort_keys=True))
    except ValueError as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
