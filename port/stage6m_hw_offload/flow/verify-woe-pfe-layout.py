#!/usr/bin/env python3
"""Check fixed WOE forwarding rows against the original HBMB capture."""

from pathlib import Path
from struct import pack, unpack


STOCK = Path(__file__).resolve().parents[3] / "analysis/stage6_hw_offload/stock-ifc"
WOE_PORT = 1
GEMAC2_PORT = 10


def ifc_untagged_key(slot, ingress_port, destination):
    """Encode the seven classifier staging words for exact DMAC and no tag."""
    if not 0 <= slot < 512 or not 0 <= ingress_port < 16 or len(destination) != 6:
        raise ValueError("invalid IFC match")
    return (
        int.from_bytes(destination[2:], "big"),
        int.from_bytes(destination[:2], "big"),
        1 | (1 << 8) | (73 << 16),  # Two DMAC selectors and tag_type.
        1 << (16 + ingress_port),
        slot | (1 << 11) | (5 << 12) | (1 << 16) | (1 << 17) | (4 << 18),
        1 << 27,
        0,
    )


def ifc_l2_action(next_hop, stat, queue_enable):
    """Encode the stock Ethernet forwarding action (opcode 14)."""
    if not 1 <= next_hop < 512 or not 1 <= stat < 128 or not 0 <= queue_enable < 4:
        raise ValueError("invalid IFC action")
    return ((14 << 10) | (1 << 8) | 1, (queue_enable << 20) | (stat << 13),
            (1 << 17) | (next_hop << 8), 0, 0, 0, 0, 0)


def next_hop_row(port, vport):
    """Encode NHP with explicit vport and no address edits."""
    if not 0 <= port < 32 or not 0 <= vport < 256:
        raise ValueError("invalid NHP destination")
    return (0, 0, (1 << 25) | (port << 20) | ((vport & 31) << 27), (1 << 3) | (vport >> 5))


def verify_snapshot(name, words, *, nhp=False):
    snapshot = (STOCK / name).read_bytes()
    if nhp:
        # The active HW NHP readback includes bit 26 beyond the written image.
        observed = list(unpack("<4I", snapshot))
        observed[2] &= ~(1 << 26)
        snapshot = pack("<4I", *observed)
    if snapshot != pack(f"<{len(words)}I", *words):
        raise ValueError(f"unexpected SRAM encoding for {name}")


def main():
    verify_snapshot("ifc-12.bin", ifc_l2_action(1, 1, 3))
    verify_snapshot("ifc-14.bin", ifc_l2_action(2, 3, 0))
    verify_snapshot("nhp-1.bin", next_hop_row(WOE_PORT, 0), nhp=True)
    verify_snapshot("nhp-2.bin", next_hop_row(GEMAC2_PORT, 0), nhp=True)
    key = ifc_untagged_key(12, GEMAC2_PORT, bytes.fromhex("020000060801"))
    expected = (0x00060801, 0x00000200, 0x00490101, 0x04000000, 0x0013580C,
                0x08000000, 0)
    if key != expected:
        raise ValueError("unexpected IFC staging key for the Stage 6k DNAT fixture")
    print("Stock IFC/NHP snapshots and Stage 6k IFC staging fixture match")


if __name__ == "__main__":
    main()
