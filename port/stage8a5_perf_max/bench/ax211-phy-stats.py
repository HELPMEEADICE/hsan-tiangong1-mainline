"""Read per-PHY Windows WLAN counters after the sealed bench verifies its AP."""

import struct


CURRENT_CONNECTION = 7
STATISTICS = 0x10000101
CONNECTION_BSSID_OFFSET = 560
CONNECTION_SECURITY_OFFSET = 588
PHY_COUNT_OFFSET = 216
PHY_ROWS_OFFSET = 224
PHY_ROW = struct.Struct("<18Q")
UNKNOWN = (1 << 64) - 1
FIELD_NAMES = (
    "tx_frames", "tx_multicast", "tx_failed", "tx_retry", "tx_multiple_retry",
    "tx_lifetime_exceeded", "tx_fragments", "rts_success", "rts_failure", "ack_failure",
    "rx_frames", "rx_multicast", "rx_promiscuous", "rx_lifetime_exceeded", "rx_duplicate",
    "rx_fragments", "rx_promiscuous_fragments", "rx_fcs_error",
)


def decode_statistics(data):
    """Decode the aligned WLAN_STATISTICS.PhyCounters array from wlanapi.h."""
    if len(data) < PHY_ROWS_OFFSET:
        raise ValueError("Short WLAN_STATISTICS header")
    count, = struct.unpack_from("<I", data, PHY_COUNT_OFFSET)
    if count > (len(data) - PHY_ROWS_OFFSET) // PHY_ROW.size:
        raise ValueError("Truncated WLAN_STATISTICS PHY rows")
    rows = []
    for index in range(count):
        entries = PHY_ROW.unpack_from(data, PHY_ROWS_OFFSET + index * PHY_ROW.size)
        counters = {key: None if value == UNKNOWN else value
                    for key, value in zip(FIELD_NAMES, entries, strict=True)}
        rows.append({"index": index, **counters})
    return {"size": len(data), "phy_count": count, "rows": rows}


def _check_link(sampler, bssid):
    status, data = sampler.query(CURRENT_CONNECTION)
    if status or len(data) < CONNECTION_SECURITY_OFFSET + 16:
        raise RuntimeError(f"Cannot verify the AX211 Native Wi-Fi association (status {status})")
    state, = struct.unpack_from("<I", data)
    security, one_x, auth, cipher = struct.unpack_from("<4I", data, CONNECTION_SECURITY_OFFSET)
    connected = data[CONNECTION_BSSID_OFFSET:CONNECTION_BSSID_OFFSET + 6]
    if state != 1 or connected != bssid or (security, one_x, auth, cipher) != (1, 0, 7, 4):
        raise RuntimeError("AX211 is not associated to the expected WPA2-PSK/CCMP BSSID")


def snapshot(sampler, checked_bssid):
    """Read one snapshot using an open LinkSampler and the bench-verified BSSID."""
    if isinstance(checked_bssid, bytes):
        checked_bssid = checked_bssid.decode("ascii")
    bssid = bytes.fromhex(checked_bssid.replace(":", ""))
    if len(bssid) != 6:
        raise ValueError("Expected a six-byte bench-verified BSSID")
    _check_link(sampler, bssid)
    status, data = sampler.query(STATISTICS)
    _check_link(sampler, bssid)
    result = {"bssid": bssid.hex(":"), "status": status}
    if status:
        return result
    try:
        return {**result, **decode_statistics(data)}
    except ValueError as error:
        return {**result, "size": len(data), "decode_error": str(error)}


def delta(before, after):
    """Keep counters per row and discard unavailable or reset observations."""
    if ("rows" not in before or "rows" not in after or before["bssid"] != after["bssid"] or
            before["phy_count"] != after["phy_count"]):
        return {"rows": [], "active_tx_row": None}
    rows = []
    for start, end in zip(before["rows"], after["rows"], strict=True):
        if start["index"] != end["index"]:
            return {"rows": [], "active_tx_row": None}
        counters = {key: end[key] - start[key]
                    if start[key] is not None and end[key] is not None and end[key] >= start[key] else None
                    for key in FIELD_NAMES}
        rows.append({"index": start["index"], **counters})
    active = [row["index"] for row in rows if (row["tx_frames"] or 0) > 0]
    return {"rows": rows, "active_tx_row": active[0] if len(active) == 1 else None}
