"""Match uplink TCP byte intervals in the two Stage 6o endpoint captures."""

import argparse
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
import csv
import json
from pathlib import Path


WLAN = "wlan-to-lan"
LAN = "lan-to-wlan"
SEQ_MASK = (1 << 32) - 1


def load_trace(path):
    numeric = ("timestamp_us", "seq", "ack", "window", "ip_id", "data_bytes", "wire_bytes")
    with path.open(newline="", encoding="ascii") as source:
        return [{**row, **{key: int(row[key]) for key in numeric}, "flags": int(row["flags"], 16)}
                for row in csv.DictReader(source)]


def handshake(trace):
    syns = [row for row in trace if row["direction"] == WLAN and row["flags"] & 0x16 == 0x02]
    if not syns or len({row["seq"] for row in syns}) != 1:
        raise ValueError("Capture is missing the test connection's initial sequence number")
    base = (syns[0]["seq"] + 1) & SEQ_MASK
    replies = [row for row in trace if row["direction"] == LAN and row["flags"] & 0x16 == 0x12
               and row["ack"] == base]
    if len(syns) != 1 or len(replies) != 1:
        return base, None
    return base, (syns[0], replies[0])


def data(trace, base, payload_bytes):
    spans = []
    for row in trace:
        if row["direction"] != WLAN or not row["data_bytes"]:
            continue
        start = (row["seq"] - base) & SEQ_MASK
        end = min(1 + payload_bytes, start + row["data_bytes"])
        start = max(1, start)  # Fixture sends the one-byte U marker first.
        if end > start:
            spans.append((start, end, row))
    return spans


def add_span(intervals, start, end):
    index = bisect_left(intervals, (start,))
    if index and intervals[index - 1][1] >= start:
        index -= 1
    insert_at = index
    low, high = start, end
    overlap = 0
    while index < len(intervals) and intervals[index][0] <= high:
        first, last = intervals[index]
        overlap += max(0, min(last, end) - max(first, start))
        low, high = min(low, first), max(high, last)
        index += 1
    intervals[insert_at:index] = [(low, high)]
    return end - start - overlap


def coverage(spans):
    intervals = [(0, 1)]
    future = duplicates = overlap_bytes = 0
    gaps = []
    current = None
    for start, end, row in spans:
        frontier = intervals[0][1]
        added = add_span(intervals, start, end)
        future += start > frontier and bool(added)
        duplicates += not added
        overlap_bytes += end - start - added
        end_frontier = intervals[0][1]
        if current and end_frontier > current[0]:
            gaps.append((current[0], current[1], row["timestamp_us"]))
            current = None
        if len(intervals) > 1 and current is None:
            current = (end_frontier, row["timestamp_us"])
    return {
        "contiguous_bytes": intervals[0][1] - 1,
        "unique_bytes": sum(end - start for start, end in intervals) - 1,
        "data_records": len(spans),
        "future_records": future,
        "duplicate_records": duplicates,
        "overlap_bytes": overlap_bytes,
        "oversized_records": sum(row["wire_bytes"] > 1514 for _, _, row in spans),
    }, gaps


def multiplicity_difference(source_spans, wired_spans):
    events = Counter()
    for sign, spans in ((1, source_spans), (-1, wired_spans)):
        for start, end, _ in spans:
            events[start] += sign
            events[end] -= sign
    count = positions = excess_source = excess_wired = 0
    previous = 1
    for position, change in sorted(events.items()):
        if count:
            length = position - previous
            positions += length
            excess_source += max(0, count) * length
            excess_wired += max(0, -count) * length
        count += change
        previous = position
    return {"mismatched_byte_positions": positions,
            "excess_attempt_bytes_ax211": excess_source, "excess_attempt_bytes_wired": excess_wired}


def correlated_clock_bounds(windows, wired):
    fields = ("direction", "flags", "seq", "ack", "window", "ip_id", "data_bytes")

    def matchable(trace):
        times = defaultdict(list)
        for row in trace:
            if row["wire_bytes"] <= 1514 and row.get("ip_len_inferred", "False") == "False":
                times[tuple(row[field] for field in fields)].append(row["timestamp_us"])
        return times

    source, sink = matchable(windows), matchable(wired)
    forward, reverse = [], []
    for key in source.keys() & sink.keys():
        if len(source[key]) == len(sink[key]) == 1:
            (forward if key[0] == WLAN else reverse).append(sink[key][0] - source[key][0])
    lower, upper = max(reverse, default=None), min(forward, default=None)
    return {
        "unique_forward_matches": len(forward), "unique_reverse_matches": len(reverse),
        "wired_clock_minus_windows_us": [lower, upper],
        "compatible_with_constant_offset": lower is not None and upper is not None and lower <= upper,
    }


def gap_recovery(gaps, source_spans, min_offset, origin):
    by_start = sorted(source_spans, key=lambda span: span[0])
    starts = [span[0] for span in by_start]
    max_ends = []
    high = 0
    for _, end, _ in by_start:
        high = max(end, high)
        max_ends.append(high)
    classification = Counter()
    per_second = Counter()
    durations = []
    for start, opened, recovered in gaps:
        per_second[(opened - origin) // 1_000_000] += 1
        durations.append(recovered - opened)
        candidates = by_start[bisect_right(max_ends, start):bisect_right(starts, start)]
        times = sorted(row["timestamp_us"] for _, end, row in candidates if end > start)
        if not times:
            classification["source_coverage_missing"] += 1
        elif len(times) == 1:
            classification["no_source_repeat_observed"] += 1
        elif min_offset is not None and recovered - min_offset < times[1]:
            classification["recovered_before_source_repeat"] += 1
        else:
            classification["repeat_observed_order_unresolved"] += 1
    durations.sort()
    return {
        "count": len(gaps),
        "opens_per_second": dict(sorted(per_second.items())),
        "duration_us_p50": durations[len(durations) // 2] if durations else None,
        "duration_us_p95": durations[min(len(durations) - 1, len(durations) * 95 // 100)] if durations else None,
        "classification": dict(classification),
    }


def repeated_acks(trace, base, first_us, last_us):
    seen = Counter()
    for row in trace:
        if (row["direction"] != LAN or not first_us <= row["timestamp_us"] <= last_us
                or row["flags"] & 0x17 != 0x10 or row["data_bytes"]):
            continue
        seen[((row["ack"] - base) & SEQ_MASK, row["seq"], row["window"])] += 1
    return sum(count - 1 for count in seen.values())


def analyze(windows, wired, payload_bytes):
    win_base, win_handshake = handshake(windows)
    wired_base, wired_handshake = handshake(wired)
    if win_base != wired_base:
        raise ValueError("The two captures refer to different TCP connections")
    min_offset = max_offset = None
    if win_handshake and wired_handshake and win_handshake[1]["seq"] == wired_handshake[1]["seq"]:
        lower = wired_handshake[1]["timestamp_us"] - win_handshake[1]["timestamp_us"]
        upper = wired_handshake[0]["timestamp_us"] - win_handshake[0]["timestamp_us"]
        if lower <= upper:
            min_offset, max_offset = lower, upper
    win_spans = data(windows, win_base, payload_bytes)
    wired_spans = data(wired, wired_base, payload_bytes)
    if not win_spans or not wired_spans:
        raise ValueError("Either capture is missing the up-direction payload")
    win_coverage, _ = coverage(win_spans)
    wired_coverage, gaps = coverage(wired_spans)
    start, end = wired_spans[0][2]["timestamp_us"], wired_spans[-1][2]["timestamp_us"]
    correlation = correlated_clock_bounds(windows, wired)
    # Each observed packet crossed the link after the corresponding source capture.
    # The direction-specific extrema bound clock offset without estimating one-way delay.
    tighter = correlation["wired_clock_minus_windows_us"][0] if correlation["compatible_with_constant_offset"] else None
    return {
        "windows": win_coverage,
        "wired": wired_coverage,
        "transmission_multiplicity": multiplicity_difference(win_spans, wired_spans),
        "wired_same_ack_seq_window_repeats": repeated_acks(wired, wired_base, start, end),
        "wired_gaps": gap_recovery(gaps, win_spans, min_offset, start),
        "syn_clock_bounds_us": [min_offset, max_offset],
        "correlated_clock_bounds": correlation,
        "wired_gaps_using_correlated_clock_lower_bound": gap_recovery(gaps, win_spans, tighter, start),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("prefix", type=Path, help="Capture pair prefix, without side-specific filename suffix")
    parser.add_argument("--payload-bytes", type=int, default=100 * 1024 * 1024)
    args = parser.parse_args()
    if args.payload_bytes <= 0 or args.payload_bytes >= 1 << 31:
        parser.error("payload byte count must be within the unambiguous TCP sequence interval")
    with Path(f"{args.prefix}-tcp-capture.json").open(encoding="ascii") as status:
        meta = json.load(status)
    from capture_tcp_headers import verify_capture
    verify_capture("AX211", meta["windows"])
    verify_capture("Wired", meta["linux"])
    windows = load_trace(Path(f"{args.prefix}-ax211-tcp-headers.csv"))
    wired = load_trace(Path(f"{args.prefix}-wired-tcp-headers.csv"))
    print(json.dumps(analyze(windows, wired, args.payload_bytes), indent=2))


if __name__ == "__main__":
    main()
