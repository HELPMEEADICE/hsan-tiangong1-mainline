"""Capture headers for the four HE160 SHA sockets on AX211 and direct GEMAC2 peer."""

from contextlib import ExitStack
import csv
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
SEALED = ROOT / "port/stage6o_hw_offload/bringup/capture_tcp_headers.py"
RESULTS = ROOT / "analysis/stage8a5_perf_max"
WLAN = "192.168.77.2"
WIRED = "192.0.2.2"
INTERFACE = "enp5s0"
SEQ_MASK = 0xffffffff

# Extend the sealed adapter in memory and send the same decoder to the E5. The
# SHA client still allocates its own source ports. Only the destination socket
# and address pair are known before capture, and the four ports are verified after.
MULTIFLOW = r"""
_decode_one = decode
FIELDS = (*FIELDS, 'wlan_port')
PACKET_CAP = 800_000

def exact_filter(source, destination):
    wlan, wired, port = source[0], destination[0], destination[1]
    return (f'ip and tcp and ((src host {wlan} and dst host {wired} and dst port {port}) or '
            f'(src host {wired} and src port {port} and dst host {wlan}))')

def decode(frame, wire_bytes, source, destination):
    if len(frame) < 54:
        return None
    offset = 14 + (frame[14] & 15) * 4
    if len(frame) < offset + 20:
        return None
    first, second = unpack_from('!HH', frame, offset)
    port = first if frame[26:30] == source[0].packed else second
    row = _decode_one(frame, wire_bytes, (source[0], port), destination) if port else None
    return (*row, port) if row is not None else None
"""


def _substitute(program, old, new):
    if program.count(old) != 1:
        raise ValueError("The sealed Stage 6o capture adapter differs from the expected source")
    return program.replace(old, new)


def _adapter():
    source = SEALED.read_text(encoding="utf-8")
    source = _substitute(source, "Path(__file__).read_bytes()", "REMOTE_SOURCE")
    source = _substitute(source, "scope['capture']('enp6s0'", f"scope['capture']('{INTERFACE}'")
    program = (source + MULTIFLOW).encode("utf-8")
    scope = {"__name__": "stage8a5_header_capture", "REMOTE_SOURCE": program}
    exec(compile(program, str(SEALED), "exec"), scope)
    return scope


def _coverage(path, ports, size, stats, verify):
    verify(path.name, stats)
    if stats.get("unparsed") != 0 or stats.get("capped") is not False:
        raise ValueError(f"{path.name}: libpcap decoding or record-cap evidence is incomplete")
    flows = {port: {"records": 0, "syn": None, "synack": None, "intervals": []} for port in ports}
    count = 0
    with path.open(newline="", encoding="ascii") as capture:
        for row in csv.DictReader(capture):
            count += 1
            port = int(row["wlan_port"])
            if port not in flows:
                raise ValueError(f"{path.name}: TCP source port {port} was outside the measured SHA sockets")
            flow = flows[port]
            flow["records"] += 1
            flags, seq, ack = int(row["flags"], 16), int(row["seq"]), int(row["ack"])
            length, timestamp = int(row["data_bytes"]), int(row["timestamp_us"])
            if row["direction"] == "wlan-to-lan":
                if (flags & 0x16) == 0x02:
                    if flow["syn"] not in (None, seq):
                        raise ValueError(f"{path.name}: TCP source port {port} reused during capture")
                    flow["syn"] = seq
                    flow.setdefault("syn_timestamp_us", timestamp)
                if length:
                    if flow["syn"] is None:
                        raise ValueError(f"{path.name}: uplink data preceded the SYN for TCP source port {port}")
                    start = (seq + bool(flags & 0x02) - flow["syn"] - 1) & SEQ_MASK
                    if start < size:
                        flow["intervals"].append((start, min(size, start + length)))
            elif row["direction"] == "lan-to-wlan":
                if (flags & 0x16) == 0x12:
                    if (flow["syn"] is None or ack != ((flow["syn"] + 1) & SEQ_MASK)
                            or flow["synack"] not in (None, seq)):
                        raise ValueError(f"{path.name}: inconsistent SYN-ACK for TCP source port {port}")
                    flow["synack"] = seq
                    flow.setdefault("synack_timestamp_us", timestamp)
            else:
                raise ValueError(f"{path.name}: unknown capture direction {row['direction']!r}")

    if count != stats["matched"]:
        raise ValueError(f"{path.name}: read {count} records, libpcap reported {stats['matched']} matching rows")
    for flow in flows.values():
        covered = end = 0
        for first, last in sorted(flow.pop("intervals")):
            covered += max(0, last - max(first, end))
            end = max(end, last)
        flow["uplink_unique_bytes"] = covered
    return {"records": count, "flows": flows}


def _attribute(directory, tag, sha, stats, verify):
    ports, size = sha["source_ports"], sha["bytes_per_flow_per_direction"]
    if len(ports) != 4 or len(set(ports)) != 4 or not all(1 <= port <= 65535 for port in ports) or size <= 0:
        raise ValueError("The SHA results did not identify four distinct TCP source ports and a positive byte count")
    profiles = {}
    for name, key in (("ax211", "windows"), ("wired", "linux")):
        profiles[name] = _coverage(directory / f"{tag}-{name}-tcp-headers.csv", ports, size, stats[key], verify)
    failures = []
    offset_bounds = []
    for port in ports:
        ax211, wired = (profiles[end]["flows"][port] for end in ("ax211", "wired"))
        for name, flow in (("ax211", ax211), ("wired", wired)):
            if flow["syn"] is None or flow["synack"] is None:
                failures.append(f"{name}: TCP source port {port} is missing part of the handshake")
            if flow["uplink_unique_bytes"] != size:
                failures.append(f"{name}: TCP source port {port} captured {flow['uplink_unique_bytes']}/{size} uplink bytes")
        if (ax211["syn"], ax211["synack"]) != (wired["syn"], wired["synack"]):
            failures.append(f"The captured TCP sequence identities disagree for source port {port}")
        elif ax211["syn"] is not None and ax211["synack"] is not None:
            offset_bounds.append((wired["synack_timestamp_us"] - ax211["synack_timestamp_us"],
                                  wired["syn_timestamp_us"] - ax211["syn_timestamp_us"]))
    result = {"endpoints": profiles, "failures": failures}
    if len(offset_bounds) == len(ports):
        lower, upper = max(row[0] for row in offset_bounds), min(row[1] for row in offset_bounds)
        result["wired_minus_ax211_syn_clock_bounds_us"] = [lower, upper] if lower <= upper else None
    return result


def run(integrity, transport, password, guid, port, address, directory):
    """Run SHA once, even when capture setup fails. Keep capture validity separate."""
    directory = Path(directory).resolve()
    if address != WLAN or not 1 <= port <= 65535 or not directory.is_relative_to(RESULTS):
        raise ValueError("TCP headers require the isolated HE160 fixture and Stage 8a-5 archive")
    tag = f"he160-sha-p4-{port}"
    attribution = {"valid": False, "filter_addresses": [WLAN, WIRED], "tcp_destination_port": port,
                   "wired_interface": INTERFACE, "failures": []}
    output = directory / f"{tag}-header-attribution.json"
    errors = attribution["failures"]
    capture = ExitStack()
    stats = sha = None
    try:
        try:
            try:
                if guid is None:
                    raise ValueError("No verified HE160 AX211 interface was recorded")
                scope = _adapter()
                stats = capture.enter_context(scope["capture_pair"](
                    transport, password, guid, (WLAN, 1), (WIRED, port), directory, tag))
            except Exception as error:
                errors.append(f"Capture start: {error}")
            sha = integrity()
        finally:
            try:
                capture.close()
            except Exception as error:
                errors.append(f"Capture stop/quality: {error}")
        if not errors:
            try:
                result = _attribute(directory, tag, sha, stats, scope["verify_capture"])
                errors.extend(result.pop("failures"))
                attribution.update(result)
            except (csv.Error, KeyError, OSError, RuntimeError, TypeError, ValueError) as error:
                errors.append(f"Capture attribution: {error}")
        attribution["valid"] = not errors
        sha["tcp_headers"] = {"valid": attribution["valid"], "failures": errors, "attribution_file": output.name}
        return sha
    finally:
        if stats is not None:
            attribution["capture"] = stats
        if not attribution["valid"] and not errors:
            errors.append("SHA transfer did not return verifiable flow identities")
        try:
            with output.open("x", encoding="utf-8") as file:
                json.dump(attribution, file, indent=2)
                file.write("\n")
        except OSError as error:
            errors.append(f"Capture attribution archive: {error}")
            if sha is not None and "tcp_headers" in sha:
                sha["tcp_headers"]["valid"] = False
                sha["tcp_headers"].pop("attribution_file", None)
