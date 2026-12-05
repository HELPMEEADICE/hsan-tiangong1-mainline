"""Capture the three Stage 6m A9 echo requests on the associated AX211."""

import argparse
from collections import Counter
from contextlib import contextmanager
import ctypes
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
from socket import inet_aton
from struct import iter_unpack, unpack_from
import sys
import time
from uuid import UUID


ROOT = Path(__file__).resolve().parents[3]
sys.dont_write_bytecode = True
spec = spec_from_file_location("ax211_npcap", ROOT / "port/stage6i_hw_offload/ax211-pcap.py")
pcap = module_from_spec(spec)
spec.loader.exec_module(pcap)

SSID = "Tiangong1-Mainline-5G-80"
AP_IP = "192.168.77.1"
STA_IP = "192.168.77.2"
IP_LENGTH = 284


def write_json(report, **fields):
    report.write((json.dumps(fields, sort_keys=True) + "\n").encode("ascii"))
    report.flush()


@contextmanager
def open_capture(guid, ap, sta, report):
    guid = UUID(guid.decode("ascii") if isinstance(guid, bytes) else str(guid))
    ap, sta = map(pcap.mac_bytes, (ap, sta))
    if ap == sta:
        raise ValueError("The AP and AX211 require distinct MAC addresses")
    identity = pcap.verify_association(guid, sta, SSID, ap)
    capture_filter = (f"ether dst {sta.hex(':')} and ip "
                      f"and src host {AP_IP} and dst host {STA_IP} and ip[2:2] = {IP_LENGTH} "
                      "and (ip[6:2] & 0x3fff) = 0 and icmp and icmp[0] = 8 and icmp[1] = 0")
    device = f"\\Device\\NPF_{{{str(guid).upper()}}}"
    library = pcap.load_npcap()
    error = ctypes.create_string_buffer(256)
    handle = library.pcap_open_live(device.encode("ascii"), pcap.SNAPLEN, 0, 50, error)
    if not handle:
        raise RuntimeError(f"Npcap could not open AX211: {error.value.decode('utf-8', 'replace')}")
    try:
        if library.pcap_datalink(handle) != pcap.DLT_EN10MB:
            raise RuntimeError("The AX211 Npcap datalink is not Ethernet")
        program = pcap.BpfProgram()
        if library.pcap_compile(handle, ctypes.byref(program), capture_filter.encode("ascii"), 1, 0xFFFFFFFF):
            raise pcap.pcap_error(library, handle, "pcap_compile")
        try:
            if library.pcap_setfilter(handle, ctypes.byref(program)):
                raise pcap.pcap_error(library, handle, "pcap_setfilter")
        finally:
            library.pcap_freecode(ctypes.byref(program))
        if library.pcap_setmintocopy(handle, 1):
            raise pcap.pcap_error(library, handle, "pcap_setmintocopy")
        if library.pcap_setnonblock(handle, 1, error):
            raise RuntimeError(f"Npcap nonblocking mode failed: {error.value.decode('utf-8', 'replace')}")
        write_json(report, event="AX211_A9_ICMP_READY", filter=capture_filter,
                   expected_ap_source_mac=ap.hex(":"), **identity)
        yield pcap.Capture(library, handle, sta, ap)
    finally:
        library.pcap_close(handle)


def checksum_ok(data):
    total = sum(word for (word,) in iter_unpack("!H", data))
    total = (total & 0xFFFF) + (total >> 16)
    return (total & 0xFFFF) + (total >> 16) == 0xFFFF


def parse_echo(frame, ap, sta):
    if (len(frame) < IP_LENGTH + 14 or frame[:6] != sta or frame[12:14] != b"\x08\x00" or
            frame[14] != 0x45 or frame[23] != 1 or frame[26:34] != inet_aton(AP_IP) + inet_aton(STA_IP)):
        return None
    length, ip_id, fragment = unpack_from("!HHH", frame, 16)
    icmp = frame[34:IP_LENGTH + 14]
    if length != IP_LENGTH or fragment & 0x3FFF or icmp[:2] != b"\x08\x00":
        return None
    identifier, seq = unpack_from("!HH", icmp, 4)
    if seq > 3:
        return None
    return {
        "ether_src_mac": frame[6:12].hex(":"),
        "expected_ap_source_mac": ap.hex(":"), "ap_source_matches": frame[6:12] == ap,
        "icmp_id": identifier, "icmp_seq": seq, "ip_id": ip_id, "ip_length": length,
        "ip_checksum_ok": checksum_ok(frame[14:34]), "icmp_checksum_ok": checksum_ok(icmp),
        "payload_sha256": sha256(icmp[8:]).hexdigest(),
    }


def collect(capture, report, timeout):
    groups = {}
    sources = Counter()
    seen = set()
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        frame = capture.next_frame()
        if frame is None:
            time.sleep(0.01)
            continue
        echo = parse_echo(frame, capture.sender_mac, capture.mac)
        if echo is None:
            continue
        source = (echo["ether_src_mac"], echo["ap_source_matches"])
        sources[source] += 1
        key = (source[0], echo["icmp_id"], echo["icmp_seq"])
        if key in seen:
            continue
        seen.add(key)
        header = capture.header.contents
        echo["captured_at_us"] = header.seconds * 1_000_000 + header.microseconds
        write_json(report, event="AX211_A9_ICMP_ECHO", **echo)
        if not echo["ap_source_matches"]:
            continue
        group = groups.setdefault(echo["icmp_id"], set())
        group.add(echo["icmp_seq"])
        if group in ({0, 1, 2}, {1, 2, 3}):
            break
    result = {
        "expected": 3,
        "expected_ap_source_mac": capture.sender_mac.hex(":"),
        "sequences_by_icmp_id": {key: sorted(group) for key, group in groups.items()},
        "source_counts": [
            {"ether_src_mac": mac, "ap_source_matches": matches, "frames": count}
            for (mac, matches), count in sorted(sources.items())
        ],
    }
    write_json(report, event="AX211_A9_ICMP_RESULT", **result)
    return result


def measure(guid, ap, sta, report, send=None, *, timeout=8):
    """Open the exact capture, run an optional bridge-side probe callback, then read evidence."""
    if not 0 < timeout <= 30:
        raise ValueError("The capture timeout must be between 0 and 30 seconds")
    with open_capture(guid, ap, sta, report) as capture:
        if send is not None:
            send()
        return collect(capture, report, timeout)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--guid", required=True, type=UUID)
    parser.add_argument("--ap", required=True, help="Stage 6m AP BSSID")
    parser.add_argument("--sta", required=True, help="associated AX211 MAC")
    parser.add_argument("--timeout", type=float, default=20)
    args = parser.parse_args()
    measure(args.guid, args.ap, args.sta, sys.stdout.buffer, timeout=args.timeout)


if __name__ == "__main__":
    main()
