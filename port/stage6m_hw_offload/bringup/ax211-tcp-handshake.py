"""Capture the fixed canary TCP handshake headers on the selected AX211."""

from contextlib import contextmanager
import ctypes
from importlib.util import module_from_spec, spec_from_file_location
from ipaddress import IPv4Address
from pathlib import Path
from struct import unpack_from
import sys
import time
from uuid import UUID


sys.dont_write_bytecode = True
spec = spec_from_file_location("stage6m_ax211_icmp_ffi", Path(__file__).with_name("ax211-a9-icmp.py"))
a9 = module_from_spec(spec)
spec.loader.exec_module(a9)
pcap = a9.pcap

SNAPLEN = 14 + 20 + 20
CAPTURE_LIMIT = 32
DRAIN_SECONDS = 0.2


def handshake_filter(station, source, endpoint):
    sta_ip, sta_port = source
    peer_ip, peer_port = endpoint
    return ("ip and (ip[0] & 0xf) = 5 and (ip[6:2] & 0x3fff) = 0 and tcp "
            f"and (tcp[13] & 6) != 0 and ((ether src {station.hex(':')} "
            f"and src host {sta_ip} and src port {sta_port} and dst host {peer_ip} and dst port {peer_port}) "
            f"or (ether dst {station.hex(':')} and src host {peer_ip} and src port {peer_port} "
            f"and dst host {sta_ip} and dst port {sta_port}))")


def open_capture(guid, capture_filter, station):
    library = pcap.load_npcap()
    device = f"\\Device\\NPF_{{{str(guid).upper()}}}"
    error = ctypes.create_string_buffer(256)
    handle = library.pcap_open_live(device.encode("ascii"), SNAPLEN, 0, 50, error)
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
        return pcap.Capture(library, handle, station, None)
    except Exception:
        library.pcap_close(handle)
        raise


def parse_header(frame, station, source, endpoint):
    if (len(frame) != SNAPLEN or frame[12:14] != b"\x08\x00" or frame[14] != 0x45 or frame[23] != 6):
        return None
    length, ip_id, fragment = unpack_from("!HHH", frame, 16)
    src_port, dst_port, seq, ack, offset, flags = unpack_from("!HHIIBB", frame, 34)
    tcp_header_bytes = (offset >> 4) * 4
    if fragment & 0x3FFF or tcp_header_bytes < 20 or length < 20 + tcp_header_bytes or not flags & 6:
        return None
    src, dst = (IPv4Address(frame[26:30]), src_port), (IPv4Address(frame[30:34]), dst_port)
    if (src, dst) == (source, endpoint) and frame[6:12] == station:
        direction = "ax211-to-lan"
    elif (src, dst) == (endpoint, source) and frame[:6] == station:
        direction = "lan-to-ax211"
    else:
        return None
    kind = "RST" if flags & 4 else "SYN-ACK" if flags & 16 else "SYN"
    return {"direction": direction, "kind": kind, "flags": f"0x{flags:02x}", "seq": seq, "ack": ack,
            "ip_id": ip_id, "ip_length": length, "tcp_header_bytes": tcp_header_bytes,
            "src_mac": frame[6:12].hex(":"), "dst_mac": frame[:6].hex(":")}


def drain(capture, station, source, endpoint, report):
    deadline = time.monotonic() + DRAIN_SECONDS
    seen = 0
    counts = {}
    try:
        while seen < CAPTURE_LIMIT and time.monotonic() < deadline:
            frame = capture.next_frame()
            if frame is None:
                time.sleep(0.005)
                continue
            seen += 1
            packet = parse_header(frame, station, source, endpoint)
            if packet is None:
                continue
            header = capture.header.contents
            packet["captured_at_us"] = header.seconds * 1_000_000 + header.microseconds
            key = f"{packet['direction']} {packet['kind']}"
            counts[key] = counts.get(key, 0) + 1
            a9.write_json(report, event="AX211_TCP_HANDSHAKE_HEADER", **packet)
    finally:
        a9.write_json(report, event="AX211_TCP_HANDSHAKE_RESULT", matched=sum(counts.values()),
                      counts=counts, capped=seen >= CAPTURE_LIMIT)


@contextmanager
def capture_handshake(guid, station, source, endpoint, report):
    """Keep a non-promiscuous header capture open while the fixed socket connects."""
    capture = None
    try:
        guid = UUID(guid.decode("ascii") if isinstance(guid, bytes) else str(guid))
        station = pcap.mac_bytes(station)
        source = (IPv4Address(source[0]), source[1])
        endpoint = (IPv4Address(endpoint[0]), endpoint[1])
        capture_filter = handshake_filter(station, source, endpoint)
        capture = open_capture(guid, capture_filter, station)
        a9.write_json(report, event="AX211_TCP_HANDSHAKE_READY", guid=str(guid),
                      station_mac=station.hex(":"), snaplen=SNAPLEN, filter=capture_filter)
    except Exception as error:
        a9.write_json(report, event="AX211_TCP_HANDSHAKE_CAPTURE_ERROR", stage="open", error=str(error))
    try:
        yield
    finally:
        if capture is not None:
            try:
                drain(capture, station, source, endpoint, report)
            except Exception as error:
                a9.write_json(report, event="AX211_TCP_HANDSHAKE_CAPTURE_ERROR", stage="read", error=str(error))
            finally:
                try:
                    capture.library.pcap_close(capture.handle)
                except Exception as error:
                    a9.write_json(report, event="AX211_TCP_HANDSHAKE_CAPTURE_ERROR", stage="close", error=str(error))
