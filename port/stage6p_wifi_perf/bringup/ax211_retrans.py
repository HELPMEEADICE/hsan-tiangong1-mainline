"""Count repeated uplink TCP sequence coverage on the bench's AX211 adapter."""

from contextlib import contextmanager
import ctypes as ct
from importlib.util import module_from_spec, spec_from_file_location
from ipaddress import IPv4Address
from pathlib import Path
from struct import unpack_from
import sys
from threading import Event, Thread
from time import monotonic, sleep
from uuid import UUID


sys.dont_write_bytecode = True
BASE = Path(__file__).resolve().parents[2] / "stage6o_hw_offload/bringup"
PACKET_CAP = 2_000_000
# Ethernet plus up to 60 bytes each for the IPv4 and TCP headers.
SNAPLEN = 14 + 60 + 60
SEQ_MODULUS = 1 << 32


def load(name):
    spec = spec_from_file_location(f"stage6p_{name}", BASE / f"{name}.py")
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


headers = load("capture_tcp_headers")
intervals = load("analyze_uplink_trace")


class FlowCoverage:
    def __init__(self):
        self.spans = []
        self.base = None
        self.frontier = 0
        self.stats = dict(syn_records=0, fin_records=0, reused_tuple=False, payload_records=0,
                          overlapping_records=0, fully_repeated_records=0, repeated_bytes=0,
                          unique_payload_bytes=0, oversized_records=0, inferred_ip_length_records=0)

    def add(self, seq, flags, size, wire_bytes, inferred):
        if flags & 0x16 == 0x02:
            self.stats["syn_records"] += 1
            origin = (seq + 1) % SEQ_MODULUS
            self.stats["reused_tuple"] |= self.base not in (None, origin)
            if self.base is None:
                self.base = origin
        if flags & 0x01:
            self.stats["fin_records"] += 1
        if not size or self.stats["reused_tuple"]:
            return
        seq += bool(flags & 0x02)
        if self.base is None:
            self.base = seq % SEQ_MODULUS
        # Unwrap around the furthest observed end, keeping very old retransmissions
        # in their original sequence range when the initial sequence number wraps.
        half = SEQ_MODULUS // 2
        start = self.frontier + (seq - self.base - self.frontier + half) % SEQ_MODULUS - half
        end = start + size
        self.frontier = max(self.frontier, end)
        added = intervals.add_span(self.spans, start, end)
        self.stats["payload_records"] += 1
        self.stats["overlapping_records"] += added < size
        self.stats["fully_repeated_records"] += added == 0
        self.stats["repeated_bytes"] += size - added
        self.stats["unique_payload_bytes"] += added
        self.stats["oversized_records"] += wire_bytes > 1514
        self.stats["inferred_ip_length_records"] += inferred


def apply_filter(library, handle, expression):
    program = headers.BpfProgram()
    if library.pcap_compile(handle, ct.byref(program), expression.encode("ascii"), 1, 0xFFFFFFFF):
        raise RuntimeError(library.pcap_geterr(handle).decode("utf-8", "replace"))
    try:
        if library.pcap_setfilter(handle, ct.byref(program)):
            raise RuntimeError(library.pcap_geterr(handle).decode("utf-8", "replace"))
    finally:
        library.pcap_freecode(ct.byref(program))


@contextmanager
def capture(guid, source_address, destination, source_ports, seconds=18):
    """Open one BPF-filtered handle before launching iperf and fill the result on exit.

    Counts refer to captured records and overlapping payload sequence bytes.
    Npcap can observe LSO records ahead of segmentation, so record counts do not
    represent wire TCP segments. The capture retains no packet content.
    """
    source_address = IPv4Address(source_address)
    destination = IPv4Address(destination[0]), destination[1]
    ports = sorted(set(source_ports))
    if not 1 <= len(ports) <= 32 or not all(0 < port < 65536 for port in (*ports, destination[1])):
        raise ValueError("Specify one to 32 valid TCP source ports and a valid destination port")
    if not 0 < seconds <= 30:
        raise ValueError("Capture duration must be positive and at most 30 seconds")
    interface = f"\\Device\\NPF_{{{str(UUID(str(guid))).upper()}}}"
    port_filter = " or ".join(f"src port {port}" for port in ports)
    expression = (f"ip and tcp and src host {source_address} and dst host {destination[0]} "
                  f"and dst port {destination[1]} and ({port_filter})")
    flows = {port: FlowCoverage() for port in ports}
    results = {"source_address": str(source_address), "destination_address": str(destination[0]),
               "destination_port": destination[1], "filter": expression, "matched": 0,
               "unparsed": 0, "capped": False, "deadline_expired": False}
    error = ct.create_string_buffer(256)
    library = headers.libpcap()
    handle = library.pcap_open_live(interface.encode("ascii"), SNAPLEN, 0, 50, error)
    if not handle:
        raise RuntimeError(error.value.decode("utf-8", "replace"))
    try:
        if library.pcap_datalink(handle) != 1:
            raise RuntimeError("The AX211 capture adapter must expose Ethernet headers")
        apply_filter(library, handle, expression)
        if library.pcap_setnonblock(handle, 1, error):
            raise RuntimeError(error.value.decode("utf-8", "replace"))
        done = Event()
        started = monotonic()

        def collect():
            header = ct.POINTER(headers.Header)()
            data = ct.c_void_p()
            try:
                while monotonic() - started < seconds:
                    status = library.pcap_next_ex(handle, ct.byref(header), ct.byref(data))
                    if status == 0:
                        if done.wait(0.002):
                            return
                        continue
                    if status != 1:
                        raise RuntimeError(library.pcap_geterr(handle).decode("utf-8", "replace"))
                    row = header.contents
                    if not data.value or not 0 < row.captured_bytes <= min(SNAPLEN, row.wire_bytes):
                        raise RuntimeError("Npcap returned an invalid record length")
                    frame = ct.string_at(data, row.captured_bytes)
                    offset = 14 + (frame[14] & 15) * 4 if len(frame) >= 54 else len(frame)
                    port = unpack_from("!H", frame, offset)[0] if len(frame) >= offset + 2 else 0
                    decoded = headers.decode(frame, row.wire_bytes, (source_address, port), destination)
                    if port in flows and decoded and decoded[0] == "wlan-to-lan":
                        _, flags, seq, _, _, _, size, wire_bytes, inferred = decoded
                        flows[port].add(seq, int(flags, 16), size, wire_bytes, inferred)
                        results["matched"] += 1
                    else:
                        results["unparsed"] += 1
                    if results["matched"] + results["unparsed"] >= PACKET_CAP:
                        results["capped"] = True
                        return
                results["deadline_expired"] = True
            except Exception as exc:
                results["reader_error"] = str(exc)

        reader = Thread(target=collect, name="ax211-retrans")
        reader.start()
        try:
            yield results
        finally:
            # Allow the live read timeout to deliver the final short batch.
            if reader.is_alive():
                sleep(0.06)
            done.set()
            reader.join()
            results["capture_seconds"] = monotonic() - started
            stats = (ct.c_uint * 8)()
            if library.pcap_stats(handle, stats) == 0:
                results.update(received=stats[0], dropped=stats[1], interface_dropped=stats[2])
            else:
                results["stats_error"] = library.pcap_geterr(handle).decode("utf-8", "replace")
            results["flows"] = {port: flow.stats for port, flow in flows.items()}
            results["complete"] = (not any(results.get(key) for key in
                                           ("reader_error", "unparsed", "capped", "deadline_expired"))
                                   and results.get("dropped") == results.get("interface_dropped") == 0
                                   and all(flow.stats["syn_records"] and flow.stats["payload_records"]
                                           and not flow.stats["reused_tuple"] for flow in flows.values()))
    finally:
        library.pcap_close(handle)
