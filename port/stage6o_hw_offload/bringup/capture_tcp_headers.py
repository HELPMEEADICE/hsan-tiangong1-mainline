"""Capture Ethernet TCP headers for one isolated fixture flow via Npcap or libpcap."""

import argparse
from base64 import b64encode
from contextlib import contextmanager
import csv
import ctypes as ct
from ctypes.util import find_library
from ipaddress import IPv4Address
import json
import os
from pathlib import Path
import re
from shlex import join as shell_join
from struct import unpack_from
import sys
from threading import Event, Thread
from time import monotonic, sleep
from uuid import UUID


SNAPLEN = 160
PACKET_CAP = 300_000
FIELDS = ("timestamp_us", "direction", "flags", "seq", "ack", "window", "ip_id",
          "data_bytes", "wire_bytes", "ip_len_inferred")


class BpfProgram(ct.Structure):
    _fields_ = [("length", ct.c_uint), ("instructions", ct.c_void_p)]


class Header(ct.Structure):
    _fields_ = [("seconds", ct.c_long), ("microseconds", ct.c_long),
                ("captured_bytes", ct.c_uint32), ("wire_bytes", ct.c_uint32)]


def libpcap():
    if sys.platform == "win32":
        path = Path(os.environ["SystemRoot"]) / "System32" / "Npcap" / "wpcap.dll"
        library = ct.CDLL(str(path), winmode=0x00000100 | 0x00000800)
    else:
        path = find_library("pcap")
        if not path:
            raise RuntimeError("libpcap could not be located on the Linux fixture")
        library = ct.CDLL(path)
    handle = ct.c_void_p
    number = ct.c_int
    args_and_result = {
        "pcap_open_live": ((ct.c_char_p, number, number, number, ct.c_char_p), handle),
        "pcap_close": ((handle,), None),
        "pcap_datalink": ((handle,), number),
        "pcap_compile": ((handle, ct.POINTER(BpfProgram), ct.c_char_p, number, ct.c_uint32), number),
        "pcap_setfilter": ((handle, ct.POINTER(BpfProgram)), number),
        "pcap_freecode": ((ct.POINTER(BpfProgram),), None),
        "pcap_setnonblock": ((handle, number, ct.c_char_p), number),
        "pcap_next_ex": ((handle, ct.POINTER(ct.POINTER(Header)), ct.POINTER(handle)), number),
        "pcap_stats": ((handle, ct.POINTER(ct.c_uint)), number),
        "pcap_geterr": ((handle,), ct.c_char_p),
    }
    for name, (args, result) in args_and_result.items():
        function = getattr(library, name)
        function.argtypes = args
        function.restype = result
    return library


def exact_filter(source, destination):
    def direction(first, second):
        return (f"src host {first[0]} and src port {first[1]} "
                f"and dst host {second[0]} and dst port {second[1]}")

    return f"ip and tcp and (({direction(source, destination)}) or ({direction(destination, source)}))"


def decode(frame, wire_bytes, source, destination):
    if len(frame) < 54 or frame[12:14] != b"\x08\x00" or frame[14] >> 4 != 4 or frame[23] != 6:
        return None
    ip_bytes = (frame[14] & 15) * 4
    tcp_offset = 14 + ip_bytes
    if ip_bytes < 20 or len(frame) < tcp_offset + 20:
        return None
    total, ip_id, fragment = unpack_from("!HHH", frame, 16)
    if fragment & 0x3FFF:
        return None
    src_port, dst_port, seq, ack, offset, flags, window = unpack_from("!HHIIBBH", frame, tcp_offset)
    tcp_bytes = (offset >> 4) * 4
    inferred = total == 0
    if inferred:
        # A local transmit capture can see an LSO buffer before final IP lengths are supplied.
        total = wire_bytes - 14
    if tcp_bytes < 20 or total < ip_bytes + tcp_bytes or total > wire_bytes - 14:
        return None
    first = (IPv4Address(frame[26:30]), src_port)
    second = (IPv4Address(frame[30:34]), dst_port)
    if (first, second) == (source, destination):
        direction = "wlan-to-lan"
    elif (first, second) == (destination, source):
        direction = "lan-to-wlan"
    else:
        return None
    return direction, f"{flags:02x}", seq, ack, window, ip_id, total - ip_bytes - tcp_bytes, wire_bytes, inferred


@contextmanager
def capture(interface, source, destination, output):
    """Capture one exact tuple until the caller exits the context."""
    source = IPv4Address(source[0]), source[1]
    destination = IPv4Address(destination[0]), destination[1]
    if sys.platform == "win32":
        if isinstance(interface, bytes):
            interface = interface.decode("ascii")
        interface = f"\\Device\\NPF_{{{str(UUID(str(interface))).upper()}}}"
    library = libpcap()
    error = ct.create_string_buffer(256)
    handle = library.pcap_open_live(interface.encode("ascii"), SNAPLEN, 0, 50, error)
    if not handle:
        raise RuntimeError(error.value.decode("utf-8", "replace"))
    try:
        if library.pcap_datalink(handle) != 1:
            raise RuntimeError("The capture adapter must expose Ethernet headers")
        program = BpfProgram()
        if library.pcap_compile(handle, ct.byref(program), exact_filter(source, destination).encode("ascii"), 1,
                                0xFFFFFFFF):
            raise RuntimeError(library.pcap_geterr(handle).decode("utf-8", "replace"))
        try:
            if library.pcap_setfilter(handle, ct.byref(program)):
                raise RuntimeError(library.pcap_geterr(handle).decode("utf-8", "replace"))
        finally:
            library.pcap_freecode(ct.byref(program))
        if library.pcap_setnonblock(handle, 1, error):
            raise RuntimeError(error.value.decode("utf-8", "replace"))

        done = Event()
        result = {"matched": 0, "unparsed": 0, "capped": False}
        failures = []

        def collect():
            header = ct.POINTER(Header)()
            data = ct.c_void_p()
            writer = csv.writer(output, lineterminator="\n")
            writer.writerow(FIELDS)
            drained = False
            while not drained:
                status = library.pcap_next_ex(handle, ct.byref(header), ct.byref(data))
                if status == 0:
                    drained = done.wait(0.002)
                    continue
                if status != 1:
                    failures.append(library.pcap_geterr(handle).decode("utf-8", "replace"))
                    return
                row = header.contents
                if not data.value or not 0 < row.captured_bytes <= min(SNAPLEN, row.wire_bytes):
                    failures.append("libpcap returned an invalid packet length")
                    return
                decoded = decode(ct.string_at(data, row.captured_bytes), row.wire_bytes, source, destination)
                if decoded is None:
                    result["unparsed"] += 1
                else:
                    timestamp_us = row.seconds * 1_000_000 + row.microseconds
                    writer.writerow((timestamp_us, *decoded))
                    result["matched"] += 1
                if result["matched"] + result["unparsed"] >= PACKET_CAP:
                    result["capped"] = True
                    return

        def worker():
            try:
                collect()
            except Exception as error:
                failures.append(str(error))

        reader = Thread(target=worker)
        reader.start()
        try:
            yield result
        finally:
            done.set()
            reader.join()
            # Npcap appends Windows-specific fields to the common structure.
            stats = (ct.c_uint * 8)()
            if library.pcap_stats(handle, stats) == 0:
                result.update(received=stats[0], dropped=stats[1], interface_dropped=stats[2])
            output.flush()
            if failures:
                raise RuntimeError(f"Packet capture failed while reading headers: {failures[0]}")
    finally:
        library.pcap_close(handle)


def endpoint(value):
    address, port = value.rsplit(":", 1)
    port = int(port)
    if not 0 < port < 65536:
        raise argparse.ArgumentTypeError("TCP port must be from 1 to 65535")
    return IPv4Address(address), port


REMOTE_CAPTURE = """
from base64 import b64decode
import json
from select import select
import sys

scope = {'__name__': 'stage6o_wired_capture'}
exec(compile(b64decode(sys.argv[1]), '<stage6o-wired-capture>', 'exec'), scope)
source = scope['endpoint'](sys.argv[2])
destination = scope['endpoint'](sys.argv[3])
with scope['capture']('enp6s0', source, destination, sys.stdout) as stats:
    print('HSAN_CAPTURE_READY', file=sys.stderr, flush=True)
    if select([sys.stdin.buffer], [], [], 120)[0]:
        sys.stdin.buffer.read()
print('HSAN_CAPTURE_RESULT ' + json.dumps(stats), file=sys.stderr, flush=True)
"""


def verify_capture(name, result):
    if (not result.get("matched") or result.get("unparsed") or result.get("capped")
            or result.get("dropped") != 0 or result.get("interface_dropped") != 0):
        raise RuntimeError(f"{name} packet capture did not pass the completeness check: {result}")


@contextmanager
def capture_pair(transport, password, guid, source, destination, output_dir, tag):
    """Capture both endpoints using the fixture's authenticated SSH transport."""
    if not re.fullmatch(r"[a-zA-Z0-9_-]{1,100}", tag):
        raise ValueError("Use a plain capture tag")
    source = IPv4Address(source[0]), source[1]
    destination = IPv4Address(destination[0]), destination[1]
    if not all(0 < item[1] < 65536 for item in (source, destination)):
        raise ValueError("The selected fixture connection must have two allocated ports")

    output_dir = Path(output_dir)
    windows_path = output_dir / f"{tag}-ax211-tcp-headers.csv"
    wired_path = output_dir / f"{tag}-wired-tcp-headers.csv"
    result_path = output_dir / f"{tag}-tcp-capture.json"
    encoded = b64encode(Path(__file__).read_bytes()).decode("ascii")
    command = shell_join(("sudo", "-S", "-p", "", "--", "python3", "-c", REMOTE_CAPTURE, encoded,
                          f"{source[0]}:{source[1]}", f"{destination[0]}:{destination[1]}"))
    ready = Event()
    details = {"windows": {}, "linux": {}, "linux_stderr": [], "linux_exit": None}
    remote_failures = []
    with (windows_path.open("x", newline="", encoding="ascii") as windows_file,
          wired_path.open("xb") as wired_file,
          result_path.open("x", encoding="ascii") as result_file,
          transport.open_session(timeout=5) as channel):
        def collect_wired():
            stderr = bytearray()

            def process_stderr(record):
                line = record.decode("utf-8", "replace").rstrip("\r")
                if line == "HSAN_CAPTURE_READY":
                    ready.set()
                elif line.startswith("HSAN_CAPTURE_RESULT "):
                    details["linux"] = json.loads(line.removeprefix("HSAN_CAPTURE_RESULT "))
                elif line:
                    details["linux_stderr"].append(line)

            try:
                while True:
                    if channel.recv_ready():
                        wired_file.write(channel.recv(65536))
                    if channel.recv_stderr_ready():
                        stderr.extend(channel.recv_stderr(16384))
                        records = stderr.split(b"\n")
                        stderr = records.pop()
                        for record in records:
                            process_stderr(record)
                    if not channel.recv_ready() and not channel.recv_stderr_ready():
                        if channel.exit_status_ready():
                            details["linux_exit"] = channel.recv_exit_status()
                            process_stderr(stderr)
                            break
                        sleep(0.002)
            except Exception as error:
                remote_failures.append(str(error))

        channel.exec_command(command)
        channel.sendall((password + "\n").encode("utf-8"))
        reader = Thread(target=collect_wired)
        reader.start()
        started = monotonic()
        try:
            while not ready.wait(0.05):
                if not reader.is_alive() or monotonic() - started > 10:
                    raise RuntimeError(f"Wired TCP capture did not start: {details['linux_stderr']}")
            with capture(guid, source, destination, windows_file) as windows_result:
                details["windows"] = windows_result
                yield details
        finally:
            try:
                channel.shutdown_write()
            except OSError:
                pass
            reader.join(10)
            if reader.is_alive():
                channel.close()
                reader.join()
                remote_failures.append("Wired TCP capture did not stop after SSH stdin closed")
            details["linux_reader_errors"] = remote_failures
            json.dump(details, result_file, indent=2)
            result_file.write("\n")
        if remote_failures or details["linux_exit"] != 0:
            raise RuntimeError(f"Wired TCP capture failed: {details}")
        verify_capture("Wired", details["linux"])
        verify_capture("AX211", details["windows"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("interface", help="Linux netdev name or Windows AX211 GUID")
    parser.add_argument("source", type=endpoint, help="WLAN IPv4 address and TCP source port")
    parser.add_argument("destination", type=endpoint, help="LAN IPv4 address and TCP listener port")
    parser.add_argument("output", type=Path)
    parser.add_argument("--seconds", type=float, default=30)
    args = parser.parse_args()
    if not 0 < args.seconds <= 180:
        parser.error("capture duration must be greater than zero and at most 180 seconds")
    with args.output.open("x", newline="", encoding="ascii") as output:
        with capture(args.interface, args.source, args.destination, output) as result:
            print("CAPTURE_READY", flush=True)
            deadline = monotonic() + args.seconds
            while not result["capped"] and monotonic() < deadline:
                sleep(min(0.1, max(0, deadline - monotonic())))
        print(json.dumps(result), flush=True)
        if result.get("dropped") != 0 or result.get("interface_dropped") != 0 or result["capped"]:
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
