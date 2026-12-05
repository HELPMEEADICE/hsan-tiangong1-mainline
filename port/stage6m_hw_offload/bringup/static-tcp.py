"""Measure both directions of the fixed Stage 6m TCP flow over one connection."""

import ast
from contextlib import nullcontext
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
import os
from pathlib import Path
import re
import socket
from struct import unpack_from
import sys
import threading
import time
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[3]
ROUTED_FIXTURE = ROOT / "port/stage6h_hw_offload/stage0/routed-baseline.py"
LAN_ADDRESS = "192.0.2.2"
LAN_PORT = 42778
WLAN_ADDRESS = "192.168.77.2"
WLAN_PORT = 42779
RECONNECT_PORT = 42780
LENGTH = 100 * 1024 * 1024
DIRECTIONS = ("wlan-to-lan", "lan-to-wlan")
READY = b"ROUTED_PEER_READY"
CLEANUP_OK = b"ROUTED_PEER_CLEANUP_OK"
MIB = 1024 * 1024
ACK_TIMEOUT = 120
FIN_TIMEOUT = 3


def tcp_info(connection):
    if not hasattr(socket, "TCP_INFO"):
        return {}
    try:
        raw = connection.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 160)
    except OSError:
        return {}
    fields = {
        "unacked": ("I", 24), "lost": ("I", 32), "retrans": ("I", 36),
        "rtt_us": ("I", 68), "snd_cwnd": ("I", 80), "total_retrans": ("I", 100),
        "bytes_acked": ("Q", 120), "bytes_received": ("Q", 128), "notsent_bytes": ("I", 144),
    }
    return {name: unpack_from("=" + fmt, raw, offset)[0] for name, (fmt, offset) in fields.items()
            if len(raw) >= offset + (8 if fmt == "Q" else 4)}


class Progress:
    def __init__(self, endpoint, write):
        self.endpoint = endpoint
        self.write = write
        self.connection = None
        self.direction = "-"
        self.phase = "await-connect"
        self.observed = 0
        self.expected = 0
        self.next_report = MIB
        self.started = time.perf_counter()

    def start(self, connection, direction, phase, expected):
        self.connection = connection
        self.direction = direction
        self.phase = phase
        self.observed = 0
        self.expected = expected
        self.next_report = MIB
        self.started = time.perf_counter()

    def advance(self, count):
        self.observed += count
        if self.observed >= self.next_report:
            self.emit("checkpoint")
            step = 16 * MIB
            self.next_report = (self.observed // step + 1) * step

    def emit(self, event, error=None):
        observation = {
            "endpoint": self.endpoint, "direction": self.direction, "phase": self.phase,
            "observed_bytes": self.observed, "expected_bytes": self.expected,
            "seconds": round(time.perf_counter() - self.started, 6), "event": event,
        }
        if error is not None:
            observation["error"] = f"{type(error).__name__}: {error}"
        if self.connection is not None:
            observation["tcp_info"] = tcp_info(self.connection)
        self.write("STAGE6M_TCP_PROGRESS " + json.dumps(observation, sort_keys=True))


def read_marker(connection, marker):
    if connection.recv(1) != marker:
        raise RuntimeError(f"Expected TCP control byte {marker!r}")


def read_ack(connection):
    timeout = connection.gettimeout()
    connection.settimeout(ACK_TIMEOUT)
    try:
        read_marker(connection, b"A")
    finally:
        connection.settimeout(timeout)


def receive_payload(connection, buffer, progress):
    target = memoryview(buffer)
    received = 0
    start = time.perf_counter()
    while received < len(target):
        limit = min(262144, len(target) - received)
        if progress.observed < MIB:
            limit = min(limit, MIB - progress.observed)
        count = connection.recv_into(target[received:], limit)
        if not count:
            raise RuntimeError(f"TCP payload ended at {received} of {len(target)} bytes")
        received += count
        progress.advance(count)
    return time.perf_counter() - start


def send_payload(connection, buffer, progress):
    target = memoryview(buffer)
    sent = 0
    start = time.perf_counter()
    timeout = connection.gettimeout()
    try:
        while sent < len(target):
            if timeout is not None:
                remaining = timeout - (time.perf_counter() - start)
                if remaining <= 0:
                    raise TimeoutError("TCP payload send timed out")
                connection.settimeout(remaining)
            end = sent + MIB - progress.observed if progress.observed < MIB else len(target)
            count = connection.send(target[sent:end])
            if not count:
                raise RuntimeError("TCP socket accepted no payload bytes")
            sent += count
            progress.advance(count)
    finally:
        connection.settimeout(timeout)
    return time.perf_counter() - start


def linux_serve(address, allowed, port, length):
    payload = os.urandom(length)
    payload_hash = sha256(payload).hexdigest()
    upstream = bytearray(length)
    progress = Progress("linux", lambda line: print(line, flush=True))

    def cancel_on_ssh_eof():
        while os.read(0, 4096):
            pass
        try:
            progress.emit("ssh-eof")
        finally:
            os._exit(125)

    threading.Thread(target=cancel_on_ssh_eof, daemon=True).start()
    with socket.socket() as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((address, port))
        listener.listen(1)
        listener.settimeout(30)
        print("ROUTED_PEER_READY", flush=True)
        connection, peer = listener.accept()
        with connection:
            connection.settimeout(25)
            if peer != (allowed, WLAN_PORT):
                raise RuntimeError(f"Unexpected remote TCP endpoint {peer!r}")
            progress.start(connection, "wlan-to-lan", "await-U", length)
            try:
                read_marker(connection, b"U")
                progress.phase = "receive-payload"
                elapsed = receive_payload(connection, upstream, progress)
                progress.phase = "send-A"
                progress.emit("payload-complete")
                connection.sendall(b"A")
                print("wlan-to-lan", len(upstream), sha256(upstream).hexdigest(), elapsed, flush=True)

                progress.start(connection, "lan-to-wlan", "await-D", length)
                read_marker(connection, b"D")
                progress.phase = "send-D"
                connection.sendall(b"D")
                progress.phase = "send-payload"
                elapsed = send_payload(connection, payload, progress)
                progress.phase = "await-A"
                progress.emit("payload-complete")
                connection.shutdown(socket.SHUT_WR)
                read_ack(connection)
                print("lan-to-wlan", len(payload), payload_hash, elapsed, flush=True)
                progress.phase = "await-EOF"
                connection.settimeout(FIN_TIMEOUT)
                try:
                    if connection.recv(1):
                        raise RuntimeError("Unexpected extra upstream data")
                except TimeoutError:
                    progress.emit("fin-not-observed")
                else:
                    progress.emit("fin-observed")
            except (OSError, RuntimeError) as error:
                progress.emit("failed", error)
                raise


def peer_command(routed, source_port=WLAN_PORT):
    # The fixture launches inline Python and handles the wired address and route.
    # Send the same framing and receive functions used on the Windows endpoint.
    names = ("tcp_info", "Progress", "read_marker", "read_ack",
             "receive_payload", "send_payload", "linux_serve")
    source = Path(__file__).read_text(encoding="utf-8")
    definitions = {node.name: ast.get_source_segment(source, node) for node in ast.parse(source).body
                   if isinstance(node, (ast.ClassDef, ast.FunctionDef)) and node.name in names}
    script = "\n".join((
        "import json, os, socket, sys, threading, time",
        "from hashlib import sha256",
        "from struct import unpack_from",
        f"WLAN_PORT = {source_port}",
        f"MIB = {MIB}",
        f"ACK_TIMEOUT = {ACK_TIMEOUT}",
        f"FIN_TIMEOUT = {FIN_TIMEOUT}",
        *(definitions[name] for name in names),
        "address, allowed, port, length = sys.argv[1:]",
        "linux_serve(address, allowed, int(port), int(length))",
    ))
    with patch.object(routed, "PEER_SCRIPT", script):
        command = routed.peer_command(LENGTH)
    # The routed fixture's process cap must also allow both acknowledgment waits.
    old_cap = "/usr/bin/timeout --kill-after=3 120 "
    if command.count(old_cap) != 1:
        raise RuntimeError("The isolated Linux fixture process cap changed")
    return command.replace(old_cap, "/usr/bin/timeout --kill-after=3 330 ", 1)


def windows_send(connection, payload, progress):
    progress.phase = "send-U"
    connection.sendall(b"U")
    progress.phase = "send-payload"
    elapsed = send_payload(connection, payload, progress)
    progress.phase = "await-A"
    progress.emit("payload-complete")
    read_ack(connection)
    return elapsed


def begin_downstream(connection):
    connection.sendall(b"D")
    read_marker(connection, b"D")


def finish_downstream(connection):
    if connection.recv(1):
        raise RuntimeError("Unexpected extra downstream data")
    connection.sendall(b"A")
    connection.shutdown(socket.SHUT_WR)


def windows_receive(connection, buffer, progress):
    progress.phase = "exchange-D"
    begin_downstream(connection)
    progress.phase = "receive-payload"
    elapsed = receive_payload(connection, buffer, progress)
    progress.phase = "await-EOF-send-A"
    progress.emit("payload-complete")
    finish_downstream(connection)
    return elapsed


def transfer_in_flight(connection, buffer, direction, offset, remove, transfer, report, progress):
    data = memoryview(buffer)
    if direction == "wlan-to-lan":
        progress.phase = "send-U"
        transfer(connection.sendall, b"U")
        progress.phase = "send-payload"
        operation = send_payload
    else:
        progress.phase = "exchange-D"
        transfer(begin_downstream, connection)
        progress.phase = "receive-payload"
        operation = receive_payload

    start = time.perf_counter()
    transfer(operation, connection, data[:offset], progress)
    report.write(f"\nStage 6m TCP in-flight {direction} bytes={offset} remaining={len(data) - offset}\n".encode())
    report.flush()
    before_removal = time.perf_counter()
    remove()
    removal_seconds = time.perf_counter() - before_removal
    report.write(f"Stage 6m TCP resume {direction} after {removal_seconds:.6f} s\n".encode())
    report.flush()
    transfer(operation, connection, data[offset:], progress)
    elapsed = time.perf_counter() - start

    if direction == "wlan-to-lan":
        progress.phase = "await-A"
        progress.emit("payload-complete")
        transfer(read_ack, connection)
    else:
        progress.phase = "await-EOF-send-A"
        progress.emit("payload-complete")
        transfer(finish_downstream, connection)
    return elapsed, removal_seconds


def validate_results(output, windows_hashes, windows_times):
    result = {}
    for direction in DIRECTIONS:
        pattern = (rb"(?m)^" + direction.encode() +
                   rb" (\d+) ([a-f0-9]{64}) (\S+)\r?$")
        matches = re.findall(pattern, output)
        if len(matches) != 1:
            raise RuntimeError(f"Expected Linux results once for {direction}")
        count, digest, seconds = matches[0]
        if int(count) != LENGTH or digest.decode() != windows_hashes[direction]:
            raise RuntimeError(f"Endpoint byte count or SHA-256 differed for {direction}")
        linux_elapsed = float(seconds)
        windows_elapsed = windows_times[direction]
        if not (0 < linux_elapsed < float("inf") and 0 < windows_elapsed < float("inf")):
            raise RuntimeError(f"Invalid endpoint timing for {direction}")
        sent, received = ((windows_elapsed, linux_elapsed) if direction == "wlan-to-lan"
                          else (linux_elapsed, windows_elapsed))
        result[direction] = {
            "bytes": LENGTH,
            "sha256": digest.decode(),
            "sender_seconds": sent,
            "receiver_seconds": received,
            "receiver_mbps": LENGTH * 8 / received / 1e6,
        }
    return result


def measure(client, password, report, *, flow=None, sample=None, run_io=None, in_flight=None,
            peer_ready=None, source_port=WLAN_PORT):
    """Run on AX211 after the caller sets up DHCP and the DUT's routed interfaces.

    The optional flow context owns guarded hardware installation and removal.
    The optional peer_ready callback receives the Linux fixture's readiness output
    before flow installation so the caller can use the observed wired peer MAC.
    The optional sample callback runs between directions on the caller's thread.
    Supply run_io(function, *args) to renew the board watchdog during transfers.
    Supply in_flight=(direction, bytes, remove) to run remove() once on the caller's
    thread during a live connection. The receive cutoff counts delivered bytes.
    The send cutoff counts bytes accepted by the local socket. Receiver timing for
    the interrupted direction includes the pause.
    """
    if source_port not in (WLAN_PORT, RECONNECT_PORT):
        raise ValueError("The static flow requires a reserved bench source port")
    if in_flight is not None:
        direction, offset, remove = in_flight
        if (direction not in DIRECTIONS or type(offset) is not int or
                not 0 < offset < LENGTH or not callable(remove)):
            raise ValueError("Expected a TCP test direction, an interior byte count and a removal callback")
    if sys.platform != "win32":
        raise RuntimeError("This fixture requires the Windows Intel AX211 endpoint")
    sys.dont_write_bytecode = True
    spec = spec_from_file_location("stage6m_tcp_routed_fixture", ROUTED_FIXTURE)
    routed = module_from_spec(spec)
    spec.loader.exec_module(routed)
    endpoint = (LAN_ADDRESS, LAN_PORT)
    source = (WLAN_ADDRESS, source_port)
    if (routed.LAN_PEER, routed.PORT) != endpoint or routed.WLAN_PEER != source[0]:
        raise RuntimeError("The archived routed fixture has different endpoints")

    routed.windows_routes(report, verify=True)
    upstream = os.urandom(LENGTH)
    downstream = bytearray(LENGTH)
    hashes = {"wlan-to-lan": sha256(upstream).hexdigest()}
    times = {}
    interruption = {}

    def report_progress(line):
        report.write((line + "\n").encode())
        report.flush()

    progress = Progress("windows", report_progress)

    def transfer(function, *args):
        return run_io(function, *args) if run_io else function(*args)

    def record(phase):
        if sample:
            sample(phase)

    def transfer_direction(direction, function, connection, buffer):
        progress.start(connection, direction, "start", len(buffer))
        try:
            if in_flight is None or in_flight[0] != direction:
                return transfer(function, connection, buffer, progress)
            _, offset, remove = in_flight
            elapsed, removal_seconds = transfer_in_flight(connection, buffer, direction, offset,
                                                          remove, transfer, report, progress)
        except (OSError, RuntimeError) as error:
            progress.emit("failed", error)
            raise
        interruption[direction] = {"at_bytes": offset, "removal_seconds": removal_seconds}
        return elapsed

    with client.get_transport().open_session(timeout=5) as channel:
        channel.set_combine_stderr(True)
        channel.exec_command(peer_command(routed, source_port))
        channel.sendall((password + "\n").encode())
        clean = False
        try:
            ready = routed.forward.wait_peer(channel, report, READY, timeout=15)
            if peer_ready is not None:
                peer_ready(ready)
            with (flow if flow is not None else nullcontext()):
                with socket.create_connection(endpoint, timeout=8, source_address=source) as connection:
                    connection.settimeout(25)
                    if connection.getsockname() != source or connection.getpeername() != endpoint:
                        raise RuntimeError("The Windows TCP socket did not use the fixed endpoints")
                    record("before-wlan-to-lan")
                    times["wlan-to-lan"] = transfer_direction("wlan-to-lan", windows_send, connection, upstream)
                    record("after-wlan-to-lan")
                    record("before-lan-to-wlan")
                    times["lan-to-wlan"] = transfer_direction("lan-to-wlan", windows_receive, connection, downstream)
                    record("after-lan-to-wlan")
                output = routed.forward.wait_peer(channel, report, timeout=15)
                clean = CLEANUP_OK in output
                if not clean:
                    raise RuntimeError("Linux fixture did not confirm route cleanup")
                hashes["lan-to-wlan"] = sha256(downstream).hexdigest()
                results = validate_results(output, hashes, times)
                routed.save(report, "Endpoint verification", b"Both 100 MiB payloads matched by SHA-256")
        except BaseException as error:
            if not clean:
                try:
                    channel.shutdown_write()
                    routed.forward.wait_peer(channel, report, CLEANUP_OK, timeout=8)
                except Exception as cleanup_error:
                    error.add_note(f"Linux fixture cleanup confirmation unavailable: {cleanup_error}")
            raise

    for direction, result in results.items():
        if direction in interruption:
            result["in_flight"] = interruption[direction]
        summary = (f"{direction} {result['bytes']} bytes SHA-256 {result['sha256']} "
                   f"sender={result['sender_seconds']:.6f} s "
                   f"receiver={result['receiver_seconds']:.6f} s {result['receiver_mbps']:.3f} Mb/s")
        routed.save(report, "Stage 6m static TCP result", summary.encode())
    return results
