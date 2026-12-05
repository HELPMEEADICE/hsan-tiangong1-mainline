"""Send one downlink segment on the fixed Stage 6m flow before canary retirement."""

from contextlib import nullcontext
from hashlib import sha256
import json
import os
import re
import socket
import sys
from unittest.mock import patch


PAYLOAD_BYTES = 128
CONNECTED = b"ROUTED_CANARY_CONNECTED"
VERIFIED = b"ROUTED_CANARY_VERIFIED"
PEER_SCRIPT = r"""
from hashlib import sha256
import os
from queue import Queue
import socket
from struct import unpack_from
import sys
from threading import Thread
import time


def segment_counts(connection):
    stats = connection.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 160)
    return (unpack_from("=I", stats, 156)[0], unpack_from("=I", stats, 100)[0],
            unpack_from("=Q", stats, 120)[0])


def serve(address, allowed, port, length):
    commands = Queue(maxsize=2)

    def read_ssh_control():
        line = bytearray()
        while character := os.read(0, 1):
            line.extend(character)
            if len(line) > 2 * length + 6:
                os._exit(125)
            if character != b"\n":
                continue
            command = bytes(line)
            commands.put(command)
            if command == b"CLOSE\n":
                return
            line.clear()
        os._exit(125)

    Thread(target=read_ssh_control, daemon=True).start()
    with socket.socket() as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((address, port))
        listener.listen(1)
        listener.settimeout(30)
        print("ROUTED_PEER_READY", flush=True)
        connection, peer = listener.accept()
        with connection:
            if peer != (allowed, WLAN_PORT):
                raise RuntimeError(f"Unexpected canary TCP endpoint {peer!r}")
            connection.settimeout(8)
            connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            if connection.getsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG) < length:
                raise RuntimeError("Canary payload exceeds the negotiated TCP MSS")
            initial = segment_counts(connection)
            print("ROUTED_CANARY_CONNECTED", flush=True)

            request = commands.get(timeout=45)
            if not request.startswith(b"SEND ") or len(request) != 2 * length + 6:
                raise RuntimeError("Invalid SSH canary send request")
            payload = bytes.fromhex(request[5:].decode("ascii"))
            if len(payload) != length or connection.send(payload) != length:
                raise RuntimeError("The Linux canary write accepted fewer bytes than expected")
            print(f"ROUTED_CANARY_SENT {length} {sha256(payload).hexdigest()}", flush=True)

            if commands.get(timeout=15) != b"VERIFY\n":
                raise RuntimeError("Invalid SSH canary verification request")
            deadline = time.monotonic() + 2
            while True:
                current = segment_counts(connection)
                if current[1] != initial[1] or current[0] - initial[0] != 1:
                    raise RuntimeError("Linux reported extra canary data segments or retransmissions")
                if current[2] - initial[2] == length:
                    break
                if time.monotonic() >= deadline:
                    raise RuntimeError("Linux did not observe acknowledgment of the canary segment")
                time.sleep(0.01)
            print(f"ROUTED_CANARY_VERIFIED {length}", flush=True)

            if commands.get(timeout=45) != b"CLOSE\n":
                raise RuntimeError("Invalid SSH canary close request")
            final = segment_counts(connection)
            print(f"ROUTED_CANARY_TCP_INFO {final[0] - initial[0]} {final[1] - initial[1]}", flush=True)


address, allowed, port, length = sys.argv[1:]
serve(address, allowed, int(port), int(length))
"""


def peer_command(routed, source_port):
    script = f"WLAN_PORT = {source_port}\n" + PEER_SCRIPT
    with patch.object(routed, "PEER_SCRIPT", script):
        return routed.peer_command(PAYLOAD_BYTES)


def receive_segment(connection, expected):
    payload = bytearray()
    while len(payload) < len(expected):
        chunk = connection.recv(len(expected) - len(payload))
        if not chunk:
            raise RuntimeError(f"The AX211 canary socket closed at {len(payload)} bytes")
        payload.extend(chunk)
    if payload != expected:
        raise RuntimeError("The AX211 canary payload did not match the SSH-triggered Linux write")
    return {"bytes": len(payload), "sha256": sha256(payload).hexdigest()}


def measure(routed, tcp, client, password, report, *, flow, peer_ready, arm, remove, run_io,
            capture_handshake=None):
    """Call guarded arm and removal with both TCP endpoints held open."""
    if sys.platform != "win32":
        raise RuntimeError("The canary fixture requires the Windows Intel AX211 endpoint")
    source = (tcp.WLAN_ADDRESS, tcp.WLAN_PORT)
    endpoint = (tcp.LAN_ADDRESS, tcp.LAN_PORT)
    if (routed.LAN_PEER, routed.PORT) != endpoint or routed.WLAN_PEER != source[0]:
        raise RuntimeError("The archived routed fixture has different canary endpoints")
    routed.windows_routes(report, verify=True)
    payload = os.urandom(PAYLOAD_BYTES)

    with client.get_transport().open_session(timeout=5) as channel:
        channel.set_combine_stderr(True)
        channel.exec_command(peer_command(routed, source[1]))
        channel.sendall((password + "\n").encode())
        clean = False
        try:
            peer_ready(routed.forward.wait_peer(channel, report, tcp.READY, timeout=15))
            with flow:
                capture = capture_handshake(source, endpoint) if capture_handshake else nullcontext()
                with capture:
                    connection = socket.create_connection(endpoint, timeout=8, source_address=source)
                with connection:
                    connection.settimeout(8)
                    if connection.getsockname() != source or connection.getpeername() != endpoint:
                        raise RuntimeError("The Windows canary socket did not use the fixed endpoints")
                    routed.forward.wait_peer(channel, report, CONNECTED, timeout=10)
                    arm()
                    channel.sendall(b"SEND " + payload.hex().encode("ascii") + b"\n")
                    measurement = run_io(receive_segment, connection, payload)
                    routed.save(report, "AX211 canary payload", json.dumps(measurement).encode("ascii"))
                    channel.sendall(b"VERIFY\n")
                    proof = routed.forward.wait_peer(channel, report, VERIFIED, timeout=4)
                    sent = re.findall(rb"(?m)^ROUTED_CANARY_SENT (\d+) ([0-9a-f]{64})\r?$", proof)
                    if sent != [(str(measurement["bytes"]).encode(), measurement["sha256"].encode())]:
                        raise RuntimeError("Linux and AX211 canary payload results differ")
                    remove()
                    channel.sendall(b"CLOSE\n")
                    output = routed.forward.wait_peer(channel, report, timeout=12)
                    clean = tcp.CLEANUP_OK in output
                    if not clean:
                        raise RuntimeError("Linux canary route cleanup was not confirmed")
                counts = re.findall(rb"(?m)^ROUTED_CANARY_TCP_INFO (\d+) (\d+)\r?$", output)
                if counts != [(b"1", b"0")]:
                    raise RuntimeError(f"Expected one TCP data segment and zero retransmissions, got {counts!r}")
        except BaseException as error:
            if not clean:
                try:
                    channel.shutdown_write()
                    routed.forward.wait_peer(channel, report, tcp.CLEANUP_OK, timeout=8)
                except Exception as cleanup_error:
                    error.add_note(f"Linux canary route cleanup could not be confirmed: {cleanup_error}")
            raise

    measurement.update(tcp_data_segments=1, tcp_retransmissions=0)
    routed.save(report, "Verified single-segment TCP exchange", json.dumps(measurement).encode("ascii"))
    return measurement
