"""Keep the isolated Linux lab route up and return bounded handshake headers."""

import json
from select import select
import socket
from struct import unpack_from
import sys
import time


CAPTURE_LIMIT = 64
SNAPLEN = 94


def header(frame, station, peer, station_port, peer_port, gateway, local):
    if len(frame) < 42:
        return None
    protocol = frame[12:14]
    if protocol == b"\x08\x06" and frame[14:20] == b"\x00\x01\x08\x00\x06\x04":
        operation = int.from_bytes(frame[20:22], "big")
        sender, target = frame[28:32], frame[38:42]
        if operation in (1, 2) and (sender, target) in ((local, gateway), (gateway, local)):
            return {"kind": "ARP request" if operation == 1 else "ARP reply",
                    "sender": socket.inet_ntoa(sender), "target": socket.inet_ntoa(target),
                    "sender_mac": frame[22:28].hex(":")}
        return None
    if protocol != b"\x08\x00" or frame[14] >> 4 != 4 or frame[23] != 6:
        return None
    ip_length = (frame[14] & 0x0f) * 4
    if ip_length < 20 or len(frame) < 14 + ip_length + 20:
        return None
    _, ip_id, fragment = unpack_from("!HHH", frame, 16)
    src_port, dst_port, seq, ack, offset, flags = unpack_from("!HHIIBB", frame, 14 + ip_length)
    if fragment & 0x3fff or offset >> 4 < 5 or not flags & 6:
        return None
    src = frame[26:30], src_port
    dst = frame[30:34], dst_port
    if (src, dst) == ((station, station_port), (peer, peer_port)):
        direction = "ax211-to-lan"
    elif (src, dst) == ((peer, peer_port), (station, station_port)):
        direction = "lan-to-ax211"
    else:
        return None
    kind = "RST" if flags & 4 else "SYN-ACK" if flags & 16 else "SYN"
    return {"kind": kind, "direction": direction, "seq": seq, "ack": ack,
            "flags": flags, "ip_id": ip_id, "src_mac": frame[6:12].hex(":"),
            "dst_mac": frame[:6].hex(":")}


def wired_capture(iface, station, peer, gateway, station_port, peer_port):
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)) as packets:
        packets.bind((iface, 3))
        print("HSAN_WIRED_CAPTURE_READY", flush=True)
        captured = []
        stopped = ""
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            watched = [sys.stdin]
            if len(captured) < CAPTURE_LIMIT:
                watched.append(packets)
            ready, _, _ = select(watched, [], [], max(0, deadline - time.monotonic()))
            if packets in ready:
                packet = header(packets.recv(SNAPLEN), station, peer, station_port, peer_port, gateway, peer)
                if packet is not None:
                    captured.append(dict(packet, captured_at_ns=time.time_ns()))
            if sys.stdin in ready:
                stopped = sys.stdin.readline().strip()
                break
        print(json.dumps({"capture": "Linux GEMAC2 peer", "source_port": station_port,
                          "complete": stopped == "STOP", "capped": len(captured) == CAPTURE_LIMIT,
                          "headers": captured}), flush=True)
        print("HSAN_WIRED_CAPTURE_DONE", flush=True)
        if stopped != "STOP":
            raise RuntimeError("The wired handshake capture did not receive STOP")


def serve(iface, station, peer, gateway, peer_port):
    station, peer, gateway = map(socket.inet_aton, (station, peer, gateway))
    print("HSAN_WIRED_PATH_READY", flush=True)
    for line in sys.stdin:
        command, *arguments = line.split()
        if command == "CLOSE" and not arguments:
            return
        if command != "CAPTURE" or len(arguments) != 1 or arguments[0] not in ("42779", "42780", "42781"):
            raise RuntimeError("Invalid wired handshake capture command")
        wired_capture(iface, station, peer, gateway, int(arguments[0]), int(peer_port))


if __name__ == "__main__":
    serve(*sys.argv[1:])
