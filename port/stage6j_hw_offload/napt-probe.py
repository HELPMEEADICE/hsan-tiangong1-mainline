"""Send fixed untagged IPv4/UDP probes and capture real wired ingress."""

import socket
import struct
import sys
import time


MARKER = b"HSAN6J1!"
ETH_IP = b"\x08\x00"
INPUT_MAC = bytes.fromhex("020000060801")
OUTPUT_MAC = bytes.fromhex("020000060802")
ROUTER_MAC = bytes.fromhex("020000060803")
SRC = socket.inet_aton("192.0.2.2")
DST = socket.inet_aton("198.51.100.2")
COUNT = 32


def checksum(data):
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return total ^ 0xffff


def probe(mac, token, sequence, miss=False, dmac=INPUT_MAC):
    payload = MARKER + token + struct.pack("!I", sequence)
    udp = struct.pack("!HHHH", 41000, 41002 if miss else 41001, len(payload) + 8, 0)
    pseudo = SRC + DST + struct.pack("!BBH", 0, 17, len(udp) + len(payload))
    udp = udp[:6] + struct.pack("!H", checksum(pseudo + udp + payload) or 0xffff)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp) + len(payload),
                     0x6100 + sequence, 0x4000, 64, 17, 0, SRC, DST)
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    return dmac + mac + ETH_IP + ip + udp + payload


def emit(path, frame):
    now = time.time_ns() // 1000
    print(f"FRAME {path} {now // 1000000}.{now % 1000000:06d} {frame.hex()}", flush=True)


def main():
    interface, output_interface, raw_token, variant, raw_dmac = sys.argv[1:]
    token = raw_token.encode("ascii")
    dmac = bytes.fromhex(raw_dmac)
    if len(token) != 16 or len(dmac) != 6 or variant not in ("match", "miss"):
        raise ValueError("expected a 16-character token and match/miss")
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800)) as tx, \
            socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800)) as rx:
        tx.bind((interface, 0))
        rx.bind((output_interface, 0))
        # Scoped per socket, needed for the synthetic edited destination MAC.
        membership = struct.pack("=IHH8s", socket.if_nametoindex(output_interface), 1, 0, b"")
        rx.setsockopt(263, 1, membership)
        mac = tx.getsockname()[4]
        if len(mac) != 6:
            raise RuntimeError(f"No physical Ethernet MAC for {interface}")
        for sequence in range(COUNT):
            frame = probe(mac, token, sequence, miss=variant == "miss", dmac=dmac)
            if tx.send(frame) != len(frame):
                raise RuntimeError("Short raw Ethernet write")
            emit("sent", frame)
            time.sleep(0.002)
        deadline = time.monotonic() + 1.5
        while (remaining := deadline - time.monotonic()) > 0:
            rx.settimeout(remaining)
            try:
                frame, source = rx.recvfrom(4096)
            except TimeoutError:
                break
            if source[2] != 4 and frame[42:66] == MARKER + token:
                emit("wire", frame)
    print(f"NAPT_SEND_DONE {interface} {output_interface} {variant} {COUNT}")


if __name__ == "__main__":
    main()
