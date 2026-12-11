"""Check wire bytes for the dedicated E5 iperf IPv4 egress stream."""

import argparse
from contextlib import contextmanager
import json
import signal
import socket
import struct
import subprocess
import time


def valid_checksum(data):
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total > 0xffff:
        total = (total & 0xffff) + (total >> 16)
    return total == 0xffff


def packet_checks(frame, source, target, port, protocol):
    if len(frame) < 34 or frame[12:14] != b"\x08\x00":
        return None
    ip = frame[14:]
    header_len = (ip[0] & 15) * 4
    packet_len = struct.unpack_from("!H", ip, 2)[0]
    if (ip[0] >> 4 != 4 or header_len < 20 or packet_len > len(ip)
            or ip[9] != protocol or ip[12:16] != source or ip[16:20] != target
            or struct.unpack_from("!H", ip, 6)[0] & 0x3fff):
        return None
    l4 = ip[header_len:packet_len]
    minimum = 20 if protocol == socket.IPPROTO_TCP else 8
    if len(l4) <= minimum or struct.unpack_from("!H", l4, 2)[0] != port:
        return None
    if protocol == socket.IPPROTO_TCP:
        tcp_header = (l4[12] >> 4) * 4
        if tcp_header < 20 or tcp_header >= len(l4):
            return None
    elif struct.unpack_from("!H", l4, 4)[0] != len(l4) or l4[6:8] == b"\x00\x00":
        return valid_checksum(ip[:header_len]), False
    pseudo = source + target + struct.pack("!BBH", 0, protocol, len(l4))
    return valid_checksum(ip[:header_len]), valid_checksum(pseudo + l4)


@contextmanager
def wire_frames(interface):
    features = {"generic-receive-offload": "gro", "large-receive-offload": "lro", "rx-gro-hw": "rx-gro-hw"}
    ethtool = "/usr/bin/ethtool"

    def current():
        rows = subprocess.check_output((ethtool, "-k", interface), text=True, timeout=3)
        fields = (line.split(":", 1) for line in rows.splitlines() if ":" in line)
        result = {name: value.split()[0] for name, value in fields if name in features}
        if set(result) != set(features) or any(value not in ("on", "off") for value in result.values()):
            raise RuntimeError("Unexpected E5 receive coalescing feature output")
        return result

    old = current()
    enabled = [features[name] for name, value in old.items() if value == "on"]
    try:
        if enabled:
            args = (item for name in enabled for item in (name, "off"))
            subprocess.run((ethtool, "-K", interface, *args), check=True, timeout=3)
        if "on" in current().values():
            raise RuntimeError("E5 still coalesces ingress frames")
        yield
    finally:
        if enabled:
            args = (item for name in enabled for item in (name, "on"))
            subprocess.run((ethtool, "-K", interface, *args), check=True, timeout=3)
        if current() != old:
            raise RuntimeError("E5 receive coalescing settings were not restored")
        print("CHECKSUM_WIRE_NIC_RESTORED", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("interface")
    parser.add_argument("source", type=socket.inet_aton)
    parser.add_argument("target", type=socket.inet_aton)
    parser.add_argument("port", type=int)
    parser.add_argument("protocol", choices=("TCP", "UDP"))
    args = parser.parse_args()
    for event in (signal.SIGHUP, signal.SIGTERM):
        signal.signal(event, signal.default_int_handler)
    protocol = socket.IPPROTO_TCP if args.protocol == "TCP" else socket.IPPROTO_UDP
    samples = invalid_ip = invalid_transport = 0
    with wire_frames(args.interface), socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800)) as receiver:
        receiver.bind((args.interface, 0))
        print("CHECKSUM_WIRE_READY", flush=True)
        deadline = time.monotonic() + 12
        while samples < 128 and time.monotonic() < deadline:
            receiver.settimeout(max(0.05, deadline - time.monotonic()))
            try:
                frame, info = receiver.recvfrom(4096)
            except TimeoutError:
                break
            if info[2] == socket.PACKET_OUTGOING:
                continue
            checked = packet_checks(frame, args.source, args.target, args.port, protocol)
            if checked is None:
                continue
            samples += 1
            invalid_ip += not checked[0]
            invalid_transport += not checked[1]
    print(json.dumps({"samples": samples, "invalid_ipv4": invalid_ip,
                      "invalid_transport": invalid_transport, "protocol": args.protocol, "port": args.port}))
    return int(samples < 64 or bool(invalid_ip or invalid_transport))


if __name__ == "__main__":
    raise SystemExit(main())
