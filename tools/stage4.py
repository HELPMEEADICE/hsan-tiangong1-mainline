"""RAM boot Stage 4, verify Ethernet and return HBMB to U-Boot."""

import argparse
import ctypes as ct
from ctypes import wintypes as win
import pathlib
import re
import socket
import time

from ram_boot import UBOOT, add_connection_arguments, load_and_boot, ram_session
from stage2 import boot_checks, reboot, shell
from stage3 import verify_manifest, verify_partitions


IMAGE = "uImage-hbmb-stage4"
DTB = "hsan-tiangong1-hbmb-stage4.dtb"
IFACE = "eth0"
SYS_NET = f"/sys/class/net/{IFACE}"
COUNTERS = ("rx_packets", "tx_packets", "rx_bytes", "tx_bytes",
            "rx_errors", "tx_errors", "rx_dropped", "tx_dropped")
REQUESTS = 12
SIZES = (56, 1400)


class IcmpReply(ct.Structure):
    _fields_ = [
        ("address", win.DWORD),
        ("status", win.DWORD),
        ("rtt", win.DWORD),
        ("size", win.WORD),
        ("reserved", win.WORD),
        ("data", ct.c_void_p),
    ]


def ping_from_host(console, size, host_ip, board_ip):
    # Source-bind the requests to the same Windows NIC as the TFTP session.
    iphlpapi = ct.WinDLL("iphlpapi", use_last_error=True)
    create = iphlpapi.IcmpCreateFile
    create.restype = win.HANDLE
    send = iphlpapi.IcmpSendEcho2Ex
    send.argtypes = [
        win.HANDLE, win.HANDLE, ct.c_void_p, ct.c_void_p, win.DWORD, win.DWORD,
        ct.c_void_p, win.WORD, ct.c_void_p, ct.c_void_p, win.DWORD, win.DWORD,
    ]
    send.restype = win.DWORD
    close = iphlpapi.IcmpCloseHandle
    close.argtypes = [win.HANDLE]
    close.restype = win.BOOL
    source = int.from_bytes(socket.inet_aton(host_ip), "little")
    destination = int.from_bytes(socket.inet_aton(board_ip), "little")

    handle = create()
    if handle == ct.c_void_p(-1).value:
        raise ct.WinError(ct.get_last_error())

    try:
        for i in range(REQUESTS):
            payload = bytes((j * 29 + i * 13) & 0xff for j in range(size))
            response = ct.create_string_buffer(size + 256)
            count = send(handle, None, None, None, source, destination,
                         ct.create_string_buffer(payload), size, None,
                         response, len(response), 1200)
            if not count:
                raise OSError(ct.get_last_error(), f"Host ping {i + 1} ({size} B) timed out")
            reply = IcmpReply.from_buffer(response)
            first = ct.addressof(response)
            valid_range = reply.data and first <= reply.data <= first + len(response) - size
            if reply.status or reply.address != destination or reply.size != size or not valid_range:
                raise RuntimeError(f"Invalid host ICMP reply {i + 1} ({size} B): status {reply.status}")
            if ct.string_at(reply.data, size) != payload:
                raise RuntimeError(f"Host ping {i + 1} ({size} B) payload differs")
            console.note(f"Host ICMP {i + 1}/{REQUESTS}, {size} B matched, RTT {reply.rtt} ms")
    finally:
        close(handle)


def statistics(console):
    output = shell(
        console, f"for n in {' '.join(COUNTERS)}; do "
        f"printf '%s=%s\\n' \"$n\" \"$(cat {SYS_NET}/statistics/$n)\"; done",
    )
    stats = {k.decode(): int(v) for k, v in re.findall(rb"(?m)^(\w+)=(\d+)\r?$", output)}
    if set(stats) != set(COUNTERS):
        raise RuntimeError(f"Missing interface statistics: {stats}")
    return stats


def check_traffic(console, mac, host_ip, board_ip):
    # Keep asynchronous kernel messages in dmesg without interrupting serial commands.
    shell(console, "echo 4 > /proc/sys/kernel/printk")
    shell(console, f"ifconfig {IFACE} hw ether {mac} && "
          f"ifconfig {IFACE} {board_ip} netmask 255.255.255.0 up")
    for _ in range(12):
        time.sleep(1)
        carrier = shell(console, f"cat {SYS_NET}/carrier")
        if re.search(rb"(?m)^1\r?$", carrier):
            break
    else:
        raise RuntimeError("Carrier did not come up")
    shell(console, f"cat {SYS_NET}/speed {SYS_NET}/duplex; "
          f"test \"$(cat {SYS_NET}/speed)\" = 1000 && "
          f"test \"$(cat {SYS_NET}/duplex)\" = full")
    before = statistics(console)

    for size in SIZES:
        output = shell(console, f"ping -I {board_ip} -c {REQUESTS} -i 1 -W 2 -s {size} {host_ip}", 20)
        good = re.search(rb"(?m)^" + str(REQUESTS).encode() + rb" packets transmitted, "
                         + str(REQUESTS).encode() + rb" (?:packets )?received, 0% packet loss", output)
        if not good:
            raise RuntimeError(f"Unexpected board ping summary for {size} bytes")
        ping_from_host(console, size, host_ip, board_ip)

    after = statistics(console)
    delta = {key: after[key] - before[key] for key in COUNTERS}
    console.note(f"PIE interface counter deltas {delta}")
    for direction in ("rx", "tx"):
        packets = 2 * REQUESTS * len(SIZES)
        ethernet_ipv4_icmp = 14 + 20 + 8
        frame_bytes = 2 * REQUESTS * sum(size + ethernet_ipv4_icmp for size in SIZES)
        if (delta[f"{direction}_packets"] < packets or
                delta[f"{direction}_bytes"] < frame_bytes or delta[f"{direction}_errors"]):
            raise RuntimeError(f"Unexpected {direction} counter deltas")
    output = shell(console, 'dmesg | grep -E "PIE port|RX DMA|first TX DMA|MDIO0 PHY|Link is Up"')
    for marker in (b"PIE port 10 desc 32 bytes", b"MDIO0 PHY 3",
                   b"RX DMA", b"first TX DMA", b"port 10"):
        if marker not in output:
            raise RuntimeError(f"Missing DMA or PHY evidence {marker!r}")
    if not re.search(rb"RX DMA slot \d+ port 10 len \d+", output):
        raise RuntimeError("No RX descriptor identified GEMAC2 port 10")
    shell(console, f"ifconfig {IFACE} down")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    add_connection_arguments(parser)
    parser.add_argument("--directory", type=pathlib.Path, default=pathlib.Path("build/stage4/artifacts"))
    parser.add_argument("--log", type=pathlib.Path, default=pathlib.Path("stage4.log"))
    args = parser.parse_args()
    if args.host_ip == args.board_ip:
        parser.error("--host-ip and --board-ip must be distinct")
    if not hasattr(ct, "WinDLL"):
        parser.error("The payload-validating host ICMP test requires Windows")
    host_ip, board_ip = str(args.host_ip), str(args.board_ip)
    artifacts = verify_manifest(args.directory, "SHA256SUMS")
    if not {IMAGE, DTB}.issubset(artifacts):
        parser.error("Artifact manifest must include the Stage 4 kernel and DTB")

    with ram_session(args.directory, args.log, args.serial_port, host_ip) as console:
        console.send(b"\x03", "prompt probe")
        console.wait_for(UBOOT, 6, stop_autoboot=True)
        output = console.uboot("printenv ethaddr")
        match = re.search(rb"(?mi)^ethaddr=([0-9a-f]{2}(?::[0-9a-f]{2}){5})\r?$", output)
        if not match:
            raise RuntimeError("Missing U-Boot MAC address")
        boot = load_and_boot(console, args.directory, IMAGE, DTB,
                             host_ip, board_ip, fdt_high="0xffffffff")
        try:
            boot_checks(console, boot, full_memory=True)
            verify_partitions(console)
            check_traffic(console, match.group(1).decode(), host_ip, board_ip)
            dmesg = shell(console, "dmesg")
            if re.search(rb"DMA (?:timed out|read failed)|TX ring did not drain|external abort|Oops:|Kernel panic",
                         dmesg, re.I):
                raise RuntimeError("Board logged a DMA, bus, or kernel error")
        except Exception:
            shell(console, "ls /sys/class/net; dmesg | grep -Ei 'hsan|phy|ethernet|DMA'")
            raise
        finally:
            reboot(console)


if __name__ == "__main__":
    main()
