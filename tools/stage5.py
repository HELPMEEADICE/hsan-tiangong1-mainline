"""RAM-boot HBMB Stage 5 and qualify both LAN ports in two bench sessions."""
import argparse
import ctypes
import hashlib
import os
from pathlib import Path
import re
import socket
import struct
import time

from ram_boot import SHELL, UBOOT, add_connection_arguments, load_and_boot, ram_session
from stage2 import boot_checks, reboot, shell
from stage3 import verify_manifest, verify_partitions
from stage4 import ping_from_host


IMAGE = "uImage-hbmb-stage5"
DTB = "hsan-tiangong1-hbmb-stage5.dtb"
TCP_PORT = 40105
SIZE = 112 * 1024 * 1024
DATA = "/tmp/stage5-tcp.bin"
TCP_LOG = "/tmp/stage5-tcp.log"
KEYS = "/tmp/stage5-keys.bin"
KEY_PID = "/tmp/stage5-keys.pid"
LED_PID = "/tmp/stage5-leds.pid"
STATS = ("rx_packets", "tx_packets", "rx_bytes", "tx_bytes",
         "rx_errors", "tx_errors", "rx_dropped", "tx_dropped",
         "rx_crc_errors", "rx_length_errors", "rx_fifo_errors")
LEDS = ("power", "pon", "los", "wlan")


def read_stats(console, iface):
    path = f"/sys/class/net/{iface}/statistics"
    output = shell(console, f"for n in {' '.join(STATS)}; do "
                   f"printf '%s=%s\\n' \"$n\" \"$(cat {path}/$n)\"; done")
    stats = {name.decode(): int(value) for name, value in
             re.findall(rb"(?m)^(\w+)=(\d+)\r?$", output)}
    if set(stats) != set(STATS):
        raise RuntimeError(f"Missing counters for {iface}: {stats}")
    return stats


def snapshot(console, iface, phase):
    console.note(f"{iface} {phase}")
    shell(console, f"ip -s link show; cat /proc/net/dev; free -m")
    irq = shell(console, "cat /proc/interrupts")
    if not re.search(rb"(?m)^Err:\s+0\r?$", irq):
        raise RuntimeError("Interrupt Err counter is nonzero or missing")
    rows = re.findall(rb"(?m)^\s*(\d+):\s+(\d+)\s+(\d+)\s+([^\r\n]+)", irq)
    if not rows:
        raise RuntimeError("Missing per-CPU IRQ totals")
    interrupts = {int(n): int(a) + int(b) for n, a, b, _ in rows}
    slab = shell(console, "grep -E '^(skbuff_|TCP|tw_sock_TCP|kmalloc-|kmalloc-rcl-)' /proc/slabinfo")
    skbs = {name.decode(): int(inuse) for name, inuse in
            re.findall(rb"(?m)^(skbuff_\S+)\s+(\d+)", slab)}
    if not skbs:
        raise RuntimeError("Missing active SKB slab counts")
    output = shell(console, f"ethtool -S {iface}")
    pie = {name.decode(): int(value) for name, value in
           re.findall(rb"(?m)^\s*((?:pie|mac)_\w+): (\d+)\r?$", output)}
    return read_stats(console, iface), pie, interrupts, skbs


def wait_link(console, iface):
    sys = f"/sys/class/net/{iface}"
    for _ in range(15):
        output = shell(console, f"cat {sys}/carrier {sys}/speed {sys}/duplex 2>/dev/null || true")
        if re.search(rb"(?m)^1\r?\n1000\r?\nfull\r?$", output):
            return
        time.sleep(1)
    raise RuntimeError(f"{iface} did not negotiate 1000/Full")


def test_ping(console, iface, host_ip, board_ip):
    output = shell(console, f"ping -I {board_ip} -c 3 -W 2 -s 1400 {host_ip}", 12)
    if not re.search(rb"3 packets transmitted, 3 (?:packets )?received, 0% packet loss", output):
        raise RuntimeError(f"Board ping failed on {iface}")
    ping_from_host(console, 1400, host_ip, board_ip)


def connect(host_ip, board_ip):
    deadline = time.perf_counter() + 12
    while time.perf_counter() < deadline:
        try:
            return socket.create_connection((board_ip, TCP_PORT), 2, (host_ip, 0))
        except (ConnectionRefusedError, TimeoutError):
            time.sleep(0.2)
    raise TimeoutError(f"Unable to connect to {board_ip}:{TCP_PORT}")


def board_digest(console, command):
    result = shell(console, command, timeout=80)
    count = re.search(rb"(?m)^\s*(\d+)\r?$", result)
    digest = re.search(rb"(?m)^([0-9a-f]{64})\s+", result)
    if not count or not digest:
        raise RuntimeError("Missing board byte count or SHA-256")
    return int(count.group(1)), digest.group(1).decode()


def check_transfer(console, direction, count, digest, expected, elapsed):
    if (count, digest) != expected or count != SIZE:
        raise RuntimeError(f"{direction}: host {(count, digest)}, board {expected}")
    console.note(f"{direction}: {count} bytes, SHA-256 {digest}, "
                 f"{elapsed:.2f} s, {count * 8 / elapsed / 1e6:.2f} Mbit/s")


def test_tcp(console, host_ip, board_ip):
    shell(console, f": >{DATA}; : >{TCP_LOG}")
    payload = os.urandom(SIZE)
    digest = hashlib.sha256(payload).hexdigest()
    shell(console, f"(timeout 120 nc -l -p {TCP_PORT} </dev/null >{DATA}; "
          f"echo $? >{TCP_LOG}) </dev/null >/dev/null 2>&1 & true")
    with connect(host_ip, board_ip) as sock:
        sock.settimeout(60)
        started = time.perf_counter()
        sock.sendall(payload)
        sock.shutdown(socket.SHUT_WR)
        if sock.recv(1):
            raise RuntimeError("Unexpected return payload on the download socket")
    del payload

    for _ in range(60):
        state = shell(console, f"cat {TCP_LOG} 2>/dev/null || true")
        if re.search(rb"(?m)^0\r?$", state):
            break
        time.sleep(0.2)
    else:
        raise RuntimeError("Board download did not exit cleanly")
    elapsed = time.perf_counter() - started
    expected = board_digest(console, f"wc -c <{DATA} && sha256sum {DATA}")
    check_transfer(console, "host -> board", SIZE, digest, expected, elapsed)
    shell(console, f": >{DATA}; : >{TCP_LOG}; "
          f"dd if=/dev/urandom of={DATA} bs=1M count={SIZE // (1024 * 1024)}", 60)
    expected = board_digest(console, f"wc -c <{DATA} && sha256sum {DATA}")
    shell(console, f"(timeout 120 nc -l -p {TCP_PORT} <{DATA}; "
          f"echo $? >{TCP_LOG}) >/dev/null 2>&1 & true")
    count = 0
    hasher = hashlib.sha256()
    with connect(host_ip, board_ip) as sock:
        sock.settimeout(60)
        started = time.perf_counter()
        while chunk := sock.recv(1 << 17):
            hasher.update(chunk)
            count += len(chunk)
        elapsed = time.perf_counter() - started
    check_transfer(console, "board -> host", count, hasher.hexdigest(), expected, elapsed)
    shell(console, f": >{DATA}; : >{TCP_LOG}")


def check_deltas(console, iface, before, after):
    old_net, old_pie, old_irq, old_slabs = before
    new_net, new_pie, new_irq, new_slabs = after
    net = {n: new_net[n] - old_net[n] for n in new_net}
    pie = {n: new_pie[n] - old_pie[n] for n in new_pie}
    irq = {n: new_irq[n] - old_irq.get(n, 0) for n in new_irq}
    slabs = {n: new_slabs[n] - old_slabs.get(n, 0) for n in new_slabs}
    console.note(f"{iface} deltas net={net} PIE={pie} IRQ={irq} live SKB={slabs}")
    errors = ("rx_errors", "tx_errors", "tx_dropped", "rx_crc_errors",
              "rx_length_errors", "rx_fifo_errors")
    if any(net[n] for n in errors) or pie["pie_bad_desc"]:
        raise RuntimeError(f"{iface} reported a driver or MAC error")
    if any(delta for name, delta in pie.items() if name.startswith("mac_")):
        raise RuntimeError(f"{iface} reported a MAC error")
    for direction in ("rx", "tx"):
        if net[f"{direction}_bytes"] < SIZE or pie[f"pie_{direction}_ring_wraps"] < 100:
            raise RuntimeError(f"{iface} has insufficient {direction} traffic or ring wraps")


def test_lan(console, iface, host_ip, board_ip):
    other = "eth0" if iface == "eth1" else "eth1"
    shell(console, f"ifconfig {other} 0.0.0.0 up && "
          f"ifconfig {iface} {board_ip} netmask 255.255.255.0 up")
    wait_link(console, iface)
    test_ping(console, iface, host_ip, board_ip)
    before = snapshot(console, iface, "before TCP")
    idle_before = read_stats(console, other)
    test_tcp(console, host_ip, board_ip)
    time.sleep(3)
    after = snapshot(console, iface, "after TCP")
    check_deltas(console, iface, before, after)
    idle_after = read_stats(console, other)
    if any(idle_after[n] != idle_before[n] for n in ("rx_packets", "rx_bytes")):
        raise RuntimeError(f"Uncabled {other} received frames during {iface} stress")
    shell(console, f"ip link set {iface} down && ip link set {iface} up")
    wait_link(console, iface)
    test_ping(console, iface, host_ip, board_ip)
    shell(console, f"ip link set {other} down && ip link set {iface} down && ip link set {iface} up")
    wait_link(console, iface)
    test_ping(console, iface, host_ip, board_ip)


def start_keys(console):
    shell(console, f"for d in /sys/class/input/event*; do "
          f"if test \"$(cat \"$d/device/name\")\" = gpio-keys; then "
          f"cat \"/dev/input/${{d##*/}}\" >{KEYS} </dev/null 2>/dev/null & "
          f"echo $! >{KEY_PID}; break; fi; done; test -s {KEY_PID}")


def read_keys(console):
    output = shell(console, f"kill $(cat {KEY_PID}) 2>/dev/null || true; "
                   f"wc -c <{KEYS}; od -x {KEYS}")
    records = re.findall(rb"(?m)^[0-7]+((?:[ \t]+[0-9a-f]{4}){8})\r?$", output)
    data = b"".join(struct.pack("<8H", *(int(word, 16) for word in row.split()))
                    for row in records)
    count = re.search(rb"(?m)^\s*(\d+)\r?$", output)
    if not count or len(data) != int(count.group(1)):
        raise RuntimeError("Truncated evdev capture")
    events = [(code, value) for _, _, kind, code, value in struct.iter_unpack("<llHHi", data)
              if kind == 1 and value in (0, 1)]
    console.note(f"EV_KEY code/value events: {events}")
    return events


def test_leds(console):
    shell(console, "ls /sys/class/leds")
    for led in LEDS:
        path = f"/sys/class/leds/hbmb:{led}/brightness"
        for value in (0, 1, int(led == "power")):
            shell(console, f"echo {value} >{path} && test \"$(cat {path})\" = {value}")


def start_led_visual(console):
    rounds = " ".join(str(n) for n in range(20))
    shell(console, f"(for i in {rounds}; do "
          f"for value in 0 1; do for led in {' '.join(LEDS)}; do "
          "echo $value >/sys/class/leds/hbmb:$led/brightness; done; sleep 8; done; "
          "done; "
          "for led in pon los wlan; do echo 0 >/sys/class/leds/hbmb:$led/brightness; done) "
          f"</dev/null >/dev/null 2>&1 & echo $! >{LED_PID}")


def stop_led_visual(console):
    shell(console, f"kill $(cat {LED_PID}) 2>/dev/null || true; "
          "for led in pon los wlan; do echo 0 >/sys/class/leds/hbmb:$led/brightness; done; "
          "echo 1 >/sys/class/leds/hbmb:power/brightness")


def verify_nand(console, expected):
    verify_partitions(console)
    output = shell(console, "cat /sys/class/mtd/mtd3/flags && sha256sum /dev/mtd3ro")
    if expected.encode() not in output:
        raise RuntimeError("Read-only mtd3 sample SHA-256 mismatch")
    flags = re.search(rb"(?m)^0x([0-9a-f]+)\r?$", output)
    if not flags or int(flags.group(1), 16) & 0x400:
        raise RuntimeError("MTD_WRITEABLE is set or flags are unavailable")


def check_dmesg(console):
    output = shell(console, "dmesg", 35)
    if re.search(rb"TX timeout|TX ring did not drain|external abort|Oops:|Kernel panic|RCU.*stall",
                 output, re.I):
        raise RuntimeError("Kernel logged a DMA, bus, or scheduling error")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("lan2", "lan1"))
    parser.add_argument("--running", action="store_true", help="reuse the booted Stage 5 image for LAN2")
    add_connection_arguments(parser)
    parser.add_argument("--directory", type=Path, default=Path("build/stage5/artifacts"))
    parser.add_argument("--log", type=Path, default=Path("stage5.log"))
    parser.add_argument("--backup", type=Path, default=Path("backup"),
                        help="Directory with the board's Stage 3 SHA256SUMS.txt")
    args = parser.parse_args()
    if args.host_ip == args.board_ip:
        parser.error("--host-ip and --board-ip must be distinct")
    if args.running and args.phase != "lan2":
        parser.error("--running is only needed with lan2")
    if not hasattr(ctypes, "WinDLL"):
        parser.error("The payload-validating host ICMP test requires Windows")
    host_ip, board_ip = str(args.host_ip), str(args.board_ip)
    directory = args.directory
    if not {IMAGE, DTB}.issubset(verify_manifest(directory, "SHA256SUMS")):
        parser.error("Artifact manifest must include the Stage 5 kernel and DTB")
    manifest = args.backup / "SHA256SUMS.txt"
    expected = re.search(r"(?m)^([0-9a-f]{64})[ \t]+enva\.bin[ \t]*$",
                         manifest.read_text(encoding="ascii"))
    if not expected:
        parser.error(f"Missing enva.bin SHA-256 in {manifest}")

    with ram_session(directory, args.log, args.serial_port, host_ip) as console:
        if args.phase == "lan2" and not args.running:
            console.send(b"\x03", "U-Boot prompt probe")
            console.wait_for(UBOOT, 6, stop_autoboot=True)
            boot = load_and_boot(console, directory, IMAGE, DTB, host_ip, board_ip,
                                 fdt_high="0xffffffff")
            boot_checks(console, boot, full_memory=True)
        else:
            console.send(b"\r", "Stage 5 Linux prompt probe")
            console.wait_for(rb"(?m)^" + SHELL, 6, stop_autoboot=True)
            shell(console, 'uname -r | grep -F -- -hbmb-stage5')

        if args.phase == "lan2":
            verify_nand(console, expected.group(1))
            shell(console, "echo 4 >/proc/sys/kernel/printk; ip link show")
            test_lan(console, "eth1", host_ip, board_ip)
            test_leds(console)
            start_keys(console)
            check_dmesg(console)
            start_led_visual(console)
            console.note("LAN2 checks complete, GPIO key capture active, COM4 will close")
        else:
            stop_led_visual(console)
            events = read_keys(console)
            test_lan(console, "eth0", host_ip, board_ip)
            verify_nand(console, expected.group(1))
            check_dmesg(console)
            reboot(console)
            for key in (529, 408):
                values = [value for code, value in events if code == key]
                if values[:2] != [1, 0]:
                    raise RuntimeError(f"Missing press/release pair for EV_KEY {key}")


if __name__ == "__main__":
    main()
