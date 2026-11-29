"""Boot the HBMB kernel over serial and a read-only local TFTP server."""

import argparse
import concurrent.futures
import contextlib
import ipaddress
import logging
import pathlib
import re
import sys
import time
import zlib

import serial
import tftpy


DTB = "hsan-tiangong1-hbmb.dtb"
UBOOT = rb"tiangong1 # "
SHELL = rb"HBMB-mainline# "
AUTOBOOT = rb"Enter 'ty' to stop autoboot"
PANIC = rb"Kernel panic - not syncing"


class Console:
    def __init__(self, port, log):
        self.port = port
        self.log = log

    def note(self, message):
        self.record(f"\n[{time.strftime('%H:%M:%S')} {message}]\n".encode())

    def record(self, data):
        self.log.write(data)
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()

    def send(self, data, label):
        self.note(f"TX {label}")
        self.port.write(data)

    def wait_for(self, pattern, timeout, stop_autoboot=False):
        stop = time.monotonic() + timeout
        received = bytearray()
        interrupted = False
        while time.monotonic() < stop:
            data = self.port.read(self.port.in_waiting or 1)
            if not data:
                continue
            self.record(data)
            received.extend(data)
            if stop_autoboot and not interrupted and re.search(AUTOBOOT, received):
                self.send(b"ty\r", "autoboot stop")
                interrupted = True
            if re.search(pattern, received):
                return bytes(received)
            if stop_autoboot and re.search(UBOOT, received):
                message = "Board rebooted; stock autoboot was interrupted" if interrupted else "Board returned to U-Boot"
                raise RuntimeError(message)
        raise TimeoutError(f"No match for {pattern!r} within {timeout}s")

    def uboot(self, command, timeout=5):
        self.send(command.encode() + b"\r", command)
        return self.wait_for(UBOOT, timeout)

    def transfer(self, address, image):
        result = self.uboot(f"tftpboot 0x{address:08x} {image.name}", timeout=35)
        payload = image.read_bytes()
        expected = len(payload)
        if not re.search(rb"Bytes transferred = " + str(expected).encode() + rb"\b", result):
            raise RuntimeError(f"TFTP byte count did not match {image.name}")
        result = self.uboot(f"crc32 0x{address:08x} 0x{expected:x}")
        crc = f"{zlib.crc32(payload):08x}".encode()
        if not re.search(rb"==> " + crc + rb"\b", result, re.I):
            raise RuntimeError(f"RAM CRC32 did not match {image.name}")


def load_and_boot(console, directory, image_name, dtb_name, host_ip, board_ip,
                  preflight_only=False, fdt_high="0x8c600000"):
    for command in (
        f"setenv ipaddr {board_ip}",
        f"setenv serverip {host_ip}",
        "setenv autostart no",
        f"setenv fdt_high {fdt_high}",
    ):
        console.uboot(command)
    console.transfer(0x86000000, directory / image_name)
    console.transfer(0x85800000, directory / dtb_name)
    probe = console.uboot("bootm start 0x86000000 - 0x85800000", timeout=12)
    for marker in (b"Booting kernel from Legacy Image", b"Verifying Checksum ... OK", b"Booting using the fdt blob"):
        if marker not in probe:
            raise RuntimeError(f"U-Boot preflight missing {marker!r}")
    if preflight_only:
        return

    command = "bootm 0x86000000 - 0x85800000"
    console.send(command.encode() + b"\r", command)
    output = console.wait_for(rb"(?m)^" + SHELL, 110, stop_autoboot=True)
    if PANIC in output:
        raise RuntimeError("Kernel reported a panic before reaching the shell")
    return output


def boot(console, directory, image_name, host_ip, board_ip, preflight_only, hold_seconds):
    console.send(b"\x03", "prompt probe")
    console.wait_for(UBOOT, 3)
    load_and_boot(console, directory, image_name, DTB, host_ip, board_ip, preflight_only)
    if preflight_only:
        return

    for command in ("uname -a", "cat /proc/cpuinfo", "free -m", "cat /proc/interrupts", "dmesg"):
        console.send(command.encode() + b"\r", command)
        console.wait_for(rb"(?m)^" + SHELL, 30, stop_autoboot=True)

    command = f"cat /proc/uptime; sleep {hold_seconds}; cat /proc/uptime; printf '%s%s\\n' HBMB_ CHECKS_COMPLETE"
    console.send(command.encode() + b"\r", command)
    console.wait_for(rb"(?m)^HBMB_CHECKS_COMPLETE\r?\n" + SHELL, hold_seconds + 30, stop_autoboot=True)
    console.note("Mainline shell interactive and stable")


def add_connection_arguments(parser):
    parser.add_argument("--serial-port", required=True, help="COM4 or /dev/ttyUSB0, for example")
    parser.add_argument("--host-ip", required=True, type=ipaddress.IPv4Address, help="Local wired TFTP address")
    parser.add_argument("--board-ip", required=True, type=ipaddress.IPv4Address, help="Temporary U-Boot address")


@contextlib.contextmanager
def ram_session(directory, log_path, serial_port, host_ip):
    logging.basicConfig(level=logging.WARNING)
    server = tftpy.TftpServer(str(directory), upload_open=lambda *_: None, flock=False)
    port = serial.Serial(
        port=None, baudrate=115200, bytesize=8, parity="N", stopbits=1,
        timeout=0.15, write_timeout=2, xonxoff=False, rtscts=False, dsrdtr=False,
    )
    port.port = serial_port
    port.dtr = port.rts = False
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
        serving = executor.submit(server.listen, str(host_ip), 69, 1)
        try:
            deadline = time.monotonic() + 5
            while not server.is_running.wait(0.1):
                if serving.done():
                    serving.result()
                if time.monotonic() > deadline:
                    raise TimeoutError("TFTP server did not start")
            port.open()
            with port, log_path.open("ab", buffering=0) as log:
                yield Console(port, log)
        finally:
            server.stop(now=True)
            serving.result(timeout=5)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    add_connection_arguments(parser)
    parser.add_argument("--directory", type=pathlib.Path, default=pathlib.Path("build/artifacts"))
    parser.add_argument("--image", choices=("uImage-hbmb", "uImage-hbmb-raw"), default="uImage-hbmb")
    parser.add_argument("--log", type=pathlib.Path, default=pathlib.Path("bringup_log.txt"))
    parser.add_argument("--preflight-only", action="store_true")
    parser.add_argument("--hold-seconds", type=int, default=90)
    args = parser.parse_args()
    for filename in (args.image, DTB):
        if not (args.directory / filename).is_file():
            parser.error(f"Missing TFTP artifact {filename}")
    if args.hold_seconds < 0:
        parser.error("--hold-seconds must be nonnegative")
    if args.host_ip == args.board_ip:
        parser.error("--host-ip and --board-ip must be distinct")

    with ram_session(args.directory, args.log, args.serial_port, args.host_ip) as console:
        console.note(f"RAM boot from {args.image}; {args.serial_port} 115200 8N1")
        boot(console, args.directory, args.image, args.host_ip, args.board_ip,
             args.preflight_only, args.hold_seconds)


if __name__ == "__main__":
    main()
