"""Reproduce native MSDU submissions under the Stage 6b watchdog and capture the TX state."""

import argparse
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import re
import socket
import subprocess

from tx_snapshot import capture


ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "analysis/stage6c_wifi"
spec = spec_from_file_location("stage6b_diagnostic", ROOT / "port/stage6b_wifi/bench.py")
stage6b = module_from_spec(spec)
spec.loader.exec_module(stage6b)
bench = stage6b.baseline
shell = stage6b.shell
from stage2 import watchdog_open
bench.IMAGE = "uImage-hbmb-stage6b-wifi"
bench.DTB = "hsan-tiangong1-hbmb-stage6b-wifi.dtb"
bench.INITRD = "uInitrd-hbmb-stage6b-wifi"


def verify_reader(console, reader):
    output = shell(console, "printf . >&9; test -x /bin/tx-peek && sha256sum /bin/tx-peek")
    if not re.search(rb"(?m)^" + sha256(reader.read_bytes()).hexdigest().encode() + rb"\s+/bin/tx-peek", output):
        raise RuntimeError("RAM copy of TX reader differs from the host artifact")


def guarded_read(console, command):
    stage6b.check_watchdog(console)
    return shell(console, command, 18)


def capture_native(console, status, args):
    if b"AX211" not in status:
        raise RuntimeError("Expected Intel AX211 association")
    with args.output.open("w", encoding="ascii") as report:
        report.write(f"Mainline Linux 6.18.65, {args.directory.name}, WPA2-PSK/CCMP, channel 6\n")
        for _ in range(15):
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                try:
                    probe.bind((stage6b.CLIENT, 0))
                    break
                except OSError:
                    shell(console, "printf . >&9; sleep 1")
        else:
            shell(console, "printf . >&9; cat /tmp/wlan-dhcp.log; ip neigh show dev wlan0")
            raise RuntimeError("AX211 did not obtain its isolated DHCP lease")
        idle = capture(report, console, guarded_read, "associated idle")
        shell(console, f"printf . >&9; (timeout 18 ping -I wlan0 -s 256 -c 16 -W 1 {stage6b.CLIENT} "
              ">/tmp/native-ping.log 2>&1) </dev/null & true")
        with subprocess.Popen(("ping", "-4", "-n", "5", "-w", "500", stage6b.AP), stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, creationflags=subprocess.CREATE_NO_WINDOW) as traffic:
            shell(console, "printf . >&9; sleep 2; ip neigh show dev wlan0; cat /tmp/native-ping.log || true")
            console.record(traffic.communicate(timeout=10)[0])
        active = capture(report, console, guarded_read, "board to AX211 traffic submitted")
        first = shell(console, f"printf . >&9; cat {stage6b.FLOW}; iw dev wlan0 station dump")
        report.write(first.decode(errors="backslashreplace"))
        stage6b.take_snapshot(console, "Mainline Stage 6c native TX capture")
        stage6b.check_watchdog(console)
        shell(console, f"echo pause-native-tx >{bench.BRINGUP}")
        paused = capture(report, console, guarded_read, "WCPU native TX scheduling paused")
        return any(producer != idle.get(key, (0, ()))[0]
                   for sample in (active, paused) for key, (producer, _) in sample.items())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    stage6b.add_connection_arguments(parser)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--reader", type=Path, required=True, help="host copy of the packaged ARM tx-peek")
    parser.add_argument("--output", type=Path, default=OUT / "mainline618-snapshot.txt")
    parser.add_argument("--log", type=Path, default=OUT / "mainline-console.log")
    parser.set_defaults(native_tx=True, buttons=False, open=False, band="2g", width=20,
                        reference_hostapd=None, ap_only=False, he=True, test_data=True,
                        dump_tx=False, init_tx_schedule=False)
    args = parser.parse_args()
    if args.host_ip == args.board_ip:
        parser.error("--host-ip and --board-ip must be distinct")
    if not args.reader.is_file():
        parser.error("the packaged ARM tx-peek is required")
    required = {bench.IMAGE, bench.DTB, bench.INITRD}
    if not required.issubset(stage6b.verify_manifest(args.directory, "SHA256SUMS")):
        parser.error("artifact manifest must include the Stage 6b kernel, DTB and initramfs")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.log.parent.mkdir(parents=True, exist_ok=True)
    bench.test_wireless_data = capture_native
    with stage6b.ram_session(args.directory, args.log, args.serial_port, args.host_ip) as console:
        console.send(b"\x03", "U-Boot prompt probe")
        console.wait_for(stage6b.UBOOT, 4, stop_autoboot=True)
        bench.ram_boot(console, args)
        try:
            watchdog_open(console)
            shell(console, "dmesg -n 1")
            verify_reader(console, args.reader)
            for name in ("start", "calibrate", "host-ready", "version", "register"):
                stage6b.check_watchdog(console)
                shell(console, f"echo {name} >{bench.BRINGUP}", timeout=19)
            if not stage6b.test_ap(console, args):
                raise RuntimeError("Native mainline TX capture failed")
        finally:
            try:
                stage6b.reboot(console)
            except TimeoutError:
                console.wait_for(stage6b.UBOOT, 55, stop_autoboot=True)


if __name__ == "__main__":
    main()
