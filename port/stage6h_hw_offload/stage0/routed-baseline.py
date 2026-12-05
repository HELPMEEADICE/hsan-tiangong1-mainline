"""Measure the Stage 6h CPU-only routed path between AX211 and the wired fixture."""

import argparse
from contextlib import contextmanager
from getpass import getpass
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import re
import shlex
import subprocess
import sys
from unittest.mock import patch


# Loading the existing bench must not write into the archived source directories.
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[3]
OUT = ROOT / "analysis/stage6h_hw_offload"
TFTP = ROOT / "tftp"
IMAGE = TFTP / "stage6h_hw_offload/stage1"
LAN_ROUTER = "192.0.2.1"
LAN_PEER = "192.0.2.2"
WLAN_ROUTER = "192.168.77.1"
WLAN_PEER = "192.168.77.2"
PORT = 42778
MIB = 1024 * 1024


def load(name, path):
    spec = spec_from_file_location(name, ROOT / path)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


profile = load("stage6h_routed_profile", "port/stage6f_wifi/profile.py")
previous, stock = profile.previous, profile.stock
forward = load("stage6h_routed_forward", "port/stage6_hw_offload/forward-reference.py")
remote = forward.remote


PEER_SCRIPT = r"""
import hashlib
import os
import socket
import struct
import sys
import threading
import time


address, allowed, port, length = sys.argv[1:]
port, length = int(port), int(length)
payload = os.urandom(length)


def cancel_on_ssh_eof():
    while os.read(0, 4096):
        pass
    os._exit(125)


def retransmissions(connection):
    info = connection.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 104)
    return struct.unpack_from('=I', info, 100)[0]


threading.Thread(target=cancel_on_ssh_eof, daemon=True).start()
with socket.socket() as listener:
    listener.bind((address, port))
    listener.listen(1)
    listener.settimeout(22)
    print('ROUTED_PEER_READY', flush=True)
    warmup = min(length, 2 * 1024 * 1024)
    for direction, count in (('warmup-wlan-to-lan', warmup), ('warmup-lan-to-wlan', warmup),
                             ('wlan-to-lan', length), ('lan-to-wlan', length)):
        connection, peer = listener.accept()
        with connection:
            connection.settimeout(15)
            if peer[0] != allowed:
                raise RuntimeError(f'Unexpected sender {peer[0]}')
            if direction.endswith('wlan-to-lan'):
                start = time.perf_counter()
                result = bytearray()
                while data := connection.recv(262144):
                    result.extend(data)
                    if len(result) > count:
                        raise RuntimeError('Unexpected extra TCP payload')
                elapsed = time.perf_counter() - start
                connection.sendall(b'Y' if len(result) == count else b'N')
                sender_retrans = 'windows-unavailable'
            else:
                result = payload[:count]
                before = retransmissions(connection)
                start = time.perf_counter()
                connection.sendall(result)
                elapsed = time.perf_counter() - start
                connection.shutdown(socket.SHUT_WR)
                if connection.recv(1):
                    raise RuntimeError('Unexpected upstream payload')
                sender_retrans = str(retransmissions(connection) - before)
            print(direction, len(result), hashlib.sha256(result).hexdigest(),
                  f'{elapsed:.6f}', sender_retrans, flush=True)
"""


def peer_command(length):
    listener = shlex.join(("/usr/bin/runuser", "-u", "hedc", "--", "/usr/bin/python", "-u", "-c",
                           PEER_SCRIPT, LAN_PEER, WLAN_PEER, str(PORT), str(length)))
    script = f"""
set -euo pipefail
ulimit -c 0
iface=$(/usr/bin/ip -o -4 addr show to {remote.HOST}/32 | /usr/bin/awk '{{print $2}}')
test -d "/sys/class/net/$iface/device"
test "$(cat /sys/class/net/$iface/type)" = 1
test "$(cat /sys/class/net/$iface/carrier)" = 1
test -z "$(/usr/bin/ip -4 route show table all exact 192.0.2.0/24)"
test -z "$(/usr/bin/ip -4 route show table all exact {WLAN_PEER}/32)"
test -z "$(/usr/bin/ip -4 addr show to {LAN_PEER}/32)"
addr_added=0
route_added=0
cleanup() {{
    status=$?
    test "$route_added" = 0 || /usr/bin/ip -4 route del {WLAN_PEER}/32 via {LAN_ROUTER} dev "$iface" src {LAN_PEER} || status=1
    test "$addr_added" = 0 || /usr/bin/ip -4 addr del {LAN_PEER}/24 dev "$iface" || status=1
    if test -z "$(/usr/bin/ip -4 route show exact {WLAN_PEER}/32)" &&
       test -z "$(/usr/bin/ip -4 addr show to {LAN_PEER}/32)"; then
        echo ROUTED_PEER_CLEANUP_OK
    else
        status=1
    fi
    exit "$status"
}}
trap cleanup EXIT
trap 'exit 125' HUP INT TERM
/usr/bin/ip -4 addr add {LAN_PEER}/24 dev "$iface"
addr_added=1
/usr/bin/ip -4 route add {WLAN_PEER}/32 via {LAN_ROUTER} dev "$iface" src {LAN_PEER}
route_added=1
route=$(/usr/bin/ip -4 route get {WLAN_PEER} from {LAN_PEER})
printf '%s\n' "$route"
case "$route" in
    "{WLAN_PEER} from {LAN_PEER} via {LAN_ROUTER} dev $iface"*) ;;
    *) exit 1 ;;
esac
printf 'Linux Ethernet interface %s MAC %s\n' "$iface" "$(cat /sys/class/net/$iface/address)"
/usr/bin/timeout --kill-after=3 120 {listener}
"""
    return shlex.join(("/usr/bin/sudo", "-k", "-S", "-p", "", "--", "/bin/bash", "-c", script))


def save(report, label, output):
    report.write(f"\n[{label}]\n".encode() + output + b"\n")
    report.flush()


def windows_routes(report, verify=False, reuse=False):
    prefix = f"{LAN_PEER}/32"
    if verify:
        check = f"""
$wifi = @(Get-NetIPAddress -AddressFamily IPv4 -IPAddress '{WLAN_PEER}' |
          Where-Object {{ $_.AddressState -eq 'Preferred' }})
if ($wifi.Count -ne 1) {{ throw 'Expected exactly one usable Stage 6 WLAN address' }}
$index = $wifi[0].InterfaceIndex
$adapter = @(Get-NetAdapter | Where-Object {{ $_.ifIndex -eq $index -and
            $_.Status -eq 'Up' -and $_.InterfaceDescription -match 'AX211' }})
if ($adapter.Count -ne 1) {{ throw 'Stage 6 WLAN address is not bound to Intel AX211' }}
$selection = Find-NetRoute -RemoteIPAddress '{LAN_PEER}'
$source = @($selection | Where-Object {{ $_.IPAddress -eq '{WLAN_PEER}' -and $_.InterfaceIndex -eq $index }})
$path = @($selection | Where-Object {{ $_.DestinationPrefix -eq '{prefix}' -and
          $_.NextHop -eq '{WLAN_ROUTER}' -and $_.InterfaceIndex -eq $index }})
if ($source.Count -ne 1 -or $path.Count -ne 1) {{ throw 'The best Windows route did not select the DHCP WLAN path' }}
$defaults = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -InterfaceIndex $index `
              -PolicyStore ActiveStore -ErrorAction SilentlyContinue)
if ($defaults.Count) {{ throw 'The test WLAN must have no IPv4 default route' }}
[Console]::WriteLine("WINDOWS_ROUTE_READY $index {WLAN_PEER} {WLAN_ROUTER} {prefix}")
"""
    elif reuse:
        check = f"""
$routes = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '{prefix}' -PolicyStore ActiveStore `
             -ErrorAction SilentlyContinue)
if ($routes.Count) {{
    $adapter = @(Get-NetAdapter | Where-Object {{ $_.ifIndex -eq $routes[0].InterfaceIndex -and
                 $_.InterfaceDescription -match 'AX211' }})
    if ($routes.Count -ne 1 -or $adapter.Count -ne 1 -or $routes[0].NextHop -ne '{WLAN_ROUTER}') {{
        throw 'The remaining route does not match the earlier AX211 lab DHCP lease'
    }}
}}
[Console]::WriteLine('WINDOWS_KNOWN_TEST_ROUTE')
"""
    else:
        check = f"""
if (Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '{prefix}' -PolicyStore ActiveStore -ErrorAction SilentlyContinue) {{
    throw 'An exact Windows test route is present outside the test session'
}}
[Console]::WriteLine('WINDOWS_ROUTE_ABSENT')
"""
    command = """
$ErrorActionPreference = 'Stop'
""" + check
    result = subprocess.run(("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command),
                            capture_output=True, timeout=10)
    save(report, "Windows AX211 route check", result.stdout + result.stderr)
    expected = b"WINDOWS_ROUTE_READY " if verify else (
        b"WINDOWS_KNOWN_TEST_ROUTE" if reuse else b"WINDOWS_ROUTE_ABSENT")
    if result.returncode or expected not in result.stdout:
        raise RuntimeError("The Windows test routing table did not pass verification")


def release_test_lease(report):
    command = f"""
$address = @(Get-NetIPAddress -AddressFamily IPv4 -IPAddress '{WLAN_PEER}' -ErrorAction SilentlyContinue)
if ($address.Count -ne 1) {{ exit 0 }}
$adapter = @(Get-NetAdapter | Where-Object {{ $_.ifIndex -eq $address[0].InterfaceIndex -and
             $_.Status -eq 'Up' -and $_.InterfaceDescription -match 'AX211' }})
if ($adapter.Count -ne 1) {{ exit 1 }}
& ipconfig.exe /release $adapter[0].Name
exit $LASTEXITCODE
"""
    result = subprocess.run(("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command),
                            capture_output=True, timeout=12)
    save(report, "Release the isolated AX211 DHCP lease",
         result.stdout + result.stderr if result.returncode else b"AX211 test lease released")
    if result.returncode:
        raise RuntimeError("Could not release the isolated AX211 DHCP lease")


def stage_dhcp_route(console, command, *args, **kwargs):
    if "udhcpd -f /tmp/wlan-dhcp.conf" in command:
        lease = "'option lease 600'"
        if lease not in command:
            raise RuntimeError("Failed to locate the isolated AP's DHCP configuration")
        command = command.replace(lease, f"'option lease 120' 'option staticroutes {LAN_PEER}/32 {WLAN_ROUTER}'")
    return stock.shell(console, command, *args, **kwargs)


@contextmanager
def board_route(console, read, report):
    read(console, "ip link set eth0 up && ip link set eth1 up && sleep 3")
    port = forward.select_port(console, read)
    capture = sha256((IMAGE / "ifc-capture").read_bytes()).hexdigest().encode()
    digest = read(console, "sha256sum /bin/ifc-capture")
    if not re.search(rb"(?m)^" + capture + rb"\s+/bin/ifc-capture\r?$", digest):
        raise RuntimeError("The RAM probe differs from the archived artifact")
    topology = read(console, f"/bin/ifc-capture --phy {port} && ip -4 addr show dev wlan0 && "
                    "cat /sys/class/watchdog/watchdog0/device/uevent")
    save(report, "DUT routed ports and watchdog", topology)
    if not (re.search(rb"(?m)^3\r?$", topology) and
            re.search(rb"(?m)^\s*inet 192\.168\.77\.1/24 ", topology) and b"DRIVER=dw_wdt" in topology):
        raise RuntimeError("The test requires GEMAC2 PHY 3 and the established WLAN router address")
    read(console, "test -z \"$(ip -4 route show | grep '^192[.]0[.]2[.]0/24 ')\" && "
         "test \"$(cat /proc/sys/net/ipv4/ip_forward)\" = 0 && "
         f"ip addr add {LAN_ROUTER}/24 dev {port}")
    try:
        read(console, "echo 1 >/proc/sys/net/ipv4/ip_forward && "
             "test \"$(cat /proc/sys/net/ipv4/ip_forward)\" = 1")
        routes = read(console, "cat /proc/net/route")
        save(report, "DUT connected routes", routes)
        for interface, destination in ((port, b"000200C0"), ("wlan0", b"004DA8C0")):
            prefix = interface.encode() + rb"\s+" + destination + rb"\s+00000000\s+0001\s+"
            if not re.search(rb"(?mi)^" + prefix + rb"\d+\s+\d+\s+\d+\s+00FFFFFF\s", routes):
                raise RuntimeError(f"Missing expected connected IPv4 route on {interface}")
        yield port
    finally:
        read(console, f"echo 0 >/proc/sys/net/ipv4/ip_forward && ip addr del {LAN_ROUTER}/24 dev {port}")


def snapshot(console, read, report, label):
    output = read(console, f"cat /proc/uptime; grep '^cpu[01] ' /proc/stat; cat /proc/net/dev {profile.stage6b.FLOW}")
    save(report, label, output)
    return output


def cpu_usage(before, after):
    def values(output):
        samples = re.findall(rb"(?m)^cpu([01])\s+(\d+(?:\s+\d+){7})", output)
        return {int(cpu): tuple(map(int, ticks.split())) for cpu, ticks in samples}

    start, end = values(before), values(after)
    for cpu in (0, 1):
        delta = tuple(b - a for a, b in zip(start[cpu], end[cpu]))
        if min(delta) < 0 or not sum(delta):
            raise RuntimeError("Invalid CPU jiffy delta")
        active = sum(delta) - delta[3] - delta[4]
        yield 100 * active / sum(delta), delta


def measure(console, read, report, client, password):
    previous.wait_for_lease(console, read)
    wlan = subprocess.check_output(("netsh", "wlan", "show", "interfaces"), timeout=8)
    save(report, "WLAN link", wlan)
    if b"AX211" not in wlan:
        raise RuntimeError("Intel AX211 must be the wireless endpoint")
    save(report, "DUT DHCP host-route offer", read(console, "cat /tmp/wlan-dhcp.conf /tmp/wlan-dhcp.log"))
    windows_routes(report, verify=True)
    save(report, "radio channel and key status", read(console, "iw dev wlan0 info; hostapd_cli -p /tmp/hostapd status"))
    length = 100 * MIB
    results = {}
    with board_route(console, read, report) as port, \
            client.get_transport().open_session(timeout=5) as channel, \
            patch.multiple(forward, SERVER=LAN_PEER, STATION=WLAN_PEER, PORT=PORT):
        channel.set_combine_stderr(True)
        channel.exec_command(peer_command(length))
        channel.sendall((password + "\n").encode())
        peer_finished = False
        try:
            forward.wait_peer(channel, report, b"ROUTED_PEER_READY", timeout=12)
            for direction in ("wlan-to-lan", "lan-to-wlan"):
                profile.bench.keep_watchdog_alive(console, forward.transfer, direction, 2 * MIB)
            save(report, "DUT resolved neighbors", read(console, "cat /proc/net/arp"))
            for direction in ("wlan-to-lan", "lan-to-wlan"):
                before = snapshot(console, read, report, f"{direction} before")
                result = profile.bench.keep_watchdog_alive(console, forward.transfer, direction, length)
                after = snapshot(console, read, report, f"{direction} after")
                results[direction] = result, tuple(cpu_usage(before, after))
            output = forward.wait_peer(channel, report)
            peer_finished = b"ROUTED_PEER_CLEANUP_OK" in output
            if not peer_finished:
                raise RuntimeError("Linux fixture did not confirm route cleanup")
        finally:
            if not peer_finished:
                channel.shutdown_write()
                try:
                    forward.wait_peer(channel, report, b"ROUTED_PEER_CLEANUP_OK", timeout=8)
                except RuntimeError as error:
                    console.note(f"Linux fixture cleanup confirmation unavailable: {error}")

    end = snapshot(console, read, report, "queues after routed TCP")
    pending, posted, reclaimed, _, queued, inflight, timeouts = profile.stage6b.native_counters(end)
    if pending or queued or inflight or posted != reclaimed or timeouts:
        raise RuntimeError("WLAN TX failed drain or absolute timeout verification")
    events = read(console, "dmesg | grep -Ei 'WID 2007|TX ADDBA|HCC data .*timeout' || true")
    save(report, "ordered WID 2007 and TX BA events", events)
    capability = re.search(rb"(?m)^<\d+>.*WID 2007 submitted after CCMP data RX for peer (\d+)", events)
    ba = re.search(rb"(?m)^<\d+>.*TX ADDBA peer (\d+) TID 0 window 256 status 0", events)
    if not (capability and ba and capability[1] == ba[1] and capability.start() < ba.start()):
        raise RuntimeError("Missing ordered post-CCMP WID 2007 and 256-window TX BA evidence")
    for direction, ((count, digest, elapsed), cpus) in results.items():
        match = re.search(rb"(?m)^" + direction.encode() + rb" (\d+) ([a-f0-9]{64}) ([\d.]+) (\S+)$", output)
        if not match or count != length or int(match[1]) != length or match[2].decode() != digest:
            raise RuntimeError(f"Endpoint byte count or SHA-256 differed for {direction}")
        if direction == "wlan-to-lan":
            elapsed = float(match[3])
        result = (f"{direction} {count} bytes SHA-256 {digest} {elapsed:.6f} s "
                  f"{count * 8 / elapsed / 1e6:.3f} Mb/s Linux TCP_INFO sender_retrans={match[4].decode()}")
        save(report, "TCP result", result.encode())
        console.note(result)
        for cpu, (percent, delta) in enumerate(cpus):
            value = f"CPU{cpu} {percent:.2f}% jiffies user nice system idle iowait irq softirq steal {delta}"
            console.note(value)
            save(report, "CPU result", value.encode())
    return True


def windows_test_profiles(report, label):
    profiles = subprocess.check_output(("netsh", "wlan", "show", "profiles"), timeout=8)
    names = set(re.findall(rb"\bTiangong1-stage6-[a-f0-9]{8}\b", profiles))
    save(report, label, b"\n".join(sorted(names)))
    return names


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=int, default=1)
    parser.add_argument("--password-stdin", action="store_true")
    parser.add_argument("--reuse-test-route", action="store_true",
                        help="reuse the exact AX211 route left by a previous interrupted test")
    args = parser.parse_args()
    tag = f"stage0-routed-{args.run}"
    report_path = OUT / f"{tag}.txt"
    board_log = OUT / f"{tag}-board.log"
    boot_log = OUT / f"{tag}-uboot-confirmed.log"
    if args.run < 1 or any(path.exists() for path in (report_path, board_log, boot_log)):
        parser.error("use a positive, unused --run to preserve the existing evidence")
    if sys.platform != "win32":
        parser.error("run on the Windows host with the Intel AX211 fixture")
    stock.verify_manifest(IMAGE, "SHA256SUMS")
    cfg = (IMAGE / "kernel-hbmb-stage6f.config").read_text(encoding="ascii")
    if "# CONFIG_NETFILTER is not set" not in cfg.splitlines():
        raise RuntimeError("The Stage 0 routed control requires a kernel with Netfilter disabled")
    password = sys.stdin.readline().rstrip("\r\n") if args.password_stdin else getpass("Linux fixture SSH password: ")
    with remote.connect(password) as client, report_path.open("xb") as report:
        remote.PinnedHostKey().missing_host_key(client, remote.HOST, client.get_transport().get_remote_server_key())
        windows_routes(report, reuse=args.reuse_test_route)
        saved_profiles = windows_test_profiles(report, "pre-existing test WLAN profiles")
        try:
            with stock.ram_session(TFTP, board_log) as console, patch.object(previous, "TFTP", TFTP):
                previous.return_to_bootloader(console)
                console.transfer = lambda address, image: previous.transfer(console, address, image)

                def record(tty, read, *_):
                    try:
                        return measure(tty, read, report, client, password)
                    finally:
                        release_test_lease(report)

                try:
                    with patch.object(profile, "measure", record), \
                            patch.object(profile.stage6b, "shell", stage_dhcp_route):
                        profile.mainline_run(console, IMAGE, "5g", 100, tag, False, False, False,
                                             ("replay-sta-caps-2007",), False, True, "both")
                finally:
                    profile.mainline_run(console, IMAGE, "5g", 100, tag, False, False, True,
                                         (), False, False, "both")
        finally:
            with stock.ram_session(TFTP, boot_log) as console:
                console.send(b"\x03", "Independently verify the U-Boot prompt")
                console.wait_for(stock.UBOOT, 5, stop_autoboot=True)
            windows_routes(report)
            if windows_test_profiles(report, "remaining test WLAN profiles") != saved_profiles:
                raise RuntimeError("The temporary Windows WLAN profile was not cleaned up")


if __name__ == "__main__":
    main()
