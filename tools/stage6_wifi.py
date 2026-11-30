"""Run the guarded Tiangong1 WCPU test on the HBMB RAM image."""
import argparse
from concurrent.futures import ThreadPoolExecutor, wait
from contextlib import ExitStack
import ctypes
from ctypes import wintypes
import hashlib
import ipaddress
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import uuid

from ram_boot import SHELL, UBOOT, add_connection_arguments, ram_session
from stage2 import STATUS as SHELL_STATUS, boot_checks, reboot, shell, watchdog_open
from stage3 import verify_manifest
import stage5
from wlan_trace import WlanTrace


IMAGE = "uImage-hbmb-stage6-wifi"
DTB = "hsan-tiangong1-hbmb-stage6-wifi.dtb"
INITRD = "uInitrd-hbmb-stage6-wifi"
WATCHDOG = "/sys/class/watchdog/watchdog0"
BRINGUP = "/sys/bus/platform/devices/20000000.wifi/bringup"
STATUS = rb"(?ms)^HBMB_WIFI_STATUS:(\d+)\r?\n.*?" + SHELL
SNAPSHOT = "dmesg | grep -E 'hsan-tg1-wifi|abort|SError|bus error'"
SSID = "Tiangong1-Mainline-AP"
AP_ADDRESS = "192.168.77.1"
CLIENT_ADDRESS = "192.168.77.2"
TCP_PORT = 40106
TCP_SIZE = 10 * 1024 * 1024


class Dot11Ssid(ctypes.Structure):
    _fields_ = [("length", wintypes.ULONG), ("name", ctypes.c_ubyte * 32)]


class WlanBssEntry(ctypes.Structure):
    _fields_ = [("ssid", Dot11Ssid), ("phy_id", wintypes.ULONG),
                ("bssid", ctypes.c_ubyte * 6), ("bss_type", ctypes.c_int),
                ("phy_type", ctypes.c_int), ("rssi", wintypes.LONG),
                ("link_quality", wintypes.ULONG), ("in_regdomain", ctypes.c_ubyte),
                ("beacon_interval", wintypes.USHORT), ("timestamp", ctypes.c_ulonglong),
                ("host_timestamp", ctypes.c_ulonglong), ("capabilities", wintypes.USHORT),
                ("frequency", wintypes.ULONG), ("rate_count", wintypes.ULONG),
                ("rates", wintypes.USHORT * 126), ("ie_offset", wintypes.ULONG),
                ("ie_size", wintypes.ULONG)]


def ram_boot(console, args):
    for command in (f"setenv ipaddr {args.board_ip}", f"setenv serverip {args.host_ip}",
                    "setenv autostart no", "setenv fdt_high 0xffffffff",
                    "setenv initrd_high 0xffffffff"):
        console.uboot(command)
    console.transfer(0x86000000, args.directory / IMAGE)
    console.transfer(0x85800000, args.directory / DTB)
    console.transfer(0x87000000, args.directory / INITRD)
    addresses = "0x86000000 0x87000000 0x85800000"
    output = console.uboot(f"bootm start {addresses}", timeout=15)
    for expected in (b"Verifying Checksum ... OK", b"RAMDisk", b"Booting using the fdt blob"):
        if expected not in output:
            raise RuntimeError(f"Boot preflight did not report {expected!r}")
    console.send(f"bootm {addresses}\r".encode(), f"bootm {addresses}")
    return console.wait_for(rb"(?m)^" + SHELL, 100, stop_autoboot=True)


def guarded_command(console, operation):
    command = f"printf . >&9 && echo {operation} > {BRINGUP}"
    console.send((command + "; printf 'HBMB_%s:%d\\n' WIFI_STATUS \"$?\"\r").encode(), command)
    started = time.monotonic()
    try:
        output = console.wait_for(STATUS, 18, stop_autoboot=True)
    except TimeoutError:
        if operation == "register":
            console.note("Requesting SysRq blocked task stacks over the serial console")
            console.port.send_break(0.25)
            console.port.write(b"w")
        console.note("Wi-Fi command stalled. Waiting for watchdog and intercepting autoboot.")
        reset = console.wait_for(UBOOT, 100, stop_autoboot=True)
        console.note(f"U-Boot returned after {time.monotonic() - started:.1f}s")
        if b"hardware watchdog reset" not in reset:
            console.note("Reset reason was absent from the captured watchdog window")
        return None
    except RuntimeError as error:
        console.note(str(error))
        console.send(b"\x03", "confirm U-Boot prompt")
        console.wait_for(UBOOT, 4)
        return None
    status = re.search(STATUS, output)
    return status.group(1) == b"0"


def guarded_bringup(console, args, boot):
    phy_probe = b""

    shell(console, "dmesg -n 1")
    if args.regression:
        phy_probe = shell(console, "dmesg | grep -E 'PIE port (10|11), MDIO0 PHY (3|4) id 20669a22'")
    shell(console, f"test -w {BRINGUP}")
    watchdog_open(console)
    shell(console, f't=$(cat {WATCHDOG}/timeout); test "$t" -ge 30 && test "$t" -le 60')
    if args.physical_regression:
        stage5.start_keys(console)
        console.note("Physical key capture is active. Tap and release S2 and S1 once each.")
    started = guarded_command(console, "start")
    if started is None:
        return False
    calibrated = guarded_command(console, "calibrate") if started else False
    if calibrated is None:
        return False
    verified = False
    if calibrated:
        ready = guarded_command(console, "host-ready")
        if ready is None:
            return False
        queried = guarded_command(console, "version") if ready else False
        if queried is None:
            return False
        if queried:
            registered = guarded_command(console, "register")
            if registered is None:
                return False
            if not registered:
                raise RuntimeError("Could not register the wireless interface")
            shell(console, "printf . >&9; iw list; ip link set wlan0 up")
            if args.skip_scan:
                scanned = True
            else:
                iw_scan = shell(console, "iw dev wlan0 scan freq 2412 2417 2437 2462", timeout=12)
                scanned = b"\nBSS " in iw_scan
            if scanned:
                verified = test_ap(console, args)
    if args.regression:
        test_stage5_regression(console, boot, phy_probe, args)
    shell(console, f"printf . >&9; cat {WATCHDOG}/state {WATCHDOG}/timeleft; cat /proc/interrupts")
    shell(console, SNAPSHOT, timeout=24)
    reboot(console)
    return verified


def test_ap(console, args):
    settings = ("interface=wlan0", "driver=nl80211", f"ssid={SSID}",
                "hw_mode=g", f"channel={args.channel}", "auth_algs=1", "ctrl_interface=/tmp/hostapd")
    if args.he:
        settings += ("ieee80211n=1", "ieee80211ax=1", "require_he=1", "wmm_enabled=1")
    if args.ofdm:
        settings += ("beacon_rate=60",)
    if args.ofdm_only:
        settings += ("supported_rates=60 90 120 180 240 360 480 540", "basic_rates=60 120 240")
    password = None
    if args.security == "wpa2":
        settings += ("wpa=2", "wpa_key_mgmt=WPA-PSK", "rsn_pairwise=CCMP")
        password = secrets.token_hex(12)
    config = "printf '%s\\n' " + " ".join(f"'{line}'" for line in settings)
    shell(console, f"printf . >&9; {config} > /tmp/hostapd.conf")
    if password:
        shell(console, "stty -echo")
        command = (f"echo wpa_passphrase={password} >> /tmp/hostapd.conf; "
                   "result=$?; stty echo; printf 'HBMB_%s:%d\\n' STAGE2_STATUS \"$result\"\r")
        console.send(command.encode(), "append ephemeral WPA2 passphrase")
        status = console.wait_for(SHELL_STATUS + SHELL, 5, stop_autoboot=True)
        if re.search(SHELL_STATUS, status).group(1) != b"0":
            return False
    started = shell(console, "hostapd -dd /tmp/hostapd.conf </dev/null >/tmp/hostapd.log 2>&1 & "
                             "for i in 1 2 3 4 5; do grep -q AP-ENABLED /tmp/hostapd.log && break; "
                             "sleep 1; done; cat /tmp/hostapd.log", timeout=10)
    if b"wlan0: AP-ENABLED" not in started:
        return False
    if args.test_data:
        config = ("interface wlan0", f"start {CLIENT_ADDRESS}", f"end {CLIENT_ADDRESS}",
                  "max_leases 1", "option subnet 255.255.255.0", "option lease 600",
                  "lease_file /tmp/wlan.leases", "pidfile /tmp/wlan-dhcp.pid")
        settings = "printf '%s\\n' " + " ".join(f"'{line}'" for line in config)
        shell(console, f"printf . >&9; ip addr add {AP_ADDRESS}/24 dev wlan0; "
                       f"{settings} > /tmp/wlan-dhcp.conf; "
                       ": >/tmp/wlan.leases; "
                       "udhcpd -f /tmp/wlan-dhcp.conf </dev/null >/tmp/wlan-dhcp.log 2>&1 & "
                       "sleep 1; cat /tmp/wlan-dhcp.log")
    ap = shell(console, "iw dev wlan0 info; hostapd_cli -p /tmp/hostapd status")
    bssid = re.search(rb"(?mi)^\s*addr ([0-9a-f:]{17})\s*$", ap)
    if not bssid:
        raise RuntimeError("Board WLAN BSSID is absent")
    bssid = bssid.group(1).lower()
    shell(console, f"echo dump-beacon > {BRINGUP} || true")
    shell(console, "printf . >&9")
    request_windows_scan(console)
    if args.test_beacon:
        shell(console, f"for i in 1 2 3 4 5 6 7 8; do "
                       f"echo test-beacon > {BRINGUP} && sleep 1 || break; done", timeout=12)
    associated = False
    for attempt in range(8):
        shell(console, "printf . >&9")
        if attempt == 4:
            request_windows_scan(console)
        result = subprocess.run(("netsh", "wlan", "show", "networks", "mode=bssid"),
                                capture_output=True, timeout=7)
        networks = re.findall(rb"(?mi)^SSID\s+\d+\s*:\s*" + SSID.encode() +
                              rb"[ \t]*\r?\n(?:^[ \t]+[^\r\n]*\r?\n)*", result.stdout)
        network = next((item for item in networks if bssid in item.lower()), None)
        if network:
            console.note("Windows WLAN scan independently detected the AP")
            console.record(network)
            if args.he:
                request_windows_scan(console, bssid.decode())
            associated = associate_windows(console, bssid, args, password=password)
            break
        time.sleep(2)
    else:
        console.note(f"Windows WLAN scan did not report {SSID}")
        visible = request_windows_scan(console, bssid.decode())
        if visible or args.try_join:
            associated = associate_windows(console, bssid, args, directed=not visible, password=password)
    shell(console, f"printf . >&9; echo dump-beacon > {BRINGUP} || true")
    return associated


def associate_windows(console, bssid, args, directed=False, password=None):
    profile = f"Tiangong1-stage6-{uuid.uuid4().hex[:8]}"
    auth, cipher = ("WPA2PSK", "AES") if password else ("open", "none")
    shared_key = (f"<sharedKey><keyType>passPhrase</keyType><protected>false</protected>"
                  f"<keyMaterial>{password}</keyMaterial></sharedKey>") if password else ""
    xml = f"""<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
  <name>{profile}</name>
  <SSIDConfig><SSID><name>{SSID}</name></SSID><nonBroadcast>{str(directed).lower()}</nonBroadcast></SSIDConfig>
  <connectionType>ESS</connectionType>
  <connectionMode>manual</connectionMode>
  <MSM><security><authEncryption>
    <authentication>{auth}</authentication><encryption>{cipher}</encryption>
    <useOneX>false</useOneX>
  </authEncryption>{shared_key}</security></MSM>
</WLANProfile>
"""
    with tempfile.TemporaryDirectory(prefix="tg1-wlan-") as directory:
        filename = Path(directory) / "test.xml"
        filename.write_text(xml, encoding="utf-8")
        add = subprocess.run(("netsh", "wlan", "add", "profile", f"filename={filename}",
                              "user=current"), capture_output=True, timeout=8)
        console.record(add.stdout)
        if add.returncode:
            return False
        try:
            connected = False
            join = subprocess.run(("netsh", "wlan", "connect", f"name={profile}", f"ssid={SSID}"),
                                  capture_output=True, timeout=8)
            console.record(join.stdout)
            for _ in range(6):
                shell(console, "printf . >&9")
                status = subprocess.run(("netsh", "wlan", "show", "interfaces"),
                                        capture_output=True, timeout=6, check=True)
                if (re.search(rb"(?mi)^\s+State\s+:\s*connected\s*$", status.stdout) and
                    re.search(rb"(?mi)^\s+SSID\s+:\s*" + SSID.encode() + rb"\s*$", status.stdout) and
                    re.search(rb"(?mi)^\s+BSSID\s+:\s*" + bssid + rb"\s*$", status.stdout)):
                    console.note("Windows reports association with the Stage 6 AP")
                    console.record(status.stdout)
                    connected = True
                    break
                time.sleep(1.5)
            if not connected:
                console.record(status.stdout + status.stderr)
            for _ in range(5):
                stations = shell(console, "printf . >&9; hostapd_cli -p /tmp/hostapd all_sta")
                if connected and b"[ASSOC]" in stations and b"[AUTHORIZED]" in stations:
                    break
                time.sleep(0.75)
            shell(console, "grep -E 'RX frame|STA |assoc|probe|AUTH|retry|TX status|error|EAPOL|4-Way|CCMP' "
                           "/tmp/hostapd.log || true")
            authorized = connected and b"[ASSOC]" in stations and b"[AUTHORIZED]" in stations
            if authorized and args.init_tx_schedule:
                shell(console, f"printf . >&9; echo init-tx-schedule > {BRINGUP}")
            if authorized and args.dump_tx:
                shell(console, f"printf . >&9; echo dump-tx > {BRINGUP}")
            data_ok = authorized and (not args.test_data or test_wireless_data(console, status.stdout, args))
            he_associated = re.search(rb"(?mi)^\s*Radio type\s*:\s*802\.11ax\s*$", status.stdout)
            if args.he and authorized and not he_associated:
                console.note("Windows did not report an 802.11ax association")
            return data_ok and (not args.he or bool(he_associated))
        finally:
            subprocess.run(("netsh", "wlan", "delete", "profile", f"name={profile}"),
                           capture_output=True, timeout=8)


def keep_watchdog_alive(console, fn, *args, **kwargs):
    with ThreadPoolExecutor(max_workers=1) as executor:
        pending = executor.submit(fn, *args, **kwargs)
        while not wait([pending], timeout=5).done:
            shell(console, "printf . >&9")
        return pending.result()


def test_wireless_data(console, interface_status, args):
    guid = re.search(rb"(?mi)^\s*GUID\s*:\s*([0-9a-f-]{36})\s*$", interface_status)
    if not guid:
        raise RuntimeError("Windows WLAN adapter GUID is absent")
    adapter = ("$ErrorActionPreference = 'Stop'; "
               "$Adapter = Get-NetAdapter | Where-Object { "
               f"[guid]$_.InterfaceGuid -eq [guid]'{guid[1].decode()}' }}; "
               "$IfIndex = $Adapter.ifIndex; ")

    for _ in range(8):
        shell(console, "printf . >&9")
        result = subprocess.run(("powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                                 adapter + "(Get-NetIPAddress -InterfaceIndex $IfIndex -AddressFamily IPv4 "
                                           "-ErrorAction SilentlyContinue).IPAddress"),
                                capture_output=True, timeout=12)
        if CLIENT_ADDRESS.encode() in result.stdout.splitlines():
            break
        time.sleep(1)
    else:
        console.note("Windows WLAN did not obtain its Stage 6 DHCP lease")
        shell(console, "printf . >&9; cat /tmp/wlan-dhcp.log; cat /proc/net/dev; ip neigh show dev wlan0")
        return False
    console.note(f"Windows DHCP acquired {CLIENT_ADDRESS} on the wireless interface")
    with ExitStack() as stack:
        trace = None
        if args.qualify or args.probe_reverse:
            try:
                trace = stack.enter_context(WlanTrace(guid[1].decode(), AP_ADDRESS, CLIENT_ADDRESS, TCP_PORT))
            except OSError as error:
                console.note(f"Optional WLAN capture unavailable: {error}")
        if args.probe_reverse:
            probe_board_connection(console)
            capture_windows_icmp(console, adapter)
            shell(console, f"printf . >&9; ping -I wlan0 -s 32 -c 4 -W 2 {CLIENT_ADDRESS} || true", timeout=8)
            shell(console, f"printf . >&9; ping -I wlan0 -s 1200 -c 4 -W 2 {CLIENT_ADDRESS} || true", timeout=8)
            capture_windows_icmp(console, adapter)
            shell(console, "dmesg | grep 'WLAN echo request TX' || true")
        passed = test_wireless_traffic(console, args, adapter)
    if trace:
        console.note(f"AX211 packet capture counters {dict(trace.counts)}")
    return passed


def probe_board_connection(console):
    challenge = b"tiangong1-board"
    answer = b"tiangong1-ax211"
    marker = "/tmp/wlan-reverse-tcp.done"
    with socket.create_server((CLIENT_ADDRESS, TCP_PORT)) as listener:
        listener.settimeout(8)
        shell(console, f"printf . >&9; ((printf {challenge.decode()}; sleep 2) | timeout 5 nc "
                       f"{CLIENT_ADDRESS} {TCP_PORT} >/tmp/wlan-reverse-tcp.log 2>&1; echo $? >{marker}) "
                       "</dev/null >/dev/null 2>&1 & true")
        try:
            with listener.accept()[0] as connection:
                connection.settimeout(3)
                with connection.makefile("rb") as stream:
                    received = stream.read(len(challenge))
                connection.sendall(answer)
        except OSError as error:
            console.note(f"Board-initiated TCP probe failed: {error}")
            shell(console, "cat /tmp/wlan-reverse-tcp.log; ip neigh show dev wlan0")
            return
    wait_for_board_job(console, marker, 7)
    output = shell(console, "cat /tmp/wlan-reverse-tcp.log; echo")
    console.note(f"Board-initiated TCP connected to AX211. Payloads verified "
                 f"{received == challenge and answer in output}")


def capture_windows_icmp(console, adapter):
    result = subprocess.run(("powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                             adapter + "[System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties()."
                             "GetIcmpV4Statistics() | Format-List EchoRequestsReceived,EchoRepliesSent; "
                             "Get-NetAdapterStatistics -Name $Adapter.Name | Format-List "
                             "ReceivedUnicastPackets,ReceivedDiscardedPackets,ReceivedPacketErrors"),
                            capture_output=True, timeout=8, check=True)
    console.record(result.stdout)


def test_wireless_traffic(console, args, adapter):
    console.note("Testing IPv4 data over the AX211 WLAN adapter")
    count = 50 if args.qualify or args.ping_50 else 4
    board_ping_marker = "/tmp/wlan-ping.done"
    board_ping = b""
    if count == 50:
        shell(console, f"printf . >&9; ip route get {CLIENT_ADDRESS} || ip route show; ip neigh show dev wlan0")
        if args.probe_reverse:
            capture_windows_icmp(console, adapter)
        shell(console, f"(ping -I {AP_ADDRESS} -s 32 -c {count} -i 1 -W 2 {CLIENT_ADDRESS} "
                       f">/tmp/wlan-ping.log 2>&1; echo $? >{board_ping_marker}) "
                       "</dev/null >/dev/null 2>&1 & true")
        if args.probe_reverse:
            board_ping = wait_for_board_job(console, board_ping_marker, 65)
            capture_windows_icmp(console, adapter)
    result = keep_watchdog_alive(
        console, subprocess.run, ("ping", "-n", str(count), "-w", "1000", "-S", CLIENT_ADDRESS, AP_ADDRESS),
        capture_output=True, timeout=count * 2 + 5)
    console.record(result.stdout + result.stderr)
    shell(console, "printf . >&9; cat /tmp/wlan-dhcp.log; cat /proc/net/dev; ip neigh show dev wlan0; "
                   "iw dev wlan0 station dump")
    client_ping = result.stdout.upper().count(b"TTL=") == count
    if count != 50:
        return client_ping
    if not board_ping:
        board_ping = wait_for_board_job(console, board_ping_marker, 12)
    board_ping += shell(console, "cat /tmp/wlan-ping.log")
    shell(console, "dmesg | grep 'WLAN echo request TX' || true")
    board_ping_ok = re.search(rb"50 packets transmitted, 50 (?:packets )?received, 0% packet loss",
                              board_ping) is not None
    bidirectional = client_ping and board_ping_ok
    if not args.qualify:
        return bidirectional
    if not board_ping_ok:
        bidirectional = test_wireless_ipv6_ping(console, adapter)
    tcp_ok = test_wireless_tcp(console, args.tcp_interval_ms) if client_ping else False
    return bidirectional and tcp_ok


def test_wireless_ipv6_ping(console, adapter):
    available = shell(console, "if test -x /bin/ping6; then echo /bin/ping6; fi; "
                              "grep ' wlan0$' /proc/net/if_inet6 || true")
    board = re.search(rb"(?mi)^(fe80[0-9a-f]{28}) +[a-f0-9 ]+ +wlan0\r?$", available)
    if b"\r\n/bin/ping6\r\n" not in available or not board:
        return False
    host = subprocess.run(("powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                           adapter + "$Address = Get-NetIPAddress -InterfaceIndex $IfIndex -AddressFamily IPv6 | "
                                     "Where-Object IPAddress -like 'fe80:*' | Select-Object "
                                     "-First 1 -ExpandProperty IPAddress; if ($Address) { "
                                     "'{0}%{1}' -f ($Address -split '%')[0],$IfIndex }"),
                          capture_output=True, timeout=10, check=True)
    addr = re.search(rb"(?mi)^(fe80:[a-f0-9:]+)%(\d+)\r?$", host.stdout)
    if not addr:
        return False
    client = str(ipaddress.IPv6Address(addr[1].decode()))
    server = str(ipaddress.IPv6Address(int(board[1], 16))) + "%" + addr[2].decode()
    probe = shell(console, f"printf . >&9; ping6 -I wlan0 -s 32 -c 4 -W 2 {client} || true", timeout=8)
    if not re.search(rb"4 packets transmitted, 4 (?:packets )?received, 0% packet loss", probe):
        return False
    marker = "/tmp/wlan-ping6.done"
    shell(console, f"(ping6 -I wlan0 -s 32 -c 50 -i 1 -W 2 {client} "
                   f">/tmp/wlan-ping6.log 2>&1; echo $? >{marker}) </dev/null >/dev/null 2>&1 & true")
    result = keep_watchdog_alive(console, subprocess.run, ("ping", "-6", "-n", "50", "-w", "1000", server),
                                 capture_output=True, timeout=105)
    console.record(result.stdout + result.stderr)
    wait_for_board_job(console, marker, 12)
    board_result = shell(console, "cat /tmp/wlan-ping6.log")
    return (result.stdout.count(b"bytes=") == 50 or result.stdout.count(b"time=") == 50) and bool(
        re.search(rb"50 packets transmitted, 50 (?:packets )?received, 0% packet loss", board_result))


def test_wireless_tcp(console, interval_ms):
    filename = "/tmp/wlan-test.bin"
    log = "/tmp/wlan-test.done"
    shell(console, f"printf . >&9; dd if=/dev/urandom of={filename} bs=1M count={TCP_SIZE // (1024 * 1024)}")
    output = shell(console, f"wc -c <{filename}; sha256sum {filename}")
    expected = re.search(rb"(?m)^" + str(TCP_SIZE).encode() + rb"\r?\n([a-f0-9]{64})\s", output)
    if not expected:
        raise RuntimeError("Board TCP sample has the wrong byte count or no SHA-256")
    timeout = max(320, (TCP_SIZE // 1024 * interval_ms) // 1000 + 90)
    shell(console, f"printf . >&9; (timeout {timeout} bench-tcp {AP_ADDRESS} {TCP_PORT} {filename} {interval_ms} "
                   f">/tmp/wlan-tcp.log 2>&1; echo $? >{log}) "
                   "</dev/null >/dev/null 2>&1 & true")

    def download():
        count = 0
        digest = hashlib.sha256()
        try:
            with socket.create_connection((AP_ADDRESS, TCP_PORT), timeout=8,
                                          source_address=(CLIENT_ADDRESS, 0)) as connection:
                connection.settimeout(25)
                while chunk := connection.recv(65536):
                    count += len(chunk)
                    digest.update(chunk)
        except OSError as error:
            return count, digest.hexdigest(), error
        return count, digest.hexdigest(), None

    started = time.monotonic()
    count, checksum, error = keep_watchdog_alive(console, download)
    elapsed = time.monotonic() - started
    if error:
        console.note(f"Wireless TCP ended after {count} bytes: {error}")
        shell(console, "cat /tmp/wlan-tcp.log /tmp/wlan-test.done 2>/dev/null || true")
        return False
    done = wait_for_board_job(console, log, 5)
    if not re.search(rb"(?m)^0\r?$", done) or count != TCP_SIZE or checksum.encode() != expected[1]:
        console.note("Board TCP byte count, exit status, or SHA-256 differs")
        return False
    console.note(f"Wireless TCP board to host: {TCP_SIZE} bytes, SHA-256 {checksum}, {elapsed:.2f}s")
    return True


def wait_for_board_job(console, marker, timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        status = shell(console, f"printf . >&9; test ! -f {marker} || cat {marker}")
        if re.search(rb"(?m)^\d+\r?$", status):
            return status
        time.sleep(1)
    console.note(f"Board job did not finish before the deadline: {marker}")
    return b""


def gigabit_link(console, iface):
    port = f"/sys/class/net/{iface}"
    link = shell(console, f"cat {port}/carrier; "
                          f"cat {port}/speed {port}/duplex 2>/dev/null || true")
    return re.search(rb"(?m)^1\r?\n1000\r?\nfull\r?$", link) is not None


def test_stage5_regression(console, boot, phy_probe, args):
    host_ip, board_ip = str(args.host_ip), str(args.board_ip)
    shell(console, "printf . >&9")
    boot_checks(console, boot, full_memory=True)
    stage5.verify_nand(console, args.enva_sha256)
    flags = shell(console, "printf . >&9; for i in 0 1 2 3 4 5 6 7 8 9 10; do "
                           "cat /sys/class/mtd/mtd$i/flags || break; done")
    values = re.findall(rb"(?m)^0x([0-9a-f]+)\r?$", flags)
    if len(values) != 11 or any(int(value, 16) & 0x400 for value in values):
        raise RuntimeError("Expected 11 runtime SPI-NAND partitions with MTD_WRITEABLE clear")
    console.note("All 11 SPI-NAND partitions retain their read-only runtime flags")
    stage5.test_leds(console)
    keys = shell(console, "cat /proc/bus/input/devices; cat /sys/kernel/debug/gpio")
    device = next((block for block in re.split(rb"\r?\n\r?\n", keys)
                   if b'N: Name="gpio-keys"' in block), b"")
    capability = re.search(rb"(?m)^B: KEY=([a-f0-9 ]+)\r?$", device)
    if not capability:
        raise RuntimeError("gpio-keys evdev capabilities are absent")
    words = capability.group(1).split()[::-1]
    if not all(len(words) > code // 32 and int(words[code // 32], 16) & (1 << (code % 32))
               for code in (238, 408, 529)):
        raise RuntimeError("The Stage 5 gpio-keys capabilities changed")

    shell(console, "printf . >&9; ip link set eth0 up; ip link set eth1 up; sleep 3")
    if not all(marker in phy_probe for marker in (b"PIE port 10, MDIO0 PHY 3", b"PIE port 11, MDIO0 PHY 4")):
        raise RuntimeError("Both original Stage 5 PHYs were not probed")
    active = []
    for iface in ("eth0", "eth1"):
        if gigabit_link(console, iface):
            active.append(iface)
        stage5.read_stats(console, iface)
    if not active:
        raise RuntimeError("No wired LAN port has a 1000/Full link")
    shell(console, ": >/tmp/wired-test-active; "
                   "(while test -e /tmp/wired-test-active; do printf . >&9; sleep 5; done) "
                   "</dev/null >/dev/null 2>&1 & true")
    tested = []
    try:
        for iface in active:
            if len(active) == 1:
                stage5.test_lan(console, iface, host_ip, board_ip)
            else:
                other = "eth0" if iface == "eth1" else "eth1"
                shell(console, f"ifconfig {other} 0.0.0.0 down; "
                               f"ifconfig {iface} {board_ip} netmask 255.255.255.0 up")
                stage5.wait_link(console, iface)
                stage5.test_ping(console, iface, host_ip, board_ip)
                before = stage5.snapshot(console, iface, "before TCP")
                stage5.test_tcp(console, host_ip, board_ip)
                after = stage5.snapshot(console, iface, "after TCP")
                stage5.check_deltas(console, iface, before, after)
            tested.append(iface)
        if args.physical_regression and len(tested) == 1:
            first = tested[0]
            other = "eth0" if first == "eth1" else "eth1"
            console.note(f"Move the LAN cable from {first} to {other}. Waiting up to 300 seconds.")
            shell(console, f"ip link set {other} up")
            deadline = time.monotonic() + 300
            while time.monotonic() < deadline:
                if gigabit_link(console, other) and not gigabit_link(console, first):
                    stage5.test_lan(console, other, host_ip, board_ip)
                    tested.append(other)
                    break
                time.sleep(2)
    finally:
        shell(console, "rm -f /tmp/wired-test-active; printf . >&9")
    console.note("Wired traffic revalidated on " + ", ".join(tested))
    missing = []
    if args.physical_regression:
        events = stage5.read_keys(console)
        for code in (529, 408):
            if [value for key, value in events if key == code][:2] != [1, 0]:
                missing.append(f"EV_KEY {code} press/release")
        if len(tested) != 2:
            missing.append("wired traffic on " + ("eth0" if tested == ["eth1"] else "eth1"))
    stage5.check_dmesg(console)
    if missing:
        raise RuntimeError("Physical regression still needs " + ", ".join(missing))


def he_information_elements(blob):
    found = set()
    offset = 0
    while offset + 2 <= len(blob):
        element, size = blob[offset:offset + 2]
        offset += 2
        if offset + size > len(blob):
            break
        if element == 255 and size:
            found.add(blob[offset])
        offset += size
    return 35 in found, 36 in found


def request_windows_scan(console, bssid=None):
    interfaces = subprocess.run(("netsh", "wlan", "show", "interfaces"),
                                capture_output=True, timeout=5, check=True)
    ids = re.findall(rb"\bGUID\s*:\s*([\da-f-]{36})", interfaces.stdout, re.I)
    if not ids:
        return False
    wlanapi = ctypes.windll.wlanapi
    open_handle = wlanapi.WlanOpenHandle
    open_handle.argtypes = (wintypes.DWORD, ctypes.c_void_p,
                            ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.HANDLE))
    scan = wlanapi.WlanScan
    scan.argtypes = (wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
                     ctypes.c_void_p, ctypes.c_void_p)
    close_handle = wlanapi.WlanCloseHandle
    close_handle.argtypes = (wintypes.HANDLE, ctypes.c_void_p)
    get_bss = wlanapi.WlanGetNetworkBssList
    get_bss.argtypes = (wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_int,
                        wintypes.BOOL, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p))
    free_bss = wlanapi.WlanFreeMemory
    free_bss.argtypes = (ctypes.c_void_p,)
    free_bss.restype = None
    handle = wintypes.HANDLE()
    version = wintypes.DWORD()
    status = open_handle(2, None, ctypes.byref(version), ctypes.byref(handle))
    if status:
        console.note(f"WlanOpenHandle returned {status}")
        return False
    seen = False
    try:
        for interface_id in ids:
            guid = ctypes.create_string_buffer(uuid.UUID(interface_id.decode()).bytes_le, 16)
            if bssid is None:
                status = scan(handle, ctypes.byref(guid), None, None, None)
                console.note(f"Windows WlanScan request status {status}")
                continue
            results = ctypes.c_void_p()
            status = get_bss(handle, ctypes.byref(guid), None, 3, False, None,
                             ctypes.byref(results))
            if status:
                console.note(f"Windows WlanGetNetworkBssList status {status}")
                continue
            try:
                size, count = (wintypes.ULONG * 2).from_address(results.value)
                entry_size = ctypes.sizeof(WlanBssEntry)
                if 8 + count * entry_size > size:
                    continue
                for i in range(count):
                    entry_offset = 8 + i * entry_size
                    entry = WlanBssEntry.from_address(results.value + entry_offset)
                    name = bytes(entry.ssid.name[:min(entry.ssid.length, 32)])
                    address = bytes(entry.bssid).hex(":")
                    if address == bssid or name == SSID.encode():
                        console.note(f"Windows BSS {address} {name!r} at {entry.frequency} kHz, "
                                     f"RSSI {entry.rssi} dBm, capability {entry.capabilities:#x}")
                        ie_start = entry_offset + entry.ie_offset
                        if entry.ie_offset >= entry_size and ie_start + entry.ie_size <= size:
                            blob = ctypes.string_at(results.value + ie_start, entry.ie_size)
                            capability, operation = he_information_elements(blob)
                            console.note(f"AX211 air capture HE capability={int(capability)} "
                                         f"operation={int(operation)}")
                        seen |= address == bssid and name == SSID.encode()
                if not seen:
                    console.note(f"Windows raw BSS list contains {count} entries without the AP")
            finally:
                free_bss(results)
    finally:
        close_handle(handle, None)
    return seen


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    add_connection_arguments(parser)
    parser.add_argument("--directory", type=Path, default=Path("build/stage6_wifi/artifacts"))
    parser.add_argument("--log", type=Path, default=Path("stage6-wifi.log"))
    parser.add_argument("--backup", type=Path, default=Path("backup"),
                        help="Directory with the board's SHA256SUMS.txt for --regression")
    parser.add_argument("--he", action="store_true", help="enable and require 802.11ax HE on the test AP")
    parser.add_argument("--skip-scan", action="store_true", help="start AP without a preceding station scan")
    parser.add_argument("--try-join", action="store_true", help="send a directed Windows probe if the AP is absent from the scan")
    parser.add_argument("--test-beacon", action="store_true", help="also submit captured beacons through the firmware management queue")
    parser.add_argument("--ofdm", action="store_true", help="request a legacy OFDM beacon rate of 6 Mbps")
    parser.add_argument("--ofdm-only", action="store_true", help="advertise only legacy OFDM rates in the AP")
    parser.add_argument("--dump-tx", action="store_true", help="snapshot the associated firmware TX table")
    parser.add_argument("--init-tx-schedule", action="store_true", help="register the firmware TXQ table for testing")
    parser.add_argument("--probe-reverse", action="store_true", help="test a TCP connection initiated by the board")
    parser.add_argument("--test-data", action="store_true", help="test IPv4 traffic after client authorization")
    parser.add_argument("--ping-50", action="store_true", help="test 50 IPv4 pings each way without a TCP transfer")
    parser.add_argument("--qualify", action="store_true", help="test 50 pings each way and a 10 MiB TCP transfer")
    parser.add_argument("--tcp-interval-ms", type=int, choices=range(1, 51), default=5, metavar="1-50")
    parser.add_argument("--regression", action="store_true", help="rerun Stage 5 checks after the AP test")
    parser.add_argument("--physical-regression", action="store_true", help="capture S1/S2 presses and verify both wired LAN ports")
    parser.add_argument("--security", choices=("open", "wpa2"), default="open")
    parser.add_argument("--channel", type=int, choices=range(1, 12), default=6)
    args = parser.parse_args()
    if args.host_ip == args.board_ip:
        parser.error("--host-ip and --board-ip must be distinct")
    if not hasattr(ctypes, "WinDLL"):
        parser.error("The WLAN bench requires Windows")
    if args.qualify or args.ping_50:
        args.test_data = True
    if args.physical_regression:
        args.regression = True
    if not {IMAGE, DTB, INITRD}.issubset(verify_manifest(args.directory, "SHA256SUMS")):
        parser.error("Artifact manifest must include the Stage 6 kernel, DTB and initramfs")
    if args.regression:
        manifest = args.backup / "SHA256SUMS.txt"
        expected = re.search(r"(?m)^([0-9a-f]{64})[ \t]+enva\.bin[ \t]*$",
                             manifest.read_text(encoding="ascii"))
        if not expected:
            parser.error(f"Missing enva.bin SHA-256 in {manifest}")
        args.enva_sha256 = expected.group(1)
    with ram_session(args.directory, args.log, args.serial_port, args.host_ip) as console:
        console.note("Stage 6 WLAN bring-up, RAM + TFTP")
        console.send(b"\x03", "prompt probe")
        console.wait_for(UBOOT, 3)
        boot = ram_boot(console, args)
        try:
            passed = guarded_bringup(console, args, boot)
        except TimeoutError as error:
            console.note(f"Lost the shell marker ({error}). Waiting for watchdog recovery.")
            console.wait_for(UBOOT, 100, stop_autoboot=True)
            return 1
        except (RuntimeError, OSError, subprocess.SubprocessError):
            try:
                shell(console, SNAPSHOT + " || dmesg", timeout=25)
                reboot(console)
            except TimeoutError:
                console.wait_for(UBOOT, 90, stop_autoboot=True)
            raise
        return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
