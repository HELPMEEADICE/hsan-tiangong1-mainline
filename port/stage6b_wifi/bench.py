"""Guarded HBMB Stage 6b RAM boot and bidirectional WLAN qualification."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import contextlib
import ctypes
from ctypes import wintypes
import hashlib
import os
from pathlib import Path
import re
import secrets
import socket
import struct
import subprocess
import sys
import time
import uuid

STAGE = Path(__file__).resolve().parent
ROOT = STAGE.parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from ram_boot import SHELL, UBOOT, add_connection_arguments, ram_session
from stage2 import reboot, shell, STATUS as SHELL_STATUS
from stage3 import verify_manifest
import stage5
import stage6_wifi as baseline

AP = baseline.AP_ADDRESS
CLIENT = baseline.CLIENT_ADDRESS
PORT = baseline.TCP_PORT
DATA = "/tmp/wlan-6b.bin"
DONE = "/tmp/wlan-6b.done"
TCP_LOG = "/tmp/wlan-6b-tcp.log"
FLOW = baseline.BRINGUP.rsplit("/", 1)[0] + "/tx_flow"
WLAN_INTF_OPCODE_REALTIME_QUALITY = 19
WLAN_INTF_OPCODE_RSSI = 0x10000102


def check_watchdog(console):
    watchdog = baseline.WATCHDOG
    shell(console, f'printf . >&9 && test "$(cat {watchdog}/state)" = active && '
                   f'test "$(cat {watchdog}/timeout)" = 42')


def test_ap(console, args):
    check_watchdog(console)
    if args.native_tx:
        shell(console, f"printf . >&9; echo native-tx >{baseline.BRINGUP}")
    if args.buttons:
        stage5.start_keys(console)
        console.note("Stage 6b capture of S1 and S2 is active")
    shell(console, "printf . >&9; hostapd -v 2>&1; test $? -eq 1")
    password = None if args.open else secrets.token_hex(12)
    template = "hostapd-5g.conf" if args.band == "5g" else "hostapd-he20.conf"
    config = (STAGE / template).read_text(encoding="ascii").splitlines()
    if args.band == "5g":
        reg = shell(console, "iw reg set CN && sleep 1 && iw reg get && iw phy phy0 info")
        if not re.search(rb"(?m)^country CN:", reg):
            raise RuntimeError("Signed CN regulatory domain did not become active")
        channel = re.search(rb"(?m)^.*5745(?:\.0)? MHz \[149\][^\r\n]*", reg)
        if not channel or any(flag in channel[0] for flag in (b"disabled", b"no IR", b"radar")):
            raise RuntimeError("Channel 149 is unavailable for an AP under the active regulatory domain")
        if args.width == 40:
            config += ["ht_capab=[HT40+]", "vht_oper_chwidth=0",
                       "vht_oper_centr_freq_seg0_idx=151",
                       "he_oper_chwidth=0", "he_oper_centr_freq_seg0_idx=151"]
        elif args.width == 80:
            config += ["ht_capab=[HT40+]", "vht_oper_chwidth=1",
                       "vht_oper_centr_freq_seg0_idx=155",
                       "he_oper_chwidth=1", "he_oper_centr_freq_seg0_idx=155"]
        else:
            config += ["vht_oper_chwidth=0", "vht_oper_centr_freq_seg0_idx=149",
                       "he_oper_chwidth=0", "he_oper_centr_freq_seg0_idx=149"]
    baseline.SSID = next(line.removeprefix("ssid=") for line in config if line.startswith("ssid="))
    if args.band == "5g" and args.width > 20:
        config[config.index(f"ssid={baseline.SSID}")] += f"-{args.width}"
        baseline.SSID += f"-{args.width}"
    if args.open:
        config = [line for line in config
                  if not line.startswith(("wpa=", "wpa_key_mgmt=", "rsn_pairwise="))]
        config[config.index(f"ssid={baseline.SSID}")] += "-open"
        baseline.SSID += "-open"
    settings = " ".join(f"'{line}'" for line in config)
    shell(console, f"printf '%s\\n' {settings} >/tmp/hostapd.conf")
    if password:
        shell(console, "stty -echo")
        command = (f"printf '%s\\n' wpa_passphrase={password} >>/tmp/hostapd.conf; "
                   "result=$?; stty echo; printf 'HBMB_%s:%d\\n' STAGE2_STATUS \"$result\"\r")
        console.send(command.encode(), "append ephemeral WPA2 passphrase")
        result = console.wait_for(SHELL_STATUS + SHELL, 5, stop_autoboot=True)
        if re.search(SHELL_STATUS, result).group(1) != b"0":
            raise RuntimeError("Could not install the WPA2 test credential")
    hostapd = "hostapd"
    if args.reference_hostapd:
        payload = args.reference_hostapd.read_bytes()
        digest = hashlib.sha256(payload).hexdigest()
        if digest != args.reference_sha256:
            raise RuntimeError("Stage 6 reference binary SHA-256 differs from the recorded build")
        hostapd = "/bin/hostapd"
        # The Stage 5 initramfs provides nc on the isolated wired link.
        shell(console, "printf . >&9; ip link set eth0 up; ip link set eth1 up; "
                       "for iface in eth0 eth1; do "
                       'if test "$(cat /sys/class/net/$iface/carrier 2>/dev/null)" = 1; then '
                       f"ip addr replace {args.board_ip}/24 dev $iface; break; fi; done")
        shell(console, f"(timeout 25 nc -l -p {PORT} </dev/null >{hostapd}; echo $? >{DONE}) "
                       "</dev/null >/dev/null 2>&1 & true")
        with socket.create_connection((str(args.board_ip), PORT), 6, (str(args.host_ip), 0)) as peer:
            peer.sendall(payload)
            peer.shutdown(socket.SHUT_WR)
            peer.recv(1)
        done = baseline.wait_for_board_job(console, DONE, 5)
        if not re.search(rb"(?m)^0\r?$", done):
            raise RuntimeError("Board did not receive the Stage 6 reference binary")
        output = shell(console, f"sha256sum {hostapd}")
        if not re.search(rb"(?m)^" + digest.encode() + rb"\s", output):
            raise RuntimeError("Stage 6 reference binary SHA-256 mismatch")
        shell(console, f"test -x {hostapd}")
        console.note("Starting the patched Stage 6 hostapd binary for this driver-only diagnostic")
    output = shell(console, f"printf . >&9; {hostapd} -dd /tmp/hostapd.conf </dev/null "
                            ">/tmp/hostapd.log 2>&1 & "
                            "for i in 1 2 3 4 5; do grep -q AP-ENABLED /tmp/hostapd.log && break; "
                            "sleep 1; done; cat /tmp/hostapd.log", timeout=12)
    if b"wlan0: AP-ENABLED" not in output:
        return False
    status = shell(console, "iw dev wlan0 info; hostapd_cli -p /tmp/hostapd status")
    if args.band == "5g" and not re.search(
            rb"channel 149 \(5745 MHz\), width: " + str(args.width).encode() + rb" MHz", status):
        raise RuntimeError("cfg80211 AP channel or width differs from the requested 5 GHz mode")
    match = re.search(rb"(?mi)^\s*addr ([0-9a-f:]{17})\s*$", status)
    if not match:
        raise RuntimeError("Board AP did not publish a BSSID")
    bssid = match[1].decode().lower()
    if args.native_tx:
        take_snapshot(console, "Native TX before AX211 association")
    shell(console, f"printf . >&9; echo dump-beacon >{baseline.BRINGUP} || true")
    shell(console, f"ip addr add {AP}/24 dev wlan0; "
                   f"printf '%s\\n' 'interface wlan0' 'start {CLIENT}' 'end {CLIENT}' "
                   "'max_leases 1' 'option subnet 255.255.255.0' 'option lease 600' "
                   "'lease_file /tmp/wlan.leases' 'pidfile /tmp/wlan-dhcp.pid' >/tmp/wlan-dhcp.conf; "
                   ": >/tmp/wlan.leases; udhcpd -f /tmp/wlan-dhcp.conf </dev/null >/tmp/wlan-dhcp.log 2>&1 & true")
    baseline.request_windows_scan(console)
    time.sleep(2)
    visible = baseline.request_windows_scan(console, bssid)
    if args.ap_only:
        return visible
    return baseline.associate_windows(console, bssid.encode(), args, directed=not visible,
                                      password=password)


@contextlib.contextmanager
def windows_sta_peer(host_ip):
    script = (STAGE / "sta-peer.ps1").read_text(encoding="utf-8")
    ssid = "Tiangong1-STA-" + secrets.token_hex(4)
    password = secrets.token_hex(12)
    with subprocess.Popen(("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script),
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          text=True, creationflags=subprocess.CREATE_NO_WINDOW) as peer:
        try:
            peer.stdin.write(f"{host_ip}\n{ssid}\n{password}\n")
            peer.stdin.flush()
            with ThreadPoolExecutor(max_workers=1) as pool:
                result = pool.submit(peer.stdout.readline)
                try:
                    status = result.result(timeout=25).strip()
                except TimeoutError:
                    peer.stdin.close()
                    raise
            if status != "Started":
                raise RuntimeError(f"AX211 lab hotspot could not start ({status})")
            yield ssid, password
        finally:
            if not peer.stdin.closed:
                peer.stdin.close()
            peer.wait(timeout=30)
            if peer.returncode:
                raise RuntimeError(f"AX211 lab hotspot configuration or cleanup failed ({peer.returncode})")


def test_sta_join(console, args):
    check_watchdog(console)
    with windows_sta_peer(args.host_ip) as (ssid, password):
        console.note(f"AX211 temporary 2.4 GHz lab hotspot {ssid} started")
        shell(console, "printf . >&9; dmesg -n 4; ip link set wlan0 down && "
                       "iw dev wlan0 set type managed && ip link set wlan0 up")
        shell(console, "iw reg set CN; wpa_supplicant -v; stty -echo")
        commands = ("umask 077; printf '%s\\n' 'ctrl_interface=/tmp/wpa_ctrl' "
                    f"'network={{' 'ssid=\"{ssid}\"' 'psk=\"{password}\"' 'key_mgmt=WPA-PSK' "
                    "'proto=RSN' 'pairwise=CCMP' 'group=CCMP' 'ieee80211w=0' "
                    "'scan_ssid=1' 'scan_freq=2412 2437 2462' '}' >/tmp/wpa.conf; "
                    "rc=$?; stty echo; printf 'HBMB_%s:%d\\n' STAGE2_STATUS \"$rc\"\r")
        console.send(commands.encode(), "install ephemeral STA WPA2 configuration")
        status = console.wait_for(SHELL_STATUS + SHELL, 5, stop_autoboot=True)
        if re.search(SHELL_STATUS, status).group(1) != b"0":
            raise RuntimeError("Could not install the station test credential")
        shell(console, "printf . >&9; wpa_supplicant -Dnl80211 -i wlan0 -c /tmp/wpa.conf "
                       "-dd </dev/null >/tmp/wpa.log 2>&1 & true")
        done = False
        for _ in range(15):
            status = shell(console, "printf . >&9; "
                                    "timeout -s KILL 2 wpa_cli -p /tmp/wpa_ctrl -i wlan0 status || true",
                           timeout=6)
            if b"wpa_state=COMPLETED" in status:
                done = True
                break
            time.sleep(1)
        outcome = shell(console, "printf . >&9; timeout -s KILL 2 iw dev wlan0 link; "
                                "grep -Ei 'CTRL-EVENT|Authentication|Associate|connect command|Connect result|"
                                "failed|error|try to connect|scan results' /tmp/wpa.log; "
                                f"timeout -s KILL 2 wpa_cli -p /tmp/wpa_ctrl -i wlan0 scan_results "
                                f"| grep -F '{ssid}' || true; "
                                "dmesg | grep 'WCPU STA' || true", timeout=12)
        disconnected = shell(console, "printf . >&9; "
                             "timeout -s KILL 2 wpa_cli -p /tmp/wpa_ctrl -i wlan0 disconnect; "
                             "timeout -s KILL 2 iw dev wlan0 link; "
                             "grep -F CTRL-EVENT-DISCONNECTED /tmp/wpa.log || true")
        shell(console, "printf . >&9; : >/tmp/wpa.conf; "
                       "timeout -s KILL 2 wpa_cli -p /tmp/wpa_ctrl -i wlan0 terminate")
        return done and b"Connected to" in outcome and b"Not connected." in disconnected


def board_job(console, timeout, command):
    shell(console, f"printf . >&9; : >{DONE}; (timeout {timeout} {command}; echo $? >{DONE}) "
                   f"</dev/null >/dev/null 2>{TCP_LOG} & true")


def take_snapshot(console, label):
    console.note(label)
    snapshot = shell(console, "printf . >&9; free -m; cat /proc/interrupts; "
                     "grep -E '^(skbuff_|TCP|tw_sock_TCP|kmalloc-)' /proc/slabinfo; "
                     f"ip -s link show dev wlan0; cat {FLOW} 2>/dev/null || true")
    shell(console, f"printf . >&9; echo dump-tx >{baseline.BRINGUP} || true; "
                   "iw dev wlan0 station dump; dmesg | grep -E 'TX MSDU|TX flow|Native TX|WCPU OAM file 0x(11[12]|15a)|WCPU exception|watchdog' || true")
    return snapshot


def native_counters(snapshot):
    ring = re.search(rb"(?m)^native active 1 pending (\d+) posted (\d+) reclaimed (\d+) irqs (\d+)",
                     snapshot)
    flow = re.search(rb"(?m)^queued (\d+) inflight (\d+) sent \d+ failed \d+ timeouts (\d+)",
                     snapshot)
    if not ring or not flow:
        raise RuntimeError("Native TX counters are missing")
    return tuple(int(value) for value in ring.groups() + flow.groups())


def hcc_counters(snapshot):
    flow = re.search(rb"(?m)^queued (\d+) inflight (\d+) sent (\d+) failed (\d+) timeouts (\d+)",
                     snapshot)
    hcc = re.search(rb"(?m)^hcc_posted (\d+) hcc_consumed (\d+) hcc_copied (\d+)", snapshot)
    native = re.search(rb"(?m)^native active (\d+) pending (\d+) posted \d+ reclaimed \d+ irqs (\d+)",
                       snapshot)
    if not flow or not hcc or not native:
        raise RuntimeError("WLAN TX flow counters are missing")
    return tuple(int(value) for value in flow.groups() + hcc.groups() + native.groups())



def connect_board(port=PORT):
    deadline = time.monotonic() + 12
    while time.monotonic() < deadline:
        try:
            return socket.create_connection((AP, port), timeout=2, source_address=(CLIENT, 0))
        except (ConnectionRefusedError, TimeoutError):
            time.sleep(0.25)
    raise TimeoutError(f"Could not connect to {AP}:{port} over AX211")


def transfer(direction, size, timeout, port=PORT):
    count = 0
    digest = hashlib.sha256()
    with connect_board(port) as peer:
        peer.settimeout(12)
        start = time.monotonic()
        deadline = start + timeout
        if direction == "host-to-board":
            while count < size:
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"Deadline after sending {count} bytes")
                chunk = os.urandom(min(size - count, 65536))
                peer.sendall(chunk)
                digest.update(chunk)
                count += len(chunk)
            peer.shutdown(socket.SHUT_WR)
            if peer.recv(1):
                raise RuntimeError("Board sent unexpected bytes during upload")
        else:
            while chunk := peer.recv(65536):
                count += len(chunk)
                digest.update(chunk)
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"Deadline after receiving {count} bytes")
                if count > size:
                    raise RuntimeError("Board sent more bytes than the requested test")
        return count, digest.hexdigest(), time.monotonic() - start


def pressure_test(console, stage5):
    size = 256 * 1024
    ports = tuple(range(40110, 40118))
    path = "/tmp/wlan-6b-pressure.bin"
    shell(console, f"printf . >&9; dd if=/dev/urandom of={path} bs=1024 count={size // 1024}")
    expected = stage5.board_digest(console, f"wc -c <{path}; sha256sum {path}")
    before = shell(console, f"cat {FLOW}")
    port_list = " ".join(str(port) for port in ports)
    shell(console, f"for port in {port_list}; do "
                   f"(timeout 85 nc -l -p $port <{path} >/dev/null 2>&1) & done; true")

    def receive_all():
        with ThreadPoolExecutor(max_workers=len(ports)) as pool:
            jobs = [pool.submit(transfer, "board-to-host", size, 85, port) for port in ports]
            return [job.result() for job in jobs]

    results = baseline.keep_watchdog_alive(console, receive_all)
    for count, digest, _ in results:
        if count != size or (count, digest) != expected:
            raise RuntimeError("Parallel TCP queue-pressure stream failed SHA-256 or length check")
    # Use one packet per job since the Stage 5 ping only accepts whole-second intervals.
    burst = "/tmp/wlan-6b-burst.log"
    count = 128
    jobs = " ".join(str(job) for job in range(count))
    shell(console, f"printf . >&9; : >{burst}; (for job in {jobs}; do "
                   f"ping -q -I {AP} -c 1 -W 1 -w 3 -s 1400 {CLIENT} >>{burst} 2>&1 & "
                   "done; wait); sleep 4; printf . >&9", timeout=15)
    shell(console, f"n=$(grep -c '1 packets transmitted' {burst}); echo burst_sent=$n; test $n -eq {count}")
    after = shell(console, f"printf . >&9; : >{path}; cat {FLOW}")
    counts = rb"stops (\d+) wakes (\d+)"
    initial = re.search(counts, before)
    final = re.search(counts, after)
    if not initial or not final:
        raise RuntimeError("Queue stop/wake counters unavailable")
    stopped, woken = (int(last) - int(first) for last, first in zip(final.groups(), initial.groups()))
    console.note(f"Queue pressure: {len(ports)} TCP streams of {size} bytes pass SHA-256, "
                 f"TX stop/wake delta {stopped}/{woken} after the bounded ICMP burst")
    return stopped > 0 and stopped == woken


def windows_link_quality(console, interface_guid):
    wlan = ctypes.windll.wlanapi
    wlan.WlanOpenHandle.argtypes = (wintypes.DWORD, ctypes.c_void_p,
                                   ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.HANDLE))
    wlan.WlanQueryInterface.argtypes = (wintypes.HANDLE, ctypes.c_void_p, ctypes.c_int,
                                       ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD),
                                       ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p)
    wlan.WlanFreeMemory.argtypes = (ctypes.c_void_p,)
    wlan.WlanCloseHandle.argtypes = (wintypes.HANDLE, ctypes.c_void_p)
    handle = wintypes.HANDLE()
    version = wintypes.DWORD()
    guid = ctypes.create_string_buffer(uuid.UUID(interface_guid).bytes_le, 16)
    result = wlan.WlanOpenHandle(2, None, ctypes.byref(version), ctypes.byref(handle))
    if result:
        console.note(f"AX211 WlanOpenHandle status {result}")
        return None

    try:
        for opcode in (WLAN_INTF_OPCODE_REALTIME_QUALITY, WLAN_INTF_OPCODE_RSSI):
            size = wintypes.DWORD()
            address = ctypes.c_void_p()
            result = wlan.WlanQueryInterface(handle, guid, opcode, None, ctypes.byref(size),
                                             ctypes.byref(address), None)
            if result:
                console.note(f"AX211 WlanQueryInterface opcode {opcode:#x} status {result}")
                continue
            try:
                data = ctypes.string_at(address, size.value)
                if opcode == WLAN_INTF_OPCODE_REALTIME_QUALITY and len(data) >= 40:
                    phy, _, rx, tx, mlo, links = struct.unpack_from("<6I", data)
                    if links == 1:
                        _, freq, width, rssi = struct.unpack_from("<B3xIIi", data, 24)
                        console.note(f"AX211 current link PHY {phy} bandwidth {width} center {freq} "
                                     f"RSSI {rssi} dBm RX {rx} TX {tx} MLO {mlo}")
                        return width
                if opcode == WLAN_INTF_OPCODE_RSSI and len(data) == 4:
                    rssi, = struct.unpack("<i", data)
                    if -110 <= rssi < 0:
                        console.note(f"AX211 current link RSSI {rssi} dBm")
                    else:
                        console.note(f"AX211 RSSI opcode returned unusable raw value {rssi}")
            finally:
                wlan.WlanFreeMemory(address)
    finally:
        wlan.WlanCloseHandle(handle, None)
    return None


def test_wireless_data(console, status, args):
    guid = re.search(rb"(?mi)^\s*GUID\s*:\s*([0-9a-f-]{36})\s*$", status)
    if not guid:
        raise RuntimeError("Windows WLAN adapter GUID is absent")
    adapter = ("$ErrorActionPreference = 'Stop'; "
               "$Adapter = Get-NetAdapter | Where-Object { "
               f"[guid]$_.InterfaceGuid -eq [guid]'{guid[1].decode()}' }}; "
               "$IfIndex = $Adapter.ifIndex; ")
    for _ in range(8):
        result = subprocess.run(("powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                                 adapter + "(Get-NetIPAddress -InterfaceIndex $IfIndex -AddressFamily IPv4 "
                                           "-ErrorAction SilentlyContinue).IPAddress"),
                                capture_output=True, timeout=12)
        if CLIENT.encode() in result.stdout.splitlines():
            break
        shell(console, "printf . >&9")
        time.sleep(1)
    else:
        shell(console, "cat /tmp/wlan-dhcp.log; ip neigh show dev wlan0")
        return False

    bssid = re.search(rb"(?mi)^\s*BSSID\s*:\s*([0-9a-f:]{17})\s*$", status)
    if bssid:
        baseline.request_windows_scan(console, bssid[1].decode().lower())
    band_width = windows_link_quality(console, guid[1].decode())
    if band_width in (20, 40, 80, 160) and band_width != args.width:
        console.note(f"AX211 link width {band_width} MHz differs from requested {args.width} MHz")
        return False
    baseline.capture_windows_icmp(console, adapter)
    baseline.probe_board_connection(console)
    baseline.capture_windows_icmp(console, adapter)
    before = take_snapshot(console, "WLAN before TCP")
    size = args.mib * 1024 * 1024
    pressure_passed = True
    if args.queue_stress:
        try:
            pressure_passed = pressure_test(console, stage5)
        except (OSError, RuntimeError) as error:
            console.note(f"Queue pressure failed: {error}")
            pressure_passed = False
    passed = True
    for direction in ("host-to-board", "board-to-host"):
        try:
            if direction == "host-to-board":
                board_job(console, args.timeout, f"nc -l -p {PORT} >{DATA}")
            else:
                shell(console, f"printf . >&9; dd if=/dev/urandom of={DATA} bs=1M count={args.mib}", timeout=22)
                board_job(console, args.timeout, f"nc -l -p {PORT} <{DATA}")
            count, checksum, elapsed = baseline.keep_watchdog_alive(
                console, transfer, direction, size, args.timeout)
            done = baseline.wait_for_board_job(console, DONE, 8)
            expected = stage5.board_digest(console, f"printf . >&9; wc -c <{DATA}; sha256sum {DATA}")
            if not re.search(rb"(?m)^0\r?$", done):
                raise RuntimeError(f"Board TCP job did not exit cleanly, host transferred {count} bytes")
            if count != size or (count, checksum) != expected:
                raise RuntimeError(f"Host count/digest {(count, checksum)} differs from board {expected}")
            console.note(f"{direction} {count} bytes SHA-256 {checksum} {elapsed:.3f} s "
                         f"{count * 8 / elapsed / 1e6:.3f} Mb/s")
        except (OSError, RuntimeError) as error:
            console.note(f"{direction} failed: {error}")
            shell(console, f"printf . >&9; cat {TCP_LOG} {DONE} 2>/dev/null || true")
            passed = False
            # Avoid running another listener while the failed job owns the port.
            break
    shell(console, f"printf . >&9; : >{DATA}")
    after = take_snapshot(console, "WLAN after TCP")
    if args.native_tx:
        _, posted_before, reclaimed_before, irqs_before, _, _, timeouts_before = native_counters(before)
        pending, posted, reclaimed, irqs, queued, inflight, timeouts = native_counters(after)
        native_passed = (posted > posted_before and reclaimed > reclaimed_before and irqs > irqs_before and
                         posted == reclaimed and not (pending or queued or inflight) and
                         timeouts == timeouts_before)
        console.note(f"Native TX posted +{posted - posted_before}, reclaimed +{reclaimed - reclaimed_before}, "
                     f"IRQ +{irqs - irqs_before}, TX timeouts +{timeouts - timeouts_before}, "
                     f"pending/queued/inflight {pending}/{queued}/{inflight}")
        passed &= native_passed
        if args.pause_native_tx:
            check_watchdog(console)
            shell(console, f"echo pause-native-tx >{baseline.BRINGUP} && sleep 1")
            take_snapshot(console, "Native TX after WCPU scheduling disable")
            shell(console, "printf . >&9; sleep 1")
            take_snapshot(console, "Native TX after another second without scheduling")
    else:
        _, _, sent_before, failed_before, timeouts_before, _, _, _, _, _, irqs_before = hcc_counters(before)
        queued, inflight, sent, failed, timeouts, posted, consumed, copied, active, pending, irqs = (
            hcc_counters(after))
        console.note(f"HCC TX sent +{sent - sent_before}, failed +{failed - failed_before}, "
                     f"timeouts +{timeouts - timeouts_before}, native IRQ +{irqs - irqs_before}, "
                     f"queued/inflight {queued}/{inflight}, posted/consumed/copied {posted}/{consumed}/{copied}")
        if args.mib >= 50:
            passed &= (sent > sent_before and timeouts == timeouts_before and irqs == irqs_before and
                       not (queued or inflight or active or pending) and posted == consumed == copied)
    baseline.capture_windows_icmp(console, adapter)
    return passed and pressure_passed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    add_connection_arguments(parser)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--log", type=Path, default=Path("stage6b-wifi.log"))
    parser.add_argument("--backup", type=Path, default=Path("backup"),
                        help="directory containing SHA256SUMS.txt for --regression")
    parser.add_argument("--reference-hostapd", type=Path,
                        help="locally built Stage 6 hostapd for driver-only diagnostics")
    parser.add_argument("--reference-sha256",
                        help="SHA-256 of the local Stage 6 reference binary")
    parser.add_argument("--band", choices=("2g", "5g"), default="2g")
    parser.add_argument("--width", type=int, choices=(20, 40, 80), default=20)
    parser.add_argument("--regression", action="store_true")
    parser.add_argument("--native-tx", action="store_true")
    parser.add_argument("--pause-native-tx", action="store_true",
                        help="compare native IRQ and BA production before and after disabling scheduling")
    parser.add_argument("--sta-mlme", action="store_true",
                        help="request station callbacks on older Stage 6b images")
    parser.add_argument("--sta-join", action="store_true",
                        help="test the device as a station against an isolated AX211 peer AP")
    parser.add_argument("--open", action="store_true", help="use a temporary unencrypted test AP")
    parser.add_argument("--queue-stress", action="store_true", help="verify stop/wake under parallel TCP bursts")
    physical = parser.add_mutually_exclusive_group()
    physical.add_argument("--buttons", action="store_true", help="capture physical S1/S2 events during regression")
    physical.add_argument("--physical-regression", action="store_true",
                          help="verify physical S1/S2 events and traffic on both LAN ports")
    parser.add_argument("--mib", type=int, choices=range(1, 65), default=50)
    parser.add_argument("--timeout", type=int, default=680, help="deadline in seconds per TCP direction")
    parser.add_argument("--ap-only", action="store_true", help="check AP initialization without an AX211 join")
    args = parser.parse_args()
    if args.host_ip == args.board_ip:
        parser.error("--host-ip and --board-ip must be distinct")
    if not hasattr(ctypes, "WinDLL"):
        parser.error("The WLAN bench requires Windows")
    if bool(args.reference_hostapd) != bool(args.reference_sha256):
        parser.error("--reference-hostapd and --reference-sha256 must be supplied together")
    if args.reference_sha256 and not re.fullmatch(r"[0-9a-f]{64}", args.reference_sha256):
        parser.error("--reference-sha256 must be a lowercase SHA-256 digest")
    args.regression |= args.buttons or args.physical_regression
    args.sta_mlme |= args.sta_join
    if not 15 <= args.timeout <= 1200:
        parser.error("--timeout must be between 15 and 1200 seconds")
    if args.native_tx and (args.sta_join or args.band != "2g"):
        parser.error("Qualify native TX in 2.4 GHz AP mode")
    if args.pause_native_tx and not args.native_tx:
        parser.error("--pause-native-tx requires --native-tx")
    if args.sta_join and args.band != "2g":
        parser.error("The AX211 lab hotspot uses 2.4 GHz")
    if args.band == "2g" and args.width != 20:
        parser.error("The 2.4 GHz qualification uses 20 MHz")
    args.skip_scan = True
    args.he = True
    args.dump_tx = False
    args.init_tx_schedule = False
    args.test_data = not args.ap_only and not args.sta_join
    baseline.IMAGE = "uImage-hbmb-stage6b-wifi"
    baseline.DTB = "hsan-tiangong1-hbmb-stage6b-wifi.dtb"
    baseline.INITRD = "uInitrd-hbmb-stage6b-wifi"
    required = {baseline.IMAGE, baseline.DTB, baseline.INITRD}
    if not required.issubset(verify_manifest(args.directory, "SHA256SUMS")):
        parser.error("Artifact manifest must include the Stage 6b kernel, DTB and initramfs")
    if args.regression:
        manifest = args.backup / "SHA256SUMS.txt"
        expected = re.search(r"(?m)^([0-9a-f]{64})[ \t]+enva\.bin[ \t]*$",
                             manifest.read_text(encoding="ascii"))
        if not expected:
            parser.error(f"Missing enva.bin SHA-256 in {manifest}")
        args.enva_sha256 = expected.group(1)
    baseline.SNAPSHOT = ("printf . >&9; dmesg | grep -E "
                         "'WCPU (HCC Ready|radio init response|firmware version|scan |AP VAP|AP Beacon|consumed AP start|accepted factory|exception)|"
                         "RPU RX rings|abort|SError|bus error' || true")
    baseline.test_wireless_data = test_wireless_data
    baseline.test_ap = test_sta_join if args.sta_join else test_ap
    guarded_command = baseline.guarded_command

    def guarded_wifi_command(console, operation):
        check_watchdog(console)
        if operation == "register" and args.sta_mlme:
            if not guarded_command(console, "sta-mlme"):
                return False
        return guarded_command(console, operation)

    baseline.guarded_command = guarded_wifi_command
    if args.buttons:
        board_regression = baseline.test_stage5_regression

        def physical_keys(console, boot, phy_probe, args):
            board_regression(console, boot, phy_probe, args)
            events = stage5.read_keys(console)
            for code in (529, 408):
                if [value for key, value in events if key == code][:2] != [1, 0]:
                    raise RuntimeError(f"Physical key {code} press/release was not captured")
            console.note("S1 and S2 each reported a complete press/release")

        baseline.test_stage5_regression = physical_keys
    with ram_session(args.directory, args.log, args.serial_port, args.host_ip) as console:
        console.note(f"Stage 6b RAM + TFTP from {args.directory.name}")
        console.send(b"\x03", "U-Boot prompt probe")
        console.wait_for(UBOOT, 3)
        boot = baseline.ram_boot(console, args)
        try:
            return 0 if baseline.guarded_bringup(console, args, boot) else 1
        except TimeoutError:
            console.note("Lost Linux prompt. Waiting for the watchdog.")
            console.wait_for(UBOOT, 100, stop_autoboot=True)
            return 1
        except (RuntimeError, OSError, subprocess.SubprocessError):
            try:
                shell(console, baseline.SNAPSHOT, timeout=18)
                reboot(console)
            except TimeoutError:
                console.wait_for(UBOOT, 100, stop_autoboot=True)
            raise


if __name__ == "__main__":
    sys.exit(main())
