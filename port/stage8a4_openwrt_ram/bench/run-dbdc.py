"""Qualify both HBMB APs, 5 GHz hardware offload, LuCI and VLAN 4080."""

from argparse import ArgumentParser
from contextlib import ExitStack, contextmanager, nullcontext, redirect_stdout
from getpass import getpass
from http.server import BaseHTTPRequestHandler, HTTPServer
from importlib.util import module_from_spec, spec_from_file_location
from io import StringIO
import json
from pathlib import Path
import re
from secrets import token_hex
import shlex
import socket
import subprocess
import sys
from threading import Thread
import time
from unittest.mock import patch
from uuid import UUID


sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[3]
OUT = ROOT / "analysis/stage8a4_openwrt_ram"
PREVIOUS = ROOT / "port/stage8a2_openwrt_ram/bench"
sys.path.insert(0, str(PREVIOUS))
from ram_session import BASELINE, ram_config_backup, session as sealed_session


CASES = (("up", 1), ("down", 1), ("up", 4), ("down", 4))
CHANNELS = {"full": ((36, 160),), "he160-5g": ((36, 160),), "he20": ((149, 80),),
            "ch6-bisect": ((149, 80),), "ch6-he160": ((36, 160),),
            "reload": ((36, 160),), "reload-he160": ((36, 160),), "luci": ((36, 160),)}
BASELINE_MBPS = {160: (299.167, 760.609, 282.309, 739.812)}
TIMED_INTEGRITY = """
import sys
from time import perf_counter_ns
namespace = {'__name__': 'integrity'}
exec(sys.argv.pop(1), namespace)
namespace['SIZE'] = int(sys.argv.pop(1))
namespace['BLOCK'] = min(namespace['BLOCK'], namespace['SIZE'])

def timed(transfer):
    def measure(connection):
        started = perf_counter_ns()
        result = transfer(connection)
        elapsed = (perf_counter_ns() - started) * 1e-9
        return {**result, 'seconds': elapsed, 'mbps': result['bytes'] * 8e-6 / elapsed if elapsed else None}
    return measure

for name in ('sender', 'receiver'):
    namespace[name] = timed(namespace[name])

def exchange(connection, wired):
    connection.settimeout(20)
    send = namespace['sender']
    receive = namespace['receiver']
    if wired:
        up = receive(connection)
        down = send(connection)
        sent, received = down, up
    else:
        up = send(connection)
        down = receive(connection)
        sent, received = up, down

    # Finish the fixed-length exchange with digests before either peer closes.
    connection.settimeout(90)
    receipt = bytes.fromhex(received['sha256'])
    connection.sendall(receipt)
    with connection.makefile('rb') as stream:
        peer_receipt = stream.read(len(receipt))
    if peer_receipt.hex() != sent['sha256']:
        raise RuntimeError('TCP peer receipt does not match the sent payload SHA-256')
    return {'wlan_to_wired': up, 'wired_to_wlan': down}

namespace['exchange'] = exchange
namespace['main']()
"""


def load(name, path):
    spec = spec_from_file_location(name, path)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def stages():
    dbdc = load("sealed_dbdc", PREVIOUS / "run-dbdc.py")
    luci = load("sealed_luci_vlan", PREVIOUS / "run-luci-vlan.py")
    legacy = load("sealed_wireless", BASELINE / "network/qualify.py")
    perf = legacy.load("stage8a4_perf", "port/stage6p_wifi_perf/qualify-perf.py")
    multi = legacy.load("stage8a4_multiflow", "port/stage6v_multiflow/qualify-multiflow.py")
    windows = legacy.load("stage8a4_windows", "port/stage6m_hw_offload/bringup/reconnect-ax211.py")
    return dbdc, luci, legacy, perf, multi, windows


def scan(dbdc, perf, report, guid, bssids, channel):
    tool = dbdc.load(ROOT / "port/stage6s_he160/scan-bssid.py")
    names = {device: bssid.decode() for device, bssid in bssids.items()}
    expected = {"wlan0": (5000 + channel * 5) * 1000, "wlan1": 2437000}
    with perf.ax211_link.LinkSampler(guid) as sampler:
        before = {device: sampler.cached_bss(bssid) for device, bssid in names.items()}
        output = StringIO()
        try:
            with redirect_stdout(output):
                tool.scan_bssid(sampler, names["wlan0"], 4, 4)
        finally:
            perf.routed.save(report, "AX211 completed active scan", output.getvalue().encode())
        after = {device: sampler.cached_bss(bssid) for device, bssid in names.items()}
    perf.routed.save(report, "Both BSSIDs before and after one active scan",
                     json.dumps({"before": before, "after": after}, indent=2).encode())
    require(all(row.get("bss_cache_status") == 0 and row.get("bss_cache_host_timestamp", 0) > 0 and
                row.get("bss_cache_frequency_khz") == expected[device] for device, row in after.items()),
            "AX211 did not report both BSSIDs on their configured frequencies after scanning")


def radio_checks(guard, report, save, tag, *, require_start_marker=True):
    status = guard("pidof hostapd && ls -l /var/run/hostapd/wlan0 /var/run/hostapd/wlan1 && "
                   "grep -H -E '^(interface|bss)=' /var/run/hostapd-phy[01].conf && "
                   f"logread | awk '/{tag}/{{seen=1}} seen && /{tag}|DFS-CAC-|AP-ENABLED|[Bb]eacon|EOPNOTSUPP|error -95/'")
    save(report, "Independent hostapd configuration and events", status)
    for index in (0, 1):
        require(f"hostapd-phy{index}.conf:interface=wlan{index}".encode() in status,
                "Missing independently configured hostapd interface")
    events = b"\n".join(line for line in status.splitlines()
                        if re.match(rb"^[A-Z][a-z]{2} [A-Z][a-z]{2} +\d+ \d\d:\d\d:\d\d ", line))
    if require_start_marker:
        require(tag.encode() in events, "Missing the start marker in the hostapd event log")
    require(not re.search(rb"(?i)failed to set beacon|operation not supported|(?:failed|error)\D+-95\b", events),
            "Hostapd logged a beacon or EOPNOTSUPP failure")
    return events


def verify_flowtable(guard, report, save):
    flow = guard("nft list flowtable inet fw4 ft")
    save(report, "Active fw4 hardware flowtable", flow)
    devices = re.search(rb"devices\s*=\s*\{([^}]+)\}", flow)
    require(devices is not None and set(re.findall(rb'"([^"\r\n]+)"', devices[1])) == {b"eth1", b"wlan0"}
            and b"flags offload" in flow, "fw4 hardware flowtable must bind only GEMAC2 and wlan0")


def luci_vlan(luci, guard, report, luci_password, wired_password):
    rpc = luci.call

    def require_bands(cookie, sid, obj, name, args=None):
        state = rpc(cookie, sid, obj, name, args)
        if (obj, name) == ("luci-rpc", "getWirelessDevices"):
            for radio, band, device in (("radio0", "5g", "wlan0"), ("radio1", "2g", "wlan1")):
                item = state.get(radio, {})
                require(item.get("up") is True and item.get("config", {}).get("band") == band and
                        any(row.get("ifname") == device for row in item.get("interfaces", [])),
                        f"LuCI did not report active {band} {radio}/{device}")
        return state

    with patch.object(luci, "call", require_bands):
        luci.luci(report, luci_password)
    live = guard("test \"$(cat /sys/class/net/eth1/carrier)\" = 1 && "
                 "test \"$(cat /sys/class/net/eth1/speed)\" = 1000 && "
                 "test \"$(cat /sys/class/net/eth1/duplex)\" = full && "
                 "ethtool eth1 && bridge vlan show && "
                 "grep -E '^(MemTotal|MemFree|MemAvailable):' /proc/meminfo")
    luci.record(report, "GEMAC2, VLAN baseline and available RAM", live.decode(errors="replace"))
    luci.vlan(guard, report, wired_password)


def he20_integrity(guard, legacy, perf, client, report, port, address, *,
                   size=16 * 1024 * 1024, device="wlan1"):
    script = (BASELINE / "network/tcp-integrity.py").read_text(encoding="utf-8")
    args = ("-u", "-c", TIMED_INTEGRITY, script, str(size))
    server = shlex.join(("/usr/bin/timeout", "-k", "2", "360", "/usr/bin/python", *args,
                         "server", legacy.WIRED, address, str(port)))
    with client.get_transport().open_session(timeout=5) as channel:
        channel.set_combine_stderr(True)
        channel.exec_command(server)
        perf.routed.forward.wait_peer(channel, report, b"STAGE8A_INTEGRITY_READY")
        command = (sys.executable, *args, "client", address, legacy.WIRED, str(port))
        deadline = time.monotonic() + 350
        with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as local:
            try:
                while True:
                    try:
                        output, error = local.communicate(timeout=min(20, max(0, deadline - time.monotonic())))
                        break
                    except subprocess.TimeoutExpired:
                        if time.monotonic() >= deadline:
                            raise
                        # Keep the serial transport active during the slow CH6 transfer.
                        guard("cat /proc/uptime")
            finally:
                if local.poll() is None:
                    local.kill()
                    local.communicate()
        if local.returncode:
            save = perf.routed.save
            save(report, "AX211 TCP transfer failure", output + error)
            save(report, f"{device} routing and connection counters", guard(
                f"ip -4 addr show dev {device}; ip neigh show dev {device}; "
                f"iw dev {device} station dump; "
                f"grep -F 'dport={port} ' /proc/net/nf_conntrack || true"))
            raise RuntimeError(f"{device} TCP transfer failed; see client and router diagnostics")
        remote = perf.routed.forward.wait_peer(channel, report, timeout=15)
        status = channel.recv_exit_status()
    ax211, wired = json.loads(output), json.loads(remote.splitlines()[-1])
    directions = {"wlan_to_wired", "wired_to_wlan"}
    ok = status == 0 and ax211.keys() == wired.keys() == directions and all(
        ax211[key]["bytes"] == wired[key]["bytes"] == size and
        ax211[key]["sha256"] == wired[key]["sha256"] for key in directions)
    result = {"ax211": ax211, "wired": wired, "pass": ok,
              "receiver_mbps": {"wlan_to_wired": wired["wlan_to_wired"]["mbps"],
                                "wired_to_wlan": ax211["wired_to_wlan"]["mbps"]}}
    label = "CH6 HE20" if device == "wlan1" else "CH36 HE160"
    legacy.save_json(perf.routed.save, report, f"{label} bidirectional TCP ({size} bytes each)", result)
    require(ok, f"TCP transfer or end-to-end SHA-256 failed on {device}")
    return result


def local_ch6(guard, save, report, address, gateway, port):
    marker = "stage8a4-" + token_hex(5)
    path = f"/tmp/{marker}"
    firewall = subprocess.run(
        ("powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
         f"$index = (Get-NetIPAddress -AddressFamily IPv4 -IPAddress '{address}').InterfaceIndex; "
         "Get-NetConnectionProfile -InterfaceIndex $index | Format-Table InterfaceIndex,NetworkCategory; "
         "Get-NetFirewallProfile | Format-Table Name,Enabled,DefaultInboundAction"),
        capture_output=True, timeout=12, check=True)
    save(report, "AX211 Windows firewall context for inbound ICMP and TCP", firewall.stdout)
    windows_ping = subprocess.run(
        ("ping", "-4", "-S", address, "-n", "3", "-w", "1000", gateway),
        capture_output=True, timeout=8)
    save(report, "AX211 to router-local CH6 ICMP", windows_ping.stdout + windows_ping.stderr)
    output = guard(f"ping -I wlan1 -c 3 -W 1 {address}; printf 'ROUTER_PING_RC=%s\\n' \"$?\"")
    save(report, "Router to AX211 CH6 ICMP", output)
    guard(f"mkdir {path} && printf '%s\\n' {marker} > {path}/probe")
    local_tcp = False
    try:
        guard(f"uhttpd -f -p {gateway}:{port} -h {path} > {path}/log 2>&1 </dev/null & "
              f"echo $! > {path}.pid; sleep 1; netstat -lnt | grep -F '{gateway}:{port} '")
        with socket.create_connection((gateway, port), timeout=4, source_address=(address, 0)) as con:
            con.sendall(b"GET /probe HTTP/1.0\r\nHost: router\r\n\r\n")
            with con.makefile("rb") as stream:
                response = stream.read(4096)
            save(report, "AX211 to router-local CH6 TCP HTTP", response)
            local_tcp = marker.encode() in response
    except OSError as error:
        save(report, "AX211 to router-local CH6 TCP failure", repr(error).encode())
    finally:
        guard(f"if test -r {path}.pid; then kill \"$(cat {path}.pid)\" 2>/dev/null || true; fi; "
              f"rm -f {path}.pid {path}/probe {path}/log; rmdir {path}")

    class TestHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            payload = marker.encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *_):
            pass

    with HTTPServer((address, port), TestHandler) as server:
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            response = guard(f"uclient-fetch -q -T 4 -O - http://{address}:{port}/probe; "
                             "printf '\\nROUTER_FETCH_RC=%s\\n' \"$?\"")
            save(report, "Router to AX211 CH6 TCP HTTP", response)
        finally:
            server.shutdown()
            worker.join()
    return {"ax211_ping": windows_ping.returncode == 0 and b"TTL=" in windows_ping.stdout,
            "router_ping": b"ROUTER_PING_RC=0" in output, "ax211_tcp": local_tcp,
            "router_tcp": b"ROUTER_FETCH_RC=0" in response and marker.encode() in response}


def ch6_bisect(guard, dbdc, legacy, perf, client, report, port):
    save = perf.routed.save
    local = local_ch6(guard, save, report, dbdc.ADDRESS_2G, dbdc.ROUTER_2G, port)
    results = {"router_local": local}
    for hw in (1, 0):
        guard(f"uci set firewall.@defaults[0].flow_offloading_hw={hw} && "
              "uci commit firewall && /etc/init.d/firewall reload")
        flow = guard("nft list flowtable inet fw4 ft")
        save(report, f"CH6 flowtable with hardware offload={hw}", flow)
        require((b"flags offload" in flow) == bool(hw), "CH6 flowtable A/B setting did not take effect")
        save(report, "IFC point 4 reason 37 counter before TCP",
             guard("devmem 0x16445894 32"))
        try:
            value = he20_integrity(guard, legacy, perf, client, report, port + 2 - hw,
                                   dbdc.ADDRESS_2G, size=4096)
        except RuntimeError as error:
            value = {"pass": False, "error": str(error)}
        results[f"routed_hw_{hw}"] = value
        save(report, f"CH6 driver counters with hardware offload={hw}", guard(
            "devmem 0x16445894 32; for f in rx_packets tx_packets rx_dropped tx_dropped rx_errors tx_errors; "
            "do printf '%s ' \"$f\"; cat /sys/class/net/wlan1/statistics/\"$f\"; done; iw dev wlan1 station dump; "
            "dmesg | grep -iE 'band.?0|vap[ =]3|CH6|PIE WOE RX' | tail -90 || true"))
    legacy.save_json(save, report, "CH6 local and offload A/B", results)
    return results


def ch6_snapshot(guard, save, report):
    save(report, "CH6 DHCP, factory trim and RX descriptors", guard(
        "logread | grep -iE 'wlan1|DHCP' | tail -35; "
        "dmesg | grep -iE 'Band.?0|vap[ =]3|CH6|PIE WOE RX' | tail -100 || true"))
    save(report, "WCPU factory records and XOE789 user 2 TID 0", guard(
        "for a in 0x2309f47c 0x2309f494 0x23062018 0x1750fd80 0x1750fd84 0x1750fd88 0x1750fd8c; "
        "do printf '%s ' \"$a\"; devmem \"$a\" 32; done"))


@contextmanager
def ch6_diagnostics(guard, trace, no_rx_ba):
    settings = []
    names = []
    if trace:
        names += ["band0_trace", "woe_rx_trace"]
    if no_rx_ba:
        names.append("band0_no_rx_ba")
    try:
        for name in names:
            output = guard(f"set -- /sys/module/*/parameters/{name}; "
                           "test $# -eq 1 && test -w \"$1\" || exit 1; "
                           "printf 'PARAM %s ' \"$1\"; cat \"$1\"")
            match = re.search(rb"(?m)^PARAM (/sys/module/[\w-]+/parameters/\w+) ([YN])\r?$", output)
            require(match is not None, f"Unable to locate candidate parameter {name}")
            path, previous = (item.decode() for item in match.groups())
            settings.append((path, previous))
            guard(f"echo Y > {path}")
        yield
    finally:
        for path, previous in reversed(settings):
            guard(f"echo {previous} > {path}")


@contextmanager
def wired_interface(perf, interface):
    if interface is None:
        yield
        return
    original = perf.routed.peer_command

    def edit(script):
        script, matches = re.subn(r"(?m)^iface=.*$", f"iface={shlex.quote(interface)}", script)
        require(matches == 1, "Could not select the direct GEMAC2 fixture interface")
        return script

    def peer_command(length):
        return perf.fixture.shell_peer_command(original(length), edit)

    with patch.object(perf.routed, "peer_command", peer_command):
        yield


def reload_aps(guard, secret, dbdc, legacy, perf, windows, report, adapter, guid, band5, band2):
    save = perf.routed.save
    results = []
    for index in range(1, 4):
        # A changed SSID on each radio forces a real netifd restart during wifi reload.
        updated = [(*band[:2], f"{band[2]}-r{index}", band[3]) for band in (band5, band2)]
        tag = f"s8a4-reload-{token_hex(4)}"
        before = guard("dmesg | tail -1")
        before = re.findall(rb"(?m)^\[\s*([0-9.]+)\]", before)
        require(bool(before), "Unable to timestamp the wifi reload")
        cutoff = before[-1].decode()
        guard(f"logger -t stage8a4 {tag}")
        dbdc.configure_aps(guard, secret, *updated)
        try:
            bssids = dbdc.current_aps(guard, save, report, *updated, f"wifi reload {index}", timeout=100)
        finally:
            status = guard(f"dmesg | awk -F '[][]' '$2 + 0 > {cutoff}'")
            events = guard(f"logread | awk '/{tag}/{{seen=1}} seen'")
            lines = [line for line in status.splitlines() if re.match(rb"^\[\s*[0-9.]+\]", line)]
            event_lines = [line for line in events.splitlines()
                           if re.match(rb"^[A-Z][a-z]{2} [A-Z][a-z]{2} +\d+ \d\d:\d\d:\d\d ", line)]
            evidence = b"\n".join(lines + event_lines)
            save(report, f"wifi reload {index} driver and hostapd events", evidence)
        require(any(tag.encode() in line for line in event_lines), f"wifi reload {index} lost its event marker")
        require(not re.search(rb"(?i)(?:-110\b|-95\b|timed out|failed to set beacon|"
                              rb"operation not supported)", evidence),
                f"wifi reload {index} logged a cal or AP failure")
        accepted = set(re.findall(rb"WCPU accepted factory WLAN trim 3515 on VAP ([23])\b", evidence))
        retained = b"WCPU retained factory WLAN trim 3515 on VAP 3 channel 6 width code 0" in evidence
        if retained:
            accepted.add(b"3")
        require(accepted == {b"2", b"3"}, f"wifi reload {index} lacks successful 3515 on both VAPs")
        cac = re.search(rb"DFS CAC listen completed: elapsed_ms=(\d+)", evidence)
        for device, band in zip(("wlan0", "wlan1"), updated):
            with ExitStack() as stack:
                if device == "wlan1":
                    dbdc.wlan2_routes(stack, perf, legacy)
                profile = stack.enter_context(legacy.windows_profile(adapter, band[2], band[3]))
                try:
                    sta = legacy.associate(guard, perf, windows.station_fields, report,
                                           adapter, guid, profile, band[2], bssids[device])
                    legacy.disconnect(guard, perf.routed, windows.station_fields, report,
                                      adapter, guid, sta)
                finally:
                    perf.routed.release_test_lease(report)
                    legacy.wlan_command("disconnect", f"interface={adapter}")
        results.append({"reload": index, "associated": ["wlan0", "wlan1"],
                        "trim_3515_vaps": [2, 3], "vap3_trim_retained": retained,
                        "he160_cac_ms": int(cac[1]) if cac else None})
    return (*updated, bssids, results)


@contextmanager
def he20_static_route(perf, report, guid, address, router, wired):
    """Temporarily assign the CH6 test address and route on the selected AX211."""
    prefix = f"{wired}/32"
    adapter = f"""
$ErrorActionPreference = 'Stop'
$nic = @(Get-NetAdapter | Where-Object {{ $_.InterfaceDescription -match 'AX211' -and
         [guid]$_.InterfaceGuid -eq [guid]'{guid}' }})
if ($nic.Count -ne 1) {{ throw 'The selected AX211 was not found' }}
$index = $nic[0].ifIndex
"""

    def powershell(label, script):
        result = subprocess.run(("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", adapter + script),
                                capture_output=True, timeout=15)
        perf.routed.save(report, label, result.stdout + result.stderr)
        require(result.returncode == 0, f"{label} failed")
        return result.stdout

    initial = powershell("AX211 static IPv4 preflight", f"""
if (@(Get-NetIPAddress -AddressFamily IPv4 -PolicyStore ActiveStore |
      Where-Object {{ $_.IPAddress -eq '{address}' -or
                     ($_.InterfaceIndex -eq $index -and $_.IPAddress -notlike '169.254.*') }}).Count) {{
    throw 'AX211 already has a non-link-local IPv4 address or the test address is in use'
}}
if (@(Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore |
      Where-Object {{ $_.DestinationPrefix -eq '{prefix}' }}).Count) {{
    throw 'The exact wired endpoint route is already in use'
}}
$dhcp = (Get-NetIPInterface -InterfaceIndex $index -AddressFamily IPv4 -PolicyStore ActiveStore).Dhcp
[Console]::WriteLine("HSAN_AX211_STATIC_ORIGINAL $index $dhcp")
""")
    match = re.search(rb"(?m)^HSAN_AX211_STATIC_ORIGINAL (\d+) (Enabled|Disabled)\r?$", initial)
    require(match is not None, "Cannot determine the original AX211 DHCP setting")
    index, dhcp = int(match[1]), match[2].decode()
    same_adapter = f"if ($index -ne {index}) {{ throw 'The AX211 interface index changed' }}\n"
    try:
        powershell("AX211 static IPv4 diagnostic setup", same_adapter + f"""
New-NetIPAddress -InterfaceIndex $index -IPAddress '{address}' -PrefixLength 24 `
    -PolicyStore ActiveStore | Out-Null
New-NetRoute -InterfaceIndex $index -DestinationPrefix '{prefix}' -NextHop '{router}' `
    -PolicyStore ActiveStore | Out-Null
""")
        deadline = time.monotonic() + 12
        while True:
            try:
                perf.routed.windows_routes(report, verify=True)
            except RuntimeError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.5)
            else:
                break
        yield
    finally:
        powershell("AX211 static IPv4 diagnostic cleanup", same_adapter + f"""
$removeRoute = {{ Get-NetRoute -AddressFamily IPv4 -InterfaceIndex $index -PolicyStore ActiveStore |
    Where-Object {{ $_.DestinationPrefix -eq '{prefix}' -and $_.NextHop -eq '{router}' }} }}
$removeAddress = {{ Get-NetIPAddress -AddressFamily IPv4 -InterfaceIndex $index -PolicyStore ActiveStore |
    Where-Object {{ $_.IPAddress -eq '{address}' -and $_.PrefixLength -eq 24 -and $_.PrefixOrigin -eq 'Manual' }} }}
try {{
    foreach ($route in @(& $removeRoute)) {{
        Remove-NetRoute -InputObject $route -Confirm:$false
    }}
}} finally {{
    try {{
        foreach ($ip in @(& $removeAddress)) {{
            Remove-NetIPAddress -InputObject $ip -Confirm:$false
        }}
    }} finally {{
        $settings = Get-NetIPInterface -InterfaceIndex $index -AddressFamily IPv4 -PolicyStore ActiveStore
        if ($settings.Dhcp -ne '{dhcp}') {{
            Set-NetIPInterface -InterfaceIndex $index -AddressFamily IPv4 -Dhcp {dhcp} -PolicyStore ActiveStore
        }}
    }}
}}
if (@(& $removeRoute).Count -or @(& $removeAddress).Count -or
    (Get-NetIPInterface -InterfaceIndex $index -AddressFamily IPv4 -PolicyStore ActiveStore).Dhcp -ne '{dhcp}') {{
    throw 'AX211 diagnostic state did not return to its original settings'
}}
[Console]::WriteLine('HSAN_AX211_STATIC_CLEANUP_OK')
""")


def qualify(guard, secret, directory, wired_password, luci_password, port, tools, *,
            mode, he20_static, baseline, trace, no_rx_ba, direct_luci, candidate=8):
    dbdc, luci, legacy, perf, multi, windows = tools
    save = perf.routed.save
    results = {
        "pass": False,
        "mode": mode,
        "fixture": "Both APs broadcast concurrently. One AX211 associates to each radio under test.",
        "measurements": {},
    }
    measurements = results["measurements"]
    channels = CHANNELS[mode]
    with ExitStack() as files:
        report = files.enter_context((directory / "wireless.log").open("xb"))
        if mode in ("full", "luci"):
            http = files.enter_context((directory / "luci-vlan.log").open("x", encoding="utf-8"))
        try:
            version, stage = (7, 3) if baseline else (candidate, 4)
            guard(f"grep -Fx 'openwrt-hsan-tiangong1-initramfs-{version}' /etc/hsan-stage8a{stage}-release && "
                  "test \"$(uci -q get wireless.radio0.phy)\" = phy0 && "
                  "test \"$(uci -q get wireless.radio1.phy)\" = phy1 && "
                  "test \"$(uci -q get wireless.default_radio1.network)\" = wlan2")
            legacy.init_radio(guard, save, report)
            perf.routed.windows_routes(report)
            fields = windows.station_fields(legacy.wlan_command("show", "interfaces"))
            adapter, guid = fields[b"name"].decode(), UUID(fields[b"guid"].decode())
            require(fields.get(b"state") == b"disconnected", "AX211 must be free for temporary test profiles")
            account = guard("cat /proc/sys/net/netfilter/nf_conntrack_acct")
            match = re.search(rb"(?m)^([01])\r?$", account)
            require(match is not None, "No valid nf_conntrack accounting setting")
            restore = ("wifi reload && /etc/init.d/firewall reload && "
                       f"sysctl -w net.netfilter.nf_conntrack_acct={int(match[1])}")
            run_id = token_hex(3)
            band2 = (6, 20, f"Tiangong1-{run_id}-2G", token_hex(12))
            with ram_config_backup(guard, "wireless", "firewall", reload_command=restore), \
                    perf.remote.connect(wired_password) as client, \
                    ch6_diagnostics(guard, trace, no_rx_ba):
                for index, (channel, width) in enumerate(channels):
                    band5 = (channel, width, f"Tiangong1-{run_id}-5G-{width}", token_hex(12))
                    tag = f"s8a4-{run_id}-he{width}"
                    cac_cmd = "dmesg | grep -F 'DFS CAC listen completed:' || true"
                    cac_pattern = rb"DFS CAC listen completed: elapsed_ms=(\d+) end_ns=(\d+)"
                    cac_before = {end for _, end in re.findall(cac_pattern, guard(cac_cmd))}
                    guard(f"logger -t stage8a4 {tag}")
                    dbdc.configure_aps(guard, secret, band5, band2 if index == 0 else None)
                    bssids = dbdc.current_aps(guard, save, report, band5, band2, "AP startup",
                                             timeout=100 if width == 160 else 35)
                    events = radio_checks(guard, report, save, tag)
                    reg = guard("iw reg get")
                    save(report, "Active regulatory domain", reg)
                    require(b"country CN: DFS-FCC" in reg, "Active regulatory domain differs from the test fixture")
                    if width == 160:
                        new_cac = [int(duration) for duration, end in re.findall(cac_pattern, guard(cac_cmd))
                                   if end not in cac_before]
                        require(len(new_cac) == 1 and new_cac[0] >= 60000 and
                                b"DFS-CAC-START" in events and b"DFS-CAC-COMPLETED success=1" in events,
                                "HE160 did not record a new successful CAC lasting at least 60 seconds")
                        measurements["he160_cac_ms"] = new_cac[0]
                    scan(dbdc, perf, report, guid, bssids, channel)
                    legacy.configure_firewall(guard, save, report)
                    verify_flowtable(guard, report, save)
                    if mode == "luci":
                        management = (direct_luci.session(luci, client, wired_password, http)
                                      if direct_luci else nullcontext())
                        with management:
                            luci_vlan(luci, guard, http, luci_password, wired_password)
                        dbdc.current_aps(guard, save, report, band5, band2, "After VLAN 4080 reload", timeout=25)
                        continue
                    if mode in ("he20", "full", "ch6-bisect", "ch6-he160"):
                        measurements["he20_addressing"] = "static IPv4 diagnostic" if he20_static else "DHCP"
                        with ExitStack() as stack:
                            dbdc.wlan2_routes(stack, perf, legacy)
                            stack.enter_context(perf.fixture.wired_path(client, wired_password, report))
                            profile = stack.enter_context(legacy.windows_profile(adapter, band2[2], band2[3]))
                            try:
                                with ExitStack() as address_setup:
                                    if he20_static:
                                        # The sealed association helper checks WPA authorization before its IPv4 hook.
                                        with patch.object(perf.routed, "windows_routes", lambda *_args, **_kw: None):
                                            sta = legacy.associate(guard, perf, windows.station_fields, report,
                                                                   adapter, guid, profile, band2[2], bssids["wlan1"])
                                        address_setup.enter_context(he20_static_route(
                                            perf, report, guid, dbdc.ADDRESS_2G, dbdc.ROUTER_2G, legacy.WIRED))
                                    else:
                                        sta = legacy.associate(guard, perf, windows.station_fields, report,
                                                               adapter, guid, profile, band2[2], bssids["wlan1"])
                                    if mode == "ch6-bisect":
                                        measurements["ch6_bisect"] = ch6_bisect(
                                            guard, dbdc, legacy, perf, client, report, port)
                                    else:
                                        with perf.ax211_link.LinkSampler(guid) as sampler:
                                            measurements["he20_association"] = sampler.sample()
                                        if mode in ("full", "ch6-he160"):
                                            save(report, "Active CH6 peer 64 XOE 777 primary link",
                                                 guard("devmem 0x1750d300 32"))
                                            with ch6_diagnostics(guard, True, False):
                                                comparison = ch6_bisect(
                                                    guard, dbdc, legacy, perf, client, report, port + 9)
                                            measurements["ch6_bisect"] = comparison
                                            legacy.configure_firewall(guard, save, report)
                                            verify_flowtable(guard, report, save)
                                            require(all(comparison[name]["pass"] for name in
                                                        ("routed_hw_0", "routed_hw_1")) and
                                                    all(comparison["router_local"][name] for name in
                                                        ("ax211_ping", "ax211_tcp", "router_tcp")),
                                                    "CH6 local or routed hardware-offload A/B failed")
                                        measurements["he20_integrity"] = he20_integrity(
                                            guard, legacy, perf, client, report, port + 9, dbdc.ADDRESS_2G)
                                legacy.disconnect(guard, perf.routed, windows.station_fields, report,
                                                  adapter, guid, sta)
                            finally:
                                if mode == "ch6-bisect":
                                    ch6_snapshot(guard, save, report)
                                perf.routed.release_test_lease(report)
                                legacy.wlan_command("disconnect", f"interface={adapter}")
                        dbdc.current_aps(guard, save, report, band5, band2, "After HE20 traffic")
                    if mode in ("he20", "ch6-bisect", "ch6-he160"):
                        radio_checks(guard, report, save, tag, require_start_marker=False)
                        continue
                    if mode in ("full", "reload", "reload-he160"):
                        band5, band2, bssids, measurements["reloads"] = reload_aps(
                            guard, secret, dbdc, legacy, perf, windows, report,
                            adapter, guid, band5, band2)
                        if mode == "reload":
                            continue
                    with perf.fixture.wired_path(client, wired_password, report), \
                            legacy.windows_profile(adapter, band5[2], band5[3]) as profile:
                        try:
                            sta = legacy.associate(guard, perf, windows.station_fields, report, adapter,
                                                   guid, profile, band5[2], bssids["wlan0"])
                            if width == 160:
                                with perf.ax211_link.LinkSampler(guid) as sampler:
                                    link = sampler.sample()
                                require(link.get("association_rx_rate") == link.get("association_tx_rate") ==
                                        2_402_000, "AX211 did not report bidirectional HE160 2402 Mb/s")
                                measurements["he160_association"] = link
                                measurements["he160_integrity"] = he20_integrity(
                                    guard, legacy, perf, client, report, port + 8, legacy.WLAN,
                                    size=100 * 1024 * 1024, device="wlan0")
                            for index, (direction, streams) in enumerate(CASES):
                                name = f"dbdc-he{width}-{direction}-p{streams}"
                                verify_flowtable(guard, report, save)
                                dbdc.current_aps(guard, save, report, band5, band2, f"Before {name}")
                                result = legacy.iperf_case(guard, perf, multi, client, report, directory, guid,
                                                           name, port + index + (width == 160) * 4,
                                                           direction, streams)
                                baseline = BASELINE_MBPS[width][index]
                                result["stage8a2_receiver_mbps"] = baseline
                                if "receiver_mbps" in result:
                                    result["change_from_stage8a2_percent"] = 100 * (result["receiver_mbps"] /
                                                                                  baseline - 1)
                                measurements[name] = result
                                dbdc.current_aps(guard, save, report, band5, band2, f"After {name}")
                            legacy.disconnect(guard, perf.routed, windows.station_fields, report,
                                              adapter, guid, sta)
                        finally:
                            perf.routed.release_test_lease(report)
                            legacy.wlan_command("disconnect", f"interface={adapter}")
                    radio_checks(guard, report, save, tag, require_start_marker=False)
                    if mode == "full":
                        management = (direct_luci.session(luci, client, wired_password, http)
                                      if direct_luci else nullcontext())
                        with management:
                            luci_vlan(luci, guard, http, luci_password, wired_password)
                        dbdc.current_aps(guard, save, report, band5, band2, "After VLAN 4080 reload", timeout=25)
            perf.routed.windows_routes(report)
            if mode in ("full", "he160-5g", "reload-he160"):
                require(all(measurements[f"dbdc-he{width}-{direction}-p{streams}"]["pass"]
                            for _, width in channels for direction, streams in CASES),
                        "A 5 GHz P1/P4 traffic, hardware offload, CPU or counter check failed")
            results["pass"] = mode != "ch6-bisect"
            if mode == "ch6-bisect":
                results["diagnostic_completed"] = True
        finally:
            legacy.save_json(save, report, "DBDC and offload measurements", results)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=int, default=1)
    parser.add_argument("--mode", choices=CHANNELS, default="full",
                        help="ch6-he160 runs CH6 offload A/B and 16 MiB TCP with HE160 active")
    parser.add_argument("--baseline", action="store_true", help="require the Stage 8a-3 image")
    parser.add_argument("--candidate", type=int, choices=(8, 9), default=8,
                        help="require the selected Stage 8a-4 image")
    parser.add_argument("--trace-band0", action="store_true", help="enable candidate Band 0 packet diagnostics")
    parser.add_argument("--no-rx-ba", action="store_true", help="decline Band 0 RX BA in candidate bisection")
    parser.add_argument("--he20-static", action="store_true",
                        help="diagnose HE20 data with temporary static IPv4 instead of a DHCP lease")
    parser.add_argument("--wired-password-stdin", action="store_true")
    parser.add_argument("--wired-interface", help="select the Linux test NIC independently of the SSH NIC")
    parser.add_argument("--ask-luci-password", action="store_true")
    args = parser.parse_args()
    if args.he20_static and args.mode not in ("he20", "ch6-bisect"):
        parser.error("--he20-static requires a CH6 mode")
    if args.baseline and (args.mode not in ("ch6-bisect", "he20") or args.candidate != 8):
        parser.error("--baseline is for CH6 comparison")
    if args.wired_interface and not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", args.wired_interface):
        parser.error("invalid wired interface name")
    if (args.trace_band0 or args.no_rx_ba) and (args.baseline or args.mode != "ch6-bisect"):
        parser.error("--trace-band0 and --no-rx-ba require candidate CH6 bisection")
    port = 5900 + (args.run - 1) * 12
    if args.run < 1 or port + 11 > 65535:
        parser.error("use a positive run number with valid TCP ports")
    stem = f"dbdc-run-{args.run}"
    directory = OUT / stem
    if directory.exists() or (OUT / f"{stem}-uart.log").exists():
        parser.error("choose a run number with no existing evidence")
    wired_password = (sys.stdin.readline().rstrip("\r\n") if args.wired_password_stdin else
                      getpass("Wired endpoint SSH password: "))
    luci_password = (getpass("LuCI root password: ")
                     if args.ask_luci_password and args.mode in ("full", "luci") else "")
    modules = stages()
    direct_luci = None
    if args.mode in ("full", "luci") and args.wired_interface == "enp5s0":
        direct_luci = load("stage8a4_direct_luci", Path(__file__).with_name("direct-luci.py"))
    directory.mkdir(parents=True)
    with wired_interface(modules[3], args.wired_interface), \
            patch.dict(sealed_session.__wrapped__.__globals__, {"OUT": OUT}), \
            sealed_session(stem) as (guard, secret):
        qualify(guard, secret, directory, wired_password, luci_password, port, modules,
                mode=args.mode, he20_static=args.he20_static, baseline=args.baseline,
                trace=args.trace_band0, no_rx_ba=args.no_rx_ba, direct_luci=direct_luci,
                candidate=args.candidate)


if __name__ == "__main__":
    main()
