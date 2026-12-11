"""Qualify both HBMB APs, 5 GHz hardware offload, LuCI and VLAN 4080."""

from argparse import ArgumentParser
from contextlib import ExitStack, contextmanager, redirect_stdout
from getpass import getpass
from importlib.util import module_from_spec, spec_from_file_location
from io import StringIO
import json
from pathlib import Path
import re
from secrets import token_hex
import shlex
import subprocess
import sys
import time
from unittest.mock import patch
from uuid import UUID


sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[3]
OUT = ROOT / "analysis/stage8a3_openwrt_ram"
PREVIOUS = ROOT / "port/stage8a2_openwrt_ram/bench"
sys.path.insert(0, str(PREVIOUS))
from ram_session import BASELINE, ram_config_backup, session as sealed_session


CASES = (("up", 1), ("down", 1), ("up", 4), ("down", 4))
CHANNELS = {"full": ((149, 80), (36, 160)), "he160-5g": ((36, 160),), "he20": ((149, 80),)}
BASELINE_MBPS = {80: (178.742, 570.016, 183.178, 523.846),
                 160: (299.167, 760.609, 282.309, 739.812)}
TIMED_INTEGRITY = """
import sys
from time import monotonic
namespace = {'__name__': 'integrity'}
exec(sys.argv.pop(1), namespace)
namespace['SIZE'] = 16 * 1024 * 1024

def timed(transfer):
    def measure(connection):
        started = monotonic()
        result = transfer(connection)
        elapsed = monotonic() - started
        return {**result, 'seconds': elapsed, 'mbps': result['bytes'] * 8e-6 / elapsed}
    return measure

for name in ('sender', 'receiver'):
    namespace[name] = timed(namespace[name])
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
    perf = legacy.load("stage8a3_perf", "port/stage6p_wifi_perf/qualify-perf.py")
    multi = legacy.load("stage8a3_multiflow", "port/stage6v_multiflow/qualify-multiflow.py")
    windows = legacy.load("stage8a3_windows", "port/stage6m_hw_offload/bringup/reconnect-ax211.py")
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


def he20_integrity(guard, legacy, perf, client, report, port, address):
    script = (BASELINE / "network/tcp-integrity.py").read_text(encoding="utf-8")
    args = ("-u", "-c", TIMED_INTEGRITY, script)
    server = shlex.join(("/usr/bin/timeout", "-k", "2", "360", "/usr/bin/python", *args,
                         "server", legacy.WIRED, address, str(port)))
    with client.get_transport().open_session(timeout=5) as channel:
        channel.set_combine_stderr(True)
        channel.exec_command(server)
        perf.routed.forward.wait_peer(channel, report, b"STAGE8A_INTEGRITY_READY")
        local = subprocess.run((sys.executable, *args, "client", address, legacy.WIRED, str(port)),
                               capture_output=True, timeout=350)
        if local.returncode:
            save = perf.routed.save
            save(report, "AX211 TCP transfer failure", local.stdout + local.stderr)
            save(report, "CH6 routing and connection counters", guard(
                f"ip -4 addr show dev wlan1; ip neigh show dev wlan1; "
                f"nft list chain inet fw4 forward_wlan2; "
                f"grep -F 'dport={port} ' /proc/net/nf_conntrack || true"))
            raise RuntimeError("CH6 TCP transfer failed; see client and router diagnostics")
        remote = perf.routed.forward.wait_peer(channel, report, timeout=15)
        status = channel.recv_exit_status()
    ax211, wired = json.loads(local.stdout), json.loads(remote.splitlines()[-1])
    directions = {"wlan_to_wired", "wired_to_wlan"}
    ok = status == 0 and ax211.keys() == wired.keys() == directions and all(
        ax211[key]["bytes"] == wired[key]["bytes"] == 16 * 1024 * 1024 and
        ax211[key]["sha256"] == wired[key]["sha256"] for key in directions)
    result = {"ax211": ax211, "wired": wired, "pass": ok,
              "receiver_mbps": {"wlan_to_wired": wired["wlan_to_wired"]["mbps"],
                                "wired_to_wlan": ax211["wired_to_wlan"]["mbps"]}}
    legacy.save_json(perf.routed.save, report, "CH6 HE20 bidirectional 16 MiB TCP", result)
    require(ok, "16 MiB TCP transfer or end-to-end SHA-256 failed on CH6")
    return result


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


def qualify(guard, secret, directory, wired_password, luci_password, port, tools, *, mode, he20_static):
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
        if mode == "full":
            http = files.enter_context((directory / "luci-vlan.log").open("x", encoding="utf-8"))
        try:
            guard("grep -Fx 'openwrt-hsan-tiangong1-initramfs-7' /etc/hsan-stage8a3-release && "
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
                    perf.remote.connect(wired_password) as client:
                for index, (channel, width) in enumerate(channels):
                    band5 = (channel, width, f"Tiangong1-{run_id}-5G-{width}", token_hex(12))
                    tag = f"s8a3-{run_id}-he{width}"
                    cac_cmd = "dmesg | grep -F 'DFS CAC listen completed:' || true"
                    cac_before = re.findall(rb"DFS CAC listen completed: elapsed_ms=(\d+)", guard(cac_cmd))
                    guard(f"logger -t stage8a3 {tag}")
                    dbdc.configure_aps(guard, secret, band5, band2 if index == 0 else None)
                    bssids = dbdc.current_aps(guard, save, report, band5, band2, "AP startup",
                                             timeout=100 if width == 160 else 35)
                    events = radio_checks(guard, report, save, tag)
                    reg = guard("iw reg get")
                    save(report, "Active regulatory domain", reg)
                    require(b"country CN: DFS-FCC" in reg, "Active regulatory domain differs from the test fixture")
                    if width == 160:
                        cac_after = re.findall(rb"DFS CAC listen completed: elapsed_ms=(\d+)", guard(cac_cmd))
                        require(len(cac_after) == len(cac_before) + 1 and int(cac_after[-1]) >= 60000 and
                                b"DFS-CAC-START" in events and b"DFS-CAC-COMPLETED success=1" in events,
                                "HE160 did not record a new successful CAC lasting at least 60 seconds")
                        measurements["he160_cac_ms"] = int(cac_after[-1])
                    scan(dbdc, perf, report, guid, bssids, channel)
                    legacy.configure_firewall(guard, save, report)
                    verify_flowtable(guard, report, save)
                    if mode == "full" and width == 80:
                        luci_vlan(luci, guard, http, luci_password, wired_password)
                        dbdc.current_aps(guard, save, report, band5, band2, "After VLAN 4080 reload", timeout=25)
                    if mode == "he20" or (mode == "full" and width == 160):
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
                                    measurements["he20_integrity"] = he20_integrity(
                                        guard, legacy, perf, client, report, port + 9, dbdc.ADDRESS_2G)
                                legacy.disconnect(guard, perf.routed, windows.station_fields, report,
                                                  adapter, guid, sta)
                            finally:
                                perf.routed.release_test_lease(report)
                                legacy.wlan_command("disconnect", f"interface={adapter}")
                        dbdc.current_aps(guard, save, report, band5, band2, "After HE20 traffic")
                    if mode == "he20":
                        radio_checks(guard, report, save, tag, require_start_marker=False)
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
                                measurements["he160_integrity"] = dbdc.integrity(
                                    legacy, perf, client, report, port + 8, address=legacy.WLAN, mib=100)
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
            perf.routed.windows_routes(report)
            if mode != "he20":
                require(all(measurements[f"dbdc-he{width}-{direction}-p{streams}"]["pass"]
                            for _, width in channels for direction, streams in CASES),
                        "A 5 GHz P1/P4 traffic, hardware offload, CPU or counter check failed")
            results["pass"] = True
        finally:
            legacy.save_json(save, report, "DBDC and offload measurements", results)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=int, default=1)
    parser.add_argument("--mode", choices=CHANNELS, default="full",
                        help="run the full qualification, HE160 traffic only, or HE20 traffic only")
    parser.add_argument("--he20-static", action="store_true",
                        help="diagnose HE20 data with temporary static IPv4 instead of a DHCP lease")
    parser.add_argument("--wired-password-stdin", action="store_true")
    parser.add_argument("--ask-luci-password", action="store_true")
    args = parser.parse_args()
    if args.he20_static and args.mode != "he20":
        parser.error("--he20-static requires --mode he20")
    port = 5900 + (args.run - 1) * 12
    if args.run < 1 or port + 9 > 65535:
        parser.error("use a positive run number with valid TCP ports")
    stem = f"dbdc-run-{args.run}"
    directory = OUT / stem
    if directory.exists() or (OUT / f"{stem}-uart.log").exists():
        parser.error("choose a run number with no existing evidence")
    wired_password = (sys.stdin.readline().rstrip("\r\n") if args.wired_password_stdin else
                      getpass("Wired endpoint SSH password: "))
    luci_password = getpass("LuCI root password: ") if args.ask_luci_password and args.mode == "full" else ""
    modules = stages()
    directory.mkdir(parents=True)
    with patch.dict(sealed_session.__wrapped__.__globals__, {"OUT": OUT}), \
            sealed_session(stem) as (guard, secret):
        qualify(guard, secret, directory, wired_password, luci_password, port, modules,
                mode=args.mode, he20_static=args.he20_static)


if __name__ == "__main__":
    main()
