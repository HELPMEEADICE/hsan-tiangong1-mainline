"""Trace CH6 startup and optional radio1 restart with CH149 still active."""

from argparse import ArgumentParser
from contextlib import ExitStack, contextmanager, nullcontext
from getpass import getpass
from pathlib import Path
import re
from runpy import run_path
from secrets import token_hex
import subprocess
import sys
import time
from unittest.mock import patch
from uuid import UUID


sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
STAGE = run_path(str(HERE / "run-dbdc.py"))
OUT = STAGE["OUT"]
TRACE = run_path(str(STAGE["PREVIOUS"] / "probe-dbdc.py"))
record = TRACE["record"]
CH6_MAC = "ae:8a:60:4b:25:e9"
CLEANUP_PROBES = ("hsan_pie_woe_station_remove", "hsan_woe_band0_quiet", "hsan_woe_sta_fw_deleted",
                  "tg1_del_sta", "tg1_stop_ap")


@contextmanager
def extra_probes(guard, instance, tag, *, cleanup, calibration):
    control = f"{TRACE['TRACEFS']}/kprobe_events"

    def remove(name, enable):
        guard(f"if [ -e {enable} ]; then echo 0 > {enable}; fi; "
              f"if grep -Fq 'stage8a3/{name} ' {control}; then "
              f"printf '%s\\n' '-:stage8a3/{name}' >> {control}; fi")

    with ExitStack() as stack:
        def add(symbol, probe_type, fields, event_filter=None):
            name = f"{tag}_{symbol}"
            event = f"{instance}/events/stage8a3/{name}"
            enable = f"{event}/enable"
            definition = f"{probe_type}:stage8a3/{name} {symbol} {fields}"
            stack.callback(remove, name, enable)
            guard(f"grep -w '{symbol}' /proc/kallsyms && "
                  f"printf '%s\\n' '{definition}' >> {control}")
            if event_filter:
                guard(f"printf '%s\\n' '{event_filter}' > {event}/filter")
            guard(f"echo 1 > {enable}")

        if cleanup:
            for symbol in CLEANUP_PROBES:
                add(symbol, "r", "errno=$retval:s32")
        if calibration:
            # ARM AAPCS passes the incoming frame pointer in r1 and length in r2.
            add("tg1_receive_frame", "p",
                "vap=+3(%r1):u8 id=+6(%r1):u16 wid=+20(%r1):u16 operation=+24(%r1):u16 "
                "fw_status=+28(%r1):x32 rx_length=%r2:u32",
                "id == 4 && wid == 257 && rx_length >= 32")
        yield


def snapshot(guard, report, title, instance, marker):
    record(report, f"{title} wireless and WOE return probes", guard(f"cat {instance}/trace"))
    record(report, f"{title} hostapd and netifd events", guard(
        f"logread | awk '/{marker}/{{seen=1}} seen && /{marker}|hostapd|netifd|dnsmasq/'"))
    record(report, f"{title} WOE and link diagnostics", guard(
        "iw dev; ip -4 addr show dev wlan1; ip -4 neigh show dev wlan1; "
        "ip -s link show dev wlan1; ip -s link show dev eth1; "
        "cat /sys/bus/platform/devices/20000000.wifi/tx_flow; "
        "ethtool -S eth1 | grep -Ei 'woe_rx|woe_tx|rx_packets|tx_packets'; "
        "dmesg | grep -Ei 'WOE|peer |VAP |beacon|WCPU.*trim' | tail -85", timeout=35))


def windows_neighbor(report, guid, gateway, label, command=""):
    script = f"""
$ErrorActionPreference = 'Stop'
$nic = @(Get-NetAdapter | Where-Object {{ $_.InterfaceDescription -match 'AX211' -and
         [guid]$_.InterfaceGuid -eq [guid]'{guid}' }})
if ($nic.Count -ne 1) {{ throw 'The selected AX211 was not found' }}
$index = $nic[0].ifIndex
$neighbor = {{ @(Get-NetNeighbor -AddressFamily IPv4 -InterfaceIndex $index -PolicyStore ActiveStore |
    Where-Object {{ $_.IPAddress -eq '{gateway}' }}) }}
{command}
$rows = @(& $neighbor)
if (!$rows.Count) {{ [Console]::WriteLine("HSAN_NEIGHBOR $index {gateway} Absent -") }}
foreach ($row in $rows) {{
    [Console]::WriteLine("HSAN_NEIGHBOR $index $($row.IPAddress) $($row.State) $($row.LinkLayerAddress)")
}}
"""
    result = subprocess.run(("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script),
                            capture_output=True, timeout=15)
    record(report, label, result.stdout + result.stderr)
    STAGE["require"](result.returncode == 0, f"{label} failed")
    return result.stdout


@contextmanager
def static_gateway_arp(guard, report, guid, gateway):
    guard(f"grep -Fxi '{CH6_MAC}' /sys/class/net/wlan1/address")
    mac = CH6_MAC.replace(":", "-")
    original = windows_neighbor(report, guid, gateway, "AX211 gateway ARP before override")
    if re.search(rb"(?mi)^HSAN_NEIGHBOR \d+ [^ ]+ Permanent " + mac.encode() + rb"\r?$", original):
        record(report, "AX211 gateway ARP mode", b"An identical permanent entry already existed")
        yield
        return
    STAGE["require"](re.search(rb"(?m)^HSAN_NEIGHBOR \d+ [^ ]+ Absent -\r?$", original) is not None,
                     "A gateway neighbor already exists and cannot be restored exactly after replacement")
    setup = f"""
if (@(& $neighbor).Count) {{ throw 'The original absent neighbor changed before setup' }}
New-NetNeighbor -AddressFamily IPv4 -InterfaceIndex $index -IPAddress '{gateway}' `
    -LinkLayerAddress '{mac}' -State Permanent -PolicyStore ActiveStore | Out-Null
"""
    cleanup = f"""
foreach ($entry in @(& $neighbor)) {{
    if ($entry.State -eq 'Permanent' -and $entry.LinkLayerAddress -eq '{mac}') {{
        Remove-NetNeighbor -AddressFamily IPv4 -InterfaceIndex $index -IPAddress '{gateway}' `
            -LinkLayerAddress '{mac}' -State Permanent -PolicyStore ActiveStore -Confirm:$false
    }}
}}
"""
    installed = windows_neighbor(report, guid, gateway, "AX211 gateway ARP override installed", setup)
    try:
        STAGE["require"](re.search(rb"(?mi)^HSAN_NEIGHBOR \d+ [^ ]+ Permanent " + mac.encode() + rb"\r?$",
                                  installed) is not None, "Windows did not install the exact fixture ARP mapping")
        yield
    finally:
        after = windows_neighbor(report, guid, gateway, "AX211 gateway ARP override cleanup", cleanup)
        STAGE["require"](re.search(rb"(?m)^HSAN_NEIGHBOR \d+ [^ ]+ Absent -\r?$", after) is not None,
                         "AX211 gateway neighbor did not return to its original absent state")


def exercise(guard, report, tools, band2, bssid, password, addressing, arp_override, port, diagnostics):
    dbdc, _, legacy, perf, _, windows = tools
    fields = windows.station_fields(legacy.wlan_command("show", "interfaces"))
    adapter, guid = fields[b"name"].decode(), UUID(fields[b"guid"].decode())
    STAGE["require"](fields.get(b"state") == b"disconnected", "AX211 must be free for the test profile")
    with ExitStack() as stack:
        dbdc.wlan2_routes(stack, perf, legacy)
        perf.routed.windows_routes(report)
        client = stack.enter_context(perf.remote.connect(password))
        stack.enter_context(perf.fixture.wired_path(client, password, report))
        profile = stack.enter_context(legacy.windows_profile(adapter, band2[2], band2[3]))
        record(report, "CH6 IPv4 test mode", addressing.encode())
        try:
            with ExitStack() as address_setup:
                if addressing == "static":
                    with patch.object(perf.routed, "windows_routes", lambda *_args, **_kw: None):
                        station = legacy.associate(guard, perf, windows.station_fields, report,
                                                   adapter, guid, profile, band2[2], bssid)
                    address_setup.enter_context(STAGE["he20_static_route"](
                        perf, report, guid, dbdc.ADDRESS_2G, dbdc.ROUTER_2G, legacy.WIRED))
                else:
                    station = legacy.associate(guard, perf, windows.station_fields, report,
                                               adapter, guid, profile, band2[2], bssid)
                windows_neighbor(report, guid, dbdc.ROUTER_2G, "After WPA and IPv4 setup")
                with (static_gateway_arp(guard, report, guid, dbdc.ROUTER_2G) if arp_override else nullcontext()):
                    counters = perf.static.ax211.query_stats(guid)
                    try:
                        test = subprocess.run(("ping.exe", "-4", "-S", dbdc.ADDRESS_2G, "-n", "2", "-w", "1000",
                                               dbdc.ROUTER_2G), capture_output=True, timeout=8)
                        record(report, "AX211 probe to CH6 gateway", test.stdout + test.stderr)
                        windows_neighbor(report, guid, dbdc.ROUTER_2G, "After CH6 gateway ping")
                        diagnostics("Authorized CH6 before TCP")
                        STAGE["he20_integrity"](guard, legacy, perf, client, report, port, dbdc.ADDRESS_2G)
                    finally:
                        delta = perf.static.ax211_delta(counters, perf.static.ax211.query_stats(guid))
                        record(report, "AX211 CCMP and RX counters across CH6 traffic", str(delta).encode())
                        windows_neighbor(report, guid, dbdc.ROUTER_2G, "CH6 gateway ARP after TCP, before cleanup")
                        diagnostics("CH6 immediately after TCP")
            legacy.disconnect(guard, perf.routed, windows.station_fields, report, adapter, guid, station)
        finally:
            try:
                perf.routed.release_test_lease(report)
            finally:
                record(report, "AX211 disconnect", legacy.wlan_command("disconnect", f"interface={adapter}"))


def restart_radio(guard, report, dbdc, band5, band2, instance, marker):
    starts = re.compile(rb"(?m)\b" + re.escape(marker.encode()) + rb":[^\r\n]*\berrno=(-?\d+)\b")
    capture = guard(f"cat {instance}/trace")
    prior = len(starts.findall(capture))
    guard(f"logger -t stage8a3-probe {marker}-radio1-down && "
          "uci set wireless.radio1.disabled=1 && uci commit wireless && wifi reload")
    deadline = time.monotonic() + 15
    while True:
        ap = dbdc.check_ap(guard, "wlan1", band2)[1]
        if ap is None:
            break
        if time.monotonic() >= deadline:
            raise RuntimeError("radio1 remained active after UCI disable")
        time.sleep(0.5)
    STAGE["require"](dbdc.check_ap(guard, "wlan0", band5)[1] is not None,
                     "CH149 stopped while radio1 was disabled")
    guard(f"logger -t stage8a3-probe {marker}-radio1-up && "
          "uci set wireless.radio1.disabled=0 && uci commit wireless && wifi reload")
    dbdc.current_aps(guard, record, report, band5, band2, "After radio1 re-enable", timeout=30)
    after = guard(f"cat {instance}/trace")
    returns = starts.findall(after)
    restarted = returns[prior:]
    STAGE["require"](restarted and all(int(result) == 0 for result in restarted),
                     "radio1 did not record a successful new tg1_start_ap return")


def probe(guard, secret, report, args, password, port):
    dbdc = STAGE["load"]("stage8a2_probe_config", STAGE["PREVIOUS"] / "run-dbdc.py")
    version, stage = (7, 3) if args.baseline else (8, 4)
    guard(f"grep -Fx 'openwrt-hsan-tiangong1-initramfs-{version}' /etc/hsan-stage8a{stage}-release && "
          "test \"$(uci -q get wireless.radio0.phy)\" = phy0 && "
          "test \"$(uci -q get wireless.radio1.phy)\" = phy1")
    nonce = token_hex(4)
    tag = f"he20_{nonce}"
    band5 = (149, 80, f"Tiangong1-probe-{nonce}-5G", token_hex(12))
    band2 = (6, 20, f"Tiangong1-probe-{nonce}-2G", args.probe_passphrase or token_hex(12))
    failure = None
    with TRACE["ram_config_backup"](guard, "wireless", reload_command="wifi reload"), \
            TRACE["start_ap_trace"](guard, tag) as instance, \
            extra_probes(guard, instance, tag, cleanup=args.trace_cleanup,
                         calibration=args.trace_calibration):
        try:
            guard(f"logger -t stage8a3-probe {tag}-start")
            dbdc.configure_aps(guard, secret, band5, band2)
            bssids = dbdc.current_aps(guard, record, report, band5, band2, "Initial AP startup", timeout=30)
            snapshot(guard, report, "After initial AP startup", instance, tag)
            if args.traffic:
                tools = STAGE["stages"]()
                _, _, legacy, perf, _, windows = tools
                adapter = windows.station_fields(legacy.wlan_command("show", "interfaces"))
                STAGE["scan"](dbdc, perf, report, UUID(adapter[b"guid"].decode()), bssids, band5[0])

                def diagnostics(title):
                    snapshot(guard, report, title, instance, tag)

                try:
                    exercise(guard, report, tools, band2, bssids["wlan1"],
                             password, args.traffic, args.static_arp, port, diagnostics)
                except Exception as error:
                    failure = error
                    record(report, "CH6 traffic failure", str(error).encode())
                finally:
                    snapshot(guard, report, "After CH6 traffic and peer disconnect", instance, tag)
            if args.restart:
                restart_radio(guard, report, dbdc, band5, band2, instance, tag)
            if failure is not None:
                raise failure
        finally:
            snapshot(guard, report, "Final probe", instance, tag)
    record(report, "Result", b"PASS")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=int, default=1)
    parser.add_argument("--baseline", action="store_true", help="require the Stage 8a-3 image")
    parser.add_argument("--restart", action="store_true", help="disable and re-enable only radio1 after the initial start")
    parser.add_argument("--traffic", choices=("dhcp", "static"), help="run CH6 TCP integrity before any requested restart")
    parser.add_argument("--static-arp", action="store_true", help="pin only the CH6 gateway neighbor on the test AX211")
    parser.add_argument("--trace-cleanup", action="store_true", help="include AP stop, station and WOE teardown return probes")
    parser.add_argument("--trace-calibration", action="store_true", help="record WID 257 factory calibration replies")
    parser.add_argument("--wired-password-stdin", action="store_true")
    parser.add_argument("--probe-passphrase-stdin", action="store_true",
                        help="read an ephemeral CH6 passphrase for offline capture analysis")
    args = parser.parse_args()
    port = 6600 + args.run - 1
    if args.run < 1 or port > 65535:
        parser.error("use a positive run number with a valid TCP port")
    if (args.wired_password_stdin or args.static_arp or args.probe_passphrase_stdin) and not args.traffic:
        parser.error("password inputs and --static-arp require --traffic")
    stem = f"probe-he20-restart-run-{args.run}"
    log = OUT / f"{stem}.log"
    if log.exists() or (OUT / f"{stem}-uart.log").exists():
        parser.error("choose a run number with no existing evidence")
    password = None
    if args.traffic:
        password = (sys.stdin.readline().rstrip("\r\n") if args.wired_password_stdin else
                    getpass("Wired endpoint SSH password: "))
    args.probe_passphrase = None
    if args.probe_passphrase_stdin:
        args.probe_passphrase = (getpass("Ephemeral CH6 passphrase: ") if sys.stdin.isatty() else
                                 sys.stdin.readline().rstrip("\r\n"))
        if not re.fullmatch(r"[0-9a-f]{24}", args.probe_passphrase):
            parser.error("the ephemeral CH6 passphrase must be 24 lowercase hexadecimal digits")
    session = STAGE["sealed_session"]
    OUT.mkdir(parents=True, exist_ok=True)
    with log.open("xb") as report, patch.dict(session.__wrapped__.__globals__, {"OUT": OUT}), \
            session(stem) as (guard, secret):
        probe(guard, secret, report, args, password, port)


if __name__ == "__main__":
    main()
