"""Qualify simultaneous HBMB radios or explicitly run the 5 GHz regression alone."""

from argparse import ArgumentParser
from contextlib import ExitStack, redirect_stdout
from getpass import getpass
from io import StringIO
import json
import re
from secrets import token_hex
import shlex
import subprocess
import sys
import time
from unittest.mock import patch
from uuid import UUID

sys.dont_write_bytecode = True
from ram_session import BASELINE, OUT, ROOT, ram_config_backup, session


ADDRESS_2G = "192.168.78.2"
ROUTER_2G = "192.168.78.1"
CASES = (("up", 1), ("down", 1), ("up", 4), ("down", 4))
SEALED_HE160 = {("down", 1): 936.846, ("down", 4): 941.457,
                ("up", 1): 593.978, ("up", 4): 602.818}


def load(path):
    from importlib.util import module_from_spec, spec_from_file_location

    spec = spec_from_file_location(f"stage8a2_{path.stem}", path)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def configure_aps(guard, secret, band5, band2):
    sections = [("radio0", "5g", band5)]
    if band2:
        sections.append(("radio1", "2g", band2))
    settings = []
    for radio, band, (channel, width, ssid, key) in sections:
        config, bss = f"wireless.{radio}", f"wireless.default_{radio}"
        secret(f"uci set {bss}.key={key}")
        settings.extend((f"uci set {config}.country=CN", f"uci set {config}.band={band}",
                         f"uci set {config}.channel={channel}", f"uci set {config}.htmode=HE{width}",
                         f"uci set {config}.disabled=0", f"uci set {bss}.ssid={ssid}",
                         f"uci set {bss}.encryption=psk2+ccmp"))
    guard(" && ".join((*settings, "uci commit wireless", "wifi reload")))


def hostapd(device):
    return f"hostapd_cli -p /var/run/hostapd -i {device}"


def check_ap(guard, device, band):
    channel, width, ssid, _key = band
    command = f"iw dev {device} info 2>/dev/null; {hostapd(device)} status 2>/dev/null || true"
    output = guard(command)
    frequency = (2407 if device == "wlan1" else 5000) + 5 * channel
    center = {6: 2437, 149: 5775, 36: 5250}[channel]
    bssid = re.search(rb"(?m)^bssid\[0\]=([\da-f:]{17})\r?$", output)
    expected = (f"channel {channel} ({frequency} MHz), width: {width} MHz", f"center1: {center} MHz",
                "state=ENABLED", "ieee80211ax=1", f"ssid[0]={ssid}", "country_code=CN")
    ready = bssid is not None and all(marker.encode() in output for marker in expected)
    return output, bssid[1] if ready else None


def current_aps(guard, save, report, band5, band2, label, timeout=0):
    deadline = time.monotonic() + timeout
    while True:
        rows = {"wlan0": check_ap(guard, "wlan0", band5)}
        if band2:
            rows["wlan1"] = check_ap(guard, "wlan1", band2)
        if all(row[1] for row in rows.values()):
            for name, (output, _) in rows.items():
                save(report, f"{label} {name}", output)
            bssids = {name: row[1] for name, row in rows.items()}
            require(len(set(bssids.values())) == len(bssids), "Both radios used the same BSSID")
            return bssids
        if time.monotonic() >= deadline:
            for name, (output, _) in rows.items():
                save(report, f"AP unavailable {name}", output)
            save(report, "AP startup diagnostics", guard(
                "ubus call network.wireless status | sed -E 's/(\"key\"[[:space:]]*:[[:space:]]*)\"[^\"]*\"/"
                "\\1\"<redacted>\"/g'; logread | tail -80"))
            raise RuntimeError("The requested radios did not concurrently reach the configured AP state")
        time.sleep(1)


def scan(perf, save, report, guid, bssids, channel):
    scan_tool = load(ROOT / "port/stage6s_he160/scan-bssid.py")
    expected = {"wlan0": (5000 + channel * 5) * 1000, "wlan1": 2437000}
    with perf.ax211_link.LinkSampler(guid) as sampler:
        capture = StringIO()
        try:
            with redirect_stdout(capture):
                scan_tool.scan_bssid(sampler, bssids["wlan0"].decode(), 4, 4)
        finally:
            save(report, "AX211 scan result", capture.getvalue().encode())
        found = {name: sampler.cached_bss(bssid.decode()) for name, bssid in bssids.items()}
    save(report, "AX211 BSSID visibility after the same scan", json.dumps(found, indent=2).encode())
    require(all(row.get("bss_cache_status") == 0 and row.get("bss_cache_host_timestamp", 0) > 0 and
                row.get("bss_cache_frequency_khz") == expected[name] for name, row in found.items()),
            "AX211 did not observe both expected BSSIDs on the configured frequencies")


def wlan2_routes(stack, perf, legacy):
    stack.enter_context(patch.multiple(perf.routed, WLAN_PEER=ADDRESS_2G, WLAN_ROUTER=ROUTER_2G))
    stack.enter_context(patch.object(perf.tcp, "WLAN_ADDRESS", ADDRESS_2G))
    stack.enter_context(patch.object(legacy, "HOSTAPD", hostapd("wlan1")))


def integrity(legacy, perf, client, report, port, *, address, mib):
    if mib == 100:
        result = legacy.tcp_integrity(perf, client, report, port)
        require(result["pass"], "100 MiB bidirectional TCP SHA-256 failed")
        return result
    # Run the sealed integrity implementation with the same transfer size at both endpoints.
    script = (BASELINE / "network/tcp-integrity.py").read_text(encoding="utf-8")
    program = "namespace={'__name__': 'integrity'}\nexec(sys.argv.pop(1), namespace)\n" \
              "namespace['SIZE']=int(sys.argv.pop(1))*1024*1024\nnamespace['main']()\n"
    args = ("-u", "-c", "import sys\n" + program, script, str(mib))
    wired = legacy.WIRED
    command = shlex.join(("/usr/bin/timeout", "-k", "2", "65", "/usr/bin/python", *args,
                          "server", wired, address, str(port)))
    with client.get_transport().open_session(timeout=5) as channel:
        channel.set_combine_stderr(True)
        channel.exec_command(command)
        perf.routed.forward.wait_peer(channel, report, b"STAGE8A_INTEGRITY_READY")
        local = subprocess.run((sys.executable, *args, "client", address, wired, str(port)),
                               capture_output=True, timeout=50, check=True)
        output = perf.routed.forward.wait_peer(channel, report, timeout=15)
        status = channel.recv_exit_status()
    rx, tx = json.loads(local.stdout), json.loads(output.splitlines()[-1])
    result = {"ax211": rx, "wired": tx, "pass": status == 0 and rx == tx and len(rx) == 2 and
              all(row["bytes"] == mib * 1024 * 1024 for row in rx.values())}
    legacy.save_json(perf.routed.save, report, f"{mib} MiB TCP SHA-256 in each direction", result)
    require(result["pass"], f"{mib} MiB bidirectional TCP SHA-256 failed")
    return result


def retain_firewall(guard, save, report, *, with_luci):
    flow = guard("nft list flowtable inet fw4 ft")
    save(report, "Active fw4 hardware flowtable", flow)
    require(b"flags offload" in flow and b"eth1" in flow and b"wlan0" in flow,
            "fw4 hardware flowtable no longer includes GEMAC2 and wlan0")
    if with_luci:
        guard("pidof uhttpd >/dev/null && netstat -lntp | grep -E '192[.]168[.]6[.]253:80 .*uhttpd'")


def compare_paths(guard, legacy, perf, multi, client, report, directory, guid, port, band, bssid):
    test_settings = "test \"$(uci -q get 'network.@device[0].name')\" = br-lan && " \
                    "test \"$(uci -q get network.lan.device)\" = br-lan.1 && " \
                    "test \"$(uci -q get network.lan_vlan)\" = bridge-vlan"
    guard(test_settings)
    def measure(name, base):
        status, live_bssid = check_ap(guard, "wlan0", band)
        perf.routed.save(report, f"AP association context for {name}", status)
        require(live_bssid == bssid, "The HE160 AP changed during the path comparison")
        perf.routed.windows_routes(report, verify=True)
        with perf.ax211_link.LinkSampler(guid) as sampler:
            legacy.save_json(perf.routed.save, report, f"AX211 link for {name}", sampler.sample())
        return {direction: legacy.iperf_case(guard, perf, multi, client, report, directory, guid,
                                             f"he160-{direction}-{name}-p1", base + index, direction, 1)
                for index, direction in enumerate(("up", "down"))}

    results = {"br-lan.1": measure("bridge", port)}
    with ram_config_backup(guard, "network", reload_command="/etc/init.d/network reload"):
        guard("uci delete network.lan_vlan && uci delete 'network.@device[0]' && "
              "uci set network.lan.device=eth1 && uci commit network && /etc/init.d/network reload")
        guard("n=0; until ip -4 addr show dev eth1 | grep -qF 192.168.6.253/24 && "
              "ip -4 addr show dev eth1 | grep -qF 192.0.2.1/24; do "
              "test $n -lt 15 || exit 1; sleep 1; n=$((n+1)); done")
        perf.routed.windows_routes(report, verify=True)
        legacy.configure_firewall(guard, perf.routed.save, report)
        results["eth1"] = measure("direct", port + 2)
    guard(test_settings)
    guard("n=0; until ip -4 addr show dev br-lan.1 | grep -qF 192.168.6.253/24; do "
          "test $n -lt 15 || exit 1; sleep 1; n=$((n+1)); done")
    legacy.configure_firewall(guard, perf.routed.save, report)
    results["br-lan.1-restored"] = measure("restored", port + 4)
    return results


def qualify(guard, secret, directory, password, *, dual, port_base, path_ab, baseline_control):
    legacy = load(BASELINE / "network/qualify.py")
    perf = legacy.load("stage8a2_perf", "port/stage6p_wifi_perf/qualify-perf.py")
    multi = legacy.load("stage8a2_multiflow", "port/stage6v_multiflow/qualify-multiflow.py")
    windows = legacy.load("stage8a2_windows", "port/stage6m_hw_offload/bringup/reconnect-ax211.py")
    save, json_log = perf.routed.save, legacy.save_json
    directory.mkdir(parents=True)
    if baseline_control:
        scope = "Contemporaneous sealed Stage 8a HE160 control"
    elif path_ab:
        scope = "HE160 bridge VLAN A/B"
    else:
        scope = "DBDC and 5 GHz regression" if dual else "5 GHz regression alone"
    results = {"scope": scope,
               "dbdc_tested": dual, "pass": False, "measurements": {}}
    measurements = results["measurements"]
    with (directory / "qualification.log").open("xb") as report:
        try:
            if baseline_control:
                save(report, "Sealed Stage 8a wired interface", guard(
                    "test \"$(uci -q get network.wired.device)\" = eth1 && ip -4 address show dev eth1 && iw dev"))
            else:
                save(report, "Management VLAN and LuCI", guard(
                    "ip -4 address show dev br-lan.1 && iw dev && iw phy && pidof uhttpd && "
                    "netstat -lntp | grep -E '192[.]168[.]6[.]253:80 .*uhttpd'"))
            if dual:
                try:
                    guard("test \"$(uci -q get wireless.radio1)\" = wifi-device && "
                          "test \"$(uci -q get wireless.default_radio1)\" = wifi-iface && "
                          "test \"$(uci -q get wireless.default_radio1.network)\" = wlan2")
                except RuntimeError as error:
                    results["dbdc_tested"] = False
                    raise RuntimeError("DBDC blocked by the absence of a second supported UCI AP on wlan2") from error
            perf.routed.windows_routes(report)
            fields = windows.station_fields(legacy.wlan_command("show", "interfaces"))
            adapter, guid = fields[b"name"].decode(), UUID(fields[b"guid"].decode())
            require(fields.get(b"state") == b"disconnected", "AX211 must be free for the temporary test profiles")
            legacy.init_radio(guard, save, report)
            run_id = token_hex(3)
            band2 = (6, 20, f"Tiangong1-{run_id}-2G", token_hex(12)) if dual else None
            guard("test -r /proc/sys/net/netfilter/nf_conntrack_acct")
            account = int(re.search(rb"(?m)^([01])\r?$", guard(
                "cat /proc/sys/net/netfilter/nf_conntrack_acct"))[1])
            reload_services = ("wifi reload && /etc/init.d/firewall reload && "
                               f"sysctl -w net.netfilter.nf_conntrack_acct={account}")
            try:
                with ram_config_backup(guard, "wireless", "firewall", reload_command=reload_services), \
                        perf.remote.connect(password) as client:
                    channels = ((36, 160),) if path_ab or baseline_control else ((149, 80), (36, 160))
                    cases = CASES[:2] if baseline_control else CASES
                    for channel, width in channels:
                        band5 = (channel, width, f"Tiangong1-{run_id}-5G-{width}", token_hex(12))
                        cac = "dmesg | grep -F 'DFS CAC listen completed:' || true"
                        prior_cac = guard(cac).count(b"DFS CAC listen completed: elapsed_ms=")
                        configure_aps(guard, secret, band5, band2)
                        bssids = current_aps(guard, save, report, band5, band2, "AP startup",
                                             timeout=95 if width == 160 else 35)
                        regulatory = guard("iw reg get")
                        save(report, "Signed regulatory domain", regulatory)
                        require(b"country CN: DFS-FCC" in regulatory, "Active regulatory domain differs from Stage 8a")
                        if width == 160:
                            elapsed = re.findall(rb"DFS CAC listen completed: elapsed_ms=(\d+)", guard(cac))
                            events = guard("logread | grep -E 'DFS-CAC-|AP-ENABLED' | tail -30")
                            save(report, "HE160 DFS and AP notifications", events)
                            require(len(elapsed) > prior_cac and int(elapsed[-1]) >= 60_000 and
                                    b"DFS-CAC-START" in events and b"DFS-CAC-COMPLETED success=1" in events,
                                    "New HE160 CAC evidence is missing or shorter than 60 s")
                            measurements["he160_cac_ms"] = int(elapsed[-1])
                        if dual:
                            scan(perf, save, report, guid, bssids, channel)
                        if dual and width == 80:
                            with ExitStack() as stack:
                                wlan2_routes(stack, perf, legacy)
                                stack.enter_context(perf.fixture.wired_path(client, password, report))
                                profile = stack.enter_context(legacy.windows_profile(adapter, band2[2], band2[3]))
                                try:
                                    sta = legacy.associate(guard, perf, windows.station_fields, report, adapter,
                                                           guid, profile, band2[2], bssids["wlan1"])
                                    measurements["he20_integrity"] = integrity(
                                        legacy, perf, client, report, port_base + 9, address=ADDRESS_2G, mib=16)
                                    legacy.disconnect(guard, perf.routed, windows.station_fields, report,
                                                      adapter, guid, sta)
                                finally:
                                    perf.routed.release_test_lease(report)
                                    legacy.wlan_command("disconnect", f"interface={adapter}")
                            current_aps(guard, save, report, band5, band2, "After AX211 HE20 traffic")
                        with perf.fixture.wired_path(client, password, report), \
                                legacy.windows_profile(adapter, band5[2], band5[3]) as profile:
                            try:
                                legacy.associate(guard, perf, windows.station_fields, report, adapter, guid,
                                                 profile, band5[2], bssids["wlan0"])
                                if width == 160:
                                    with perf.ax211_link.LinkSampler(guid) as sampler:
                                        link = sampler.sample()
                                    require(link.get("association_rx_rate") == link.get("association_tx_rate") ==
                                            2_402_000, "AX211 did not report symmetric HE160 2402 Mb/s PHY rates")
                                    measurements["he160_association"] = link
                                legacy.configure_firewall(guard, save, report)
                                if path_ab:
                                    measurements["path_ab"] = compare_paths(
                                        guard, legacy, perf, multi, client, report, directory, guid, port_base,
                                        band5, bssids["wlan0"])
                                    continue
                                for index, (direction, streams) in enumerate(cases):
                                    name = f"he{width}-{direction}-p{streams}"
                                    retain_firewall(guard, save, report, with_luci=not baseline_control)
                                    current_aps(guard, save, report, band5, band2, f"Before {name}")
                                    result = legacy.iperf_case(guard, perf, multi, client, report, directory, guid,
                                                               name, port_base + index + (width == 160) * 4,
                                                               direction, streams)
                                    measurements[name] = result
                                    if width == 160 and not baseline_control:
                                        baseline = SEALED_HE160[direction, streams]
                                        minimum = 900 if direction == "down" else 0.9 * baseline
                                        result["sealed_stage8a_mbps"] = baseline
                                        result["stage8a2_minimum_mbps"] = minimum
                                        result["pass"] &= result.get("receiver_mbps", 0) >= minimum
                                    current_aps(guard, save, report, band5, band2, f"After {name}")
                                if width == 160 and not baseline_control:
                                    measurements["he160_integrity"] = integrity(
                                        legacy, perf, client, report, port_base + 8, address=legacy.WLAN, mib=100)
                            finally:
                                perf.routed.release_test_lease(report)
                                legacy.wlan_command("disconnect", f"interface={adapter}")
            finally:
                perf.routed.windows_routes(report)
            if path_ab:
                require(all(result["pass"] for path in measurements["path_ab"].values()
                            for result in path.values()),
                        "A path comparison failed its HW_OFFLOAD, CPU, or security counter check")
            else:
                require(all(measurements[f"he{width}-{direction}-p{streams}"]["pass"]
                            for _, width in channels for direction, streams in cases),
                        "At least one 5 GHz throughput, HW_OFFLOAD, CPU, or security counter check failed")
            results["pass"] = True
        finally:
            json_log(save, report, "Wireless qualification results", results)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=int, default=1)
    scope = parser.add_mutually_exclusive_group()
    scope.add_argument("--5ghz-only", dest="five_only", action="store_true")
    scope.add_argument("--path-ab", action="store_true",
                       help="compare HE160 traffic on native VLAN 1, direct GEMAC2, and restored VLAN 1")
    scope.add_argument("--baseline-control", action="store_true",
                       help="measure the current bench on sealed Stage 8a, CH36 HE160 P1")
    parser.add_argument("--password-stdin", action="store_true")
    args = parser.parse_args()
    first_port = 5700 if args.baseline_control else 5500 if args.path_ab else 5300
    base = first_port + (args.run - 1) * 12
    if not first_port <= base <= 65525:
        parser.error("choose a positive run number with valid TCP test ports")
    test = ("stage8a-control" if args.baseline_control else "path-ab" if args.path_ab else
            "5ghz" if args.five_only else "dbdc")
    stem = f"{test}-run-{args.run}"
    if (OUT / stem).exists() or (OUT / f"{stem}-uart.log").exists():
        parser.error("choose a run number with no existing evidence")
    password = sys.stdin.readline().rstrip("\r\n") if args.password_stdin else getpass("Wired endpoint SSH password: ")
    with session(stem) as (guard, secret):
        qualify(guard, secret, OUT / stem, password,
                dual=not (args.five_only or args.path_ab or args.baseline_control),
                port_base=base, path_ab=args.path_ab, baseline_control=args.baseline_control)


if __name__ == "__main__":
    main()
