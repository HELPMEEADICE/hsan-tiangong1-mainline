"""Run the Stage 8a routed AP and firewall4 checks from the Windows AX211 host."""

from contextlib import contextmanager
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import re
from secrets import token_hex
import shlex
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
from uuid import UUID


sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
WIFI = "/sys/bus/platform/devices/20000000.wifi"
PIE = "/sys/kernel/debug/hsan-pie-stage1/status"
HOSTAPD = "hostapd_cli -p /var/run/hostapd -i wlan0"
WIRED = "192.0.2.2"
WLAN = "192.168.77.2"
RADIO = "wireless.radio0"
BSS = "wireless.default_radio0"
HE80_BASELINES = {1: 558.383, 4: 544.106}
HE80_MIN_BASELINE_FRACTION = .8


def load(name, relative_path):
    spec = spec_from_file_location(name, ROOT / relative_path)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def save_json(save, report, label, value):
    save(report, label, json.dumps(value, sort_keys=True, indent=2).encode())


def wlan_command(*args):
    result = subprocess.run(("netsh.exe", "wlan", *args), capture_output=True, timeout=10, check=True)
    return result.stdout


@contextmanager
def windows_profile(adapter, ssid, key):
    profile = f"Tiangong1-stage8a-{token_hex(4)}"
    configuration = f"""<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
  <name>{profile}</name>
  <SSIDConfig><SSID><name>{ssid}</name></SSID></SSIDConfig>
  <connectionType>ESS</connectionType><connectionMode>manual</connectionMode>
  <MSM><security><authEncryption><authentication>WPA2PSK</authentication>
    <encryption>AES</encryption><useOneX>false</useOneX></authEncryption>
    <sharedKey><keyType>passPhrase</keyType><protected>false</protected><keyMaterial>{key}</keyMaterial></sharedKey>
  </security></MSM>
</WLANProfile>
"""
    with TemporaryDirectory(prefix="hsan-stage8a-wlan-") as directory:
        path = Path(directory) / "test.xml"
        path.write_text(configuration, encoding="utf-8")
        wlan_command("add", "profile", f"filename={path}", f"interface={adapter}", "user=current")
    try:
        yield profile
    finally:
        wlan_command("delete", "profile", f"name={profile}", f"interface={adapter}")


def init_radio(guard, save, report):
    save(report, "GEMAC2 link before WOE registration", guard(
        "ip -4 addr show dev eth1 && ethtool eth1 | grep -E 'Speed:|Duplex:|Link detected:' && "
        "test \"$(cat /sys/class/net/eth1/speed)\" = 1000 && "
        "test \"$(cat /sys/class/net/eth1/duplex)\" = full"))
    save(report, "HSAN WCPU and WOE bring-up", guard(
        "test -e /sys/class/net/wlan0/phy80211 || /etc/init.d/hsan-wifi start", timeout=35))
    save(report, "Registered AP PHY", guard("iw dev wlan0 info && iw phy && iw reg get"))


def enable_ap(guard, secret_command, channel, width, ssid, key):
    secret_command(f"uci set {BSS}.key={key}")
    guard(f"uci set {RADIO}.country=CN && uci set {RADIO}.band=5g && "
          f"uci set {RADIO}.channel={channel} && uci set {RADIO}.htmode=HE{width} && "
          f"uci set {RADIO}.disabled=0 && uci set {BSS}.ssid={ssid} && "
          f"uci set {BSS}.encryption=psk2+ccmp && uci commit wireless && wifi reload")


def wait_ap(guard, save, report, channel, width):
    expected = f"channel {channel} ({5000 + 5 * channel} MHz), width: {width} MHz".encode()
    deadline = time.monotonic() + (85 if width == 160 else 30)
    while True:
        ap = guard(f"iw dev wlan0 info; {HOSTAPD} status 2>/dev/null || true")
        center = b"center1: 5250 MHz" if width == 160 else b"center1: 5775 MHz"
        if expected in ap and center in ap and b"state=ENABLED" in ap and b"ieee80211ax=1" in ap:
            save(report, f"CH{channel} HE{width} AP", ap)
            regulatory = guard("iw reg get")
            save(report, "Active signed regulatory domain", regulatory)
            if b"country_code=CN" not in ap or b"country CN: DFS-FCC" not in regulatory:
                raise RuntimeError("The AP did not activate the signed CN regulatory domain")
            bssid = re.search(rb"(?m)^bssid\[0\]=([\da-f:]{17})\r?$", ap)
            if not bssid:
                raise RuntimeError("No BSSID in hostapd status")
            return bssid[1]
        if time.monotonic() >= deadline:
            save(report, "AP startup timeout", ap)
            status = r'''wifi status | sed -E 's/("key"[[:space:]]*:[[:space:]]*)"([^"\\]|\\.)*"/\1"<redacted>"/g' '''
            save(report, "AP startup diagnostics", guard(f"{status}; logread | tail -100"))
            raise RuntimeError(f"CH{channel} HE{width} did not start")
        time.sleep(1)


def associate(guard, perf, station_fields, report, adapter, guid, profile, ssid, bssid):
    save = perf.routed.save
    save(report, "Connect AX211 to Stage 8a AP", wlan_command(
        "connect", f"interface={adapter}", f"name={profile}", f"ssid={ssid}"))
    deadline = time.monotonic() + 35
    while True:
        output = wlan_command("show", "interfaces")
        station = station_fields(output, guid)
        address = station.get(b"physical address", b"").lower()
        if (station.get(b"state") == b"connected" and station.get(b"ssid") == ssid.encode() and
                station.get(b"bssid", b"").lower() == bssid and station.get(b"profile") == profile.encode() and
                station.get(b"radio type") == b"802.11ax" and station.get(b"authentication") == b"WPA2-Personal" and
                station.get(b"cipher") == b"CCMP" and re.fullmatch(rb"(?:[\da-f]{2}:){5}[\da-f]{2}", address)):
            auth = guard(f"{HOSTAPD} sta {address.decode()} || true")
            if b"[AUTHORIZED]" in auth and b"[ASSOC]" in auth:
                try:
                    perf.routed.windows_routes(report, verify=True)
                except RuntimeError:
                    pass
                else:
                    save(report, "AX211 WPA2/CCMP 802.11ax association", output)
                    save(report, "Authorized AX211 station", auth)
                    with perf.ax211_link.LinkSampler(guid) as link:
                        save_json(save, report, "AX211 link telemetry", link.sample())
                    return address.decode()
        if time.monotonic() >= deadline:
            save(report, "AX211 association timeout", output)
            raise RuntimeError("AX211 WPA2/CCMP and routed DHCP lease did not become ready")
        time.sleep(1)


def disconnect(guard, routed, station_fields, report, adapter, guid, address):
    routed.release_test_lease(report)
    routed.save(report, "Disconnect AX211", wlan_command("disconnect", f"interface={adapter}"))
    deadline = time.monotonic() + 15
    while True:
        output = wlan_command("show", "interfaces")
        station = station_fields(output, guid)
        if station.get(b"state") == b"disconnected":
            departed = guard(f"{HOSTAPD} ping; {HOSTAPD} sta {address} || true")
            if b"PONG" in departed.splitlines() and b"FAIL" in departed.splitlines():
                routed.save(report, "AX211 disconnected and hostapd STA entry removed", departed)
                routed.windows_routes(report)
                return
        if time.monotonic() >= deadline:
            raise RuntimeError("AX211 disconnect and hostapd station removal were not both observed")
        time.sleep(.5)


def configure_firewall(guard, save, report):
    guard("uci set 'firewall.@defaults[0].flow_offloading=1' && "
          "uci set 'firewall.@defaults[0].flow_offloading_hw=1' && uci commit firewall && "
          "fw4 check && /etc/init.d/firewall reload && "
          "sysctl -w net.netfilter.nf_conntrack_acct=1")
    save(report, "Installed dataplane tools", guard("nft --version && conntrack -V && iperf3 --version | head -n1"))
    save(report, "UCI runtime configuration, key redacted", guard(
        "uci show network; uci show firewall; uci show wireless | sed -E 's/([.]key=).*/\\1<redacted>/'"))
    nft = guard("nft list ruleset")
    save(report, "firewall4 generated nftables ruleset", nft)
    if b"table inet fw4" not in nft or b"flowtable ft" not in nft:
        raise RuntimeError("firewall4 did not install inet fw4 flowtable ft")
    flowtable = guard("nft list flowtable inet fw4 ft")
    if (b"flags offload" not in flowtable or
            not re.search(rb"devices\s*=\s*\{[^}]*\beth1\b[^}]*\}", flowtable) or
            not re.search(rb"devices\s*=\s*\{[^}]*\bwlan0\b[^}]*\}", flowtable)):
        raise RuntimeError("firewall4 hardware flowtable is missing eth1 or wlan0")
    if b"flow add @ft" not in nft and b"flow offload @ft" not in nft:
        raise RuntimeError("firewall4 did not install a forward-chain flow statement")


def snapshot(guard, save, report, label, port):
    output = guard(f"cat /proc/uptime && grep '^cpu[01] ' /proc/stat && cat {WIFI}/tx_flow && "
                   f"awk '/^(NAPT_PIPE|WOE_FLOW_TABLE|WOE_IFC|WOE_FLOW) /' {PIE} && "
                   f"(grep -F 'src={WLAN} dst={WIRED}' /proc/net/nf_conntrack | "
                   f"grep -F 'dport={port} ' || true)")
    save(report, label, output)
    return output


def iperf_case(guard, perf, multiflow, client, report, result_dir, guid, name, port, direction, streams):
    save = perf.routed.save
    client_log = result_dir / f"{name}-client.jsonl"
    server_log = result_dir / f"{name}-server.jsonl"
    command = ["iperf3", "-4", "-c", WIRED, "-B", WLAN, "-p", str(port), "-P", str(streams),
               "-t", "15", "-i", "1", "--json-stream", "--forceflush"]
    if direction == "down":
        command.append("-R")
    before_ax = perf.static.ax211.query_stats(guid)
    before = snapshot(guard, save, report, f"{name} before traffic", port)
    samples = []
    with perf.iperf_server(client, report, port) as server, client_log.open("xb") as output:
        with subprocess.Popen(command, stdout=output, stderr=subprocess.STDOUT) as process:
            began = time.monotonic()
            try:
                for offset in (2.5, 5, 8, 11, 13):
                    time.sleep(max(0, began + offset - time.monotonic()))
                    if process.poll() is not None:
                        break
                    samples.append(snapshot(guard, save, report, f"{name} active at +{offset:.1f}s", port))
                process.wait(timeout=18)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
            finally:
                if process.poll() is None:
                    process.kill()
        server_code = perf.read_server(server, server_log)
    after = snapshot(guard, save, report, f"{name} after traffic", port)
    after_ax = perf.static.ax211.query_stats(guid)
    windows = perf.parse_stream(client_log)
    wired = perf.parse_stream(server_log)
    data_links = windows.get("start", {}).get("connected", [])
    ports = {row["local_port"] for row in data_links}
    simultaneous = [sorted(ct & rows.keys()) for ct, rows in
                    (multiflow.flow_records(raw, ports) for raw in samples)]
    result = {"direction": direction, "parallel": streams, "expected_data_ports": sorted(ports),
              "hw_offload_ports_by_sample": simultaneous, "windows_exit": process.returncode,
              "wired_exit": server_code, "windows_final": "end" in windows, "wired_final": "end" in wired,
              "cpu_percent": [cpu for cpu, _ in perf.routed.cpu_usage(samples[0], samples[-1])]
              if len(samples) >= 2 else [], "ax211_delta": perf.static.ax211_delta(before_ax, after_ax),
              "tx_timeout_delta": perf.fixture.base.tx_timeouts(after) - perf.fixture.base.tx_timeouts(before)}
    receiver = windows if direction == "down" else wired
    try:
        result.update(perf.steady_intervals(receiver))
    except (KeyError, perf.IncompleteMeasurement) as error:
        result["incomplete_receiver"] = str(error)
    if name.startswith("he80-") and direction == "down" and "receiver_mbps" in result:
        baseline = HE80_BASELINES[streams]
        result.update(stage7b2_receiver_mbps=baseline,
                      change_from_stage7b2_percent=100 * (result["receiver_mbps"] / baseline - 1),
                      minimum_receiver_mbps=baseline * HE80_MIN_BASELINE_FRACTION)
    ax = result["ax211_delta"]
    result["pass"] = (len(ports) == streams and sorted(ports) in simultaneous and
                      result["windows_final"] and result["wired_final"] and process.returncode == server_code == 0 and
                      result.get("receiver_mbps", 0) > 0 and
                      result["receiver_mbps"] >= result.get("minimum_receiver_mbps", 0) and
                      bool(result["cpu_percent"]) and
                      max(result["cpu_percent"]) < 10 and result["tx_timeout_delta"] == 0 and
                      ax.get("ccmp_replays") == ax.get("ccmp_decrypt_errors") == 0 and ax.get("receive_counters_live"))
    save_json(save, report, f"{name} result", result)
    return result


def tcp_integrity(perf, client, report, port):
    path = HERE / "tcp-integrity.py"
    command = shlex.join(("/usr/bin/timeout", "-k", "2", "65", "/usr/bin/python", "-u", "-c",
                          path.read_text(encoding="utf-8"), "server", WIRED, WLAN, str(port)))
    with client.get_transport().open_session(timeout=5) as channel:
        channel.set_combine_stderr(True)
        channel.exec_command(command)
        perf.routed.forward.wait_peer(channel, report, b"STAGE8A_INTEGRITY_READY")
        local = subprocess.run((sys.executable, str(path), "client", WLAN, WIRED, str(port)),
                               capture_output=True, timeout=50, check=True)
        remote_output = perf.routed.forward.wait_peer(channel, report, timeout=15)
        remote_status = channel.recv_exit_status()
    windows, wired = json.loads(local.stdout), json.loads(remote_output.splitlines()[-1])
    result = {"ax211": windows, "wired": wired, "pass": remote_status == 0 and windows == wired and
              len(windows) == 2 and all(row["bytes"] == 100 * 1024 * 1024 for row in windows.values())}
    save_json(perf.routed.save, report, "100 MiB TCP SHA-256 in each direction", result)
    return result


def qualify(guard, wired_password, result_dir, *, secret_command=None, he160=False, port_base=5220):
    """Run through the live UART callback. Pass secret_command to suppress the temporary key in UART logs."""
    if sys.platform != "win32" or not 1024 <= port_base <= 65520:
        raise ValueError("Run from the Windows AX211 host with available consecutive local test ports")
    perf = load("stage8a_perf", "port/stage6p_wifi_perf/qualify-perf.py")
    multi = load("stage8a_multiflow", "port/stage6v_multiflow/qualify-multiflow.py")
    windows = load("stage8a_station", "port/stage6m_hw_offload/bringup/reconnect-ax211.py")
    secret_command = secret_command or guard
    save = perf.routed.save
    result_dir = Path(result_dir)
    result_dir.mkdir(parents=True)
    suite = {}
    with (result_dir / "firewall4-qualification.log").open("xb") as report:
        save(report, "Stage 8a RAM overlay identity", guard(
            "test -f /overlay/.hsan-stage8a && grep -E '^[^ ]+ /overlay tmpfs ' /proc/mounts"))
        perf.routed.windows_routes(report)
        fields = windows.station_fields(wlan_command("show", "interfaces"))
        adapter = fields[b"name"].decode()
        guid = UUID(fields[b"guid"].decode())
        init_radio(guard, save, report)
        key = token_hex(12)
        cases = (("up", 1), ("down", 1), ("up", 4), ("down", 4))
        try:
            with perf.remote.connect(wired_password) as client, perf.fixture.wired_path(client, wired_password, report):
                for channel, width in ((149, 80), (36, 160)) if he160 else ((149, 80),):
                    ssid = f"Tiangong1-OpenWrt-HE{width}"
                    enable_ap(guard, secret_command, channel, width, ssid, key)
                    bssid = wait_ap(guard, save, report, channel, width)
                    if width == 160:
                        events = guard("logread | grep -E 'DFS-CAC-|AP-ENABLED' | tail -20; "
                                       "dmesg | grep -F 'DFS CAC listen' | tail -4")
                        save(report, "HE160 DFS/CAC events", events)
                        elapsed = re.findall(rb"DFS CAC listen completed: elapsed_ms=(\d+)", events)
                        suite["he160_cac_events"] = (b"DFS-CAC-START" in events and
                                                    b"DFS-CAC-COMPLETED success=1" in events and bool(elapsed) and
                                                    int(elapsed[-1]) >= 60_000)
                    with windows_profile(adapter, ssid, key) as profile:
                        try:
                            station = associate(guard, perf, windows.station_fields, report, adapter, guid, profile,
                                                ssid, bssid)
                            configure_firewall(guard, save, report)
                            for index, (direction, streams) in enumerate(cases):
                                name = f"he{width}-{direction}-p{streams}"
                                suite[name] = iperf_case(guard, perf, multi, client, report, result_dir, guid, name,
                                                         port_base + index + (0 if width == 80 else 6),
                                                         direction, streams)
                            if width == 80:
                                suite["tcp_integrity"] = tcp_integrity(perf, client, report, port_base + 4)
                                disconnect(guard, perf.routed, windows.station_fields, report, adapter, guid, station)
                                associate(guard, perf, windows.station_fields, report, adapter, guid, profile, ssid, bssid)
                                name = "he80-reassociated-down-p1"
                                suite[name] = iperf_case(guard, perf, multi, client, report, result_dir, guid, name,
                                                         port_base + 5, "down", 1)
                        finally:
                            perf.routed.release_test_lease(report)
                            wlan_command("disconnect", f"interface={adapter}")
        finally:
            save_json(save, report, "Stage 8a network results", suite)
            guard(f"uci set {RADIO}.disabled=1; uci -q delete {BSS}.key; uci commit wireless && wifi reload")
            perf.routed.windows_routes(report)
    if not suite or any(not (row.get("pass") if isinstance(row, dict) else row) for row in suite.values()):
        raise RuntimeError(f"Stage 8a network acceptance criteria failed; see {result_dir}")
    return suite
