"""Qualify the Stage 6m nftables hardware flowtable on the isolated RAM bench."""

import ast
from contextlib import contextmanager
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from inspect import getsource
import json
import os
from pathlib import Path
import re
import shlex
import socket
import subprocess
import sys
import time
from types import SimpleNamespace
from unittest.mock import patch
from uuid import UUID


HERE = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
spec = spec_from_file_location("stage6m_ft_static", HERE / "qualify-static-stage6m.py")
static = module_from_spec(spec)
spec.loader.exec_module(static)
tcp, routed, qualify = static.tcp, static.routed, static.qualify
wifi = static.reconnect_ax211

TABLE = "inet hsan_stage6m"
PRESENT = rb"(?m)^table inet hsan_stage6m\r?$"
LIVE = b"ROUTED_FT_PAYLOADS_VERIFIED"
KEYS = ("napt_frames", "napt_raw_octets", "ifc_frames", "ifc_raw_octets")
RULESET = """
table inet hsan_stage6m {
    flowtable ft {
        hook ingress priority 0;
        devices = { eth1, wlan0 };
        flags offload;
        counter;
    }
    chain forward {
        type filter hook forward priority filter; policy accept;
        iifname "wlan0" oifname "eth1" ip saddr 192.168.77.2 ip daddr 192.0.2.2 tcp sport { 42779, 42780 } tcp dport 42778 ct state established counter flow add @ft
        iifname "eth1" oifname "wlan0" ip saddr 192.0.2.2 ip daddr 192.168.77.2 tcp sport 42778 tcp dport { 42779, 42780 } ct state established counter flow add @ft
    }
}
""".strip()


def log_json(report, label, value):
    routed.save(report, label, json.dumps(value, sort_keys=True).encode("ascii"))


@contextmanager
def nft_table(guard, report):
    tables = guard("/bin/nft list tables")
    if re.search(PRESENT, tables):
        raise RuntimeError("The dedicated Stage 6m nftables table already exists")

    def delete_table():
        tables = guard("/bin/nft list tables")
        if re.search(PRESENT, tables):
            guard(f"/bin/nft delete table {TABLE}")
        tables = guard("/bin/nft list tables")
        routed.save(report, "nftables tables after test cleanup", tables)
        if re.search(PRESENT, tables):
            raise RuntimeError("The dedicated Stage 6m nftables table was not deleted")

    script = "printf '%s\\n' " + shlex.join(RULESET.splitlines())
    guard(f"{script} | /bin/nft -c -f -")
    try:
        guard(f"{script} | /bin/nft -f -")
        live = guard(f"/bin/nft list table {TABLE}")
        routed.save(report, "Installed nftables flowtable", live)
        device_sets = re.findall(rb"devices\s*=\s*\{([^}]+)\}", live)
        devices = {device.strip().strip(b'"') for group in device_sets for device in group.split(b",")}
        if (not re.search(rb"(?m)^\s*flags offload\b", live) or devices != {b"eth1", b"wlan0"} or
                len(re.findall(rb"\bflow (?:add|offload) @ft\b", live)) != 2):
            raise RuntimeError("The nftables hardware table readback differs from the isolated rules")
        yield
    except BaseException as error:
        try:
            delete_table()
        except Exception as cleanup_error:
            error.add_note(f"Stage 6m nftables table cleanup unavailable: {cleanup_error}")
        raise
    else:
        delete_table()


def conntrack_tuple(output, source_port):
    tuple_fields = (
        f"src={tcp.WLAN_ADDRESS} dst={tcp.LAN_ADDRESS} sport={source_port} dport={tcp.LAN_PORT} "
        f"src={tcp.LAN_ADDRESS} dst={tcp.WLAN_ADDRESS} sport={tcp.LAN_PORT} dport={source_port}"
    ).encode()
    return [line for line in output.splitlines() if line.startswith(b"ipv4 ") and
            b"tcp" in line.split()[:4] and tuple_fields in b" ".join(line.split())]


def snapshot(guard, report, phase, source_port):
    pie = guard(f"awk '/^WOE_STATIC / {{ print }}' {static.PIE_STATUS}")
    ct = guard("if test -r /proc/net/nf_conntrack; then echo HSAN_CT_PROCFS; "
               "grep -F 'src=192.168.77.2 dst=192.0.2.2' /proc/net/nf_conntrack || true; "
               "else echo HSAN_CT_PROCFS_UNAVAILABLE; fi")
    entries = conntrack_tuple(ct, source_port)
    available = b"HSAN_CT_PROCFS" in ct.splitlines()
    routed.save(report, f"{phase} PIE status", pie)
    routed.save(report, f"{phase} exact conntrack tuple",
                b"\n".join(entries) if available else b"/proc/net/nf_conntrack unavailable")
    pair = re.findall(rb"(?m)^WOE_STATIC cookie=(\d+) ifc_keys=0xff napt_valid=0x3 slot0=1 uncertain=0\r?$", pie)
    return {
        "cookie": int(pair[0]) if len(pair) == 1 else None,
        "active": bool(re.search(rb"(?m)^WOE_STATIC cookie=\d+ [^\r\n]*"
                                 rb"(?:(?:ifc_keys|napt_valid)=0x[1-9a-f]|slot0=1|uncertain=1)", pie)),
        "procfs": available,
        "hw_offload": any(b"[HW_OFFLOAD]" in line for line in entries),
        "counters": static.parse_hardware_stats(pie),
    }


def active_proof(samples, direction):
    own_before, own_after = (samples[f"{phase}-{direction}"] for phase in ("before", "after"))
    active = [state for state in samples.values() if state["hw_offload"] and state["cookie"]]
    if not active:
        if not any(state["procfs"] for state in samples.values()):
            raise RuntimeError("Cannot prove [HW_OFFLOAD]: CONFIG_NF_CONNTRACK_PROCFS is unavailable")
        raise RuntimeError("The exact TCP flow never showed both [HW_OFFLOAD] and a published PIE pair")
    cookies = {state["cookie"] for state in samples.values() if state["cookie"]}
    if len(cookies) != 1:
        raise RuntimeError("PIE changed hardware pair during a single TCP transfer")
    old = own_before["counters"].get(direction, {}) if own_before["cookie"] else {}
    new = own_after["counters"].get(direction, {}) if own_after["cookie"] else {}
    delta = {field: new.get(field, 0) - old.get(field, 0) for field in KEYS}
    if delta["napt_frames"] <= 0 or delta["ifc_frames"] <= 0:
        raise RuntimeError(f"The exact hardware {direction} NAPT and IFC counters did not advance")
    return next(iter(cookies)), delta


def live_linux(address, allowed, port, length):
    payload = os.urandom(length)
    upstream = bytearray(length)
    ended = threading.Event()

    def ssh_close():
        if sys.stdin.buffer.readline(32) != b"CLOSE\n":
            os._exit(125)
        ended.set()

    threading.Thread(target=ssh_close, daemon=True).start()
    with socket.socket() as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((address, port))
        listener.listen(1)
        listener.settimeout(30)
        print("ROUTED_PEER_READY", flush=True)
        connection, peer = listener.accept()
        with connection:
            if peer != (allowed, WLAN_PORT):
                raise RuntimeError(f"Unexpected TCP flowtable peer {peer!r}")
            print("ROUTED_FT_ACCEPTED", flush=True)
            connection.settimeout(25)
            progress = Progress("linux", lambda line: print(line, flush=True))
            progress.start(connection, "wlan-to-lan", "await-U", length)
            read_marker(connection, b"U")
            progress.phase = "receive-payload"
            elapsed = receive_payload(connection, upstream, progress)
            connection.sendall(b"A")
            print("wlan-to-lan", length, sha256(upstream).hexdigest(), elapsed, flush=True)
            progress.start(connection, "lan-to-wlan", "await-D", length)
            read_marker(connection, b"D")
            connection.sendall(b"D")
            progress.phase = "send-payload"
            elapsed = send_payload(connection, payload, progress)
            progress.phase = "await-A"
            read_ack(connection)
            print("lan-to-wlan", length, sha256(payload).hexdigest(), elapsed, flush=True)
            print("ROUTED_FT_PAYLOADS_VERIFIED", flush=True)
            if not ended.wait(55):
                raise RuntimeError("The SSH flowtable close command did not arrive")


def live_peer_command():
    names = {"tcp_info", "Progress", "read_marker", "read_ack", "receive_payload", "send_payload"}
    material = (HERE / "static-tcp.py").read_text(encoding="utf-8")
    definitions = [ast.get_source_segment(material, node) for node in ast.parse(material).body
                   if isinstance(node, (ast.ClassDef, ast.FunctionDef)) and node.name in names]
    script = "\n".join((
        "import json, os, socket, sys, threading, time",
        "from hashlib import sha256",
        "from struct import unpack_from",
        f"WLAN_PORT, MIB, ACK_TIMEOUT = {tcp.WLAN_PORT}, {tcp.MIB}, {tcp.ACK_TIMEOUT}",
        *definitions, getsource(live_linux),
        "address, allowed, port, length = sys.argv[1:]",
        "live_linux(address, allowed, int(port), int(length))",
    ))
    compile(script, "stage6m-ft-wired-peer", "exec")
    with patch.object(routed, "PEER_SCRIPT", script):
        command = routed.peer_command(tcp.LENGTH)
    cap = "/usr/bin/timeout --kill-after=3 120 "
    if command.count(cap) != 1:
        raise RuntimeError("The isolated Linux process cap changed")
    return command.replace(cap, "/usr/bin/timeout --kill-after=3 360 ", 1)


def live_tcp(client, password, report, run_io, sample, disconnect, guid, sta):
    routed.windows_routes(report, verify=True)
    payload, received = os.urandom(tcp.LENGTH), bytearray(tcp.LENGTH)
    source, endpoint = (tcp.WLAN_ADDRESS, tcp.WLAN_PORT), (tcp.LAN_ADDRESS, tcp.LAN_PORT)
    progress = tcp.Progress("windows", lambda line: routed.save(report, "TCP progress", line.encode()))
    times = {}
    with client.get_transport().open_session(timeout=5) as channel:
        channel.set_combine_stderr(True)
        channel.exec_command(live_peer_command())
        channel.sendall((password + "\n").encode())
        try:
            routed.forward.wait_peer(channel, report, tcp.READY, timeout=15)
            with static.ax211_handshake.capture_handshake(guid, sta, source, endpoint, report):
                connection = socket.create_connection(endpoint, timeout=8, source_address=source)
            with connection:
                connection.settimeout(25)
                if connection.getpeername() != endpoint or connection.getsockname() != source:
                    raise RuntimeError("The live flowtable socket used an unexpected tuple")
                sample("before-wlan-to-lan")
                progress.start(connection, "wlan-to-lan", "send-U", tcp.LENGTH)
                times["wlan-to-lan"] = run_io(tcp.windows_send, connection, payload, progress)
                sample("after-wlan-to-lan")
                sample("before-lan-to-wlan")
                run_io(tcp.begin_downstream, connection)
                progress.start(connection, "lan-to-wlan", "receive-payload", tcp.LENGTH)
                times["lan-to-wlan"] = run_io(tcp.receive_payload, connection, received, progress)
                connection.sendall(b"A")
                sample("after-lan-to-wlan")
                output = routed.forward.wait_peer(channel, report, LIVE, timeout=15)
                result = tcp.validate_results(output, {"wlan-to-lan": sha256(payload).hexdigest(),
                                                       "lan-to-wlan": sha256(received).hexdigest()}, times)
                disconnect(result)
                channel.sendall(b"CLOSE\n")
                tail = routed.forward.wait_peer(channel, report, timeout=12)
                if tcp.CLEANUP_OK not in tail:
                    raise RuntimeError("The Linux route cleanup was not confirmed after active disconnect")
        except BaseException as error:
            progress.emit("failed", error)
            try:
                channel.shutdown_write()
                routed.forward.wait_peer(channel, report, tcp.CLEANUP_OK, timeout=8)
            except Exception as cleanup_error:
                error.add_note(f"Linux flowtable route cleanup unavailable: {cleanup_error}")
            raise
    return result


def netsh(report, label, *args):
    run = subprocess.run(("netsh", "wlan", *args), capture_output=True, timeout=8)
    if label or run.returncode:
        routed.save(report, label or "AX211 command failed", run.stdout + run.stderr)
    run.check_returncode()
    return run.stdout


def wifi_cycle(console, guard, report, initial):
    state = wifi.station_fields(initial)
    guid = UUID(state[b"guid"].decode("ascii"))
    if (state.get(b"ssid") != wifi.SSID or
            not re.fullmatch(rb"Tiangong1-stage6-[a-f0-9]{8}", state.get(b"profile", b"")) or
            not wifi.match_profile(state, state)):
        raise RuntimeError("The AX211 is outside the temporary Stage 6m WPA2 profile")
    sta = static.read_mac(rb"^\s*Physical address\s*:\s*(" + static.MAC + rb")\s*$", initial, "AX211")
    adapter = state[b"name"].decode("ascii")
    handshake = rb"(?m)^wlan0: STA " + sta.encode() + rb" WPA: pairwise key handshake completed \(RSN\)\r?$"

    def events():
        return guard(f"(grep -F 'wlan0: STA {sta} WPA: pairwise key handshake completed (RSN)' "
                     "/tmp/hostapd.log || true); cat /tmp/wlan-dhcp.log")

    before = events()

    def disconnect(cookie):
        current = netsh(report, "AX211 prior to live disconnect", "show", "interfaces")
        if not wifi.match_profile(wifi.station_fields(current, guid), state):
            raise RuntimeError("The AX211 association changed before the live disconnect")
        netsh(report, "AX211 active live-flow disconnect", "disconnect", f"interface={adapter}")
        deadline = time.monotonic() + 22
        while True:
            current = netsh(report, None, "show", "interfaces")
            deleted = guard(f"hostapd_cli -p /tmp/hostapd ping; hostapd_cli -p /tmp/hostapd sta {sta}; "
                            f"iw dev wlan0 station get {sta} 2>&1 || true")
            now = snapshot(guard, report, "after active disconnect", tcp.WLAN_PORT)
            retired = guard(f"dmesg | grep -F 'WOE flowtable cookie={cookie} ' || true")
            if (wifi.station_fields(current, guid).get(b"state") == b"disconnected" and
                    re.search(rb"(?m)^PONG\r?$", deleted) and re.search(rb"(?m)^FAIL\r?$", deleted) and
                    re.search(rb"(?m)\(-2\)\r?$", deleted) and not now["active"] and
                    not now["hw_offload"] and b"pair retired" in retired):
                routed.save(report, "DUT old STA deleted", deleted)
                routed.save(report, "Exact hardware pair retired", retired)
                break
            if time.monotonic() >= deadline:
                routed.save(report, "AX211 live disconnect timeout", current + deleted + retired)
                raise RuntimeError("Could not prove STA deletion and retirement of the live hardware flow")
            time.sleep(0.5)

    def rejoin():
        routed.windows_routes(report)
        netsh(report, "AX211 profile rejoin", "connect", f"interface={adapter}",
              f"name={state[b'profile'].decode('ascii')}", f"ssid={wifi.SSID.decode('ascii')}")
        deadline = time.monotonic() + 25
        while True:
            current = netsh(report, None, "show", "interfaces")
            board = guard(f"hostapd_cli -p /tmp/hostapd sta {sta}")
            if (wifi.match_profile(wifi.station_fields(current, guid), state) and
                    re.search(rb"(?m)^flags=.*\[ASSOC\].*\[AUTHORIZED\]", board)):
                routed.save(report, "Same AX211 WPA2/CCMP profile and BSSID reauthorized", current + board)
                break
            if time.monotonic() >= deadline:
                routed.save(report, "AX211 reassociation timeout", current + board)
                raise RuntimeError("The same AX211 did not reauthorize on the same BSSID")
            time.sleep(0.5)
        routed.previous.wait_for_lease(console, lambda _, command: guard(command))
        routed.windows_routes(report, verify=True)
        renewed = events()
        routed.save(report, "Fresh WPA2 and DHCP evidence", renewed)
        if any(len(re.findall(pattern, renewed)) <= len(re.findall(pattern, before))
               for pattern in (handshake, wifi.DHCP_ACK)):
            raise RuntimeError("The DUT did not record a new WPA2 handshake and DHCP ACK")

    return guid, sta, disconnect, rejoin


def qualify_nft_ap(console, image, tag, client, password):
    """Qualify nft automatic hardware flow installation before and after AX211 reconnect."""
    if not re.fullmatch(r"[a-z0-9-]+", tag):
        raise ValueError("Use a lowercase Stage 6m run tag")
    if sys.platform != "win32":
        raise RuntimeError("The Stage 6m flowtable fixture requires the Windows AX211 host")
    path = qualify.OUT / f"{tag}-nft-ft.txt"
    profile = routed.profile
    args = SimpleNamespace(native_tx=False, buttons=False, open=False, band="5g", width=80,
                           reference_hostapd=False, directory=image, ap_only=False, he=True,
                           test_data=True, init_tx_schedule=False, dump_tx=False, mib=100)
    result = None
    with path.open("xb") as report:
        def guard(command):
            return qualify.control.guarded(console, command)

        def board_read(_, command):
            return guard(command)

        def run_io(fn, *values):
            return profile.bench.keep_watchdog_alive(console, fn, *values)

        def run_session(source_port, guid, sta, disconnect=None):
            samples, cpu, ax = {}, {}, {}

            def sample(phase):
                if phase.startswith("after-"):
                    cpu[phase] = routed.snapshot(console, board_read, report, phase)
                samples[phase] = snapshot(guard, report, phase, source_port)
                ax[phase] = static.ax211.query_stats(guid)
                log_json(report, f"{phase} AX211 WLAN statistics", ax[phase])
                if phase.startswith("before-"):
                    cpu[phase] = routed.snapshot(console, board_read, report, phase)

            def verify(metrics):
                for direction, row in metrics.items():
                    cookie, counts = active_proof(samples, direction)
                    before, after = f"before-{direction}", f"after-{direction}"
                    row.update(cookie=cookie, hardware_delta=counts, hw_offload=True,
                               cpu_percent=[percent for percent, _ in routed.cpu_usage(cpu[before], cpu[after])],
                               ax211_unicast_delta=static.ax211_delta(ax[before], ax[after]))
                    log_json(report, f"{direction} nft hardware result, port {source_port}", row)
                return metrics[tcp.DIRECTIONS[0]]["cookie"]

            with routed.board_route(console, board_read, report) as iface:
                if iface != "eth1":
                    raise RuntimeError("The nft flowtable fixture requires GEMAC2")
                baseline = snapshot(guard, report, "pre-connection baseline", source_port)
                if baseline["active"] or baseline["hw_offload"]:
                    raise RuntimeError("A prior bench hardware flow is still active")
                guard(f"/bin/stage6m-arp set {sta}")
                try:
                    if disconnect is not None:
                        return live_tcp(client, password, report, run_io, sample,
                                        lambda results: disconnect(verify(results)), guid, sta)
                    metrics = tcp.measure(client, password, report, sample=sample, run_io=run_io,
                                          source_port=source_port)
                    verify(metrics)
                    return metrics
                except Exception as error:
                    try:
                        snapshot(guard, report, "failed TCP diagnostic", source_port)
                        routed.save(report, "Flowtable kernel diagnostic",
                                    guard("dmesg | grep -Ei 'WOE|flowtable|timeout' | tail -n 45"))
                    except Exception as diagnostic_error:
                        error.add_note(f"Flowtable failure diagnostics unavailable: {diagnostic_error}")
                    raise
                finally:
                    guard(f"/bin/stage6m-arp del {sta}")

        def trial(tty, status, _):
            nonlocal result
            try:
                routed.previous.wait_for_lease(tty, board_read)
                guid, sta, disconnect, rejoin = wifi_cycle(tty, guard, report, status)
                with nft_table(guard, report):
                    first = run_session(tcp.WLAN_PORT, guid, sta, disconnect)
                    rejoin()
                    second = run_session(tcp.RECONNECT_PORT, guid, sta)
                    if first[tcp.DIRECTIONS[0]]["cookie"] == second[tcp.DIRECTIONS[0]]["cookie"]:
                        raise RuntimeError("The reconnected flow did not receive a new hardware cookie")
                    result = {"initial": first, "reconnected": second}
            finally:
                routed.release_test_lease(report)
            return True

        routed.windows_routes(report)
        profiles = routed.windows_test_profiles(report, "pre-existing test WLAN profiles")
        guard("ip link set eth1 up")
        if not qualify.previous.bench.gigabit_link(console, "eth1"):
            raise RuntimeError("GEMAC2 did not establish the PIE host rings")
        guard(f"printf '%s\\n' woe-register >{qualify.BRINGUP}")
        try:
            with (static.keep_board_watchdog_fresh(console),
                  patch.object(profile.stage6b, "shell", routed.stage_dhcp_route),
                  patch.object(profile.bench, "test_wireless_data", trial)):
                if not profile.stage6b.test_ap(console, args) or result is None:
                    raise RuntimeError("The Stage 6m nft flowtable qualification did not finish")
        finally:
            try:
                routed.windows_routes(report)
            finally:
                if routed.windows_test_profiles(report, "remaining test WLAN profiles") != profiles:
                    raise RuntimeError("The temporary AX211 profile was not cleaned up")
    return result
