"""Qualify aging, a new offload, active deletion and a fresh PTK in one RAM boot."""

from contextlib import contextmanager, nullcontext
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import re
import shlex
import socket
from struct import pack
import subprocess
import sys
import time
from types import SimpleNamespace
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.dont_write_bytecode = True


def load(name, path):
    spec = spec_from_file_location(name, path)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


base = load("stage6o_inherited_lifecycle", ROOT / "port/stage6n_hw_offload/bringup/qualify-ft-lifecycle.py")
wire = load("stage6o_wired_handshake", HERE / "wired-handshake.py")
ft, tcp, routed, static = base.ft, base.tcp, base.routed, base.static
qualify = SimpleNamespace(OUT=ROOT / "analysis/stage6o_hw_offload")
TABLE = "inet hsan_stage6o"
PRESENT = rb"(?m)^table inet hsan_stage6o\r?$"
RULESET = base.RULESET.replace(base.TABLE, TABLE)
MEASURE_ONLY = False
UPLINK_COUNTERS = None
CAPTURE_TCP = None
OBSERVE_AGING_WCPU = False
QUIET_FLOW_RETIREMENT = False


def aging_hardware(guard, report, label):
    regions = (
        # Band 1 MAC, MQOE RX cursors, free rings, Quark scratch/thread states and XOE DFX.
        (0x26066C08, 4), (0x26066108, 4), (0x26044504, 4), (0x26044088, 4),
        (0x17802144, 4), (0x17802184, 4), (0x178021C4, 4),
        (0x17804160, 8), (0x178041E0, 8), (0x17804220, 8),
        (0x17000634, 4), (0x17001008, 12), (0x17001048, 12), (0x170010A8, 12),
        (0x998AC380, 0x98), (0x998AC48C, 0x14), (0x998AC514, 0x18),
        (0x998AC578, 0xc), (0x998AC5AC, 0x40),
        # XOE 777 peer 32, XOE 778 user 0 and its eight XOE 789 RX BA rows.
        (0x1750D280, 4), (0x1750D680, 16), (0x1750FC80, 0x80),
    )
    reads = [f"/bin/tx-peek {address:#x} {size:#x}" for address, size in regions]
    status = f"awk '/^(WOE_RX |WOE_STATIC |NAPT_PIPE )/ {{ print }}' {static.PIE_STATUS}"
    ethtool = "(if command -v ethtool >/dev/null; then ethtool -S eth1 | grep 'woe_rx_' || true; fi)"
    routed.save(report, label, guard(" && ".join(("cat /proc/uptime", status, ethtool, *reads))))


@contextmanager
def retirement_evidence():
    if not QUIET_FLOW_RETIREMENT:
        yield
        return
    log_json = ft.log_json

    def observe(guard, report, label, cookie):
        messages = base.cookie_log(guard, report, f"{label} pair retirement", cookie)
        if (b"MAC/release/BA drain Quark scratch=00000000 " not in messages or
                b"pair retired" not in messages or b"retirement failed" in messages):
            raise RuntimeError(f"{label} lacks quiet MAC/release/BA drain evidence")

    def log(report, label, value):
        if label == "nft live deletion at receive barrier":
            value.update(quark_drained=False, quark_scratch_idle=True)
        log_json(report, label, value)

    with patch.object(base, "require_retirement_log", observe), patch.object(ft, "log_json", log):
        yield


def shell_peer_command(command, edit):
    arguments = shlex.split(command)
    if arguments[:8] != ["/usr/bin/sudo", "-k", "-S", "-p", "", "--", "/bin/bash", "-c"] or len(arguments) != 9:
        raise RuntimeError("Unexpected inherited Linux fixture command")
    return shlex.join([*arguments[:8], edit(arguments[8])])


def persistent_path_command():
    def edit(script):
        setup, separator, _ = script.partition("\n/usr/bin/timeout --kill-after=3 120 ")
        if not separator:
            raise RuntimeError("Cannot locate the inherited Linux fixture listener")
        command = shlex.join(("/usr/bin/timeout", "--kill-after=3", "360", "/usr/bin/python", "-u", "-c",
                              Path(wire.__file__).read_text(encoding="utf-8")))
        endpoints = shlex.join((tcp.WLAN_ADDRESS, tcp.LAN_ADDRESS, routed.LAN_ROUTER, str(tcp.LAN_PORT)))
        return f'{setup}\n{command} "$iface" {endpoints}\n'

    return shell_peer_command(routed.peer_command(tcp.LENGTH), edit)


@contextmanager
def wired_path(client, password, report):
    with client.get_transport().open_session(timeout=5) as channel:
        channel.set_combine_stderr(True)
        channel.exec_command(persistent_path_command())
        channel.sendall((password + "\n").encode())
        try:
            routed.forward.wait_peer(channel, report, b"HSAN_WIRED_PATH_READY")
            yield channel
        finally:
            failure = sys.exc_info()[1]
            try:
                channel.sendall(b"CLOSE\n")
                tail = routed.forward.wait_peer(channel, report, timeout=15)
                if tcp.CLEANUP_OK not in tail:
                    raise RuntimeError("Persistent wired route cleanup could not be verified")
            except Exception as error:
                if failure is None:
                    raise
                failure.add_note(f"Persistent wired route cleanup: {error}")


def session_peer_command(original):
    def peer_command(length):
        def edit(script):
            header, start, remaining = script.partition('test -z "$(/usr/bin/ip -4 route show table all exact ')
            _, listener, command = remaining.partition("\n/usr/bin/timeout --kill-after=3 120 ")
            if not start or not listener:
                raise RuntimeError("Cannot separate the per-socket listener from wired route setup")
            return (header + f'test "$(/usr/bin/ip -o -4 addr show dev "$iface" to {tcp.LAN_ADDRESS}/32 | '
                    f'/usr/bin/awk \'{{ print $4 }}\')" = "{tcp.LAN_ADDRESS}/24"\n'
                    f'case "$(/usr/bin/ip -4 route get {tcp.WLAN_ADDRESS} from {tcp.LAN_ADDRESS})" in\n'
                    f'    "{tcp.WLAN_ADDRESS} from {tcp.LAN_ADDRESS} via {routed.LAN_ROUTER} dev $iface"*) ;;\n'
                    '    *) exit 1 ;;\nesac\n'
                    "trap 'echo ROUTED_PEER_CLEANUP_OK' EXIT" + listener + command)

        return shell_peer_command(original(length), edit)

    return peer_command


def windows_neighbor(report, phase):
    command = (f"$a = Get-NetIPAddress -AddressFamily IPv4 -IPAddress '{tcp.WLAN_ADDRESS}' "
               "-ErrorAction SilentlyContinue; "
               f"$a | ForEach-Object {{ Get-NetNeighbor -InterfaceIndex $_.InterfaceIndex "
               f"-IPAddress '{routed.WLAN_ROUTER}' -ErrorAction SilentlyContinue }} | "
               "Select-Object ifIndex,IPAddress,LinkLayerAddress,@{n='State'; e={[string]$_.State}} | "
               "ConvertTo-Json -Compress")
    result = subprocess.run(("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command),
                            capture_output=True, timeout=8)
    routed.save(report, f"AX211 gateway neighbor {phase}", result.stdout + result.stderr)


@contextmanager
def capture_handshake(channel, guid, sta, source, endpoint, report):
    handshake = static.ax211_handshake
    sta = handshake.pcap.mac_bytes(sta)
    capture_filter = (handshake.handshake_filter(sta, source, endpoint) +
                      f" or (arp and host {tcp.WLAN_ADDRESS} and host {routed.WLAN_ROUTER})")
    windows_neighbor(report, "before connect")
    channel.sendall(f"CAPTURE {source[1]}\n".encode())
    routed.forward.wait_peer(channel, report, b"HSAN_WIRED_CAPTURE_READY", timeout=5)
    capture = None
    try:
        try:
            capture = handshake.open_capture(guid, capture_filter, sta)
            ft.log_json(report, "AX211 handshake capture ready", {"source_port": source[1], "filter": capture_filter})
        except (OSError, RuntimeError) as error:
            routed.save(report, "AX211 handshake capture could not open", str(error).encode())
        yield
    finally:
        try:
            if capture is not None:
                headers = []
                deadline = time.monotonic() + handshake.DRAIN_SECONDS
                station, peer, gateway = map(socket.inet_aton, (source[0], endpoint[0], routed.WLAN_ROUTER))
                try:
                    while len(headers) < wire.CAPTURE_LIMIT and time.monotonic() < deadline:
                        frame = capture.next_frame()
                        if frame is None:
                            time.sleep(0.005)
                            continue
                        packet = wire.header(frame, station, peer, source[1], endpoint[1], gateway, station)
                        if packet is not None:
                            stamp = capture.header.contents
                            headers.append(dict(packet, captured_at_us=stamp.seconds * 10**6 + stamp.microseconds))
                finally:
                    capture.library.pcap_close(capture.handle)
                    ft.log_json(report, "AX211 handshake capture", {"source_port": source[1], "headers": headers})
        finally:
            channel.sendall(b"STOP\n")
            routed.forward.wait_peer(channel, report, b"HSAN_WIRED_CAPTURE_DONE", timeout=5)
            windows_neighbor(report, "after connect")


@contextmanager
def wired_payload(warmup_bytes, inherited_lifecycle):
    with inherited_lifecycle(tcp.WLAN_PORT == base.INITIAL_PORT, warmup_bytes):
        inherited = routed.peer_command

        def peer_command(length):
            source = routed.PEER_SCRIPT
            marker = 'print("ROUTED_PEER_READY", flush=True)'
            closing = 'if sys.stdin.buffer.readline(32) != b"CLOSE\\n":'
            send = "elapsed = send_payload(connection, payload, progress)"
            uplink = 'print("wlan-to-lan", length, sha256(upstream).hexdigest(), elapsed, flush=True)'
            if any(source.count(line) != 1 for line in (marker, closing, send, uplink)):
                raise RuntimeError("Cannot locate the inherited Linux TCP lifecycle boundaries")
            source = source.replace(closing, 'with os.fdopen(0, "rb", buffering=0, closefd=False) as command:\n'
                                    '            close = command.readline(32)\n'
                                    '        if close != b"CLOSE\\n":')
            if tcp.WLAN_PORT == base.CUT_PORT:
                source = source.replace(marker, f'print("HSAN_CUT_PREFIX", sha256(payload[:{base.CUT_BYTES}]).hexdigest(), flush=True)\n'
                                        f'        {marker}')
                source = source.replace(uplink, uplink + '\n            print("HSAN_CUT_UPLINK_DONE", flush=True)')
                source = source.replace(send, f"elapsed = send_payload(connection, memoryview(payload)[:{base.CUT_BYTES}], progress)\n"
                                        '            read_marker(connection, b"C")\n'
                                        f"            elapsed += send_payload(connection, memoryview(payload)[{base.CUT_BYTES}:], progress)")
            compile(source, "stage6o-wired-tcp", "exec")
            with patch.object(routed, "PEER_SCRIPT", source):
                return inherited(length)

        with patch.object(routed, "peer_command", peer_command):
            yield


@contextmanager
def cut_evidence(guard, report, guid):
    evidence = {}
    samples, cpu, ax = {}, {}, {}
    payload_channel = None
    uplink_output = b""
    phase = None
    peer_prefix = None
    original_wait, original_snapshot = routed.forward.wait_peer, base.snapshot
    original_cpu, original_ax = routed.snapshot, static.ax211.query_stats
    begin_downstream, original_receive = tcp.begin_downstream, tcp.receive_payload
    original_send, validate_results = tcp.windows_send, tcp.validate_results

    def wait_peer(channel, output, marker=None, timeout=15):
        nonlocal payload_channel, peer_prefix
        captured = original_wait(channel, output, marker, timeout)
        if marker == tcp.READY:
            payload_channel = channel
            peer_prefix, = re.findall(rb"(?m)^HSAN_CUT_PREFIX ([0-9a-f]{64})\r?$", captured)
        return captured

    def windows_send(connection, payload, progress):
        elapsed = original_send(connection, payload, progress)
        evidence["uplink"] = {"bytes": len(payload), "sha256": sha256(payload).hexdigest()}
        return elapsed

    def start_downstream(connection):
        nonlocal uplink_output
        uplink_output = original_wait(payload_channel, report, b"HSAN_CUT_UPLINK_DONE")
        size, digest = re.search(rb"(?m)^wlan-to-lan (\d+) ([0-9a-f]{64}) ", uplink_output).groups()
        if (int(size), digest.decode()) != (evidence["uplink"]["bytes"], evidence["uplink"]["sha256"]):
            raise RuntimeError("The cut flow's uplink SHA-256 did not match the Linux peer")
        ft.log_json(report, "Verified cut-flow uplink before live deletion", evidence["uplink"])
        begin_downstream(connection)

    def receive(connection, buffer, progress):
        if len(buffer) == base.CUT_BYTES and "downlink_prefix" in evidence:
            connection.sendall(b"C")
        elapsed = original_receive(connection, buffer, progress)
        if len(buffer) == base.CUT_BYTES and "downlink_prefix" not in evidence:
            digest = sha256(buffer).hexdigest()
            if digest.encode() != peer_prefix:
                raise RuntimeError("The first 50 MiB on AX211 differed from the Linux peer's SHA-256")
            evidence["downlink_prefix"] = {"sha256": digest, "bytes": len(buffer), "receiver_seconds": elapsed}
            ft.log_json(report, "Verified 50 MiB SHA-256 before live deletion", evidence["downlink_prefix"])
        return elapsed

    def snapshot(read, output, label, source_port):
        nonlocal phase
        state = original_snapshot(read, output, label, source_port)
        phase = label.split(" counter recheck", 1)[0]
        if phase in ("before-wlan-to-lan", "after-wlan-to-lan", "before-lan-to-wlan"):
            samples[phase] = state
        if phase == "after-wlan-to-lan":
            for retry in range(1, 4):
                _, counts = ft.active_proof(samples, "wlan-to-lan")
                if base.napt_ifc_equal(counts):
                    break
                time.sleep(0.15)
                state = original_snapshot(read, output, f"{phase} cut counter recheck {retry}", source_port)
                samples[phase] = state
        if label == "50 MiB delivered with connection open":
            samples["after-lan-to-wlan"] = state
            ax["after-lan-to-wlan"] = original_ax(guid)
            cpu["after-lan-to-wlan"] = original_cpu(None, lambda _, command: guard(command), report, label)
            for direction in tcp.DIRECTIONS:
                before, after = f"before-{direction}", f"after-{direction}"
                cookie, counts = ft.active_proof(samples, direction)
                row = evidence["uplink" if direction == "wlan-to-lan" else "downlink_prefix"]
                row.update(cookie=cookie, hardware_delta=counts, napt_ifc_equal=base.napt_ifc_equal(counts),
                           cpu_percent=[percent for percent, _ in routed.cpu_usage(cpu[before], cpu[after])],
                           tx_timeout_delta=base.tx_timeouts(cpu[after]) - base.tx_timeouts(cpu[before]),
                           ax211_unicast_delta=static.ax211_delta(ax[before], ax[after]))
            ft.log_json(report, "Cut-flow evidence before deleting nftables table", evidence)
        return state

    def cpu_snapshot(console, read, output, label):
        state = original_cpu(console, read, output, label)
        cpu[label] = state
        return state

    def ax_stats(guid):
        state = original_ax(guid)
        ax[phase] = state
        return state

    with (patch.object(routed.forward, "wait_peer", wait_peer),
          patch.object(base, "snapshot", snapshot),
          patch.object(routed, "snapshot", cpu_snapshot),
          patch.object(static.ax211, "query_stats", ax_stats),
          patch.object(tcp, "windows_send", windows_send),
          patch.object(tcp, "receive_payload", receive),
          patch.object(tcp, "begin_downstream", start_downstream),
          patch.object(tcp, "validate_results", lambda output, *args: validate_results(uplink_output + output, *args))):
        yield evidence


def perform_lifecycle(console, guard, report, client, password, session, disconnect, rejoin,
                      guid, sta, timeout, receive_window_mib, sample_queues, warmup_bytes, cut_only, tag):
    observe_wcpu = base.observe_wcpu
    connect_timeout_port = None
    aged_cookie = None

    def connect(address, timeout, source_address):
        nonlocal connect_timeout_port
        candidate = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            if receive_window_mib:
                requested = receive_window_mib * tcp.MIB
                candidate.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, requested)
                ft.log_json(report, "AX211 per-connection TCP receive buffer", {
                    "requested_bytes": requested, "actual_bytes": candidate.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)})
            candidate.settimeout(timeout)
            if source_address[1] == base.INITIAL_PORT:
                candidate.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, pack("HH", 1, 0))
            candidate.bind(source_address)
            try:
                candidate.connect(address)
            except TimeoutError:
                connect_timeout_port = source_address[1]
                raise
        except BaseException:
            candidate.close()
            raise
        return candidate

    inherited_wired_payload = base.wired_peer_lifecycle
    pin, unpin = (f"/bin/stage6m-arp {action} {sta}" for action in ("set", "del"))

    def flow_guard(command):
        if command in (pin, unpin):
            return b""
        return guard(command)

    @contextmanager
    def peer_payload(_, warmup):
        with wired_payload(warmup, inherited_wired_payload):
            yield

    def run_port(port, *, finish=None, cut=False):
        with (patch.object(base, "wired_peer_lifecycle", peer_payload),
              patch.object(routed, "peer_command", session_peer_command(routed.peer_command)),
              patch.object(static.ax211_handshake, "capture_handshake",
                           lambda *args: capture_handshake(session, *args)),
              patch.object(ft, "socket", SimpleNamespace(create_connection=connect))):
            try:
                return base.run_flow(console, flow_guard, report, client, password, guid, sta, port,
                                     finish=finish, cut=cut, sample_queues=sample_queues,
                                     warmup_bytes=0 if cut else warmup_bytes)
            except (OSError, RuntimeError) as failure:
                if cut:
                    try:
                        base.snapshot(guard, report, "Failed post-aging connection", port)
                        aging_hardware(guard, report, "RX hardware after post-aging connect failure")
                        routed.save(report, "PIE RX and DUT neighbors after post-aging connect failure", guard(
                            "ip -4 neigh show dev wlan0; ip -4 neigh show dev eth1; "
                            "dmesg | grep -Ei 'PIE WOE TCP|WOE RX (peer|drop)' || true"))
                    except Exception as error:
                        failure.add_note(f"Post-aging board evidence: {error}")
                raise

    def initial_port(finish=None):
        snapshots = {}
        original_snapshot = base.snapshot

        def sample(read, output, phase, source_port):
            state = original_snapshot(read, output, phase, source_port)
            if (UPLINK_COUNTERS and state["hw_offload"] and phase not in snapshots and
                    phase in ("before-wlan-to-lan", "after-wlan-to-lan")):
                snapshots[phase] = UPLINK_COUNTERS.snapshot(read)
                routed.save(report, f"Uplink hardware counters {phase}", snapshots[phase])
            return state

        def capture():
            if CAPTURE_TCP is None:
                return nullcontext()
            source = tcp.WLAN_ADDRESS, base.INITIAL_PORT
            endpoint = tcp.LAN_ADDRESS, tcp.LAN_PORT
            return CAPTURE_TCP.capture_pair(client.get_transport(), password, guid, source, endpoint, qualify.OUT, tag)

        with patch.object(base, "snapshot", sample), capture():
            result = run_port(base.INITIAL_PORT, finish=finish)
        if len(snapshots) == 2:
            with (qualify.OUT / f"{tag}-uplink-counters.txt").open("xb") as counters:
                for phase, sample_bytes in snapshots.items():
                    routed.save(counters, phase, sample_bytes)
            ft.log_json(report, "Uplink hardware counter delta", UPLINK_COUNTERS.delta(*snapshots.values()))
        return result

    def age(cookie, initial):
        nonlocal aged_cookie
        aging_hardware(guard, report, "RX hardware before natural aging")
        base.observe_idle_aging(guard, report, base.INITIAL_PORT, cookie, timeout, initial)
        aged_cookie = base.snapshot(guard, report, "Final natural retirement", base.INITIAL_PORT)["reported_cookie"]
        aging_hardware(guard, report, "RX hardware after natural aging")
        routed.save(report, "PTK 1 after natural aging", guard(
            "ip -4 neigh show dev wlan0; ip -4 neigh show dev eth1; "
            "cat /sys/bus/platform/devices/20000000.wifi/tx_flow; "
            "dmesg | grep -Ei 'WOE RX (peer|drop)|PIE WOE TCP reason=' || true"))
        if OBSERVE_AGING_WCPU:
            observe_wcpu(guard, report)

    results = {}
    guard(pin)
    try:
        with ft.nft_table(guard, report):
            if MEASURE_ONLY:
                return {"initial": initial_port()}
            if not cut_only:
                results["initial"] = initial_port(finish=age)
            with cut_evidence(guard, report, guid) as evidence:
                try:
                    interrupted = run_port(base.CUT_PORT, cut=True)
                except TimeoutError as error:
                    if cut_only or connect_timeout_port != base.CUT_PORT or not aged_cookie:
                        raise
                    results["post_aging_connect_failure"] = {
                        "error": str(error), "source_port": base.CUT_PORT, "aged_cookie": aged_cookie,
                        "notes": getattr(error, "__notes__", []),
                    }
                    ft.log_json(report, "Post-aging connect failed before forced deletion", results["post_aging_connect_failure"])
                    retire_cookie = aged_cookie
                else:
                    interrupted["before_live_delete"] = evidence
                    results["interrupted"] = interrupted
                    retire_cookie = interrupted["live_delete"]["cookie"]
        if not cut_only:
            routed.release_test_lease(report)
            disconnect(retire_cookie)
            rejoin()
            with ft.nft_table(guard, report):
                results["reconnected"] = run_port(tcp.RECONNECT_PORT)
        return results
    finally:
        guard(unpin)


def require_results(results, guard, report):
    first, last = results["initial"], results["reconnected"]
    if first["cookie"] == last["cookie"] or first["ptk_generation"] >= last["ptk_generation"]:
        raise RuntimeError("The AX211 reassociation did not create a fresh hardware cookie and PTK")
    retired = guard(f"dmesg | grep -F 'WOE HCC DEL_STA acknowledged peer {first['peer']} "
                    f"PTK {first['ptk_generation']} ' || true")
    routed.save(report, "Old peer HCC DEL_STA acknowledgement", retired)
    failures = []
    if b"resources available" not in retired:
        failures.append("the old peer lacked a confirmed HCC retirement")
    for name, trial in (("PTK 1", first), ("PTK 2", last)):
        measurements = trial["measurements"]
        if any(not row["napt_ifc_equal"] or not row["cpu_single_digit"] for row in measurements.values()):
            failures.append(f"{name} NAPT/IFC counts or CPU gate")
        if not measurements["lan-to-wlan"]["meets_300_mbps"]:
            failures.append(f"{name} downlink below 300 Mb/s")
    if "post_aging_connect_failure" in results:
        failures.append("the new PTK 1 connection timed out after natural aging and skipped live deletion")
    else:
        interrupted = results["interrupted"]
        progress = interrupted["live_delete"]
        cut_metrics = interrupted["before_live_delete"]
        if not (cut_metrics["downlink_prefix"]["sha256"] and cut_metrics["uplink"]["sha256"]
                and progress["bytes_before_delete"] == base.CUT_BYTES):
            failures.append("the live-cut SHA-256 or exact 50 MiB barrier")
        if not progress["quark_drained"]:
            failures.append("Quark 2/5 command consumption at flow deletion")
        if not progress["wcpu_confirmed"]:
            failures.append("WCPU 0x13de receipt at flow deletion")
        for direction, row in cut_metrics.items():
            if not row["napt_ifc_equal"]:
                failures.append(f"the pre-delete {direction} NAPT/IFC equality")
            if (max(row["cpu_percent"]) >= 10 or row["tx_timeout_delta"] != 0
                    or row["ax211_unicast_delta"].get("ccmp_replays") != 0
                    or row["ax211_unicast_delta"].get("ccmp_decrypt_errors") != 0):
                failures.append(f"the pre-delete {direction} CPU or error counters")
    if failures:
        raise RuntimeError("Lifecycle requirements failed for " + ", ".join(failures))


def qualify_nft_ap(console, image, tag, client, password, receive_window_mib=0, reuse_test_route=False,
                   sample_queues=False, cut_only=False, warmup_down_mib=0):
    if not re.fullmatch(r"[a-z0-9-]+", tag) or sys.platform != "win32":
        raise ValueError("Use a unique lowercase tag on the Windows AX211 bench")
    profile = routed.profile
    args = SimpleNamespace(native_tx=False, buttons=False, open=False, band="5g", width=80,
                           reference_hostapd=False, directory=image, ap_only=False, he=True,
                           test_data=True, init_tx_schedule=False, dump_tx=False, mib=100)
    result = None
    with (qualify.OUT / f"{tag}-nft-ft.txt").open("xb") as report:
        def guard(command):
            return static.qualify.control.guarded(console, command)

        def stage_dhcp(tty, command, *args, **kwargs):
            if "udhcpd -f /tmp/wlan-dhcp.conf" in command:
                lease = "'option lease 600'"
                if lease not in command:
                    raise RuntimeError("Cannot locate the isolated AP's DHCP lease")
                command = command.replace(lease, f"{lease} 'option staticroutes {routed.LAN_PEER}/32 {routed.WLAN_ROUTER}'")
            return routed.stock.shell(tty, command, *args, **kwargs)

        def trial(tty, status, _):
            nonlocal result
            try:
                routed.previous.wait_for_lease(tty, lambda _, command: guard(command))
                with (patch.multiple(ft, TABLE=TABLE, PRESENT=PRESENT, RULESET=RULESET, snapshot=base.snapshot),
                      patch.object(base, "TABLE", TABLE),
                      base.conntrack_accounting(guard, report) as timeout,
                      routed.board_route(tty, lambda _, command: guard(command), report) as iface,
                      wired_path(client, password, report) as session,
                      retirement_evidence(),
                      patch.object(routed, "board_route", lambda *_: nullcontext(iface))):
                    guid, sta, disconnect, rejoin = ft.wifi_cycle(tty, guard, report, status)
                    result = perform_lifecycle(tty, guard, report, client, password, session, disconnect, rejoin,
                                               guid, sta, timeout, receive_window_mib, sample_queues,
                                               warmup_down_mib * tcp.MIB, cut_only, tag)
                    ft.log_json(report, "Single-flow result" if MEASURE_ONLY else "Combined lifecycle result", result)
                    if MEASURE_ONLY:
                        measurements = result["initial"]["measurements"]
                        if any(not row["napt_ifc_equal"] or not row["cpu_single_digit"] for row in measurements.values()):
                            raise RuntimeError("The single-flow NAPT/IFC counters or CPU gate failed")
                        if not measurements["lan-to-wlan"]["meets_300_mbps"]:
                            raise RuntimeError("The single-flow downlink was below 300 Mb/s")
                    elif not cut_only:
                        require_results(result, guard, report)
            finally:
                routed.release_test_lease(report)
            return True

        routed.windows_routes(report, reuse=reuse_test_route)
        profiles = routed.windows_test_profiles(report, "Pre-existing test WLAN profiles")
        routed.save(report, "Inherited nft version", guard("/bin/nft --version"))
        guard("ip link set eth1 up")
        if not static.qualify.previous.bench.gigabit_link(console, "eth1"):
            raise RuntimeError("GEMAC2 did not establish the PIE host rings")
        guard(f"printf '%s\\n' woe-register >{static.qualify.BRINGUP}")
        try:
            with (static.keep_board_watchdog_fresh(console),
                  patch.object(profile.stage6b, "shell", stage_dhcp),
                  patch.object(profile.bench, "test_wireless_data", trial)):
                if not profile.stage6b.test_ap(console, args) or result is None:
                    raise RuntimeError("The Stage 6o nftables lifecycle qualification did not finish")
        finally:
            try:
                routed.windows_routes(report)
            finally:
                if routed.windows_test_profiles(report, "Remaining test WLAN profiles") != profiles:
                    raise RuntimeError("The temporary AX211 profile was not cleaned up")
    return result
