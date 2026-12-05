"""Qualify the Stage 6n flowtable on the archived isolated AX211 fixture."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import re
import socket
from struct import pack
import sys
import time
from types import SimpleNamespace
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[3]
OUT = ROOT / "analysis/stage6n_hw_offload"
BENCH = ROOT / "port/stage6m_hw_offload/bringup/qualify-ft-stage6m.py"
sys.dont_write_bytecode = True
SPEC = spec_from_file_location("stage6n_ft_bench", BENCH)
ft = module_from_spec(SPEC)
SPEC.loader.exec_module(ft)
tcp, routed, static, qualify = ft.tcp, ft.routed, ft.static, ft.qualify
tcp_telemetry = static.load("stage6n_ft_tcp_telemetry", Path(__file__).with_name("tcp_telemetry.py"))

TABLE = "inet hsan_stage6n"
PRESENT = rb"(?m)^table inet hsan_stage6n\r?$"
CUT_PORT = 42781
INITIAL_PORT = tcp.WLAN_PORT
CUT_BYTES = 50 * tcp.MIB
RULESET = ft.RULESET.replace(ft.TABLE, TABLE).replace("42779, 42780", "42779, 42780, 42781")
CT_ACCT = "/proc/sys/net/netfilter/nf_conntrack_acct"
FT_AGE = "/proc/sys/net/netfilter/nf_flowtable_tcp_timeout"
PERF_REGISTERS = (
    (0x260660a8, 8), (0x26066c00, 12), (0x26066108, 4),
    (0x17802144, 4), (0x17802184, 4), (0x178021c4, 4),
    (0x17804144, 4), (0x17804184, 4), (0x178041c4, 4),
    (0x26044504, 4), (0x26044088, 4), (0x26064528, 8),
    (0x17804160, 8), (0x178041e0, 8), (0x17804220, 8),
)
PERF_DFX_BANKS = ((0x998ac380, 0x98), (0x998ac48c, 0x14),
                  (0x998ac504, 0x18), (0x998ac540, 0x18), (0x998ac56c, 4))


def conntrack_tuple(output, source_port):
    original = (tcp.WLAN_ADDRESS, tcp.LAN_ADDRESS, str(source_port), str(tcp.LAN_PORT))
    reply = (original[1], original[0], original[3], original[2])
    expected = tuple(value.encode() for value in original + reply)
    matches = []
    for line in output.splitlines():
        if not line.startswith(b"ipv4 ") or b"tcp" not in line.split()[:4]:
            continue
        fields = re.findall(rb"\b(?:src|dst|sport|dport)=([^\s]+)", line)
        if tuple(fields) == expected:
            matches.append(line)
    return matches


def conntrack_counters(entries):
    if len(entries) != 1:
        return {}
    rows = re.findall(rb"\bpackets=(\d+) bytes=(\d+)\b", entries[0])
    if len(rows) != 2:
        return {}
    return {direction: tuple(map(int, row)) for direction, row in zip(tcp.DIRECTIONS, rows)}


def snapshot(guard, report, phase, source_port):
    output = guard(f"awk '/^WOE_STATIC / {{ print }}' {static.PIE_STATUS}; "
                   "test -r /proc/net/nf_conntrack && echo HSAN_CT_PROCFS && "
                   f"(grep -F 'src={tcp.WLAN_ADDRESS} dst={tcp.LAN_ADDRESS}' "
                   "/proc/net/nf_conntrack || true)")
    pie = [line for line in output.splitlines() if line.startswith(b"WOE_STATIC ")]
    entries = conntrack_tuple(output, source_port)
    routed.save(report, f"{phase} PIE status", b"\n".join(pie))
    routed.save(report, f"{phase} exact conntrack tuple", b"\n".join(entries))
    pairs = re.findall(rb"(?m)^WOE_STATIC cookie=(\d+) ifc_keys=(\S+) "
                       rb"napt_valid=(\S+) slot0=([01]) uncertain=([01])$", b"\n".join(pie))
    if len(pairs) > 1 or b"HSAN_CT_PROCFS" not in output.splitlines():
        raise RuntimeError("The bench could not read the PIE pair and conntrack procfs")
    cookie, active, published = None, False, False
    if pairs:
        cookie, keys, napt, slot0, uncertain = (int(value, 0) for value in pairs[0])
        active = bool(keys or napt or slot0 or uncertain)
        published = (keys, napt, slot0, uncertain) == (0xff, 3, 1, 0)
    hw_offload = any(b"[HW_OFFLOAD]" in line for line in entries)
    return {
        "time": time.monotonic(), "cookie": cookie if published else None,
        "reported_cookie": cookie, "active": active, "procfs": True,
        # The established-only nft rule admitted this flow. Conntrack procfs
        # omits the TCP state name after hardware offload has been published.
        "established": hw_offload or any(b" ESTABLISHED " in line for line in entries),
        "hw_offload": hw_offload,
        "ct_counts": conntrack_counters(entries),
        "counters": static.parse_hardware_stats(b"\n".join(pie)),
    }


def wait_for(check, seconds, failure):
    stop = time.monotonic() + seconds
    while True:
        result = check()
        if result is not None:
            return result
        if time.monotonic() >= stop:
            raise RuntimeError(failure)
        time.sleep(0.5)


@contextmanager
def conntrack_accounting(guard, report):
    output = guard(f"printf 'HSAN_CT_ACCT=%s\\n' \"$(cat {CT_ACCT})\"; "
                   f"printf 'HSAN_FT_AGE=%s\\n' \"$(cat {FT_AGE})\"")
    routed.save(report, "Original conntrack and flowtable sysctls", output)
    old, = re.findall(rb"(?m)^HSAN_CT_ACCT=([01])\r?$", output)
    timeout, = re.findall(rb"(?m)^HSAN_FT_AGE=([1-9][0-9]*)\r?$", output)
    try:
        if old == b"0":
            guard(f"printf '1\\n' >{CT_ACCT}; test \"$(cat {CT_ACCT})\" = 1")
        yield int(timeout)
    finally:
        if old == b"0":
            guard(f"printf '0\\n' >{CT_ACCT}; test \"$(cat {CT_ACCT})\" = 0")


def cookie_log(guard, report, label, cookie):
    output = guard(f"dmesg | grep -F 'WOE flowtable cookie={cookie} ' || true")
    routed.save(report, label, output)
    return output


def ptk_generation(guard, report, cookie):
    output = cookie_log(guard, report, "Pair installation by hardware cookie", cookie)
    match = re.search(rb"peer=(\d+) PTK=(\d+) pair installed\b", output)
    if match is None:
        raise RuntimeError("The published pair had no matching peer/PTK installation log")
    return tuple(map(int, match.groups()))


def require_retirement_log(guard, report, label, cookie):
    messages = cookie_log(guard, report, f"{label} pair retirement", cookie)
    drain = re.search(rb"drain Quark 2=00000000 consumed=([1-9]\d*) "
                      rb"Quark 5=00000000 consumed=([1-9]\d*) BA=", messages)
    if drain is None or b"pair retired" not in messages or b"retirement failed" in messages:
        raise RuntimeError(f"{label} has no successful Quark and pair retirement evidence")


def check_retired(guard, report, label, source_port, cookie):
    state = snapshot(guard, report, label, source_port)
    if state["active"] or state["hw_offload"] or state["reported_cookie"] != cookie:
        raise RuntimeError(f"{label} left hardware state or conntrack offload flags active")
    require_retirement_log(guard, report, label, cookie)


def observe_wcpu(guard, report):
    pattern = rb"WOE retirement WCPU 0x13de cookie=(\d+) result=0 observation follows"

    def acknowledge():
        before = guard("dmesg | grep -F 'WOE retirement WCPU 0x13de' || true")
        after = guard(f"(printf '%s\\n' woe-observe-retirement >{static.qualify.BRINGUP} && "
                      "echo HSAN_WCPU_OBSERVATION_OK) || true; "
                      "dmesg | grep -E 'WOE retirement ((before|after)-0x13de time=|WCPU 0x13de)' || true")
        routed.save(report, "Post-delete WCPU cookie and before/after DMA samples", after)
        old_lines = set(before.splitlines())
        fresh = b"\n".join(line for line in after.splitlines() if line not in old_lines)
        if b"HSAN_WCPU_OBSERVATION_OK" in after.splitlines() and re.search(pattern, fresh):
            return True
        return None

    wait_for(acknowledge, 6, "No fresh successful post-delete WCPU 0x13de receipt")


def check_stats(guard, report, cookie, state):
    messages = cookie_log(guard, report, "Delayed FLOW_CLS_STATS callbacks", cookie)
    rows = re.findall(rb"stats direction=([01]) frames=(\d+) raw_octets=(\d+) "
                      rb"delta_frames=(\d+) delta_raw_octets=(\d+)", messages)
    callback = {}
    for physical_dir, frames, octets, delta_frames, delta_octets in rows:
        direction = tcp.DIRECTIONS[1 - int(physical_dir)]
        previous = callback.get(direction, (0, 0))
        current = int(frames), int(octets)
        if (current[0] - previous[0], current[1] - previous[1]) != (int(delta_frames), int(delta_octets)):
            raise RuntimeError(f"FLOW_CLS_STATS returned inconsistent {direction} cumulative counters")
        callback[direction] = current
    for direction in tcp.DIRECTIONS:
        pie = state["counters"].get(direction)
        conntrack = state["ct_counts"].get(direction)
        stats = callback.get(direction)
        if not (pie and conntrack and stats and stats[0] > 0 and stats[1] > 0):
            return None
        if stats != (pie["napt_frames"], pie["napt_raw_octets"]) or any(
                total < hardware for total, hardware in zip(conntrack, stats)):
            return None
    return callback


def observe_idle_aging(guard, report, source_port, cookie, timeout, first_seen):
    deadline = time.monotonic() + 2 * timeout + 14
    stats, retired_at = None, None
    replacements = set()
    while True:
        state = snapshot(guard, report, "Idle flowtable aging sample", source_port)
        if state["hw_offload"] and state["cookie"] == cookie:
            if stats is None:
                stats = check_stats(guard, report, cookie, state)
        elif state["cookie"] or not state["active"]:
            if retired_at is None:
                if stats is None or state["time"] < first_seen + timeout:
                    raise RuntimeError("Idle aging lacked bidirectional stats or renewal beyond the initial timeout")
                require_retirement_log(guard, report, "Initial natural aging", cookie)
                retired_at = state["time"]
            if state["cookie"] and state["cookie"] != cookie:
                # A slow-path packet can cause nft to publish another pair for
                # the open socket immediately after the initial idle expiry.
                replacements.add(state["cookie"])
            if not state["active"] and not state["hw_offload"]:
                for replacement in sorted(replacements):
                    require_retirement_log(guard, report, "Replacement natural aging", replacement)
                ft.log_json(report, "Natural aging result", {"seconds_from_first_offload": retired_at - first_seen,
                            "tcp_timeout_seconds": timeout, "callback_cumulative_counters": stats,
                            "replacement_cookies_retired": sorted(replacements), "quiescent": True})
                return
        if time.monotonic() >= deadline:
            raise RuntimeError("The idle hardware pair did not age out before the deadline")
        time.sleep(0.5)


def tx_timeouts(output):
    value, = re.findall(rb"(?m)^queued \d+ inflight \d+ sent \d+ failed \d+ timeouts (\d+) ", output)
    return int(value)


def napt_ifc_equal(counts):
    return (counts["napt_frames"], counts["napt_raw_octets"]) == (counts["ifc_frames"], counts["ifc_raw_octets"])


@contextmanager
def wired_peer_lifecycle(abort_after_disconnect, warmup_bytes):
    original = routed.peer_command
    marker = 'raise RuntimeError("The SSH flowtable close command did not arrive")'

    def peer_command(length):
        source = routed.PEER_SCRIPT
        if source.count(marker) != 1 or source.count("ended.wait(55)") != 1:
            raise RuntimeError("Cannot locate the wired peer's post-disconnect close")
        source = source.replace("ended.wait(55)", "ended.wait(105)")
        if warmup_bytes:
            start = 'read_marker(connection, b"D")'
            if source.count(start) != 1:
                raise RuntimeError("Cannot locate the isolated peer's downlink preamble")
            source = source.replace(start, 'read_marker(connection, b"W")\n'
                                    '            connection.sendall(b"W")\n'
                                    f'            connection.sendall(payload[:{warmup_bytes}])\n'
                                    '            read_ack(connection)\n'
                                    f'            {start}')
        if abort_after_disconnect:
            source = source.replace(marker, marker + "\n            from struct import pack\n"
                                    "            connection.setsockopt(socket.SOL_SOCKET, "
                                    "socket.SO_LINGER, pack('ii', 1, 0))")
        compile(source, "stage6n-disconnected-wired-peer", "exec")
        with patch.object(routed, "PEER_SCRIPT", source):
            return original(length)

    with patch.object(routed, "peer_command", peer_command):
        yield


def run_flow(console, guard, report, client, password, guid, sta, source_port, *,
             finish=None, cut=False, sample_queues=False, warmup_bytes=0):
    samples, cpu, ax = {}, {}, {}
    hardware = {}
    cut_result = {}
    warmup_digest = None

    def board_read(_, command):
        return guard(command)

    def timed_io(function, *args):
        registers = " && ".join(f"/bin/tx-peek {address:#x} {size}" for address, size in PERF_REGISTERS)
        with ThreadPoolExecutor(max_workers=1) as worker:
            transfer = worker.submit(function, *args)
            while True:
                try:
                    return transfer.result(timeout=1)
                except TimeoutError:
                    if transfer.done():
                        return transfer.result()
                output = guard(f"cat /proc/uptime && {registers}")
                routed.save(report, f"Active Band 1 queues, port {source_port}, {function.__name__}", output)

    def run_io(function, *args):
        nonlocal warmup_digest
        keep_alive = routed.profile.bench.keep_watchdog_alive
        if warmup_bytes and function is tcp.begin_downstream:
            connection, = args

            def warmup():
                connection.sendall(b"W")
                tcp.read_marker(connection, b"W")
                buffer = bytearray(warmup_bytes)
                progress = tcp.Progress("windows", lambda _: None)
                progress.start(connection, "lan-to-wlan", "warmup", warmup_bytes)
                elapsed = tcp.receive_payload(connection, buffer, progress)
                connection.sendall(b"A")
                return sha256(buffer).digest(), elapsed

            warmup_digest, elapsed = keep_alive(console, warmup)
            ft.log_json(report, "Downlink warmup before timed payload",
                        {"bytes": warmup_bytes, "receiver_seconds": elapsed, "sha256": warmup_digest.hex()})
            sample("before-lan-to-wlan")
        if sample_queues and not cut and function in (tcp.windows_send, tcp.receive_payload):
            elapsed = timed_io(function, *args)
        elif not cut or function is not tcp.receive_payload:
            elapsed = keep_alive(console, function, *args)
        else:
            return live_cut(*args)
        if warmup_digest and function is tcp.receive_payload:
            if sha256(memoryview(args[1])[:warmup_bytes]).digest() != warmup_digest:
                raise RuntimeError("The protected downlink warmup payload hash differed")
        return elapsed

    def live_cut(*args):
        keep_alive = routed.profile.bench.keep_watchdog_alive
        connection, buffer, progress = args
        view = memoryview(buffer)
        started = time.monotonic()
        keep_alive(console, tcp.receive_payload, connection, view[:CUT_BYTES], progress)
        active = snapshot(guard, report, "50 MiB delivered with connection open", source_port)
        cookie = active["cookie"]
        if not cookie or not active["hw_offload"] or not active["counters"].get("lan-to-wlan", {}).get("napt_frames"):
            raise RuntimeError("No active offloaded downlink at the 50 MiB deletion barrier")
        guard(f"/bin/nft delete table {TABLE}")
        check_retired(guard, report, "nft live deletion", source_port, cookie)
        observe_wcpu(guard, report)
        cut_result.update(cookie=cookie, bytes_before_delete=CUT_BYTES, quark_drained=True, wcpu_confirmed=True)
        ft.log_json(report, "nft live deletion at receive barrier", cut_result)
        keep_alive(console, tcp.receive_payload, connection, view[CUT_BYTES:], progress)
        return time.monotonic() - started

    def sample(phase):
        if phase.startswith("after-"):
            cpu[phase] = routed.snapshot(console, board_read, report, phase)
        if sample_queues:
            reads = " && ".join(f"/bin/tx-peek {address:#x} {size:#x}" for address, size in PERF_DFX_BANKS)
            routed.save(report, f"Fermion DFX {phase}, port {source_port}", guard(reads))
        if phase == "before-wlan-to-lan":
            def established():
                state = snapshot(guard, report, phase, source_port)
                if state["established"] and state["hw_offload"] and state["cookie"]:
                    return state
                return None

            samples[phase] = wait_for(established, 5, "TCP third ACK did not establish a published HW flow")
        else:
            samples[phase] = snapshot(guard, report, phase, source_port)
            if phase.startswith("after-") and not cut:
                direction = phase.removeprefix("after-")
                # The counters are read separately. Recheck unequal snapshots
                # while the application is idle between payload directions.
                for retry in range(1, 4):
                    counts = samples[phase]["counters"].get(direction)
                    if counts and napt_ifc_equal(counts):
                        break
                    time.sleep(0.15)
                    samples[phase] = snapshot(guard, report, f"{phase} counter recheck {retry}", source_port)
        ax[phase] = static.ax211.query_stats(guid)
        ft.log_json(report, f"{phase} AX211 WLAN statistics", ax[phase])
        if phase.startswith("before-"):
            cpu[phase] = routed.snapshot(console, board_read, report, phase)

    def verify(results):
        if cut:
            return
        cookies = {state["cookie"] for state in samples.values() if state["hw_offload"]}
        if len(cookies) != 1 or None in cookies or any(not state["hw_offload"] for state in samples.values()):
            raise RuntimeError("The exact hardware flow did not persist through all measurement boundaries")
        for direction, row in results.items():
            before, after = f"before-{direction}", f"after-{direction}"
            cookie, counts = ft.active_proof(samples, direction)
            replay = static.ax211_delta(ax[before], ax[after])
            timeout_delta = tx_timeouts(cpu[after]) - tx_timeouts(cpu[before])
            row.update(cookie=cookie, hardware_delta=counts, tx_timeout_delta=timeout_delta,
                       cpu_percent=[percent for percent, _ in routed.cpu_usage(cpu[before], cpu[after])],
                       napt_ifc_equal=napt_ifc_equal(counts), ax211_unicast_delta=replay)
            row["cpu_single_digit"] = max(row["cpu_percent"]) < 10
            if direction == "lan-to-wlan":
                row["meets_300_mbps"] = row["receiver_mbps"] >= 300
            ft.log_json(report, f"{direction} nft hardware result, port {source_port}", row)
            if timeout_delta != 0 or replay.get("ccmp_replays") != 0 or replay.get("ccmp_decrypt_errors") != 0:
                raise RuntimeError(f"{direction} TX timeout or AX211 CCMP measurements failed")
        hardware["cookie"] = cookie
        hardware["peer"], hardware["ptk_generation"] = ptk_generation(guard, report, cookie)
        if finish is not None:
            finish(cookie, samples["before-wlan-to-lan"]["time"])

    with routed.board_route(console, board_read, report) as iface:
        if iface != "eth1":
            raise RuntimeError("The flowtable fixture requires GEMAC2")
        baseline = snapshot(guard, report, "Pre-connection baseline", source_port)
        if baseline["active"] or baseline["hw_offload"]:
            raise RuntimeError("A previous hardware flow is still active")
        guard(f"/bin/stage6m-arp set {sta}")
        try:
            try:
                with (patch.object(tcp, "WLAN_PORT", source_port),
                      wired_peer_lifecycle(source_port == INITIAL_PORT, warmup_bytes),
                      tcp_telemetry.capture_tcp_info(tcp, routed)):
                    result = ft.live_tcp(client, password, report, run_io, sample, verify, guid, sta)
            except (OSError, RuntimeError) as error:
                try:
                    routed.save(report, "Failure diagnostics", guard(
                        "dmesg | grep -Ei 'WOE flowtable|WID 2007|ADDBA|retirement failed|timed out' || true"))
                except Exception as diagnostic_error:
                    error.add_note(f"Flowtable failure diagnostics unavailable: {diagnostic_error}")
                if not cut_result or getattr(error, "__notes__", None):
                    raise
                cut_result["resume_error"] = f"{type(error).__name__}: {error}"
                result = {}
        finally:
            guard(f"/bin/stage6m-arp del {sta}")
    if cut:
        cut_result["resumed_sha256"] = bool(result)
        hardware["live_delete"] = cut_result
    return {"measurements": result, **hardware}


def qualify_nft_ap(console, image, tag, client, password, receive_window_mib=0, reuse_test_route=False,
                   sample_queues=False, cut_only=False, warmup_down_mib=0):
    """Run from the Stage 6n RAM runner using the Stage 6m call signature."""
    if not re.fullmatch(r"[a-z0-9-]+", tag) or sys.platform != "win32":
        raise ValueError("Use a unique lowercase tag on the Windows AX211 bench")
    profile = routed.profile
    args = SimpleNamespace(native_tx=False, buttons=False, open=False, band="5g", width=80,
                           reference_hostapd=False, directory=image, ap_only=False, he=True,
                           test_data=True, init_tx_schedule=False, dump_tx=False, mib=100)
    result = None
    with (OUT / f"{tag}-nft-ft.txt").open("xb") as report:
        def connect(address, timeout, source_address):
            if not receive_window_mib and source_address[1] != INITIAL_PORT:
                return socket.create_connection(address, timeout, source_address)
            connection = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                if receive_window_mib:
                    window = receive_window_mib * tcp.MIB
                    connection.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, window)
                    actual = connection.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
                    ft.log_json(report, "AX211 per-connection TCP receive buffer",
                                {"requested_bytes": window, "actual_bytes": actual})
                if source_address[1] == INITIAL_PORT:
                    # Close only after the live disconnect. Avoid retrying FIN
                    # packets from this tuple during the second flow's IFC read.
                    connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, pack("HH", 1, 0))
                connection.settimeout(timeout)
                connection.bind(source_address)
                connection.connect(address)
            except BaseException:
                connection.close()
                raise
            return connection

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
                with (patch.multiple(ft, TABLE=TABLE, PRESENT=PRESENT, RULESET=RULESET, snapshot=snapshot,
                                     socket=SimpleNamespace(create_connection=connect)),
                      conntrack_accounting(guard, report) as timeout, ft.nft_table(guard, report)):
                    guid, sta, disconnect, rejoin = ft.wifi_cycle(tty, guard, report, status)
                    if cut_only:
                        result = {"interrupted": run_flow(tty, guard, report, client, password,
                                                          guid, sta, CUT_PORT, cut=True)}
                        ft.log_json(report, "Live-deletion result", result)
                        return True

                    def retire_on_disconnect(cookie, _):
                        # Windows may retain the DHCP classless host route after
                        # disconnect. Release while the owned profile is up.
                        routed.release_test_lease(report)
                        active = snapshot(guard, report, "Live pair after DHCP release", tcp.WLAN_PORT)
                        if not active["hw_offload"] or active["cookie"] != cookie:
                            raise RuntimeError("The hardware pair retired before the explicit AX211 disconnect")
                        disconnect(cookie)
                        check_retired(guard, report, "AX211 live disconnect", tcp.WLAN_PORT, cookie)

                    first = run_flow(tty, guard, report, client, password, guid, sta, tcp.WLAN_PORT,
                                     finish=retire_on_disconnect, sample_queues=sample_queues,
                                     warmup_bytes=warmup_down_mib * tcp.MIB)
                    rejoin()
                    second = run_flow(tty, guard, report, client, password, guid, sta, tcp.RECONNECT_PORT,
                                      finish=lambda cookie, initial: observe_idle_aging(
                                          guard, report, tcp.RECONNECT_PORT, cookie, timeout, initial),
                                      sample_queues=sample_queues, warmup_bytes=warmup_down_mib * tcp.MIB)
                    if second["cookie"] == first["cookie"] or second["ptk_generation"] <= first["ptk_generation"]:
                        raise RuntimeError("Reassociation did not create a fresh hardware cookie and PTK generation")
                    retired = guard(f"dmesg | grep -F 'WOE HCC DEL_STA acknowledged peer {first['peer']} "
                                    f"PTK {first['ptk_generation']} ' || true")
                    routed.save(report, "Old peer HCC DEL_STA acknowledgement", retired)
                    if b"resources available" not in retired:
                        raise RuntimeError("Old peer HCC retirement was not confirmed")
                    interrupted = run_flow(tty, guard, report, client, password, guid, sta, CUT_PORT, cut=True)
                    result = {"initial": first, "reconnected": second, "interrupted": interrupted}
                    ft.log_json(report, "Combined lifecycle result", result)
                    for trial_name, evidence in (("initial", first), ("reconnected", second)):
                        if any(not row["napt_ifc_equal"] for row in evidence["measurements"].values()):
                            raise RuntimeError(f"{trial_name} NAPT and IFC counters differ after idle rechecks")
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
                    raise RuntimeError("The Stage 6n nftables lifecycle qualification did not finish")
        finally:
            try:
                routed.windows_routes(report)
            finally:
                if routed.windows_test_profiles(report, "Remaining test WLAN profiles") != profiles:
                    raise RuntimeError("The temporary AX211 profile was not cleaned up")
    return result
