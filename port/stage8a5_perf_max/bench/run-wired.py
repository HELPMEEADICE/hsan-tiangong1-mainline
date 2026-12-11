"""Measure CPU-terminated GEMAC2 traffic on the sealed RAM image and direct E5 link."""

from argparse import ArgumentParser
from contextlib import contextmanager, nullcontext
from getpass import getpass
from hashlib import sha256
import json
from pathlib import Path
import re
from runpy import run_path
from secrets import token_hex
from shlex import join, quote
import sys
from unittest.mock import patch


sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[3]
OUT = ROOT / "analysis/stage8a5_perf_max"
HERE = Path(__file__).resolve().parent
BOARD = "192.168.6.253"
WIRED = "192.168.6.161"
NIC = "enp5s0"
IMAGE = "openwrt-hsan-tiangong1-initramfs-9"
UDP_OFFERED_MBPS = 955
DEFAULT_CASES = tuple(("TCP", streams, reverse) for streams in (1, 4) for reverse in (False, True)) + (
    ("UDP", 1, False), ("UDP", 1, True),
)
CASES = DEFAULT_CASES + (("UDP", 4, False), ("UDP", 4, True))
CASE_NAMES = {(protocol, streams, reverse): f"{protocol.lower()}-p{streams}-{'e5-to-cpu' if reverse else 'cpu-to-e5'}"
              for protocol, streams, reverse in CASES}


def e5_command(client, command, timeout=10):
    _, output, error = client.exec_command(command, timeout=timeout)
    raw, diagnostics = output.read(), error.read()
    return output.channel.recv_exit_status(), raw, diagnostics


@contextmanager
def temporary_rps(guard, cpu):
    if cpu is None:
        yield
        return
    path = "/sys/class/net/eth1/queues/rx-0/rps_cpus"
    previous = re.search(rb"(?m)^([0-9a-fA-F]+)\r?$", guard(f"cat {path}"))
    if previous is None:
        raise RuntimeError("Failed to read the GEMAC2 RX RPS mask")
    previous = previous[1].decode()
    mask = f"{1 << cpu:0{len(previous)}x}"
    try:
        guard(f"echo {mask} > {path} && grep -Fix {mask} {path}")
        yield
    finally:
        guard(f"echo {previous} > {path} && grep -Fix {previous} {path}")


@contextmanager
def r41_rps_control(guard, bench, mode, evidence):
    with evidence.open("xb") as log:
        def record(label, raw):
            log.write(f"[{label}]\n".encode() + raw)
            log.flush()

        before = bench["verify_gemac2_rps"](guard)
        record("Default GEMAC2 RPS and RFS", before)
        if mode is None:
            yield
            return

        saved = re.findall(rb"(?m)^GEMAC2_RPS (rx-[0-9]+) ([0-9a-fA-F]+) ([0-9]+)\r?$", before)
        if not saved or len({queue for queue, _, _ in saved}) != len(saved):
            raise RuntimeError("Could not identify the GEMAC2 RX queues for the RPS control")

        settings = []
        for queue, mask, count in saved:
            path = f"/sys/class/net/eth1/queues/{queue.decode()}"
            settings.append((f"{path}/rps_flow_cnt", count.decode(), "0"))
            if mode == "off":
                settings.append((f"{path}/rps_cpus", mask.decode(), "0" * len(mask)))

        def write_settings(value_index):
            writes = [f"echo {row[value_index]} > {row[0]} && grep -Fix {row[value_index]} {row[0]}"
                      for row in settings]
            return guard("ok=0; " + "; ".join(f"{{ {write}; }} || ok=1" for write in writes) + "; test $ok = 0")

        failure = None
        try:
            record(f"GEMAC2 RPS control {mode}", write_settings(2))
            yield
        except BaseException as error:
            failure = error
            raise
        finally:
            try:
                record("Restore the boot queue configuration", write_settings(1))
                record("Read back the restored RPS and RFS", bench["verify_gemac2_rps"](guard))
            except BaseException as error:
                if failure is None:
                    raise
                failure.add_note(f"GEMAC2 RPS control cleanup: {error}")


@contextmanager
def temporary_refill_batch(guard, batch, evidence):
    params = "/sys/module/hsan_pie/parameters"
    toggle = f"{params}/rx_refill_batch8"
    with evidence.open("xb") as log:
        def read_batch(label, prefix=""):
            raw = guard(f"{prefix}grep -Fx Y {params}/rx_batch_doorbell && "
                        f"value=$(cat {toggle}) && printf 'PIE_RX_REFILL_BATCH8 %s\\n' \"$value\"")
            log.write(f"[{label}]\n".encode() + raw)
            log.flush()
            match = re.search(rb"(?m)^PIE_RX_REFILL_BATCH8 ([YN])\r?$", raw)
            if not match:
                raise RuntimeError("The PIE RX refill batch setting could not be read back")
            return match[1].decode()

        old = read_batch("Original PIE RX refill batch")
        enabled = old if batch is None else {4: "N", 8: "Y"}[batch]
        failure = None
        try:
            prefix = "" if enabled == old else f"echo {enabled} > {toggle} && "
            if read_batch("Before traffic", prefix) != enabled:
                raise RuntimeError("The requested PIE RX refill batch did not take effect")
            yield 8 if enabled == "Y" else 4
            if read_batch("After traffic") != enabled:
                raise RuntimeError("The PIE RX refill batch changed during the run")
        except BaseException as error:
            failure = error
            raise
        finally:
            try:
                if read_batch("Restored original PIE RX refill batch", f"echo {old} > {toggle} && ") != old:
                    raise RuntimeError("The original PIE RX refill batch was not restored")
            except BaseException as error:
                if failure is None:
                    raise
                failure.add_note(f"PIE RX refill batch cleanup: {error}")


@contextmanager
def temporary_threaded_napi(guard, cpu, evidence):
    if cpu is None:
        yield
        return
    mode = "/sys/class/net/eth1/threaded"
    threads = (
        'for path in /proc/[0-9]*/comm; do '
        'IFS= read -r name 2>/dev/null < "$path" || continue; '
        'case "$name" in napi/eth1-[0-9]*) '
        'pid=${path%/comm}; printf "WIRED_NAPI %s %s\\n" "${pid##*/}" "$name";; esac; done'
    )
    thread_row = rb"(?m)^WIRED_NAPI ([1-9][0-9]*) (napi/eth1-[0-9]+)\r?$"
    with evidence.open("xb") as log:
        def record(label, command):
            log.write(f"[{label}]\n".encode())
            log.flush()
            raw = guard(command)
            log.write(raw)
            log.flush()
            return raw

        original = record("Original mode and existing NAPI tasks",
                          f"command -v taskset && cat {mode} && {{ {threads}; }}")
        if b"0" not in original.splitlines() or re.search(thread_row, original):
            raise RuntimeError("GEMAC2 threaded NAPI must be disabled with no existing NAPI task")

        failure = None
        try:
            active = record("Enable threaded NAPI and identify the new task",
                            f"echo 1 > {mode} && grep -Fx 1 {mode} && {{ {threads}; }}")
            matches = re.findall(thread_row, active)
            if len(matches) != 1:
                raise RuntimeError("Expected one newly created GEMAC2 NAPI task")
            pid, name = (item.decode() for item in matches[0])
            check = f"grep -Fx 1 {mode} && grep -Fx {quote(name)} /proc/{pid}/comm"
            verify = (f"grep -E '^Cpus_allowed_list:[[:blank:]]*{cpu}$' /proc/{pid}/status && "
                      f"cat /proc/{pid}/stat")
            record("Pin and verify the GEMAC2 NAPI task",
                   f"{check} && taskset -p {1 << cpu:x} {pid} && {verify}")
            yield
            record("Verify the same task after traffic", f"{check} && {verify}")
        except BaseException as error:
            failure = error
            raise
        finally:
            try:
                restored = record("Restore softirq mode and confirm task retirement",
                                  f"echo 0 > {mode} && grep -Fx 0 {mode} && {{ {threads}; }}")
                if re.search(thread_row, restored):
                    raise RuntimeError("GEMAC2 NAPI task was still present after restoring softirq mode")
            except BaseException as error:
                if failure is None:
                    raise
                failure.add_note(f"GEMAC2 threaded NAPI cleanup: {error}")


@contextmanager
def management(client, password, direct, log):
    with client.get_transport().open_session(timeout=5) as channel:
        channel.settimeout(12)
        channel.set_combine_stderr(True)
        channel.exec_command(direct["sudo_command"](direct["MANAGEMENT"], 1200))
        channel.sendall((password + "\n").encode())
        with channel.makefile("rb") as stream:
            while line := stream.readline():
                log.write(line)
                log.flush()
                if line.strip() == direct["READY"]:
                    break
            else:
                raise RuntimeError("E5 direct management route did not become ready")
            try:
                yield
            finally:
                channel.sendall(b"CLOSE\n")
                channel.shutdown_write()
                output = stream.read()
                log.write(output)
                if channel.recv_exit_status() or direct["CLEAN"] not in output.splitlines():
                    raise RuntimeError("E5 direct management route cleanup was not verified")


@contextmanager
def iperf_server(client, directory, port, deadline):
    listener = f"ss -H -ltn 'sport = :{port}'"
    status, active, diagnostics = e5_command(client, listener)
    if status or active.strip():
        raise RuntimeError(f"E5 iperf port {port} unavailable: {(active + diagnostics).decode(errors='replace')}")
    token = token_hex(8)
    command = join(("/usr/bin/timeout", "-k", "2", str(deadline), "/usr/bin/iperf3", "-4",
                    "-s", "-1", "-B", WIRED, "-p", str(port), "-J", "-i", "1"))
    with client.get_transport().open_session(timeout=5) as channel:
        channel.settimeout(deadline + 5)
        channel.exec_command(f"printf 'WIRED_PID %s\\n' \"$$\"; export HSAN_WIRED_RUN={token}; exec {command}")
        with channel.makefile("rb") as stream, channel.makefile_stderr("rb") as error:
            marker = re.fullmatch(rb"WIRED_PID (\d+)\s*", stream.readline())
            if not marker:
                raise RuntimeError("E5 iperf process ownership marker was missing")
            pid = int(marker[1])
            if pid < 2:
                raise RuntimeError("E5 iperf process ownership marker was invalid")
            try:
                check = (f"for i in $(seq 1 40); do {listener} | grep -F '{WIRED}:{port} ' "
                         "&& exit 0; sleep .125; done; exit 1")
                status, ready, diagnostics = e5_command(client, check)
                (directory / "e5-listener.log").write_bytes(ready + diagnostics)
                if status or channel.exit_status_ready():
                    raise RuntimeError("E5 iperf server did not listen on the fixture address")
                yield stream, error, channel
            finally:
                command = (f"if test -r /proc/{pid}/environ && tr '\\000' '\\n' < /proc/{pid}/environ | "
                           f"grep -qx 'HSAN_WIRED_RUN={token}'; then kill -TERM {pid} || true; fi; "
                           f"for i in $(seq 1 30); do test -z \"$({listener} | grep -F '{WIRED}:{port} ')\" "
                           "&& exit 0; sleep .1; done; exit 1")
                status, raw, diagnostics = e5_command(client, command)
                (directory / "e5-listener-cleanup.log").write_bytes(raw + diagnostics + f"exit={status}\n".encode())
                if status:
                    raise RuntimeError(f"E5 iperf listener cleanup was not verified on port {port}")


@contextmanager
def checksum_wire(client, password, directory, protocol, port):
    script = (HERE / "wire-checksum.py").read_text(encoding="utf-8")
    command = join(("sudo", "-k", "-S", "-p", "", "/usr/bin/python", "-B", "-c", script,
                    NIC, BOARD, WIRED, str(port), protocol))
    with client.get_transport().open_session(timeout=5) as channel:
        channel.settimeout(18)
        channel.set_combine_stderr(True)
        channel.exec_command(command)
        channel.sendall((password + "\n").encode())
        channel.shutdown_write()
        with channel.makefile("rb") as stream, (directory / "wire-checksum.log").open("xb") as log:
            while line := stream.readline():
                log.write(line)
                if line.strip() == b"CHECKSUM_WIRE_READY":
                    break
            else:
                raise RuntimeError("E5 dedicated wire checksum capture failed before load")
            yield
            evidence = stream.read()
            log.write(evidence)
            status = channel.recv_exit_status()
            log.write(f"exit={status}\n".encode())
            if status or b"CHECKSUM_WIRE_NIC_RESTORED" not in evidence.splitlines():
                raise RuntimeError("Wire checksum accuracy or minimum frame count failed")


def watchdog(guard, output):
    path = "/sys/class/watchdog/watchdog0"
    registers = "/sys/kernel/debug/10128000.watchdog/registers"
    command = (
        f"grep -qx DRIVER=dw_wdt {path}/device/uevent && test \"$(cat {path}/state)\" = active && "
        "test \"$(cat /proc/1/comm)\" = procd || exit 1; "
        "for fd in /proc/1/fd/*; do case \"$(readlink \"$fd\")\" in "
        "/watchdog|/watchdog0|/dev/watchdog|/dev/watchdog0) test -c \"$fd\" && echo \"PID1_WATCHDOG $fd\";; "
        "esac; done; "
        f"cat /proc/sys/kernel/random/boot_id {registers}; ubus call system watchdog; "
        f"i=0; while [ \"$i\" -lt 320 ]; do "
        f"awk '$1 == \"ccvr\" {{print \"WD_SAMPLE\", $3}}' {registers}; i=$((i+1)); done; "
        "cat /proc/sys/kernel/random/boot_id"
    )
    raw = guard(command, timeout=65)
    output.write_bytes(raw)
    cr = re.search(rb"(?mi)^cr\s*=\s*0x([a-f0-9]+)", raw)
    torr = re.search(rb"(?mi)^torr\s*=\s*0x([a-f0-9]+)", raw)
    ids = re.findall(rb"(?m)^[a-f0-9-]{36}\r?$", raw)
    samples = [int(word, 16) for word in re.findall(rb"(?mi)^WD_SAMPLE (0x[a-f0-9]+)\r?$", raw)]
    if (not re.search(rb"(?m)^PID1_WATCHDOG /proc/1/fd/\d+\r?$", raw) or not cr or not int(cr[1], 16) & 1
            or not torr or int(torr[1], 16) != 15 or len(ids) != 2 or ids[0] != ids[1]
            or b'"running"' not in raw or len(samples) != 320 or not all(samples)
            or not any(a < b for a, b in zip(samples, samples[1:]))):
        raise RuntimeError(f"dw_wdt ownership or reload proof failed, see {output.name}")
    return ids[0].strip().decode()


def fetch_board_file(guard, remote, local):
    command = (f"test -f {remote} || exit 1; printf '\\nWIRED_FILE_START\\n'; cat {remote}; "
               f"printf '\\nWIRED_FILE_END\\n'; sha256sum {remote}")
    for _ in range(3):
        raw = guard(command, timeout=30).replace(b"\r\n", b"\n")
        match = re.search(rb"(?ms)^WIRED_FILE_START\n(.*?)\nWIRED_FILE_END\n([0-9a-f]{64})  ", raw)
        if match and sha256(match[1]).hexdigest().encode() == match[2]:
            local.write_bytes(match[1])
            return match[1]
    raise RuntimeError(f"Could not verify the transferred board file {local.name}")


def cpu_percent(before, after):
    def rows(raw):
        return {cpu.decode(): tuple(map(int, values.split()[:8]))
                for cpu, values in re.findall(rb"(?m)^(cpu[01]) +([0-9 ]+)\r?$", raw)}

    start, end = rows(before), rows(after)
    result = {}
    for cpu in ("cpu0", "cpu1"):
        delta = [b - a for a, b in zip(start[cpu], end[cpu])]
        ticks = sum(delta)
        if len(delta) != 8 or ticks <= 0 or min(delta) < 0:
            raise ValueError(f"Invalid CPU tick interval on {cpu}")
        result[cpu] = {"busy_percent": 100 * (ticks - delta[3] - delta[4]) / ticks,
                       "softirq_percent": 100 * delta[6] / ticks}
    return result


def traffic_summary(board, e5, protocol, streams, reverse, seconds, socket_buffer=None):
    socket_buffers = {}
    for endpoint, result in (("board", board), ("e5", e5)):
        if result.get("error"):
            raise ValueError(result["error"])
        start = result["start"]
        test = start["test_start"]
        if (len(start["connected"]) != streams or test["num_streams"] != streams
                or test["protocol"] != protocol or bool(test["reverse"]) != reverse
                or test["duration"] != seconds
                or (protocol == "UDP" and test["blksize"] != 1472)):
            raise ValueError("iperf3 endpoint settings do not match the requested case")
        if socket_buffer is not None:
            send = start.get("sndbuf_actual")
            receive = start.get("rcvbuf_actual")
            if (start.get("sock_bufsize") != socket_buffer or type(send) is not int
                    or type(receive) is not int or min(send, receive) < socket_buffer):
                raise ValueError(f"{endpoint} did not confirm the {socket_buffer}-byte socket buffer request")
            socket_buffers[endpoint] = {"send_bytes": send, "receive_bytes": receive}
    if board["start"]["cookie"] != e5["start"]["cookie"]:
        raise ValueError("iperf3 endpoints reported different connection cookies")
    sender, receiver = (e5, board) if reverse else (board, e5)
    received = receiver["end"]["sum_received"]
    sent = sender["end"]["sum_sent"]
    result = {"receiver_mbps": received["bits_per_second"] / 1e6,
              "sender_mbps": sent["bits_per_second"] / 1e6,
              "receiver_bytes": received["bytes"], "receiver_seconds": received["seconds"]}
    if protocol == "UDP":
        result.update({name: received[name] for name in ("lost_packets", "packets", "lost_percent", "jitter_ms")})
    else:
        result["retransmits"] = sent.get("retransmits")
    if socket_buffers:
        result["socket_buffers"] = socket_buffers
    return result


def run_case(guard, client, password, directory, ram, port, protocol, streams, reverse, args):
    seconds = args.seconds
    direction = "e5-to-cpu" if reverse else "cpu-to-e5"
    name = f"{protocol.lower()}-p{streams}-{direction}"
    directory = directory / name
    directory.mkdir()
    path = f"{ram}/{name}"
    command = ["iperf3", "-4", "-c", WIRED, "-B", BOARD, "-p", str(port), "-P", str(streams),
               "-t", str(seconds), "-O", "2", "-i", "1", "-J", "--connect-timeout", "4000"]
    if args.socket_buffer is not None:
        command += ["-w", str(args.socket_buffer)]
    if reverse:
        command.append("-R")
    if protocol == "UDP":
        command += ["-u", "-b", str(args.udp_offered_mbps * 1_000_000 // streams), "-l", "1472"]
        if args.udp_pacing_us is not None:
            command += ["--pacing-timer", str(args.udp_pacing_us)]
    elif args.tcp_zerocopy and not reverse:
        command.append("-Z")
    if args.client_cpu is not None:
        command[:0] = ["taskset", "-c", str(args.client_cpu)]
    snap = f"sh {ram}/wired-snapshot.sh eth1 eth0"
    endpoint_snap = f"sh {ram}/wired-snapshot.sh --gemac2-mib eth1 eth0" if args.gemac2_mib else snap
    guard(f"mkdir {path}; {endpoint_snap} > {path}/before.log 2>&1")
    wire = checksum_wire(client, password, directory, protocol, port) if args.wire_checksum and not reverse else nullcontext()
    with iperf_server(client, directory, port, seconds + 38) as (server, server_errors, channel), wire:
        deadline = seconds + 18
        start_snapshots = ""
        stop_snapshots = ""
        start_pmu = ""
        wait_pmu = ""
        if not args.no_active_snapshots:
            start_snapshots = (
                f"touch {path}/active; "
                f"(sleep 4; if test -f {path}/active; then {snap} > {path}/active-first.log 2>&1; fi) & first=$!; "
                f"(sleep {seconds}; if test -f {path}/active; then {snap} > {path}/active-last.log 2>&1; fi) & last=$!; "
            )
            stop_snapshots = (
                f"rm -f {path}/active; "
                'kill "$first" "$last" 2>/dev/null || true; wait "$first" "$last" 2>/dev/null || true; '
            )
        if args.pmu_count:
            start_pmu = (
                f'(sleep 6; if kill -0 "$traffic" 2>/dev/null; then '
                f'{ram}/pmu-count.arm; printf "pmu_exit=%s\\n" "$?"; '
                f'else echo PMU_NO_ACTIVE_TRAFFIC; fi) > {path}/active-pmu.log 2>&1 & pmu_worker=$!; '
            )
            wait_pmu = 'wait "$pmu_worker"; '
        if args.sample_cpu is not None:
            start_pmu = (
                f'(sleep 5; if kill -0 "$traffic" 2>/dev/null; then '
                f'{ram}/cpu-clock-sample.arm {args.sample_cpu} 2000; '
                f'else echo NO_ACTIVE_TRAFFIC >&2; exit 125; fi) > {path}/active-cpu-clock.tsv '
                f'2> {path}/cpu-clock.stderr & pmu_worker=$!; '
            )
            wait_pmu = f'wait "$pmu_worker"; printf "%s\\n" "$?" > {path}/cpu-clock.exit; '
        shell = (
            f"{start_snapshots}"
            f"{join(command)} > {path}/client.json 2> {path}/client.stderr & traffic=$!; "
            f"{start_pmu}"
            "i=0; "
            f"while kill -0 \"$traffic\" 2>/dev/null && test \"$i\" -lt {deadline}; do sleep 1; i=$((i+1)); done; "
            "if kill -0 \"$traffic\" 2>/dev/null; then kill -TERM \"$traffic\"; sleep 1; "
            "kill -KILL \"$traffic\" 2>/dev/null || true; fi; "
            f"wait \"$traffic\"; printf '%s\\n' \"$?\" > {path}/status; {stop_snapshots}{wait_pmu}"
            f"{endpoint_snap} > {path}/after.log 2>&1"
        )
        if args.loaded_ping:
            ping = f"sleep 4; LC_ALL=C timeout -k 2 12 ping -n -I {WIRED} -c 20 -i .2 -W 2 {BOARD}"
            with client.get_transport().open_session(timeout=5) as probe:
                probe.settimeout(19)
                probe.set_combine_stderr(True)
                probe.exec_command(ping)
                guard(shell, timeout=deadline + 10)
                with probe.makefile("rb") as capture:
                    raw = capture.read()
                status = probe.recv_exit_status()
                (directory / "ping-during-load.log").write_bytes(raw + f"exit={status}\n".encode())
        else:
            guard(shell, timeout=deadline + 10)
        # Preserve the DUT evidence before waiting for the counterpart's final record.
        board_raw = fetch_board_file(guard, f"{path}/client.json", directory / "client.json")
        fetch_board_file(guard, f"{path}/client.stderr", directory / "client.stderr")
        client_status = int(fetch_board_file(guard, f"{path}/status", directory / "client.exit").strip())
        e5_raw, diagnostics = server.read(), server_errors.read()
        server_status = channel.recv_exit_status()
        (directory / "server.json").write_bytes(e5_raw)
        (directory / "server.stderr").write_bytes(diagnostics)
        (directory / "server.exit").write_text(f"{server_status}\n", encoding="ascii")
    before = fetch_board_file(guard, f"{path}/before.log", directory / "before.log")
    after = fetch_board_file(guard, f"{path}/after.log", directory / "after.log")
    if args.pmu_count:
        fetch_board_file(guard, f"{path}/active-pmu.log", directory / "active-pmu.log")
    if args.sample_cpu is not None:
        for profile_file in ("active-cpu-clock.tsv", "cpu-clock.stderr", "cpu-clock.exit"):
            fetch_board_file(guard, f"{path}/{profile_file}", directory / profile_file)
    if client_status or server_status:
        raise RuntimeError(f"{name} failed (board {client_status}, E5 {server_status})")
    cpu_active = None
    if not args.no_active_snapshots:
        active_first = fetch_board_file(guard, f"{path}/active-first.log", directory / "active-first.log")
        active_last = fetch_board_file(guard, f"{path}/active-last.log", directory / "active-last.log")
        cpu_active = cpu_percent(active_first, active_last)
    return {"case": name, "protocol": protocol, "direction": direction, "streams": streams, "port": port,
            **traffic_summary(json.loads(board_raw), json.loads(e5_raw), protocol, streams, reverse, seconds,
                              socket_buffer=args.socket_buffer),
            "cpu_window": cpu_percent(before, after), "cpu_active": cpu_active}


def qualify(guard, client, password, result, ram, args, directory):
    route_device = "eth1" if args.bare_eth1_tx else "br-lan.1"
    identity = guard(f"grep -Fx '{IMAGE}' /etc/hsan-stage8a4-release && command -v iperf3 && "
                     "test \"$(cat /sys/class/net/eth1/carrier)\" = 1 && "
                     "test \"$(cat /sys/class/net/eth1/speed)\" = 1000 && "
                     "test \"$(cat /sys/class/net/eth1/duplex)\" = full && "
                     f"ip -4 route get {WIRED} from {BOARD} | grep -F 'dev {route_device}' && cat /proc/cmdline")
    (directory / "board-identity.log").write_bytes(identity)
    if any(variant is not None for variant in (args.r11, args.r13, args.r18, args.r25, args.r30, args.r32, args.r35,
                                              args.r36, args.r39, args.r40, args.r43)):
        features = guard('for dev in eth1 br-lan br-lan.1; do printf "\\n[%s]\\n" "$dev"; '
                         'ethtool -k "$dev" 2>&1 || true; done')
        (directory / "tx-feature-inheritance.log").write_bytes(features)
    pinned_poll = ("on" in (args.r9, args.r16, args.r22, args.r28, args.r29, args.r30, args.r32)
                   or any(setting is not None for setting in (args.r24, args.r27, args.r35, args.r36, args.r39,
                                                              args.r40, args.r43)))
    if pinned_poll:
        pinned = guard("grep -Fx Y /sys/module/hsan_pie/parameters/poll_cpu0 && "
                       "(dmesg | grep -F 'PIE: NAPI poll timer pinned to CPU0 (' || true)")
        timer = guard("if test -r /proc/timer_list; then "
                      "awk '/^cpu:/{cpu=$2} /hsan_poll_timer/{print \"hsan_poll_timer CPU\",cpu}' /proc/timer_list; fi")
        (directory / "napi-timer-pin.log").write_bytes(pinned + timer)
    result["boot_id"] = watchdog(guard, directory / "watchdog-before.log")
    try:
        e5_ping = f"LC_ALL=C /usr/bin/timeout -k 2 15 ping -n -I {WIRED} -c 20 -i .2 -W 2 {BOARD}"
        status, raw, diagnostics = e5_command(client, e5_ping, timeout=18)
        (directory / "ping-e5-to-cpu.log").write_bytes(raw + diagnostics)
        if status:
            raise RuntimeError("E5 could not ping the board on the isolated GEMAC2 link")
        output = guard(f"ping -I {BOARD} -c 10 -W 2 {WIRED}", timeout=18)
        (directory / "ping-cpu-to-e5.log").write_bytes(output)
        if args.pmu_count:
            pmu = "/sys/bus/event_source/devices/armv7_cortex_a9"
            output = guard(f"cat {pmu}/type {pmu}/cpus && dmesg | grep -F 'no irqs for PMU'; "
                           f"{ram}/pmu-count.arm; printf 'pmu_exit=%s\\n' \"$?\"")
            (directory / "idle-pmu.log").write_bytes(output)
        if args.sample_cpu is not None:
            output = guard("awk '$3 ~ /^(start_kernel|__memcpy|_stext|hsan_poll|hsan_rx_poll|hsan_poll_timer)$/ "
                           "{ print }' /proc/kallsyms; cat /proc/sys/kernel/perf_event_paranoid; "
                           "cat /proc/cpu/alignment")
            (directory / "cpu-clock-runtime.log").write_bytes(output)
            anchors = re.findall(rb"(?m)^[0-9a-f]{8} [tT] [a-zA-Z_0-9]+\r?$", output)
            (directory / "cpu-clock-anchors.txt").write_bytes(b"\n".join(row.rstrip() for row in anchors) + b"\n")
        if args.latency_only:
            return
        for index, (protocol, streams, reverse) in args.selected_cases:
            value = run_case(guard, client, password, directory, ram, args.port + index,
                             protocol, streams, reverse, args)
            result["cases"].append(value)
            print(f"{value['case']} {value['receiver_mbps']:.2f} Mb/s", flush=True)
    finally:
        if watchdog(guard, directory / "watchdog-after.log") != result["boot_id"]:
            raise RuntimeError("The board rebooted during the wired test")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=int, default=1)
    parser.add_argument("--seconds", type=int, default=15)
    parser.add_argument("--port", type=int, default=6320, help="base E5 listener port")
    parser.add_argument("--latency-only", action="store_true")
    parser.add_argument("--loaded-ping", action="store_true", help="sample E5-originated ICMP RTT during each load")
    parser.add_argument("--no-active-snapshots", action="store_true",
                        help="collect counters before and after traffic without running snapshots during traffic")
    parser.add_argument("--pmu-count", action="store_true",
                        help="collect bounded Cortex-A9 counter-only samples on the R29 diagnostic image")
    parser.add_argument("--sample-cpu", type=int, choices=(0, 1),
                        help="sample kernel PCs on one CPU during explicit quiet GEMAC2 receive cases")
    parser.add_argument("--gemac2-mib", action="store_true",
                        help="read GEMAC2 MAC frame totals around each traffic window")
    parser.add_argument("--wire-checksum", action="store_true", help="verify egress test checksums on the E5 wire")
    parser.add_argument("--case", choices=tuple(CASE_NAMES.values()), action="append")
    parser.add_argument("--udp-offered-mbps", type=int, default=UDP_OFFERED_MBPS,
                        help="aggregate requested IPv4 UDP payload rate for each case")
    parser.add_argument("--udp-pacing-us", type=int,
                        help="set iperf3 send pacing in microseconds for explicit UDP cases")
    parser.add_argument("--socket-buffer", type=int, metavar="BYTES",
                        help="request iperf3 -w on both endpoints for the explicit traffic cases")
    parser.add_argument("--tcp-zerocopy", action="store_true",
                        help="use iperf3 sendfile only on CPU-originated TCP")
    parser.add_argument("--bare-eth1-tx", action="store_true",
                        help="bypass br-lan.1 for CPU-originated fixture traffic while preserving bridge ingress")
    parser.add_argument("--client-cpu", type=int, choices=(0, 1))
    rps = parser.add_mutually_exclusive_group()
    rps.add_argument("--rx-rps-cpu", type=int, choices=(0, 1))
    rps.add_argument("--rx-rps-off", dest="rps_control", action="store_const", const="off",
                     help="temporarily disable RPS and RFS on the GEMAC2 queues")
    rps.add_argument("--rx-rps-static", dest="rps_control", action="store_const", const="static",
                     help="keep GEMAC2 RPS on CPU1 and temporarily disable per-queue RFS")
    parser.add_argument("--threaded-napi-cpu", type=int, choices=(0, 1),
                        help="run the shared GEMAC2/GEMAC3 NAPI task on one CPU for this test")
    parser.add_argument("--rx-refill-batch", type=int, choices=(4, 8),
                        help="temporarily set the PIE RX refill batch on R43 and restore the prior value")
    candidates = parser.add_mutually_exclusive_group()
    candidates.add_argument("--r2", metavar="RX_SLOTS[@POLL_US]")
    candidates.add_argument("--r4", choices=("off", "on"))
    candidates.add_argument("--r5", choices=("off", "on"))
    candidates.add_argument("--r8", choices=("off", "on"))
    candidates.add_argument("--r9", choices=("off", "on"))
    candidates.add_argument("--r11", choices=("off", "on"))
    candidates.add_argument("--r13", choices=("off", "on"))
    candidates.add_argument("--r16", choices=("off", "on"))
    candidates.add_argument("--r18", choices=("off", "on"))
    candidates.add_argument("--r21", choices=("off", "on"))
    candidates.add_argument("--r22", choices=("on",))
    candidates.add_argument("--r24", choices=("off", "on"))
    candidates.add_argument("--r25", choices=("off", "on"))
    candidates.add_argument("--r27", choices=("off", "on"))
    candidates.add_argument("--r28", choices=("on",))
    candidates.add_argument("--r29", choices=("on",))
    candidates.add_argument("--r30", choices=("on",))
    candidates.add_argument("--r32", choices=("on",))
    candidates.add_argument("--r35", choices=("off", "on"))
    candidates.add_argument("--r36", choices=("off", "on", "align", "both"))
    candidates.add_argument("--r39", choices=("off", "on"))
    candidates.add_argument("--r40", choices=("off", "on"))
    candidates.add_argument("--r41", choices=("on",))
    candidates.add_argument("--r43", choices=("on",))
    parser.add_argument("--password-stdin", action="store_true")
    args = parser.parse_args()
    selected = set(args.case or (CASE_NAMES[case] for case in DEFAULT_CASES))
    args.selected_cases = [(index, case) for index, case in enumerate(CASES) if CASE_NAMES[case] in selected]
    last_port = args.port + args.selected_cases[-1][0]
    if args.run < 1 or not 8 <= args.seconds <= 60 or not 1024 <= args.port <= last_port <= 65535:
        parser.error("use a positive run number, 8–60 test seconds and unprivileged listener ports in range")
    if not 1 <= args.udp_offered_mbps <= 1000:
        parser.error("--udp-offered-mbps must be between 1 and 1000")
    if args.udp_pacing_us is not None and (not 50 <= args.udp_pacing_us <= 2000 or args.latency_only
                                           or not args.case or any(not case.startswith("udp-") for case in args.case)):
        parser.error("--udp-pacing-us requires explicit UDP cases and a timer between 50 and 2000 microseconds")
    if args.bare_eth1_tx and (args.latency_only or not args.case
                              or any(not case.endswith("-cpu-to-e5") for case in args.case)):
        parser.error("--bare-eth1-tx requires explicit CPU-to-E5 traffic cases")
    if args.socket_buffer is not None and (not 1 <= args.socket_buffer <= 512 * 1024 * 1024
                                           or args.latency_only or not args.case):
        parser.error("--socket-buffer requires explicit traffic cases and 1–536870912 bytes")
    if args.pmu_count and (args.r29 != "on" or args.latency_only):
        parser.error("--pmu-count requires active traffic on R29")
    if args.rps_control and not (args.r41 or args.r43):
        parser.error("--rx-rps-off and --rx-rps-static require --r41 on or --r43 on")
    if args.rx_refill_batch is not None and not args.r43:
        parser.error("--rx-refill-batch requires --r43 on")
    if args.sample_cpu is not None and (args.latency_only or args.pmu_count or not args.no_active_snapshots
                                        or not args.case or any(not case.endswith("-e5-to-cpu") for case in args.case)
                                        or not (args.r30 or args.r32 or args.r39)):
        parser.error("--sample-cpu requires explicit receive cases, quiet snapshots and an R30, R32 or R39 image")
    stem = f"wired-run-{args.run}"
    directory = OUT / stem
    if directory.exists() or (OUT / f"{stem}-uart.log").exists():
        parser.error("choose a run number with no existing evidence")
    password = sys.stdin.readline().rstrip("\r\n") if args.password_stdin else getpass("E5 SSH password: ")
    if not password:
        parser.error("an E5 SSH password is required")

    session = run_path(str(ROOT / "port/stage8a2_openwrt_ram/bench/ram_session.py"))["session"]
    direct = run_path(str(ROOT / "port/stage8a4_openwrt_ram/bench/direct-luci.py"))
    remote = run_path(str(ROOT / "tools/remote.py"))
    bench = run_path(str(HERE / "sealed-bench.py"))
    upload = bench["upload_shell_script"]
    variant = next((name for name in ("r2", "r4", "r5", "r8", "r9", "r11", "r13", "r16", "r18", "r21", "r22", "r24", "r25", "r27", "r28", "r29", "r30", "r32", "r35", "r36", "r39", "r40", "r41", "r43")
                    if getattr(args, name)), None)
    candidate = (bench["candidate_session"](session, variant, getattr(args, variant))
                 if variant else nullcontext())
    if (direct["HOST"], direct["SOURCE"], direct["INTERFACE"]) != (BOARD, WIRED, NIC):
        raise RuntimeError("The sealed direct fixture addresses changed")
    directory.mkdir(parents=True, exist_ok=False)
    result = {"image": IMAGE, "candidate": variant, "candidate_setting": getattr(args, variant) if variant else None,
              "path": "CPU-terminated GEMAC2 over E5 enp5s0", "cases": [],
              "seconds": args.seconds, "udp_payload_bytes": 1472, "udp_offered_mbps": args.udp_offered_mbps,
              "tcp_sendfile": args.tcp_zerocopy, "client_cpu": args.client_cpu, "rx_rps_cpu": args.rx_rps_cpu,
              "threaded_napi_cpu": args.threaded_napi_cpu, "loaded_ping": args.loaded_ping,
              "wire_checksum": args.wire_checksum, "active_snapshots": not args.no_active_snapshots,
              "pmu_count": args.pmu_count, "gemac2_mib": args.gemac2_mib, "sample_cpu": args.sample_cpu}
    if args.socket_buffer is not None:
        result["socket_buffer_requested_bytes"] = args.socket_buffer
    if args.udp_pacing_us is not None:
        result["udp_pacing_us"] = args.udp_pacing_us
    if variant in ("r41", "r43"):
        result["rx_rps_control"] = args.rps_control or "default"
    if args.bare_eth1_tx:
        result["path"] += " (bare eth1 IPv4 egress, br-lan.1 ingress)"
        bare_tx = run_path(str(HERE / "wired-bare-tx.py"))
        stage_binary = run_path(str(HERE / "run-gemac3-loop.py"))["stage"]
    ram = f"/tmp/s8a5-wired-{token_hex(6)}"
    try:
        with (candidate, patch.dict(session.__wrapped__.__globals__, {"OUT": OUT}), session(stem) as (guard, _),
              remote["connect"](password) as client,
              bench["isolate_e5"](client, password, directory / "e5-networkmanager.log"),
              (directory / "e5-route.log").open("xb") as route_log,
              management(client, password, direct, route_log)):
            guard(f"umask 077; mkdir {ram}")
            try:
                if not args.latency_only:
                    upload(guard, HERE / "wired-snapshot.sh", f"{ram}/wired-snapshot.sh")
                if args.pmu_count:
                    stage = run_path(str(HERE / "run-gemac3-loop.py"))["stage"]
                    stage(guard, f"{ram}/pmu-count.arm", (HERE / "pmu-count.arm").read_bytes(), executable=True)
                if args.sample_cpu is not None:
                    stage = run_path(str(HERE / "run-gemac3-loop.py"))["stage"]
                    stage(guard, f"{ram}/cpu-clock-sample.arm", (HERE / "cpu-clock-sample.arm").read_bytes(), executable=True)
                direct_tx = nullcontext()
                if args.bare_eth1_tx:
                    helper = f"{ram}/eth1-neighbor"
                    bare_tx["upload_neighbor"](stage_binary, guard, helper)
                    direct_tx = bare_tx["bare_eth1_tx"](guard, e5_command, client, directory / "bare-eth1-tx.log",
                                                       BOARD, WIRED, NIC, helper)
                rps_control = (r41_rps_control(guard, bench, args.rps_control, directory / "rps-control.log")
                               if variant in ("r41", "r43") else nullcontext())
                refill_control = (temporary_refill_batch(guard, args.rx_refill_batch, directory / "rx-refill-batch.log")
                                  if variant == "r43" else nullcontext())
                with (direct_tx, rps_control, temporary_rps(guard, args.rx_rps_cpu),
                      temporary_threaded_napi(guard, args.threaded_napi_cpu, directory / "napi-affinity.log"),
                      refill_control as refill_batch):
                    if refill_batch is not None:
                        result["rx_refill_batch"] = refill_batch
                    qualify(guard, client, password, result, ram, args, directory)
            finally:
                guard(f"rm -rf {ram} && test ! -e {ram}")
    except BaseException as error:
        result["error"] = str(error)
        raise
    finally:
        (directory / "summary.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
