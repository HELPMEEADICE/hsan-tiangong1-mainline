"""Repeat the sealed HE160 SHA-256 exchange during a measured TCP P4 uplink."""

import json
import subprocess
import time
from unittest.mock import patch


WLAN = "192.168.77.2"
WIRED = "192.0.2.2"
SIZE = 100 * 1024 * 1024
STREAMS = 4
DURATION = 20
MIN_MBPS = 100
TIMING_MARGIN_NS = 10_000_000
NS_PER_SECOND = 1_000_000_000
LABEL = "he160-integrity-load"


def _connections(client_start, server_start, port):
    clients = client_start["connected"]
    servers = server_start["connected"]
    forward = {(row["local_host"], row["local_port"], row["remote_host"], row["remote_port"]) for row in clients}
    reverse = {(row["remote_host"], row["remote_port"], row["local_host"], row["local_port"]) for row in servers}
    if (len(clients) != STREAMS or len(servers) != STREAMS or len(forward) != STREAMS or forward != reverse or
            any(local != WLAN or remote != WIRED or destination != port or not 1 <= source <= 65535
                for local, source, remote, destination in forward) or
            not client_start["cookie"] or client_start["cookie"] != server_start["cookie"]):
        raise ValueError("The two iperf3 logs do not identify the same four TCP data tuples")
    for start in (client_start, server_start):
        test = start["test_start"]
        if (test["protocol"] != "TCP" or test["num_streams"] != STREAMS or test["duration"] != DURATION
                or test["reverse"] or test["omit"]):
            raise ValueError("Unexpected iperf3 TCP test settings")
    return sorted(row[1] for row in forward)


def _active(interval, sockets):
    total = interval["sum"]
    streams = interval["streams"]
    start, end = total["start"], total["end"]
    if (0 <= start < end <= DURATION + 2 and .05 <= total["seconds"] <= 2.5 and
            abs(end - start - total["seconds"]) <= .010 and not total.get("omitted") and
            total["bytes"] * 8 >= MIN_MBPS * 1e6 * total["seconds"] and len(streams) == STREAMS and
            {row["socket"] for row in streams} == sockets and all(row["bytes"] > 0 for row in streams)):
        return start, end
    return None


def _start_and_interval(raw):
    start = None
    for line in raw.splitlines():
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if event["event"] == "start":
            start = event["data"]
        elif start and event["event"] == "interval":
            window = _active(event["data"], {row["socket"] for row in start["connected"]})
            if window:
                return start, window
    return None


def _observe_load(local_path, server, server_log, process):
    """Capture complete warm intervals at both endpoints before starting SHA."""
    deadline = time.monotonic() + 6
    starts = {}
    observed = {}
    buffers = {"ax211": bytearray(), "e5": bytearray()}
    with local_path.open("rb") as local:
        while len(starts) < 2 and time.monotonic() < deadline and process.poll() is None:
            wired = server.recv(65536) if server.recv_ready() else b""
            server_log.write(wired)
            local_bytes = local.read()
            for name, data in (("ax211", local_bytes), ("e5", wired)):
                if data and name not in starts:
                    buffers[name].extend(data)
                    measurement = _start_and_interval(buffers[name])
                    if measurement:
                        starts[name], window = measurement
                        observed[name] = {"observed_ns": time.perf_counter_ns(), "relative_interval": window}
            if len(starts) < 2:
                time.sleep(.025)
    if len(starts) != 2:
        raise RuntimeError("No complete four-stream load interval reached both endpoints before the SHA exchange")
    return starts, observed


def _finish_server(server, output):
    deadline = time.monotonic() + 14
    while time.monotonic() < deadline:
        if server.recv_ready():
            output.write(server.recv(65536))
        elif server.exit_status_ready():
            return server.recv_exit_status()
        else:
            time.sleep(.1)
    return None


def _idle_ports(client, sha_port, load_port):
    _, status, _ = client.exec_command(f"ss -H -ltn 'sport = :{sha_port} or sport = :{load_port}'", timeout=6)
    try:
        occupied = status.read()
        if status.channel.recv_exit_status() or occupied.strip():
            raise RuntimeError("The supplemental integrity and load TCP ports cannot both be verified idle")
    finally:
        status.channel.close()


def _timed_integrity(integrity, guard, legacy, perf, client, report, port, address):
    # Add monotonic stamps to the sealed sender/receiver measurement without changing the exchange.
    original = integrity.__globals__["TIMED_INTEGRITY"]
    elapsed = "elapsed = (perf_counter_ns() - started) * 1e-9"
    result = "return {**result, 'seconds': elapsed,"
    if original.count(elapsed) != 1 or original.count(result) != 1:
        raise RuntimeError("The sealed integrity timing template differs from the expected version")
    instrumented = original.replace(elapsed, "finished = perf_counter_ns()\n        elapsed = (finished - started) * 1e-9")
    instrumented = instrumented.replace(result, "return {**result, 'start_ns': started, 'end_ns': finished, 'seconds': elapsed,")
    save_json = legacy.save_json

    def under_load(save, report, label, value):
        save_json(save, report, f"Supplemental under-load {label}", value)

    with patch.dict(integrity.__globals__, TIMED_INTEGRITY=instrumented), patch.object(legacy, "save_json", under_load):
        return integrity(guard, legacy, perf, client, report, port, address, size=SIZE, device="wlan0")


def _timing(document, launch, seen, windows):
    # The test starts after process launch, and a finished interval can only reach the observer after it ends.
    origin_min = launch
    origin_max = seen["observed_ns"] - round(seen["relative_interval"][1] * NS_PER_SECOND) + TIMING_MARGIN_NS
    if origin_max < origin_min:
        raise ValueError("Observed iperf3 clock and host monotonic bracket disagree")
    sockets = {row["socket"] for row in document["start"]["connected"]}
    intervals = [active for row in document["intervals"] if (active := _active(row, sockets))]
    if not intervals:
        raise ValueError("The completed log has no qualifying four-stream load interval")
    blocks = []
    for start, end in intervals:
        if blocks and 0 <= start - blocks[-1][1] <= .010:
            blocks[-1][1] = end
        else:
            blocks.append([start, end])
    coverage = [[origin_max + round(start * NS_PER_SECOND) + TIMING_MARGIN_NS,
                 origin_min + round(end * NS_PER_SECOND) - TIMING_MARGIN_NS] for start, end in blocks]
    return {
        "origin_bounds_ns": [origin_min, origin_max],
        "qualified_blocks_relative_seconds": blocks,
        "conservative_coverage_ns": coverage,
        "covered_sha_windows": {name: any(lo <= start < end <= hi for lo, hi in coverage)
                                for name, (start, end) in windows.items()},
        "observed_positive_intervals_inside_sha": {
            name: [[lo, hi] for lo, hi in intervals
                   if start <= origin_min + round(lo * NS_PER_SECOND) - TIMING_MARGIN_NS
                   and origin_max + round(hi * NS_PER_SECOND) + TIMING_MARGIN_NS <= end]
            for name, (start, end) in windows.items()},
    }


def probe(integrity, guard, legacy, perf, client, report, directory, ordinary_port, address):
    """Archive the SHA check separately and mark unverified load/overlap as invalid."""
    sha_port, load_port = ordinary_port + 24, ordinary_port + 25
    result = {"pass": False, "sha_port": sha_port, "load_port": load_port, "load_streams": STREAMS,
              "load_direction": "wlan_to_wired", "load_seconds": DURATION, "min_aggregate_mbps": MIN_MBPS}
    save = perf.routed.save
    failure = None
    ports_checked = False
    client_log = directory / f"{LABEL}-client.jsonl"
    server_log = directory / f"{LABEL}-server.jsonl"
    try:
        if (address != WLAN or legacy.WIRED != WIRED or perf.tcp.WLAN_ADDRESS != WLAN or
                perf.tcp.LAN_ADDRESS != WIRED or not 1024 <= ordinary_port < sha_port < load_port <= 65535):
            raise ValueError("Unexpected HE160 integrity fixture addresses or ports")
        _idle_ports(client, sha_port, load_port)
        ports_checked = True
        command = ("iperf3", "-4", "-c", WIRED, "-B", WLAN, "-p", str(load_port), "-P", str(STREAMS),
                   "-t", str(DURATION), "-i", "0.25", "--json-stream", "--forceflush")
        save(report, f"{LABEL} command", subprocess.list2cmdline(command).encode())
        with perf.iperf_server(client, report, load_port) as server, \
                client_log.open("xb") as local_output, server_log.open("xb") as remote_output:
            launch = time.perf_counter_ns()
            with subprocess.Popen(command, stdout=local_output, stderr=subprocess.STDOUT) as process:
                try:
                    starts, seen = _observe_load(client_log, server, remote_output, process)
                    result["data_source_ports"] = _connections(starts["ax211"], starts["e5"], load_port)
                    result["warm_intervals"] = seen
                    result["sha"] = _timed_integrity(integrity, guard, legacy, perf, client, report, sha_port, address)
                    process.wait(timeout=max(.1, 28 - (time.perf_counter_ns() - launch) / NS_PER_SECOND))
                except (KeyError, OSError, RuntimeError, TypeError, ValueError, subprocess.TimeoutExpired) as error:
                    failure = str(error)
                finally:
                    if process.poll() is None:
                        process.kill()
                        process.wait(timeout=5)
                    result["windows_exit"] = process.returncode
                    result["e5_exit"] = _finish_server(server, remote_output)
        if failure:
            raise RuntimeError(failure)
        ax211, e5 = perf.parse_stream(client_log), perf.parse_stream(server_log)
        if _connections(ax211["start"], e5["start"], load_port) != result["data_source_ports"]:
            raise ValueError("The completed iperf3 tuples differ from the warm-up tuples")
        for key, document, total in (("ax211", ax211, "sum_sent"), ("e5", e5, "sum_received")):
            end = document["end"][total]
            result[f"{key}_load"] = {"bytes": end["bytes"], "seconds": end["seconds"],
                                      "mbps": end["bits_per_second"] / 1e6}
        if (result["windows_exit"] != 0 or result["e5_exit"] != 0 or
                min(result[f"{key}_load"]["mbps"] for key in ("ax211", "e5")) < MIN_MBPS):
            raise ValueError("The independent load did not complete successfully at both endpoints")
        windows = {name: (row["start_ns"], row["end_ns"]) for name, row in result["sha"]["ax211"].items()}
        if set(windows) != {"wlan_to_wired", "wired_to_wlan"} or any(
                not launch <= start < end for start, end in windows.values()):
            raise ValueError("The SHA exchange did not report both Windows monotonic transfer windows")
        result["sha_windows_ax211_ns"] = windows
        result["load_timing"] = {key: _timing(document, launch, seen[key], windows)
                                 for key, document in (("ax211", ax211), ("e5", e5))}
        if (not result["sha"]["pass"] or
                not all(all(row["covered_sha_windows"].values()) for row in result["load_timing"].values()) or
                not all(result["load_timing"]["ax211"]["observed_positive_intervals_inside_sha"].values())):
            raise ValueError("The logs do not show sustained four-stream load through both SHA transfer windows")
        result["pass"] = True
    except (KeyError, OSError, RuntimeError, TypeError, ValueError, subprocess.TimeoutExpired) as error:
        result["failure"] = str(error)
    if ports_checked:
        try:
            _idle_ports(client, sha_port, load_port)
        except (OSError, RuntimeError) as error:
            result.update({"pass": False, "ports_released": False, "cleanup_error": str(error)})
        else:
            result["ports_released"] = True
    legacy.save_json(save, report, "Supplemental HE160 SHA-256 under TCP P4 uplink load", result)
    return result
