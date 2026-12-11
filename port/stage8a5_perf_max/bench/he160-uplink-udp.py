"""Measure one-way HE160 uplink UDP in the authorized sealed DBDC fixture."""

import json
from pathlib import Path
import re
import subprocess
import time


OFFERS_MBPS = (700, 850, 930)
DURATION = 10
DATAGRAM_BYTES = 1472
WLAN = "192.168.77.2"
WIRED = "192.0.2.2"
CONNTRACK = "/proc/net/nf_conntrack"


def _e5_udp_stats(client, save, report, label):
    _, stdout, stderr = client.exec_command("awk '/^Udp:/{print}' /proc/net/snmp", timeout=5)
    with stdout.channel:
        raw = stdout.read()
        status = stdout.channel.recv_exit_status()
        save(report, label, raw + stderr.read())
    if status:
        return {}
    try:
        names, values = [row.split()[1:] for row in raw.splitlines() if row.startswith(b"Udp:")]
        return {name.decode("ascii"): int(value) for name, value in zip(names, values, strict=True)}
    except (UnicodeError, ValueError):
        return {}


def _udp_conntrack(raw, port, source_port):
    original = re.compile(
        rb"^ipv4\s+\d+\s+udp\s+17\s+(?:\d+\s+)?src=192\.168\.77\.2 dst=192\.0\.2\.2 "
        rb"sport=" + str(source_port).encode() + rb" dport=" + str(port).encode() + rb"(?: |$)")
    rows = [row for row in raw.splitlines() if original.match(row)]
    if any(b"[HW_OFFLOAD]" in row for row in rows):
        return "hardware"
    if any(b"[OFFLOAD]" in row for row in rows):
        return "software_offload"
    return "tracked" if rows else "not_observed"


def _measurements(windows, wired, port, streams, result):
    """Validate both final JSON streams and take loss from the actual receiver."""
    try:
        start_client, start_server = windows["start"], wired["start"]
        clients, servers = start_client["connected"], start_server["connected"]
        client_tuples = {(c["local_host"], c["local_port"], c["remote_host"], c["remote_port"])
                         for c in clients}
        server_tuples = {(c["remote_host"], c["remote_port"], c["local_host"], c["local_port"])
                         for c in servers}
        if (len(clients) != streams or len(servers) != streams or len(client_tuples) != streams
                or client_tuples != server_tuples
                or any(local != WLAN or remote != WIRED or destination != port
                       or type(source) is not int or not 1 <= source <= 65535
                       for local, source, remote, destination in client_tuples)):
            raise ValueError(f"Expected {streams} matching, distinct connected UDP test tuples")
        if start_client["cookie"] != start_server["cookie"]:
            raise ValueError("The UDP endpoints reported different iperf3 run cookies")
        for start in (start_client, start_server):
            test = start["test_start"]
            if (test["protocol"] != "UDP" or test["num_streams"] != streams or test["reverse"]
                    or test["blksize"] != DATAGRAM_BYTES or test["duration"] != DURATION):
                raise ValueError("Unexpected UDP test settings")
        if start_client["test_start"]["target_bitrate"] != result["per_stream_offered_bps"]:
            raise ValueError("Windows UDP offer differs from the requested per-stream bitrate")
        sent = windows["end"]["sum_sent"]
        received = wired["end"]["sum_received"]
        source_ports = sorted(connection[1] for connection in client_tuples)
        result.update(
            source_ports=source_ports,
            sender_mbps=sent["bits_per_second"] / 1e6,
            receiver_mbps=received["bits_per_second"] / 1e6,
            sender_bytes=sent["bytes"], receiver_bytes=received["bytes"],
            sender_packets=sent["packets"], receiver_reported_packets=received["packets"],
            receiver_received_packets=received["packets"] - received["lost_packets"],
            lost_packets=received["lost_packets"], lost_percent=received["lost_percent"],
            jitter_ms=received["jitter_ms"],
        )
        if streams == 1:
            result["source_port"] = source_ports[0]
    except (KeyError, TypeError, ValueError) as error:
        result["incomplete"] = str(error)


def probe(guard, perf, client, report, directory, first_port, *, p1=True, p4=False, observe_p4=None):
    """Run after sealed HE160 WPA, address, route and fw4 fixture qualification."""
    cases = [(index, offer, 1) for index, offer in enumerate(OFFERS_MBPS)] if p1 else []
    if p4:
        cases.append((len(OFFERS_MBPS), 930, 4))
    if not cases or type(first_port) is not int or not 1024 <= first_port <= 65535 - cases[-1][0]:
        raise ValueError("Expected available consecutive ports for the selected UDP diagnostics")
    if perf.tcp.LAN_ADDRESS != WIRED or perf.tcp.WLAN_ADDRESS != WLAN:
        raise ValueError("UDP test requires the sealed 5 GHz WLAN and E5 fixture addresses")
    directory = Path(directory)
    save = perf.routed.save
    results = []
    for index, offer, streams in cases:
        port = first_port + index
        label = f"he160-udp-up-{offer}m" + ("-p4" if streams == 4 else "")
        per_stream_bps = offer * 1_000_000 // streams
        client_log = directory / f"{label}-client.jsonl"
        server_log = directory / f"{label}-server.jsonl"
        command = ("iperf3", "-4", "-u", "-c", WIRED, "-B", WLAN, "-p", str(port),
                   "-t", str(DURATION), "-P", str(streams), "-b", str(per_stream_bps), "-l", str(DATAGRAM_BYTES),
                   "-i", "1", "--json-stream", "--forceflush")
        # Collect original WLAN→wired UDP tuples before matching actual client ports.
        conntrack = (f"test -r {CONNTRACK} && awk '$1==\"ipv4\" && $3==\"udp\" && $4==17 {{ "
                     f"i=($5 ~ /^[0-9]+$/ ? 6 : 5); if ($i==\"src={WLAN}\" && "
                     f"$(i+1)==\"dst={WIRED}\" && $(i+3)==\"dport={port}\") print; }}' {CONNTRACK}")
        samples = []
        save(report, f"{label} command", subprocess.list2cmdline(command).encode())
        with perf.iperf_server(client, report, port) as server, client_log.open("xb") as output:
            e5_before = _e5_udp_stats(client, save, report, f"{label} E5 UDP counters before")
            with subprocess.Popen(command, stdout=output, stderr=subprocess.STDOUT) as process:
                started = time.monotonic()
                try:
                    for offset in (3, 7):
                        time.sleep(max(0, started + offset - time.monotonic()))
                        if process.poll() is not None:
                            break
                        raw = guard(conntrack)
                        save(report, f"{label} conntrack at +{offset}s", raw)
                        samples.append((offset, raw))
                        if observe_p4 and streams == 4 and offset == 7 and process.poll() is None:
                            save(report, f"{label} active EQM at +{offset}s", observe_p4(guard))
                    process.wait(timeout=max(0.1, started + 19 - time.monotonic()))
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
                finally:
                    if process.poll() is None:
                        process.kill()
                        process.wait(timeout=5)
            server_code = perf.read_server(server, server_log)
            e5_after = _e5_udp_stats(client, save, report, f"{label} E5 UDP counters after")
        windows, wired = perf.parse_stream(client_log), perf.parse_stream(server_log)
        result = {"offered_mbps": offer, "streams": streams, "per_stream_offered_bps": per_stream_bps,
                  "destination_port": port, "duration_seconds": DURATION,
                  "udp_payload_bytes": DATAGRAM_BYTES, "windows_exit": process.returncode,
                  "wired_exit": server_code, "windows_final": "end" in windows, "wired_final": "end" in wired}
        result["e5_global_udp_delta"] = {key: value - e5_before[key] for key, value in e5_after.items()
                                         if key in e5_before and value >= e5_before[key]}
        _measurements(windows, wired, port, streams, result)
        if "source_ports" in result:
            result["offload_samples"] = []
            for offset, raw in samples:
                statuses = {source: _udp_conntrack(raw, port, source) for source in result["source_ports"]}
                sample = {"second": offset, "hardware_streams": sum(status == "hardware" for status in statuses.values()),
                          "streams": [{"source_port": source, "status": status} for source, status in statuses.items()]}
                if streams == 1:
                    sample["status"] = statuses[result["source_port"]]
                result["offload_samples"].append(sample)
        result["complete"] = ("incomplete" not in result and process.returncode == server_code == 0 and
                              result["sender_packets"] > 0)
        save(report, f"{label} summary", json.dumps(result, indent=2).encode())
        results.append(result)
    return results
