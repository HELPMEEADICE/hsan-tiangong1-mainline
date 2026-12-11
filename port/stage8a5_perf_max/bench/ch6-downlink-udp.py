"""Measure one-way CH6 UDP downlink on the sealed routed WPA fixture."""

from contextlib import nullcontext
import json
from pathlib import Path
import subprocess


WLAN = "192.168.78.2"
WIRED = "192.0.2.2"
DURATION = 10
DATAGRAM_BYTES = 1472
OFFERS_MBPS = (25, 100)


def _command(port, offer):
    return ("iperf3", "-4", "-u", "-R", "-c", WIRED, "-B", WLAN, "-p", str(port),
            "-t", str(DURATION), "-P", "1", "-b", str(offer * 1_000_000), "-l", str(DATAGRAM_BYTES),
            "-i", "1", "--json-stream", "--forceflush")


def _summary(windows, wired, port, offer):
    win_start, e5_start = windows["start"], wired["start"]
    wlan_flow, = win_start["connected"]
    e5_flow, = e5_start["connected"]
    source_port = wlan_flow["local_port"]
    if (not 1 <= source_port <= 65535 or
            (wlan_flow["local_host"], wlan_flow["remote_host"], wlan_flow["remote_port"]) != (WLAN, WIRED, port) or
            (e5_flow["remote_host"], e5_flow["remote_port"], e5_flow["local_host"], e5_flow["local_port"]) !=
            (WLAN, source_port, WIRED, port)):
        raise ValueError("Unexpected CH6 downlink UDP endpoint tuple")
    if not win_start["cookie"] or win_start["cookie"] != e5_start["cookie"]:
        raise ValueError("The UDP endpoints reported different iperf3 run cookies")
    for start in (win_start, e5_start):
        test = start["test_start"]
        if (test["protocol"], test["num_streams"], test["reverse"], test["blksize"],
                test["duration"], test["target_bitrate"]) != ("UDP", 1, 1, DATAGRAM_BYTES, DURATION, offer * 1_000_000):
            raise ValueError("Unexpected reverse UDP test settings")

    sent = wired["end"]["sum_sent"]
    received = windows["end"]["sum_received"]
    if (not sent["sender"] or received["sender"] or sent["seconds"] <= 0 or received["seconds"] <= 0 or
            sent["packets"] <= 0 or sent["bytes"] != sent["packets"] * DATAGRAM_BYTES or
            received["bytes"] < 0 or received["bytes"] % DATAGRAM_BYTES):
        raise ValueError("The UDP endpoints did not report valid local sender and receiver totals")
    delivered = received["bytes"] // DATAGRAM_BYTES
    return {"wlan_port": source_port,
            "sender_mbps": sent["bits_per_second"] / 1e6, "receiver_mbps": received["bits_per_second"] / 1e6,
            "sender_seconds": sent["seconds"], "receiver_seconds": received["seconds"],
            "sender_bytes": sent["bytes"], "receiver_bytes": received["bytes"],
            "sender_packets": sent["packets"], "receiver_received_packets": delivered,
            "receiver_sequence_lost_packets": received["lost_packets"],
            "receiver_sequence_loss_percent": received["lost_percent"], "jitter_ms": received["jitter_ms"],
            # Sequence loss can omit the sender's final unobserved tail.
            "endpoint_packet_gap": sent["packets"] - delivered,
            "receiver_intervals_mbps": [row["sum"]["bits_per_second"] / 1e6 for row in windows["intervals"]
                                        if not row["sum"]["sender"] and not row["sum"].get("omitted")]}


def probe(perf, client, report, directory, first_port, *, window=None):
    """Call only after CH6 association, WPA authorization and sealed routing checks."""
    if (perf.tcp.WLAN_ADDRESS, perf.tcp.LAN_ADDRESS) != (WLAN, WIRED):
        raise ValueError("CH6 UDP needs the sealed CH6 WLAN and E5 fixture addresses")
    if type(first_port) is not int or not 1024 <= first_port <= 65535 - (len(OFFERS_MBPS) - 1):
        raise ValueError("Expected two available consecutive non-privileged E5 ports")
    save = perf.routed.save
    directory = Path(directory)
    results = []
    for index, offer in enumerate(OFFERS_MBPS):
        port = first_port + index
        label = f"ch6-udp-down-{offer}m"
        client_log = directory / f"{label}-client.jsonl"
        server_log = directory / f"{label}-server.jsonl"
        command = _command(port, offer)
        save(report, f"{label} command", subprocess.list2cmdline(command).encode())
        with (window(label) if window else nullcontext()), \
                perf.iperf_server(client, report, port) as server, client_log.open("xb") as output:
            try:
                windows_code = subprocess.run(command, stdout=output, stderr=subprocess.STDOUT,
                                              timeout=DURATION + 10).returncode
            except subprocess.TimeoutExpired:
                windows_code = None
            wired_code = perf.read_server(server, server_log)

        result = {"offered_mbps": offer, "destination_port": port, "duration_seconds": DURATION,
                  "udp_payload_bytes": DATAGRAM_BYTES, "windows_exit": windows_code, "wired_exit": wired_code,
                  "complete": False}
        windows, wired = perf.parse_stream(client_log), perf.parse_stream(server_log)
        try:
            result.update(_summary(windows, wired, port, offer))
        except (KeyError, TypeError, ValueError) as error:
            result["incomplete"] = str(error)
        else:
            result["complete"] = windows_code == wired_code == 0
        save(report, f"{label} summary", json.dumps(result, indent=2).encode())
        results.append(result)
    return results
