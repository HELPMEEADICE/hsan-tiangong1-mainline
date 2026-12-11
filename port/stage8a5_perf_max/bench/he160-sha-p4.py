"""Measure four concurrent TCP SHA-256 transfers in each direction."""

from argparse import ArgumentParser
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shlex
import socket
import struct
import subprocess
import sys
from threading import Barrier
import time


WIRED = "192.0.2.2"
WLAN = "192.168.77.2"
SIZE = 100 * 1024 * 1024
STREAMS = 4
BLOCK = 256 * 1024
INTERVAL_NS = 250_000_000
IO_TIMEOUT = 20
READY = b"STAGE8A_SHA_P4_READY"
UP = "wlan_to_wired"
DOWN = "wired_to_wlan"


def _transfer(connection, size, payload, started):
    digest = sha256()
    intervals = Counter()
    view = memoryview(payload) if payload is not None else None
    count = 0
    while count < size:
        length = min(BLOCK, size - count)
        if view is None:
            data = connection.recv(length)
            if not data:
                raise RuntimeError(f"TCP closed with {size - count} payload bytes outstanding")
        else:
            # Keep random generation outside the timing window and make each block distinct.
            if length >= 8:
                struct.pack_into("!Q", payload, 0, count)
            data = view[:length]
            connection.sendall(data)
        digest.update(data)
        count += len(data)
        elapsed = max(1, time.perf_counter_ns() - started)
        intervals[(elapsed - 1) // INTERVAL_NS] += len(data)
    return {"bytes": count, "sha256": digest.hexdigest(), "elapsed_ns": elapsed}, intervals


def _phase(pool, sockets, size, payloads, marker):
    control = sockets[min(sockets)]
    sending = payloads is not None
    if sending and control.recv(1) != marker:
        raise RuntimeError("Missing TCP receiver-ready marker")

    started = 0

    def release():
        nonlocal started
        started = time.perf_counter_ns()
        if not sending:
            control.sendall(marker)

    barrier = Barrier(STREAMS + 1, action=release, timeout=IO_TIMEOUT)

    def worker(source):
        barrier.wait()
        return _transfer(sockets[source], size, payloads[source] if sending else None, started)

    jobs = {source: pool.submit(worker, source) for source in sorted(sockets)}
    barrier.wait()
    results = {source: task.result() for source, task in jobs.items()}
    flows = {str(source): result[0] for source, result in results.items()}
    elapsed = max(row["elapsed_ns"] for row in flows.values())
    intervals = []
    for slot in range((elapsed + INTERVAL_NS - 1) // INTERVAL_NS):
        first = slot * INTERVAL_NS
        last = min(elapsed, first + INTERVAL_NS)
        counts = {str(source): result[1][slot] for source, result in results.items()}
        intervals.append({"start_ns": first, "end_ns": last, "flow_bytes": counts,
                          "mbps": 8_000 * sum(counts.values()) / (last - first)})
    return {"flows": flows, "intervals": intervals, "seconds": elapsed / 1e9,
            "mbps": 8_000 * sum(row["bytes"] for row in flows.values()) / elapsed}


def _endpoint(server, address, peer, port, size):
    if not 1 <= port <= 65535 or not 1 <= size <= SIZE:
        raise ValueError("Invalid TCP port or SHA-256 transfer size")
    with ExitStack() as stack:
        sockets = {}
        if server:
            listener = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
            listener.bind((address, port))
            listener.listen(STREAMS)
            listener.settimeout(IO_TIMEOUT)
            print(READY.decode(), flush=True)
        for _ in range(STREAMS):
            if server:
                connection, (remote_ip, source) = listener.accept()
                stack.enter_context(connection)
                if remote_ip != peer or source in sockets:
                    raise RuntimeError(f"Unexpected TCP data connection from {remote_ip}:{source}")
            else:
                connection = stack.enter_context(socket.create_connection(
                    (peer, port), timeout=IO_TIMEOUT, source_address=(address, 0)))
                source = connection.getsockname()[1]
            connection.settimeout(IO_TIMEOUT)
            connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            sockets[source] = connection
        if server:
            listener.close()
        payloads = {source: bytearray(os.urandom(min(size, BLOCK))) for source in sockets}
        with ThreadPoolExecutor(max_workers=STREAMS) as pool:
            up = _phase(pool, sockets, size, None if server else payloads, b"U")
            down = _phase(pool, sockets, size, payloads if server else None, b"D")
        for connection in sockets.values():
            connection.shutdown(socket.SHUT_WR)
        for connection in sockets.values():
            if connection.recv(1):
                raise RuntimeError("TCP delivered extra bytes after the test payload")
    return {"address": address, "peer": peer, "port": port, UP: up, DOWN: down}


def _results(ax211, wired, address, peer, port, size):
    if ((ax211["address"], ax211["peer"], ax211["port"]) != (address, peer, port) or
            (wired["address"], wired["peer"], wired["port"]) != (peer, address, port)):
        raise ValueError("The SHA-256 endpoints reported unexpected TCP bindings")
    flow_ids = set(ax211[UP]["flows"])
    if len(flow_ids) != STREAMS or not all(1 <= int(source) <= 65535 for source in flow_ids):
        raise ValueError("The SHA-256 exchange did not use four distinct TCP source ports")
    verified = True
    for direction in (UP, DOWN):
        local, remote = ax211[direction], wired[direction]
        if set(local["flows"]) != flow_ids or set(remote["flows"]) != flow_ids:
            raise ValueError("The endpoints did not report the same four TCP flows")
        for source in flow_ids:
            a, b = local["flows"][source], remote["flows"][source]
            verified &= (a["bytes"] == b["bytes"] == size and a["sha256"] == b["sha256"]
                         and len(a["sha256"]) == 64)
    concurrent = {}
    for direction, endpoint in ((UP, wired), (DOWN, ax211)):
        concurrent[direction] = sum(all(row["flow_bytes"][source] > 0 for source in flow_ids)
                                    for row in endpoint[direction]["intervals"])
    return {"pass": verified and all(concurrent.values()), "hashes_match": verified,
            "bytes_per_flow_per_direction": size, "source_ports": sorted(map(int, flow_ids)),
            "receiver_mbps": {UP: wired[UP]["mbps"], DOWN: ax211[DOWN]["mbps"]},
            "receiver_intervals_with_four_flows": concurrent, "ax211": ax211, "wired": wired}


def _hardware_flows(raw, address, peer, port, expected_ports):
    found = set()
    for row in raw.decode("ascii", errors="replace").splitlines():
        if row.split()[:4] != ["ipv4", "2", "tcp", "6"] or "[HW_OFFLOAD]" not in row.split():
            continue
        fields = re.findall(r"\b(src|dst|sport|dport)=([^ ]+)", row)
        if [name for name, _ in fields] != ["src", "dst", "sport", "dport"] * 2:
            continue
        forward, reverse = (dict(fields[:4]), dict(fields[4:]))
        source = forward["sport"]
        if (source.isdecimal() and int(source) in expected_ports and
                forward == {"src": address, "dst": peer, "sport": source, "dport": str(port)} and
                reverse == {"src": peer, "dst": address, "sport": str(port), "dport": source}):
            found.add(int(source))
    return sorted(found)


def probe(guard, legacy, perf, client, report, port, address, *, size=SIZE, directory=None):
    """Run after the sealed fixture and AX211 HE160 association have been verified."""
    if (address, legacy.WIRED) != (WLAN, WIRED):
        raise ValueError("The SHA-256 P4 trial requires the sealed HE160 fixture addresses")
    if not 1 <= port <= 65535 or not 1 <= size <= SIZE:
        raise ValueError("Invalid TCP port or SHA-256 transfer size")
    args = (str(port), str(size))
    path = Path(__file__).resolve()
    server = shlex.join(("/usr/bin/timeout", "-k", "2", "100", "/usr/bin/python", "-u", "-c",
                         path.read_text(encoding="utf-8"), "server", WIRED, WLAN, *args))
    command = (sys.executable, "-u", str(path), "client", WLAN, WIRED, *args)
    save = perf.routed.save
    wait_peer = perf.routed.forward.wait_peer
    conntrack = ("awk '$1==\"ipv4\" && $3==\"tcp\" && $4==6 { "
                 f"if (index($0, \"src={WLAN} dst={WIRED} \") && index($0, \"dport={port} \")) print $0 "
                 "}' /proc/net/nf_conntrack")
    flow_samples = []
    with client.get_transport().open_session(timeout=5) as channel:
        channel.set_combine_stderr(True)
        channel.exec_command(server)
        wait_peer(channel, report, READY, timeout=10)
        with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as local:
            try:
                started = time.monotonic()
                for offset in (2, 5):
                    try:
                        local.wait(timeout=max(0, started + offset - time.monotonic()))
                        break
                    except subprocess.TimeoutExpired:
                        try:
                            raw = guard(conntrack, timeout=4)
                        except (OSError, RuntimeError, TimeoutError) as error:
                            save(report, f"HE160 P4 SHA conntrack at +{offset}s unavailable", str(error).encode())
                            continue
                        save(report, f"HE160 P4 SHA conntrack at +{offset}s", raw)
                        flow_samples.append((offset, raw))
                deadline = started + 102
                while True:
                    try:
                        output, error = local.communicate(timeout=min(15, max(0, deadline - time.monotonic())))
                        break
                    except subprocess.TimeoutExpired:
                        if time.monotonic() >= deadline:
                            raise
                        guard("cat /proc/uptime")
            finally:
                if local.poll() is None:
                    local.kill()
                    local.communicate()
        if local.returncode:
            save(report, "HE160 P4 SHA AX211 failure", output + error)
            raise RuntimeError("HE160 P4 SHA TCP exchange failed on AX211")
        remote = wait_peer(channel, report, timeout=15)
    if directory is not None:
        for end, data in (("ax211", output), ("e5", remote)):
            (Path(directory) / f"he160-sha-p4-{port}-{end}.json").write_bytes(data.strip() + b"\n")
    result = _results(json.loads(output), json.loads(remote.splitlines()[-1]), WLAN, WIRED, port, size)
    result["offload_samples"] = [
        {"second": offset, "hardware_source_ports": _hardware_flows(raw, WLAN, WIRED, port, result["source_ports"])}
        for offset, raw in flow_samples
    ]
    legacy.save_json(save, report, "HE160 bidirectional SHA-256 over four TCP flows", result)
    if not result["pass"]:
        raise RuntimeError("HE160 P4 SHA bytes, hashes, or concurrent receiver progress did not verify")
    return result


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("role", choices=("server", "client"))
    parser.add_argument("address")
    parser.add_argument("peer")
    parser.add_argument("port", type=int)
    parser.add_argument("size", type=int, nargs="?", default=SIZE)
    options = parser.parse_args()
    value = _endpoint(options.role == "server", options.address, options.peer, options.port, options.size)
    print(json.dumps(value, separators=(",", ":")), flush=True)


if __name__ == "__main__":
    main()
