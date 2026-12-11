"""Compare SHA-256 for random TCP payloads on the RAM-only GEMAC2 fixture."""

from argparse import ArgumentParser
from contextlib import nullcontext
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
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
MIB = 1024 * 1024
PEER_LIMIT = 28
BOARD_LIMIT = 20
DIGEST = re.compile(r"[0-9a-f]{64}")
MMAP_RECEIPT = re.compile(rb"(?m)^WIRED_RECV_MMAP (\d+) (\d+) (\d+) (\d+) (\d+)\r?$")

E5_PEER = r"""
import hashlib
import json
import os
import socket
import sys
import time

mode, address, expected_peer, port, length, *flags = sys.argv[1:]
port, length = int(port), int(length)
digest = hashlib.sha256()
prepared = None
if flags == ["prehashed"] and mode == "send":
    prepared = os.urandom(length)
    digest.update(prepared)
count = 0
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.settimeout(12)
    listener.bind((address, port))
    listener.listen(1)
    print("WIRED_INTEGRITY_READY", flush=True)
    connection, peer = listener.accept()
    with connection:
        if peer[0] != expected_peer:
            raise RuntimeError(f"Expected fixture peer {expected_peer}, received {peer[0]}")
        connection.settimeout(8)
        start = time.perf_counter_ns()
        if mode == "send":
            if prepared is not None:
                connection.sendall(prepared)
                count = len(prepared)
            else:
                while count < length:
                    block = os.urandom(min(65536, length - count))
                    connection.sendall(block)
                    digest.update(block)
                    count += len(block)
            connection.shutdown(socket.SHUT_WR)
        else:
            while count <= length:
                block = connection.recv(min(65536, length + 1 - count))
                if not block:
                    break
                digest.update(block)
                count += len(block)
        elapsed = (time.perf_counter_ns() - start) / 1000000000
if elapsed <= 0:
    raise RuntimeError("E5 performance counter did not advance")
print(json.dumps({"role": mode, "bytes": count, "sha256": digest.hexdigest(),
                  "seconds": elapsed, "mbps": count * 8 / elapsed / 1000000}))
if count != length:
    raise SystemExit("TCP payload length differs from the expected byte count")
"""

BOARD_TRANSFER = r"""
set -eu
mode=$1
address=$2
port=$3
payload=$4
limit=$5
seconds=$6
sender=
sink=
close_children() {
    status=$?
    trap - EXIT
    for pid in $sender $sink; do
        if kill -0 "$pid" 2>/dev/null; then
            if test -r "/proc/$pid/environ" &&
                tr '\000' '\n' < "/proc/$pid/environ" 2>/dev/null |
                    grep -qx "HSAN_WIRED_INTEGRITY=$HSAN_WIRED_INTEGRITY" &&
                kill -KILL "$pid" 2>/dev/null; then
                :
            elif kill -0 "$pid" 2>/dev/null; then
                status=1
                continue
            fi
        fi
        wait "$pid" 2>/dev/null || true
        if test -r "/proc/$pid/environ" &&
            tr '\000' '\n' < "/proc/$pid/environ" 2>/dev/null |
                grep -qx "HSAN_WIRED_INTEGRITY=$HSAN_WIRED_INTEGRITY"; then
            status=1
        fi
    done
    exit "$status"
}
trap close_children EXIT
trap 'exit 1' HUP INT TERM
if test "$mode" = sendfile; then
    "$payload.sendfile" "$port" "$limit" < "$payload" > /dev/null &
elif test "$mode" = recv-mmap; then
    "$payload.recv-mmap" "$port" "$limit" "${payload%/*}" "$7" &
elif test "$mode" = send; then
    nc "$address" "$port" < "$payload" > /dev/null &
else
    mkfifo "$payload.fifo"
    head -c "$limit" < "$payload.fifo" > "$payload" &
    sink=$!
    nc "$address" "$port" < /dev/null > "$payload.fifo" &
fi
sender=$!
ticks=0
while kill -0 "$sender" 2>/dev/null || { test -n "$sink" && kill -0 "$sink" 2>/dev/null; }; do
    if test "$ticks" -ge "$seconds"; then
        printf '%s\n' 'Wired integrity board transfer timed out' >&2
        exit 124
    fi
    sleep 1
    ticks=$((ticks + 1))
done
wait "$sender"
sender=
if test -n "$sink"; then
    wait "$sink"
    sink=
fi
"""


def file_digest(guard, path, size):
    output = guard(f"wc -c < {path}; sha256sum {path}", timeout=15)
    counts = re.findall(rb"(?m)^[ \t]*(\d+)[ \t]*\r?$", output)
    digests = re.findall(rb"(?m)^([0-9a-f]{64})  " + re.escape(path.encode()) + rb"\r?$", output)
    if counts != [str(size).encode()] or len(digests) != 1:
        raise RuntimeError("Board payload length or SHA-256 output is invalid")
    return {"bytes": size, "sha256": digests[0].decode()}


def tx_counters(guard):
    output = guard("ethtool -S eth1")
    return {key.decode(): int(value) for key, value in re.findall(
        rb"(?m)^\s+(pie_tx_(?:paged_skb_posted|ipv4_tcp_csum)):\s+(\d+)\r?$", output)}


def mmap_receipt(output, size):
    matches = MMAP_RECEIPT.findall(output)
    if len(matches) != 1:
        raise RuntimeError("Board mmap receive requires one exact-length EOF receipt")
    count, start_s, start_ns, end_s, end_ns = map(int, matches[0])
    elapsed_ns = (end_s - start_s) * 1_000_000_000 + end_ns - start_ns
    if (count != size or not (0 <= start_ns < 1_000_000_000 and 0 <= end_ns < 1_000_000_000)
            or not 0 < elapsed_ns <= BOARD_LIMIT * 1_000_000_000):
        raise RuntimeError("Board mmap receive byte count or timing is invalid")
    return {"transfer_bytes": count, "eof_verified": True, "seconds": elapsed_ns / 1_000_000_000,
            "mbps": count * 8000 / elapsed_ns, "timing_scope": "before connect through verified socket EOF"}


def move_payload(guard, client, wired, directory, path, token, port, size, board_sends,
                 use_sendfile=False, use_recv_mmap=False, recv_cpu=None):
    source, target = wired["WIRED"], wired["BOARD"]
    direction = "cpu-to-e5" if board_sends else "e5-to-cpu"
    listener_check = f"ss -H -ltn 'sport = :{port}'"
    status, data, diagnostic = wired["e5_command"](client, listener_check)
    if status or data.strip():
        raise RuntimeError(f"E5 port {port} unavailable. {(data + diagnostic).decode(errors='replace')}")
    role = "receive" if board_sends else "send"
    peer_command = join(("/usr/bin/timeout", "-k", "2", str(PEER_LIMIT), "/usr/bin/python", "-B", "-u", "-c",
                         E5_PEER, role, source, target, str(port), str(size))
                        + (("prehashed",) if use_recv_mmap else ()))
    if board_sends:
        mode = "sendfile" if use_sendfile else "send"
    else:
        mode = "recv-mmap" if use_recv_mmap else "receive"
    limit = size if use_sendfile or use_recv_mmap else size + 1
    board_command = join(("env", f"HSAN_WIRED_INTEGRITY={token}", "sh", f"{path}.sh",
                          mode, source, str(port), path, str(limit), str(BOARD_LIMIT))
                         + ((str(recv_cpu) if recv_cpu is not None else "-",) if use_recv_mmap else ()))
    if board_sends:
        board = file_digest(guard, path, size)
    before = tx_counters(guard) if use_sendfile else {}
    try:
        with (client.get_transport().open_session(timeout=5) as channel,
              (directory / f"{direction}-e5.log").open("xb") as log):
            channel.settimeout(PEER_LIMIT + 5)
            channel.set_combine_stderr(True)
            channel.exec_command(peer_command)
            with channel.makefile("rb") as stream:
                try:
                    marker = stream.readline()
                    log.write(marker)
                    if marker.strip() != b"WIRED_INTEGRITY_READY":
                        raise RuntimeError(f"E5 listener failed before {direction}")
                    board_output = guard(board_command, timeout=BOARD_LIMIT + 10)
                finally:
                    raw = stream.read()
                    log.write(raw)
                    exit_code = channel.recv_exit_status()
                    log.write(f"exit={exit_code}\n".encode())
    finally:
        status, data, diagnostic = wired["e5_command"](client, listener_check)
        (directory / f"{direction}-e5-cleanup.log").write_bytes(data + diagnostic + f"exit={status}\n".encode())
        if status or data.strip():
            raise RuntimeError(f"E5 listener cleanup could not be verified on port {port}")
    if exit_code:
        raise RuntimeError(f"E5 endpoint failed during {direction}; see its log")
    e5 = json.loads(raw)
    if not board_sends:
        board = file_digest(guard, path, size)
    path_name = {"sendfile": "RAM file to TCP via sendfile(2)",
                 "send": "RAM file to TCP via nc", "receive": "TCP to RAM file via nc",
                 "recv-mmap": "TCP directly to mapped tmpfs file via recv(2)"}[mode]
    record = {"direction": direction, "port": port, "board_path": path_name, "board": board, "e5": e5}
    if use_recv_mmap:
        board.update(mmap_receipt(board_output, size), cpu=recv_cpu)
        e5["timing_scope"] = "after accept through shutdown, with payload generated and hashed before listen"
    if use_sendfile:
        after = tx_counters(guard)
        if before.keys() != after.keys() or any(after[key] < value for key, value in before.items()):
            raise RuntimeError("Board TX counters changed identity or went backwards")
        record["board_tx_counter_deltas"] = {key: after[key] - value for key, value in before.items()}
    (directory / f"{direction}.json").write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    if (e5["role"] != role or e5["bytes"] != size or not DIGEST.fullmatch(e5["sha256"])
            or e5["sha256"] != board["sha256"]):
        raise RuntimeError(f"TCP byte count or SHA-256 mismatch during {direction}")
    return record


def qualify(guard, client, wired, directory, result, ram, token, args,
            sendfile_helper=None, recv_mmap_helper=None):
    size = args.mib * MIB
    board, endpoint = wired["BOARD"], wired["WIRED"]
    image = wired["IMAGE"]
    requirements = (
        f"grep -Fx {image} /etc/hsan-stage8a4-release && "
        'test "$(cat /sys/class/net/eth1/carrier)" = 1 && '
        'test "$(cat /sys/class/net/eth1/speed)" = 1000 && '
        'test "$(cat /sys/class/net/eth1/duplex)" = full && '
        f"ip -4 route get {endpoint} from {board} | grep -F 'dev br-lan.1' && "
        "grep -E '^[^ ]+ /tmp tmpfs ' /proc/mounts && "
        f"df -k /tmp | awk 'NR == 2 && $4 >= {args.mib * 1024 + 8192} {{ ok=1 }} END {{ exit !ok }}' && "
        f"awk '/^MemAvailable:/ && $2 >= {args.mib * 1024 + 8192} {{ ok=1 }} END {{ exit !ok }}' /proc/meminfo && "
        "command -v nc dd mkfifo head sha256sum wc && "
        'test "$(printf ab | head -c 1)" = a && cat /proc/cmdline && '
        "(nc --help 2>&1 || true)"
    )
    (directory / "board-identity.log").write_bytes(guard(requirements))
    (directory / "tx-feature-inheritance.log").write_bytes(guard(
        'for dev in eth1 br-lan br-lan.1; do printf "\n[%s]\n" "$dev"; ethtool -k "$dev" 2>&1 || true; done'
    ))
    watchdog = wired["watchdog"]
    result["boot_id"] = watchdog(guard, directory / "watchdog-before.log")
    guard(f"umask 077 && mkdir {ram}")
    path = f"{ram}/payload"
    try:
        # Stage without literal newlines in the interactive serial command.
        encoded = BOARD_TRANSFER.replace("\\", "\\\\").replace("\n", "\\n")
        uploaded = guard(f"printf '%b' {quote(encoded)} > {path}.sh && sh -n {path}.sh && sha256sum {path}.sh")
        expected = f"{sha256(BOARD_TRANSFER.encode()).hexdigest()}  {path}.sh".encode()
        if expected not in uploaded.splitlines():
            raise RuntimeError("Board transfer shell SHA-256 differs")
        if sendfile_helper is not None or recv_mmap_helper is not None:
            stage = run_path(str(HERE / "run-gemac3-loop.py"))["stage"]
            if sendfile_helper is not None:
                stage(guard, f"{path}.sendfile", sendfile_helper, executable=True)
            if recv_mmap_helper is not None:
                stage(guard, f"{path}.recv-mmap", recv_mmap_helper, executable=True)
        guard(f"dd if=/dev/urandom of={path} bs={MIB} count={args.mib}", timeout=25)
        result["cases"].append(move_payload(guard, client, wired, directory, path, token,
                                            args.port, size, board_sends=True,
                                            use_sendfile=sendfile_helper is not None))
        if (sendfile_helper is not None and (result["candidate"] in ("r35", "r36", "r39", "r40", "r41") or
                (result["candidate"] in ("r18", "r25", "r30", "r32") and result["candidate_setting"] == "on"))):
            deltas = result["cases"][-1]["board_tx_counter_deltas"]
            if not all(deltas.get(key, 0) > 0 for key in ("pie_tx_paged_skb_posted", "pie_tx_ipv4_tcp_csum")):
                raise RuntimeError("The candidate did not report paged and checksum TX descriptors during sendfile")
        guard(f"rm -f {path} && test ! -e {path}")
        rx_mask = "/sys/class/net/eth1/queues/rx-0/rps_cpus"
        with wired["temporary_rps"](guard, args.rx_rps_cpu):
            if args.rx_rps_cpu is not None:
                (directory / "ingress-rps-active.log").write_bytes(guard(f"cat {rx_mask}"))
            result["cases"].append(move_payload(guard, client, wired, directory, path, token,
                                                args.port + 1, size, board_sends=False,
                                                use_recv_mmap=recv_mmap_helper is not None, recv_cpu=args.recv_cpu))
        if args.rx_rps_cpu is not None:
            (directory / "ingress-rps-restored.log").write_bytes(guard(f"cat {rx_mask}"))
        if result["candidate"] == "r41" and args.mib == 64:
            raw = guard("ethtool -S eth1 | grep -F pie_rx_slot0_")
            (directory / "slot0-rotation.log").write_bytes(raw)
            counters = {name.decode(): int(value) for name, value in
                        re.findall(rb"(?m)^\s*pie_rx_slot0_(\w+): (\d+)\r?$", raw)}
            if counters != {"flips": 64, "verified_base": 32, "verified_extra": 32,
                            "old_touched": 0, "bad_address": 0, "stale": 0}:
                raise RuntimeError("Expected 64 verified RX DMA address rotations with no marker failures")
            result["slot0_rotation"] = counters
    finally:
        try:
            guard(f"rm -f {path} {path}.fifo {path}.sh {path}.sendfile {path}.sendfile.gz "
                  f"{path}.recv-mmap {path}.recv-mmap.gz && "
                  f"rmdir {ram} && test ! -e {ram}")
        finally:
            if watchdog(guard, directory / "watchdog-after.log") != result["boot_id"]:
                raise RuntimeError("The board rebooted during the integrity test")


def load_arm_helper(parser, flag, path, maximum):
    if path is None:
        return None
    try:
        with path.open("rb") as file:
            helper = file.read(maximum + 1)
    except OSError as error:
        parser.error(f"cannot open {flag} helper ({error})")
    if (not 52 <= len(helper) <= maximum or helper[:7] != b"\x7fELF\x01\x01\x01"
            or helper[16:20] != b"\x02\x00\x28\x00"):
        parser.error(f"{flag} requires a little-endian ARM ELF executable up to {maximum} bytes")
    return helper


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=int, required=True)
    parser.add_argument("--mib", type=int, choices=(16, 64), default=16)
    parser.add_argument("--port", type=int, default=6340, help="first of two E5 listener ports")
    parser.add_argument("--tcp-sendfile", type=Path, metavar="ARM_ELF",
                        help="use the compiled wired-sendfile.c helper for CPU-to-E5 TCP")
    parser.add_argument("--tcp-recv-mmap", type=Path, metavar="ARM_ELF",
                        help="use the compiled wired-recv-mmap.c helper for E5-to-CPU TCP")
    parser.add_argument("--recv-cpu", type=int, choices=(0, 1),
                        help="pin the mmap receiver to one of the two board CPUs")
    parser.add_argument("--rx-rps-cpu", type=int, choices=(0, 1),
                        help="temporarily steer GEMAC2 RX processing to one board CPU for the ingress check")
    candidates = parser.add_mutually_exclusive_group()
    candidates.add_argument("--r11", choices=("off", "on"))
    candidates.add_argument("--r18", choices=("off", "on"))
    candidates.add_argument("--r21", choices=("off", "on"))
    candidates.add_argument("--r22", choices=("on",))
    candidates.add_argument("--r24", choices=("off", "on"))
    candidates.add_argument("--r25", choices=("off", "on"))
    candidates.add_argument("--r27", choices=("off", "on"))
    candidates.add_argument("--r28", choices=("on",))
    candidates.add_argument("--r30", choices=("on",))
    candidates.add_argument("--r32", choices=("on",))
    candidates.add_argument("--r35", choices=("off", "on"))
    candidates.add_argument("--r36", choices=("off", "on", "align", "both"))
    candidates.add_argument("--r39", choices=("off", "on"))
    candidates.add_argument("--r40", choices=("off", "on"))
    candidates.add_argument("--r41", choices=("on",))
    parser.add_argument("--password-stdin", action="store_true")
    args = parser.parse_args()
    if args.run < 1 or not 1024 <= args.port <= 65534:
        parser.error("use a positive run number and two unprivileged listener ports")
    if args.recv_cpu is not None and args.tcp_recv_mmap is None:
        parser.error("--recv-cpu requires --tcp-recv-mmap")
    sendfile_helper = load_arm_helper(parser, "--tcp-sendfile", args.tcp_sendfile, 4096)
    recv_mmap_helper = load_arm_helper(parser, "--tcp-recv-mmap", args.tcp_recv_mmap, 8192)
    wired = run_path(str(HERE / "run-wired.py"))
    out = wired["OUT"]
    stem = f"wired-integrity-{args.run}"
    directory = out / stem
    if directory.exists() or (out / f"{stem}-uart.log").exists():
        parser.error("choose a run number with no existing evidence")
    credential = sys.stdin.readline().rstrip("\r\n") if args.password_stdin else getpass("E5 SSH password: ")
    if not credential:
        parser.error("an E5 SSH password is required")

    session = run_path(str(ROOT / "port/stage8a2_openwrt_ram/bench/ram_session.py"))["session"]
    bench = run_path(str(HERE / "sealed-bench.py"))
    direct = run_path(str(ROOT / "port/stage8a4_openwrt_ram/bench/direct-luci.py"))
    connect = run_path(str(ROOT / "tools/remote.py"))["connect"]
    if (direct["HOST"], direct["SOURCE"], direct["INTERFACE"]) != (wired["BOARD"], wired["WIRED"], wired["NIC"]):
        raise RuntimeError("The sealed direct fixture addresses changed")
    variant = next((name for name in ("r11", "r18", "r21", "r22", "r24", "r25", "r27", "r28", "r30", "r32", "r35", "r36", "r39", "r40", "r41")
                    if getattr(args, name) is not None), None)
    setting = getattr(args, variant) if variant else None
    candidate = bench["candidate_session"](session, variant, setting) if variant else nullcontext()
    token = token_hex(8)
    ram = f"/tmp/s8a5-integrity-{token}"
    directory.mkdir(parents=True, exist_ok=False)
    result = {"image": wired["IMAGE"], "candidate": variant, "candidate_setting": setting,
              "mib_each_way": args.mib, "cases": [], "pass": False,
              "throughput_scope": "E5 socket probe, including endpoint hash and sender generation overhead"}
    if sendfile_helper is not None:
        result["sendfile_helper_sha256"] = sha256(sendfile_helper).hexdigest()
    if recv_mmap_helper is not None:
        result["recv_mmap_helper_sha256"] = sha256(recv_mmap_helper).hexdigest()
        result["throughput_scope"] = (
            "CPU-to-E5 includes E5 hashing. E5-to-CPU measures transport with both hashes outside timing."
        )
    if args.rx_rps_cpu is not None:
        result["rx_rps_cpu"] = args.rx_rps_cpu
    try:
        with (candidate, patch.dict(session.__wrapped__.__globals__, {"OUT": out}),
              session(stem) as (guard, _), connect(credential) as client,
              bench["isolate_e5"](client, credential, directory / "e5-networkmanager.log"),
              (directory / "e5-route.log").open("xb") as route_log,
              wired["management"](client, credential, direct, route_log)):
            if variant == "r41":
                (directory / "rps-control.log").write_bytes(bench["verify_gemac2_rps"](guard))
            qualify(guard, client, wired, directory, result, ram, token, args, sendfile_helper, recv_mmap_helper)
        result["pass"] = True
    except BaseException as error:
        result["error"] = str(error)
        raise
    finally:
        (directory / "summary.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    for case in result["cases"]:
        print(f"{case['direction']} ({case['board_path']}) SHA-256 verified, "
              f"E5 {case['e5']['role']} probe {case['e5']['mbps']:.2f} Mb/s")
        if case["board"].get("eof_verified"):
            print(f"Board receiver {case['board']['mbps']:.2f} Mb/s through exact TCP EOF")


if __name__ == "__main__":
    main()
