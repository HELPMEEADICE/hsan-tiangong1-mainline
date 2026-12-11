"""Verify GEMAC3 MAC-internal loopback without changing switch or NAPT tables."""

from argparse import ArgumentParser
from contextlib import nullcontext
from gzip import compress
from hashlib import sha256
import json
from pathlib import Path
import re
from runpy import run_path
from secrets import token_hex
from socket import inet_aton
from struct import pack, unpack
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
OUT = ROOT / "analysis/stage8a5_perf_max"
ARCHIVE = ROOT / "tftp/stage6k_hw_offload/diagnostic-10"
MANIFEST_SHA256 = "f43b0202a41fd04a5cb994a851d3edf9ef0efe7649916e45de0e11e58af76ddc"
TOOLS = {
    "loopback-send": "1c652f6ce8bac5ce929757a6c1ce8c527c2b842fdbe9cb74b4c60150030e2945",
    "napt-capture": "b23dcff623d5586b16972f547bbe09ffe293b66ba63bec06f4598917da5edb40",
}
COUNT = 32

BOARD_SCRIPT = r"""
set -eu
ram=$1
action=$2
control=/sys/kernel/debug/hsan-pie-stage1/control
net=/sys/class/net/eth0
ipv6=/proc/sys/net/ipv6/conf/eth0/disable_ipv6
baseline=$ram/restore-required

mac_state() {
    ctrl=$(devmem 0x1448006c 32) &&
    mode=$(devmem 0x14480014 32) &&
    enable=$(devmem 0x1448001c 32) &&
    printf '%s %s %s\n' "$ctrl" "$mode" "$enable"
}

mac_counters() {
    tx_lo=$(devmem 0x144804d0 32) &&
    tx_hi=$(devmem 0x144804d4 32) &&
    rx_lo=$(devmem 0x14480400 32) &&
    rx_hi=$(devmem 0x14480404 32) &&
    printf '%s %s %s %s\n' "$tx_lo" "$tx_hi" "$rx_lo" "$rx_hi"
}

mac_restored() {
    [ "$(mac_state)" = "$original_mac" ] &&
    [ "$(cat "$net/carrier")" = 0 ] &&
    [ "$(cat "$net/flags")" = "$original_flags" ] &&
    [ ! -e "$net/master" ] && [ -z "$(ip -o addr show dev eth0)" ]
}

restore() {
    [ -f "$baseline" ] || return 0
    read -r original_flags original_ipv6 original_mac <"$baseline" || return 1
    rc_restore=0
    if ! mac_restored; then
        if ! printf '%s\n' gemac3-loop-off >"$control" || ! mac_restored; then
            # ndo_stop also performs GEMAC3-only loopback teardown.
            ip link set dev eth0 down && ip link set dev eth0 up || rc_restore=1
        fi
    fi
    [ "$(cat "$ipv6")" = "$original_ipv6" ] ||
        printf '%s\n' "$original_ipv6" >"$ipv6" || rc_restore=1
    mac_restored && [ "$(cat "$ipv6")" = "$original_ipv6" ] || rc_restore=1
    [ "$rc_restore" = 0 ] || return 1
    rm -f "$baseline" && printf 'LOOP_RESTORED %s\n' "$original_mac"
}

if [ "$action" = restore ]; then
    restore
    exit
fi

token=$3
capture_pid=
cleanup() {
    rc=$?
    trap - EXIT
    trap '' HUP INT TERM
    if [ -n "$capture_pid" ]; then
        kill "$capture_pid" 2>/dev/null || :
        wait "$capture_pid" 2>/dev/null || :
    fi
    restore || rc=1
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

test -w "$control"
test -r "$ipv6"
test -z "$(ip -o addr show dev eth0)"
test ! -e "$net/master"
flags=$(cat "$net/flags")
test $((flags & 1)) = 1
test "$(cat "$net/carrier")" = 0
before=$(mac_state)
set -- $before
test "$(($1 & 5))" = 0
test "$(($3))" = 0
printf '%s %s %s\n' "$flags" "$(cat "$ipv6")" "$before" >"$baseline"
printf '1\n' >"$ipv6"

printf '%s\n' gemac3-loop-1 >"$control"
active=$(mac_state)
set -- $active
test "$(($1 & 5))" = 1
test "$(($2))" = 6
test "$(($3))" = 1
test "$(cat "$net/carrier")" = 1
printf 'LOOP_ACTIVE %s\n' "$active"
printf 'LOOP_BEFORE %s\n' "$(mac_counters)"

"$ram/napt-capture" eth0 "$token" >"$ram/capture.log" 2>&1 </dev/null &
capture_pid=$!
i=0
while ! grep -qx NAPT_CAPTURE_READY "$ram/capture.log"; do
    test "$i" -lt 3 && kill -0 "$capture_pid" || exit 1
    i=$((i + 1))
    sleep 1
done
while IFS= read -r frame; do
    "$ram/loopback-send" "$frame"
done <"$ram/frames"
wait "$capture_pid"
capture_pid=
grep -qx NAPT_CAPTURE_DONE "$ram/capture.log"
printf 'LOOP_AFTER %s\n' "$(mac_counters)"
"""


def read_tools():
    raw_manifest = (ARCHIVE / "SHA256SUMS").read_bytes()
    if sha256(raw_manifest).hexdigest() != MANIFEST_SHA256:
        raise RuntimeError("Archived Stage 6k manifest identity differs")
    manifest = dict(reversed(line.split()) for line in raw_manifest.decode("ascii").splitlines())
    binaries = {}
    for name, expected in TOOLS.items():
        data = (ARCHIVE / name).read_bytes()
        if manifest.get(name) != expected or sha256(data).hexdigest() != expected:
            raise RuntimeError(f"Archived binary identity differs for {name}")
        binaries[name] = data
    return binaries


def stage(guard, target, payload, executable=False):
    compressed = compress(payload, mtime=0)
    guard(f": > {target}.gz")
    for start in range(0, len(compressed), 224):
        octal = "".join(f"\\0{value:03o}" for value in compressed[start:start + 224])
        guard(f"printf '%b' '{octal}' >> {target}.gz")
    mode = f" && chmod 700 {target}" if executable else ""
    raw = guard(f"gzip -dc {target}.gz > {target} && rm {target}.gz{mode} && sha256sum {target}")
    if not re.search(rb"(?m)^" + sha256(payload).hexdigest().encode() + rb" [ *]", raw):
        raise RuntimeError(f"RAM transfer hash differs for {target.rsplit('/', 1)[-1]}")


def checksum(data):
    data += b"\x00" if len(data) % 2 else b""
    word_sum = sum(unpack(f"!{len(data) // 2}H", data))
    while word_sum >> 16:
        word_sum = (word_sum >> 16) + (word_sum & 0xFFFF)
    return word_sum ^ 0xFFFF


def frames(mac, token):
    src, dst = inet_aton("198.18.0.2"), inet_aton("198.19.0.2")
    ethernet = mac + bytes.fromhex("0200000608030800")
    result = []
    for index in range(COUNT):
        payload = b"HSAN6J1!" + token.encode("ascii") + pack("!I", index)
        ip = pack("!BBHHHBBH4s4s", 0x45, 0, 56, 0x6100 + index, 0x4000, 64, 17, 0, src, dst)
        ip = ip[:10] + pack("!H", checksum(ip)) + ip[12:]
        udp = pack("!HHHH", 41000, 41001, 8 + len(payload), 0)
        pseudo = src + dst + pack("!BBH", 0, 17, 8 + len(payload))
        udp = udp[:6] + pack("!H", checksum(pseudo + udp + payload) or 0xFFFF)
        result.append(ethernet + ip + udp + payload)
    return result


def counters(raw, label):
    row = re.search(rb"(?mi)^" + label + rb" (0x[0-9a-f]+) (0x[0-9a-f]+) "
                    rb"(0x[0-9a-f]+) (0x[0-9a-f]+)\r?$", raw)
    if not row:
        raise RuntimeError(f"MAC frame counters absent at {label.decode()}")
    tx_lo, tx_hi, rx_lo, rx_hi = (int(word, 16) for word in row.groups())
    return (tx_hi << 32) | tx_lo, (rx_hi << 32) | rx_lo


def run(guard, wired, directory, result, ram, binaries):
    boot_id = wired["watchdog"](guard, directory / "watchdog-before.log")
    result["boot_id"] = boot_id
    try:
        raw = guard("grep -Fx openwrt-hsan-tiangong1-initramfs-9 /etc/hsan-stage8a4-release && "
                    "test -w /sys/kernel/debug/hsan-pie-stage1/control && "
                    "test -z \"$(ip -o addr show dev eth0)\" && test ! -e /sys/class/net/eth0/master && "
                    "test \"$(cat /sys/class/net/eth0/carrier)\" = 0 && cat /sys/class/net/eth0/address")
        match = re.search(rb"(?mi)^([0-9a-f]{2}(?::[0-9a-f]{2}){5})\r?$", raw)
        if not match:
            raise RuntimeError("Detached carrier-down GEMAC3 MAC identity was not found")
        guard(f"umask 077; mkdir {ram}")
        try:
            for name, data in binaries.items():
                stage(guard, f"{ram}/{name}", data, executable=True)
            stage(guard, f"{ram}/loop.sh", BOARD_SCRIPT.encode("ascii"))
            guard(f"sh -n {ram}/loop.sh")
            token = token_hex(8)
            tx = frames(bytes.fromhex(match[1].decode().replace(":", "")), token)
            stage(guard, f"{ram}/frames", "".join(f"{frame.hex()}\n" for frame in tx).encode("ascii"))
            log = guard(f"sh {ram}/loop.sh {ram} run {token}", timeout=20)
            (directory / "mac-loop.log").write_bytes(log)
            capture = wired["fetch_board_file"](guard, f"{ram}/capture.log", directory / "capture.log")
            rx = [bytes.fromhex(line.decode()) for line in re.findall(rb"(?mi)^FRAME cpu \d+\.\d+ ([0-9a-f]+)$", capture)]
            sent = counters(log, b"LOOP_BEFORE")
            returned = counters(log, b"LOOP_AFTER")
            delta = tuple((end - start) % (1 << 64) for start, end in zip(sent, returned))
            result.update(tx_frames=len(tx), rx_frames=len(rx), mac_tx_delta=delta[0], mac_rx_delta=delta[1],
                          mac_tx_extra_frames=max(0, delta[0] - len(tx)),
                          mac_rx_extra_frames=max(0, delta[1] - len(rx)),
                          tx_sha256=sha256(b"".join(tx)).hexdigest(), rx_sha256=sha256(b"".join(rx)).hexdigest())
            # MAC counters include all frames, while the packet socket matches the test token.
            if rx != tx or delta[0] != delta[1] or delta[0] < COUNT or not re.search(rb"(?m)^LOOP_RESTORED ", log):
                raise RuntimeError("MAC loop integrity, aggregate hardware frame counts or restoration failed")
        finally:
            guard(f"if [ -f {ram}/restore-required ]; then sh {ram}/loop.sh {ram} restore; fi")
            guard(f"rm -rf {ram} && test ! -e {ram}")
    finally:
        if wired["watchdog"](guard, directory / "watchdog-after.log") != boot_id:
            raise RuntimeError("Board boot identity changed during the GEMAC3 test")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--run", required=True, type=int)
    variants = parser.add_mutually_exclusive_group()
    variants.add_argument("--r7", choices=("off", "on"))
    variants.add_argument("--r8", choices=("off", "on"))
    variants.add_argument("--r14", choices=("off", "on"))
    args = parser.parse_args()
    if args.run < 1:
        parser.error("run number must be positive")
    stem = f"gemac3-loop-{args.run}"
    directory = OUT / stem
    if directory.exists() or (OUT / f"{stem}-uart.log").exists():
        parser.error("choose a run number with no existing evidence")
    binaries = read_tools()
    session = run_path(str(ROOT / "port/stage8a2_openwrt_ram/bench/ram_session.py"))["session"]
    wired = run_path(str(HERE / "run-wired.py"))
    bench = run_path(str(HERE / "sealed-bench.py"))
    name = next((name for name in ("r7", "r8", "r14") if getattr(args, name)), None)
    value = getattr(args, name) if name else None
    variant = bench["candidate_session"](session, name, value) if value else nullcontext()
    directory.mkdir()
    result = {"path": "CPU to GEMAC3 MAC-internal loop to CPU", "candidate": name if value else None,
              "candidate_setting": value, "frame_bytes": 70, "archived_manifest_sha256": MANIFEST_SHA256,
              "archived_tool_sha256": TOOLS}
    try:
        with variant, patch.dict(session.__wrapped__.__globals__, {"OUT": OUT}), session(stem) as (guard, _):
            run(guard, wired, directory, result, f"/tmp/s8a5-gemac3-{token_hex(6)}", binaries)
    except BaseException as error:
        result["error"] = str(error)
        raise
    finally:
        (directory / "summary.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
