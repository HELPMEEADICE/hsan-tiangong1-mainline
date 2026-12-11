"""Capture the CH6 fixture from an idle spare PHY on the wired Linux endpoint."""

from argparse import ArgumentParser
from getpass import getpass
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import re
from secrets import token_hex
import shlex
import struct
import sys
import time


sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[3]
OUT = ROOT / "analysis/stage8a3_openwrt_ram"
BSSID = "ae:8a:60:4b:25:e9"
AX211 = "70:1a:b8:e7:15:3a"
SURVEY = r"""
export PATH=/usr/local/bin:/usr/bin:/bin
IFS= read -r release < /proc/sys/kernel/osrelease
printf 'Kernel: %s\n' "$release"
printf '\nTools\n'
for tool in iw tcpdump dumpcap tshark ip timeout; do
    printf '%s: ' "$tool"; command -v "$tool" || true
done
printf '\nWireless devices\n'
for phy in /sys/class/ieee80211/phy*; do
    [ -d "$phy" ] || continue
    path=$(readlink -f "$phy/device")
    printf '%s %s\n' "${phy##*/}" "$path"
    if [ -L "$path/driver" ]; then readlink "$path/driver"; fi
done
ip -brief link
if command -v iw >/dev/null 2>&1; then iw dev; fi
printf '\nUSB devices\n'
for path in /sys/bus/usb/devices/*; do
    [ -r "$path/product" ] || continue
    IFS= read -r product < "$path/product"
    printf '%s %s\n' "${path##*/}" "$product"
done
"""
CAPTURE = r"""
set -euo pipefail
export PATH=/usr/local/bin:/usr/bin:/bin
phy=$1
monitor=$2
duration=$3
iw=$4
tcpdump=$5
filter=$6
test -x "$iw" && test -x "$tcpdump"
test -d "/sys/class/ieee80211/$phy"
test ! -e "/sys/class/net/$monitor"

# Never replace an existing wireless or wired interface. Refuse a PHY in use.
for path in /sys/class/net/*/phy80211; do
    [ -L "$path" ] || continue
    [ "$(basename "$(readlink -f "$path")")" = "$phy" ] || continue
    iface=${path%/phy80211}
    iface=${iface##*/}
    "$iw" dev "$iface" info | grep -qx '[[:space:]]*type managed' || exit 1
    "$iw" dev "$iface" link | grep -qx 'Not connected\.' || exit 1
    [ -z "$(ip -o addr show dev "$iface" scope global)" ] || exit 1
    IFS= read -r state < "/sys/class/net/$iface/operstate"
    case "$state" in down|dormant) ;; *) exit 1 ;; esac
done

created=0
cleanup() {
    status=$?
    trap - EXIT
    if [ "$created" = 1 ] && ! "$iw" dev "$monitor" del; then
        printf 'MONITOR_CLEANUP_FAILED %s\n' "$monitor" >&2
        exit 1
    fi
    if [ "$created" = 1 ]; then printf 'MONITOR_CLEANUP_OK %s\n' "$monitor" >&2; fi
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' HUP INT TERM
"$iw" phy "$phy" interface add "$monitor" type monitor flags control otherbss
created=1
ip link set dev "$monitor" up
"$iw" dev "$monitor" set freq 2437 HT20
info=$("$iw" dev "$monitor" info)
printf '%s\n' "$info" >&2
printf '%s\n' "$info" | grep -q 'channel 6 (2437 MHz), width: 20 MHz'
"$tcpdump" -i "$monitor" -y IEEE802_11_RADIO -d "$filter" >/dev/null
printf 'MONITOR_CONFIGURED %s %s 2437 MHz\n' "$phy" "$monitor" >&2
set +e
timeout --signal=INT --kill-after=5 "${duration}s" "$tcpdump" -n -U -s 0 -B 4096 \
    -i "$monitor" -y IEEE802_11_RADIO -w - -- "$filter"
status=$?
set -e
[ "$status" = 124 ] || [ "$status" = 0 ] || exit "$status"
"""


def load_remote():
    spec = spec_from_file_location("ch6_remote", ROOT / "tools/remote.py")
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def fixture_filter(client):
    # ACK control frames contain only addr1. The fixture filter preserves those frames.
    return " or ".join(f"wlan addr{index} {mac}" for index in (1, 2) for mac in (BSSID, client))


def validate_pcap(path):
    with path.open("rb") as stream:
        header = stream.read(24)
        record = stream.read(16)
    endian = {b"\xd4\xc3\xb2\xa1": "<", b"\x4d\x3c\xb2\xa1": "<",
              b"\xa1\xb2\xc3\xd4": ">", b"\xa1\xb2\x3c\x4d": ">"}.get(header[:4])
    if len(header) != 24 or endian is None or struct.unpack_from(endian + "I", header, 20)[0] & 0xffff != 127:
        raise RuntimeError("The capture has no IEEE802_11_RADIO pcap header")
    if len(record) != 16:
        raise RuntimeError("The capture contains no complete fixture frame")
    kept, frame_length = struct.unpack_from(endian + "II", record, 8)
    if not 0 < kept <= frame_length or path.stat().st_size < len(header) + len(record) + kept:
        raise RuntimeError("The first fixture frame is truncated")


def stream_capture(client, args, password, output, log):
    monitor = f"s8m{token_hex(4)}"
    command = shlex.join(("sudo", "-S", "-p", "", "--", "/bin/bash", "-c", CAPTURE, "ch6-capture",
                          args.phy, monitor, str(args.duration), args.iw, args.tcpdump,
                          fixture_filter(args.client)))
    stderr = bytearray()
    with client.get_transport().open_session(timeout=10) as channel, output.open("xb") as capture, \
            log.open("xb") as report:
        channel.exec_command(command)
        channel.sendall((password + "\n").encode())
        channel.shutdown_write()
        deadline = time.monotonic() + args.duration + 25
        while True:
            if channel.recv_ready():
                capture.write(channel.recv(65536))
                capture.flush()
            if channel.recv_stderr_ready():
                chunk = channel.recv_stderr(65536)
                stderr.extend(chunk)
                report.write(chunk)
                report.flush()
                sys.stderr.buffer.write(chunk)
                sys.stderr.buffer.flush()
            if channel.exit_status_ready() and not channel.recv_ready() and not channel.recv_stderr_ready():
                break
            if time.monotonic() > deadline:
                raise TimeoutError(f"Monitor capture exceeded its expected lifetime ({monitor})")
            if not channel.recv_ready() and not channel.recv_stderr_ready():
                time.sleep(0.05)
        status = channel.recv_exit_status()
    if status != 0 or f"MONITOR_CLEANUP_OK {monitor}".encode() not in stderr:
        raise RuntimeError(f"Capture or monitor cleanup failed, check {log.name}")
    validate_pcap(output)
    print(f"{output} ({output.stat().st_size} bytes, radiotap)")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--password-stdin", action="store_true")
    actions = parser.add_subparsers(dest="action", required=True)
    actions.add_parser("survey", help="read the endpoint tools, PHY inventory and default links")
    capture = actions.add_parser("capture", help="record CH6 on a new passive monitor interface")
    capture.add_argument("--phy", required=True, help="spare Linux PHY from the survey, such as phy0")
    capture.add_argument("--duration", type=int, default=100, help="capture duration in seconds")
    capture.add_argument("--run", type=int, default=1)
    capture.add_argument("--client", default=AX211, help="AX211 address from the fixture association log")
    capture.add_argument("--iw", default="/usr/bin/iw", help="absolute Linux path to the iw executable")
    capture.add_argument("--tcpdump", default="/usr/bin/tcpdump", help="absolute Linux path to tcpdump")
    args = parser.parse_args()
    if args.action == "capture":
        if not re.fullmatch(r"phy\d+", args.phy) or args.run < 1 or not 5 <= args.duration <= 300:
            parser.error("use an explicit PHY, positive run number and duration of 5–300 seconds")
        if not re.fullmatch(r"(?:[\da-fA-F]{2}:){5}[\da-fA-F]{2}", args.client):
            parser.error("supply the AX211 client MAC as six colon-separated bytes")
        if any(not path.startswith("/") for path in (args.iw, args.tcpdump)):
            parser.error("iw and tcpdump must be absolute endpoint paths")
        output = OUT / f"ch6-monitor-run-{args.run}.pcap"
        log = OUT / f"ch6-monitor-run-{args.run}.log"
        if output.exists() or log.exists():
            parser.error("choose a run number with no logged capture")
    password = sys.stdin.readline().rstrip("\r\n") if args.password_stdin else getpass("Endpoint SSH password: ")
    remote = load_remote()
    with remote.connect(password) as client:
        if args.action == "survey":
            return remote.run(client, shlex.join(("/bin/bash", "-c", SURVEY)))
        OUT.mkdir(parents=True, exist_ok=True)
        stream_capture(client, args, password, output, log)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
