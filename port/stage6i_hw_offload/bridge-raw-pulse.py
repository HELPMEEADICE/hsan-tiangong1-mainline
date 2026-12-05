"""Send bounded marked UDP frames to the AX211 without a Windows IP address."""

from contextlib import contextmanager
import re
import secrets
import shlex


COUNTS = (256, 1024, 1536)
SENDER = r"""
from hashlib import sha256
from pathlib import Path
import socket
from struct import pack
import sys
import time

iface, nonce, *counts = sys.argv[1:]
nonce = bytes.fromhex(nonce)
sender = (Path("/sys/class/net") / iface / "address").read_text().strip()

with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as device:
    device.bind(("192.168.77.3", 42778))
    device.settimeout(0.05)
    print(f"RAW_READY iface={iface} mac={sender}", flush=True)
    for burst, count in enumerate(map(int, counts)):
        if sys.stdin.readline().strip() != f"start {burst}":
            raise RuntimeError("The expected isolated burst was not requested")
        print(f"RAW_START {burst}", flush=True)
        deadline = time.monotonic() + 9.5
        completed = 0
        for n in range(count):
            if time.monotonic() >= deadline:
                break
            marker = nonce + bytes((burst,)) + pack("!I", n)
            data = marker + sha256(marker).digest() * 28
            if device.sendto(data, ("192.168.77.2", 42778)) != len(data):
                raise RuntimeError("The isolated UDP sender returned a short write")
            completed += 1
            time.sleep((0.001, 0.001, 0.005)[burst])
        print(f"RAW_END {burst} sent={completed}", flush=True)
    print("RAW_DONE", flush=True)
"""


def fixture_command(remote_host, sta, nonce):
    sender = shlex.join(("/usr/bin/runuser", "-u", "hedc", "--", "/usr/bin/python", "-u", "-c", SENDER))
    sender += ' "$iface" ' + shlex.join((nonce, *map(str, COUNTS)))
    command = f"""
set -eu
iface=$(/usr/bin/ip -4 -o addr show to {remote_host}/32 | /usr/bin/awk '{{print $2}}')
test -n "$iface"
test -d /sys/class/net/"$iface"/device
test "$(cat /sys/class/net/"$iface"/carrier)" = 1
test -z "$(/usr/bin/ip -4 addr show to 192.168.77.3/32)" || {{ echo TEST_ADDRESS_ALREADY_CONFIGURED; exit 1; }}
test -z "$(/usr/bin/ip -4 route show exact 192.168.77.2/32)" || {{ echo TEST_ROUTE_ALREADY_CONFIGURED; exit 1; }}
neighbor=$(/usr/bin/ip -4 neigh show to 192.168.77.2 dev "$iface")
if test -n "$neighbor"; then
    test "$(printf '%s\n' "$neighbor" | /usr/bin/awk 'NF == 2 && $1 == "192.168.77.2" && $2 == "FAILED" {{print "failed"}}')" = failed ||
        {{ echo TEST_NEIGHBOR_ALREADY_CONFIGURED; exit 1; }}
    /usr/bin/ip -4 neigh del 192.168.77.2 dev "$iface"
    echo RAW_DISCARDED_FAILED_NEIGHBOR
fi
addr_added=0
neigh_added=0
cleanup() {{
    if test "$neigh_added" = 1; then
        /usr/bin/ip -4 neigh del 192.168.77.2 dev "$iface"
    fi
    if test "$addr_added" = 1; then
        /usr/bin/ip -4 addr del 192.168.77.3 peer 192.168.77.2/32 dev "$iface"
    fi
    test -z "$(/usr/bin/ip -4 route show exact 192.168.77.2/32)"
    test -z "$(/usr/bin/ip -4 addr show to 192.168.77.3/32)"
    test -z "$(/usr/bin/ip -4 neigh show to 192.168.77.2 dev "$iface")"
    echo RAW_CLEANUP_OK
}}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
/usr/bin/ip -4 addr add 192.168.77.3 peer 192.168.77.2/32 dev "$iface"
addr_added=1
/usr/bin/ip -4 neigh add 192.168.77.2 lladdr {shlex.quote(sta)} nud permanent dev "$iface"
neigh_added=1
/usr/bin/timeout 85 {sender}
"""
    return shlex.join(("/usr/bin/sudo", "-k", "-S", "-p", "", "--", "/bin/bash", "-c", command))


@contextmanager
def open_fixture(forward, report, password, sta):
    nonce = secrets.token_bytes(16)
    remote = forward.remote
    with remote.connect(password) as client, client.get_transport().open_session(timeout=8) as channel:
        remote.PinnedHostKey().missing_host_key(client, remote.HOST, client.get_transport().get_remote_server_key())
        channel.set_combine_stderr(True)
        channel.exec_command(fixture_command(remote.HOST, sta, nonce.hex()))
        channel.sendall((password + "\n").encode())
        ready = forward.wait_peer(channel, report, b"RAW_READY", timeout=15)
        match = re.search(rb"RAW_READY iface=[\w.-]+ mac=([0-9a-f:]{17})\r?\n", ready)
        if match is None:
            raise RuntimeError("Could not identify the Linux fixture's Ethernet transmitter")
        try:
            yield channel, nonce, match[1].decode("ascii")
        except BaseException as error:
            channel.shutdown_write()
            try:
                forward.wait_peer(channel, report, b"RAW_CLEANUP_OK", timeout=15)
            except RuntimeError as cleanup_error:
                error.add_note(f"Linux test cleanup was not confirmed: {cleanup_error}")
            raise
        channel.shutdown_write()
        output = forward.wait_peer(channel, report, timeout=16)
        if not all(marker in output for marker in (b"RAW_DONE", b"RAW_CLEANUP_OK")):
            raise RuntimeError("Linux fixture completion and cleanup were not both confirmed")
