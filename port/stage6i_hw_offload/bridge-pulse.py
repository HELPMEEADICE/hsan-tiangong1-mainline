"""Generate three bounded, identifiable UDP bursts on the isolated stock bridge."""

from contextlib import contextmanager
from hashlib import sha256
import secrets
import shlex
import socket
from struct import pack, unpack_from
import time


LAN = "192.168.77.3"
STA = "192.168.77.2"
PORT = 42778
COUNTS = (256, 1024, 1536)
SENDER = r"""
from hashlib import sha256
import socket
from struct import pack
import sys
import time

source, client, port, nonce, *counts = sys.argv[1:]
port, nonce = int(port), bytes.fromhex(nonce)
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer:
    peer.bind((source, port))
    print("PULSE_READY", flush=True)
    for burst, count in enumerate(map(int, counts)):
        peer.settimeout(18)
        command, address = peer.recvfrom(128)
        if address[0] != client or command != nonce + bytes((burst,)):
            raise RuntimeError("Unexpected request on the isolated test port")
        print(f"PULSE_START {burst}", flush=True)
        completed = 0
        peer.settimeout(0.05)
        deadline = time.monotonic() + 9.5
        for n in range(count):
            if time.monotonic() >= deadline:
                break
            header = command + pack("!I", n)
            body = header + sha256(header).digest() * 28
            try:
                peer.sendto(body, address)
                completed += 1
            except OSError:
                if burst != 2:
                    raise
            time.sleep((0.001, 0.001, 0.005)[burst])
        print(f"PULSE_END {burst} {completed}", flush=True)
"""


def fixture_command(remote_host, nonce):
    send = shlex.join(("/usr/bin/runuser", "-u", "hedc", "--", "/usr/bin/python", "-u", "-c",
                       SENDER, LAN, STA, str(PORT), nonce, *map(str, COUNTS)))
    setup = f"""
set -eu
test -z "$(/usr/bin/ip -4 addr show to {LAN}/32)"
test -z "$(/usr/bin/ip -4 route show exact {STA}/32)"
iface=$(/usr/bin/ip -4 -o addr show to {remote_host}/32 | /usr/bin/awk '{{print $2}}')
test -n "$iface"
test "$(cat /sys/class/net/"$iface"/carrier)" = 1
/usr/bin/ip addr add {LAN} peer {STA}/32 dev "$iface"
cleanup() {{
    /usr/bin/ip addr del {LAN} peer {STA}/32 dev "$iface"
    test -z "$(/usr/bin/ip -4 route show exact {STA}/32)"
    echo PULSE_CLEANUP_OK
}}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
if test -x /usr/bin/arping; then
    /usr/bin/arping -q -c 2 -U -I "$iface" {LAN} || true
fi
/usr/bin/timeout 100 {send}
"""
    return shlex.join(("/usr/bin/sudo", "-k", "-S", "-p", "", "--", "/bin/bash", "-c", setup))


@contextmanager
def open_fixture(forward, report, password):
    nonce = secrets.token_hex(16)
    remote = forward.remote
    with remote.connect(password) as client, client.get_transport().open_session(timeout=8) as channel:
        remote.PinnedHostKey().missing_host_key(client, remote.HOST, client.get_transport().get_remote_server_key())
        channel.set_combine_stderr(True)
        channel.exec_command(fixture_command(remote.HOST, nonce))
        channel.sendall((password + "\n").encode())
        channel.shutdown_write()
        forward.wait_peer(channel, report, b"PULSE_READY", timeout=15)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
            receiver.bind((STA, 0))
            receiver.settimeout(0.2)
            yield channel, receiver, bytes.fromhex(nonce)
        output = forward.wait_peer(channel, report, timeout=16)
        if b"PULSE_CLEANUP_OK" not in output:
            raise RuntimeError("Linux fixture cleanup was not confirmed")


def receive_pulse(receiver, nonce, burst, *, on_active=None):
    command = nonce + bytes((burst,))
    count = COUNTS[burst]
    receiver.sendto(command, (LAN, PORT))
    received = set()
    deadline = time.monotonic() + (12 if on_active is None else 10)
    callback_result = None
    while len(received) < count and time.monotonic() < deadline:
        try:
            data, source = receiver.recvfrom(2048)
        except TimeoutError:
            continue
        if source != (LAN, PORT) or not data.startswith(command) or len(data) != 917:
            continue
        sequence = unpack_from("!I", data, len(command))[0]
        if sequence >= count or data[21:] != sha256(command + pack("!I", sequence)).digest() * 28:
            raise RuntimeError("Invalid sequence or digest in a received stock test datagram")
        received.add(sequence)
        if on_active is not None and len(received) >= 32:
            callback_result = on_active()
            return len(received), callback_result
    if not received:
        raise RuntimeError(f"AX211 did not receive pulse {burst}")
    if on_active is not None:
        raise RuntimeError("The active bridge pulse did not reach the teardown threshold")
    return len(received), callback_result
