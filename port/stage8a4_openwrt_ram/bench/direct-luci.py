"""Run the sealed LuCI and VLAN checks on the E5's direct GEMAC2 link."""

from base64 import b64decode
from contextlib import contextmanager
import json
from secrets import token_hex
import shlex
from urllib.parse import urlencode
from unittest.mock import patch

from paramiko import SSHException


INTERFACE = "enp5s0"
HOST = "192.168.6.253"
SOURCE = "192.168.6.161"
VLAN = 4080
TAGGED_GATEWAY = "198.18.8.1"
TAGGED_SOURCE = "198.18.8.2"
READY = b"S8A4_DIRECT_LUCI_READY"
CLEAN = b"S8A4_DIRECT_LUCI_CLEAN"
TAGGED_BLOCKED = b"TAGGED_MANAGEMENT_BLOCKED "


MANAGEMENT = f"""set -euo pipefail
test -d /sys/class/net/{INTERFACE}/device
test "$(cat /sys/class/net/{INTERFACE}/carrier)" = 1
test -z "$(ip -o -4 addr show to {SOURCE}/32)"
test -z "$(ip -4 route show table all exact {HOST}/32)"
address_added=0
route_added=0
cleanup() {{
    status=$?
    trap - EXIT
    if (( route_added )); then
        ip -4 route del {HOST}/32 dev {INTERFACE} src {SOURCE} || status=1
    fi
    if (( address_added )); then
        ip -4 addr del {SOURCE}/32 dev {INTERFACE} || status=1
    fi
    if test -z "$(ip -o -4 addr show dev {INTERFACE} to {SOURCE}/32)" &&
       test -z "$(ip -4 route show table main exact {HOST}/32 dev {INTERFACE})"; then
        printf '%s\\n' {CLEAN.decode()}
    else
        status=1
    fi
    exit "$status"
}}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
ip -4 addr add {SOURCE}/32 dev {INTERFACE} noprefixroute
address_added=1
ip -4 route add {HOST}/32 dev {INTERFACE} scope link src {SOURCE}
route_added=1
ip -4 route get {HOST} | grep -F 'dev {INTERFACE} src {SOURCE}'
printf '%s\\n' {READY.decode()}
read -r done
test "$done" = CLOSE
"""


HTTP_REQUEST = """
from base64 import b64encode
from http.client import HTTPConnection
import json
import sys

path, body, headers, timeout = json.load(sys.stdin)
connection = HTTPConnection(sys.argv[1], timeout=timeout, source_address=(sys.argv[2], 0))
try:
    connection.request('GET' if body is None else 'POST', path, body, headers)
    response = connection.getresponse()
    print(json.dumps([response.status, dict((name.lower(), value) for name, value in response.getheaders()),
                      b64encode(response.read()).decode('ascii')]))
finally:
    connection.close()
"""


def sudo_command(script, seconds):
    return shlex.join(("/usr/bin/sudo", "-k", "-S", "-p", "", "--", "/usr/bin/timeout", "-k", "2",
                       str(seconds), "/bin/bash", "-c", script))


def request(client, path, *, fields=None, rpc=None, cookie="", timeout=5):
    headers = {"Cookie": cookie} if cookie else {}
    body = None
    if fields is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
        body = urlencode(fields)
    if rpc is not None:
        headers["Content-Type"] = "application/json"
        body = json.dumps(rpc)
    command = shlex.join(("/usr/bin/timeout", "-k", "1", str(timeout + 1), "/usr/bin/python", "-c",
                          HTTP_REQUEST, HOST, SOURCE))
    try:
        with client.get_transport().open_session(timeout=3) as channel:
            channel.settimeout(max(timeout + 2, 4))
            channel.exec_command(command)
            channel.sendall(json.dumps((path, body, headers, timeout)).encode())
            channel.shutdown_write()
            with channel.makefile("rb") as stream:
                response = stream.read()
            if channel.recv_exit_status():
                raise OSError("Direct GEMAC2 HTTP request failed on the Linux endpoint")
    except SSHException as error:
        raise OSError("Could not open the direct GEMAC2 HTTP request channel") from error
    status, response_headers, content = json.loads(response)
    return status, response_headers, b64decode(content, validate=True)


def tagged_probe(luci, client, report, password):
    suffix = token_hex(4)
    child, namespace = f"s8v{suffix}", f"s8a4-{suffix}"
    script = f"""set -euo pipefail
ip netns add {namespace}
link_added=0
cleanup() {{
    status=$?
    trap - EXIT
    ip netns del {namespace} || status=1
    if (( link_added )) && test -e /sys/class/net/{child}; then
        ip link del dev {child} || status=1
    fi
    exit "$status"
}}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
ip link add link {INTERFACE} name {child} type vlan id {VLAN}
link_added=1
ip link set dev {child} netns {namespace}
ip -n {namespace} -4 addr add {TAGGED_SOURCE}/24 dev {child}
ip -n {namespace} link set dev {child} up
ip netns exec {namespace} ping -I {child} -W 1 -c 2 {TAGGED_GATEWAY} >/dev/null 2>&1 || true
ip -n {namespace} -4 neigh show dev {child} to {TAGGED_GATEWAY} |
    grep -E 'lladdr [0-9a-f:]{{17}} (REACHABLE|STALE|DELAY|PROBE)'
ip -n {namespace} -4 route add {HOST}/32 via {TAGGED_GATEWAY} dev {child} src {TAGGED_SOURCE}
ip -n {namespace} -4 route get {HOST} from {TAGGED_SOURCE} | grep -F 'via {TAGGED_GATEWAY} dev {child}'
status=0
ip netns exec {namespace} curl --noproxy '*' --interface {TAGGED_SOURCE} --connect-timeout 2 --max-time 3 \
    --silent --show-error -o /dev/null http://{HOST}/ || status=$?
case $status in 7|28|56) printf 'TAGGED_MANAGEMENT_BLOCKED curl=%s\\n' "$status" ;; *) exit 1 ;; esac
"""
    with client.get_transport().open_session(timeout=5) as channel:
        channel.settimeout(20)
        channel.set_combine_stderr(True)
        channel.exec_command(sudo_command(script, 15))
        channel.sendall((password + "\n").encode())
        channel.shutdown_write()
        with channel.makefile("rb") as stream:
            output = stream.read()
        status = channel.recv_exit_status()
    _, stream, _ = client.exec_command(
        f"test ! -e /var/run/netns/{namespace} && test ! -e /sys/class/net/{child}", timeout=5)
    cleanup = stream.channel.recv_exit_status()
    luci.record(report, "E5 direct tagged VLAN 4080 reachability and management isolation",
                output.decode(errors="replace"))
    luci.require(status == cleanup == 0 and TAGGED_BLOCKED in output,
                 "Tagged VLAN reachability, management isolation, or E5 cleanup failed")


@contextmanager
def session(luci, client, password, report):
    """Route the existing HTTP and VLAN assertions through the direct test cable."""
    luci.require((luci.HOST, luci.VLAN, luci.TEST_ADDRESS) == (HOST, VLAN, TAGGED_GATEWAY),
                 "The sealed LuCI/VLAN test fixture does not match the direct link")
    with client.get_transport().open_session(timeout=5) as channel:
        channel.settimeout(10)
        channel.set_combine_stderr(True)
        channel.exec_command(sudo_command(MANAGEMENT, 150))
        channel.sendall((password + "\n").encode())
        with channel.makefile("rb") as stream:
            setup = bytearray()
            while line := stream.readline():
                setup.extend(line)
                if line.strip() == READY:
                    break
            luci.record(report, "E5 direct GEMAC2 management route", setup.decode(errors="replace"))
            if READY not in setup.splitlines():
                raise RuntimeError("Could not establish the direct GEMAC2 management route")
            failure = None
            try:
                with patch.object(luci, "request", lambda *args, **kwargs: request(client, *args, **kwargs)), \
                     patch.object(luci, "tagged_probe", lambda *args: tagged_probe(luci, client, *args)):
                    yield
            except BaseException as error:
                failure = error
                raise
            finally:
                try:
                    channel.sendall(b"CLOSE\n")
                    channel.shutdown_write()
                    output = stream.read()
                    luci.record(report, "E5 direct GEMAC2 management route cleanup", output.decode(errors="replace"))
                    luci.require(channel.recv_exit_status() == 0 and CLEAN in output.splitlines(),
                                 "Could not verify direct GEMAC2 management route cleanup")
                except (OSError, SSHException, RuntimeError) as error:
                    if failure is None:
                        raise
                    failure.add_note(f"E5 direct GEMAC2 cleanup: {error}")
