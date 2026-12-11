"""Probe router-local CH6 TCP without a Windows DHCP lease or adapter changes."""

from ipaddress import IPv6Address
import re
from secrets import token_hex
import socket
import subprocess
from uuid import UUID


def windows_link_local(guid):
    command = f"""
$ErrorActionPreference = 'Stop'
$nic = @(Get-NetAdapter -IncludeHidden | Where-Object {{ [guid]$_.InterfaceGuid -eq [guid]'{UUID(str(guid))}' }})
if ($nic.Count -ne 1) {{ throw 'Expected one AX211 adapter with the associated GUID' }}
$link = @(Get-NetIPAddress -InterfaceIndex $nic[0].ifIndex -AddressFamily IPv6 |
    Where-Object {{ $_.IPAddress -like 'fe80:*' -and $_.AddressState -eq 'Preferred' }})
if ($link.Count -ne 1) {{ throw 'Expected one preferred IPv6 link-local address on the AX211' }}
[Console]::WriteLine(('{0} {1}' -f $nic[0].ifIndex,$link[0].IPAddress))
"""
    result = subprocess.run(
        ("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command),
        capture_output=True, timeout=12, check=True)
    index, value = result.stdout.decode("ascii").split()
    address, _, scope = value.partition("%")
    address = IPv6Address(address)
    if not address.is_link_local or scope not in ("", index) or int(index) < 1:
        raise RuntimeError("Invalid scoped IPv6 address on the associated AX211")
    return address, int(index)


def tcp_exchange(local, remote, index, port, request, reply):
    with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as connection:
        connection.settimeout(5)
        connection.bind((str(local), 0, 0, index))
        connection.connect((str(remote), port, 0, index))
        connection.sendall(f"GET /{request} HTTP/1.0\r\nHost: router\r\n\r\n".encode("ascii"))
        with connection.makefile("rb") as stream:
            response = stream.read(4096)
    header, separator, payload = response.partition(b"\r\n\r\n")
    return bool(separator and re.match(rb"HTTP/1\.[01] 200\b", header) and payload == reply.encode("ascii"))


def probe(guard, save, report, guid, port):
    """Call with the sealed AP and firewall fixture active and CH6 WPA authorized."""
    if not isinstance(port, int) or not 1024 <= port <= 65535:
        raise ValueError("Invalid IPv6 CH6 probe port")
    addresses = guard("ip -6 -o addr show dev wlan1")
    links = re.findall(rb"(?m)^\d+: wlan1\s+inet6 ([a-f0-9:]+)/\d+.*\bscope link\b[^\r\n]*", addresses)
    save(report, "Router CH6 IPv6 link-local addressing", addresses)
    if len(links) != 1 or re.search(rb"\b(?:tentative|dadfailed|deprecated)\b", addresses):
        raise RuntimeError("Expected one usable IPv6 link-local address on wlan1")
    router = IPv6Address(links[0].decode("ascii"))
    station, index = windows_link_local(guid)
    if not router.is_link_local or router == station:
        raise RuntimeError("Invalid router IPv6 link-local address on wlan1")
    result = {"router": str(router), "station": f"{station}%{index}", "tcp_exchange": False}
    request = token_hex(16)
    reply = token_hex(24)
    path = f"/tmp/s8a5-ch6-v6-{token_hex(5)}"
    guard(f"umask 077 && mkdir {path}")
    try:
        guard(f"printf %s {reply} > {path}/{request}")
        try:
            guard(f"uhttpd -f -p '[{router}%wlan1]:{port}' -h {path} >{path}/log 2>&1 </dev/null & "
                  f"echo $! > {path}/pid; sleep 1; kill -0 $(cat {path}/pid) && "
                  f"netstat -lnt | awk '$4 ~ /:{port}$/ && $6 == \"LISTEN\" {{found=1}} END {{exit !found}}'")
        except RuntimeError:
            save(report, "Router CH6 link-local listener failure", guard(f"cat {path}/log"))
            raise
        try:
            result["tcp_exchange"] = tcp_exchange(station, router, index, port, request, reply)
        except OSError as error:
            result["socket_error"] = str(error)
        save(report, "Router CH6 IPv6 neighbors after TCP", guard("ip -6 neigh show dev wlan1"))
        return result
    finally:
        guard(f"p=$(cat {path}/pid 2>/dev/null); if test -n \"$p\" && test -r /proc/$p/cmdline && "
              f"tr '\\000' '\\n' < /proc/$p/cmdline | grep -Fxq {path}; then kill -TERM \"$p\"; fi; "
              f"rm -f {path}/pid {path}/log {path}/{request} && rmdir {path}")
