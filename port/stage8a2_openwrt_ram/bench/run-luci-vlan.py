"""Qualify LuCI HTTP/RPC and a live bridge-vlan reload over the HBMB RAM bench."""

from argparse import ArgumentParser
from concurrent.futures import ThreadPoolExecutor
from getpass import getpass
from http.client import HTTPConnection
from http.cookies import SimpleCookie
from importlib.util import module_from_spec, spec_from_file_location
import json
import re
from runpy import run_path
from secrets import token_hex
import shlex
import sys
from threading import Event
import time
from urllib.parse import urlencode

sys.dont_write_bytecode = True
from ram_session import BASELINE, OUT, ROOT, ram_config_backup, session


HOST = "192.168.6.253"
SOURCE = "192.168.6.172"
CGI = "/cgi-bin/luci"
OVERVIEW = f"{CGI}/admin/status/overview"
PAGES = (OVERVIEW, f"{CGI}/admin/network/network", f"{CGI}/admin/network/wireless",
         f"{CGI}/admin/status/nftables")
VLAN = 4080
VLAN_INTERFACE = "s8a2probe"
TEST_ADDRESS = "198.18.8.1"


def request(path, *, fields=None, rpc=None, cookie="", timeout=5):
    connection = HTTPConnection(HOST, timeout=timeout, source_address=(SOURCE, 0))
    headers = {"Cookie": cookie} if cookie else {}
    body = None
    if fields is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
        body = urlencode(fields)
    if rpc is not None:
        headers["Content-Type"] = "application/json"
        body = json.dumps(rpc)
    try:
        connection.request("GET" if body is None else "POST", path, body, headers)
        response = connection.getresponse()
        return response.status, {name.lower(): value for name, value in response.getheaders()}, response.read()
    finally:
        connection.close()


def record(report, label, value):
    print(f"\n[{label}]", file=report)
    print(value if isinstance(value, str) else json.dumps(value, indent=2), file=report)
    report.flush()


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def redact(value):
    if isinstance(value, dict):
        return {key: "<redacted>" if key.lower() in {"key", "password", "secret", "token",
                                                   "sessionid", "ubus_rpc_session"} else redact(item)
                for key, item in value.items()}
    if isinstance(value, list):
        return [redact(item) for item in value]
    return value


def call(cookie, sid, obj, name, args=None):
    query = {"jsonrpc": "2.0", "id": 1, "method": "call", "params": [sid, obj, name, args or {}]}
    code, _, body = request(f"{CGI}/admin/ubus", rpc=query, cookie=cookie)
    require(code == 200, f"{obj}.{name} returned HTTP {code}")
    reply = json.loads(body)
    result = reply.get("result", [])
    require(reply.get("id") == 1 and len(result) == 2 and result[0] == 0,
            f"{obj}.{name} failed with RPC status {result[:1]} {reply.get('error', '')}")
    return result[1]


def luci(report, password):
    code, _, body = request("/")
    record(report, "Web root", {"http": code, "bytes": len(body)})
    require(code in (200, 302, 307), "uhttpd web root is unavailable")
    code, _, body = request(OVERVIEW)
    record(report, "LuCI login", {"http": code, "bytes": len(body)})
    require(code in (200, 403) and b"luci_password" in body, "LuCI login form is unavailable")
    code, headers, _ = request(OVERVIEW, fields={"luci_username": "root", "luci_password": password})
    cookies = SimpleCookie(headers.get("set-cookie", ""))
    session = cookies.get("sysauth_http")
    require(code in (302, 303) and session and re.fullmatch(r"[\da-f]{32}", session.value),
            f"LuCI login did not create an authenticated session (HTTP {code})")
    sid = session.value
    cookie = f"sysauth_http={sid}"
    try:
        for page in PAGES:
            code, _, body = request(page, cookie=cookie)
            record(report, page, {"http": code, "bytes": len(body)})
            require(code == 200 and b"luci_password" not in body and b"luci-static" in body and
                    b"Unhandled exception" not in body and b"Runtime exception" not in body,
                    f"Authenticated LuCI page failed: {page}")

        board = call(cookie, sid, "system", "board")
        system = call(cookie, sid, "system", "info")
        network = call(cookie, sid, "network.interface", "dump")
        wireless = call(cookie, sid, "luci-rpc", "getWirelessDevices")
        for name, data in (("system.board", board), ("system.info", system),
                           ("network.interface.dump", network), ("luci-rpc.getWirelessDevices", wireless)):
            record(report, name, redact(data))
        require(board.get("kernel", "").startswith("6.18.65") and
                board.get("release", {}).get("version") == "25.12.0", "LuCI returned unexpected board identity")
        require(system.get("memory", {}).get("total", 0) > 0, "LuCI system status had no memory data")
        require(any(row.get("interface") == "lan" and row.get("l3_device") == "br-lan.1" and
                    any(a.get("address") == HOST for a in row.get("ipv4-address", []))
                    for row in network.get("interface", [])), "LuCI did not report the management VLAN address")
        radio = wireless.get("radio0", {})
        require(radio.get("up") is True and any(item.get("ifname") == "wlan0"
                                                for item in radio.get("interfaces", [])),
                "LuCI did not report the active 5 GHz test AP")

        code, _, body = request("/cgi-bin/cgi-exec", cookie=cookie,
                                fields={"sessionid": sid, "command": "/usr/sbin/nft --terse --json list ruleset",
                                        "stderr": 0})
        require(code == 200, f"LuCI firewall status endpoint returned HTTP {code}")
        rules = json.loads(body)["nftables"]
        relevant = [row for row in rules if row.get("table", {}).get("name") == "fw4"
                    or row.get("flowtable", {}).get("table") == "fw4"]
        record(report, "LuCI nftables runtime status", {"http": code, "entries": len(rules), "fw4": relevant})
        require(any("table" in item for item in relevant), "LuCI returned no live fw4 table")
    finally:
        request(f"{CGI}/admin/logout", cookie=cookie)


def cpu(guard):
    output = guard("cat /proc/stat | grep '^cpu[01] '")
    return {int(core): [int(tick) for tick in ticks.split()]
            for core, ticks in re.findall(rb"(?m)^cpu([01]) +([\d ]+)\r?$", output)}


def utilization(before, after):
    result = {}
    for core in (0, 1):
        delta = [end - start for start, end in zip(before[core], after[core])][:8]
        total = sum(delta)
        result[f"cpu{core}"] = round(100 * (total - delta[3] - delta[4]) / total, 2)
    return result


def start_ap(guard, secret, report):
    # GEMAC2's flow block requires a bound WOE AP by the time fw4 probes its hardware devices.
    legacy = run_path(str(BASELINE / "network/qualify.py"))

    def save(stream, label, value):
        record(stream, label, value.decode(errors="replace"))

    ssid = f"Tiangong1-VLAN-{token_hex(3)}"
    legacy["enable_ap"](guard, secret, 149, 80, ssid, token_hex(12))
    legacy["wait_ap"](guard, save, report, 149, 80)


def probe(stop, ready, samples):
    started = time.monotonic()
    while not stop.is_set():
        began = time.monotonic()
        try:
            code, _, _ = request("/", timeout=0.6)
            outcome = {"http": code}
        except (OSError, TimeoutError) as error:
            outcome = {"error": str(error)}
        samples.append({"offset_s": round(began - started, 3),
                        "latency_ms": round(1000 * (time.monotonic() - began), 1), **outcome})
        ready.set()
        stop.wait(max(0, began + 0.2 - time.monotonic()))


def bridge_status(guard, port):
    output = guard(f"bridge -j vlan show dev {port}")
    line, = (line.strip() for line in output.splitlines() if line.lstrip().startswith(b"["))
    return {row["vlan"]: row.get("flags", []) for device in json.loads(line) if device["ifname"] == port
            for row in device.get("vlans", [])}


def tagged_probe(report, password):
    """Show that a reachable member of the test VLAN cannot open LAN management."""
    spec = spec_from_file_location("stage8a2_vlan_remote", ROOT / "tools/remote.py")
    remote = module_from_spec(spec)
    spec.loader.exec_module(remote)
    child = f"s8v{token_hex(3)}"
    peer = "198.18.8.2"
    # The temporary host route is specific to HBMB, and add refuses to replace any existing route.
    script = f"""set -euo pipefail
iface=$(ip -o -4 addr show to {remote.HOST}/32 | awk '{{print $2}}')
test -d "/sys/class/net/$iface/device"
test "$(cat "/sys/class/net/$iface/type")" = 1
test "$(cat "/sys/class/net/$iface/carrier")" = 1
ip link add link "$iface" name {child} type vlan id {VLAN}
trap 'ip link del dev {child}' EXIT
trap 'exit 1' HUP INT TERM
ip -4 addr add {peer}/24 dev {child}
ip link set dev {child} up
ping -I {child} -W 1 -c 2 {TEST_ADDRESS} >/dev/null 2>&1 || true
ip -4 neigh show dev {child} to {TEST_ADDRESS} | grep -E 'lladdr [0-9a-f:]{{17}} (REACHABLE|STALE|DELAY|PROBE)'
ip -4 route add {HOST}/32 via {TEST_ADDRESS} dev {child} src {peer}
ip -4 route get {HOST} from {peer} | grep -F 'via {TEST_ADDRESS} dev {child}'
set +e
curl --noproxy '*' --interface {peer} --connect-timeout 2 --max-time 3 --silent --show-error -o /dev/null http://{HOST}/
status=$?
set -e
case $status in 7|28|56) printf 'TAGGED_MANAGEMENT_BLOCKED curl=%s\\n' "$status" ;; *) exit 1 ;; esac
"""
    command = shlex.join(("/usr/bin/sudo", "-k", "-S", "-p", "", "--", "/usr/bin/timeout", "-k", "2", "15",
                          "/bin/bash", "-c", script))
    with remote.connect(password) as client, client.get_transport().open_session(timeout=5) as channel:
        channel.settimeout(20)
        channel.set_combine_stderr(True)
        channel.exec_command(command)
        channel.sendall((password + "\n").encode())
        channel.shutdown_write()
        output = channel.makefile("rb").read()
        status = channel.recv_exit_status()
        _, stream, _ = client.exec_command(f"test ! -e /sys/class/net/{child}", timeout=5)
        cleanup = stream.channel.recv_exit_status()
    record(report, "Linux wired endpoint tagged VLAN and management isolation", output.decode(errors="replace"))
    require(status == cleanup == 0 and b"TAGGED_MANAGEMENT_BLOCKED " in output,
            "Tagged VLAN reachability, management isolation, or endpoint cleanup failed")


def vlan(guard, report, wired_password):
    before = bridge_status(guard, "eth1")
    require(set(before.get(1, [])) == {"PVID", "Egress Untagged"} and VLAN not in before,
            "GEMAC2 does not begin on untagged/PVID VLAN 1 with the test VLAN absent")
    reload_services = "/etc/init.d/network reload && /etc/init.d/firewall reload"
    with ram_config_backup(guard, "network", "firewall", reload_command=reload_services):
        guard("uci -q get network.lan_vlan | grep -qx bridge-vlan && "
              f"! uci -q get network.{VLAN_INTERFACE} && ! uci -q get firewall.{VLAN_INTERFACE}")
        guard("uci set firewall.@defaults[0].flow_offloading=1 && "
              "uci set firewall.@defaults[0].flow_offloading_hw=1 && "
              f"uci set firewall.{VLAN_INTERFACE}=zone && "
              f"uci set firewall.{VLAN_INTERFACE}.name={VLAN_INTERFACE} && "
              f"uci add_list firewall.{VLAN_INTERFACE}.network={VLAN_INTERFACE} && "
              f"uci set firewall.{VLAN_INTERFACE}.input=REJECT && "
              f"uci set firewall.{VLAN_INTERFACE}.output=ACCEPT && "
              f"uci set firewall.{VLAN_INTERFACE}.forward=REJECT && "
              "uci commit firewall && fw4 check && /etc/init.d/firewall reload")
        fw_before = guard("nft -a list flowtable inet fw4 ft")
        record(report, "Hardware flowtable before reload", fw_before.decode(errors="replace"))
        require(b"flags offload" in fw_before, "fw4 did not enable its hardware flowtable")
        event = f"Reloading firewall due to ifup of {VLAN_INTERFACE} (br-lan.{VLAN})"
        event_command = f"logread | grep -F '{event}' || true"
        hotplug = rb"(?m)^.*\b\w+\.notice firewall: .+$"
        prior = len(re.findall(hotplug, guard(event_command)))

        stop, ready, samples = Event(), Event(), []
        with ThreadPoolExecutor(max_workers=1) as worker:
            task = worker.submit(probe, stop, ready, samples)
            try:
                require(ready.wait(3), "Management HTTP probe did not start")
                guard(f"uci set network.{VLAN_INTERFACE}_vlan=bridge-vlan && "
                      f"uci set network.{VLAN_INTERFACE}_vlan.device=br-lan && "
                      f"uci set network.{VLAN_INTERFACE}_vlan.vlan={VLAN} && "
                      f"uci add_list network.{VLAN_INTERFACE}_vlan.ports=eth1:t && "
                      f"uci set network.{VLAN_INTERFACE}=interface && "
                      f"uci set network.{VLAN_INTERFACE}.device=br-lan.{VLAN} && "
                      f"uci set network.{VLAN_INTERFACE}.proto=static && "
                      f"uci add_list network.{VLAN_INTERFACE}.ipaddr={TEST_ADDRESS}/24 && "
                      "uci commit network && /etc/init.d/network reload", timeout=25)
                for _ in range(15):
                    log = guard(event_command)
                    if len(re.findall(hotplug, log)) > prior:
                        break
                    time.sleep(0.4)
                else:
                    raise RuntimeError("Did not observe fw4 hotplug reload for the added VLAN")
                record(report, "Automatic firewall hotplug", log.decode(errors="replace"))
                time.sleep(1)
            finally:
                stop.set()
                task.result()
                record(report, "Management HTTP throughout VLAN reload", samples)
        require(len(samples) >= 4 and all(row.get("http") in (200, 302, 307) for row in samples),
                "At least one management HTTP request failed during VLAN reload")

        management = bridge_status(guard, "eth1")
        wan = bridge_status(guard, "eth0")
        bridge = bridge_status(guard, "br-lan")
        record(report, "Bridge VLAN membership", {"eth1": management, "eth0": wan, "br-lan": bridge})
        require(set(management.get(1, [])) == {"PVID", "Egress Untagged"} and management.get(VLAN) == [] and
                not wan and 1 in bridge and VLAN in bridge,
                "Unexpected tagged VLAN, management PVID, bridge self, or WAN membership")
        state = guard(f"ip -4 addr show dev br-lan.1; ip -4 addr show dev br-lan.{VLAN}; "
                      "cat /etc/config/network; fw4 check && nft -a list flowtable inet fw4 ft && "
                      "nft list chain inet fw4 forward")
        record(report, "Applied VLAN and automatic firewall rules", state.decode(errors="replace"))
        require(f"inet {HOST}/24".encode() in state and f"inet {TEST_ADDRESS}/24".encode() in state and
                b"flags offload" in state and re.search(rb"\bflow (add|offload) @ft\b", state),
                "Management/test addresses or automatic firewall4 flowtable were missing after reload")
        if wired_password is not None:
            tagged_probe(report, wired_password)
        else:
            record(report, "Tagged dataplane probe", "Skipped. Bridge membership and fw4 state verified.")
    require(bridge_status(guard, "eth1") == before, "The original GEMAC2 VLAN membership did not return")
    require(request("/")[0] in (200, 302, 307), "Management HTTP did not return after VLAN cleanup")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=int, default=1)
    credentials = parser.add_mutually_exclusive_group()
    credentials.add_argument("--password-stdin", action="store_true")
    credentials.add_argument("--ask-password", action="store_true")
    wired = parser.add_mutually_exclusive_group()
    wired.add_argument("--wired-password-stdin", action="store_true")
    wired.add_argument("--ask-wired-password", action="store_true")
    args = parser.parse_args()
    if args.run < 1:
        parser.error("use a positive run number")
    password = (getpass("LuCI root password: ") if args.ask_password else
                sys.stdin.readline().rstrip("\r\n") if args.password_stdin else "")
    wired_password = (getpass("Wired endpoint SSH password: ") if args.ask_wired_password else
                      sys.stdin.readline().rstrip("\r\n") if args.wired_password_stdin else None)
    stem = f"luci-vlan-run-{args.run}"
    OUT.mkdir(parents=True, exist_ok=True)
    with (OUT / f"{stem}.log").open("x", encoding="utf-8") as report:
        with session(stem) as (guard, secret):
            listening = guard("netstat -lntp | grep -E '192[.]168[.]6[.]253:80 .*LISTEN.*uhttpd'")
            record(report, "Management HTTP listener", listening.decode(errors="replace"))
            physical = guard("test -d /sys/class/net/eth0 && test -d /sys/class/net/eth1 && "
                             "test $(cat /sys/class/net/eth1/carrier) = 1 && "
                             "test $(cat /sys/class/net/eth1/speed) = 1000 && "
                             "test $(cat /sys/class/net/eth1/duplex) = full && "
                             "ip link && ethtool eth0 && ethtool eth1 && bridge vlan show && "
                             "cat /etc/config/network /etc/board.json")
            record(report, "Board ports and VLAN defaults", physical.decode(errors="replace"))
            with ram_config_backup(guard, "wireless", reload_command="wifi reload"):
                start_ap(guard, secret, report)
                before = cpu(guard)
                luci(report, password)
                record(report, "Per-core CPU during HTTP checks, percent", utilization(before, cpu(guard)))
                memory = guard("grep -E '^(MemTotal|MemFree|MemAvailable):' /proc/meminfo")
                record(report, "RAM after authenticated LuCI requests", memory.decode(errors="replace"))
                vlan(guard, report, wired_password)
            errors = guard("(logread; dmesg) | grep -Ei 'sigill|illegal instruction|uhttpd.*segfault' | "
                           "sed 's/^/STAGE8A2_EXCEPTION /'")
            require(not re.search(rb"(?m)^STAGE8A2_EXCEPTION ", errors),
                    "Board log reported an illegal instruction or uhttpd crash")
        record(report, "Result", "PASS")


if __name__ == "__main__":
    main()
