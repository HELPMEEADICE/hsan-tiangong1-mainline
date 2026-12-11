"""Redirect only the board's fixture-peer IPv4 egress to the physical GEMAC2."""

from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path
import re
from shlex import quote


def upload_neighbor(stage, guard, target):
    payload = Path(__file__).with_name("eth1-neighbor.arm").read_bytes()
    if sha256(payload).hexdigest() != "652ff35a17de657bc7cffb66f9756e0ced58eaa8e00f843a9af409f3d792e064":
        raise RuntimeError("RAM neighbor helper has an unexpected SHA-256")
    stage(guard, target, payload, executable=True)


@contextmanager
def bare_eth1_tx(guard, e5_command, client, evidence, board, peer, nic, helper):
    if peer != "192.168.6.161":
        raise RuntimeError("The fixture neighbor helper has a fixed IPv4 destination")
    status, raw, error = e5_command(client, f"cat /sys/class/net/{quote(nic)}/address")
    mac = raw.decode("ascii").strip().lower()
    if (status or not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", mac)
            or int(mac[:2], 16) & 1 or mac == "00:00:00:00:00:00"):
        raise RuntimeError(f"Could not prove the E5 fixture MAC on {nic}: {error!r}")

    metric = 40901
    prefix = f"{peer}/32"
    route = f"{prefix} dev eth1 scope link src {board} metric {metric}"
    neighbor = f'{quote(helper)} {{action}} "$(cat /sys/class/net/eth1/ifindex)" {mac}'
    exact_route = (
        'routes=$(ip -4 route show) && '
        f"printf '%s\\n' \"$routes\" | awk '$1 == \"{peer}\" || $1 == \"{prefix}\"'"
    )
    exact_neighbor = (
        'neighbors=$(ip -4 neigh show dev eth1) && '
        f"printf '%s\\n' \"$neighbors\" | awk '$1 == \"{peer}\"'"
    )
    lookup = f"ip -4 route get {peer} from {board}"
    original_state = (
        'printf "\\nWIRED_BARE_STATE_START\\n" && '
        'test "$(basename "$(readlink /sys/class/net/eth1/master)")" = br-lan && '
        'readlink /sys/class/net/eth1/master && bridge vlan show && '
        'ip -4 addr show dev eth1 && ip -4 addr show dev br-lan.1 && '
        'sha256sum /etc/config/network && '
        f'{lookup} | grep -E " dev br-lan[.]1([[:space:]]|$)" && '
        'printf "\\nWIRED_BARE_STATE_END\\n"'
    )
    preflight = (
        f'routes=$({exact_route}) && neighbors=$({exact_neighbor}) && '
        'test -z "$routes" && test -z "$neighbors" && '
        'all=$(cat /proc/sys/net/ipv4/conf/all/rp_filter) && '
        'ingress=$(cat /proc/sys/net/ipv4/conf/br-lan.1/rp_filter) && '
        'case "$all:$ingress" in 0:0|0:2|1:2|2:0|2:1|2:2) :;; *) exit 1;; esac && '
        'grep -Fx 0 /proc/sys/net/ipv4/conf/all/arp_filter && '
        'grep -Fx 0 /proc/sys/net/ipv4/conf/br-lan.1/arp_filter'
    )
    owned_route = (
        f'routes=$({exact_route}) && '
        'case "$routes" in "") :;; *) '
        f'printf "%s\\n" "$routes" | grep -Eq '
        f'"(^|[[:space:]])dev eth1([[:space:]]|$)" && '
        f'printf "%s\\n" "$routes" | grep -E "(^|[[:space:]])src {re.escape(board)}([[:space:]]|$)" && '
        f'printf "%s\\n" "$routes" | grep -Eq '
        f'"(^|[[:space:]])metric {metric}([[:space:]]|$)" && '
        f'ip -4 route del {route};; esac && '
        f'routes=$({exact_route}) && test -z "$routes"'
    )
    owned_neighbor = (
        f'neighbors=$({exact_neighbor}) && '
        'case "$neighbors" in "") :;; *) '
        f'printf "%s\\n" "$neighbors" | grep -Eiq '
        f'"(^|[[:space:]])lladdr {mac}([[:space:]]|$)" && '
        'printf "%s\\n" "$neighbors" | grep -Eq "(^|[[:space:]])PERMANENT([[:space:]]|$)" && '
        f'{neighbor.format(action="d")};; esac && '
        f'neighbors=$({exact_neighbor}) && test -z "$neighbors"'
    )

    with evidence.open("xb") as log:
        log.write(f"E5 {nic} {mac}\n".encode())

        def record(label, command):
            log.write(f"\n[{label}]\n".encode())
            log.flush()
            response = guard(command).replace(b"\r\n", b"\n")
            log.write(response)
            log.flush()
            return response

        def snapshot(label):
            state = record(label, original_state)
            match = re.search(rb"(?ms)^WIRED_BARE_STATE_START\n(.*?)\nWIRED_BARE_STATE_END$", state)
            if match is None:
                raise RuntimeError("Could not identify the GEMAC2 bridge/VLAN restore baseline")
            return match[1]

        before = snapshot("Bridge/VLAN membership, interface addresses, UCI hash and route before")
        record("Fixture specificity and inbound reverse path filtering", preflight)
        failure = None
        neighbor_attempted = False
        route_attempted = False
        try:
            neighbor_attempted = True
            added = record("Install only the fixture neighbor", f'{neighbor.format(action="a")}; '
                           'printf "\\nWIRED_BARE_NEIGH_RESULT %d\\n" "$?"')
            code = re.search(rb"(?m)^WIRED_BARE_NEIGH_RESULT (\d+)$", added)
            if code is None or code[1] != b"0":
                if code and code[1] == b"17":
                    neighbor_attempted = False
                raise RuntimeError("The kernel did not acknowledge creation of the fixture neighbor")
            record("Verify the static GEMAC2 neighbor",
                   f'neighbors=$({exact_neighbor}) && printf "%s\\n" "$neighbors" | '
                   f'grep -Ei "lladdr {mac}[[:space:]].*PERMANENT"')
            route_attempted = True
            record("Install and verify the untagged physical egress",
                   f'ip -4 route add {route} && {lookup} | grep -E " dev eth1([[:space:]]|$)"')
            yield
            record("Verify test egress stayed on the physical interface",
                   f'{lookup} | grep -E " dev eth1([[:space:]]|$)"')
        except BaseException as error:
            failure = error
            raise
        finally:
            problems = []
            for attempted, label, command in ((route_attempted, "Remove exact fixture route", owned_route),
                                              (neighbor_attempted, "Remove exact fixture neighbor", owned_neighbor)):
                if not attempted:
                    continue
                try:
                    record(label, command)
                except BaseException as error:
                    problems.append(f"{label}: {error}")
            try:
                if snapshot("Bridge/VLAN membership, interface addresses, UCI hash and route after") != before:
                    raise RuntimeError("Bridge/VLAN membership, addresses, UCI hash or original route changed")
            except BaseException as error:
                problems.append(str(error))
            if problems:
                message = "GEMAC2 bare egress cleanup: " + "; ".join(problems)
                if failure is None:
                    raise RuntimeError(message)
                failure.add_note(message)
