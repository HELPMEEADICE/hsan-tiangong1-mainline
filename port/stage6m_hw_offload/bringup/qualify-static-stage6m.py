"""Run the Stage 6m static TCP gate on a cold-qualified WOE RAM boot."""

from contextlib import contextmanager, nullcontext
from dataclasses import asdict, dataclass
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import re
from secrets import randbits
import sys
from types import SimpleNamespace
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.dont_write_bytecode = True


def load(name, file):
    spec = spec_from_file_location(name, file)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


qualify = load("stage6m_qualify_static_board", HERE / "qualify-stage6m.py")
tcp = load("stage6m_qualify_static_tcp", HERE / "static-tcp.py")
canary_tcp = load("stage6m_qualify_static_canary", HERE / "static-canary-tcp.py")
ax211_handshake = load("stage6m_ax211_handshake", HERE / "ax211-tcp-handshake.py")
reconnect_ax211 = load("stage6m_qualify_static_reconnect", HERE / "reconnect-ax211.py")
routed = load("stage6m_qualify_static_routes", tcp.ROUTED_FIXTURE)
ax211 = load("stage6m_qualify_static_ax211", ROOT / "port/stage6i_hw_offload/ax211-stats.py")
MAC = rb"[a-f0-9]{2}(?::[a-f0-9]{2}){5}"
PIE_STATUS = "/sys/kernel/debug/hsan-pie-stage1/status"
HW_FIELDS = ("napt_frames", "napt_raw_octets", "ifc_frames", "ifc_raw_octets")


@dataclass(frozen=True)
class Topology:
    cookie: int
    sta: str
    ap: str
    lan_host: str
    lan_router: str
    lan_iface: str
    sta_port: int = tcp.WLAN_PORT
    lan_port: int = tcp.LAN_PORT


def read_mac(pattern, output, label):
    matches = re.findall(pattern, output, re.I | re.M)
    if len(matches) != 1:
        raise RuntimeError(f"Expected one MAC address for {label}")
    mac = matches[0].decode("ascii").lower()
    address = bytes.fromhex(mac.replace(":", ""))
    if not any(address) or address[0] & 1:
        raise RuntimeError(f"Expected a unicast MAC address for {label}")
    return mac


def ax211_delta(before, after):
    def difference(name):
        start = before.get("unicast", {}).get(name)
        end = after.get("unicast", {}).get(name)
        return end - start if start is not None and end is not None and end >= start else None

    if (before["interface_guid"] != after["interface_guid"] or
            before.get("status") or after.get("status") or
            before.get("decode_error") or after.get("decode_error")):
        return {}
    delta = {name: difference(name) for name in
             ("received_frames", "decrypt_successes", "ccmp_replays", "ccmp_decrypt_errors")}
    delta["receive_counters_live"] = any((delta[name] or 0) > 0 for name in
                                         ("received_frames", "decrypt_successes"))
    return delta


def parse_hardware_stats(output):
    matches = re.findall(rb"^WOE_STATIC direction=([01]) slot=\S+ frames=(\d+) raw_octets=(\d+) "
                         rb"ifc_frames=(\d+) ifc_raw_octets=(\d+)\r?$", output, re.M)
    return {tcp.DIRECTIONS[1 - int(index)]: dict(zip(HW_FIELDS, map(int, values)))
            for index, *values in matches}


def hardware_delta(before, after):
    return {direction: {key: after[direction][key] - value for key, value in counts.items()}
            for direction, counts in before.items() if direction in after}


def add_bench_flow(guard, topology):
    command = (f"woe-static-add {topology.cookie} {topology.sta_port} "
               f"{topology.lan_host} {topology.lan_router}")
    guard(f"printf '%s\\n' '{command}' | cat >{qualify.BRINGUP}")


def remove_bench_flow(guard, topology):
    guard(f"printf '%s\\n' 'woe-static-remove {topology.cookie}' | cat >{qualify.BRINGUP}")


def arm_bench_canary(guard, topology):
    guard(f"printf '%s\\n' 'woe-canary-arm {topology.cookie}' | cat >{qualify.BRINGUP}")


def remove_bench_canary(guard, topology):
    guard(f"printf '%s\\n' 'woe-canary-remove {topology.cookie}' | cat >{qualify.BRINGUP}")


@contextmanager
def keep_board_watchdog_fresh(console):
    pid_file = "/tmp/stage6m-static-wdt.pid"
    qualify.control.guarded(console,
        "(while printf . >&9; do sleep 1; done) </dev/null >/dev/null 2>&1 & "
        f"echo $! >{pid_file}")
    try:
        yield
    finally:
        qualify.stock.shell(console,
            f"printf . >&9; pid=$(cat {pid_file}); "
            f"case \"$pid\" in ''|*[!0-9]*) false;; *) kill \"$pid\" && : >{pid_file};; esac")


def measure_associated(console, status, report, client, password, *, add, remove, sample,
                       remove_in_flight, pin_neighbor, canary_hooks=None, source_port=tcp.WLAN_PORT,
                       warmup=False, trace_handshake=False, bootstrap=False):
    def guard(command):
        return qualify.control.guarded(console, command)

    def save(label, payload):
        routed.save(report, label, payload)

    def save_json(label, payload):
        save(label, json.dumps(payload, sort_keys=True).encode("ascii"))

    routed.previous.wait_for_lease(console, lambda _, command: guard(command))
    save("AX211 association", status)
    guid = re.findall(rb"^\s*GUID\s*:\s*([a-f0-9-]{36})\s*$", status, re.I | re.M)
    expected = (rb"^\s*Authentication\s*:\s*WPA2-Personal\s*$", rb"^\s*Cipher\s*:\s*CCMP\s*$",
                rb"^\s*Radio type\s*:\s*802\.11ax\s*$", rb"^\s*Channel\s*:\s*149\s*$")
    if b"AX211" not in status or len(guid) != 1 or any(not re.search(p, status, re.M) for p in expected):
        raise RuntimeError("Expected AX211 AX/149 under WPA2-PSK and CCMP")
    station = read_mac(rb"^\s*Physical address\s*:\s*(" + MAC + rb")\s*$", status, "AX211")
    ap = read_mac(rb"^\s*BSSID\s*:\s*(" + MAC + rb")\s*$", status, "BSSID")
    assoc = guard("hostapd_cli -p /tmp/hostapd all_sta; iw dev wlan0 info")
    save("DUT association", assoc)
    if (read_mac(rb"^(" + MAC + rb")\r?$", assoc, "hostapd station") != station or
            read_mac(rb"^\s*addr (" + MAC + rb")\r?$", assoc, "wlan0") != ap or
            not re.search(rb"^flags=.*\[ASSOC\].*\[AUTHORIZED\]", assoc, re.M)):
        raise RuntimeError("The AP and AX211 did not report the same authorized station")
    save("DUT isolated DHCP offer", guard("cat /tmp/wlan-dhcp.conf /tmp/wlan-dhcp.log"))
    if warmup:
        qualify.probe_a9_tcp(console, routed.profile, qualify.control.guarded)

    with routed.board_route(console, lambda _, command: guard(command), report) as iface:
        if iface != "eth1":
            raise RuntimeError("The static WOE fixture requires GEMAC2")
        lan_router = read_mac(rb"^(" + MAC + rb")\r?$",
                              guard("cat /sys/class/net/eth1/address"), "GEMAC2")
        topology = None
        remove_pending = False
        cpu = {}
        ax = {}
        hw = {}

        def peer_ready(output):
            nonlocal topology
            lan_host = read_mac(rb"^Linux Ethernet interface [^\s]+ MAC (" + MAC + rb")\r?$",
                                output, "isolated Linux endpoint")
            topology = Topology(randbits(64) or 1, station, ap, lan_host, lan_router, iface,
                                sta_port=source_port)
            save_json("Static TCP fixture", asdict(topology))

        def sample_hardware(phase):
            status = guard(f"awk '/^WOE_STATIC / {{ print }}' {PIE_STATUS}")
            save(f"PIE static hardware {phase}", status)
            hw[phase] = parse_hardware_stats(status)
            if sample is not None:
                sample(guard, topology, phase)
            return status

        def remove_static():
            nonlocal remove_pending
            if remove_pending:
                try:
                    ax["before-remove"] = ax211.query_stats(guid[0].decode("ascii"))
                    save_json("AX211 WLAN statistics before-remove", ax["before-remove"])
                    if "before-wlan-to-lan" in ax:
                        save_json("AX211 unicast delta before-remove",
                                  ax211_delta(ax["before-wlan-to-lan"], ax["before-remove"]))
                    sample_hardware("before-remove")
                finally:
                    remove(guard, topology)
                    remove_pending = False
                sample_hardware("after-remove")

        @contextmanager
        def static_flow():
            nonlocal remove_pending
            sample_hardware("before-add")
            remove_pending = True
            try:
                add(guard, topology)
                published = sample_hardware("after-add")
                active = (f"WOE_STATIC cookie={topology.cookie} ifc_keys=0xff "
                          "napt_valid=0x3 slot0=1 uncertain=0").encode("ascii")
                if active not in published.splitlines():
                    raise RuntimeError("Static IFC and both NAPT slots were not published")
                yield
            except BaseException as error:
                try:
                    remove_static()
                except Exception as cleanup_error:
                    error.add_note(f"Static removal could not be confirmed: {cleanup_error}")
                raise
            else:
                remove_static()

        def sample_counters(phase):
            if phase.startswith("after-"):
                cpu[phase] = routed.snapshot(console, lambda _, cmd: guard(cmd), report, phase)
            ax[phase] = ax211.query_stats(guid[0].decode("ascii"))
            save_json(f"AX211 WLAN statistics {phase}", ax[phase])
            sample_hardware(phase)
            if phase.startswith("before-"):
                cpu[phase] = routed.snapshot(console, lambda _, cmd: guard(cmd), report, phase)

        def run_io(fn, *args):
            return routed.profile.bench.keep_watchdog_alive(console, fn, *args)

        def arm_canary():
            sample_hardware("before-canary-arm")
            canary_hooks[0](guard, topology)

        def retire_canary():
            nonlocal remove_pending
            canary_hooks[1](guard, topology)
            remove_pending = False
            sample_hardware("after-canary-remove")

        def capture_handshake(source, endpoint):
            return ax211_handshake.capture_handshake(guid[0], station, source, endpoint, report)

        if pin_neighbor:
            guard(f"/bin/stage6m-arp set {station}")
        try:
            if bootstrap:
                rules = guard("/bin/nft list ruleset")
                save("Bootstrap nftables rules before connection", rules)
                if re.search(rb"(?m)^\s*flowtable\s+", rules):
                    raise RuntimeError("The bootstrap probe requires an empty flowtable setup")
                return canary_tcp.measure(routed, tcp, client, password, report, flow=nullcontext(),
                                          peer_ready=peer_ready, arm=lambda: None, remove=lambda: None,
                                          run_io=run_io, capture_handshake=capture_handshake)
            if canary_hooks is not None:
                result = canary_tcp.measure(routed, tcp, client, password, report, flow=static_flow(),
                                            peer_ready=peer_ready, arm=arm_canary, remove=retire_canary,
                                            run_io=run_io,
                                            capture_handshake=capture_handshake if trace_handshake else None)
                result["hardware_delta"] = hardware_delta(hw["before-canary-arm"], hw["after-canary-remove"])
                save_json("Canary retirement TCP and hardware result", result)
                return result
            barrier = (*remove_in_flight, remove_static) if remove_in_flight is not None else None
            result = tcp.measure(client, password, report, flow=static_flow(), sample=sample_counters,
                                 peer_ready=peer_ready, in_flight=barrier, run_io=run_io,
                                 source_port=source_port)
        finally:
            if pin_neighbor:
                guard(f"/bin/stage6m-arp del {station}")

    for direction, measurement in result.items():
        before, after = f"before-{direction}", f"after-{direction}"
        measurement["cpu_percent"] = [percent for percent, _ in routed.cpu_usage(cpu[before], cpu[after])]
        measurement["ax211_unicast_delta"] = ax211_delta(ax[before], ax[after])
        measurement["hardware_delta"] = hardware_delta(hw[before], hw[after])
        save_json(f"{direction} CPU and AX211 result", measurement)
    return result


def qualify_static_ap(console, image, tag, client, password, *, add=add_bench_flow,
                      remove=remove_bench_flow, sample=None,
                      remove_in_flight=None, pin_neighbor=False, canary=False,
                      canary_arm=arm_bench_canary, canary_remove=remove_bench_canary, reconnect=False,
                      bootstrap=False):
    """Register the WPA2 AX211 AP and measure the fixed TCP tuple in both directions.

    add(guard, topology) and remove(guard, topology) use the guarded
    board shell. sample(guard, topology, phase) can read hardware progress before
    and after add, each direction, and remove.
    remove_in_flight=(direction, offset_bytes) uses remove at the TCP barrier.
    canary=True runs the separate single-segment retirement fixture and uses
    canary_arm(guard, topology) and canary_remove(guard, topology) in the live socket.
    reconnect=True then rejoins the same temporary WPA2 profile and runs a new
    pinned static flow on the reserved alternate AX211 source port.
    This function uses the caller's RAM session and pinned SSH client.
    """
    if not re.fullmatch(r"[a-z0-9-]+", tag):
        raise ValueError("Use a lowercase Stage 6m run tag")
    if canary and remove_in_flight is not None:
        raise ValueError("Select either single-segment canary or bulk in-flight removal")
    if reconnect and not canary:
        raise ValueError("Active reconnect requires a successful canary retirement first")
    if bootstrap and (canary or remove_in_flight is not None):
        raise ValueError("The software bootstrap probe requires no static hardware rules")
    canary_hooks = (canary_arm, canary_remove) if canary else None
    profile = routed.profile
    suffix = "static-canary" if canary else "static-tcp"
    if reconnect:
        suffix = "static-reconnect"
    if bootstrap:
        suffix = "woe-bootstrap"
    path = qualify.OUT / f"{tag}-{suffix}.txt"
    args = SimpleNamespace(native_tx=False, buttons=False, open=False, band="5g", width=80,
                           reference_hostapd=False, directory=image, ap_only=False, he=True,
                           test_data=True, init_tx_schedule=False, dump_tx=False, mib=100)
    with path.open("xb") as report:
        routed.windows_routes(report)
        saved_profiles = routed.windows_test_profiles(report, "pre-existing test WLAN profiles")
        qualify.control.guarded(console, "ip link set eth1 up")
        if not qualify.previous.bench.gigabit_link(console, "eth1"):
            raise RuntimeError("GEMAC2 did not establish the PIE host rings")
        qualify.control.guarded(console, f"printf '%s\\n' woe-register >{qualify.BRINGUP}")
        result = None

        def trial(tty, status, _):
            nonlocal result
            try:
                result = measure_associated(tty, status, report, client, password, add=add, remove=remove,
                                            sample=sample, remove_in_flight=remove_in_flight,
                                            pin_neighbor=pin_neighbor, canary_hooks=canary_hooks,
                                            warmup=reconnect, trace_handshake=reconnect, bootstrap=bootstrap)
                if reconnect:
                    renewed_status = reconnect_ax211.reconnect(
                        tty, routed, lambda command: qualify.control.guarded(tty, command), report, status)
                    second = measure_associated(tty, renewed_status, report, client, password, add=add,
                                                remove=remove, sample=sample, remove_in_flight=None,
                                                pin_neighbor=True, source_port=tcp.RECONNECT_PORT,
                                                warmup=True)
                    for direction, measurement in second.items():
                        counts = measurement["hardware_delta"].get(direction, {})
                        if counts.get("napt_frames", 0) < 1 or counts.get("ifc_frames", 0) < 1:
                            raise RuntimeError(f"Reconnected static {direction} did not hit NAPT and IFC")
                    result = {"canary": result, "reconnected_static": second}
            finally:
                routed.release_test_lease(report)
            return True

        try:
            with (keep_board_watchdog_fresh(console),
                  patch.object(profile.stage6b, "shell", routed.stage_dhcp_route),
                  patch.object(profile.bench, "test_wireless_data", trial)):
                if not profile.stage6b.test_ap(console, args) or result is None:
                    raise RuntimeError("Could not qualify the static TCP path on the Stage 6m AP")
        finally:
            routed.windows_routes(report)
            if routed.windows_test_profiles(report, "remaining test WLAN profiles") != saved_profiles:
                raise RuntimeError("The temporary AX211 profile was not cleaned up")
    return result
