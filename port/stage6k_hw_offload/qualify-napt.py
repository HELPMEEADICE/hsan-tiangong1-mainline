"""Exercise NAPT on GEMAC2 with an isolated GEMAC3 MAC loopback."""

import argparse
from getpass import getpass
from hashlib import file_digest
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import re
import secrets
import shlex
import struct
import sys
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "analysis/stage6k_hw_offload"
TFTP = ROOT / "tftp"
SPEC = spec_from_file_location("stage6j_napt", ROOT / "port/stage6j_hw_offload/qualify-napt.py")
prior = module_from_spec(SPEC)
SPEC.loader.exec_module(prior)
bench, control, probe = prior.bench, prior.control, prior.probe
CAPTURE = "/bin/napt-capture"
GROUPS = ("sent", "wire", "cpu", "loop")
NEW_DST = bytes((198, 51, 100, 3))
NEW_PORT = 41002
VERIFICATION_COUNTERS = ("tx_frames", "rx_frames", "dn_match", "up_match", "napt_out")
BATCH_COUNTERS = (*VERIFICATION_COUNTERS, "ifc_to_napt", "dn_tocpu", "up_tocpu",
                  "stat_frames", "stat_bytes", "ifc_stat_frames")


def snapshot(console, report, label):
    status = control.guarded(console, f"cat {prior.STATUS}")
    bench.record(report, label, status)
    loop = re.search(rb"(?m)^GEMAC3_LOOP selected=(\d+) ctrl=([0-9a-f]+) mode=([0-9a-f]+) "
                     rb"enable=([0-9a-f]+) tx_frames=(\d+) rx_frames=(\d+)\r?$", status)
    pipe = re.search(rb"(?m)^NAPT_PIPE (.+)\r?$", status)
    state = re.search(rb"(?m)^napt_test_state=(\w+) slot_valid=(\d) slot=(\S+) egress=(\d+)", status)
    ifc = re.search(rb"(?m)^ifc_state=(\w+)", status)
    stat = re.search(rb"(?m)^NAPT_STAT 126 .* frames=(\d+) raw_octets=(\d+)\r?$", status)
    ifc_stat = re.search(rb"(?m)^IFC_STAT 127 .* frames=(\d+) raw_octets=(\d+)\r?$", status)
    if not (loop and pipe and state and ifc and stat and ifc_stat):
        raise RuntimeError(f"Incomplete counter and control evidence during {label}")
    counts = {key.decode(): int(value) for key, value in re.findall(rb"([a-z_]+)=(\d+)", pipe[1])}
    counts.update(tx_frames=int(loop[5]), rx_frames=int(loop[6]),
                  stat_frames=int(stat[1]), stat_bytes=int(stat[2]), ifc_stat_frames=int(ifc_stat[1]))
    return state[1].decode(), int(state[2]), int(loop[1]), ifc[1].decode(), counts


def expected_dnat(frame, ttl_decrement=1):
    result = bytearray(frame)
    result[:12] = probe.OUTPUT_MAC + probe.ROUTER_MAC
    result[22] -= ttl_decrement
    result[30:34] = NEW_DST
    result[36:38] = struct.pack("!H", NEW_PORT)
    result[24:26] = bytes(2)
    result[40:42] = bytes(2)
    result[24:26] = struct.pack("!H", probe.checksum(bytes(result[14:34])))
    udp = bytes(result[34:])
    pseudo = bytes(result[26:34]) + struct.pack("!BBH", 0, 17, len(udp))
    result[40:42] = struct.pack("!H", probe.checksum(pseudo + udp) or 0xffff)
    return bytes(result)


def counter_delta(before, after, quiet, name):
    if after[name] == quiet[name]:
        return after[name] - before[name]
    if before[name] == quiet[name] == 0:
        return after[name]
    raise RuntimeError(f"Counter {name} changed during the quiet sample")


def decode(rows):
    sent = {row[-1][66:70]: row[-1] for row in rows if row[0] == "sent"}
    if len(sent) != probe.COUNT:
        raise RuntimeError("The independent endpoint did not send the full numbered batch")
    seen = {name: set() for name in ("wire", "cpu", "loop", "loop_dnat", "cpu_dnat", "wire_dnat")}
    duplicated_dnat = 0
    loop_ttl_extra = 0
    for path, _, _, frame in rows:
        if path == "sent":
            continue
        key = frame[66:70]
        if key not in sent:
            raise RuntimeError("Received an unknown sequence for this capture nonce")
        seen[path].add(key)
        expected = expected_dnat(sent[key])
        extra = path == "loop" and frame == expected_dnat(sent[key], ttl_decrement=2)
        if frame == expected or extra:
            label = f"{path}_dnat"
            duplicated_dnat += key in seen[label]
            seen[label].add(key)
            loop_ttl_extra += extra
    return {name: len(values) for name, values in seen.items()} | {
        "duplicate_dnat": duplicated_dnat, "loop_dnat_extra_ttl_decrement": loop_ttl_extra,
    }


def cpu_control(batch):
    frames, delta = batch
    cpu_napt = delta["dn_tocpu"] + delta["up_tocpu"]
    return (frames["cpu"] == probe.COUNT and not frames["loop"] and not frames["cpu_dnat"] and
            not frames["wire_dnat"] and cpu_napt in (0, probe.COUNT) and
            delta["napt_out"] == delta["ifc_to_napt"] == cpu_napt and
            all(delta[key] == 0 for key in ("tx_frames", "rx_frames", "dn_match", "up_match", "stat_frames")))


def burst(console, report, client, password, ingress, stem, label, variant="match", dmac=probe.INPUT_MAC):
    token = secrets.token_hex(8)
    cpu_file = f"/tmp/napt-cpu-{token}"
    loop_file = f"/tmp/napt-loop-{token}"
    control.guarded(console, f"{CAPTURE} {ingress} {token} >{cpu_file} 2>&1 </dev/null & "
                    f"{CAPTURE} eth0 {token} >{loop_file} 2>&1 </dev/null & "
                    "for i in 1 2 3; do "
                    f"(grep -qx NAPT_CAPTURE_READY {cpu_file} && grep -qx NAPT_CAPTURE_READY {loop_file}) "
                    "&& break; sleep 1; done; "
                    f"grep -qx NAPT_CAPTURE_READY {cpu_file} && grep -qx NAPT_CAPTURE_READY {loop_file}")
    sender = (prior.STAGE / "napt-probe.py").read_text(encoding="utf-8")
    status, wired = bench.endpoint_command(client, password,
                                          f'/usr/bin/python -c {shlex.quote(sender)} "$iface" "$iface" '
                                          f'{token} {variant} {dmac.hex()}')
    bench.record(report, f"{label} Linux enp6s0 send and physical RX", wired)
    if status or not re.search(rb"(?m)^NAPT_SEND_DONE \S+ \S+ \S+ 32\r?$", wired):
        raise RuntimeError(f"Independent endpoint failed during {label}")
    command = ("for i in 1 2 3 4 5 6; do "
               f"(grep -qx NAPT_CAPTURE_DONE {cpu_file} && grep -qx NAPT_CAPTURE_DONE {loop_file}) "
               "&& break; sleep 1; done; "
               f"grep -qx NAPT_CAPTURE_DONE {cpu_file} && grep -qx NAPT_CAPTURE_DONE {loop_file} && "
               f"cat {cpu_file} && printf 'HSAN6K_%s\\n' LOOP_CAPTURE && cat {loop_file}")
    received = control.guarded(console, command)
    bench.record(report, f"{label} GEMAC2 CPU and GEMAC3 loopback", received)
    cpu, loop = re.split(rb"(?m)^HSAN6K_LOOP_CAPTURE\r?\n", received, maxsplit=1)
    rows = prior.packets(wired) + prior.packets(cpu)
    rows.extend(("loop", sec, usec, frame) for _, sec, usec, frame in prior.packets(loop))
    for group in GROUPS:
        prior.save_pcap(OUT / f"{stem}-{label}-{group}.pcap", [row for row in rows if row[0] == group])
    result = decode(rows)
    bench.record(report, f"{label} packet verification", repr(result).encode())
    return result


def loopback_control(console, report, image, stem):
    helper = image / "loopback-send"
    if not helper.is_file():
        return
    with helper.open("rb") as file:
        expected = file_digest(file, "sha256").hexdigest().encode()
    observed = control.guarded(console, "sha256sum /bin/loopback-send")
    if not re.search(rb"(?m)^" + expected + rb"\s+/bin/loopback-send\r?$", observed):
        raise RuntimeError("GEMAC3 loopback sender SHA-256 differs on the board")
    token = secrets.token_hex(8)
    capture = f"/tmp/napt-loop-direct-{token}"
    before = snapshot(console, report, "GEMAC3 direct control before")[-1]
    frame = probe.probe(probe.ROUTER_MAC, token.encode(), 0, dmac=probe.OUTPUT_MAC)
    attempt = control.guarded(console, f"{CAPTURE} eth0 {token} >{capture} 2>&1 </dev/null & "
                              f"for i in 1 2 3; do grep -qx NAPT_CAPTURE_READY {capture} && break; sleep 1; done; "
                              f"grep -qx NAPT_CAPTURE_READY {capture} && "
                              f"{{ /bin/loopback-send {frame.hex()}; echo loopback_send_status=$?; }}")
    bench.record(report, "GEMAC3 direct transmit request", attempt)
    evidence = control.guarded(console, f"for i in 1 2 3 4 5 6; do grep -qx NAPT_CAPTURE_DONE {capture} && "
                               f"break; sleep 1; done; grep -qx NAPT_CAPTURE_DONE {capture} && cat {capture}")
    bench.record(report, "GEMAC3 direct control capture", evidence)
    rows = prior.packets(evidence)
    prior.save_pcap(OUT / f"{stem}-mac-direct-loop.pcap", rows)
    after = snapshot(console, report, "GEMAC3 direct control after")[-1]
    quiet = snapshot(console, report, "GEMAC3 direct control quiet")[-1]
    counts = {key: counter_delta(before, after, quiet, key) for key in VERIFICATION_COUNTERS}
    bench.record(report, "GEMAC3 direct transmit result",
                 repr({"exact": sum(row[-1] == frame for row in rows), "counts": counts}).encode())


def ddr_snapshot(console, report, name, compare=None):
    path = f"/tmp/stage6k-napt-ddr-{name}.bin"
    output = control.guarded(console, f"/bin/napt-ddr-capture take {name} && sha256sum {path}")
    bench.record(report, f"IPv4 NAPT DDR {name}", output)
    if compare:
        output = control.guarded(console, f"/bin/napt-ddr-capture diff {compare} {name} 32")
        bench.record(report, f"IPv4 NAPT DDR changes {compare} to {name}", output)


def query_slot(console, report, phase):
    output = control.guarded(console, f"printf '%s\\n' napt-query-slot >{prior.CONTROL}; "
                             "echo slot_query_status=$?")
    bench.record(report, f"NAPT physical slot query {phase}", output)
    snapshot(console, report, f"NAPT physical slot response {phase}")


def test(console, report, client, password, args, stem):
    bench.stock.watchdog_open(console)
    # Keep link and promiscuous-mode notices in dmesg while sending long serial guards.
    bench.stock.shell(console, "dmesg -n 4")
    locks = control.guarded(console, "cat /proc/mounts; for i in 0 1 2 3 4 5 6 7 8 9 10; do "
                            "cat /sys/class/mtd/mtd$i/flags || exit 1; done")
    bench.record(report, "RAM mounts and MTD flags", locks)
    flags = re.findall(rb"(?m)^0x([0-9a-f]+)\r?$", locks)
    if (len(flags) != 11 or any(int(flag, 16) & 0x400 for flag in flags) or
            re.search(rb"(?m)^(?:/dev/(?:mtd|ubi)|ubi\d+:)", locks)):
        raise RuntimeError("Expected eleven locked MTD partitions and RAM mounts")
    with (args.image / "napt-capture").open("rb") as file:
        expected = file_digest(file, "sha256").hexdigest().encode()
    observed = control.guarded(console, f"sha256sum {CAPTURE}")
    if not re.search(rb"(?m)^" + expected + rb"\s+" + CAPTURE.encode() + rb"\r?$", observed):
        raise RuntimeError("NAPT capture helper SHA-256 differs on the board")
    with patch.object(bench, "board_command", control.guarded):
        ingress = bench.connected_port(console, report)
    if ingress != "eth1" or not re.search(rb"(?m)^4\r?$", control.guarded(console, "/bin/ifc-capture --phy eth0")):
        raise RuntimeError("Expected GEMAC3 at eth0/PHY4 and GEMAC2 at eth1/PHY3")
    control.guarded(console, f"echo 0 >/proc/sys/net/ipv4/ip_forward && "
                    "(test ! -f /proc/sys/net/ipv6/conf/eth0/disable_ipv6 || "
                    "echo 1 >/proc/sys/net/ipv6/conf/eth0/disable_ipv6) && "
                    f"ifconfig {ingress} {bench.BOARD} netmask 255.255.255.0 up && ip link set eth0 promisc on")
    mac_output = control.guarded(console, f"cat /sys/class/net/{ingress}/address")
    mac = re.search(rb"(?m)^((?:[0-9a-f]{2}:){5}[0-9a-f]{2})\r?$", mac_output)
    if not mac:
        raise RuntimeError("DUT ingress MAC missing")
    board_mac = bytes.fromhex(mac[1].decode().replace(":", ""))
    snapshot(console, report, "Power-on state")
    prior.command(console, "napt-init")
    prior.command(console, "napt-lookup-init")
    prior.command(console, "napt-engine-init")
    if args.direct_stat:
        prior.command(console, "napt-direct-stat")
    bench.record(report, "NAPT initialization", control.guarded(console, f"cat {prior.STATUS}"))
    prior.control_path(report, client, password, "before")
    ddr_helper = args.image / "napt-ddr-capture"
    if ddr_helper.is_file():
        with ddr_helper.open("rb") as file:
            expected = file_digest(file, "sha256").hexdigest().encode()
        observed = control.guarded(console, "sha256sum /bin/napt-ddr-capture")
        if not re.search(rb"(?m)^" + expected + rb"\s+/bin/napt-ddr-capture\r?$", observed):
            raise RuntimeError("NAPT DDR capture helper SHA-256 differs on the board")

    def sample(label, variant="match", dmac=probe.INPUT_MAC):
        before = snapshot(console, report, f"{label} before")[-1]
        frames = burst(console, report, client, password, ingress, stem, label, variant, dmac)
        after = snapshot(console, report, f"{label} after")[-1]
        quiet = snapshot(console, report, f"{label} quiet")[-1]
        delta = {key: counter_delta(before, after, quiet, key) for key in BATCH_COUNTERS}
        bench.record(report, f"{label} hardware counter delta", repr(delta).encode())
        return frames, delta

    try:
        prior.command(console, f"gemac3-loop-{args.loop_mode}")
        if args.pa_port10:
            prior.command(console, "napt-pa-port10-stock")
            snapshot(console, report, "PA port 10 stock bit enabled")
            prior.control_path(report, client, password, "with PA port 10 profile")
        state = snapshot(console, report, "Loopback armed, IFC 12 idle")
        if state[:4] != ("pristine", 0, 1 if args.loop_mode == 1 else 4, "pristine"):
            raise RuntimeError("Unexpected starting NAPT, IFC or GEMAC3 loopback state")
        loopback_control(console, report, args.image, stem)
        baseline = sample("baseline")
        if args.ifc_direct:
            try:
                prior.command(console, "ifc-direct-gemac3")
                prior.control_path(report, client, password, "while IFC direct control active")
                forwarded = sample("ifc-direct-active")
                if args.ifc_slot0_bypass:
                    try:
                        prior.command(console, "ifc-slot0-bypass-gemac2")
                        snapshot(console, report, "IFC slot 0 bypass limited to GEMAC2")
                        forwarded = sample("ifc-direct-slot0-bypass")
                    finally:
                        prior.command(console, "ifc-slot0-restore")
                    snapshot(console, report, "IFC slot 0 original key restored")
            finally:
                prior.command(console, "ifc-remove")
            replay = sample("ifc-direct-removed")
            prior.control_path(report, client, password, "after IFC direct control")
            frames, delta = forwarded
            if (frames["loop"] != probe.COUNT or
                any(delta[key] != probe.COUNT for key in ("ifc_stat_frames", "tx_frames", "rx_frames")) or
                any(delta[key] for key in ("dn_match", "up_match", "napt_out")) or
                replay[0]["cpu"] != probe.COUNT or replay[1]["tx_frames"]):
                raise RuntimeError("Scoped IFC direct transmission did not pass the GEMAC3 control")
            bench.record(report, "IFC direct acceptance", b"32 unique loopback frames with independent IFC and MAC counts")
            return
        warm = sample("warm-baseline", dmac=probe.INPUT_MAC if args.ifc_complement else board_mac)
        if ddr_helper.is_file():
            ddr_snapshot(console, report, "pre")
        try:
            prior.command(console, "napt-install-lan1")
            state = snapshot(console, report, "NAPT insert, IFC 12 idle")
            if state[:2] != ("active", 1) or state[3] != "pristine":
                raise RuntimeError("NAPT did not return an active slot with IFC 12 idle")
            if ddr_helper.is_file():
                ddr_snapshot(console, report, "active", compare="pre")
            if args.query_slot:
                query_slot(console, report, "active")
            active = sample("active")
            # Keep the matched tuple's destination MAC stable during the complement trial.
            local = None if args.ifc_complement else sample("active-local-dmac", dmac=board_mac)
            miss = sample("wrong-dport", "miss", board_mac)
            admission, admission_miss, selector, selector_miss, retained_replay, bypass_local = (None,) * 6
            complement_ok = True
            bypass = args.ifc_slot0_bypass or args.ifc_complement
            if args.ifc_admission or args.ifc_priority or args.ifc_selector or bypass:
                operation = "ifc-install-napt"
                if args.ifc_priority:
                    operation += f"-pri{args.ifc_priority}"
                prior.command(console, operation)
                snapshot(console, report, "GEMAC2 exact-DMAC IFC admission installed")
                prior.control_path(report, client, password, "while IFC admission active")
                admission = sample("ifc-admission-active")
                admission_miss = sample("ifc-admission-wrong-dport", "miss")
                if args.ifc_selector:
                    try:
                        prior.command(console, "ifc-selector-stock")
                        snapshot(console, report, "IFC selector set to stock zero")
                        selector = sample("ifc-selector-active")
                        selector_miss = sample("ifc-selector-wrong-dport", "miss")
                        try:
                            prior.control_path(report, client, password, "while IFC selector zero")
                        except RuntimeError as error:
                            bench.record(report, "Management control during selector zero", str(error).encode())
                    finally:
                        prior.command(console, "ifc-selector-restore")
                    snapshot(console, report, "IFC selector original value restored")
                    prior.control_path(report, client, password, "after IFC selector restore")
                if bypass:
                    if args.ifc_complement:
                        enable = "ifc-complement-enable"
                        restore = "ifc-complement-restore"
                    else:
                        enable = "ifc-slot0-bypass-gemac2"
                        restore = "ifc-slot0-restore"
                    try:
                        prior.command(console, enable)
                        snapshot(console, report, "IFC slot 0 bypass limited to GEMAC2")
                        if args.ifc_complement:
                            try:
                                prior.control_path(report, client, password, "while IFC CPU fallback is active")
                            except RuntimeError as error:
                                complement_ok = False
                                bench.record(report, "Management control during CPU fallback test", str(error).encode())
                            bypass_local = sample("ifc-complement-local-dmac", "miss", board_mac)
                        selector = sample("ifc-slot0-bypass-active")
                        selector_miss = sample("ifc-slot0-bypass-wrong-dport", "miss")
                        if ddr_helper.is_file() and (selector[1]["dn_match"] or selector[1]["up_match"]):
                            ddr_snapshot(console, report, "post-hit", compare="active")
                        if args.keep_admission_replay:
                            prior.command(console, "napt-remove-keep-admission")
                            retained = snapshot(console, report, "NAPT erased with IFC admission retained")
                            if retained[:2] != ("removed", 0) or retained[3] != "active":
                                raise RuntimeError("The NAPT-only removal did not preserve IFC admission")
                            if args.query_slot:
                                query_slot(console, report, "removed with admission retained")
                            retained_replay = sample("napt-only-delete-replay")
                    finally:
                        prior.command(console, restore)
                    snapshot(console, report, "IFC slot 0 original key restored")
                    prior.control_path(report, client, password, "after IFC slot 0 restore")
        finally:
            prior.command(console, "napt-remove")
        state = snapshot(console, report, "After targeted NAPT deletion")
        if args.query_slot:
            query_slot(console, report, "removed")
        if ddr_helper.is_file():
            ddr_snapshot(console, report, "removed", compare="active")
        replay = sample("deleted-replay")
        replay_local = sample("deleted-replay-local-dmac", dmac=board_mac)
    finally:
        try:
            if args.pa_port10:
                prior.command(console, "napt-pa-port10-restore")
                snapshot(console, report, "PA port 10 original row restored")
        finally:
            try:
                prior.command(console, "gemac3-loop-off")
            finally:
                control.guarded(console, "ip link set eth0 promisc off && ip link set eth0 down")

    prior.control_path(report, client, password, "after")
    controls = [baseline, warm, miss, replay, replay_local]
    matches = [batch for batch in (active, local) if batch is not None]
    if admission is not None:
        controls.append(admission_miss)
        matches.append(admission)
    if selector is not None:
        controls.append(selector_miss)
        matches.append(selector)
    if retained_replay is not None:
        controls.append(retained_replay)
    if bypass_local is not None:
        controls.append(bypass_local)
    valid_controls = all(cpu_control(batch) for batch in controls)
    valid_edit = any(frames["loop_dnat"] == probe.COUNT and not frames["duplicate_dnat"] and
                     frames["loop"] == probe.COUNT and not frames["cpu"] and not frames["wire_dnat"] and
                     delta["tx_frames"] == delta["rx_frames"] == delta["napt_out"] == probe.COUNT and
                     delta["ifc_to_napt"] == probe.COUNT and
                     delta["dn_match"] + delta["up_match"] == probe.COUNT and
                     (not args.direct_stat or (delta["stat_frames"] == probe.COUNT and
                      delta["stat_bytes"] in (70 * probe.COUNT, 74 * probe.COUNT)))
                     for frames, delta in matches)
    if not (state[:2] == ("removed", 0) and complement_ok and valid_controls and valid_edit):
        raise RuntimeError("Exact GEMAC3 DNAT, NAPT hit count or deletion fallback was not established")
    bench.record(report, "Acceptance", b"32 DNAT paths verified by GEMAC3 capture, MAC TX and NAPT output")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=int, required=True)
    parser.add_argument("--image", type=Path, default=TFTP / "stage6k_hw_offload/diagnostic-1")
    parser.add_argument("--loop-mode", type=int, choices=(1, 2), default=1)
    parser.add_argument("--ifc-admission", action="store_true", help="also try the scoped IFC IP action")
    parser.add_argument("--ifc-priority", type=int, choices=(1, 3), help="try IFC IP action with explicit priority")
    parser.add_argument("--ifc-direct", action="store_true", help="run IFC-to-GEMAC3 control with no NAPT rule")
    parser.add_argument("--ifc-selector", action="store_true", help="compare the stock IFC selector value and restore it")
    parser.add_argument("--ifc-slot0-bypass", action="store_true", help="temporarily exclude GEMAC2 from slot 0")
    parser.add_argument("--ifc-complement", action="store_true", help="retain the CPU trap for traffic outside the trial")
    parser.add_argument("--query-slot", action="store_true", help="query original hardware slot status before and after removal")
    parser.add_argument("--keep-admission-replay", action="store_true", help="replay after deleting NAPT alone")
    parser.add_argument("--direct-stat", action="store_true", help="bind the experimental direct stat126 selector")
    parser.add_argument("--pa-port10", action="store_true", help="apply and restore the measured stock port 10 bit")
    parser.add_argument("--password-stdin", action="store_true")
    args = parser.parse_args()
    args.image = args.image.resolve()
    if args.run < 1 or not args.image.is_relative_to(TFTP / "stage6k_hw_offload"):
        parser.error("use a new run number and a Stage 6k TFTP image")
    if args.ifc_direct and (args.ifc_admission or args.ifc_priority or args.direct_stat or
                            args.pa_port10 or args.ifc_selector or args.query_slot or args.ifc_complement):
        parser.error("use the IFC direct control on its own")
    if sum((args.ifc_selector, args.ifc_slot0_bypass, args.ifc_complement)) > 1:
        parser.error("compare IFC selector, slot 0 bypass and CPU fallback in separate runs")
    if args.keep_admission_replay and (not (args.ifc_slot0_bypass or args.ifc_complement) or args.ifc_direct):
        parser.error("the NAPT-only deletion experiment requires scoped slot 0 bypass and IP admission")
    control.verify_backups()
    bench.stock.verify_manifest(args.image, "SHA256SUMS")
    password = sys.stdin.readline().rstrip("\r\n") if args.password_stdin else getpass("Linux fixture SSH password: ")
    stem = f"napt-{args.run}-gemac3-loop"
    if any(OUT.glob(f"{stem}.*")) or any(OUT.glob(f"{stem}-*")):
        parser.error("use a new run number to retain evidence")
    with bench.remote.connect(password) as client, (OUT / f"{stem}.txt").open("xb") as report:
        bench.remote.PinnedHostKey().missing_host_key(client, bench.remote.HOST,
                                                    client.get_transport().get_remote_server_key())
        try:
            with (bench.stock.ram_session(TFTP, OUT / f"{stem}-board.log") as console,
                  patch.object(bench.previous, "TFTP", TFTP)):
                bench.previous.return_to_bootloader(console)
                console.transfer = lambda address, image: bench.previous.transfer(console, address, image)
                bench.stock.boot(console, args.image, bench.previous.MAIN_FILES, rb"(?m)^" + bench.stock.SHELL)
                try:
                    test(console, report, client, password, args, stem)
                finally:
                    try:
                        bench.stock.nand_audit(console)
                    finally:
                        bench.previous.return_to_bootloader(console)
        finally:
            with bench.stock.ram_session(TFTP, OUT / f"{stem}-uboot-confirmed.log") as console:
                console.send(b"\x03", "Independently verify the U-Boot prompt")
                console.wait_for(bench.stock.UBOOT, 5, stop_autoboot=True)


if __name__ == "__main__":
    main()
