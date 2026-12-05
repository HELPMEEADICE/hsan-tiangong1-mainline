"""Record Stage 6j routed-probe ingress, wire/CPU output, and NAPT counters."""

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


STAGE = Path(__file__).resolve().parent


def load(name):
    spec = spec_from_file_location(name, STAGE / f"{name}.py")
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


control = load("qualify-ifc")
probe = load("napt-probe")
bench = control.bench
OUT = control.OUT
TFTP = control.TFTP
STATUS = bench.DEBUGFS + "/status"
CONTROL = bench.DEBUGFS + "/control"
IMAGE = TFTP / "stage6j_hw_offload/napt"
FRAME = re.compile(rb"(?m)^FRAME (sent|wire|cpu) (\d+)\.(\d{6}) ([0-9a-f]+)\r?$")


def snapshot(console, report, label):
    data = control.guarded(console, f"cat {STATUS}")
    bench.record(report, label, data)
    state = re.search(rb"(?m)^napt_test_state=(\w+) slot_valid=(\d) slot=(\S+) egress=(\d+)", data)
    if not state:
        raise RuntimeError(f"NAPT state missing during {label}")
    counts = {}
    for table, frames, octets in re.findall(
            rb"(?m)^(IFC_STAT 127|NAPT_STAT 126) [0-9a-f ]+ frames=(\d+) raw_octets=(\d+)\r?$", data):
        counts[table.split()[0].decode()] = (int(frames), int(octets))
    if set(counts) != {"IFC_STAT", "NAPT_STAT"}:
        raise RuntimeError(f"Counter reading missing during {label}")
    pipeline = re.search(rb"(?m)^NAPT_PIPE (.+)\r?$", data)
    if pipeline:
        counts["pipeline"] = {name.decode(): int(value) for name, value in re.findall(
            rb"([a-z_]+)=(\d+)", pipeline[1])}
        l3 = re.search(rb"(?m)^NAPT_L3 l3_to_napt=(\d+)\r?$", data)
        if l3:
            counts["pipeline"]["l3_to_napt"] = int(l3[1])
    return state[1].decode(), int(state[2]), state[3].decode(), counts


def command(console, operation):
    return control.guarded(console, f"printf '%s\\n' {shlex.quote(operation)} >{CONTROL}")


def packets(data):
    return [(path.decode(), int(sec), int(usec), bytes.fromhex(frame.decode()))
            for path, sec, usec, frame in FRAME.findall(data)]


def save_pcap(path, rows):
    with path.open("xb") as file:
        file.write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for _, sec, usec, frame in rows:
            file.write(struct.pack("<IIII", sec, usec, len(frame), len(frame)))
            file.write(frame)


def check_output(rows):
    inputs = {row[-1][66:70]: row[-1] for row in rows if row[0] == "sent"}
    if len(inputs) != probe.COUNT:
        raise RuntimeError("The endpoint did not send the full distinct probe batch")
    categories = {"cpu_raw": 0, "cpu_ttl_only": 0, "cpu_edited": 0, "wire_edited": 0, "unexpected": 0}
    seen = set()
    for path, _, _, frame in rows:
        if path == "sent":
            continue
        sequence = frame[66:70]
        original = inputs.get(sequence)
        if original is None or (path, sequence) in seen:
            categories["unexpected"] += 1
            continue
        seen.add((path, sequence))
        if path == "cpu" and frame == original:
            categories["cpu_raw"] += 1
            continue
        expected = bytearray(original)
        expected[22] -= 1
        expected[24:26] = b"\x00\x00"
        expected[24:26] = struct.pack("!H", probe.checksum(bytes(expected[14:34])))
        if path == "cpu" and frame == expected:
            categories["cpu_ttl_only"] += 1
            continue
        expected[:12] = probe.OUTPUT_MAC + probe.ROUTER_MAC
        udp = frame[34:70]
        pseudo = frame[26:34] + struct.pack("!BBH", 0, 17, len(udp))
        if (frame == expected and probe.checksum(frame[14:34]) == 0 and probe.checksum(pseudo + udp) == 0):
            categories[f"{path}_edited"] += 1
        else:
            categories["unexpected"] += 1
    return categories


def cpu_control(capture):
    return (capture["cpu_raw"] + capture["cpu_ttl_only"] == probe.COUNT and
            not (capture["cpu_edited"] or capture["wire_edited"] or capture["unexpected"]))


def burst(console, report, client, password, port, peer_port, stem, label, variant, dmac):
    token = secrets.token_hex(8)
    capture = f"/tmp/napt-{token}"
    control.guarded(console, f"/bin/napt-capture {port} {token} >{capture} 2>&1 </dev/null & "
                    f"for i in 1 2 3; do grep -qx NAPT_CAPTURE_READY {capture} && break; sleep 1; done; "
                    f"grep -qx NAPT_CAPTURE_READY {capture}")
    sender = (STAGE / "napt-probe.py").read_text(encoding="utf-8")
    rx_arg = shlex.quote(peer_port) if peer_port else '"$iface"'
    status, wired = bench.endpoint_command(client, password,
                                          f'/usr/bin/python -c {shlex.quote(sender)} "$iface" {rx_arg} '
                                          f'{token} {variant} {dmac.hex()}')
    bench.record(report, f"{label} endpoint capture", wired)
    cpu = control.guarded(console, f"for i in 1 2 3 4 5 6; do grep -qx NAPT_CAPTURE_DONE {capture} && break; "
                          f"sleep 1; done; cat {capture}; grep -qx NAPT_CAPTURE_DONE {capture}")
    bench.record(report, f"{label} CPU capture", cpu)
    if status or not re.search(rb"(?m)^NAPT_SEND_DONE \S+ \S+ \S+ 32\r?$", wired):
        raise RuntimeError(f"The Linux endpoint did not complete {label}")
    rows = packets(wired + b"\n" + cpu)
    for group in ("sent", "wire", "cpu"):
        filtered = [row for row in rows if row[0] == group]
        save_pcap(OUT / f"{stem}-{label}-{group}.pcap", filtered)
    result = check_output(rows)
    bench.record(report, f"{label} decoded frames", repr(result).encode())
    return result


def control_path(report, client, password, name):
    bench.control_probe(report, client, password, f"{name} ARP/ICMP/TCP control")


def test(console, report, client, password, args, stem):
    bench.stock.watchdog_open(console)
    locks = control.guarded(console, "cat /proc/mounts; for i in 0 1 2 3 4 5 6 7 8 9 10; do "
                            "cat /sys/class/mtd/mtd$i/flags || exit 1; done")
    bench.record(report, "RAM mounts and read-only MTD flags", locks)
    flags = re.findall(rb"(?m)^0x([0-9a-f]+)\r?$", locks)
    if (len(flags) != 11 or any(int(flag, 16) & 0x400 for flag in flags) or
            re.search(rb"(?m)^(?:/dev/(?:mtd|ubi)|ubi\d+:)", locks)):
        raise RuntimeError("Expected eleven locked MTD partitions and RAM mounts")
    with (args.image / "napt-capture").open("rb") as file:
        expected = file_digest(file, "sha256").hexdigest().encode()
    observed = control.guarded(console, "sha256sum /bin/napt-capture")
    if not re.search(rb"(?m)^" + expected + rb"\s+/bin/napt-capture\r?$", observed):
        raise RuntimeError("NAPT capture helper SHA-256 differs on the board")
    if args.egress == "gemac3":
        links = control.guarded(console, 'ip link set eth0 up && ip link set eth1 up && sleep 3 && '
                                'test "$(/bin/ifc-capture --phy eth0)" = 4 && '
                                'test "$(/bin/ifc-capture --phy eth1)" = 3 && '
                                'cat /sys/class/net/eth0/carrier /sys/class/net/eth1/carrier')
        if re.findall(rb"(?m)^1\r?$", links) != [b"1", b"1"]:
            raise RuntimeError("Both isolated GEMAC links must be up")
        port = "eth1"
    else:
        with patch.object(bench, "board_command", control.guarded):
            port = bench.connected_port(console, report)
    control.guarded(console, f"(test -r {STATUS} || mount -t debugfs debugfs /sys/kernel/debug) && "
                    f"echo 0 >/proc/sys/net/ipv4/ip_forward && "
                    f"ifconfig {port} {bench.BOARD} netmask 255.255.255.0 up")
    mac_output = control.guarded(console, f"cat /sys/class/net/{port}/address")
    mac = re.search(rb"(?m)^((?:[0-9a-f]{2}:){5}[0-9a-f]{2})\r?$", mac_output)
    if not mac:
        raise RuntimeError("DUT ingress MAC missing")
    board_mac = bytes.fromhex(mac[1].decode().replace(":", ""))
    snapshot(console, report, "Power-on state")
    command(console, "napt-init")
    snapshot(console, report, "NAPT BAR initialization")
    if args.engine_init:
        command(console, "napt-engine-init")
        readback = control.guarded(console, f"cat {STATUS}")
        bench.record(report, "NAPT engine initialization", readback)
        if not re.search(rb"(?m)^NAPT_TEST_ENGINE_INIT completed=2 fault=0\r?$", readback):
            raise RuntimeError("NAPT engine initialization did not confirm both operations")
    control_path(report, client, password, "before")

    def sample(label, variant="match", dmac=probe.INPUT_MAC):
        capture = burst(console, report, client, password, port, args.peer_port, stem, label, variant, dmac)
        counters = snapshot(console, report, f"{label} counters")[-1]
        quiet = snapshot(console, report, f"{label} quiet counters")[-1]
        return capture, counters, quiet

    baseline = sample("baseline")
    if not cpu_control(baseline[0]):
        raise RuntimeError("Control did not establish exclusive CPU receive without MAC rewriting")
    # Repeat the exact tuple before insertion to expose warm packet-processing state.
    baseline_repeat = sample("baseline-repeat")
    operations = {"gemac2": "napt-install", "gemac3": "napt-install-lan1", "cpu": "napt-install-cpu"}
    try:
        command(console, operations[args.egress])
        installed = snapshot(console, report, "After NAPT insert")
        if installed[:2] != ("active", 1):
            raise RuntimeError("NAPT did not return an active physical slot")
        matched = sample("active")
        missed = sample("different-dport", "miss")
        matched_local = sample("active-local-dmac", dmac=board_mac)
        if not args.skip_ifc:
            command(console, "ifc-install-no-fwd" if args.ifc_no_fwd else "ifc-install")
            ifc = snapshot(console, report, "After dynamic IFC installation")
            active_ifc = sample("active-ifc")
            command(console, "ifc-remove")
    finally:
        try:
            command(console, "napt-remove")
        finally:
            removed = snapshot(console, report, "After NAPT delete attempt")
    replay = sample("replay")
    replay_miss = sample("replay-different-dport", "miss")
    control_path(report, client, password, "after")

    destination = "cpu_edited" if args.egress == "cpu" else "wire_edited"
    snapshots = [("baseline-repeat", baseline_repeat[1]), ("after insert", installed[-1]), ("active", matched[1]),
                 ("active quiet", matched[2]), ("active with local DMAC", matched_local[1]),
                 ("unmatched port", missed[1]), ("removed", removed[-1]),
                 ("replay", replay[1]), ("replay with unmatched port", replay_miss[1])]
    if not args.skip_ifc:
        snapshots.extend((("IFC installed", ifc[-1]), ("active with IFC", active_ifc[1])))
    for label, counters in snapshots:
        bench.record(report, f"{label} raw counter snapshot", repr(counters).encode())
    if matched_local[0][destination] > matched[0][destination]:
        matched = matched_local
    if (matched[0][destination] != probe.COUNT or matched[0]["unexpected"] or
            not all(cpu_control(batch[0]) for batch in (baseline_repeat, missed, replay, replay_miss)) or
            removed[:2] != ("removed", 0)):
        raise RuntimeError("Active NAPT edit, targeted removal, or CPU fallback criteria were not met")
    if not args.skip_ifc and (active_ifc[1]["IFC_STAT"] != (probe.COUNT, probe.COUNT * 74) or
                             replay[1]["IFC_STAT"] != (0, 0)):
        raise RuntimeError("Dedicated IFC counters did not match live and replay batches")
    # A CPU egress result localizes the edit. Physical output is needed for the wired gate.
    bench.record(report, "Packet editing result", f"Verified {destination} for {probe.COUNT} probes".encode())
    active_pipeline = matched[1].get("pipeline", {})
    if (active_pipeline.get("napt_out") != probe.COUNT or
            matched[1]["NAPT_STAT"] not in ((probe.COUNT, probe.COUNT * 70),
                                             (probe.COUNT, probe.COUNT * 74))):
        raise RuntimeError("Packet editing was observed, but per-flow NAPT frame and octet coverage is unverified")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=int, required=True)
    parser.add_argument("--image", type=Path, default=IMAGE)
    parser.add_argument("--egress", choices=("gemac2", "gemac3", "cpu"), default="gemac2")
    parser.add_argument("--peer-port", help="independent receiving Linux NIC for GEMAC3")
    parser.add_argument("--skip-ifc", action="store_true", help="isolate NAPT insert and delete from the IFC test key")
    parser.add_argument("--ifc-no-fwd", action="store_true", help="use the scoped zero forwarding command trial")
    parser.add_argument("--engine-init", action="store_true", help="run one pre-flow engine initialization on the matching image")
    parser.add_argument("--password-stdin", action="store_true")
    args = parser.parse_args()
    args.image = args.image.resolve()
    if (args.run < 1 or not args.image.is_relative_to(TFTP) or
            bool(args.peer_port) != (args.egress == "gemac3") or (args.skip_ifc and args.ifc_no_fwd)):
        parser.error("use a new run, an image under TFTP, and a separate peer port for GEMAC3")
    control.verify_backups()
    bench.stock.verify_manifest(args.image, "SHA256SUMS")
    password = sys.stdin.readline().rstrip("\r\n") if args.password_stdin else getpass("Linux fixture SSH password: ")
    stem = f"napt-{args.run}-{args.egress}"
    if any(OUT.glob(f"{stem}.*")) or any(OUT.glob(f"{stem}-*")):
        parser.error("use a new run number to retain existing evidence")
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
