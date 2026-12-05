"""Capture original 5.10 IPv4 CFE/NAPT publication during a bounded routed UDP trial."""

import argparse
from getpass import getpass
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import re
import secrets
import socket
from struct import pack
import sys
import time
from unittest.mock import patch


sys.dont_write_bytecode = True
STAGE = Path(__file__).resolve().parent
ROOT = STAGE.parents[1]
OUT = ROOT / "analysis/stage6k_hw_offload"
WIRE_SOURCE_PORT = 41000
WIFI_SOURCE_PORT = 41001
COUNT = 32
PFE_SHA256 = "b4f42b472c3198be1a04ecb829a3fd18a7e0132264e51a668e630cd7d7a4c029"

SENDER = r"""
from hashlib import sha256
import socket
from struct import pack
import sys
import time

source, client, port, count = sys.argv[1:]
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer:
    peer.bind((source, int(port)))
    peer.settimeout(18)
    print("STOCK_UDP_READY", flush=True)
    nonce = None
    for phase in range(2):
        request, addr = peer.recvfrom(64)
        if addr != (client, 41001) or len(request) != 17 or request[16] != phase:
            raise RuntimeError("Unexpected isolated UDP request")
        if nonce is not None and request[:16] != nonce:
            raise RuntimeError("UDP trial nonce changed")
        nonce = request[:16]
        for sequence in range(int(count)):
            marker = request + pack("!I", sequence)
            payload = marker + sha256(marker).digest()
            if peer.sendto(payload, addr) != len(payload):
                raise RuntimeError("Short UDP send")
            time.sleep(0.008)
        print("STOCK_UDP_SENT", phase, count, flush=True)
"""


def load(name, path):
    spec = spec_from_file_location(name, ROOT / path)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


stock_test = load("stage6k_stock", "port/stage6i_hw_offload/stock-evidence.py")
routed = load("stage6k_routed", "port/stage6h_hw_offload/stage0/routed-baseline.py")
stock = stock_test.stock
read = stock_test.read
TRACE = stock_test.TRACE
IFINFO_IMAGE = stock_test.TFTP / "stage6k_hw_offload/stock-routed-ifinfo"

INGRESS_BLOCKS = (
    ("PA parser control", 0x16080704, 4),
    ("PA WOE1 port row", 0x160C0010, 16),
    ("PA GEMAC2 port row", 0x160C00A0, 16),
    ("PA GEMAC3 port row", 0x160C00B0, 16),
    ("IFC classifier control", 0x16100020, 4),
    ("IFC global mode", 0x16100118, 4),
    ("IFC path counters", 0x16101000, 0x2C),
    ("L3 configuration", 0x16200090, 16),
    ("L3 ingress and decision counters", 0x16201000, 0x5C),
    ("NAPT mode and age controls", 0x16280050, 0x24),
    ("NAPT DDR BARs", 0x16280130, 16),
    ("NAPT secondary controls", 0x16280168, 12),
    ("NAPT decision counters", 0x16281000, 0x4C),
)


def stock_shell_without_iw(console, command, *args, **kwargs):
    if "udhcpd -f /tmp/wlan-dhcp.conf" in command and "'option lease 600'" in command:
        command = command.replace("'option lease 600'", "'option lease 120' "
                                  f"'option staticroutes {routed.LAN_PEER}/32 {routed.WLAN_ROUTER}'")
    command = command.replace("iw dev", "{ printf 'addr '; cat /sys/class/net/wlan0/address; }")
    return stock_shell(console, command, *args, **kwargs)


stock_shell = stock_test.stock_shell


def install_probes(console):
    path = "/lib/hisilicon/ko/hi_lsw_pfe.ko"
    checksum = read(console, f"sha256sum {path}")
    if not re.search(rb"(?m)^" + PFE_SHA256.encode() + rb"\s+" + re.escape(path.encode()) + rb"\r?$", checksum):
        raise RuntimeError("The stock PFE module does not match the reviewed probe offsets")

    def words(count, register):
        return " ".join(f"w{i}=+{4 * i}(%{register}):x32" for i in range(count))

    probe = stock_test.probe
    fn = "hi_lsw_pfe:pfe_napt_v4_write_flow"
    probe(console, "napt261_host", f"p:@EVENT@ {fn} id=%r0:u32 {words(10, 'r1')}")
    probe(console, "napt261_words", f"p:@EVENT@ {fn}+0xd4 id=%r5:u32 {words(19, 'r0')}")
    probe(console, "napt261_slot", f"p:@EVENT@ {fn}+0xd8 id=%r5:u32 rc=%r0:s32 slot=+4($stack):x32",
          "rc == 0")
    stock_test.reset_trace(console)


def ingress_snapshot(console, report, phase):
    commands = [f"echo {name!r} && /bin/tx-peek {address:#x} {size:#x}"
                for name, address, size in INGRESS_BLOCKS]
    raw = read(console, " && ".join(commands))
    words = {int(address, 16) for address in re.findall(rb"(?m)^([\da-f]{8}) [\da-f]{8}\r?$", raw)}
    expected = {address + offset for _, address, size in INGRESS_BLOCKS for offset in range(0, size, 4)}
    routed.save(report, phase, raw)
    if words != expected:
        raise RuntimeError("Original PFE ingress snapshot is incomplete")


def start_kipc(console):
    image_files = {
        "/bin/stock-ifinfo-add": IFINFO_IMAGE / "stock-ifinfo-add",
        "/lib/hisilicon/ko/hi_kipc.ko": IFINFO_IMAGE / "hi_kipc.ko",
        "/bin/tx-peek": ROOT / "tftp/stage6d_wifi/stock/tx-peek",
    }
    checks = read(console, "sha256sum " + " ".join(image_files))
    for name, image in image_files.items():
        digest = sha256(image.read_bytes()).hexdigest().encode()
        if not re.search(rb"(?m)^" + digest + rb"\s+" + re.escape(name.encode()) + rb"\r?$", checks):
            raise RuntimeError(f"Unexpected stock RAM helper or module {name}")
    read(console, "test ! -d /sys/module/hi_netif && test ! -d /sys/module/hi_kipc && "
         "insmod /lib/hisilicon/ko/hi_kipc.ko && test -c /dev/hi_ipc")


def register_ifinfo(console, output):
    with (output / "ingress-registration.txt").open("xb") as report:
        config = read(console, "cat /proc/hsan/net/pie/config && cat /proc/hsan/hgw/common/ifinfo")
        routed.save(report, "PIE and ifinfo before registration", config)
        if (not re.search(rb"(?m)^\[eth1\] port=10,vport=0,netdev_en=1,", config) or
                not re.search(rb"(?m)^\[wlan0\] port=1,vport=0,netdev_en=1,", config) or
                re.search(rb"(?m)^devname=(?:eth1|wlan0)\s", config)):
            raise RuntimeError("Unexpected original PIE ports or existing CFE root registration")
        ingress_snapshot(console, report, "PFE ingress before CFE root registration")
        for name in ("eth1", "wlan0"):
            result = read(console, f"/bin/stock-ifinfo-add {name}")
            routed.save(report, f"Register stock CFE root {name}", result)
        config = read(console, "cat /proc/hsan/hgw/common/ifinfo && cat /proc/hsan/net/pie/config")
        routed.save(report, "PIE and ifinfo after registration", config)
        for name, aport, link, index in ((b"eth1", b"00000002", b"ETH", b"1"),
                                        (b"wlan0", b"00010000", b"WL5", b"0")):
            if not re.search(rb"(?mi)^devname=" + name + rb"\s+ifindex=\d+\s+alport=" + aport
                             + rb"\s+link=\s*" + link + b"_" + index + rb"\s", config):
                raise RuntimeError(f"CFE root registration readback missing: {name.decode()}")
        ingress_snapshot(console, report, "PFE ingress after CFE root registration")
        console.note("Stock CFE root ports eth1 and wlan0 registered")


def state(console, report, label):
    output = read(console, "head -n 64 /proc/hsan/cfe/table/flow && "
                  "cat /proc/hsan/cfe/l4/acc_fail_dump; "
                  "for a in 0x16281000 0x16281014 0x16281018 0x16101024 0x16201014; "
                  'do v=$(devmem "$a" 32) && printf "S6K_PIPE %s %s\n" "$a" "$v"; done')
    routed.save(report, label, output)
    return output


def receive(receiver, nonce, phase):
    token = nonce + bytes((phase,))
    receiver.sendto(token, (routed.LAN_PEER, WIRE_SOURCE_PORT))
    deadline = time.monotonic() + 4
    received = set()
    while len(received) < COUNT and time.monotonic() < deadline:
        try:
            payload, source = receiver.recvfrom(128)
        except TimeoutError:
            continue
        if source != (routed.LAN_PEER, WIRE_SOURCE_PORT) or not payload.startswith(token):
            continue
        seq = int.from_bytes(payload[17:21], "big")
        if seq >= COUNT or len(payload) != 53 or payload[21:] != sha256(payload[:21]).digest():
            raise RuntimeError("Invalid stock UDP payload")
        received.add(seq)
    return len(received)


def parse_trace(trace):
    records = {}
    for kind, data in re.findall(rb"(?m): napt261_(host|words|slot): [^\r\n]*?\bid=(\d+[^\r\n]*)", trace):
        logical, _, data = data.partition(b" ")
        if kind == b"slot":
            slot = re.search(rb"\bslot=(0x[\da-fA-F]+)", data)
            if slot:
                records.setdefault(int(logical), {})[kind] = int(slot[1], 16)
            continue
        count = 10 if kind == b"host" else 19
        words = {int(index): int(value, 16) for index, value in
                 re.findall(rb"\bw(\d+)=(0x[\da-fA-F]+)", data)}
        if set(words) == set(range(count)):
            records.setdefault(int(logical), {})[kind] = pack(f"<{count}I", *[words[i] for i in range(count)])
    return records


def export_records(console, report, output, trace, current):
    active = {int(value) for value in re.findall(rb"status=hw_acc,flow_id=(\d+),br_flag=0", current)
              if int(value) >> 30 == 0}
    src = int.from_bytes(socket.inet_aton(routed.LAN_PEER), "big")
    dst = int.from_bytes(socket.inet_aton(routed.WLAN_PEER), "big")
    exported = 0
    for logical, record in parse_trace(trace).items():
        if record.keys() != {b"host", b"words", b"slot"} or logical not in active:
            continue
        staging = record[b"words"]
        words = [int.from_bytes(staging[i:i + 4], "little") for i in range(0, len(staging), 4)]
        nhp, l3if = (words[1] >> 17) & 0x1ff, (words[1] >> 26) & 0x1f
        slot = record[b"slot"]
        if slot > 0x1fffff:
            raise RuntimeError("Invalid original NAPT slot in successful probe")
        (output / f"active-{logical}-host.bin").write_bytes(record[b"host"])
        (output / f"active-{logical}-staging.bin").write_bytes(staging)
        actions = read(console, f"/bin/tx-peek {0x164d9000 + 16 * nhp:#x} 16 && "
                       f"/bin/tx-peek {0x164db000 + 16 * l3if:#x} 16 && "
                       f"/bin/tx-peek {0x164dc000 + 16 * l3if:#x} 16")
        routed.save(report, f"active 261 logical {logical}, slot {slot:#08x}, NHP {nhp}, L3IF {l3if}", actions)
        report.write(f"host40={record[b'host'].hex(' ')}\nstaging76={staging.hex(' ')}\n".encode())
        report.flush()
        if (words[4], words[8], words[3]) == (src, dst, WIFI_SOURCE_PORT << 16 | WIRE_SOURCE_PORT):
            exported += 1
            console.note(f"Active original 261 logical {logical}, slot {slot:#08x}, NHP {nhp}, L3IF {l3if}")
    return exported


def measure(console, report, password, output, registered):
    stock_test.previous.wait_for_lease(console, read)
    routed.windows_routes(report, verify=True)
    lan = stock_test.forward.select_port(console, read)
    if lan != "eth1":
        raise RuntimeError("The stock routed trial expects GEMAC2 on eth1")
    try:
        read(console, "test \"$(cat /proc/sys/net/ipv4/ip_forward)\" = 0 && "
             f"ip addr add {routed.LAN_ROUTER}/24 dev {lan}")
        try:
            setup = read(console, "echo 1 >/proc/sys/net/ipv4/ip_forward && "
                         "ip -4 addr show && cat /proc/net/route && cat /proc/hsan/net/pie/config")
            routed.save(report, "Stock routed interfaces and PIE port status", setup)
            routed.save(report, "Stock registered CFE interfaces",
                        read(console, "cat /proc/hsan/hgw/common/ifinfo", required=False))
            install_probes(console)
            state(console, report, "before test UDP flow")
            capture_flow(console, report, password, output)
            if registered:
                ingress_snapshot(console, report, "PFE ingress after stock routed UDP")
        finally:
            result = read(console, "echo 0 >/proc/sys/net/ipv4/ip_forward && "
                          f"ip addr del {routed.LAN_ROUTER}/24 dev {lan}")
            routed.save(report, "Remove temporary stock routed configuration", result)
    finally:
        routed.release_test_lease(report)
    return True


def capture_flow(console, report, password, output):
    remote = routed.remote
    wait_peer = stock_test.forward.wait_peer
    with patch.object(routed, "PORT", WIRE_SOURCE_PORT), patch.object(routed, "PEER_SCRIPT", SENDER):
        peer_cmd = routed.peer_command(COUNT)
    with remote.connect(password) as client, client.get_transport().open_session(timeout=8) as channel:
        remote.PinnedHostKey().missing_host_key(client, remote.HOST, client.get_transport().get_remote_server_key())
        channel.set_combine_stderr(True)
        channel.exec_command(peer_cmd)
        channel.sendall((password + "\n").encode())
        channel.shutdown_write()
        wait_peer(channel, report, b"STOCK_UDP_READY", timeout=15)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
            receiver.bind((routed.WLAN_PEER, WIFI_SOURCE_PORT))
            receiver.settimeout(0.2)
            nonce = secrets.token_bytes(16)
            for phase in range(2):
                stock_test.marker(console, f"route_udp_{phase}")
                count = receive(receiver, nonce, phase)
                console.note(f"Stock routed UDP batch {phase}: {count}/{COUNT} on AX211")
                report.write(f"batch={phase} received={count}/{COUNT}\n".encode())
                current = state(console, report, f"after UDP batch {phase}")
            trace = stock_test.dump_trace(console, output / "napt261.trace", limit=100)
            if not export_records(console, report, output, trace, current):
                console.note("No live original 261 matching the wired-to-AX211 tuple")
                report.write(b"No live original 261 matching the wired-to-AX211 tuple\n")
        end = wait_peer(channel, report, timeout=16)
        if (b"ROUTED_PEER_CLEANUP_OK" not in end or
                any(f"STOCK_UDP_SENT {i} {COUNT}".encode() not in end for i in range(2))):
            raise RuntimeError("Linux UDP endpoint completion and cleanup were not both confirmed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=int, required=True)
    parser.add_argument("--password-stdin", action="store_true")
    parser.add_argument("--register-ifinfo", action="store_true",
                        help="register the two stock CFE root interfaces in the extended RAM image")
    args = parser.parse_args()
    output = OUT / f"stock-routed-{args.run}"
    if args.run < 1 or output.exists() or sys.platform != "win32":
        parser.error("use a positive unused run number on the Windows AX211 host")
    password = sys.stdin.readline().rstrip("\r\n") if args.password_stdin else getpass("Linux fixture SSH password: ")
    output.mkdir()
    with (output / "windows-route.txt").open("xb") as report:
        routed.windows_routes(report)
        image = IFINFO_IMAGE if args.register_ifinfo else stock_test.STOCK

        def experiment(console):
            if args.register_ifinfo:
                start_kipc(console)
            stock_test.trial(
                console, args.run, password, False, False,
                prepare=(lambda tty: register_ifinfo(tty, output)) if args.register_ifinfo else None,
                measure=lambda tty, evidence, *_: measure(tty, evidence, password, output,
                                                           args.register_ifinfo),
            )

        with (patch.object(stock_test, "OUT", output),
              patch.object(stock_test, "STOCK", image),
              patch.object(stock_test, "stock_shell", stock_shell_without_iw)):
            try:
                stock_test.run_stock(args.run, experiment)
            finally:
                routed.windows_routes(report)


if __name__ == "__main__":
    main()
