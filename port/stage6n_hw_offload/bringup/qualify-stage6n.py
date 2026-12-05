"""Run Stage 6n RAM qualification with isolated evidence and watchdog guards."""

import argparse
from contextlib import ExitStack
from getpass import getpass
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import re
import sys
from types import SimpleNamespace
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
LEGACY = ROOT / "port/stage6m_hw_offload/bringup"
TFTP = ROOT / "tftp"
OUT = ROOT / "analysis/stage6n_hw_offload"
sys.dont_write_bytecode = True


def load(name, path):
    spec = spec_from_file_location(name, path)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def qualify_a9(console, image, tag, board, static):
    profile = static.routed.profile
    args = SimpleNamespace(native_tx=False, buttons=False, open=False, band="5g", width=80,
                           reference_hostapd=False, directory=image, ap_only=False, he=True,
                           test_data=True, init_tx_schedule=False, dump_tx=False, mib=1)

    def read(tty, command):
        return board.stock.shell(tty, "printf . >&9 && " + command, timeout=25)

    def run(tty, status, *_):
        guid = board.ax211_guid(status)
        if not guid:
            raise RuntimeError("The associated AX211 could not be identified")
        log = OUT / f"{tag}-a9-counters.txt"
        with log.open("xb") as report:
            def sample(phase):
                counters = static.ax211.query_stats(guid)
                detail = board.control.guarded(tty, "cat /sys/bus/platform/devices/20000000.wifi/tx_flow "
                                                "/proc/net/dev && /bin/nft list ruleset")
                report.write(f"\n[{phase}]\n".encode() + detail + b"\n" +
                             json.dumps(counters, sort_keys=True).encode() + b"\n")
                report.flush()
                if re.search(rb"(?m)^\s*flowtable\s+", detail):
                    raise RuntimeError("A9 payload qualification requires an empty hardware flowtable")
                return counters, detail

            before, before_board = sample("before payloads")
            try:
                profile.measure(tty, read, f"{tag}-a9", args.mib, False)
            finally:
                after, after_board = sample("after payloads")
                counters = static.ax211_delta(before, after)
                report.write(json.dumps(counters, sort_keys=True).encode() + b"\n")
            if (not counters.get("receive_counters_live") or counters.get("ccmp_replays") != 0 or
                    counters.get("ccmp_decrypt_errors") != 0):
                raise RuntimeError("AX211 CCMP counters did not verify the A9 payloads")
            timeouts = rb"(?m)^queued [^\r\n]*\btimeouts (\d+)\b"
            if any(re.findall(timeouts, sample) != [b"0"] for sample in (before_board, after_board)):
                raise RuntimeError("A9 payload traffic did not verify zero TX timeouts")
        return True

    board.control.guarded(console, "ip link set eth1 up")
    if not board.previous.bench.gigabit_link(console, "eth1"):
        raise RuntimeError("GEMAC2 did not establish the PIE host rings")
    board.control.guarded(console, f"printf '%s\\n' woe-register >{board.BRINGUP}")
    with (static.keep_board_watchdog_fresh(console), patch.object(profile, "OUT", OUT),
          patch.object(profile.bench, "test_wireless_data", run)):
        if not profile.stage6b.test_ap(console, args):
            raise RuntimeError("The A9 application test did not complete")


def qualify_board(args, image, tag, client, password):
    board = load("stage6n_board", LEGACY / "qualify-stage6m.py")
    static = load("stage6n_static", LEGACY / "qualify-static-stage6m.py")
    board.OUT = static.qualify.OUT = OUT
    manifest = board.stock.verify_manifest(image, "SHA256SUMS")
    if not set(board.previous.MAIN_FILES) <= manifest.keys():
        raise RuntimeError("The image manifest must cover the kernel, DTB and initrd")
    board.control.verify_backups()
    woe = args.mode != "board"
    log = OUT / f"{tag}-board.log"
    recheck = OUT / f"{tag}-uboot-confirmed.log"
    try:
        with (board.stock.ram_session(TFTP, log) as console,
              patch.object(board.previous, "TFTP", TFTP), board.pace_console(console)):
            boot = b""
            try:
                board.previous.return_to_bootloader(console)
                boot = board.boot_image(console, image, woe, False)
                board.stock.watchdog_open(console)
                board.stock.shell(console, "printf . >&9; dmesg -n 3")
                board.common_checks(console, boot, woe, False)
                flags = board.control.guarded(console, "for n in 0 1 2 3 4 5 6 7 8 9 10; do "
                                                       "cat /sys/class/mtd/mtd$n/flags || exit; done")
                values = re.findall(rb"(?m)^0x([0-9a-f]+)\r?$", flags, re.I)
                if len(values) != 11 or any(int(value, 16) & 0x400 for value in values):
                    raise RuntimeError("The RAM boot did not verify eleven read-only MTD partitions")
                if not woe:
                    board.qualify_baseline(console)
                    return
                board.qualify_woe(console, False)
                if args.mode == "a9":
                    qualify_a9(console, image, tag, board, static)
                elif args.mode == "static":
                    telemetry = load("stage6n_static_tcp_telemetry", HERE / "tcp_telemetry.py")
                    peer_command = static.tcp.peer_command

                    def instrument_peer(routed, source_port):
                        with telemetry.capture_tcp_info(static.tcp, routed):
                            return peer_command(routed, source_port)

                    with (patch.object(static.tcp, "peer_command", instrument_peer),
                          patch.object(static.tcp, "tcp_info", telemetry.tcp_info)):
                        static.qualify_static_ap(console, image, tag, client, password, pin_neighbor=True,
                                                 sample=lambda _, __, phase: board.sample_static_path(console, phase))
                else:
                    fixture = (HERE / "qualify-ft-lifecycle.py" if args.mode == "nft" else
                               LEGACY / "qualify-ft-stage6m.py")
                    nft = load("stage6n_nft", fixture)
                    nft.qualify.OUT = OUT
                    options = {"receive_window_mib": args.receive_window_mib,
                               "reuse_test_route": args.reuse_test_route,
                               "sample_queues": args.sample_queues,
                               "cut_only": args.cut_only,
                               "warmup_down_mib": args.warmup_down_mib} if args.mode == "nft" else {}
                    nft.qualify_nft_ap(console, image, tag, client, password, **options)
            finally:
                try:
                    if boot:
                        board.sync_linux_prompt(console)
                        board.stock.shell(console, 'if ! test -e "/proc/$$/fd/9"; then exec 9>/dev/watchdog; fi; '
                                          "printf . >&9; dmesg | grep -Ei 'WOE|Quark|WID 2007|[RT]X ADDBA|DELBA|timeout' || true")
                        if args.audit or args.mode == "board":
                            board.stock.nand_audit(console)
                finally:
                    board.previous.return_to_bootloader(console)
    finally:
        with board.stock.ram_session(TFTP, recheck) as console:
            console.send(b"\x03", "Independently verify the U-Boot prompt")
            console.wait_for(board.stock.UBOOT, 5, stop_autoboot=True)


def qualify_cpu(args, image):
    cpu = load("stage6n_cpu", LEGACY / "qualify-cpu-stage6m.py")
    args.image = image
    cpu.OUT = OUT
    if args.mode == "cpu5g":
        load_fixture = cpu.load

        def load_cpu_fixture(name, path):
            fixture = load_fixture(name, path)
            if name == "stage6k_netfilter":
                # The CPU control opens fresh sockets after the WOE fixture.
                # Use its own test port so a previous TCP TIME_WAIT can expire.
                fixture.route.PORT = 42782
            return fixture

        with patch.object(cpu, "load", load_cpu_fixture):
            cpu.qualify_he80(args)
    else:
        he20 = cpu.load("stage6n_he20", "port/stage6j_hw_offload/qualify-cpu.py")
        he20.control.verify_backups()
        he20.legacy.stock.verify_manifest(image, "SHA256SUMS")
        with patch.object(he20, "OUT", OUT):
            he20.he20(args)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("board", "a9", "nft-probe", "nft", "static", "cpu5g", "cpu2g"))
    parser.add_argument("--image", required=True)
    parser.add_argument("--run", type=int, required=True)
    parser.add_argument("--stage6m-reference", action="store_true")
    parser.add_argument("--password-stdin", action="store_true")
    parser.add_argument("--audit", action="store_true", help="read and verify the four NAND hashes before reboot")
    parser.add_argument("--receive-window-mib", type=int, default=0,
                        help="set the test connection's AX211 SO_RCVBUF before the handshake")
    parser.add_argument("--reuse-test-route", action="store_true",
                        help="accept the exact isolated AX211 route from an earlier lab lease")
    parser.add_argument("--sample-queues", action="store_true", help="sample Band 1 RX and BA rings during nft traffic")
    parser.add_argument("--cut-only", action="store_true", help="run the 50 MiB nft deletion check independently")
    parser.add_argument("--warmup-down-mib", type=int, default=0, help="send a checked downlink warmup before timing")
    args = parser.parse_args()
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,31}", args.image) or args.run < 1:
        parser.error("use a revision directory name and a positive run number")
    if args.receive_window_mib < 0 or (args.receive_window_mib and args.mode != "nft"):
        parser.error("the optional receive buffer requires a positive MiB count and nft mode")
    if (args.sample_queues or args.cut_only) and args.mode != "nft":
        parser.error("queue sampling and live deletion require nft mode")
    if not 0 <= args.warmup_down_mib < 100 or (args.warmup_down_mib and (args.mode != "nft" or args.cut_only)):
        parser.error("downlink warmup requires a full nft test and a value below 100 MiB")
    tag = f"{args.image}-{args.mode}-{args.run}"
    if any(OUT.glob(f"{tag}*")):
        parser.error("use a fresh run number to preserve existing evidence")
    archive = "stage6m_hw_offload" if args.stage6m_reference else "stage6n_hw_offload"
    image = TFTP / archive / args.image
    if args.mode in ("cpu5g", "cpu2g"):
        qualify_cpu(args, image)
        return
    with ExitStack() as stack:
        client = password = None
        if args.mode in ("nft", "nft-probe", "static"):
            remote = load("stage6n_remote", ROOT / "tools/remote.py")
            password = (sys.stdin.readline().rstrip("\r\n") if args.password_stdin else
                        getpass("Linux fixture SSH password: "))
            client = stack.enter_context(remote.connect(password))
            remote.PinnedHostKey().missing_host_key(client, remote.HOST,
                                                     client.get_transport().get_remote_server_key())
        qualify_board(args, image, tag, client, password)


if __name__ == "__main__":
    main()
