"""Run guarded HBMB RAM qualification and log exclusively under Stage 6o."""

import argparse
from getpass import getpass
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import re
import socket
import sys
from unittest.mock import patch


sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
STAGE = "stage6o_hw_offload"
PREVIOUS = ROOT / "port/stage6n_hw_offload/bringup"
OUT = ROOT / "analysis" / STAGE
TFTP = ROOT / "tftp"


def load(name, path):
    spec = spec_from_file_location(name, path)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class StaticWindowsSocket:
    def __init__(self, receive_bytes):
        self.receive_bytes = receive_bytes

    def __getattr__(self, name):
        return getattr(socket, name)

    def create_connection(self, endpoint, *, timeout, source_address):
        connection = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            connection.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, self.receive_bytes)
            actual = connection.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
            if actual < self.receive_bytes:
                raise RuntimeError(f"AX211 receive buffer {actual} is below {self.receive_bytes}")
            connection.settimeout(timeout)
            connection.bind(source_address)
            connection.connect(endpoint)
        except BaseException:
            connection.close()
            raise
        return connection


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("board", "a9", "nft", "lifecycle", "cut", "static", "cpu5g", "cpu2g"))
    parser.add_argument("image")
    parser.add_argument("--run", type=int, required=True)
    parser.add_argument("--archive", choices=("stage6m_hw_offload", "stage6n_hw_offload", STAGE), default=STAGE)
    parser.add_argument("--password-stdin", action="store_true")
    parser.add_argument("--audit", action="store_true")
    parser.add_argument("--receive-window-mib", type=int, default=0)
    parser.add_argument("--sample-queues", action="store_true")
    parser.add_argument("--sample-ppdu", action="store_true")
    parser.add_argument("--sample-uplink", action="store_true")
    parser.add_argument("--capture-tcp", action="store_true")
    parser.add_argument("--flow-only-retirement", action="store_true",
                        help="expect pair-level drain without issuing whole-station Quark commands")
    args = parser.parse_args()
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,31}", args.image) or args.run < 1:
        parser.error("use a revision directory name and a positive run number")
    if args.receive_window_mib < 0 or (args.receive_window_mib and args.mode not in ("static", "nft", "lifecycle", "cut")):
        parser.error("receive buffer is available for offload runs")
    if args.sample_queues and args.mode not in ("nft", "lifecycle"):
        parser.error("queue sampling is available for nft and lifecycle runs")
    if args.sample_ppdu and args.mode != "static":
        parser.error("the PPDU sampler requires a static run")
    if (args.capture_tcp or args.sample_uplink) and args.mode not in ("static", "nft", "lifecycle"):
        parser.error("uplink sampling and endpoint capture require an offload run")
    if args.flow_only_retirement and args.mode not in ("nft", "lifecycle", "cut"):
        parser.error("flow-only retirement applies to dynamic nft runs")
    args.reuse_test_route = False
    args.cut_only = args.mode == "cut"
    args.warmup_down_mib = 0
    tag = f"{args.image}-{args.mode}-{args.run}"
    if any(OUT.glob(f"{tag}-*")):
        parser.error("use a fresh run number to preserve existing evidence")
    image = TFTP / args.archive / args.image
    inherited = load("stage6o_harness", PREVIOUS / "qualify-stage6n.py")
    inherited.OUT = OUT
    if args.mode in ("cpu5g", "cpu2g"):
        inherited.qualify_cpu(args, image)
        return
    if args.mode not in ("nft", "lifecycle", "cut", "static"):
        inherited.qualify_board(args, image, tag, None, None)
        return

    remote = load("stage6o_remote", ROOT / "tools/remote.py")
    password = (sys.stdin.readline().rstrip("\r\n") if args.password_stdin else
                getpass("Linux fixture SSH password: "))
    original_load = inherited.load
    measure_only = args.mode == "nft"
    ppdu = load("stage6o_ppdu", HERE / "woe_ppdu.py") if args.sample_ppdu else None
    uplink = load("stage6o_uplink", HERE / "uplink_counters.py") if args.sample_uplink else None
    capture = load("stage6o_capture", HERE / "capture_tcp_headers.py") if args.capture_tcp else None

    def load_fixture(name, path):
        if name == "stage6n_nft":
            path = HERE / "qualify-ft-lifecycle.py"
        fixture = original_load(name, path)
        if name == "stage6n_nft":
            fixture.MEASURE_ONLY = measure_only
            fixture.UPLINK_COUNTERS = uplink
            fixture.CAPTURE_TCP = capture
            fixture.QUIET_FLOW_RETIREMENT = args.flow_only_retirement
        if name == "stage6n_static":
            if args.receive_window_mib:
                fixture.tcp.socket = StaticWindowsSocket(args.receive_window_mib * 1024 * 1024)
            if ppdu or uplink:
                original_qualify = fixture.qualify_static_ap
                original_measure = fixture.tcp.measure

                def qualify_static(console, *params, **kwargs):
                    old_sample = kwargs.get("sample")
                    snapshots = {}

                    def sample(guard, topology, phase):
                        if old_sample:
                            old_sample(guard, topology, phase)
                        if uplink and phase in ("before-wlan-to-lan", "after-wlan-to-lan"):
                            snapshots[phase] = uplink.snapshot(guard)

                    def measure(*params, **kwargs):
                        run_io = kwargs["run_io"]

                        def instrumented_io(function, *params):
                            if ppdu and function is fixture.tcp.windows_receive:
                                return ppdu.measure_active_downlink(fixture.qualify, console, function, *params)
                            return run_io(function, *params)

                        kwargs["run_io"] = instrumented_io
                        return original_measure(*params, **kwargs)

                    kwargs["sample"] = sample
                    try:
                        with patch.object(fixture.tcp, "measure", measure):
                            return original_qualify(console, *params, **kwargs)
                    finally:
                        if snapshots:
                            with (OUT / f"{tag}-uplink-counters.txt").open("xb") as report:
                                for phase, output in snapshots.items():
                                    report.write(f"[{phase}]\n".encode() + output + b"\n")

                fixture.qualify_static_ap = qualify_static
            if capture:
                original_associated = fixture.measure_associated

                def measure_associated(console, status, report, client, password, **kwargs):
                    guid = re.search(rb"(?mi)^\s*GUID\s*:\s*([a-f0-9-]{36})\s*$", status)
                    if not guid:
                        raise RuntimeError("The AX211 capture interface GUID is missing")
                    source_port = kwargs.get("source_port", fixture.tcp.WLAN_PORT)
                    source = (fixture.tcp.WLAN_ADDRESS, source_port)
                    endpoint = (fixture.tcp.LAN_ADDRESS, fixture.tcp.LAN_PORT)
                    with capture.capture_pair(client.get_transport(), password, guid[1], source, endpoint, OUT, tag):
                        return original_associated(console, status, report, client, password, **kwargs)

                fixture.measure_associated = measure_associated
        return fixture

    if args.mode in ("lifecycle", "cut"):
        args.mode = "nft"
    with remote.connect(password) as client, patch.object(inherited, "load", load_fixture):
        remote.PinnedHostKey().missing_host_key(client, remote.HOST,
                                                 client.get_transport().get_remote_server_key())
        inherited.qualify_board(args, image, tag, client, password)


if __name__ == "__main__":
    main()
