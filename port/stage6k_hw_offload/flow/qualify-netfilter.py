"""Check nft support and the 5 GHz routed CPU baseline on the Netfilter RAM image."""

import argparse
from contextlib import contextmanager
from getpass import getpass
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import sys
from unittest.mock import patch


FLOW = Path(__file__).resolve().parent
ROOT = FLOW.parents[2]
OUT = ROOT / "analysis/stage6k_hw_offload"
TFTP = ROOT / "tftp"

sys.dont_write_bytecode = True
SPEC = spec_from_file_location("stage6k_routed", ROOT / "port/stage6h_hw_offload/stage0/routed-baseline.py")
route = module_from_spec(SPEC)
SPEC.loader.exec_module(route)
legacy = route.load("stage6i_cpu", "port/stage6i_hw_offload/qualify-cpu.py")
control = route.load("stage6j_ifc", "port/stage6j_hw_offload/qualify-ifc.py")
original_board_route = route.board_route


@contextmanager
def board_route(console, read, report):
    with original_board_route(console, read, report) as port:
        if port != "eth1":
            raise RuntimeError(f"The Stage 6k nft profile requires GEMAC2 as eth1, found {port}")
        output = read(console, "/bin/hsan-nft-control")
        route.save(report, "nft software and offload checks with CPU fallback", output)
        if b"HSAN_NFT_CPU_FALLBACK=trial-table-absent" not in output:
            raise RuntimeError("The trial nft flowtable was not confirmed absent")
        yield port


def run(args, report_path, board_log, boot_log, tag):
    profile, previous, stock = route.profile, route.previous, route.stock
    image = TFTP / "stage6k_hw_offload" / args.image
    cfg = set((image / "kernel-hbmb-stage6f.config").read_text(encoding="ascii").splitlines())
    expected = {line for line in (FLOW / "nft-flowtable.config").read_text(encoding="ascii").splitlines()
                if line.startswith("CONFIG_")}
    if expected - cfg:
        raise RuntimeError(f"Netfilter control Kconfig is missing {sorted(expected - cfg)}")
    stock.verify_manifest(image, "SHA256SUMS")
    control.verify_backups()
    password = sys.stdin.readline().rstrip("\r\n") if args.password_stdin else getpass("Linux fixture SSH password: ")

    with route.remote.connect(password) as client, report_path.open("xb") as report:
        route.remote.PinnedHostKey().missing_host_key(client, route.remote.HOST,
                                                     client.get_transport().get_remote_server_key())
        route.windows_routes(report, reuse=args.reuse_test_route)
        saved_profiles = route.windows_test_profiles(report, "pre-existing test WLAN profiles")
        try:
            with (stock.ram_session(TFTP, board_log) as console,
                  patch.object(previous, "TFTP", TFTP),
                  patch.object(profile.stage6b, "check_watchdog", legacy.max_watchdog)):
                previous.return_to_bootloader(console)
                console.transfer = lambda address, image: previous.transfer(console, address, image)

                def record(tty, read, *_):
                    try:
                        return route.measure(tty, read, report, client, password)
                    finally:
                        route.release_test_lease(report)

                try:
                    with (patch.object(profile, "measure", record),
                          patch.object(route, "board_route", board_route),
                          patch.object(profile.stage6b, "shell", route.stage_dhcp_route)):
                        profile.mainline_run(console, image, "5g", 100, tag, False, False, False,
                                             ("replay-sta-caps-2007",), False, True, "both")
                finally:
                    profile.mainline_run(console, image, "5g", 100, tag, False, False, True,
                                         (), False, False, "both")
        finally:
            with stock.ram_session(TFTP, boot_log) as console:
                console.send(b"\x03", "Independently verify the U-Boot prompt")
                console.wait_for(stock.UBOOT, 5, stop_autoboot=True)
            route.windows_routes(report)
            if route.windows_test_profiles(report, "remaining test WLAN profiles") != saved_profiles:
                raise RuntimeError("The temporary Windows WLAN profile was not cleaned up")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=int, required=True)
    parser.add_argument("--image", choices=("netfilter", "netfilter-musl"), default="netfilter")
    parser.add_argument("--password-stdin", action="store_true")
    parser.add_argument("--reuse-test-route", action="store_true")
    args = parser.parse_args()
    tag = f"netfilter-routed-{args.run}"
    paths = (OUT / f"{tag}.txt", OUT / f"{tag}-board.log", OUT / f"{tag}-uboot-confirmed.log")
    if args.run < 1 or any(path.exists() for path in paths):
        parser.error("use a positive, unused --run to preserve the existing evidence")
    if sys.platform != "win32":
        parser.error("run on the Windows host with the Intel AX211 fixture")
    run(args, *paths, tag)


if __name__ == "__main__":
    main()
