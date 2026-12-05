"""Run the existing AX211 CPU-path tests against a Stage 6m RAM revision."""

import argparse
from contextlib import contextmanager
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import re
import sys
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[3]
TFTP = ROOT / "tftp"
OUT = ROOT / "analysis/stage6m_hw_offload"
IFC_FIXTURE = TFTP / "stage6l_hw_offload/mainline-cop-v6"
RAMDISK = "uInitrd-hbmb-stage6b-wifi"
sys.dont_write_bytecode = True


def load(name, path):
    spec = spec_from_file_location(name, ROOT / path)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def check_ifc_fixture(image):
    pack = load("ramdisk_format", "port/stage6_hw_offload/package-stock-lan.py")
    _, archive = pack.unpack_image((image / RAMDISK).read_bytes())
    entries = [data for name, _, data in pack.unpack_entries(archive) if name == "bin/ifc-capture"]
    expected = (IFC_FIXTURE / "ifc-capture").read_bytes()
    if sha256(expected).hexdigest() != "4ec6b877c75ca020ff7582a68771dd886e3eb3f36854ee2437b85715013b8b3a":
        raise RuntimeError("The archived IFC probe does not match its pinned SHA-256")
    if entries != [expected]:
        raise RuntimeError("The Stage 6m RAM disk differs from the verified IFC probe")


def qualify_he80(args):
    netfilter = load("stage6k_netfilter", "port/stage6k_hw_offload/flow/qualify-netfilter.py")
    route = netfilter.route

    @contextmanager
    def board_route(console, read, report):
        with netfilter.original_board_route(console, read, report) as port:
            output = read(console, "/bin/nft -f /bin/hsan-stage6k-cpu.nft && /bin/nft list ruleset")
            route.save(report, "CPU-path nftables state after flowtable deletion", output)
            if re.search(rb"(?m)^\s*flowtable\s+", output):
                raise RuntimeError("A trial flowtable is still present during the CPU measurement")
            yield port

    check_ifc_fixture(args.image)
    tag = f"cpu-5g-{args.run}"
    paths = (OUT / f"{tag}.txt", OUT / f"{tag}-board.log", OUT / f"{tag}-uboot-confirmed.log")
    if any(path.exists() for path in paths):
        raise FileExistsError(f"Use an unused 5 GHz run number instead of {args.run}")
    with patch.object(route, "IMAGE", IFC_FIXTURE), patch.object(netfilter, "board_route", board_route):
        netfilter.run(args, *paths, tag)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("band", choices=("5g", "2g"))
    parser.add_argument("--image", required=True, help="revision directory under tftp/stage6m_hw_offload")
    parser.add_argument("--run", required=True, type=int)
    parser.add_argument("--password-stdin", action="store_true")
    parser.add_argument("--reuse-test-route", action="store_true")
    args = parser.parse_args()
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,31}", args.image) or args.run < 1 or sys.platform != "win32":
        parser.error("use a Stage 6m revision and a positive run number on the Windows AX211 bench")
    args.image = (TFTP / "stage6m_hw_offload" / args.image).resolve()
    if args.band == "5g":
        qualify_he80(args)
    else:
        cpu = load("stage6j_cpu", "port/stage6j_hw_offload/qualify-cpu.py")
        cpu.control.verify_backups()
        cpu.legacy.stock.verify_manifest(args.image, "SHA256SUMS")
        with patch.object(cpu, "OUT", OUT):
            cpu.he20(args)


if __name__ == "__main__":
    main()
