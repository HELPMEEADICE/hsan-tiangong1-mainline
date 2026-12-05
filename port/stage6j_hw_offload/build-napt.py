"""Build and verify the isolated 6.18.65 Stage 6j NAPT RAM image."""

import argparse
from getpass import getpass
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import sys


STAGE = Path(__file__).resolve().parent
ROOT = STAGE.parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import remote
from stage3 import verify_manifest


BASE = ROOT / "tftp/stage6h_hw_offload/stage1"
TARGET = ROOT / "tftp/stage6j_hw_offload/napt"
REMOTE_STAGE = "port/stage6j_hw_offload"
REMOTE_IMAGES = "build/stage6j_hw_offload/napt/images"
INITRD = "uInitrd-hbmb-stage6b-wifi"
IFC_CAPTURE = "ifc-capture"
FILES = ("uImage-hbmb-stage6b-wifi", "hsan-tiangong1-hbmb-stage6b-wifi.dtb",
         "kernel-hbmb-stage6f.config", "napt-capture", "SHA256SUMS")
INPUTS = ("build-napt.sh", "napt-capture.c", "hsan-pie-napt-test.patch",
          "hsan-tiangong1-hbmb-stage6j-napt.dts")


def package(target):
    spec = spec_from_file_location("ram_pack", ROOT / "port/stage6_hw_offload/package-stock-lan.py")
    pack = module_from_spec(spec)
    spec.loader.exec_module(pack)
    header, archive = pack.unpack_image((BASE / INITRD).read_bytes())
    entries = list(pack.unpack_entries(archive))
    ifc_content = (BASE / IFC_CAPTURE).read_bytes()
    if {path: data for path, _, data in entries}.get(f"bin/{IFC_CAPTURE}") != ifc_content:
        raise RuntimeError("The inherited IFC capture helper differs from the archived baseline")
    (target / IFC_CAPTURE).write_bytes(ifc_content)
    trailer = entries[-1][1]
    name = "bin/napt-capture"
    content = (target / "napt-capture").read_bytes()
    if any(path == name for path, _, _ in entries):
        raise RuntimeError("The NAPT capture helper already exists in the baseline initramfs")
    updated = archive[:trailer] + pack.newc_file(name, content, 10001, 0o100755) + archive[trailer:]
    if {path: data for path, _, data in pack.unpack_entries(updated)}.get(name) != content:
        raise RuntimeError("Could not verify the NAPT capture helper in the initramfs")
    payload = pack.pack_image(header, updated)
    (target / INITRD).write_bytes(payload)
    with (target / "SHA256SUMS").open("a", encoding="ascii", newline="\n") as manifest:
        manifest.write(f"{sha256(payload).hexdigest()}  {INITRD}\n")
        manifest.write(f"{sha256(ifc_content).hexdigest()}  {IFC_CAPTURE}\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--password-stdin", action="store_true")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--variant", choices=("napt", "napt-queue-probe", "napt-l3if", "napt-pipeline"),
                        default="napt")
    args = parser.parse_args()
    target = (args.output or TARGET.with_name(args.variant)).resolve()
    if not target.is_relative_to(TARGET.parent) or target.exists():
        parser.error("choose a new output directory under the Stage 6j TFTP archive")
    verify_manifest(BASE, "SHA256SUMS")
    inputs = list(INPUTS)
    if args.variant != "napt":
        inputs.append("hsan-pie-napt-diag.patch")
    if args.variant in ("napt-l3if", "napt-pipeline"):
        inputs.append("hsan-pie-napt-l3if.patch")
    if args.variant == "napt-pipeline":
        inputs.extend(("hsan-pie-napt-engine-init.patch", "hsan-pie-napt-ifc-no-fwd.patch",
                       "hsan-pie-napt-l3-count.patch", "hsan-tiangong1-hbmb-stage6j-l3-count.dts"))
    if args.variant == "napt-queue-probe":
        inputs.append("hsan-wifi-wcpu-queue-probe.patch")
    password = (sys.stdin.readline().rstrip("\r\n") if args.password_stdin else
                getpass("Build server SSH password: "))
    with remote.connect(password) as client:
        remote.PinnedHostKey().missing_host_key(client, remote.HOST, client.get_transport().get_remote_server_key())
        if remote.run(client, f"cd ~/{remote.REMOTE_ROOT} && mkdir -p {REMOTE_STAGE}"):
            raise RuntimeError("Could not create the isolated Stage 6j source directory")
        remote.upload(client, [STAGE / name for name in inputs], REMOTE_STAGE)
        if remote.run(client, f"cd ~/{remote.REMOTE_ROOT} && bash {REMOTE_STAGE}/build-napt.sh {args.variant}"):
            raise RuntimeError("ARM kernel build failed")
        remote.download(client, [f"{REMOTE_IMAGES}/{args.variant}/{name}" for name in FILES], target)
    verify_manifest(target, "SHA256SUMS")
    package(target)
    verify_manifest(target, "SHA256SUMS")


if __name__ == "__main__":
    main()
