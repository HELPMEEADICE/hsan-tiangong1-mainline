"""Compile the Stage 6k NAPT RAM image in an isolated server tree."""

import argparse
from getpass import getpass
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import shutil
import sys


STAGE = Path(__file__).resolve().parent
ROOT = STAGE.parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import remote
from stage3 import verify_manifest


BASE = ROOT / "port/stage6j_hw_offload"
BASE_IMAGE = ROOT / "tftp/stage6j_hw_offload/napt-pipeline"
TARGET = ROOT / "tftp/stage6k_hw_offload"
REMOTE_STAGE = "port/stage6k_hw_offload/diagnostic"
REMOTE_IMAGES = "build/stage6k_hw_offload/diagnostic/images"
KERNEL_FILES = ("uImage-hbmb-stage6b-wifi", "hsan-tiangong1-hbmb-stage6b-wifi.dtb",
                "kernel-hbmb-stage6f.config", "SHA256SUMS")
RAM_FILES = ("uInitrd-hbmb-stage6b-wifi", "napt-capture", "ifc-capture")
VARIANTS = ("standard", "ingress", "admission", "profile", "priority", "direct", "selector", "arbitration",
            "retirement", "complement")


def ram_image(output, level):
    image = BASE_IMAGE / RAM_FILES[0]
    if level == 0:
        return image.read_bytes()
    spec = spec_from_file_location("ram_pack", ROOT / "port/stage6_hw_offload/package-stock-lan.py")
    pack = module_from_spec(spec)
    spec.loader.exec_module(pack)
    header, archive = pack.unpack_image(image.read_bytes())
    entries = list(pack.unpack_entries(archive))
    helpers = ["loopback-send"]
    if level >= 3:
        helpers.append("napt-ddr-capture")
    for index, helper in enumerate(helpers, start=10101):
        name = f"bin/{helper}"
        if any(path == name for path, _, _ in entries):
            raise RuntimeError(f"{name} already exists in the inherited archive")
        trailer = entries[-1][1]
        data = (output / helper).read_bytes()
        archive = archive[:trailer] + pack.newc_file(name, data, index, 0o100755) + archive[trailer:]
        entries = list(pack.unpack_entries(archive))
        if {path: content for path, _, content in entries}.get(name) != data:
            raise RuntimeError(f"{name} could not be verified in the RAM image")
    return pack.pack_image(header, archive)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--password-stdin", action="store_true")
    parser.add_argument("--variant", choices=VARIANTS, default="standard")
    parser.add_argument("name", help="new directory under the Stage 6k TFTP archive")
    args = parser.parse_args()
    level = VARIANTS.index(args.variant)
    output = (TARGET / args.name).resolve()
    if output.parent != TARGET or output.exists():
        parser.error("choose a new direct child directory of the Stage 6k TFTP archive")
    verify_manifest(BASE, "SHA256SUMS")
    inherited = verify_manifest(BASE_IMAGE, "SHA256SUMS")
    patches = [BASE / f"hsan-pie-napt-{name}.patch" for name in
               ("test", "diag", "l3if", "engine-init", "ifc-no-fwd", "l3-count")]
    inputs = patches + [BASE / name for name in ("hsan-wifi-wcpu-queue-probe.patch",
                        "hsan-tiangong1-hbmb-stage6j-napt.dts",
                        "hsan-tiangong1-hbmb-stage6j-l3-count.dts")]
    inputs += [STAGE / name for name in ("build-diagnostic.sh", "hsan-pie-gemac3-loopback.patch",
                                         "hsan-pie-napt-lookup-dnat.patch",
                                         "hsan-pie-napt-match-counters.patch")]
    kernel_files = KERNEL_FILES
    if level >= 1:
        inputs.extend(STAGE / name for name in ("hsan-pie-napt-ingress-status.patch",
                      "hsan-tiangong1-hbmb-stage6k-ingress.dts", "loopback-send.c"))
        kernel_files += ("loopback-send",)
    if level >= 2:
        inputs.extend(STAGE / f"hsan-pie-{name}.patch" for name in
                      ("napt-direct-stat", "ifc-ip-admission", "gemac3-test-carrier"))
    if level >= 3:
        inputs.extend(STAGE / name for name in ("hsan-pie-napt-pa-port10.patch", "napt-ddr-capture.c"))
        kernel_files += ("napt-ddr-capture",)
    if level >= 4:
        inputs.append(STAGE / "hsan-pie-ifc-ip-priority.patch")
    if level >= 5:
        inputs.append(STAGE / "hsan-pie-ifc-gemac3-direct.patch")
    if level >= 6:
        inputs.extend(STAGE / name for name in ("hsan-pie-napt-slot-query.patch", "hsan-pie-ifc-selector.patch"))
    if level >= 7:
        inputs.append(STAGE / "hsan-pie-ifc-slot0-bypass.patch")
    if level >= 8:
        inputs.append(STAGE / "hsan-pie-napt-keep-admission.patch")
    if level >= 9:
        inputs.append(STAGE / "hsan-pie-ifc-cpu-complement.patch")
    password = sys.stdin.readline().rstrip("\r\n") if args.password_stdin else getpass("Build server SSH password: ")
    with remote.connect(password) as client:
        remote.PinnedHostKey().missing_host_key(client, remote.HOST, client.get_transport().get_remote_server_key())
        prefix = f"cd ~/{remote.REMOTE_ROOT} && "
        if remote.run(client, prefix + f"mkdir -p {REMOTE_STAGE}"):
            raise RuntimeError("Could not create the Stage 6k source directory")
        remote.upload(client, inputs, REMOTE_STAGE)
        if remote.run(client, prefix + f"bash {REMOTE_STAGE}/build-diagnostic.sh {args.variant}"):
            raise RuntimeError("Stage 6k ARM kernel build failed")
        remote.download(client, [f"{REMOTE_IMAGES}/{name}" for name in kernel_files], output)
    verify_manifest(output, "SHA256SUMS")
    with (output / "SHA256SUMS").open("a", encoding="ascii", newline="\n") as manifest:
        for name in RAM_FILES[1:]:
            shutil.copyfile(BASE_IMAGE / name, output / name)
            manifest.write(f"{inherited[name]}  {name}\n")
        image = ram_image(output, level)
        (output / RAM_FILES[0]).write_bytes(image)
        manifest.write(f"{sha256(image).hexdigest()}  {RAM_FILES[0]}\n")
    verify_manifest(output, "SHA256SUMS")


if __name__ == "__main__":
    main()
