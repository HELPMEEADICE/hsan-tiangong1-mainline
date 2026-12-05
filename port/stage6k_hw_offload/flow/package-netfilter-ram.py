"""Assemble the Netfilter CPU control from diagnostic-7 and the isolated build."""

import argparse
from getpass import getpass
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import shutil
import sys


FLOW = Path(__file__).resolve().parent
ROOT = FLOW.parents[2]
TFTP = ROOT / "tftp/stage6k_hw_offload"
BASE = TFTP / "diagnostic-7"
OUTPUT = TFTP / "netfilter"
ARM_NFT = TFTP / "nft-userspace"
REMOTE_IMAGES = "build/stage6k_hw_offload/netfilter/images"
IMAGE = "uInitrd-hbmb-stage6b-wifi"
DTB = "hsan-tiangong1-hbmb-stage6b-wifi.dtb"
CONFIG = "kernel-hbmb-stage6f.config"
KERNEL_FILES = ("uImage-hbmb-stage6b-wifi", DTB, CONFIG)

sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "tools"))
import remote
from stage3 import verify_manifest


def pack_ram_image():
    spec = spec_from_file_location("legacy_ram_pack", ROOT / "port/stage6_hw_offload/package-stock-lan.py")
    pack = module_from_spec(spec)
    spec.loader.exec_module(pack)
    header, archive = pack.unpack_image((BASE / IMAGE).read_bytes())
    entries = list(pack.unpack_entries(archive))
    old_paths = {path for path, _, _ in entries}
    inode = max(int(archive[offset + 6:offset + 14], 16) for _, offset, _ in entries) + 1
    trailer = entries[-1][1]
    offload = (FLOW / "hsan-stage6k-offload.nft").read_bytes().replace(b"\r\n", b"\n")
    software_flags = b"        flags offload;\n"
    if offload.count(software_flags) != 1:
        raise RuntimeError("The template must contain exactly one hardware offload flag")
    additions = {
        "bin/nft": ((ARM_NFT / "nft").read_bytes(), 0o100755),
        "bin/hsan-nft-control": ((FLOW / "hsan-nft-control.sh").read_bytes().replace(b"\r\n", b"\n"), 0o100755),
        "bin/hsan-stage6k-offload.nft": (offload, 0o100644),
        "bin/hsan-stage6k-software.nft": (offload.replace(software_flags, b"", 1), 0o100644),
        "bin/hsan-stage6k-cpu.nft": ((FLOW / "hsan-stage6k-cpu.nft").read_bytes().replace(b"\r\n", b"\n"), 0o100644),
    }
    if old_paths.intersection(additions):
        raise RuntimeError("The Netfilter overlay would replace a diagnostic-7 entry")
    if "bin/hostapd" not in old_paths:
        raise RuntimeError("The inherited Wi-Fi overlay must use the built-in /bin directory")

    new_entries = b"".join(pack.newc_file(path, data, index, mode)
                           for index, (path, (data, mode)) in enumerate(additions.items(), inode))
    result = pack.pack_image(header, archive[:trailer] + new_entries + archive[trailer:])
    _, rebuilt = pack.unpack_image(result)
    if rebuilt[:trailer] != archive[:trailer] or not rebuilt.endswith(archive[trailer:]):
        raise RuntimeError("An inherited diagnostic-7 initramfs entry changed")
    verified = {path: data for path, _, data in pack.unpack_entries(rebuilt)}
    if verified.keys() != old_paths | additions.keys():
        raise RuntimeError("Unexpected initramfs path set")
    for path, (data, _) in additions.items():
        if verified[path] != data:
            raise RuntimeError(f"Initramfs entry check failed for {path}")
        print(f"{sha256(data).hexdigest()}  {path}")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--password-stdin", action="store_true")
    parser.add_argument("--musl-variant", action="store_true",
                        help="reuse the verified Netfilter kernel and package the arm-musl marker fix")
    args = parser.parse_args()
    output = TFTP / "netfilter-musl" if args.musl_variant else OUTPUT
    if output.exists():
        parser.error(f"the {output.name} archive already exists")
    base = verify_manifest(BASE, "SHA256SUMS")
    verify_manifest(ARM_NFT, "SHA256SUMS")
    image = pack_ram_image()
    if args.musl_variant:
        original = verify_manifest(OUTPUT, "SHA256SUMS")
        output.mkdir()
        for name in KERNEL_FILES:
            shutil.copyfile(OUTPUT / name, output / name)
        (output / "SHA256SUMS").write_text("".join(f"{original[name]}  {name}\n" for name in KERNEL_FILES),
                                          encoding="ascii", newline="\n")
    else:
        password = sys.stdin.readline().rstrip("\r\n") if args.password_stdin else getpass("Build server SSH password: ")
        with remote.connect(password) as client:
            remote.PinnedHostKey().missing_host_key(client, remote.HOST, client.get_transport().get_remote_server_key())
            remote.download(client, [f"{REMOTE_IMAGES}/{name}" for name in (*KERNEL_FILES, "SHA256SUMS")], output)
    if verify_manifest(output, "SHA256SUMS")[DTB] != base[DTB]:
        raise RuntimeError("The Netfilter DTB differs from diagnostic-7")
    (output / IMAGE).write_bytes(image)
    with (output / "SHA256SUMS").open("a", encoding="ascii", newline="\n") as manifest:
        manifest.write(f"{sha256(image).hexdigest()}  {IMAGE}\n")
    verify_manifest(output, "SHA256SUMS")


if __name__ == "__main__":
    main()
