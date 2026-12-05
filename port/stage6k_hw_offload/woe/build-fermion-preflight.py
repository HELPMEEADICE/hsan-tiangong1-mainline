"""Overlay ARM Fermion diagnostics on the diagnostic-10 RAM image."""

import argparse
from getpass import getpass
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import shutil
import sys
from tempfile import TemporaryDirectory


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
STAGE = ROOT / "tftp/stage6k_hw_offload"
BASE = STAGE / "diagnostic-10"
REMOTE = "build/stage6k_hw_offload/fermion-preflight"
RAM = "uInitrd-hbmb-stage6b-wifi"
PAYLOAD = "fermion-unrelocated-imem.bin"
KERNEL = ("uImage-hbmb-stage6b-wifi", "hsan-tiangong1-hbmb-stage6b-wifi.dtb",
          "kernel-hbmb-stage6f.config")

sys.path.insert(0, str(ROOT / "tools"))
import remote
from stage3 import verify_manifest


def ram_overlay(tools):
    spec = spec_from_file_location("ram_pack", ROOT / "port/stage6_hw_offload/package-stock-lan.py")
    pack = module_from_spec(spec)
    spec.loader.exec_module(pack)
    header, archive = pack.unpack_image((BASE / RAM).read_bytes())
    entries = list(pack.unpack_entries(archive))
    additions = {f"bin/{tool.name}": tool.read_bytes() for tool in tools}
    if {path for path, _, _ in entries}.intersection(additions):
        raise RuntimeError("A Fermion tool is already present in the base initrd")
    inode = max(int(archive[offset + 6:offset + 14], 16) for _, offset, _ in entries) + 1
    trailer = entries[-1][1]
    overlay = b"".join(pack.newc_file(name, payload, index, 0o100444 if name.endswith(".bin") else 0o100755)
                       for index, (name, payload) in enumerate(additions.items(), inode))
    result = pack.pack_image(header, archive[:trailer] + overlay + archive[trailer:])
    _, rebuilt = pack.unpack_image(result)
    if rebuilt[:trailer] != archive[:trailer] or not rebuilt.endswith(archive[trailer:]):
        raise RuntimeError("An inherited initrd entry changed")
    decoded = {path: data for path, _, data in pack.unpack_entries(rebuilt)}
    for name, payload in additions.items():
        if decoded.get(name) != payload:
            raise RuntimeError(f"Could not read back {name} in the initrd")
    return result


def extract_imem(scratch):
    check = ROOT / "analysis/stage6h_hw_offload/stage2/fermion-image.py"
    spec = spec_from_file_location("stock_fermion_image", check)
    format_reader = module_from_spec(spec)
    spec.loader.exec_module(format_reader)
    archive = ROOT / "analysis/stage6_hw_offload/woe"
    name = "modules/lib/firmware/lsw/hi_fermion_fw_woe.bin"
    source = (archive / name).read_bytes()
    expected = dict(reversed(line.split(maxsplit=1)) for line in (archive / "SHA256SUMS").read_text().splitlines())
    if sha256(source).hexdigest() != expected[name.strip()]:
        raise RuntimeError("The original Fermion firmware differs from the archived checksum")
    _, _, threads, relocations, offset, imem = format_reader.read_image(source)
    if (offset, len(imem), len(threads), len(relocations)) != (0x18c, 0x11b80, 8, 490):
        raise RuntimeError("Unexpected original WOE IMEM section or table bounds")
    format_reader.verify_imem(imem, format_reader.ecc_masks())
    print(f"2,268 original ECC/parity rows passed, IMEM SHA-256 {sha256(imem).hexdigest()}")
    (scratch / PAYLOAD).write_bytes(imem)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--password-stdin", action="store_true")
    parser.add_argument("--revision", type=int, default=1)
    variant = parser.add_mutually_exclusive_group()
    variant.add_argument("--prepare", action="store_true", help="include the separate cold-init diagnostic")
    variant.add_argument("--imem", action="store_true", help="include the ECC-verified pre-start IMEM payload")
    args = parser.parse_args()
    if args.revision < 1:
        parser.error("use a positive archive revision")
    label = "fermion-imem" if args.imem else "fermion-prepare" if args.prepare else "fermion-preflight"
    suffix = f"-v{args.revision}" if args.revision > 1 else ""
    output = STAGE / f"{label}{suffix}"
    tools = ("fermion-status", "fermion-prepare") if args.prepare or args.imem else ("fermion-status",)
    if output.exists():
        parser.error("the Fermion preflight archive already exists")
    inherited = verify_manifest(BASE, "SHA256SUMS")
    password = sys.stdin.readline().rstrip("\r\n") if args.password_stdin else getpass("Build server SSH password: ")
    with TemporaryDirectory(prefix="stage6k-fermion-") as temporary:
        scratch = Path(temporary)
        with remote.connect(password) as client:
            remote.PinnedHostKey().missing_host_key(client, remote.HOST, client.get_transport().get_remote_server_key())
            if remote.run(client, f"cd ~/{remote.REMOTE_ROOT} && mkdir -p {REMOTE}"):
                raise RuntimeError("Could not create the isolated Fermion build directory")
            remote.upload(client, [HERE / f"{tool}.c" for tool in tools], REMOTE)
            if remote.run(client, f"cd ~/{remote.REMOTE_ROOT}/{REMOTE} && "
                          f"for tool in {' '.join(tools)}; do "
                          '"$HOME/hg680kd-mainline/out/musl/bin/musl-gcc" -std=gnu11 '
                          '-march=armv7-a -mtune=cortex-a9 -static -Os -Wall -Wextra -Werror "$tool.c" -o "$tool" '
                          '&& file "$tool" || exit; done && '
                          f"sha256sum {' '.join(tools)} >SHA256SUMS"):
                raise RuntimeError("Could not cross-compile the Fermion status tool")
            remote.download(client, [f"{REMOTE}/{name}" for name in (*tools, "SHA256SUMS")], scratch)
        entries = verify_manifest(scratch, "SHA256SUMS")
        files = list(tools)
        if args.imem:
            extract_imem(scratch)
            files.append(PAYLOAD)
            entries[PAYLOAD] = sha256((scratch / PAYLOAD).read_bytes()).hexdigest()
        image = ram_overlay([scratch / name for name in files])
        output.mkdir()
        for name in KERNEL:
            shutil.copyfile(BASE / name, output / name)
            entries[name] = inherited[name]
        for name in files:
            shutil.copyfile(scratch / name, output / name)
        (output / RAM).write_bytes(image)
        entries[RAM] = sha256(image).hexdigest()
        (output / "SHA256SUMS").write_bytes("".join(f"{entries[name]}  {name}\n"
                                                for name in sorted(entries)).encode("ascii"))
        verify_manifest(output, "SHA256SUMS")


if __name__ == "__main__":
    main()
