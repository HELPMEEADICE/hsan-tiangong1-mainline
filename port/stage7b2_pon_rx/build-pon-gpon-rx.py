"""Build and verify pon-gpon-rx-1 from the sealed HBMB Stage 7b inputs."""

import argparse
from difflib import unified_diff
from getpass import getpass
from hashlib import sha256
import io
from pathlib import Path
from runpy import run_path
import struct
import sys
import tarfile
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import zlib


sys.dont_write_bytecode = True
STAGE = Path(__file__).resolve().parent
ROOT = STAGE.parents[1]
BASE = ROOT / "tftp/stage7b_pon_rx/pon-gpon-gate-1"
REMOTE_BASE = "build/stage7b_pon_rx/attempt-1/revisions/pon-gpon-gate-1"
IMAGE = ROOT / "tftp" / STAGE.name / "pon-gpon-rx-1"
DTS = "arch/arm/boot/dts/hisilicon/hsan-tiangong1-hbmb-stage6m.dts"
DTS_RX = DTS.replace("stage6m.dts", "stage7b2.dtsi")
DTS_INCLUDE = f'\n#include "{Path(DTS_RX).name}"\n'.encode()
DRIVER = "drivers/hwmon/hsan-bosa-ro.c"
HEADERS = {"drivers/hwmon/" + name for name in (
    "hsan-gpon-mac.h", "hsan-gpon-serdes.h", "hsan-ponlink-fw.h",
)}
KERNEL = "uImage-hbmb-stage6b-wifi"
RAMDISK = "uInitrd-hbmb-stage6b-wifi"
DTB = "hsan-tiangong1-hbmb-stage6b-wifi.dtb"
OPTIC = "/bosa-diagnostics/i2c@10106000/optic@51"
PON = "/gpon@51000000"
SD_PINS = "/pinctrl@11815000/gpon-sd-pins"


def load(name, path):
    # Use the same loader and isolated build internals as Stage 7b.
    return run_path(str(ROOT / "port/stage7a4_pon_bosa/qualify-stage7a4.py"))["load"](
        name, ROOT / path)


def overlay():
    root = STAGE / "kernel"
    delta = {path.relative_to(root).as_posix(): path.read_bytes().replace(b"\r\n", b"\n")
             for path in root.rglob("*") if path.is_file()}
    if delta.keys() != {DTS_RX, DRIVER} | HEADERS:
        raise ValueError(f"Unexpected GPON kernel overlay files: {sorted(delta)}")
    return delta


def prepare(inherited, prior, directory):
    delta = overlay()
    delta[DTS] = prior[DTS] + DTS_INCLUDE
    sources = prior | delta
    diffs = []
    for name, data in sorted(delta.items()):
        diffs.extend(unified_diff(prior.get(name, b"").decode().splitlines(keepends=True),
                                  data.decode().splitlines(keepends=True),
                                  fromfile=f"a/{name}" if name in prior else "/dev/null",
                                  tofile=f"b/{name}"))
    patch = STAGE / "kernel-patches/pon-gpon-rx.patch"
    patch.parent.mkdir(exist_ok=True)
    patch.write_bytes("".join(diffs).encode())
    archive, hashes, listing = (directory / name for name in inherited.INPUTS)
    with tarfile.open(archive, "w") as package:
        for name, data in sorted(sources.items()):
            member = tarfile.TarInfo(name)
            member.mode = 0o644
            member.size = len(data)
            package.addfile(member, io.BytesIO(data))
    hashes.write_bytes(inherited.source_manifest(sources))
    listing.write_bytes("".join(f"{name}\n" for name in sorted(sources)).encode("ascii"))
    return archive, hashes, listing


def verify(image=IMAGE, prepared=None, verbose=True):
    old = load("stage7b2_fdt", "port/stage7a_pon_bosa/verify-images.py")
    base = old.manifest(BASE, "SHA256SUMS", verify=True)
    current = old.manifest(image, "SHA256SUMS", verify=True)
    full = RAMDISK in current
    if not full and prepared is None:
        raise ValueError("The RAM image must include the initramfs")
    if (current.keys() != base.keys() - (set() if full else {RAMDISK}) or
            {name for name in current if current[name] != base[name]} !=
            {KERNEL, DTB, "kernel-inputs.sha256"}):
        raise ValueError("Unexpected RAM-image delta from pon-gpon-gate-1")

    source_name = "kernel-inputs.sha256"
    prior = old.manifest(BASE, source_name)
    built = old.manifest(image, source_name)
    if (built.keys() != prior.keys() | {DTS_RX} | HEADERS or
            {name for name in prior if prior[name] != built[name]} != {DTS, DRIVER} or
            any(built[name] != sha256(data).hexdigest() for name, data in overlay().items())):
        raise ValueError("Unexpected source changes from the Stage 7b kernel inputs")
    if prepared is not None and (image / source_name).read_bytes() != prepared.read_bytes():
        raise ValueError("Built kernel input hashes differ from the prepared overlay")

    reserve, nodes = old.read_fdt(image / DTB)
    old_reserve, old_nodes = old.read_fdt(BASE / DTB)
    restored = {name: dict(props) for name, props in nodes.items() if name not in {PON, SD_PINS}}
    phandle = restored[OPTIC].pop("hisilicon,gpon-rx")
    sd_phandle = restored[OPTIC].pop("pinctrl-0")
    pinctrl_name = restored[OPTIC].pop("pinctrl-names")
    if (reserve != old_reserve or restored != old_nodes or phandle != nodes[PON].get("phandle") or
            nodes[PON].get("status") != b"okay\0" or
            pinctrl_name != b"pon-rx\0" or sd_phandle != nodes[SD_PINS].get("phandle") or
            nodes[SD_PINS].get("pinctrl-single,pins") != struct.pack(">4I", 0, 2, 0x0c, 2) or
            nodes[PON].get("interrupts") != struct.pack(">3I", 0, 136, 4)):
        raise ValueError("Unexpected FDT changes or invalid GPON resources")
    if (sum(name.startswith("/reserved-memory/") for name in nodes) != 7 or
            sum(name.startswith("/fmc@102a0000/partitions/") and props.get("read-only") == b""
                for name, props in nodes.items()) != 11 or
            nodes["/pinctrl@11815000/bosa-i2c0-pins"]["pinctrl-single,pins"] !=
            struct.pack(">4I", 0x10, 2, 0x14, 2)):
        raise ValueError("Reserved memory, flash locks or optical pinctrl differ from Stage 7b")

    images = [(KERNEL, 2, 0x85000000)]
    if full:
        images.append((RAMDISK, 3, None))
    for name, image_type, address in images:
        data = (image / name).read_bytes()
        magic, hcrc, _, size, load_addr, entry, dcrc, _, arch, kind, _ = struct.unpack_from(">7I4B", data)
        if ((magic, arch, kind) != (0x27051956, 2, image_type) or len(data) != 64 + size or
                (address is not None and (load_addr != address or entry != address)) or
                zlib.crc32(data[:4] + bytes(4) + data[8:64]) != hcrc or zlib.crc32(data[64:]) != dcrc):
            raise ValueError(f"Invalid legacy ARM image {name}")
        if verbose:
            print(f"{name}: header CRC {hcrc:08x}, payload CRC {dcrc:08x}, file CRC {zlib.crc32(data):08x}")
    if verbose:
        print(f"{DTB}: file CRC {zlib.crc32((image / DTB).read_bytes()):08x}")
        print(f"{len(current)} artifact hashes verified. Seven reserved-memory nodes and eleven read-only MTDs unchanged.")
    return current


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--jobs", type=int, default=28)
    parser.add_argument("--attempt", type=int, default=1)
    parser.add_argument("--password-stdin", action="store_true")
    parser.add_argument("--verify-only", action="store_true")
    args = parser.parse_args()
    if args.verify_only:
        verify()
        return
    if args.jobs < 1 or args.attempt < 1 or IMAGE.exists():
        parser.error("use positive jobs and an unused local image and remote attempt")

    inherited = load("stage7b2_inherited", "port/stage7a3_pon_bosa/build-pon-bosa.py")
    inherited.BASE = BASE
    inherited.REMOTE_BASE = REMOTE_BASE
    sys.path.insert(0, str(ROOT / "port/stage6v_multiflow"))
    stage6v = load("stage7b2_multiflow", "port/stage6v_multiflow/build-multiflow.py")
    stage6u = stage6v.load("stage7b2_cac", ROOT / "port/stage6u_he160/build-cac.py")
    stage6t = stage6v.load("stage7b2_radar", stage6u.PREVIOUS)
    builder = stage6v.load("stage7b2_arm", stage6t.BUILDER)

    password = (sys.stdin.readline().rstrip("\r\n") if args.password_stdin
                else getpass("Build server SSH password: "))
    remote_root = f"build/{STAGE.name}/attempt-{args.attempt}"
    with TemporaryDirectory(prefix="stage7b2-build-") as temp:
        builder.HERE = Path(temp)
        inputs = prepare(inherited, inherited.read_sealed_inputs(builder.remote, password), builder.HERE)
        shell_path = stage6t.BUILDER.with_suffix(".sh")
        shell = inherited.build_shell(shell_path.read_text(encoding="utf-8"), remote_root)
        shell = inherited.replace_once(shell, 'work="$root/work/$variant"',
                                       f'work="$PWD/build/{STAGE.name}/attempt-1/work/$variant"')
        (builder.HERE / shell_path.name).write_text(shell.replace("pon-bosa-ro-4", IMAGE.name),
                                                   encoding="utf-8", newline="\n")
        builder.TARGETS = IMAGE.parent
        builder.REMOTE_REVISIONS = f"{remote_root}/revisions"
        builder.kernel_inputs = lambda _: inputs
        builder.verify_manifest = lambda path, _: verify(path, inputs[1], verbose=False)
        builder.build(SimpleNamespace(revision=IMAGE.name, jobs=args.jobs, baseline=False), password)
    verify()


if __name__ == "__main__":
    main()
