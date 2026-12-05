"""Build or verify the HBMB pon-bosa-ro-5 RAM image from the sealed ro-4 inputs."""

import argparse
from difflib import unified_diff
from getpass import getpass
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import io
from pathlib import Path
import struct
import sys
import tarfile
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import zlib


sys.dont_write_bytecode = True
STAGE = Path(__file__).resolve().parent
ROOT = STAGE.parents[1]
PREVIOUS = ROOT / "port/stage7a3_pon_bosa"
BASE = ROOT / "tftp/stage7a3_pon_bosa/pon-bosa-ro-4"
REMOTE_BASE = "build/stage7a3_pon_bosa/attempt-1/revisions/pon-bosa-ro-4"
IMAGE = ROOT / "tftp" / STAGE.name / "pon-bosa-ro-5"
PATCH = STAGE / "kernel-patches/pon-bosa-ro.patch"
CHANGED_SOURCES = {"drivers/hwmon/hsan-bosa-ro.c", "drivers/hwmon/hsan-bosa-bus.c"}
INPUTS = ("kernel-inputs.tar", "kernel-inputs.sha256", "overlay.files")


def load(name, path):
    spec = spec_from_file_location(name, path)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def kernel_delta():
    overlay = STAGE / "kernel"
    delta = {path.relative_to(overlay).as_posix(): path.read_bytes().replace(b"\r\n", b"\n")
             for path in overlay.rglob("*") if path.is_file()}
    if delta.keys() != CHANGED_SOURCES:
        raise ValueError("Expected exactly the board guard and BOSA driver source delta")
    return delta


def prepare(previous, prior, directory):
    delta = kernel_delta()
    patch = []
    for name, data in sorted(delta.items()):
        patch.extend(unified_diff(prior[name].decode().splitlines(keepends=True),
                                  data.decode().splitlines(keepends=True),
                                  fromfile=f"a/{name}", tofile=f"b/{name}"))
    patch = "".join(patch).encode()
    PATCH.parent.mkdir(exist_ok=True)
    if not PATCH.exists():
        with PATCH.open("xb") as stream:
            stream.write(patch)
    if PATCH.read_bytes() != patch:
        raise ValueError("Driver sources differ from the Stage 7a-4 patch")

    all_sources = prior | delta
    archive, hashes, files = (directory / name for name in INPUTS)
    with tarfile.open(archive, "w") as package:
        for name, data in sorted(all_sources.items()):
            member = tarfile.TarInfo(name)
            member.mode = 0o644
            member.size = len(data)
            package.addfile(member, io.BytesIO(data))
    hashes.write_bytes(previous.source_manifest(all_sources))
    files.write_bytes("".join(f"{name}\n" for name in sorted(all_sources)).encode("ascii"))
    return archive, hashes, files


def verify(image=IMAGE, full=True, verbose=True):
    old = load("stage7a_fdt", ROOT / "port/stage7a_pon_bosa/verify-images.py")
    base = old.manifest(BASE, "SHA256SUMS", verify=True)
    current = old.manifest(image, "SHA256SUMS", verify=True)
    excluded = set() if full else {"uInitrd-hbmb-stage6b-wifi"}
    changed = {old.KERNEL, INPUTS[1]}
    if (current.keys() != base.keys() - excluded or
            {name for name in current if current[name] != base[name]} != changed):
        raise ValueError("Unexpected artifact delta from pon-bosa-ro-4")

    prior = old.manifest(BASE, INPUTS[1])
    built = old.manifest(image, INPUTS[1])
    expected = prior | {name: sha256(data).hexdigest() for name, data in kernel_delta().items()}
    if built != expected:
        raise ValueError("Invalid built kernel source manifest")
    reservations, nodes = old.read_fdt(image / old.DTB)
    parts = [props for name, props in nodes.items() if name.startswith("/fmc@102a0000/partitions/")]
    if (sum(name.startswith("/reserved-memory/") for name in nodes) != 7 or
            len(parts) != 11 or any(part.get("read-only") != b"" for part in parts) or
            reservations != old.read_fdt(BASE / old.DTB)[0]):
        raise ValueError("DTB reservations or read-only partition constraints failed")
    if verbose:
        print(f"{len(current)} artifact hashes verified. ro-4 DTB byte-identical, "
              "7 reserved-memory nodes, 11 read-only flash partitions.")

    legacy = [(old.KERNEL, 2)]
    if full:
        legacy.append(("uInitrd-hbmb-stage6b-wifi", 3))
    for name, image_type in legacy:
        data = (image / name).read_bytes()
        magic, hcrc, _, size, load_addr, entry, dcrc, _, arch, kind, _ = struct.unpack_from(">7I4B", data)
        if ((magic, arch, kind) != (0x27051956, 2, image_type) or
                len(data) != 64 + size or (image_type == 2 and load_addr != entry) or
                (image_type == 2 and entry != 0x85000000) or
                zlib.crc32(data[:4] + bytes(4) + data[8:64]) != hcrc or
                zlib.crc32(data[64:]) != dcrc):
            raise ValueError(f"Invalid legacy ARM image {name}")
        if verbose:
            print(f"{name} {len(data)} bytes, header CRC {hcrc:08x}, payload CRC {dcrc:08x}")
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
        parser.error("use positive jobs and attempt with an unused pon-bosa-ro-5 directory")

    previous = load("stage7a3_build", PREVIOUS / "build-pon-bosa.py")
    previous.BASE = BASE
    previous.REMOTE_BASE = REMOTE_BASE
    sys.path.insert(0, str(ROOT / "port/stage6v_multiflow"))
    stage6v = load("stage7a4_inherited_build", ROOT / "port/stage6v_multiflow/build-multiflow.py")
    stage6u = stage6v.load("stage6u", ROOT / "port/stage6u_he160/build-cac.py")
    stage6t = stage6v.load("stage6t", stage6u.PREVIOUS)
    builder = stage6v.load("stage7a4_arm_build", stage6t.BUILDER)
    password = (sys.stdin.readline().rstrip("\r\n") if args.password_stdin
                else getpass("Build server SSH password: "))
    remote_root = f"build/{STAGE.name}/attempt-{args.attempt}"
    with TemporaryDirectory(prefix="stage7a4-build-") as tmp:
        builder.HERE = Path(tmp)
        inputs = prepare(previous, previous.read_sealed_inputs(builder.remote, password), builder.HERE)
        shell_path = stage6t.BUILDER.with_suffix(".sh")
        shell = previous.build_shell(shell_path.read_text(encoding="utf-8"), remote_root)
        (builder.HERE / shell_path.name).write_text(shell.replace("pon-bosa-ro-4", IMAGE.name),
                                                  encoding="utf-8", newline="\n")
        builder.TARGETS = IMAGE.parent
        builder.REMOTE_REVISIONS = f"{remote_root}/revisions"
        builder.kernel_inputs = lambda _: inputs
        builder.verify_manifest = lambda path, _: verify(
            path, full=(path / builder.RAMDISK).exists(), verbose=False)
        builder.build(SimpleNamespace(revision=IMAGE.name, jobs=args.jobs, baseline=False), password)
    verify()


if __name__ == "__main__":
    main()
