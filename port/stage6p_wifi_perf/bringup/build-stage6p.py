"""Archive and cross-build a Stage 6p RAM candidate."""

import argparse
from getpass import getpass
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from io import BytesIO
from pathlib import Path
import re
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
from types import SimpleNamespace


sys.dont_write_bytecode = True
STAGE = Path(__file__).resolve().parents[1]
ROOT = STAGE.parents[1]
BUILD6N = ROOT / "port/stage6n_hw_offload/bringup/build-stage6n.py"
BUILD6O = ROOT / "port/stage6o_hw_offload/bringup/build-stage6o.py"
BASE = ROOT / "tftp/stage6o_hw_offload/rx-ba-order-1"
TARGETS = ROOT / "tftp" / STAGE.name
BOOT = "drivers/net/wireless/hisilicon/hsan-wifi/boot.c"
INPUTS = ("kernel-inputs.tar", "kernel-inputs.sha256", "overlay.files")


def load(name, path):
    spec = spec_from_file_location(name, path)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def prepare_inputs(previous, variant):
    reference = STAGE / "reference" / f"{variant}-1"
    patch = STAGE / "kernel-patches" / f"{variant}.patch"
    reference.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix="stage6p-inputs-", dir=reference.parent) as directory:
        work = Path(directory)
        original_tar, original_hashes, names = previous.pack_inputs(work, "rx-ba-order")
        expected = (BASE / INPUTS[1]).read_bytes()
        if original_hashes.read_bytes() != expected:
            raise ValueError("Reconstructed Stage 6o manifest differs from rx-ba-order-1")
        hashes = {}
        for line in expected.decode("ascii").splitlines():
            digest, path = line.split("  ", 1)
            hashes[path] = digest

        sources = {}
        with tarfile.open(original_tar, "r:") as archive:
            for member in archive:
                if not member.isfile() or member.name not in hashes or member.name in sources:
                    raise ValueError(f"Unexpected Stage 6o kernel tar entry {member.name}")
                with archive.extractfile(member) as entry:
                    data = entry.read()
                if sha256(data).hexdigest() != hashes[member.name]:
                    raise ValueError(f"Stage 6o input SHA-256 differs for {member.name}")
                sources[member.name] = data
        if sources.keys() != hashes.keys() or list(sources) != names.read_text(encoding="ascii").splitlines():
            raise ValueError("Reconstructed Stage 6o archive and overlay list differ")

        tree = work / "tree"
        boot = tree / BOOT
        boot.parent.mkdir(parents=True)
        boot.write_bytes(sources[BOOT])
        # Preserve the exact CRLF checkout bytes of the first candidate archives.
        subprocess.run(["git", "-c", "core.autocrlf=true", "apply", "--whitespace=error-all", str(patch)],
                       cwd=tree, check=True)
        sources[BOOT] = boot.read_bytes()
        updated = {path: sha256(data).hexdigest() for path, data in sources.items()}
        if {path for path in updated if updated[path] != hashes[path]} != {BOOT}:
            raise ValueError("The candidate must change exactly boot.c")

        candidate = work / "candidate"
        candidate.mkdir()
        with tarfile.open(candidate / INPUTS[0], "w") as archive:
            for path, data in sources.items():
                member = tarfile.TarInfo(path)
                member.size = len(data)
                member.mode = 0o644
                archive.addfile(member, BytesIO(data))
        (candidate / INPUTS[1]).write_text(
            "".join(f"{digest}  {path}\n" for path, digest in updated.items()), encoding="ascii", newline="\n")
        (candidate / INPUTS[2]).write_bytes(names.read_bytes())
        if reference.exists():
            for name in INPUTS:
                if (reference / name).read_bytes() != (candidate / name).read_bytes():
                    raise ValueError(f"Archived Stage 6p input differs for {name}")
        else:
            candidate.rename(reference)

    print(f"Verified {len(hashes)} Stage 6o kernel inputs; changed only {BOOT}")
    print(f"Candidate boot.c SHA-256: {updated[BOOT]}")
    print(f"Candidate archive SHA-256: {sha256((reference / INPUTS[0]).read_bytes()).hexdigest()}")
    return reference


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--variant", choices=("rx-amsdu", "factory-trim"), default="rx-amsdu")
    parser.add_argument("--revision", help="image revision, defaults to <variant>-1")
    parser.add_argument("--jobs", type=int, default=16)
    parser.add_argument("--prepare-only", action="store_true", help="verify and archive kernel inputs locally")
    parser.add_argument("--password-stdin", action="store_true")
    args = parser.parse_args()
    args.revision = args.revision or f"{args.variant}-1"
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,31}", args.revision) or args.jobs < 1:
        parser.error("use a revision with 1 to 32 lowercase letters, digits or hyphens and positive jobs")
    if not args.prepare_only and (TARGETS / args.revision).exists():
        parser.error("use an unused image revision")

    builder = load("stage6p_inherited_arm_build", BUILD6N)
    verify_manifest = builder.verify_manifest
    baseline_hashes = verify_manifest(BASE, "SHA256SUMS")
    reference = prepare_inputs(load("stage6p_inherited_inputs", BUILD6O), args.variant)
    if args.prepare_only:
        return

    def verify_image(directory, manifest):
        hashes = verify_manifest(directory, manifest)
        for name, digest in hashes.items():
            if name not in (builder.KERNEL, INPUTS[1]) and baseline_hashes.get(name) != digest:
                raise ValueError(f"Candidate image fixture differs from Stage 6o for {name}")
        if (directory / INPUTS[1]).read_bytes() != (reference / INPUTS[1]).read_bytes():
            raise ValueError("Built kernel input manifest differs from the prepared candidate")
        return hashes

    builder.TARGETS = TARGETS
    builder.REMOTE_REVISIONS = f"build/{STAGE.name}/revisions"
    builder.kernel_inputs = lambda directory: tuple(reference / name for name in INPUTS)
    builder.verify_manifest = verify_image
    shell = BUILD6N.with_suffix(".sh").read_text(encoding="utf-8")
    old_root = 'root="$PWD/build/stage6n_hw_offload"'
    if shell.count(old_root) != 1 or 'seed="$PWD/build/stage6m_hw_offload/source"' not in shell:
        raise RuntimeError("Could not isolate the inherited build workspace")
    shell = shell.replace(old_root, f'root="$PWD/build/{STAGE.name}"').replace(
        "Linux 6.18.65 HBMB Stage 6n", "Linux 6.18.65 HBMB Stage 6p")
    password = (sys.stdin.readline().rstrip("\r\n") if args.password_stdin else
                getpass("Build server SSH password: "))
    with TemporaryDirectory(prefix="stage6p-build-") as directory:
        builder.HERE = Path(directory)
        (builder.HERE / BUILD6N.with_suffix(".sh").name).write_text(shell, encoding="utf-8", newline="\n")
        builder.build(SimpleNamespace(revision=args.revision, jobs=args.jobs, baseline=False), password)


if __name__ == "__main__":
    main()
