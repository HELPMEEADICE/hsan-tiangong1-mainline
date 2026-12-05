"""Cross-build isolated Stage 6o RAM images from verified rx-admit-5 sources."""

import argparse
from getpass import getpass
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import io
from pathlib import Path
import re
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
from types import SimpleNamespace


sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
STAGE = HERE.parent
ROOT = HERE.parents[2]
OLD_BUILD = ROOT / "port/stage6n_hw_offload/bringup/build-stage6n.py"
BASE = ROOT / "tftp/stage6n_hw_offload/rx-admit-5"
BASE_ARCHIVE = STAGE / "reference/rx-admit-5/kernel-inputs.tar"
TARGETS = ROOT / "tftp/stage6o_hw_offload"
PIE = "drivers/net/ethernet/hisilicon/hsan-pie.c"
WOE = "drivers/net/wireless/hisilicon/hsan-wifi/woe-owner.c"


def baseline_inputs():
    manifest = {}
    for line in (BASE / "kernel-inputs.sha256").read_text(encoding="ascii").splitlines():
        digest, name = line.split("  ", 1)
        if name in manifest or not re.fullmatch(r"[a-zA-Z0-9_./-]+", name) or ".." in Path(name).parts:
            raise ValueError(f"Unexpected archived input {name}")
        manifest[name] = digest
    inputs = {}
    with tarfile.open(BASE_ARCHIVE) as archive:
        for member in archive:
            if not member.isfile() or member.name not in manifest or member.name in inputs:
                raise ValueError(f"Unexpected kernel tar entry {member.name}")
            with archive.extractfile(member) as entry:
                data = entry.read()
            if sha256(data).hexdigest() != manifest[member.name]:
                raise ValueError(f"Archived source hash differs for {member.name}")
            inputs[member.name] = data
    if inputs.keys() != manifest.keys():
        raise ValueError("The archived kernel input list is incomplete")
    return inputs


def apply_aging_trace(inputs):
    source = inputs[PIE]
    changes = (
        (b"\tu8 woe_rx_split_tcp;", b"\tu8 woe_rx_split_tcp;\n\tu8 woe_rx_aging_tcp;"),
        (b"if (priv->woe_rx_split_tcp >= 12 ||", b"if ((priv->woe_rx_split_tcp >= 12 && priv->woe_rx_aging_tcp >= 8) ||"),
        (b"\tif ((source_port != 42779 && source_port != 42780) || get_unaligned_be16(tcp + 2) != 42778 ||",
         b"\tif ((source_port != 42779 && source_port != 42780 && source_port != 42781) ||\n"
         b"\t    get_unaligned_be16(tcp + 2) != 42778 ||"),
        (b"\tpriv->woe_rx_split_tcp++;",
         b"\tif (source_port == 42781) {\n"
         b"\t\tif (priv->woe_rx_aging_tcp >= 8)\n\t\t\treturn;\n\t\tpriv->woe_rx_aging_tcp++;\n"
         b"\t} else {\n"
         b"\t\tif (priv->woe_rx_split_tcp >= 12)\n\t\t\treturn;\n\t\tpriv->woe_rx_split_tcp++;\n\t}"),
        (b"PIE WOE TCP reason=%u w2=", b"PIE WOE TCP reason=%u sport=%u w2="),
        (b"\t\t    reason, word2, le32_to_cpu(desc->words[4]),",
         b"\t\t    reason, source_port, word2, le32_to_cpu(desc->words[4]),"),
    )
    for before, after in changes:
        if source.count(before) != 1:
            raise ValueError("Could not identify the archived PIE TCP diagnostic filter")
        source = source.replace(before, after)
    inputs[PIE] = source


def pack_inputs(directory, variant):
    inputs = baseline_inputs()
    if variant != "rebuild":
        apply_aging_trace(inputs)
    if variant in ("quiet-flow", "rx-ba-order"):
        patches = ["quiet-flow.patch"]
        if variant == "rx-ba-order":
            patches.append("rx-ba-mailbox.patch")
        with TemporaryDirectory(prefix="stage6o-patch-") as tree:
            source = Path(tree) / WOE
            source.parent.mkdir(parents=True)
            source.write_bytes(inputs[WOE])
            for name in patches:
                patch = STAGE / "kernel-patches" / name
                subprocess.run(["git", "apply", "--whitespace=error-all", str(patch)], cwd=tree, check=True)
            inputs[WOE] = source.read_bytes()
    paths = sorted(inputs)
    tar_path = directory / "kernel-inputs.tar"
    hashes = directory / "kernel-inputs.sha256"
    names = directory / "overlay.files"
    with tarfile.open(tar_path, "w") as archive:
        for name in paths:
            data = inputs[name]
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            entry.mode = 0o644
            archive.addfile(entry, io.BytesIO(data))
    hashes.write_text("".join(f"{sha256(inputs[name]).hexdigest()}  {name}\n" for name in paths),
                      encoding="ascii", newline="\n")
    names.write_text("\n".join(paths) + "\n", encoding="ascii", newline="\n")
    return tar_path, hashes, names


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("revision")
    parser.add_argument("--variant", choices=("rebuild", "aging-trace", "quiet-flow", "rx-ba-order"), default="rebuild")
    parser.add_argument("--jobs", type=int, default=16)
    parser.add_argument("--verify-inputs", action="store_true")
    parser.add_argument("--password-stdin", action="store_true")
    args = parser.parse_args()
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,31}", args.revision) or args.jobs < 1:
        parser.error("use a revision name with 1 to 32 lowercase letters, digits or hyphens and positive jobs")
    if args.verify_inputs:
        with TemporaryDirectory(prefix="stage6o-verify-") as directory:
            _, hashes, _ = pack_inputs(Path(directory), args.variant)
            print(f"Verified {len(hashes.read_text().splitlines())} input paths for {args.variant}")
        return
    if (TARGETS / args.revision).exists():
        parser.error("use an unused revision")
    password = (sys.stdin.readline().rstrip("\r\n") if args.password_stdin else
                getpass("Build server SSH password: "))
    spec = spec_from_file_location("stage6o_inherited_build", OLD_BUILD)
    builder = module_from_spec(spec)
    spec.loader.exec_module(builder)
    builder.verify_manifest(BASE, "SHA256SUMS")
    builder.TARGETS = TARGETS
    builder.REMOTE_REVISIONS = "build/stage6o_hw_offload/revisions"
    builder.kernel_inputs = lambda directory: pack_inputs(directory, args.variant)
    shell = OLD_BUILD.with_suffix(".sh").read_text(encoding="utf-8")
    shell = shell.replace('root="$PWD/build/stage6n_hw_offload"', 'root="$PWD/build/stage6o_hw_offload"')
    shell = shell.replace("Linux 6.18.65 HBMB Stage 6n", "Linux 6.18.65 HBMB Stage 6o")
    if 'root="$PWD/build/stage6o_hw_offload"' not in shell or 'seed="$PWD/build/stage6m_hw_offload/source"' not in shell:
        raise RuntimeError("Could not isolate the inherited build workspace")
    with TemporaryDirectory(prefix="stage6o-build-") as directory:
        builder.HERE = Path(directory)
        (builder.HERE / "build-stage6n.sh").write_text(shell, encoding="utf-8", newline="\n")
        builder.build(SimpleNamespace(revision=args.revision, jobs=args.jobs, baseline=False), password)


if __name__ == "__main__":
    main()
