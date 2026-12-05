"""Build the mainline RAM preflight with the ARM relocator or COP probe."""

import argparse
from getpass import getpass
from hashlib import sha256
import importlib.util
from pathlib import Path
import shutil
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = ROOT / "tftp/stage6k_hw_offload/fermion-imem-v3"
DIAGNOSTIC = ROOT / "tftp/stage6k_hw_offload/diagnostic-10"
TARGET = ROOT / "tftp/stage6l_hw_offload/mainline-reloc"
HELPER = "mainline-reloc-imem"

sys.dont_write_bytecode = True


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


build = load_module("stock_build", HERE / "build-stock-read-imem.py")
layout = load_module("woe_layout", HERE.parent / "queues/woe-layout.py")


def generate_layout(destination):
    ranges = layout.build_layout(0x17500000, 0x25800, 0x99800000, 0x400000)
    ddr = ranges["pools"][2]
    rows = []
    for name, value in sorted(ranges["symbols"].items()):
        in_ddr = ddr["command"] <= value < ddr["command"] + ddr["used"]
        offset = value - ddr["command"] if in_ddr else value
        rows.append(f"\t[HSAN_FERMION_SYM_{name}] = {{ {offset:#x}U, {int(in_ddr)} }},\n")
    destination.write_text(
        "/* Generated from the Stage 6l XOE pool layout. */\n"
        f"#define HSAN_STAGE6L_DDR_USED {ddr['used']:#x}U\n"
        "static const struct { uint32_t offset; unsigned int ddr; } "
        "mainline_layout[HSAN_FERMION_SYMBOL_COUNT] = {\n"
        + "".join(rows) + "};\n", encoding="ascii", newline="\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cop", action="store_true")
    parser.add_argument("--revision", type=int, default=1)
    args = parser.parse_args()
    if args.revision < 1 or (args.revision > 1 and not args.cop):
        parser.error("revision must be positive and requires --cop when greater than 1")
    base = TARGET if args.cop else BASE
    suffix = f"-v{args.revision}" if args.revision > 1 else ""
    target = TARGET.with_name("mainline-cop" + suffix) if args.cop else TARGET
    helper = "mainline-cop-probe" if args.cop else HELPER
    remote_dir = f"build/stage6l_hw_offload/{target.name}"
    if target.exists():
        raise FileExistsError(target)
    pack, remote = build.pack, build.remote
    manifest = build.verify_manifest(base, "SHA256SUMS")
    password = getpass("Build server SSH password: ")
    with TemporaryDirectory(prefix="stage6l-mainline-") as directory:
        temp = Path(directory)
        inputs = [HERE / f"{helper}.c"]
        if not args.cop:
            header = temp / "mainline-layout.h"
            generate_layout(header)
            inputs.extend([header, *sorted((HERE.parent / "reloc").glob("hsan-fermion-reloc*.[ch]"))])
        c_files = " ".join(path.name for path in inputs if path.suffix == ".c")
        with remote.connect(password) as client:
            remote.PinnedHostKey().missing_host_key(client, remote.HOST, client.get_transport().get_remote_server_key())
            if remote.run(client, f"cd ~/{remote.REMOTE_ROOT} && mkdir -p {remote_dir}"):
                raise RuntimeError("Could not create isolated build directory")
            remote.upload(client, inputs, remote_dir)
            command = (f"cd ~/{remote.REMOTE_ROOT}/{remote_dir} && "
                       '"$HOME/hg680kd-mainline/out/musl/bin/musl-gcc" -std=gnu11 '
                       '-march=armv7-a -mtune=cortex-a9 -static -Os -Wall -Wextra -Werror '
                       f'{c_files} -o {helper} && '
                       f'file {helper} && sha256sum {helper} >SHA256SUMS')
            if remote.run(client, command):
                raise RuntimeError(f"ARM build failed for {helper}")
            remote.download(client, [f"{remote_dir}/{helper}", f"{remote_dir}/SHA256SUMS"], temp)
        manifest.update(build.verify_manifest(temp, "SHA256SUMS"))
        with patch.object(pack, "BASE", base):
            image = pack.ram_overlay([temp / helper])
        manifest[pack.RAM] = sha256(image).hexdigest()
        target.mkdir()
        for name in manifest.keys() - {helper, pack.RAM}:
            shutil.copyfile(base / name, target / name)
        shutil.copyfile(temp / helper, target / helper)
        if not args.cop:
            fixture = "ifc-capture"
            manifest[fixture] = build.verify_manifest(DIAGNOSTIC, "SHA256SUMS")[fixture]
            shutil.copyfile(DIAGNOSTIC / fixture, target / fixture)
        (target / pack.RAM).write_bytes(image)
        (target / "SHA256SUMS").write_text(
            "".join(f"{digest}  {name}\n" for name, digest in sorted(manifest.items())),
            encoding="ascii", newline="\n")
        build.verify_manifest(target, "SHA256SUMS")


if __name__ == "__main__":
    main()
