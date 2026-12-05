"""Build the read-only ARM IMEM capture and add it to an isolated stock initrd."""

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
BASE = ROOT / "tftp/stage6i_hw_offload/stock-observe"
TARGET = ROOT / "tftp/stage6l_hw_offload/stock-imem"
REMOTE = "build/stage6l_hw_offload/stock-imem"
RAM = "stock510.uInitrd"
HELPER = "stock-read-imem"

sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "tools"))
import remote
from stage3 import verify_manifest

spec = importlib.util.spec_from_file_location(
    "fermion_pack", ROOT / "port/stage6k_hw_offload/woe/build-fermion-preflight.py")
pack = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pack)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--password-stdin", action="store_true")
    args = parser.parse_args()
    if TARGET.exists():
        parser.error(f"{TARGET} already exists")
    manifest = verify_manifest(BASE, "SHA256SUMS")
    password = sys.stdin.readline().rstrip("\r\n") if args.password_stdin else getpass("Build server SSH password: ")
    with TemporaryDirectory(prefix="stage6l-stock-imem-") as temp:
        temp = Path(temp)
        with remote.connect(password) as client:
            remote.PinnedHostKey().missing_host_key(client, remote.HOST, client.get_transport().get_remote_server_key())
            if remote.run(client, f"cd ~/{remote.REMOTE_ROOT} && mkdir -p {REMOTE}"):
                raise RuntimeError("Could not create isolated remote output directory")
            remote.upload(client, [HERE / f"{HELPER}.c"], REMOTE)
            command = (f"cd ~/{remote.REMOTE_ROOT}/{REMOTE} && "
                       '"$HOME/hg680kd-mainline/out/musl/bin/musl-gcc" -std=gnu11 '
                       f'-march=armv7-a -mtune=cortex-a9 -static -Os -Wall -Wextra -Werror {HELPER}.c -o {HELPER} && '
                       f'file {HELPER} && sha256sum {HELPER} >SHA256SUMS')
            if remote.run(client, command):
                raise RuntimeError("ARM stock IMEM helper build failed")
            remote.download(client, [f"{REMOTE}/{HELPER}", f"{REMOTE}/SHA256SUMS"], temp)
        manifest.update(verify_manifest(temp, "SHA256SUMS"))
        with patch.object(pack, "BASE", BASE), patch.object(pack, "RAM", RAM):
            image = pack.ram_overlay([temp / HELPER])
        manifest[RAM] = sha256(image).hexdigest()
        TARGET.mkdir()
        for name in manifest.keys() - {RAM, HELPER}:
            shutil.copyfile(BASE / name, TARGET / name)
        shutil.copyfile(temp / HELPER, TARGET / HELPER)
        (TARGET / RAM).write_bytes(image)
        (TARGET / "SHA256SUMS").write_text(
            "".join(f"{digest}  {name}\n" for name, digest in sorted(manifest.items())),
            encoding="ascii", newline="\n")
        verify_manifest(TARGET, "SHA256SUMS")


if __name__ == "__main__":
    main()
