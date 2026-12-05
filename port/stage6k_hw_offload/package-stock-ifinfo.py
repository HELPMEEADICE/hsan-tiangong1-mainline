"""Add the original IPC dispatcher and two-port registration helper to stock RAM."""

import argparse
import base64
from getpass import getpass
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import sys


sys.dont_write_bytecode = True
STAGE = Path(__file__).resolve().parent
ROOT = STAGE.parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import remote

BASE = ROOT / "tftp/stage6i_hw_offload/stock-observe"
TARGET = ROOT / "tftp/stage6k_hw_offload/stock-routed-ifinfo"
INITRD = "stock510.uInitrd"
MODULE = "lib/hisilicon/ko/hi_kipc.ko"
MODULE_HASH = "731ccdcb062e7380a6f1175792fe31de023594dd95313ab192753da068f03301"
HELPER = "stock-ifinfo-add"


def compile_helper(password):
    source = (STAGE / f"{HELPER}.c").read_bytes()
    command = (
        "set -eu; work=$(mktemp -d); trap 'rm -f -- \"$work/ifinfo-add\"; rmdir -- \"$work\"' EXIT; "
        '"$HOME/hg680kd-mainline/out/musl/bin/musl-gcc" -std=gnu11 -Os -static '
        '-march=armv7-a -mtune=cortex-a9 -Wall -Wextra -Werror -x c - -o "$work/ifinfo-add"; '
        'base64 -w0 "$work/ifinfo-add"'
    )
    with remote.connect(password) as client, client.get_transport().open_session(timeout=8) as channel:
        remote.PinnedHostKey().missing_host_key(client, remote.HOST,
                                                client.get_transport().get_remote_server_key())
        channel.set_combine_stderr(True)
        channel.settimeout(30)
        channel.exec_command(command)
        channel.sendall(source)
        channel.shutdown_write()
        output = bytearray()
        while data := channel.recv(65536):
            output.extend(data)
        if channel.recv_exit_status() != 0:
            raise RuntimeError(output.decode("utf-8", "replace"))
    binary = base64.b64decode(output, validate=True)
    if binary[:7] != b"\x7fELF\x01\x01\x01" or binary[18:20] != b"\x28\x00":
        raise RuntimeError("Expected a little-endian ARM ELF helper")
    print(f"ARM ARMv7 static compile OK, {HELPER} SHA-256 {sha256(binary).hexdigest()}")
    return binary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--password-stdin", action="store_true")
    args = parser.parse_args()
    if TARGET.exists():
        parser.error("the isolated Stage 6k target already exists")
    payloads = {}
    for line in (BASE / "SHA256SUMS").read_text(encoding="ascii").splitlines():
        digest, name = line.split()
        data = (BASE / name).read_bytes()
        if sha256(data).hexdigest() != digest:
            raise RuntimeError(f"Stock RAM baseline checksum mismatch: {name}")
        payloads[name] = data

    spec = spec_from_file_location("stock_pack", ROOT / "port/stage6_hw_offload/package-stock-lan.py")
    stock_pack = module_from_spec(spec)
    spec.loader.exec_module(stock_pack)
    module = stock_pack.read_squashfs(MODULE)
    if sha256(module).hexdigest() != MODULE_HASH:
        raise RuntimeError("Original hi_kipc differs from the reviewed module")
    password = sys.stdin.readline().rstrip("\r\n") if args.password_stdin else getpass("Build server SSH password: ")
    helper = compile_helper(password)
    header, archive = stock_pack.unpack_image(payloads[INITRD])
    entries = list(stock_pack.unpack_entries(archive))
    before = {name: data for name, _, data in entries}
    if any(before.get(name, b"").rstrip(b"\x00") != b"/bin/sh" for name in ("init", "sbin/init")):
        raise RuntimeError("Missing stock shell-only RAM entry points")
    additions = {MODULE: module, f"bin/{HELPER}": helper}
    if before.keys() & additions.keys():
        raise RuntimeError("Refusing to replace a baseline initramfs member")
    trailer = entries[-1][1]
    updated = (
        archive[:trailer] + stock_pack.newc_file(MODULE, module, 12200, 0o100644)
        + stock_pack.newc_file(f"bin/{HELPER}", helper, 12201, 0o100755) + archive[trailer:]
    )
    if {name: data for name, _, data in stock_pack.unpack_entries(updated)} != before | additions:
        raise RuntimeError("Unexpected stock initramfs changes")
    payloads.update({INITRD: stock_pack.pack_image(header, updated), HELPER: helper,
                     "hi_kipc.ko": module})
    TARGET.mkdir()
    for name, data in payloads.items():
        (TARGET / name).write_bytes(data)
    manifest = "".join(f"{sha256(data).hexdigest()}  {name}\n" for name, data in sorted(payloads.items()))
    (TARGET / "SHA256SUMS").write_text(manifest, encoding="ascii", newline="\n")
    if any((TARGET / name).read_bytes() != data for name, data in payloads.items()):
        raise RuntimeError("Stock output readback differed")
    print(manifest, end="")


if __name__ == "__main__":
    main()
