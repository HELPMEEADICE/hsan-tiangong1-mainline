"""Add the read-only WCPU queue query helper to the isolated stock initramfs."""

from getpass import getpass
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import sys


sys.dont_write_bytecode = True
PORT = Path(__file__).resolve().parent
ROOT = PORT.parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import remote


BASE = ROOT / "tftp/stage6i_hw_offload/stock-evidence"
TARGET = BASE.with_name("stock-observe")
INITRD = "stock510.uInitrd"
HELPER = "stock-tx-queue-empty"
REMOTE_STAGE = "port/stage6i_hw_offload"


def verified(directory):
    payloads = {}
    for line in (directory / "SHA256SUMS").read_text(encoding="ascii").splitlines():
        expected, name = line.split()
        payloads[name] = (directory / name).read_bytes()
        if sha256(payloads[name]).hexdigest() != expected:
            raise RuntimeError(f"SHA-256 mismatch: {directory / name}")
    return payloads


def main():
    payloads = verified(BASE)
    if TARGET.exists():
        raise RuntimeError(f"Preserve existing RAM images in {TARGET}")
    spec = spec_from_file_location("ram_pack", ROOT / "port/stage6_hw_offload/package-stock-lan.py")
    pack = module_from_spec(spec)
    spec.loader.exec_module(pack)
    with remote.connect(getpass("Build server SSH password: ")) as client:
        remote.PinnedHostKey().missing_host_key(client, remote.HOST, client.get_transport().get_remote_server_key())
        if remote.run(client, f"cd ~/tiangong1-mainline && mkdir -p {REMOTE_STAGE}"):
            raise RuntimeError("Could not create the remote Stage 6i directory")
        remote.upload(client, (PORT / f"{HELPER}.c",), REMOTE_STAGE)
        if remote.run(client, f"cd ~/tiangong1-mainline/{REMOTE_STAGE} && "
                      "~/hg680kd-mainline/out/musl/bin/musl-gcc -std=gnu11 -Os -static -Wall -Wextra -Werror "
                      f"-march=armv7-a -mtune=cortex-a9 {HELPER}.c -o {HELPER}"):
            raise RuntimeError("Could not build the ARM TX queue query helper")
        remote.download(client, (f"{REMOTE_STAGE}/{HELPER}",), TARGET)
    helper = (TARGET / HELPER).read_bytes()
    header, archive = pack.unpack_image(payloads[INITRD])
    entries = list(pack.unpack_entries(archive))
    old = {name: data for name, _, data in entries}
    name = f"bin/{HELPER}"
    if name in old:
        raise RuntimeError("The helper would replace an existing initramfs entry")
    if any(old.get(path, b"").rstrip(b"\0") != b"/bin/sh" for path in ("init", "sbin/init")):
        raise RuntimeError("The original shell-only RAM isolation is absent")
    trailer = entries[-1][1]
    updated = archive[:trailer] + pack.newc_file(name, helper, 12100, 0o100755) + archive[trailer:]
    if {name: data for name, _, data in pack.unpack_entries(updated)} != old | {name: helper}:
        raise RuntimeError("The initramfs gained unexpected changes")
    payloads[INITRD] = pack.pack_image(header, updated)
    payloads[HELPER] = helper
    for name, data in payloads.items():
        (TARGET / name).write_bytes(data)
    (TARGET / "SHA256SUMS").write_text(
        "".join(f"{sha256(data).hexdigest()}  {name}\n" for name, data in sorted(payloads.items())),
        encoding="ascii", newline="\n")
    verified(TARGET)


if __name__ == "__main__":
    main()
