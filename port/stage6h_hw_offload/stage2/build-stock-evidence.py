"""Add a watchdog ioctl reader to the verified NAND-isolated stock RAM image."""

from getpass import getpass
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import sys


sys.dont_write_bytecode = True
STAGE = Path(__file__).resolve().parent
ROOT = STAGE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import remote


SOURCE = ROOT / "tftp/stage6_hw_offload/stock510-lan"
TARGET = ROOT / "tftp/stage6h_hw_offload/stage2/stock-evidence"
INITRD = "stock510.uInitrd"
GUARD = "watchdog-proof"
REMOTE_STAGE = "port/stage6h_hw_offload/stage2"


def manifest(directory):
    result = {}
    for line in (directory / "SHA256SUMS").read_text(encoding="ascii").splitlines():
        expected, name = line.split()
        data = (directory / name).read_bytes()
        if sha256(data).hexdigest() != expected:
            raise RuntimeError(f"SHA-256 mismatch for {directory / name}")
        result[name] = data
    return result


def package(payloads, helper, initrd=INITRD):
    spec = spec_from_file_location("ram_pack", ROOT / "port/stage6_hw_offload/package-stock-lan.py")
    pack = module_from_spec(spec)
    spec.loader.exec_module(pack)
    header, archive = pack.unpack_image(payloads[initrd])
    entries = list(pack.unpack_entries(archive))
    originals = {path: data for path, _, data in entries}
    if initrd == INITRD and any(originals.get(name, b"").rstrip(b"\0") != b"/bin/sh"
                                for name in ("init", "sbin/init")):
        raise RuntimeError("Expected the existing shell-only stock initramfs")
    path = f"bin/{GUARD}"
    if path in originals:
        raise RuntimeError("The watchdog tool would replace an original path")
    trailer = entries[-1][1]
    updated = archive[:trailer] + pack.newc_file(path, helper, 12000, 0o100755) + archive[trailer:]
    patched = {name: data for name, _, data in pack.unpack_entries(updated)}
    if patched != originals | {path: helper}:
        raise RuntimeError("A stock initramfs entry changed unexpectedly")
    payloads[initrd] = pack.pack_image(header, updated)
    payloads[GUARD] = helper
    for name, data in payloads.items():
        (TARGET / name).write_bytes(data)
    (TARGET / "SHA256SUMS").write_text(
        "".join(f"{sha256(data).hexdigest()}  {name}\n" for name, data in sorted(payloads.items())),
        encoding="ascii", newline="\n")


def main():
    global TARGET
    if sys.argv[1:] == ["--mainline-calibration"]:
        helper = manifest(TARGET.with_name("stock-watchdog-calibration"))[GUARD]
        TARGET = TARGET.with_name("mainline-watchdog-calibration")
        TARGET.mkdir(exist_ok=False)
        package(manifest(TARGET.parents[1] / "stage1"), helper, "uInitrd-hbmb-stage6b-wifi")
        manifest(TARGET)
        return
    if sys.argv[1:] == ["--calibration"]:
        TARGET = TARGET.with_name("stock-watchdog-calibration")
    elif sys.argv[1:]:
        raise SystemExit("usage: build-stock-evidence.py [--calibration|--mainline-calibration]")
    originals = manifest(SOURCE)
    if TARGET.exists():
        raise RuntimeError(f"Preserve the existing stock evidence image at {TARGET}")
    with remote.connect(getpass("Build server SSH password: ")) as client:
        remote.PinnedHostKey().missing_host_key(client, remote.HOST, client.get_transport().get_remote_server_key())
        if remote.run(client, f"cd ~/tiangong1-mainline && mkdir -p {REMOTE_STAGE}"):
            raise RuntimeError("Could not create the Stage 6h remote source directory")
        remote.upload(client, (STAGE / f"{GUARD}.c",), REMOTE_STAGE)
        command = (f"cd ~/tiangong1-mainline/{REMOTE_STAGE} && "
                   "~/hg680kd-mainline/out/musl/bin/musl-gcc -Werror -Wall -Wextra -static -Os "
                   f"-march=armv7-a -mtune=cortex-a9 {GUARD}.c -o {GUARD} && "
                   "printf '\\nMonitor-capable radio candidates on Linux fixture:\\n' && "
                   "if test -d /sys/class/ieee80211; then ls /sys/class/ieee80211; else echo none; fi")
        if remote.run(client, command):
            raise RuntimeError("Stock watchdog proof failed to build")
        remote.download(client, (f"{REMOTE_STAGE}/{GUARD}",), TARGET)
    package(originals, (TARGET / GUARD).read_bytes())
    manifest(TARGET)


if __name__ == "__main__":
    main()
