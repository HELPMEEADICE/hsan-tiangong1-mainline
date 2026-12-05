"""Build the Stage 7a-3 ARMv7 RAM image from the sealed pon-bosa-ro-3 overlay."""

import argparse
from difflib import unified_diff
from getpass import getpass
from hashlib import sha256
import io
from pathlib import Path
import sys
import tarfile
from tempfile import TemporaryDirectory
from types import SimpleNamespace


sys.dont_write_bytecode = True
STAGE = Path(__file__).resolve().parent
ROOT = STAGE.parents[1]
BASE = ROOT / "tftp/stage7a2_pon_bosa/pon-bosa-ro-3"
REMOTE_BASE = "build/stage7a2_pon_bosa/revisions/pon-bosa-ro-3"
TARGETS = ROOT / "tftp" / STAGE.name
REVISION = "pon-bosa-ro-4"
PATCH = STAGE / "kernel-patches/pon-bosa-ro.patch"
DTS = "arch/arm/boot/dts/hisilicon/hsan-tiangong1-hbmb-stage6m.dts"
DTS_OLD = DTS.replace("stage6m.dts", "stage7a2.dtsi")
DTS_NEW = DTS.replace("stage6m.dts", "stage7a3.dtsi")
DRIVER = "drivers/hwmon/hsan-bosa-ro.c"
GUARD = "drivers/hwmon/hsan-bosa-bus.c"
HEADER = "drivers/hwmon/hsan-bosa.h"
KCONFIG = "drivers/hwmon/Kconfig"
MAKEFILE = "drivers/hwmon/Makefile"
INPUTS = ("kernel-inputs.tar", "kernel-inputs.sha256", "overlay.files")


def replace_once(source, old, new):
    if source.count(old) != 1:
        raise RuntimeError(f"Build input anchor differs: {old!r}")
    return source.replace(old, new, 1)


def source_manifest(sources):
    return "".join(f"{sha256(data).hexdigest()}  {name}\n"
                   for name, data in sorted(sources.items())).encode("ascii")


def read_sealed_inputs(remote, password):
    with remote.connect(password) as client, client.open_sftp() as sftp:
        remote.PinnedHostKey().missing_host_key(client, remote.HOST,
                                               client.get_transport().get_remote_server_key())
        path = f"{remote.REMOTE_ROOT}/{REMOTE_BASE}/{INPUTS[0]}"
        with sftp.open(path, "rb") as stream, tarfile.open(fileobj=io.BytesIO(stream.read())) as sealed:
            sources = {member.name: sealed.extractfile(member).read() for member in sealed.getmembers()}
    if source_manifest(sources) != (BASE / INPUTS[1]).read_bytes():
        raise RuntimeError("Remote source overlay differs from the sealed pon-bosa-ro-3 manifest")
    return sources


def prepare_inputs(previous, directory):
    overlay = STAGE / "kernel"
    delta = {path.relative_to(overlay).as_posix(): path.read_bytes().replace(b"\r\n", b"\n")
             for path in overlay.rglob("*") if path.is_file()}
    if delta.keys() != {DTS_NEW, DRIVER, GUARD, HEADER}:
        raise RuntimeError(f"Unexpected Stage 7a-3 overlay paths: {sorted(delta)}")
    delta[DTS] = replace_once(previous[DTS], Path(DTS_OLD).name.encode(), Path(DTS_NEW).name.encode())
    delta[KCONFIG] = replace_once(
        previous[KCONFIG],
        b"depends on I2C && GPIOLIB && OF && PINCTRL && DEBUG_FS\n\thelp\n"
        b"\t  Monitor the BOSA after holding the GPIO burst gate off and\n"
        b"\t  verifying the chip software TX disable.",
        b"depends on I2C && OF && DEBUG_FS && HAS_IOMEM && DW_WATCHDOG\n"
        b"\tdepends on I2C_DESIGNWARE_PLATFORM && WATCHDOG_HANDLE_BOOT_ENABLED\n"
        b"\thelp\n"
        b"\t  Qualify the bootloader GPIO input and watchdog before enabling\n"
        b"\t  I2C0, then assert software TX disable for cold BOSA diagnostics.",
    )
    delta[MAKEFILE] = replace_once(previous[MAKEFILE], b"+= hsan-bosa-ro.o\n",
                                  b"+= hsan-bosa-bus.o hsan-bosa-ro.o\n")
    sources = previous | delta
    del sources[DTS_OLD]

    diffs = []
    for name in sorted(delta.keys() | {DTS_OLD}):
        before = previous.get(name, b"").decode().splitlines(keepends=True)
        after = sources.get(name, b"").decode().splitlines(keepends=True)
        diffs.extend(unified_diff(before, after,
                                  fromfile=f"a/{name}" if name in previous else "/dev/null",
                                  tofile=f"b/{name}" if name in sources else "/dev/null"))
    patch = "".join(diffs).encode()
    PATCH.parent.mkdir(exist_ok=True)
    if not PATCH.exists():
        with PATCH.open("xb") as stream:
            stream.write(patch)
    if PATCH.read_bytes() != patch:
        raise RuntimeError("Source overlay differs from the archived Stage 7a-3 patch")

    archive, hashes, files = (directory / name for name in INPUTS)
    with tarfile.open(archive, "w") as package:
        for name, data in sorted(sources.items()):
            member = tarfile.TarInfo(name)
            member.mode = 0o644
            member.size = len(data)
            package.addfile(member, io.BytesIO(data))
    hashes.write_bytes(source_manifest(sources))
    files.write_text("".join(f"{name}\n" for name in sorted(sources)), encoding="ascii", newline="\n")
    return archive, hashes, files


def build_shell(source, remote_root):
    checks = r'''
grep -Fx 'CONFIG_SENSORS_HSAN_BOSA_RO=y' "$out/.config"
grep -Fx '# CONFIG_I2C_CHARDEV is not set' "$out/.config"
bus=/bosa-diagnostics/i2c@10106000
test "$(fdtget -t s "$dtb" "$bus" status)" = okay
test "$(fdtget -t s "$dtb" "$bus/optic@51" status)" = okay
test "$(fdtget -t x "$dtb" "$bus/optic@51" reg)" = '51 50'
test "$(fdtget -t x "$dtb" /pinctrl@11815000/bosa-i2c0-pins pinctrl-single,pins)" = '10 2 14 2'
partition_map() {'''
    shell = replace_once(source, 'root="$PWD/build/stage6n_hw_offload"', f'root="$PWD/{remote_root}"')
    shell = replace_once(shell, "--enable NF_CONNTRACK_PROCFS",
                         "--enable NF_CONNTRACK_PROCFS --enable SENSORS_HSAN_BOSA_RO --disable I2C_CHARDEV")
    shell = replace_once(shell, "partition_map() {", checks)
    return replace_once(shell, "Linux 6.18.65 HBMB Stage 6n", "Linux 6.18.65 HBMB pon-bosa-ro-4")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--jobs", type=int, default=28)
    parser.add_argument("--attempt", type=int, default=1,
                        help="Fresh remote build subdirectory for a retry")
    parser.add_argument("--password-stdin", action="store_true")
    args = parser.parse_args()
    if args.jobs < 1 or args.attempt < 1 or (TARGETS / REVISION).exists():
        parser.error("use positive jobs, a positive attempt, and an unused local pon-bosa-ro-4 directory")

    sys.path.insert(0, str(ROOT / "port/stage6v_multiflow"))
    from importlib import import_module
    stage6v = import_module("build-multiflow")
    stage6u = stage6v.load("stage6u", ROOT / "port/stage6u_he160/build-cac.py")
    stage6t = stage6v.load("stage6t", stage6u.PREVIOUS)
    builder = stage6v.load("stage7a3_arm_build", stage6t.BUILDER)
    image_verify = stage6v.load("stage7a3_image_verify", STAGE / "verify-images.py")
    verify = builder.verify_manifest
    baseline = verify(BASE, "SHA256SUMS")
    password = (sys.stdin.readline().rstrip("\r\n") if args.password_stdin
                else getpass("Build server SSH password: "))
    remote_root = f"build/{STAGE.name}/attempt-{args.attempt}"

    with TemporaryDirectory(prefix="stage7a3-build-") as temp:
        builder.HERE = Path(temp)
        inputs = prepare_inputs(read_sealed_inputs(builder.remote, password), builder.HERE)

        def verify_download(directory, manifest):
            hashes = verify(directory, manifest)
            deltas = {builder.KERNEL, builder.DTB, inputs[1].name}
            if any((digest != baseline[name]) != (name in deltas) for name, digest in hashes.items()):
                raise RuntimeError("Unexpected artifact comparison against sealed pon-bosa-ro-3")
            if (directory / inputs[1].name).read_bytes() != inputs[1].read_bytes():
                raise RuntimeError("Built kernel input manifest differs from the prepared overlay")
            if builder.RAMDISK in hashes:
                image_verify.verify(directory)
            return hashes

        builder.TARGETS = TARGETS
        builder.REMOTE_REVISIONS = f"{remote_root}/revisions"
        builder.kernel_inputs = lambda _: inputs
        builder.verify_manifest = verify_download
        shell_path = stage6t.BUILDER.with_suffix(".sh")
        shell = build_shell(shell_path.read_text(encoding="utf-8"), remote_root)
        (builder.HERE / shell_path.name).write_text(shell, encoding="utf-8", newline="\n")
        builder.build(SimpleNamespace(revision=REVISION, jobs=args.jobs, baseline=False), password)


if __name__ == "__main__":
    main()
