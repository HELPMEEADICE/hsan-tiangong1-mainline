"""Build the HBMB RAM image that verifies existing BOSA TX gates."""

import argparse
from getpass import getpass
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace


sys.dont_write_bytecode = True
STAGE = Path(__file__).resolve().parent
ROOT = STAGE.parents[1]
STAGE7A4 = ROOT / "port/stage7a4_pon_bosa"
BASE = ROOT / "tftp/stage7a4_pon_bosa/pon-bosa-ro-5"
REMOTE_BASE = "build/stage7a4_pon_bosa/attempt-1/revisions/pon-bosa-ro-5"
IMAGE = ROOT / "tftp" / STAGE.name / "pon-gpon-gate-1"


def baseline_builder():
    from runpy import run_path

    load = run_path(str(STAGE7A4 / "build-pon-bosa.py"))["load"]
    stage7a4 = load("stage7b_inherited_builder", STAGE7A4 / "build-pon-bosa.py")
    stage7a4.STAGE = STAGE
    stage7a4.BASE = BASE
    stage7a4.PATCH = STAGE / "kernel-patches/pon-gpon-gate.patch"
    stage7a4.CHANGED_SOURCES = {"drivers/hwmon/hsan-bosa-ro.c"}
    return stage7a4


def verify(image=IMAGE):
    inherited = baseline_builder()
    inherited.verify(image, verbose=False)
    print("ARM legacy kernel and initramfs CRCs verified. DTB matches pon-bosa-ro-5 byte for byte.")
    print("Seven reserved-memory nodes and eleven read-only SPI-NAND partitions verified.")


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
        parser.error("use positive jobs and attempt with an unused image directory")

    stage7a4 = baseline_builder()
    stage7a3 = stage7a4.load("stage7b_overlay", stage7a4.PREVIOUS / "build-pon-bosa.py")
    stage7a3.BASE = BASE
    stage7a3.REMOTE_BASE = REMOTE_BASE

    sys.path.insert(0, str(ROOT / "port/stage6v_multiflow"))
    stage6v = stage7a4.load("stage7b_multiflow", ROOT / "port/stage6v_multiflow/build-multiflow.py")
    stage6u = stage6v.load("stage7b_cac", ROOT / "port/stage6u_he160/build-cac.py")
    stage6t = stage6v.load("stage7b_radar", stage6u.PREVIOUS)
    builder = stage6v.load("stage7b_arm", stage6t.BUILDER)

    password = (sys.stdin.readline().rstrip("\r\n") if args.password_stdin
                else getpass("Build server SSH password: "))
    remote_root = f"build/{STAGE.name}/attempt-{args.attempt}"
    with TemporaryDirectory(prefix="stage7b-build-") as temp:
        builder.HERE = Path(temp)
        inputs = stage7a4.prepare(stage7a3, stage7a3.read_sealed_inputs(builder.remote, password), builder.HERE)
        shell_path = stage6t.BUILDER.with_suffix(".sh")
        shell = stage7a3.build_shell(shell_path.read_text(encoding="utf-8"), remote_root)
        (builder.HERE / shell_path.name).write_text(shell.replace("pon-bosa-ro-4", IMAGE.name),
                                                  encoding="utf-8", newline="\n")
        builder.TARGETS = IMAGE.parent
        builder.REMOTE_REVISIONS = f"{remote_root}/revisions"
        builder.kernel_inputs = lambda _: inputs
        builder.verify_manifest = lambda path, _: stage7a4.verify(
            path, full=(path / builder.RAMDISK).exists(), verbose=False)
        builder.build(SimpleNamespace(revision=IMAGE.name, jobs=args.jobs, baseline=False), password)
    verify()


if __name__ == "__main__":
    main()
