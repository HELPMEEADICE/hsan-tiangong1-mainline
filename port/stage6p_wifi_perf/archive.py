"""Verify inherited archives, preserve the qualified RAM image, and seal Stage 6p."""

import argparse
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import shutil
import sys


sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
STAGE = "stage6p_wifi_perf"
AREAS = ("analysis", "port", "tftp")
OUT = ROOT / "analysis" / STAGE
BASE = ROOT / "tftp/stage6o_hw_offload/rx-ba-order-1"
MANIFEST = "SHA256SUMS"
spec = spec_from_file_location("stage6o_manifest", ROOT / "port/stage6o_hw_offload/archive.py")
previous = module_from_spec(spec)
spec.loader.exec_module(previous)


def inherited():
    earlier = previous.inherited()
    closeout = ROOT / "analysis/stage6o_hw_offload/inherited-manifests-after.txt"
    if earlier != closeout.read_text(encoding="utf-8"):
        raise RuntimeError("Stage 6h–6n differ from the Stage 6o closeout")
    manifests = sorted(m for area in AREAS
                       for m in (ROOT / area / previous.STAGE).rglob(MANIFEST))
    return earlier + "\n[Stage 6o]\n" + previous.audit.check_manifests(manifests)


def preserve_image():
    target = ROOT / "tftp" / STAGE / BASE.name
    previous.audit.check_manifests([BASE / MANIFEST])
    if not target.exists():
        shutil.copytree(BASE, target)
    if (target / MANIFEST).read_bytes() != (BASE / MANIFEST).read_bytes():
        raise RuntimeError("The Stage 6p image copy has a different manifest")
    print(previous.audit.check_manifests([target / MANIFEST]), end="")


def seal():
    manifests = []
    for area in AREAS:
        directory = ROOT / area / STAGE
        manifest = directory / MANIFEST
        files = sorted(path for path in directory.rglob("*") if path.is_file() and path != manifest)
        rows = [f"{previous.audit.digest(path)}  {path.relative_to(directory).as_posix()}\n" for path in files]
        manifest.write_text("".join(rows), encoding="ascii", newline="\n")
        manifests.extend(sorted(directory.rglob(MANIFEST)))
    print(previous.audit.check_manifests(manifests), end="")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("before", "after", "image", "seal"))
    args = parser.parse_args()
    if args.action == "image":
        preserve_image()
        return
    if args.action == "seal":
        seal()
        return
    result = inherited()
    if args.action == "after" and result != (OUT / "inherited-manifests-before.txt").read_text(encoding="utf-8"):
        raise RuntimeError("Inherited Stage 6 manifest snapshots differ")
    with (OUT / f"inherited-manifests-{args.action}.txt").open("x", encoding="utf-8", newline="\n") as report:
        report.write(result)
    for line in result.splitlines():
        if "mismatches" in line:
            print(line)


if __name__ == "__main__":
    main()
