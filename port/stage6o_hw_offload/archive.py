"""Verify Stage 6h–6n manifests and seal the Stage 6o evidence directories."""

import argparse
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import sys


sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
STAGE = "stage6o_hw_offload"
AREAS = ("analysis", "port", "tftp")
PREVIOUS = "stage6n_hw_offload"
MANIFEST = "SHA256SUMS"
spec = spec_from_file_location("archive_stage6n", ROOT / "port" / PREVIOUS / "archive.py")
audit = module_from_spec(spec)
spec.loader.exec_module(audit)


def inherited():
    earlier = audit.inherited()
    previous = ROOT / "analysis" / PREVIOUS / "inherited-manifests-after.txt"
    if earlier != previous.read_text(encoding="utf-8"):
        raise RuntimeError("Stage 6h–6m diverge from the Stage 6n closeout")
    current = sorted(ROOT / area / PREVIOUS / MANIFEST for area in AREAS)
    return "[Stage 6h–6m]\n" + earlier + "\n[Stage 6n]\n" + audit.check_manifests(current)


def seal():
    manifests = []
    for area in AREAS:
        directory = ROOT / area / STAGE
        manifest = directory / MANIFEST
        files = sorted(path for path in directory.rglob("*") if path.is_file() and path != manifest)
        rows = [f"{audit.digest(path)}  {path.relative_to(directory).as_posix()}\n" for path in files]
        manifest.write_text("".join(rows), encoding="ascii", newline="\n")
        manifests.extend(sorted(directory.rglob(MANIFEST)))
    print(audit.check_manifests(manifests), end="")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("before", "after", "seal"))
    action = parser.parse_args().action
    if action == "seal":
        seal()
        return
    report = ROOT / "analysis" / STAGE / f"inherited-manifests-{action}.txt"
    result = inherited()
    if action == "after" and result != report.with_name("inherited-manifests-before.txt").read_text(encoding="utf-8"):
        raise RuntimeError("The inherited manifest snapshots differ")
    with report.open("x", encoding="utf-8", newline="\n") as stream:
        stream.write(result)
    for line in result.splitlines():
        if "mismatches" in line:
            print(line)


if __name__ == "__main__":
    main()
