"""Verify every Stage 6h–6r manifest and record Stage 6s audit snapshots."""

import argparse
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import sys


sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[3]
PREVIOUS = "stage6r_he160"
OUT = ROOT / "analysis/stage6s_he160"
SOURCE = ROOT / "port" / PREVIOUS / "audit/inherited.py"
SPEC = spec_from_file_location("stage6r_inherited", SOURCE)
stage6r = module_from_spec(SPEC)
SPEC.loader.exec_module(stage6r)


def inherited():
    earlier = stage6r.inherited().encode("utf-8")
    closeout = ROOT / "analysis" / PREVIOUS / "inherited-manifests-after.txt"
    if closeout.read_bytes() != earlier:
        raise RuntimeError("Stage 6h–6q differ from the Stage 6r closeout")

    areas = [ROOT / area for area in stage6r.previous.AREAS]
    manifest_name = stage6r.previous.MANIFEST
    check_manifests = stage6r.previous.audit.check_manifests
    previous_manifests = sorted(
        path for area in areas for path in (area / PREVIOUS).rglob(manifest_name)
    )
    report = earlier + b"\n[Stage 6r]\n" + check_manifests(previous_manifests).encode("utf-8")
    checked = {
        line.split("  ", 2)[1]
        for line in report.decode("utf-8").splitlines()
        if line.endswith(" entries)")
    }
    discovered = {
        path.relative_to(ROOT).as_posix()
        for area in areas
        for stage in area.glob("stage6[h-r]*")
        if stage.is_dir()
        for path in stage.rglob(manifest_name)
    }
    if checked - discovered:
        missing = ", ".join(sorted(checked - discovered))
        raise RuntimeError(f"Previously listed manifests are missing: {missing}")
    nested = [ROOT / path for path in sorted(discovered - checked)]
    if nested:
        report += b"\n[Other nested manifests]\n" + check_manifests(nested).encode("utf-8")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("before", "after", "verify"))
    action = parser.parse_args().action
    result = inherited()
    before = OUT / "inherited-manifests-before.txt"
    after = OUT / "inherited-manifests-after.txt"
    if action != "before" and before.read_bytes() != result:
        raise RuntimeError("Current Stage 6h–6r archive differs from the Stage 6s baseline")
    if action == "verify" and after.is_file() and after.read_bytes() != result:
        raise RuntimeError("Current Stage 6h–6r archive differs from the Stage 6s closeout")
    if action != "verify":
        OUT.mkdir(parents=True, exist_ok=True)
        target = before if action == "before" else after
        with target.open("xb") as snapshot:
            snapshot.write(result)
    for line in result.decode("utf-8").splitlines():
        if line.endswith("mismatches"):
            print(line)


if __name__ == "__main__":
    main()
