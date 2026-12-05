"""Verify the sealed archive records, and inventory the new Stage 8a files."""

from argparse import ArgumentParser
from pathlib import Path
import re
from runpy import run_path


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
AUDIT = run_path(str(ROOT / "port/stage6n_hw_offload/archive.py"))
AREAS = ("analysis", "port", "tftp")
STAGE7B2 = "stage7b2_pon_rx"
HISTORY = re.compile(r"stage(?:6[h-v]|7(?:a[234]?|b2?))_.+")
RECORDED = re.compile(r"([0-9a-f]{64})  (.+/SHA256SUMS)  \(\d+ entries\)")


def inherited(phase):
    record_dir = ROOT / "analysis" / STAGE7B2
    prior = (record_dir / "inherited-after.txt").read_bytes()
    if prior != (record_dir / "inherited-before.txt").read_bytes():
        raise RuntimeError("The sealed Stage 7b-2 snapshots differ")
    recorded = {match[2]: match[1] for line in prior.decode().splitlines()
                if (match := RECORDED.fullmatch(line))}
    if len(recorded) != 196:
        raise RuntimeError("Expected 192 historical and four Stage 7b manifests")
    for name, expected in recorded.items():
        if AUDIT["digest"](ROOT / name) != expected:
            raise RuntimeError(f"Sealed manifest changed: {name}")

    parents = [ROOT / area for area in AREAS] + [ROOT / "public/hsan-tiangong1-mainline/port"]
    manifests = sorted(path for parent in parents for stage in parent.iterdir()
                       if stage.is_dir() and HISTORY.fullmatch(stage.name)
                       for path in stage.rglob("SHA256SUMS"))
    discovered = {path.relative_to(ROOT).as_posix() for path in manifests}
    if not recorded.keys() <= discovered:
        raise RuntimeError("The historical archive inventory is incomplete")
    stage7b2 = {name for name in discovered if name.split("/")[1] == STAGE7B2}
    expected_stage7b2 = {f"{area}/{STAGE7B2}/SHA256SUMS" for area in AREAS}
    expected_stage7b2.add(f"tftp/{STAGE7B2}/pon-gpon-rx-1/SHA256SUMS")
    if stage7b2 != expected_stage7b2:
        raise RuntimeError("The Stage 7b-2 archive inventory differs")
    extra = sorted(discovered - recorded.keys() - stage7b2)
    report = AUDIT["check_manifests"]([path for path in manifests if path.relative_to(ROOT).as_posix() not in extra])
    report += "\nManifests present in addition to the sealed Stage 7b-2 snapshot:\n"
    for name in extra:
        manifest = ROOT / name
        report += f"{AUDIT['digest'](manifest)}  {name}\n"
        for entry in manifest.read_text(encoding="utf-8").splitlines():
            expected, member = AUDIT["ENTRY"].fullmatch(entry).groups()
            path = (manifest.parent / member).resolve()
            if not path.is_relative_to(manifest.parent):
                raise RuntimeError(f"Unexpected path in publication manifest: {name}: {member}")
            actual = AUDIT["digest"](path) if path.is_file() else "missing"
            report += f"  {actual}  {member} {'OK' if actual == expected else 'differs'}\n"

    folder = ROOT / "analysis" / HERE.name
    if phase == "after" and report != (folder / "inherited-before.txt").read_text(encoding="utf-8"):
        raise RuntimeError("Historical archives changed during Stage 8a")
    with (folder / f"inherited-{phase}.txt").open("x", encoding="utf-8", newline="\n") as archive:
        archive.write(report)
    print(report.split("\n\n", 1)[0].splitlines()[-1])
    print(f"{len(recorded)} previously recorded manifests, {len(stage7b2)} Stage 7b-2 manifests, {len(extra)} additional manifests")


def new_stage(seal):
    manifests = []
    for area in AREAS:
        directory = ROOT / area / HERE.name
        manifest = directory / "SHA256SUMS"
        rows = [f"{AUDIT['digest'](path)}  {path.relative_to(directory).as_posix()}\n"
                for path in sorted(directory.rglob("*")) if path.is_file() and path != manifest]
        content = "".join(rows).encode()
        if seal:
            with manifest.open("xb") as stream:
                stream.write(content)
        if manifest.read_bytes() != content:
            raise RuntimeError(f"Stage 8a inventory differs: {manifest}")
        manifests.append(manifest)
    print(AUDIT["check_manifests"](manifests), end="")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("before", "after", "seal", "verify"))
    phase = parser.parse_args().phase
    if phase in {"before", "after"}:
        inherited(phase)
    else:
        new_stage(phase == "seal")
