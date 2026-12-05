"""Verify historical archives and seal the three Stage 7a-3 directories."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
import re
import runpy


STAGE = Path(__file__).resolve().parent
ROOT = STAGE.parents[1]
OLD = re.compile(r"stage(?:6[h-v]|7a2?)_.+")
PUBLIC = ROOT / "public/hsan-tiangong1-mainline/port"
PREFLIGHT = ROOT / "analysis" / STAGE.name / "preflight"


def inherited(audit):
    parents = [ROOT / area for area in audit["AREAS"]] + [PUBLIC]
    manifests = sorted(path for parent in parents for stage in parent.iterdir()
                       if stage.is_dir() and OLD.fullmatch(stage.name)
                       for path in stage.rglob(audit["MANIFEST"]))
    report = audit["check_manifests"](manifests)
    reference = ROOT / "analysis/stage7a2_pon_bosa/preflight/inherited-manifests-after.txt"
    previous = set(reference.read_text(encoding="utf-8").splitlines())
    stage7a2_rows = {line for line in report.splitlines() if "/stage7a2_pon_bosa/" in line}
    if len(stage7a2_rows) != 4 or set(report.splitlines()[:-1]) - stage7a2_rows != previous:
        raise RuntimeError("Historical manifest paths or hashes differ from the sealed Stage 7a-2 record")
    return report.encode("utf-8")


def stage_manifests(audit, seal):
    directories = [ROOT / area / STAGE.name for area in audit["AREAS"]]
    name = audit["MANIFEST"]
    if seal and any((directory / name).exists() for directory in directories):
        raise FileExistsError("A Stage 7a-3 root manifest is already sealed")

    manifests = []
    for directory in directories:
        manifest = directory / name
        files = sorted(path for path in directory.rglob("*") if path.is_file() and path != manifest)
        rows = "".join(f"{audit['digest'](path)}  {path.relative_to(directory).as_posix()}\n"
                       for path in files).encode("utf-8")
        if seal:
            with manifest.open("xb") as output:
                output.write(rows)
        if rows != manifest.read_bytes():
            raise RuntimeError(f"Stage 7a-3 archive contents differ from {manifest}")
        manifests.extend(sorted(directory.rglob(name)))
    return audit["check_manifests"](manifests)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("before", "after", "seal", "verify"))
    args = parser.parse_args()
    audit = runpy.run_path(str(ROOT / "port/stage6n_hw_offload/archive.py"))
    if args.action in ("seal", "verify"):
        print(stage_manifests(audit, args.action == "seal"), end="")
        return

    PREFLIGHT.mkdir(parents=True, exist_ok=True)
    snapshot = inherited(audit)
    if args.action == "after" and snapshot != (PREFLIGHT / "inherited-manifests-before.txt").read_bytes():
        raise RuntimeError("A historical manifest changed during Stage 7a-3")
    with (PREFLIGHT / f"inherited-manifests-{args.action}.txt").open("xb") as output:
        output.write(snapshot)
    print(snapshot.decode().splitlines()[-1])
    print(f"Inherited manifest snapshot SHA-256: {sha256(snapshot).hexdigest()}")


if __name__ == "__main__":
    main()
