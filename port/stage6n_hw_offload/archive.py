"""Verify inherited Stage 6 hashes and seal the three Stage 6n archives."""

import argparse
from hashlib import file_digest
from pathlib import Path
import re


ROOT = Path(__file__).resolve().parents[2]
AREAS = ("analysis", "port", "tftp")
STAGE = "stage6n_hw_offload"
MANIFEST = "SHA256SUMS"
ENTRY = re.compile(r"([0-9a-f]{64}) [ *](.+)")


def digest(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def check_manifests(manifests):
    hashes = {}
    rows = []
    total = 0
    for manifest in manifests:
        directory = manifest.parent.resolve()
        entries = manifest.read_text(encoding="utf-8").splitlines()
        seen = set()
        for line in entries:
            match = ENTRY.fullmatch(line)
            if not match:
                raise ValueError(f"Malformed SHA-256 entry in {manifest}: {line!r}")
            expected, name = match.groups()
            path = (directory / name).resolve()
            if not path.is_relative_to(directory) or path in seen:
                raise ValueError(f"Unexpected path in {manifest}: {name!r}")
            seen.add(path)
            if path not in hashes:
                hashes[path] = digest(path)
            if hashes[path] != expected:
                raise RuntimeError(f"SHA-256 differs: {path}")
        total += len(entries)
        rows.append(f"{digest(manifest)}  {manifest.relative_to(ROOT).as_posix()}  ({len(entries)} entries)")
    rows.append(f"{len(rows)} manifests, {total} listed entries, {len(hashes)} unique hashed files, 0 mismatches")
    return "\n".join(rows) + "\n"


def inherited():
    manifests = sorted(manifest for area in AREAS for stage in "hijklm"
                       for manifest in (ROOT / area / f"stage6{stage}_hw_offload").rglob(MANIFEST))
    previous = ROOT / "analysis/stage6m_hw_offload/inherited-manifests-after.txt"
    result = check_manifests(manifests)
    if not set(previous.read_text(encoding="utf-8").splitlines()[:-1]) <= set(result.splitlines()):
        raise RuntimeError("A manifest recorded at the end of Stage 6m changed or is missing")
    return result


def seal():
    manifests = []
    for area in AREAS:
        directory = ROOT / area / STAGE
        manifest = directory / MANIFEST
        files = sorted(path for path in directory.rglob("*") if path.is_file() and path != manifest)
        rows = [f"{digest(path)}  {path.relative_to(directory).as_posix()}\n" for path in files]
        manifest.write_text("".join(rows), encoding="ascii", newline="\n")
        manifests.extend(sorted(directory.rglob(MANIFEST)))
    return check_manifests(manifests)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("before", "after", "seal"))
    args = parser.parse_args()
    if args.action == "seal":
        print(seal(), end="")
        return
    report = ROOT / "analysis" / STAGE / f"inherited-manifests-{args.action}.txt"
    result = inherited()
    if args.action == "after" and result != report.with_name("inherited-manifests-before.txt").read_text(encoding="utf-8"):
        raise RuntimeError("The inherited manifest snapshots differ")
    with report.open("x", encoding="utf-8", newline="\n") as stream:
        stream.write(result)
    print(result.splitlines()[-1])


if __name__ == "__main__":
    main()
