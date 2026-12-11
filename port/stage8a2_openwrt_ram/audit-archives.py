"""Verify the sealed history and inventory the Stage 8a-2 archives."""

from argparse import ArgumentParser
from pathlib import Path
from runpy import run_path
from tempfile import NamedTemporaryFile, TemporaryDirectory
from types import SimpleNamespace


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
PREVIOUS = "stage8a_openwrt_ram"
AREAS = ("analysis", "port", "tftp")
REPORTS = ROOT / "analysis" / HERE.name
BASELINE = run_path(str(ROOT / "port" / PREVIOUS / "audit-archives.py"))
AUDIT = BASELINE["AUDIT"]
BASELINE_HASHES = (
    "a1a5bc6a1c21a139e2a52d5185f3a126fb97bbf33599497a8aaa785e3a87cdf6",
    "1a22cfa7a501da2c5393fa370a9f3197ff5f47faefa00f430f8e66c9844e89d7",
    "160d111af8ec4ad644539c727e7bd0cff7e19c45c6600c4b0192623de22c4639",
)


def inherited(phase):
    # The sealed checker recomputes all 200 historical manifests and records the
    # known publication gaps. Redirect its report into the new archive only.
    historical = BASELINE["inherited"]
    actual = REPORTS / f"inherited-{phase}.txt"
    if phase == "final":
        with TemporaryDirectory(dir=REPORTS, prefix="archive-audit-") as tmp:
            scratch = Path(tmp)
            (scratch / "inherited-before.txt").write_bytes((REPORTS / "inherited-before.txt").read_bytes())
            historical.__globals__["HERE"] = SimpleNamespace(name=scratch.relative_to(ROOT / "analysis"))
            historical("after")
            with actual.open("xb") as stream:
                stream.write((scratch / "inherited-after.txt").read_bytes())
    else:
        historical.__globals__["HERE"] = HERE
        historical(phase)
    expected = ROOT / "analysis" / PREVIOUS / "inherited-after.txt"
    if actual.read_bytes() != expected.read_bytes():
        raise RuntimeError("Stage 6h–7b-2 history differs from the Stage 8a seal")

    manifests = [ROOT / area / PREVIOUS / "SHA256SUMS" for area in AREAS]
    for path, expected in zip(manifests, BASELINE_HASHES, strict=True):
        if AUDIT["digest"](path) != expected:
            raise RuntimeError(f"Stage 8a manifest differs: {path}")
    report = AUDIT["check_manifests"](manifests)
    if "3 manifests, 218 listed entries" not in report:
        raise RuntimeError("Stage 8a inventory does not contain 218 entries")
    with (REPORTS / f"stage8a-{phase}.txt").open("x", encoding="ascii", newline="\n") as stream:
        stream.write(report)
    print(report, end="")


def current(seal, refresh):
    manifests = []
    for area in AREAS:
        directory = ROOT / area / HERE.name
        manifest = directory / "SHA256SUMS"
        files = sorted(path for path in directory.rglob("*") if path.is_file() and path != manifest)
        content = "".join(f"{AUDIT['digest'](path)}  {path.relative_to(directory).as_posix()}\n"
                          for path in files).encode()
        if refresh:
            with NamedTemporaryFile(dir=directory, delete=False) as stream:
                temporary = Path(stream.name)
                stream.write(content)
            temporary.replace(manifest)
        elif seal:
            with manifest.open("xb") as stream:
                stream.write(content)
        if manifest.read_bytes() != content:
            raise RuntimeError(f"Stage 8a-2 inventory differs: {manifest}")
        manifests.extend(sorted(directory.rglob("SHA256SUMS")))
    print(AUDIT["check_manifests"](manifests), end="")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("before", "after", "final", "seal", "refresh", "verify"))
    phase = parser.parse_args().phase
    if phase in ("before", "after", "final"):
        inherited(phase)
    else:
        current(phase == "seal", phase == "refresh")
