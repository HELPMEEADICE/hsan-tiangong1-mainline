"""Verify Stage 6h–8a-2 seals and inventory the Stage 8a-3 archives."""

from argparse import ArgumentParser
from pathlib import Path
from runpy import run_path
from types import SimpleNamespace


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
AREAS = ("analysis", "port", "tftp")
PREVIOUS = "stage8a2_openwrt_ram"
REPORTS = ROOT / "analysis" / HERE.name
SEALED = run_path(str(ROOT / "port" / PREVIOUS / "audit-archives.py"))
AUDIT = SEALED["AUDIT"]
BASELINE_HASHES = (
    "b96aba4baf645cae0c701e1ab66d9afd6ed4d621bb0148091fea5fa804731c06",
    "dab37feca2990bcf9c8e1033a1cf77c45ceee6f70916a45c0dbb5bede303d497",
    "5b656f46ffbe42fca41a265d1fbf176863237750a047bd386abfcd3682c42f36",
)


def inherited(phase):
    REPORTS.mkdir(parents=True, exist_ok=True)
    checker = SEALED["inherited"]
    checker.__globals__.update(HERE=HERE, REPORTS=REPORTS)
    checker(phase)

    manifests = [ROOT / area / PREVIOUS / "SHA256SUMS" for area in AREAS]
    for path, expected in zip(manifests, BASELINE_HASHES, strict=True):
        if AUDIT["digest"](path) != expected:
            raise RuntimeError(f"Stage 8a-2 manifest changed: {path}")
    nested = sorted(path for path in manifests[2].parent.rglob("SHA256SUMS") if path != manifests[2])
    expected_nested = {
        "openwrt-hsan-tiangong1-initramfs-6/SHA256SUMS",
        "pon-soft-disable-recovery/SHA256SUMS",
    }
    if {path.relative_to(manifests[2].parent).as_posix() for path in nested} != expected_nested:
        raise RuntimeError("Stage 8a-2 image manifest inventory changed")
    report = AUDIT["check_manifests"](manifests + nested)
    if phase == "final" and report != (REPORTS / "stage8a2-before.txt").read_text(encoding="utf-8"):
        raise RuntimeError("Stage 8a-2 archive contents changed")
    with (REPORTS / f"stage8a2-{phase}.txt").open("x", encoding="utf-8", newline="\n") as stream:
        stream.write(report)
    print(report.splitlines()[-1])


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("before", "final", "seal", "refresh", "verify"))
    action = parser.parse_args().action
    if action in ("before", "final"):
        inherited(action)
    else:
        inventory = SEALED["current"]
        inventory.__globals__["HERE"] = SimpleNamespace(name=HERE.name)
        inventory(action == "seal", action == "refresh")
