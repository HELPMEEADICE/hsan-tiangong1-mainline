"""Verify the sealed Stage 6h–6q files and compare audit snapshots."""

import argparse
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import sys


sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[3]
PREVIOUS = 'stage6q_he160'
STAGE = 'stage6r_he160'
OUT = ROOT / 'analysis' / STAGE


spec = spec_from_file_location('archive_stage6q', ROOT / 'port' / PREVIOUS / 'archive.py')
previous = module_from_spec(spec)
spec.loader.exec_module(previous)


def inherited():
    earlier = previous.inherited()
    closeout = ROOT / 'analysis' / PREVIOUS / 'inherited-manifests-after.txt'
    if earlier.encode('utf-8') != closeout.read_bytes():
        raise RuntimeError('Stage 6h–6p differ from the Stage 6q closeout')

    top_level = sorted(ROOT / area / PREVIOUS / previous.MANIFEST for area in previous.AREAS)
    candidate = ROOT / 'tftp' / PREVIOUS / 'dfs-guard-1' / previous.MANIFEST
    return (
        earlier
        + '\n[Stage 6q top-level]\n'
        + previous.audit.check_manifests(top_level)
        + '\n[Stage 6q nested candidate]\n'
        + previous.audit.check_manifests([candidate])
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('before', 'after'))
    action = parser.parse_args().action
    result = inherited()
    result_bytes = result.encode('utf-8')
    OUT.mkdir(parents=True, exist_ok=True)
    if action == 'after' and result_bytes != (OUT / 'inherited-manifests-before.txt').read_bytes():
        raise RuntimeError('The inherited manifest snapshots differ')
    with (OUT / f'inherited-manifests-{action}.txt').open('xb') as report:
        report.write(result_bytes)
    for line in result.splitlines():
        if 'mismatches' in line:
            print(line)


if __name__ == '__main__':
    main()
