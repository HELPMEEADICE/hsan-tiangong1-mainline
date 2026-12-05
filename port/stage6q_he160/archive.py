"""Audit sealed Stage 6h–6p inputs and seal the Stage 6q evidence."""

import argparse
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import sys


sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
STAGE = 'stage6q_he160'
PREVIOUS = 'stage6p_wifi_perf'
AREAS = ('analysis', 'port', 'tftp')
OUT = ROOT / 'analysis' / STAGE
MANIFEST = 'SHA256SUMS'

spec = spec_from_file_location('archive_stage6p', ROOT / 'port' / PREVIOUS / 'archive.py')
previous = module_from_spec(spec)
spec.loader.exec_module(previous)
audit = previous.previous.audit


def inherited():
    earlier = previous.inherited()
    closeout = ROOT / 'analysis' / PREVIOUS / 'inherited-manifests-after.txt'
    if earlier != closeout.read_text(encoding='utf-8'):
        raise RuntimeError('Stage 6h–6o differ from the Stage 6p closeout')
    manifests = sorted(path for area in AREAS for path in
                       (ROOT / area / PREVIOUS).rglob(MANIFEST))
    return earlier + '\n[Stage 6p]\n' + audit.check_manifests(manifests)


def seal():
    manifests = []
    for area in AREAS:
        directory = ROOT / area / STAGE
        manifest = directory / MANIFEST
        files = sorted(p for p in directory.rglob('*') if p.is_file() and p != manifest)
        with manifest.open('x', encoding='ascii', newline='\n') as output:
            for path in files:
                output.write(f'{audit.digest(path)}  {path.relative_to(directory).as_posix()}\n')
        manifests.append(manifest)
    return audit.check_manifests(manifests)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('before', 'after', 'seal', 'verify'))
    action = parser.parse_args().action
    if action == 'seal':
        print(seal(), end='')
    elif action == 'verify':
        print(audit.check_manifests([ROOT / a / STAGE / MANIFEST for a in AREAS]), end='')
    else:
        result = inherited()
        if action == 'after':
            before = OUT / 'inherited-manifests-before.txt'
            if result != before.read_text(encoding='utf-8'):
                raise RuntimeError('The inherited manifest snapshots differ')
        with (OUT / f'inherited-manifests-{action}.txt').open('x', encoding='utf-8', newline='\n') as output:
            output.write(result)
        for line in result.splitlines():
            if 'mismatches' in line:
                print(line)


if __name__ == '__main__':
    main()
