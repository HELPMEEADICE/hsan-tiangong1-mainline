"""Audit inherited archives and seal the Stage 6v analysis, source, and RAM images."""

import argparse
from pathlib import Path
import runpy
from types import SimpleNamespace
import sys

sys.dont_write_bytecode = True
STAGE = Path(__file__).resolve().parent
ROOT = STAGE.parents[1]
PREFLIGHT = ROOT / 'analysis' / STAGE.name / 'preflight'


def audit_inherited(audit):
    prior = runpy.run_path(str(ROOT / 'port/stage6u_he160/archive.py'))
    h_to_t = prior['inherited'](audit)
    stage_u = sorted(path for area in audit.AREAS
                     for path in (ROOT / area / 'stage6u_he160').rglob(audit.MANIFEST))
    u_report = audit.check_manifests(stage_u).encode('utf-8')
    return h_to_t + u_report


def stage_manifests(audit, seal):
    manifests = []
    for area in audit.AREAS:
        directory = ROOT / area / STAGE.name
        manifest = directory / audit.MANIFEST
        files = sorted(path for path in directory.rglob('*') if path.is_file() and path != manifest)
        contents = ''.join(f'{audit.digest(path)}  {path.relative_to(directory).as_posix()}\n'
                           for path in files).encode('utf-8')
        if seal:
            with manifest.open('xb') as output:
                output.write(contents)
        if manifest.read_bytes() != contents:
            raise RuntimeError(f'Archive differs from {manifest}')
        manifests.extend(sorted(directory.rglob(audit.MANIFEST)))
    return audit.check_manifests(manifests)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('before', 'after', 'seal', 'verify'))
    action = parser.parse_args().action
    audit = SimpleNamespace(**runpy.run_path(str(ROOT / 'port/stage6n_hw_offload/archive.py')))
    if action in ('seal', 'verify'):
        print(stage_manifests(audit, action == 'seal'), end='')
        return
    PREFLIGHT.mkdir(parents=True, exist_ok=True)
    snapshot = audit_inherited(audit)
    if action == 'after' and snapshot != (PREFLIGHT / 'inherited-manifests-before.txt').read_bytes():
        raise RuntimeError('A Stage 6h through 6u manifest changed during the work')
    with (PREFLIGHT / f'inherited-manifests-{action}.txt').open('xb') as output:
        output.write(snapshot)
    print('\n'.join(line for line in snapshot.decode().splitlines() if line.endswith('0 mismatches')))


if __name__ == '__main__':
    main()
