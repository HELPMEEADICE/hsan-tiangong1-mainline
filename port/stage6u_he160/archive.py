"""Verify Stage 6h–6t archives and seal the three Stage 6u directories."""

import argparse
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import sys


sys.dont_write_bytecode = True
STAGE = Path(__file__).resolve().parent
ROOT = STAGE.parents[1]
AUDIT = ROOT / 'port/stage6n_hw_offload/archive.py'
PREFLIGHT = ROOT / 'analysis' / STAGE.name / 'preflight'


def inherited(audit):
    manifests = sorted(
        path for area in audit.AREAS
        for stage in (ROOT / area).glob('stage6[h-t]_*')
        for path in stage.rglob(audit.MANIFEST)
    )
    report = audit.check_manifests(manifests)
    prior = ROOT / 'analysis/stage6t_he160/preflight/inherited-manifests-after.txt'
    previous_rows = {line for line in prior.read_text(encoding='utf-8').splitlines()
                     if line.endswith(' entries)')}
    if not previous_rows or previous_rows - set(report.splitlines()):
        raise RuntimeError('A manifest recorded at Stage 6t is missing or changed')
    return report.encode('utf-8')


def stage_manifests(audit, create):
    manifests = []
    for area in audit.AREAS:
        directory = ROOT / area / STAGE.name
        manifest = directory / audit.MANIFEST
        files = sorted(path for path in directory.rglob('*') if path.is_file() and path != manifest)
        contents = ''.join(f'{audit.digest(path)}  {path.relative_to(directory).as_posix()}\n'
                           for path in files).encode('utf-8')
        if create:
            with manifest.open('xb') as output:
                output.write(contents)
        if manifest.read_bytes() != contents:
            raise RuntimeError(f'Archive differs from {manifest}')
        manifests.extend(sorted(directory.rglob(audit.MANIFEST)))
    print(audit.check_manifests(manifests), end='')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('before', 'after', 'seal', 'verify'))
    action = parser.parse_args().action
    spec = spec_from_file_location('stage6u_archive_audit', AUDIT)
    audit = module_from_spec(spec)
    spec.loader.exec_module(audit)
    if action in ('seal', 'verify'):
        stage_manifests(audit, action == 'seal')
        return

    snapshot = inherited(audit)
    if action == 'after' and (PREFLIGHT / 'inherited-manifests-before.txt').read_bytes() != snapshot:
        raise RuntimeError('Stage 6h–6t preflight and closeout differ')
    with (PREFLIGHT / f'inherited-manifests-{action}.txt').open('xb') as output:
        output.write(snapshot)
    print(snapshot.decode('utf-8').splitlines()[-1])


if __name__ == '__main__':
    main()
