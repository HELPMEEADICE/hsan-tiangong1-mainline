"""Seal or recheck the Stage 7a-2 analysis, source and RAM-image archives."""

from argparse import ArgumentParser
from pathlib import Path
import runpy


STAGE = Path(__file__).resolve().parent
ROOT = STAGE.parents[1]


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('seal', 'verify'))
    args = parser.parse_args()
    audit = runpy.run_path(str(ROOT / 'port/stage6n_hw_offload/archive.py'))
    directories = [ROOT / area / STAGE.name for area in audit['AREAS']]
    name = audit['MANIFEST']
    if args.action == 'seal' and any((directory / name).exists() for directory in directories):
        raise FileExistsError('A Stage 7a-2 root manifest is already sealed')

    manifests = []
    for directory in directories:
        manifest = directory / name
        files = sorted(path for path in directory.rglob('*') if path.is_file() and path != manifest)
        rows = ''.join(f"{audit['digest'](path)}  {path.relative_to(directory).as_posix()}\n"
                       for path in files).encode('utf-8')
        if args.action == 'seal':
            with manifest.open('xb') as output:
                output.write(rows)
        if rows != manifest.read_bytes():
            raise RuntimeError(f'Stage 7a-2 archive contents differ from {manifest}')
        manifests.extend(sorted(directory.rglob(name)))
    print(audit['check_manifests'](manifests), end='')


if __name__ == '__main__':
    main()
