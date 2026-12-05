"""Seal or verify the three Stage 6r SHA-256 manifests."""

import argparse
from itertools import zip_longest
import sys


sys.dont_write_bytecode = True
from inherited import ROOT, STAGE, previous


def manifest_contents(manifest):
    directory = manifest.parent
    files = sorted(
        (path.relative_to(directory).as_posix(), path)
        for path in directory.rglob('*')
        if path.is_file() and path != manifest
    )
    rows = []
    for name, path in files:
        if '\n' in name or '\r' in name:
            raise ValueError(f'Manifest path contains a line break: {name!r}')
        rows.append(f'{previous.audit.digest(path)}  {name}\n')
    return ''.join(rows).encode('utf-8')


def check_manifest(manifest, expected):
    actual = manifest.read_bytes()
    if actual == expected:
        return
    for line, (recorded, current) in enumerate(
        zip_longest(actual.splitlines(keepends=True), expected.splitlines(keepends=True)),
        1,
    ):
        if recorded != current:
            raise ValueError(f'{manifest}:{line}: recorded {recorded!r}, current {current!r}')


def process(root, action):
    manifests = [root / area / STAGE / previous.MANIFEST for area in previous.AREAS]
    for manifest in manifests:
        if not manifest.parent.is_dir():
            raise FileNotFoundError(f'Stage directory missing: {manifest.parent}')
        if action == 'seal' and (manifest.exists() or manifest.is_symlink()):
            raise FileExistsError(f'Manifest already exists: {manifest}')

    contents = {manifest: manifest_contents(manifest) for manifest in manifests}
    created = []
    try:
        for manifest, expected in contents.items():
            if action == 'seal':
                with manifest.open('xb') as output:
                    created.append(manifest)
                    output.write(expected)
            check_manifest(manifest, expected)
    except BaseException:
        for manifest in created:
            manifest.unlink(missing_ok=True)
        raise

    for manifest, expected in contents.items():
        entries = expected.count(b'\n')
        print(f'{manifest.relative_to(root).as_posix()}: {entries} entries verified')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('seal', 'verify'))
    action = parser.parse_args().action
    try:
        process(ROOT, action)
    except (OSError, ValueError) as error:
        parser.exit(1, f'{error}\n')


if __name__ == '__main__':
    main()
