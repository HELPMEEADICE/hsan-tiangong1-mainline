"""Build an isolated Stage 6u Linux 6.18.65 HE160 RAM image."""

import argparse
from getpass import getpass
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import io
from pathlib import Path
import re
import sys
import tarfile
from tempfile import TemporaryDirectory
from types import SimpleNamespace


sys.dont_write_bytecode = True
STAGE = Path(__file__).resolve().parent
ROOT = STAGE.parents[1]
PREVIOUS = ROOT / 'port/stage6t_he160/build-radar-rx.py'
BASE_IMAGE = ROOT / 'tftp/stage6t_he160/he160-radar-rx-1'


def load_source(name, path):
    spec = spec_from_file_location(name, path)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def prepare_inputs(previous, directory):
    with TemporaryDirectory(prefix='stage6u-stage6t-') as temp:
        base_archive, base_hashes, base_files = previous.prepare_inputs(Path(temp))
        expected = (BASE_IMAGE / base_hashes.name).read_bytes()
        if base_hashes.read_bytes() != expected:
            raise RuntimeError('Reconstructed Stage 6t sources differ from the board image')

        archive, hashes, files = (directory / name for name in previous.INPUTS)
        driver = previous.DRIVER
        source = STAGE / 'kernel'
        changes = {path.relative_to(source).as_posix(): path.read_bytes()
                   for path in source.rglob('*') if path.is_file()}
        if changes.keys() != {driver}:
            raise RuntimeError(f'Unexpected Stage 6u overlay paths: {changes.keys()}')
        names = base_files.read_text(encoding='ascii').splitlines()
        with (tarfile.open(base_archive) as base, tarfile.open(archive, 'w') as output,
              hashes.open('w', encoding='ascii', newline='\n') as manifest):
            for name in names:
                original = base.extractfile(name).read()
                data = changes.get(name, original)
                if name == driver and data == original:
                    raise RuntimeError('Stage 6u driver matches the Stage 6t baseline')
                member = tarfile.TarInfo(name)
                member.mode = 0o644
                member.size = len(data)
                output.addfile(member, io.BytesIO(data))
                manifest.write(f'{sha256(data).hexdigest()}  {name}\n')
        files.write_bytes(base_files.read_bytes())
    return archive, hashes, files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--revision', default='he160-cac-open-1')
    parser.add_argument('--jobs', type=int, default=28)
    parser.add_argument('--prepare-only', action='store_true')
    parser.add_argument('--password-stdin', action='store_true')
    args = parser.parse_args()
    targets = ROOT / 'tftp' / STAGE.name
    if (args.jobs < 1 or not re.fullmatch(r'he160-cac-open-[1-9][0-9]*', args.revision)
            or (targets / args.revision).exists()):
        parser.error('use positive jobs and a fresh he160-cac-open revision')

    previous = load_source('stage6t', PREVIOUS)
    builder = load_source('stage6u_arm_build', previous.BUILDER)
    verify = builder.verify_manifest
    baseline = verify(BASE_IMAGE, 'SHA256SUMS')
    with TemporaryDirectory(prefix='stage6u-build-') as temp:
        builder.HERE = Path(temp)
        inputs = prepare_inputs(previous, builder.HERE)
        if args.prepare_only:
            print('Verified isolated Stage 6u overlay against the deployed Stage 6t inputs')
            return

        def verify_image(directory, manifest):
            hashes = verify(directory, manifest)
            for name, digest in hashes.items():
                if name not in (builder.KERNEL, previous.INPUTS[1]) and digest != baseline[name]:
                    raise RuntimeError(f'Build changed the sealed fixture {name}')
            if hashes[builder.KERNEL] == baseline[builder.KERNEL]:
                raise RuntimeError('Expected a newly built Stage 6u kernel')
            if (directory / previous.INPUTS[1]).read_bytes() != inputs[1].read_bytes():
                raise RuntimeError('Built image source manifest differs from prepared inputs')
            return hashes

        builder.TARGETS = targets
        builder.REMOTE_REVISIONS = f'build/{STAGE.name}/revisions'
        builder.kernel_inputs = lambda _: inputs
        builder.verify_manifest = verify_image
        shell_path = previous.BUILDER.with_suffix('.sh')
        shell = shell_path.read_text(encoding='utf-8')
        old_root = 'root="$PWD/build/stage6n_hw_offload"'
        if shell.count(old_root) != 1:
            raise RuntimeError('Cannot isolate the compiler workspace')
        shell = shell.replace(old_root, f'root="$PWD/build/{STAGE.name}"').replace(
            'Linux 6.18.65 HBMB Stage 6n', 'Linux 6.18.65 HBMB 6u HE160 CAC')
        (builder.HERE / shell_path.name).write_text(shell, encoding='utf-8', newline='\n')
        password = sys.stdin.readline().rstrip('\r\n') if args.password_stdin else getpass(
            'Build server SSH password: ')
        builder.build(SimpleNamespace(revision=args.revision, jobs=args.jobs, baseline=False), password)


if __name__ == '__main__':
    main()
