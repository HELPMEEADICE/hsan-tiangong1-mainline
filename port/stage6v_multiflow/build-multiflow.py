"""Build a Stage 6v RAM image from the exact sealed Stage 6u kernel overlay."""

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
BASE = ROOT / 'tftp/stage6u_he160/he160-cac-open-4'
CHANGES = {
    'drivers/net/ethernet/hisilicon/hsan-pie.c',
    'drivers/net/wireless/hisilicon/hsan-wifi/woe-owner.c',
    'include/linux/hsan-woe-static.h',
    'include/linux/hsan-woe.h',
}


def load(name, path):
    spec = spec_from_file_location(name, path)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def prepare_inputs(previous, stage6t, out):
    names = stage6t.INPUTS
    with TemporaryDirectory(prefix='stage6v-open4-') as temp:
        archive, hashes, files = previous.prepare_inputs(stage6t, Path(temp))
        if hashes.read_bytes() != (BASE / hashes.name).read_bytes():
            raise RuntimeError('Reconstructed kernel sources differ from he160-cac-open-4')

        changes = {path.relative_to(STAGE / 'kernel').as_posix(): path.read_bytes()
                   for path in (STAGE / 'kernel').rglob('*') if path.is_file()}
        if changes.keys() != CHANGES:
            raise RuntimeError(f'Unexpected Stage 6v source paths: {changes.keys()}')
        result, result_hashes, result_files = (out / name for name in names)
        file_list = files.read_text(encoding='ascii').splitlines()
        with (tarfile.open(archive) as source, tarfile.open(result, 'w') as target,
              result_hashes.open('w', encoding='ascii', newline='\n') as manifest):
            for name in file_list:
                original = source.extractfile(name).read()
                data = changes.get(name, original)
                if name in changes and data == original:
                    raise RuntimeError(f'Expected a Stage 6v source delta for {name}')
                member = tarfile.TarInfo(name)
                member.mode = 0o644
                member.size = len(data)
                target.addfile(member, io.BytesIO(data))
                manifest.write(f'{sha256(data).hexdigest()}  {name}\n')
        result_files.write_bytes(files.read_bytes())
    return result, result_hashes, result_files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--revision', required=True)
    parser.add_argument('--jobs', type=int, default=28)
    parser.add_argument('--prepare-only', action='store_true')
    parser.add_argument('--password-stdin', action='store_true')
    args = parser.parse_args()
    targets = ROOT / 'tftp' / STAGE.name
    if (args.jobs < 1 or not re.fullmatch(r'multiflow-woe-[1-9][0-9]*', args.revision)
            or (targets / args.revision).exists()):
        parser.error('use positive jobs and a fresh multiflow-woe revision')
    previous = load('stage6u', ROOT / 'port/stage6u_he160/build-cac.py')
    stage6t = load('stage6t', previous.PREVIOUS)
    builder = load('stage6v_arm_build', stage6t.BUILDER)
    verify = builder.verify_manifest
    baseline = verify(BASE, 'SHA256SUMS')

    with TemporaryDirectory(prefix='stage6v-build-') as temp:
        builder.HERE = Path(temp)
        inputs = prepare_inputs(previous, stage6t, builder.HERE)
        if args.prepare_only:
            print('Verified the Stage 6v source deltas against the sealed open-4 overlay')
            return

        def verify_image(directory, manifest):
            hashes = verify(directory, manifest)
            for name, digest in hashes.items():
                if name not in (builder.KERNEL, inputs[1].name) and digest != baseline[name]:
                    raise RuntimeError(f'Build changed the sealed fixture {name}')
            if hashes[builder.KERNEL] == baseline[builder.KERNEL]:
                raise RuntimeError('Expected a newly built Stage 6v kernel')
            if (directory / inputs[1].name).read_bytes() != inputs[1].read_bytes():
                raise RuntimeError('Built image source manifest differs from prepared inputs')
            return hashes

        builder.TARGETS = targets
        builder.REMOTE_REVISIONS = f'build/{STAGE.name}/revisions'
        builder.kernel_inputs = lambda _: inputs
        builder.verify_manifest = verify_image
        shell_path = stage6t.BUILDER.with_suffix('.sh')
        old_root = 'root="$PWD/build/stage6n_hw_offload"'
        shell = shell_path.read_text(encoding='utf-8')
        if shell.count(old_root) != 1:
            raise RuntimeError('Cannot isolate the remote build workspace')
        shell = shell.replace(old_root, f'root="$PWD/build/{STAGE.name}"').replace(
            'Linux 6.18.65 HBMB Stage 6n', 'Linux 6.18.65 HBMB 6v MultiFlow')
        (builder.HERE / shell_path.name).write_text(shell, encoding='utf-8', newline='\n')
        password = (sys.stdin.readline().rstrip('\r\n') if args.password_stdin
                    else getpass('Build server SSH password: '))
        builder.build(SimpleNamespace(revision=args.revision, jobs=args.jobs, baseline=False), password)


if __name__ == '__main__':
    main()
