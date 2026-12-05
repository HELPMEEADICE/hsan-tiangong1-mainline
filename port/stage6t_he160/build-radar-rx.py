"""Build the Stage 6t HCC radar RX candidate from the sealed kernel overlay."""

import argparse
from getpass import getpass
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import io
from pathlib import Path
import re
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
from types import SimpleNamespace


sys.dont_write_bytecode = True
STAGE = Path(__file__).resolve().parent
ROOT = STAGE.parents[1]
BUILDER = ROOT / 'port/stage6n_hw_offload/bringup/build-stage6n.py'
BASELINE = ROOT / 'port/stage6q_he160/reference/dfs-guard-1'
BASE_IMAGE = ROOT / 'tftp/stage6s_he160/dfs-guard-1'
DRIVER = 'drivers/net/wireless/hisilicon/hsan-wifi/boot.c'
INPUTS = 'kernel-inputs.tar', 'kernel-inputs.sha256', 'overlay.files'


def prepare_inputs(out):
    archive, hashes, files = (out / name for name in INPUTS)
    with TemporaryDirectory(prefix='stage6t-patch-') as temp:
        tree = Path(temp)
        names = (BASELINE / files.name).read_text(encoding='ascii').splitlines()
        baseline_hashes = dict(
            (name, digest) for digest, name in
            (line.split('  ', 1) for line in
             (BASELINE / hashes.name).read_text(encoding='ascii').splitlines())
        )
        if names != list(baseline_hashes) or DRIVER not in baseline_hashes:
            raise RuntimeError('Inconsistent sealed overlay file list')
        if any(not re.fullmatch(r'[a-zA-Z0-9_./-]+', name) or name.startswith('/')
               or '..' in Path(name).parts or Path(name).name == 'hsan-fmc.c' for name in names):
            raise RuntimeError('Unexpected sealed overlay path')
        with tarfile.open(BASELINE / archive.name) as sealed:
            if sealed.getnames() != names or any(not member.isfile() for member in sealed):
                raise RuntimeError('Inconsistent sealed overlay archive')
            for name in names:
                data = sealed.extractfile(name).read()
                if sha256(data).hexdigest() != baseline_hashes[name]:
                    raise RuntimeError(f'Sealed input digest mismatch for {name}')
                path = tree / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)

        subprocess.run(['git', 'apply', str(STAGE / 'kernel-patches/hcc-radar-rx.patch')],
                       cwd=tree, check=True)
        with tarfile.open(archive, 'w') as package, hashes.open('w', encoding='ascii', newline='\n') as manifest:
            for name in names:
                data = (tree / name).read_bytes()
                digest = sha256(data).hexdigest()
                if (digest != baseline_hashes[name]) != (name == DRIVER):
                    raise RuntimeError(f'Unexpected source delta for {name}')
                member = tarfile.TarInfo(name)
                member.mode = 0o644
                member.size = len(data)
                package.addfile(member, io.BytesIO(data))
                manifest.write(f'{digest}  {name}\n')
        files.write_bytes((BASELINE / files.name).read_bytes())
    return archive, hashes, files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--revision', default='he160-radar-rx-1')
    parser.add_argument('--jobs', type=int, default=24)
    parser.add_argument('--prepare-only', action='store_true')
    parser.add_argument('--password-stdin', action='store_true')
    args = parser.parse_args()
    targets = ROOT / 'tftp' / STAGE.name
    if (args.jobs < 1 or not re.fullmatch(r'he160-radar-rx-[1-9][0-9]*', args.revision)
            or (targets / args.revision).exists()):
        parser.error('use positive jobs and a fresh he160-radar-rx revision')

    spec = spec_from_file_location('stage6t_arm_build', BUILDER)
    builder = module_from_spec(spec)
    spec.loader.exec_module(builder)
    verify = builder.verify_manifest
    baseline = verify(BASE_IMAGE, 'SHA256SUMS')
    with TemporaryDirectory(prefix='stage6t-build-') as temp:
        builder.HERE = Path(temp)
        inputs = prepare_inputs(builder.HERE)
        if args.prepare_only:
            print('Verified isolated Stage 6t source delta')
            return

        def verify_image(directory, manifest):
            hashes = verify(directory, manifest)
            for name, digest in hashes.items():
                if name not in (builder.KERNEL, INPUTS[1]) and digest != baseline[name]:
                    raise RuntimeError(f'Build changed the sealed fixture {name}')
            if hashes[builder.KERNEL] == baseline[builder.KERNEL]:
                raise RuntimeError('Expected a newly built kernel, got the sealed kernel')
            if (directory / INPUTS[1]).read_bytes() != inputs[1].read_bytes():
                raise RuntimeError('Built image source manifest differs from prepared inputs')
            return hashes

        builder.TARGETS = targets
        builder.REMOTE_REVISIONS = f'build/{STAGE.name}/revisions'
        builder.kernel_inputs = lambda _: inputs
        builder.verify_manifest = verify_image
        shell = BUILDER.with_suffix('.sh').read_text(encoding='utf-8')
        old_root = 'root="$PWD/build/stage6n_hw_offload"'
        if shell.count(old_root) != 1:
            raise RuntimeError('Cannot isolate the compiler workspace')
        shell = shell.replace(old_root, f'root="$PWD/build/{STAGE.name}"').replace(
            'Linux 6.18.65 HBMB Stage 6n', 'Linux 6.18.65 HBMB 6t radar RX')
        (builder.HERE / BUILDER.with_suffix('.sh').name).write_text(shell, encoding='utf-8', newline='\n')
        password = sys.stdin.readline().rstrip('\r\n') if args.password_stdin else getpass('Build server SSH password: ')
        builder.build(SimpleNamespace(revision=args.revision, jobs=args.jobs, baseline=False), password)


if __name__ == '__main__':
    main()
