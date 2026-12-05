"""Cross-build the fail-closed DFS guard from sealed Stage 6p inputs."""

import argparse
from getpass import getpass
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace


sys.dont_write_bytecode = True
STAGE = Path(__file__).resolve().parent
ROOT = STAGE.parents[1]
TARGETS = ROOT / 'tftp' / STAGE.name
VARIANT = 'dfs-guard'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--jobs', type=int, default=16)
    parser.add_argument('--prepare-only', action='store_true')
    parser.add_argument('--password-stdin', action='store_true')
    args = parser.parse_args()
    revision = f'{VARIANT}-1'
    if args.jobs < 1 or (not args.prepare_only and (TARGETS / revision).exists()):
        parser.error('use positive jobs and a fresh Stage 6q image directory')

    script = ROOT / 'port/stage6p_wifi_perf/bringup/build-stage6p.py'
    spec = spec_from_file_location('stage6q_inherited_candidate', script)
    previous = module_from_spec(spec)
    spec.loader.exec_module(previous)
    previous.STAGE = STAGE
    builder = previous.load('stage6q_arm_build', previous.BUILD6N)
    verify_manifest = builder.verify_manifest
    baseline = verify_manifest(ROOT / 'tftp/stage6p_wifi_perf/rx-ba-order-1', 'SHA256SUMS')
    reference = previous.prepare_inputs(previous.load('stage6q_sealed_inputs', previous.BUILD6O), VARIANT)
    if args.prepare_only:
        return

    def verify_image(directory, manifest):
        hashes = verify_manifest(directory, manifest)
        for name, digest in hashes.items():
            if name not in (builder.KERNEL, previous.INPUTS[1]) and digest != baseline[name]:
                raise RuntimeError(f'Stage 6q changed the sealed fixture {name}')
        if (directory / previous.INPUTS[1]).read_bytes() != (reference / previous.INPUTS[1]).read_bytes():
            raise RuntimeError('Kernel input manifest differs from the prepared source')
        return hashes

    builder.TARGETS = TARGETS
    builder.REMOTE_REVISIONS = f'build/{STAGE.name}/revisions'
    builder.kernel_inputs = lambda _: tuple(reference / name for name in previous.INPUTS)
    builder.verify_manifest = verify_image
    shell = previous.BUILD6N.with_suffix('.sh').read_text(encoding='utf-8')
    old_root = 'root="$PWD/build/stage6n_hw_offload"'
    if shell.count(old_root) != 1:
        raise RuntimeError('Could not isolate the Stage 6q build workspace')
    shell = shell.replace(old_root, f'root="$PWD/build/{STAGE.name}"').replace(
        'Linux 6.18.65 HBMB Stage 6n', 'Linux 6.18.65 HBMB Stage 6q DFS guard')
    password = sys.stdin.readline().rstrip('\r\n') if args.password_stdin else getpass('Build server SSH password: ')
    with TemporaryDirectory(prefix='stage6q-build-') as directory:
        builder.HERE = Path(directory)
        upload = builder.HERE / previous.BUILD6N.with_suffix('.sh').name
        upload.write_text(shell, encoding='utf-8', newline='\n')
        builder.build(SimpleNamespace(revision=revision, jobs=args.jobs, baseline=False), password)


if __name__ == '__main__':
    main()
