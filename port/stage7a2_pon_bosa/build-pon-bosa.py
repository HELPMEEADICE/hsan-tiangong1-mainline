"""Build the Stage 7a-2 regression kernel from the sealed Stage 6v overlay."""

import argparse
from difflib import unified_diff
from getpass import getpass
from hashlib import sha256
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
BASE = ROOT / 'tftp/stage6v_multiflow/multiflow-woe-6'
SEED = 'build/stage6m_hw_offload/source'
PATCH = STAGE / 'kernel-patches/pon-bosa-ro.patch'
DTS = 'arch/arm/boot/dts/hisilicon/hsan-tiangong1-hbmb-stage6m.dts'
CRG = 'drivers/clk/hisilicon/clk-hsan.c'
CLOCK = 'include/dt-bindings/clock/hisilicon,hsan-crg.h'
RESET = 'include/dt-bindings/reset/hisilicon,hsan-crg.h'
KCONFIG = 'drivers/hwmon/Kconfig'
MAKEFILE = 'drivers/hwmon/Makefile'


def insert_once(source, anchor, replacement):
    if source.count(anchor) != 1:
        raise RuntimeError(f'Build input anchor differs: {anchor!r}')
    return source.replace(anchor, replacement, 1)


def prepare_inputs(stage6v, stage6u, stage6t, out, sftp, remote_root, record_patch):
    with TemporaryDirectory(prefix='stage7a2-sealed-') as temp:
        archive, hashes, _ = stage6v.prepare_inputs(stage6u, stage6t, Path(temp))
        if hashes.read_bytes() != (BASE / hashes.name).read_bytes():
            raise RuntimeError('Reconstructed inputs differ from sealed multiflow-woe-6')
        with tarfile.open(archive) as sealed:
            sources = {member.name: sealed.extractfile(member).read()
                       for member in sealed.getmembers()}

    for name in (CRG, CLOCK, RESET, KCONFIG, MAKEFILE):
        with sftp.open(f'{remote_root}/{SEED}/{name}', 'rb') as source:
            sources[name] = source.read()

    changes = {path.relative_to(STAGE / 'kernel').as_posix(): path.read_bytes()
               for path in (STAGE / 'kernel').rglob('*') if path.is_file()}
    changes[DTS] = sources[DTS] + b'\n#include "hsan-tiangong1-hbmb-stage7a2.dtsi"\n'
    changes[CRG] = insert_once(sources[CRG], b'};\n\nstruct hsan_reset {',
                               b'\t[HSAN_CLK_I2C0] = { "hsan-i2c0", "apb", HSAN_PERI, 0x228, 0 },\n'
                               b'};\n\nstruct hsan_reset {')
    changes[CRG] = insert_once(changes[CRG], b'};\n\nstatic void hsan_set_bit',
                               b'\t[HSAN_RST_I2C0] = { HSAN_PERI, 0x428, BIT(0), true },\n'
                               b'};\n\nstatic void hsan_set_bit')
    changes[CLOCK] = insert_once(sources[CLOCK], b'\n#endif',
                                 b'\n#define HSAN_CLK_I2C0\t\t14\n\n#endif')
    changes[RESET] = insert_once(sources[RESET], b'\n#endif',
                                 b'\n#define HSAN_RST_I2C0\t\t15\n\n#endif')
    changes[KCONFIG] = insert_once(sources[KCONFIG], b'config HWMON_DEBUG_CHIP',
                                   b'config SENSORS_HSAN_BOSA_RO\n'
                                   b'\tbool "HiSilicon HBMB BOSA read-only diagnostics"\n'
                                   b'\tdepends on I2C && GPIOLIB && OF && PINCTRL && DEBUG_FS\n'
                                   b'\thelp\n'
                                   b'\t  Monitor the BOSA after holding the GPIO burst gate off and\n'
                                   b'\t  verifying the chip software TX disable.\n\n'
                                   b'config HWMON_DEBUG_CHIP')
    changes[MAKEFILE] = sources[MAKEFILE] + b'\nobj-$(CONFIG_SENSORS_HSAN_BOSA_RO) += hsan-bosa-ro.o\n'

    diffs = []
    for name, new in sorted(changes.items()):
        original = sources.get(name, b'')
        diffs.extend(unified_diff(original.decode().splitlines(keepends=True),
                                  new.decode().splitlines(keepends=True),
                                  fromfile=f'a/{name}' if name in sources else '/dev/null',
                                  tofile=f'b/{name}'))
    patch = ''.join(diffs).encode()
    if record_patch:
        PATCH.parent.mkdir(exist_ok=True)
        with PATCH.open('xb') as handle:
            handle.write(patch)
    if PATCH.read_bytes() != patch:
        raise RuntimeError('Stage 7a-2 source delta differs from the archived patch')

    sources.update(changes)
    inputs = archive, hashes, files = tuple(out / name for name in stage6t.INPUTS)
    with (tarfile.open(archive, 'w') as package, hashes.open('wb') as manifest,
          files.open('wb') as names):
        for name, data in sorted(sources.items()):
            member = tarfile.TarInfo(name)
            member.mode = 0o644
            member.size = len(data)
            package.addfile(member, io.BytesIO(data))
            manifest.write(f'{sha256(data).hexdigest()}  {name}\n'.encode('ascii'))
            names.write(f'{name}\n'.encode('ascii'))
    return inputs


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--revision', required=True)
    parser.add_argument('--jobs', type=int, default=28)
    parser.add_argument('--record-patch', action='store_true')
    parser.add_argument('--password-stdin', action='store_true')
    args = parser.parse_args()
    targets = ROOT / 'tftp' / STAGE.name
    if (args.jobs < 1 or not re.fullmatch(r'pon-bosa-ro-[1-9][0-9]*', args.revision)
            or (targets / args.revision).exists()):
        parser.error('use positive jobs and a fresh pon-bosa-ro revision')

    sys.path.insert(0, str(ROOT / 'port/stage6v_multiflow'))
    import importlib
    stage6v = importlib.import_module('build-multiflow')
    stage6u = stage6v.load('stage6u', ROOT / 'port/stage6u_he160/build-cac.py')
    stage6t = stage6v.load('stage6t', stage6u.PREVIOUS)
    builder = stage6v.load('stage7a_arm_build', stage6t.BUILDER)
    verify = builder.verify_manifest
    baseline = verify(BASE, 'SHA256SUMS')
    password = (sys.stdin.readline().rstrip('\r\n') if args.password_stdin
                else getpass('Build server SSH password: '))
    with TemporaryDirectory(prefix='stage7a2-build-') as temp:
        builder.HERE = Path(temp)
        with builder.remote.connect(password) as client, client.open_sftp() as sftp:
            key = client.get_transport().get_remote_server_key()
            builder.remote.PinnedHostKey().missing_host_key(client, builder.remote.HOST, key)
            inputs = prepare_inputs(stage6v, stage6u, stage6t, builder.HERE, sftp,
                                    builder.remote.REMOTE_ROOT, args.record_patch)

        def verify_image(directory, manifest):
            hashes = verify(directory, manifest)
            deltas = {builder.KERNEL, builder.DTB, builder.CONFIG, 'config.diff', inputs[1].name}
            for name, digest in hashes.items():
                if (digest != baseline[name]) != (name in deltas):
                    raise RuntimeError(f'Unexpected build comparison with sealed Stage 6v for {name}')
            if (directory / inputs[1].name).read_bytes() != inputs[1].read_bytes():
                raise RuntimeError('Built image source manifest differs from prepared inputs')
            return hashes

        builder.TARGETS = targets
        builder.REMOTE_REVISIONS = f'build/{STAGE.name}/revisions'
        builder.kernel_inputs = lambda _: inputs
        builder.verify_manifest = verify_image
        shell_path = stage6t.BUILDER.with_suffix('.sh')
        shell = shell_path.read_text(encoding='utf-8')
        shell = insert_once(shell, 'root="$PWD/build/stage6n_hw_offload"',
                            f'root="$PWD/build/{STAGE.name}"')
        shell = insert_once(shell, '--enable NF_CONNTRACK_PROCFS',
                            '--enable NF_CONNTRACK_PROCFS --enable SENSORS_HSAN_BOSA_RO '
                            '--disable I2C_CHARDEV')
        shell = insert_once(shell, 'partition_map() {', '''
grep -Fx 'CONFIG_SENSORS_HSAN_BOSA_RO=y' "$out/.config"
grep -Fx '# CONFIG_I2C_CHARDEV is not set' "$out/.config"
for node in /i2c@10106000 /i2c@10106000/optic@51; do
    test "$(fdtget -t s "$dtb" "$node" status)" = disabled
done
diff -u <(fdtget -t x "$dtb" /pinctrl@11815000/bosa-i2c0-pins pinctrl-single,pins) \\
    <(printf '10 2 14 2\\n')
partition_map() {''')
        shell = insert_once(shell, 'Linux 6.18.65 HBMB Stage 6n', 'Linux 6.18.65 HBMB 7a2 regression')
        (builder.HERE / shell_path.name).write_text(shell, encoding='utf-8', newline='\n')
        builder.build(SimpleNamespace(revision=args.revision, jobs=args.jobs, baseline=False), password)


if __name__ == '__main__':
    main()
