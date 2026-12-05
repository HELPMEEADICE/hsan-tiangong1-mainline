"""Verify the Stage 7a image manifests and compare structures with Stage 6v."""

from argparse import ArgumentParser
from hashlib import file_digest, sha256
from pathlib import Path
import re
import struct
import zlib


ROOT = Path(__file__).resolve().parents[2]
AREA = ROOT / 'tftp'
DTB = 'hsan-tiangong1-hbmb-stage6b-wifi.dtb'
CONFIG = 'kernel-hbmb-stage6f.config'
KERNEL = 'uImage-hbmb-stage6b-wifi'
BUS = '/i2c@10106000'
OPTIC = f'{BUS}/optic@51'
PINS = '/pinctrl@11815000/bosa-i2c0-pins'


def digest(path):
    with path.open('rb') as handle:
        return file_digest(handle, 'sha256').hexdigest()


def manifest(directory, filename, verify=False):
    entries = {}
    for line in (directory / filename).read_text(encoding='ascii').splitlines():
        checksum, name = line.split('  ', 1)
        if name in entries:
            raise ValueError(f'Duplicate manifest entry: {name}')
        if verify and checksum != digest(directory / name):
            raise ValueError(f'SHA-256 mismatch: {directory / name}')
        entries[name] = checksum
    return entries


def read_fdt(path):
    data = path.read_bytes()
    header = struct.unpack_from('>10I', data)
    if header[0] != 0xd00dfeed or header[1] != len(data):
        raise ValueError(f'Invalid FDT header: {path}')
    _, _, cursor, strings, reserved, *_ = header
    ranges = []
    while (entry := struct.unpack_from('>QQ', data, reserved)) != (0, 0):
        ranges.append(entry)
        reserved += 16
    strings = data[strings:strings + header[8]]
    nodes, stack = {}, []
    while True:
        token, = struct.unpack_from('>I', data, cursor)
        cursor += 4
        if token == 1:
            end = data.index(0, cursor)
            stack.append(data[cursor:end].decode('ascii'))
            cursor = (end + 4) & ~3
            nodes['/'.join(stack) or '/'] = {}
        elif token == 2:
            stack.pop()
        elif token == 3:
            size, offset = struct.unpack_from('>II', data, cursor)
            cursor += 8
            end = strings.index(0, offset)
            name = strings[offset:end].decode('ascii')
            nodes['/'.join(stack) or '/'][name] = data[cursor:cursor + size]
            cursor += (size + 3) & ~3
        elif token == 9:
            break
        elif token != 4:
            raise ValueError(f'Unexpected FDT token: {token}')
    return ranges, nodes


def verify(base, candidate):
    base_hashes = manifest(base, 'SHA256SUMS', verify=True)
    new_hashes = manifest(candidate, 'SHA256SUMS', verify=True)
    expected = {KERNEL, DTB, CONFIG, 'config.diff', 'kernel-inputs.sha256'}
    if base_hashes.keys() != new_hashes.keys() or {
            name for name in base_hashes if base_hashes[name] != new_hashes[name]
    } != expected:
        raise ValueError('Unexpected image artifact delta')
    print(f'Image manifests: {len(new_hashes)} files verified, expected delta only')

    source_name = 'kernel-inputs.sha256'
    base_sources = manifest(base, source_name)
    new_sources = manifest(candidate, source_name)
    changed = {name for name, checksum in base_sources.items()
               if new_sources.get(name) != checksum}
    if changed != {'arch/arm/boot/dts/hisilicon/hsan-tiangong1-hbmb-stage6m.dts'}:
        raise ValueError(f'Unexpected change in sealed kernel inputs: {changed}')
    additions = new_sources.keys() - base_sources.keys()
    expected_additions = {
        'arch/arm/boot/dts/hisilicon/hsan-tiangong1-hbmb-stage7a.dtsi',
        'drivers/clk/hisilicon/clk-hsan.c', 'drivers/hwmon/Kconfig',
        'drivers/hwmon/Makefile', 'drivers/hwmon/hsan-bosa-ro.c',
        'include/dt-bindings/clock/hisilicon,hsan-crg.h',
        'include/dt-bindings/reset/hisilicon,hsan-crg.h',
    }
    if additions != expected_additions:
        raise ValueError(f'Unexpected new inputs: {additions}')
    print(f'Kernel inputs: {len(base_sources) - len(changed)}/{len(base_sources)} Stage 6v inputs byte-identical')
    print('Stage 6v derived DTS appends one include. Wi-Fi, PIE and WOE input hashes match.')

    base_config = (base / CONFIG).read_text(encoding='ascii').splitlines()
    new_config = (candidate / CONFIG).read_text(encoding='ascii').splitlines()
    if (set(base_config) - set(new_config) != {'CONFIG_I2C_CHARDEV=y'} or
            set(new_config) - set(base_config) != {
                '# CONFIG_I2C_CHARDEV is not set', 'CONFIG_SENSORS_HSAN_BOSA_RO=y',
            }):
        raise ValueError('Unexpected final kernel configuration delta')
    print('Kconfig delta: SENSORS_HSAN_BOSA_RO enabled, I2C_CHARDEV disabled')

    old_reserve, old_nodes = read_fdt(base / DTB)
    reserve, nodes = read_fdt(candidate / DTB)
    if old_reserve != reserve or any(nodes.get(name) != props for name, props in old_nodes.items()):
        raise ValueError('Stage 6v FDT nodes, properties or reservation map changed')
    if nodes.keys() - old_nodes.keys() != {BUS, OPTIC, PINS}:
        raise ValueError('Unexpected FDT node additions')
    if any(nodes[path].get('status') != b'disabled\0' for path in (BUS, OPTIC)):
        raise ValueError('Optical I2C path is active')
    if ('tx-disable-gpios' in nodes[OPTIC] or
            nodes[OPTIC]['reg'] != struct.pack('>I', 0x51) or
            nodes[PINS]['pinctrl-single,pins'] != struct.pack('>4I', 0x10, 2, 0x14, 2)):
        raise ValueError('Unexpected optic address, lock wiring or pinmux')
    regions = [p for p in nodes if p.startswith('/reserved-memory/')]
    parts = [v for p, v in nodes.items() if p.startswith('/fmc@102a0000/partitions/')]
    if len(regions) != 7 or len(parts) != 11 or any(p.get('read-only') != b'' for p in parts):
        raise ValueError('Unexpected reserved regions or partition read-only flags')
    print(f'FDT: {len(old_nodes)} inherited nodes and header reservations unchanged')
    print('FDT: three new nodes, I2C0 and optic@51 disabled, 7 reserved regions, 11 read-only partitions')

    raw = (candidate / KERNEL).read_bytes()
    magic, crc, _, size, load, entry, dcrc, _, arch, kind, comp = struct.unpack_from('>7I4B', raw)
    if ((magic, load, entry, arch, kind, comp) != (0x27051956, 0x85000000, 0x85000000, 2, 2, 0) or
            len(raw) != size + 64 or crc != zlib.crc32(raw[:4] + bytes(4) + raw[8:64]) or
            dcrc != zlib.crc32(raw[64:])):
        raise ValueError('ARM U-Boot image header or CRC validation failed')
    print(f'ARM legacy uImage: valid header and payload CRCs, {len(raw)} bytes, SHA-256 {sha256(raw).hexdigest()}')


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('revision')
    args = parser.parse_args()
    if not re.fullmatch(r'pon-bosa-ro-[1-9][0-9]*', args.revision):
        parser.error('expected a pon-bosa-ro revision')
    verify(AREA / 'stage6v_multiflow/multiflow-woe-6', AREA / 'stage7a_pon_bosa' / args.revision)


if __name__ == '__main__':
    main()
