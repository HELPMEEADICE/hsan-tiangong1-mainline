"""Validate a Stage 7a-2 RAM image against the sealed Stage 6v artifacts."""

import importlib.util
from pathlib import Path
import struct
import sys
import zlib


sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
BASE = ROOT / 'tftp/stage6v_multiflow/multiflow-woe-6'
IMAGE = ROOT / 'tftp/stage7a2_pon_bosa/pon-bosa-ro-3'


def load_verifier():
    path = ROOT / 'port/stage7a_pon_bosa/verify-images.py'
    spec = importlib.util.spec_from_file_location('stage7a_verifier', path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def require(condition, message):
    if not condition:
        raise ValueError(message)


def main():
    old = load_verifier()
    prior = old.manifest(BASE, 'SHA256SUMS', verify=True)
    current = old.manifest(IMAGE, 'SHA256SUMS', verify=True)
    changed = {old.KERNEL, old.DTB, old.CONFIG, 'config.diff', 'kernel-inputs.sha256'}
    require(prior.keys() == current.keys() and
            {name for name in prior if prior[name] != current[name]} == changed,
            'Unexpected RAM image artifact delta from Stage 6v')
    print(f'{len(current)} artifact SHA-256 entries verified; initramfs and flash map unchanged')

    path = 'kernel-inputs.sha256'
    sealed = old.manifest(BASE, path)
    built = old.manifest(IMAGE, path)
    dts = 'arch/arm/boot/dts/hisilicon/hsan-tiangong1-hbmb-stage6m.dts'
    require({name for name in sealed if sealed[name] != built.get(name)} == {dts},
            'An inherited source outside the board DTS changed')
    local = Path(__file__).with_name('kernel')
    for name in local.rglob('*'):
        if name.is_file():
            require(built.get(name.relative_to(local).as_posix()) == old.digest(name),
                    f'Built overlay hash differs for {name.name}')
    print(f'{len(sealed)-1}/{len(sealed)} Stage 6v input hashes unchanged')

    config_before = set((BASE / old.CONFIG).read_text().splitlines())
    config_after = set((IMAGE / old.CONFIG).read_text().splitlines())
    require(config_before - config_after == {'CONFIG_I2C_CHARDEV=y'} and
            config_after - config_before == {
                '# CONFIG_I2C_CHARDEV is not set', 'CONFIG_SENSORS_HSAN_BOSA_RO=y'},
            'Unexpected kernel configuration delta')

    prior_reserve, prior_nodes = old.read_fdt(BASE / old.DTB)
    reserve, nodes = old.read_fdt(IMAGE / old.DTB)
    require(prior_reserve == reserve and
            all(nodes.get(name) == value for name, value in prior_nodes.items()),
            'Inherited DT node, property or header reservation changed')
    lock_pins = '/pinctrl@11815000/bosa-lock-pins'
    require(nodes.keys() - prior_nodes.keys() == {old.BUS, old.OPTIC, old.PINS, lock_pins},
            'Unexpected new DT nodes')
    require(nodes[lock_pins]['pinctrl-single,pins'] == struct.pack('>4I', 4, 1, 8, 1) and
            nodes[old.PINS]['pinctrl-single,pins'] == struct.pack('>4I', 0x10, 2, 0x14, 2),
            'Unexpected I2C0 or optical GPIO mux field')
    optic = nodes[old.OPTIC]
    gpio = nodes['/gpio@10109000/gpio-port@0']['phandle']
    require(optic['bob-power-gpios'] == gpio + struct.pack('>2I', 1, 1) and
            optic['pinctrl-0'] == nodes[lock_pins]['phandle'] and
            optic['reg'] == struct.pack('>I', 0x51),
            'Unexpected BOSA address, GPIO or pinctrl reference')
    require(all(nodes[path]['status'] == b'disabled\0' for path in (old.BUS, old.OPTIC)) and
            'tx-off-gpios' not in optic, 'The regression DT must leave the unqualified optical path disabled')
    reserved = [name for name in nodes if name.startswith('/reserved-memory/')]
    parts = [props for name, props in nodes.items() if name.startswith('/fmc@102a0000/partitions/')]
    require(len(reserved) == 7 and len(parts) == 11 and
            all(part.get('read-only') == b'' for part in parts),
            'Reserved-memory or SPI-NAND partition protection differs')
    print(f'{len(prior_nodes)} inherited DT nodes unchanged; 7 reserved regions, 11 read-only partitions')
    print('I2C0 and optic@51 disabled in the regression DTB')

    for filename, image_type in ((old.KERNEL, 2), ('uInitrd-hbmb-stage6b-wifi', 3)):
        image = (IMAGE / filename).read_bytes()
        magic, header_crc, _, size, load, entry, data_crc, _, arch, kind, _ = struct.unpack_from('>7I4B', image)
        require((magic, arch, kind) == (0x27051956, 2, image_type) and
                len(image) == size + 64 and (image_type != 2 or load == entry == 0x85000000) and
                zlib.crc32(image[:4] + bytes(4) + image[8:64]) == header_crc and
                zlib.crc32(image[64:]) == data_crc,
                f'Invalid ARM legacy image header or CRC for {filename}')
        print(f'{filename}: header CRC {header_crc:08x}, payload CRC {data_crc:08x}, {len(image)} bytes')


if __name__ == '__main__':
    main()
