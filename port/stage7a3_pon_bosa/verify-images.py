"""Verify the pon-bosa-ro-4 kernel, FDT and sealed Stage 7a-2 fixtures."""

import importlib.util
from hashlib import sha256
from pathlib import Path
import struct
import sys
import zlib


sys.dont_write_bytecode = True
STAGE = Path(__file__).resolve().parent
ROOT = STAGE.parents[1]
INHERITED = ROOT / "tftp/stage6v_multiflow/multiflow-woe-6"
BASE = ROOT / "tftp/stage7a2_pon_bosa/pon-bosa-ro-3"
IMAGE = ROOT / "tftp" / STAGE.name / "pon-bosa-ro-4"
GUARD = "/bosa-diagnostics"
BUS = f"{GUARD}/i2c@10106000"
OPTIC = f"{BUS}/optic@51"


def load_verifier():
    path = ROOT / "port/stage7a_pon_bosa/verify-images.py"
    spec = importlib.util.spec_from_file_location("stage7a_verifier", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def require(condition, message):
    if not condition:
        raise ValueError(message)


def verify(image=IMAGE, verbose=True):
    old = load_verifier()
    base = old.manifest(BASE, "SHA256SUMS", verify=True)
    current = old.manifest(image, "SHA256SUMS", verify=True)
    manifest = "kernel-inputs.sha256"
    changed = {old.KERNEL, old.DTB, manifest}
    require(base.keys() == current.keys() and
            {name for name in base if base[name] != current[name]} == changed,
            "Unexpected RAM image artifact delta from pon-bosa-ro-3")
    if verbose:
        print(f"{len(current)} artifact SHA-256 entries verified; config and RAM initrd unchanged")

    prior = old.manifest(BASE, manifest)
    built = old.manifest(image, manifest)
    dts = "arch/arm/boot/dts/hisilicon/hsan-tiangong1-hbmb-stage6m.dts"
    removed = dts.replace("stage6m.dts", "stage7a2.dtsi")
    overlay = STAGE / "kernel"
    local = {path.relative_to(overlay).as_posix(): sha256(
             path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
             for path in overlay.rglob("*") if path.is_file()}
    expected_changes = {dts, removed, "drivers/hwmon/Kconfig", "drivers/hwmon/Makefile",
                        "drivers/hwmon/hsan-bosa-ro.c"}
    require({name for name in prior if prior[name] != built.get(name)} == expected_changes and
            built.keys() == (prior.keys() | local.keys()) - {removed} and
            all(built.get(name) == digest for name, digest in local.items()),
            "Built kernel input overlay differs from the expected Stage 7a-3 sources")

    inherited_reservations, inherited_nodes = old.read_fdt(INHERITED / old.DTB)
    reservations, nodes = old.read_fdt(image / old.DTB)
    _, base_nodes = old.read_fdt(BASE / old.DTB)
    require(reservations == inherited_reservations and
            all(nodes.get(name) == props for name, props in inherited_nodes.items()) and
            nodes.keys() - inherited_nodes.keys() == {GUARD, BUS, OPTIC, old.PINS},
            "Inherited DT nodes, properties or header reservations changed")
    require(nodes[GUARD] == {
        "compatible": b"hisilicon,tiangong1-bosa-diagnostics\0",
        "#address-cells": struct.pack(">I", 1),
        "#size-cells": struct.pack(">I", 1),
        "ranges": b"",
    }, "The I2C0 parent must use the watchdog/GPIO guard without early simple-bus population")
    require(nodes[old.PINS]["pinctrl-single,pins"] == struct.pack(">4I", 0x10, 2, 0x14, 2),
            "I2C0 pinctrl must touch only A[4] and A[5]")
    expected_bus = dict(base_nodes[old.BUS], status=b"okay\0")
    expected_bus["pinctrl-0"] = nodes[old.PINS]["phandle"]
    require(nodes[BUS] == expected_bus, "DesignWare I2C0 differs from the sealed resources")
    require(nodes[OPTIC] == {
        "compatible": b"hisilicon,tiangong1-gn25l95d-monitor\0",
        "reg": struct.pack(">2I", 0x51, 0x50),
        "reg-names": b"a2\0a0\0",
        "status": b"okay\0",
    }, "Expected enabled A2/A0 monitor with no GPIO or pinctrl ownership")
    reserved = [name for name in nodes if name.startswith("/reserved-memory/")]
    parts = [props for name, props in nodes.items() if name.startswith("/fmc@102a0000/partitions/")]
    require(len(reserved) == 7 and len(parts) == 11 and
            all(part.get("read-only") == b"" for part in parts),
            "Seven reserved regions and eleven read-only partitions are required")
    if verbose:
        print(f"{len(inherited_nodes)} inherited DT nodes unchanged; 7 reserved regions, 11 read-only partitions")
        print("DesignWare I2C0 enabled under the read-only watchdog and GPIO guard; A2 0x51, A0 0x50")

    options = set((image / old.CONFIG).read_text().splitlines())
    require({"CONFIG_DW_WATCHDOG=y", "CONFIG_WATCHDOG_HANDLE_BOOT_ENABLED=y",
             "CONFIG_I2C_DESIGNWARE_PLATFORM=y", "CONFIG_SENSORS_HSAN_BOSA_RO=y",
             "# CONFIG_I2C_CHARDEV is not set"} <= options,
            "The boot watchdog and board I2C driver must be built in with raw I2C disabled")
    for filename, image_type in ((old.KERNEL, 2), ("uInitrd-hbmb-stage6b-wifi", 3)):
        payload = (image / filename).read_bytes()
        magic, hcrc, _, size, load, entry, dcrc, _, arch, kind, _ = struct.unpack_from(">7I4B", payload)
        require((magic, arch, kind) == (0x27051956, 2, image_type) and
                len(payload) == size + 64 and (image_type != 2 or load == entry == 0x85000000) and
                zlib.crc32(payload[:4] + bytes(4) + payload[8:64]) == hcrc and
                zlib.crc32(payload[64:]) == dcrc,
                f"Invalid ARM legacy image header or CRC for {filename}")
        if verbose:
            print(f"{filename}: header CRC {hcrc:08x}, payload CRC {dcrc:08x}, {len(payload)} bytes")
    return current


def main():
    verify()


if __name__ == "__main__":
    main()
