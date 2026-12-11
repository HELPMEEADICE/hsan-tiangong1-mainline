"""Inspect, boot and audit initramfs-7 through the sealed HBMB RAM path."""

from argparse import ArgumentParser
from pathlib import Path
import re
from runpy import run_path
import shutil
from struct import pack
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch


sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[3]
STAGE = "stage8a3_openwrt_ram"
OUT = ROOT / "analysis" / STAGE
TFTP = ROOT / "tftp" / STAGE
IMAGE = TFTP / "openwrt-hsan-tiangong1-initramfs-7"
PREVIOUS = run_path(str(ROOT / "port/stage8a2_openwrt_ram/bench/stage8a2-uart.py"))
SEALED = PREVIOUS["SEALED"]
COLD_RESTORE = (b"PON cold-boot soft-disable restored: A2 0x6e=0x00 -> 0x40, "
                b"readback=0x40/0x40")


def inspect(directory):
    read_fdt = run_path(str(ROOT / "port/stage7a_pon_bosa/verify-images.py"))["read_fdt"]
    dtb = directory / "hsan-tiangong1.dtb"
    old_reservations, old_nodes = read_fdt(SEALED["SEALED_DTB"])
    reservations, nodes = read_fdt(dtb)
    wifi = old_nodes["/wifi@20000000"]
    old_row = pack(">II", 0x164e1000, 0x10)
    if not wifi["reg"].endswith(old_row) or "local-mac-address" in wifi:
        raise ValueError("Unexpected sealed Wi-Fi DT input")
    wifi["reg"] = wifi["reg"][:-len(old_row)] + pack(">II", 0x164e1000, 0x20)
    wifi["local-mac-address"] = bytes.fromhex("ae8a604b25e8")
    if reservations != old_reservations or nodes != old_nodes:
        raise ValueError("DTB differs beyond the second WOE PFE row and fixed WLAN MAC")
    print("DTB: expected Wi-Fi-only changes; reserved memory and read-only MTD layout match the seal")
    inspect_sealed = PREVIOUS["inspect"]
    with patch.dict(inspect_sealed.__globals__, {"TFTP": TFTP}), \
            patch.dict(SEALED["images"].__globals__, {"SEALED_DTB": dtb}):
        return inspect_sealed(directory)


def check_recovery(log):
    lines = [line for line in log.splitlines() if re.match(rb"^(?:<\d+>)?\[\s*\d+\.\d+\]", line)]
    restore = [index for index, line in enumerate(lines) if COLD_RESTORE in line]
    ddm = [index for index, line in enumerate(lines) if b"PON TX gates before DDM:" in line]
    if len(restore) != 1 or len(ddm) != 1 or restore[0] >= ddm[0]:
        raise RuntimeError("No unique cold 0x00 -> 0x40 recovery with double readback before DDM")


def stage8a3_identity(console):
    SEALED["verify_identity"](console)
    SEALED["shell"](console, "test -r /etc/hsan-stage8a3-release && "
                            "grep -Fx 'openwrt-hsan-tiangong1-initramfs-7' /etc/hsan-stage8a3-release")


def check_radios(console):
    devices = SEALED["shell"](console, "iw dev; "
        "for i in 0 1; do phy=$(basename \"$(readlink /sys/class/net/wlan$i/phy80211)\") || exit 1; "
        "test \"$phy\" = \"phy$i\" || exit 1; "
        "printf 'HSAN_RADIO %s %s\\n' \"$phy\" \"$(cat /sys/class/net/wlan$i/address)\"; done")
    rows = re.findall(rb"(?m)^HSAN_RADIO (phy[01]) ((?:[\da-f]{2}:){5}[\da-f]{2})\r?$", devices)
    if [phy for phy, _ in rows] != [b"phy0", b"phy1"]:
        raise RuntimeError("Missing fixed wlan0/phy0 and wlan1/phy1 interfaces")
    if [mac for _, mac in rows] != [b"ae:8a:60:4b:25:e8", b"ae:8a:60:4b:25:e9"]:
        raise RuntimeError("The live WLAN interfaces do not use the assigned BSSIDs")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("inspect", "preflight", "boot", "collect", "diagnose", "audit-return"))
    parser.add_argument("--log", type=Path)
    parser.add_argument("--no-fiber-confirmed", action="store_true")
    parser.add_argument("--require-cold-recovery", action="store_true",
                        help="require the 0x00 -> 0x40 double-readback transition in dmesg")
    parser.add_argument("--wait-for-power-on", action="store_true",
                        help="capture the first U-Boot prompt after external power-on and interrupt with ty")
    args = parser.parse_args()
    if args.require_cold_recovery and args.action not in ("boot", "collect"):
        parser.error("--require-cold-recovery applies to boot and collect")
    if args.wait_for_power_on and (args.action != "boot" or not args.require_cold_recovery):
        parser.error("--wait-for-power-on requires boot and --require-cold-recovery")
    if args.action in ("inspect", "boot"):
        files = inspect(IMAGE)
    if args.action == "inspect":
        return
    if args.log is None or not args.log.resolve().is_relative_to(OUT) or args.log.exists():
        parser.error(f"--log must be a new file under {OUT}")
    if args.action in ("boot", "collect") and not args.no_fiber_confirmed:
        parser.error("confirm the bench fiber is disconnected")

    args.log.parent.mkdir(parents=True, exist_ok=True)
    load = SEALED["load"]
    ram = load("stage8a3_ram_boot", "tools/ram_boot.py")
    optical = load("stage8a3_cold_optics", "port/stage7a3_pon_bosa/qualify-stage7a3.py")
    stage7 = load("stage8a3_pon_gates", "port/stage7b2_pon_rx/qualify-pon-gpon-rx.py")
    check_gp_on = stage7.check_log

    def check_pon_log(optics, data):
        phases = stage7.PHASE_PATTERN.findall(data)
        if not phases or phases[0][0] != b"before DDM" or int(phases[0][1], 16) & 0x1000:
            raise RuntimeError("Missing Stage 8a-3 TX gate before DDM")
        old_checkpoints = re.sub(rb"(?m)^[^\r\n]*PON TX gates before DDM:[^\r\n]*\r?\n", b"", data)
        check_gp_on(optics, old_checkpoints)

    stage7.check_log = check_pon_log

    def qualify(console):
        SEALED["shell"](console, "dmesg -n 4")
        stage8a3_identity(console)
        SEALED["mounts"](console)
        SEALED["mtd"](console)
        if args.require_cold_recovery:
            check_recovery(SEALED["shell"](console, "dmesg | grep -E 'PON (cold-boot|TX gates)'"))
        PREVIOUS["check_board"](console, optical, stage7)
        check_radios(console)

    if args.action == "boot":
        args.log.touch(exist_ok=False)
        with TemporaryDirectory(prefix="stage8a3-tftp-") as tmp:
            staged = tuple(Path(shutil.copyfile(file, Path(tmp) / file.name)) for file in files)
            with ram.ram_session(Path(tmp), args.log) as console:
                if args.wait_for_power_on:
                    console.note("Awaiting external board power-on for up to 120 seconds")
                    start = console.wait_for(ram.UBOOT, 120, stop_autoboot=True)
                    if not re.search(ram.AUTOBOOT, start):
                        raise RuntimeError("Did not capture the autoboot window after external power-on")
                SEALED["uboot_check"](console, ram, optical)
                SEALED["boot"](console, staged)
                qualify(console)
        return

    if args.action == "audit-return":
        expected = SEALED["verify_backups"]()
    returned = False
    try:
        with SEALED["uart"](ram, args.log) as console:
            if args.action == "preflight":
                SEALED["uboot_check"](console, ram, optical)
                return
            SEALED["linux_prompt"](console)
            if args.action == "collect":
                qualify(console)
            elif args.action == "diagnose":
                PREVIOUS["diagnose"](console)
            else:
                stage8a3_identity(console)
                SEALED["mounts"](console)
                try:
                    try:
                        PREVIOUS["cold"](console, optical, stage7, 2)
                        SEALED["watchdog"](console)
                    finally:
                        SEALED["audit"](console, expected)
                finally:
                    SEALED["return_to_uboot"](console, ram)
                    returned = True
    finally:
        if returned:
            with SEALED["uart"](ram, args.log, append=True) as console:
                SEALED["uboot_check"](console, ram, optical, memory=False)
                console.note("U-Boot prompt, GPIO A[2] and watchdog verified after reopening COM4")


if __name__ == "__main__":
    main()
