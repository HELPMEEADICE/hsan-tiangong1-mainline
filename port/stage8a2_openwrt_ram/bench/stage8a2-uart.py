"""Inspect, boot and audit the Stage 8a-2 RAM candidate over COM4."""

from argparse import ArgumentParser
from pathlib import Path
from runpy import run_path
import re
import shutil
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace


sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[3]
STAGE = "stage8a2_openwrt_ram"
OUT = ROOT / "analysis" / STAGE
TFTP = ROOT / "tftp" / STAGE
ARCHIVE = TFTP / "openwrt-hsan-tiangong1-initramfs-6"
SEALED = run_path(str(ROOT / "port/stage8a_openwrt_ram/bench/stage8a-uart.py"))


def inspect(directory):
    base = SEALED["images"]
    base.__globals__["ARCHIVE"] = TFTP
    files = base(SimpleNamespace(directory=directory, manifest=None,
                                 kernel="uImage", dtb="hsan-tiangong1.dtb", initrd="uInitrd"))
    manifest = SEALED["hashes"](directory / "SHA256SUMS")
    for name in ("kernel-image.bytes", "initramfs-cpio.bytes"):
        if SEALED["sha256"](directory / name) != manifest.get(name):
            raise RuntimeError(f"Missing or mismatched build size {name}")
    expanded = int((directory / "kernel-image.bytes").read_text())
    if not 0 < expanded < SEALED["KERNEL_EXEC"] - 0x80500000:
        raise RuntimeError("Decompressed ARM Image overlaps the zImage staging window")
    print(f"Decompressed ARM Image: 0x80500000..{0x80500000 + expanded - 1:#010x}, {expanded} bytes")
    return files


def cold(console, optical, stage7, samples, *, require_boot_log=False):
    shell = SEALED["shell"]
    shell(console, "test -r /sys/kernel/debug/10128000.watchdog/registers || "
                   "mount -t debugfs debugfs /sys/kernel/debug")
    guard = lambda command: shell(console, command)
    messages = stage7.kernel_log(guard)
    if require_boot_log:
        stage7.check_log(optical, messages)
    elif stage7.KERNEL_FAILURE.search(messages):
        raise RuntimeError("Kernel log contains a board-level failure")
    optical.optical_registry(guard)
    for index in range(samples):
        console.note(f"Cold PON/DDM sample {index + 1}")
        SEALED["check_cold"](stage7, optical, stage7.collect_cold(optical, guard, pause=bool(index)))
    SEALED["pie_isolation"](console)


def check_board(console, optical, stage7):
    shell = SEALED["shell"]
    shell(console, "dmesg -n 4")
    SEALED["verify_identity"](console)
    SEALED["mounts"](console)
    SEALED["mtd"](console)
    cold(console, optical, stage7, 6, require_boot_log=True)
    dmesg = shell(console, "dmesg", timeout=45)
    live = {name.decode(): (int(start, 16), int(end, 16) + 1)
            for start, end, name in re.findall(
                rb"OF: reserved mem: 0x([0-9a-f]+)\.\.0x([0-9a-f]+)[^\n]* ([\w@-]+)\r?$", dmesg, re.M)}
    if live != SEALED["RESERVED"]:
        raise RuntimeError(f"Running DT reserved-memory layout differs: {live}")
    for marker in (b"PIE port 10, MDIO0 PHY 3 id 20669a22", b"PIE port 11, MDIO0 PHY 4 id 20669a22"):
        if marker not in dmesg:
            raise RuntimeError("Missing expected HBMB PHY in boot log")
    SEALED["watchdog"](console)
    shell(console, "ip link; ip -4 addr; ethtool eth0; ethtool eth1; bridge vlan show; "
                   "cat /etc/board.json /etc/config/network; ubus call network.interface dump; "
                   "test \"$(cat /sys/class/net/eth1/carrier)\" = 1 && "
                   "test \"$(cat /sys/class/net/eth1/speed)\" = 1000 && "
                   "test \"$(cat /sys/class/net/eth1/duplex)\" = full && "
                   "ip -4 address show dev br-lan.1 | grep -F '192.168.6.253/24'")


def diagnose(console):
    SEALED["verify_identity"](console)
    SEALED["mounts"](console)
    SEALED["mtd"](console)
    SEALED["shell"](console, "for a in 0x11815008 0x10109004 0x10109050 0x51001018 0x16150020; "
                            "do printf '%s ' \"$a\"; devmem \"$a\" 32; done; "
                            "dmesg | grep -Ei 'bosa|gpon|pon tx gates|woe' | tail -28; "
                            "ls -l /sys/bus/i2c/devices/0-0051; ip link")
    SEALED["pie_isolation"](console)
    SEALED["watchdog"](console)


def idle_sample(console):
    stat = "grep -E '^cpu[01] ' /proc/stat"
    samples = SEALED["shell"](console, f"pidof uhttpd && {stat} && sleep 5 && {stat} && "
                                     "grep -E '^(MemTotal|MemFree|MemAvailable):' /proc/meminfo")
    for core in (0, 1):
        rows = re.findall(rb"(?m)^cpu%d +([\d ]+)\r?$" % core, samples)
        start, finish = (list(map(int, row.split()))[:8] for row in rows)
        delta = [after - before for before, after in zip(start, finish, strict=True)]
        busy = 100 * (sum(delta) - delta[3] - delta[4]) / sum(delta)
        console.note(f"LuCI idle CPU{core} over 5 seconds: {busy:.2f}%")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("inspect", "preflight", "boot", "collect", "diagnose",
                                          "return", "audit-return"))
    parser.add_argument("--directory", type=Path, default=ARCHIVE)
    parser.add_argument("--log", type=Path)
    parser.add_argument("--no-fiber-confirmed", action="store_true")
    parser.add_argument("--return-after-boot", action="store_true")
    parser.add_argument("--sample-idle", action="store_true")
    parser.add_argument("--baseline-control", action="store_true")
    args = parser.parse_args()
    if args.return_after_boot and args.action != "boot":
        parser.error("--return-after-boot applies only to boot")
    if args.sample_idle and args.action != "audit-return":
        parser.error("--sample-idle applies only to audit-return")
    if args.baseline_control:
        if args.action != "boot" or args.return_after_boot:
            parser.error("--baseline-control applies to boot while keeping the RAM shell available")
        directory = SEALED["ARCHIVE"] / "openwrt-hsan-tiangong1-initramfs-5"
        files = SEALED["images"](SimpleNamespace(directory=directory, manifest=None,
                                                 kernel="uImage", dtb="hsan-tiangong1.dtb", initrd="uInitrd"))
    elif args.action in ("inspect", "boot"):
        files = inspect(args.directory)
    if args.action == "inspect":
        return
    if args.log is None or not args.log.resolve().is_relative_to(OUT) or args.log.exists():
        parser.error(f"--log must be a new file under {OUT}")
    if args.action in ("boot", "collect") and not args.no_fiber_confirmed:
        parser.error("confirm the bench fiber is disconnected")

    load = SEALED["load"]
    ram = load("stage8a2_ram_boot", "tools/ram_boot.py")
    optical = load("stage8a2_cold_optics", "port/stage7a3_pon_bosa/qualify-stage7a3.py")
    stage7 = load("stage8a2_pon_gates", "port/stage7b2_pon_rx/qualify-pon-gpon-rx.py")
    uart = SEALED["uart"]
    if args.action == "boot":
        args.log.touch(exist_ok=False)
        with TemporaryDirectory(prefix="stage8a2-tftp-") as tmp:
            staged = tuple(Path(shutil.copyfile(file, Path(tmp) / file.name)) for file in files)
            with ram.ram_session(Path(tmp), args.log) as console:
                SEALED["uboot_check"](console, ram, optical)
                SEALED["boot"](console, staged)
                if args.baseline_control:
                    SEALED["board"](console, optical, stage7, "eth1", led_check=False)
                elif args.return_after_boot:
                    SEALED["verify_identity"](console)
                    SEALED["mounts"](console)
                    try:
                        check_board(console, optical, stage7)
                    finally:
                        SEALED["return_to_uboot"](console, ram)
                else:
                    check_board(console, optical, stage7)
        if args.return_after_boot:
            with uart(ram, args.log, append=True) as console:
                SEALED["uboot_check"](console, ram, optical, memory=False)
    elif args.action == "preflight":
        with uart(ram, args.log) as console:
            SEALED["uboot_check"](console, ram, optical)
    elif args.action == "collect":
        with uart(ram, args.log) as console:
            SEALED["linux_prompt"](console)
            check_board(console, optical, stage7)
    elif args.action == "diagnose":
        with uart(ram, args.log) as console:
            SEALED["linux_prompt"](console)
            diagnose(console)
    else:
        expected = SEALED["verify_backups"]() if args.action == "audit-return" else None
        returned = False
        try:
            with uart(ram, args.log) as console:
                SEALED["linux_prompt"](console)
                SEALED["verify_identity"](console)
                SEALED["mounts"](console)
                try:
                    try:
                        cold(console, optical, stage7, 2)
                        if args.sample_idle:
                            idle_sample(console)
                    finally:
                        if expected is not None:
                            SEALED["audit"](console, expected)
                finally:
                    SEALED["return_to_uboot"](console, ram)
                    returned = True
        finally:
            if returned:
                with uart(ram, args.log, append=True) as console:
                    SEALED["uboot_check"](console, ram, optical, memory=False)
                    console.note("U-Boot prompt, GPIO A[2] and watchdog verified after reopening COM4")


if __name__ == "__main__":
    main()
