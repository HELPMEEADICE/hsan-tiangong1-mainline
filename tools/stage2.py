"""Validate both HBMB Stage 2 RAM layouts, then leave the board at U-Boot."""

import argparse
import pathlib
import re

from ram_boot import SHELL, UBOOT, add_connection_arguments, load_and_boot, ram_session


IMAGE = "uImage-hbmb-stage2"
LOWMEM_DTB = "hsan-tiangong1-hbmb-stage2-lowmem.dtb"
FULL_DTB = "hsan-tiangong1-hbmb-stage2.dtb"
STATUS = rb"(?m)^HBMB_STAGE2_STATUS:(\d+)\r?\n"
WATCHDOG = "/sys/class/watchdog/watchdog0"
MEMORY = "/tmp/stage2-ram.bin"


def shell(console, command, timeout=15):
    console.send((command + "; printf 'HBMB_%s:%d\\n' STAGE2_STATUS \"$?\"\r").encode(), command)
    result = console.wait_for(STATUS + SHELL, timeout, stop_autoboot=True)
    match = re.search(STATUS, result)
    if match.group(1) != b"0":
        raise RuntimeError(f"Shell command failed with status {match.group(1).decode()}: {command}")
    return result[:match.start()]


def reboot(console):
    console.send(b"reboot -f\r", "reboot -f")
    output = console.wait_for(UBOOT, 45, stop_autoboot=True)
    for marker in (b"Restarting system", b"HSAN CRG system reset", b"U-Boot 2022.07"):
        if marker not in output:
            raise RuntimeError(f"Soft reset evidence missing: {marker.decode()}")
    console.note("Soft reset reached the U-Boot prompt")


def watchdog_open(console):
    shell(console, "ls -l /dev/watchdog* && test -c /dev/watchdog")
    shell(console, f"cat {WATCHDOG}/identity {WATCHDOG}/timeout {WATCHDOG}/device/uevent")
    shell(console, "exec 9>/dev/watchdog")
    shell(console, f"test \"$(cat {WATCHDOG}/state)\" = active")
    output = shell(
        console,
        f"sleep 2; before=$(cat {WATCHDOG}/timeleft); printf . >&9; "
        f"after=$(cat {WATCHDOG}/timeleft); echo watchdog_timeleft=$before,$after; "
        'test "$after" -gt "$before"',
    )
    if not re.search(rb"(?m)^watchdog_timeleft=\d+,\d+", output):
        raise RuntimeError("Could not verify the watchdog counter after a keepalive")


def watchdog_close(console):
    shell(console, f"printf V >&9; exec 9>&-; cat {WATCHDOG}/state; "
          f"test \"$(cat {WATCHDOG}/state)\" = inactive")


def verify_interrupts(console):
    output = shell(console, "cat /proc/interrupts")
    if not re.search(rb"CPU0\s+CPU1", output):
        raise RuntimeError("Interrupt table does not have two CPU columns")
    for pattern in (
        rb"^\s*\d+:\s+(\d+)\s+(\d+)\s+.*\b(?:twd|arm_global_timer)\b",
        rb"^\s*IPI\d+:\s+(\d+)\s+(\d+)\s+Rescheduling interrupts",
        rb"^\s*IPI\d+:\s+(\d+)\s+(\d+)\s+Function call interrupts",
    ):
        rows = re.findall(pattern, output, re.M)
        if not any(int(a) > 0 and int(b) > 0 for a, b in rows):
            raise RuntimeError(f"Missing interrupts on both CPUs for {pattern.decode()}")
    if not re.search(rb"(?m)^Err:\s+0\r?$", output):
        raise RuntimeError("Interrupt error count is not zero")


def boot_checks(console, boot_output, full_memory):
    shell(console, "uname -a; cat /proc/cpuinfo /sys/devices/system/cpu/online")
    shell(console, 'test "$(cat /sys/devices/system/cpu/online)" = 0-1')
    shell(console, "mount -t debugfs debugfs /sys/kernel/debug && "
          "grep -E 'hsan-|clock-apb|clock-watchdog' /sys/kernel/debug/clk/clk_summary")
    shell(console, "free -m; cat /proc/iomem")
    meminfo = shell(console, "grep '^MemTotal:' /proc/meminfo")
    total = int(re.search(rb"(?m)^MemTotal:\s+(\d+)", meminfo).group(1))
    expected = range(430000, 468000) if full_memory else range(160000, 199000)
    if total not in expected:
        raise RuntimeError(f"Unexpected MemTotal for the selected map: {total} KiB")
    if full_memory:
        shell(console, "cat /sys/kernel/debug/memblock/memory /sys/kernel/debug/memblock/reserved")
    warning = rb"OVERLAP DETECTED|failed to reserve memory|RCU.*stall|scheduling while atomic|Oops:|Kernel panic"
    if re.search(warning, boot_output, re.I):
        raise RuntimeError("Kernel reported a memory, scheduling, or boot error")


def stress(console):
    shell(console, "mount -t tmpfs -o size=320m tmpfs /tmp")
    shell(console, f"dd if=/dev/urandom of={MEMORY} bs=1M count=300 && md5sum {MEMORY}", 45)
    watchdog_open(console)
    shell(console,
          f"(expected=$(md5sum {MEMORY}) || exit 1; "
          "worker='echo affinity; taskset -p $$; "
          "while [ ! -e /tmp/stage2-stop ]; do "
          f'actual=$(md5sum {MEMORY}) || exit 1; [ "$actual" = "$1" ] || exit 2; done\'; '
          'taskset 1 sh -c "$worker" worker "$expected" & p0=$!; '
          'taskset 2 sh -c "$worker" worker "$expected" & p1=$!; '
          "cat /proc/uptime; "
          "feed=0; for i in 1 2 3 4 5 6 7; do "
          "printf . >&9 || { feed=1; break; }; sleep 5; done; "
          ': >/tmp/stage2-stop; wait "$p0"; s0=$?; wait "$p1"; s1=$?; '
          'cat /proc/uptime; echo stress_status=$s0,$s1; test "$s0,$s1,$feed" = 0,0,0)', 60)
    verify_interrupts(console)
    output = shell(console, "dmesg", 30)
    errors = rb"RCU[A-Za-z_: -]*stall|watchdog.*(?:did not stop|lockup)|Oops:|Kernel panic|OVERLAP DETECTED"
    if re.search(errors, output, re.I):
        raise RuntimeError("Kernel reported an error during the pressure test")
    watchdog_close(console)
    shell(console, "umount /tmp")
    console.note("Both pinned workers verified 300 MiB for 35 seconds")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    add_connection_arguments(parser)
    parser.add_argument("--directory", type=pathlib.Path, default=pathlib.Path("build/stage2/artifacts"))
    parser.add_argument("--log", type=pathlib.Path, default=pathlib.Path("stage2.log"))
    parser.add_argument("--wait-seconds", type=int, default=600)
    parser.add_argument("--full-only", action="store_true")
    args = parser.parse_args()
    if args.host_ip == args.board_ip:
        parser.error("--host-ip and --board-ip must be distinct")
    if args.wait_seconds <= 0:
        parser.error("--wait-seconds must be positive")
    filenames = (IMAGE, FULL_DTB) if args.full_only else (IMAGE, FULL_DTB, LOWMEM_DTB)
    for name in filenames:
        if not (args.directory / name).is_file():
            parser.error(f"Missing TFTP artifact {name}")

    with ram_session(args.directory, args.log, args.serial_port, args.host_ip) as console:
        console.note(f"{args.serial_port} and read-only TFTP ready; watching for the U-Boot prompt")
        console.send(b"\r", "prompt probe")
        console.wait_for(UBOOT, args.wait_seconds, stop_autoboot=True)
        console.uboot("md.l 0x10100c54 1")
        console.uboot("md.l 0x10108edc 1")
        console.uboot("md.l 0x10108230 1")
        console.uboot("md.l 0x10108430 1")

        if not args.full_only:
            output = load_and_boot(console, args.directory, IMAGE, LOWMEM_DTB,
                                   args.host_ip, args.board_ip,
                                   fdt_high="0xffffffff")
            boot_checks(console, output, full_memory=False)
            watchdog_open(console)
            watchdog_close(console)
            reboot(console)

        output = load_and_boot(console, args.directory, IMAGE, FULL_DTB,
                               args.host_ip, args.board_ip,
                               fdt_high="0xffffffff")
        boot_checks(console, output, full_memory=True)
        stress(console)
        reboot(console)


if __name__ == "__main__":
    main()
