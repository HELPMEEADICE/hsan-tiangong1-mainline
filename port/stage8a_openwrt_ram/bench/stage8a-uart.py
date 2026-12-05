"""Stage 8a RAM TFTP boot, board qualification and read-only NAND audit."""

import argparse
from contextlib import contextmanager
import gzip
import hashlib
from importlib.util import module_from_spec, spec_from_file_location
import io
from pathlib import Path
import re
import secrets
import shlex
import shutil
import struct
import sys
import tempfile
import time
from unittest.mock import patch
import zlib


sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[3]
STAGE = "stage8a_openwrt_ram"
OUT = ROOT / "analysis" / STAGE
ARCHIVE = ROOT / "tftp" / STAGE
SEALED = ROOT / "tftp/stage7b2_pon_rx/pon-gpon-rx-1"
SEALED_DTB = SEALED / "hsan-tiangong1-hbmb-stage6b-wifi.dtb"
UBOOT_ARGS = ("earlycon=pl011,mmio32,0x10119000 console=ttyAMA0,115200 "
              "rdinit=/sbin/init cma=0 hsan_pie.woe_bench=1")
RAM_MIN = 0x80204000
RAM_LIMIT = 0x8C600000
KERNEL_ADDRESS = 0x86000000
KERNEL_EXEC = 0x85000000
DTB_ADDRESS = 0x85800000
INITRD_ADDRESS = 0x87000000
UIMAGE = struct.Struct(">7I4B32s")
LINUX_PROMPT = rb"(?m)^root@(?:[A-Za-z0-9._-]+|\(none\)):[^\r\n]*# ?"
ASKFIRST = rb"Please press Enter to activate"
RESERVED = {
    "firmware@80000000": (0x80000000, 0x80200000),
    "flash-info@80200000": (0x80200000, 0x80204000),
    "wifi@8e000000": (0x8E000000, 0x8E400000),
    "switch-queues@90000000": (0x90000000, 0x92400000),
    "flow-table@99000000": (0x99000000, 0x99410000),
    "fermion@99800000": (0x99800000, 0x99C00000),
    "npu@99c00000": (0x99C00000, 0x9A100000),
}
AUDIT = {3: "enva", 7: "rootfsa", 9: "pstore", 10: "exapp"}
WATCHDOG = "/sys/class/watchdog/watchdog0"
WDT_REGS = "/sys/kernel/debug/10128000.watchdog/registers"
PIE_LOOKUP = 0x16150020


def load(name, path):
    spec = spec_from_file_location(name, ROOT / path)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def hashes(path):
    return dict((name.lstrip("*"), digest.lower())
                for digest, name in (line.split(maxsplit=1) for line in path.read_text().splitlines()
                                     if line.strip()))


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def uimage(path, kind):
    image = path.read_bytes()
    if len(image) < UIMAGE.size:
        raise ValueError(f"{path.name}: truncated legacy image header")
    magic, hcrc, _, size, addr, entry, dcrc, os, arch, image_type, compression, _ = (
        UIMAGE.unpack_from(image))
    payload = image[UIMAGE.size:]
    raw_header = image[:4] + b"\0" * 4 + image[8:UIMAGE.size]
    if (magic, os, arch, image_type) != (0x27051956, 5, 2, kind):
        raise ValueError(f"{path.name}: expected an ARM Linux legacy image of type {kind}")
    if size != len(payload) or hcrc != zlib.crc32(raw_header) or dcrc != zlib.crc32(payload):
        raise ValueError(f"{path.name}: legacy header, length or payload CRC32 mismatch")
    expected = (KERNEL_EXEC, KERNEL_EXEC, 0) if kind == 2 else (0, 0, 1)
    if (addr, entry, compression) != expected:
        raise ValueError(f"{path.name}: unexpected load address, entry point or compression")
    return payload


def read_initramfs(path, payload):
    if not payload.startswith(b"\x1f\x8b"):
        raise ValueError(f"{path.name}: gzip payload is required")
    names = set()
    softfloat = {b"sbin/init", b"sbin/procd", b"bin/busybox", b"lib/libc.so"}
    unpacked = 0
    with gzip.GzipFile(fileobj=io.BytesIO(payload)) as stream:
        prefix = stream.read(4)
        while True:
            header = prefix + stream.read(106)
            if len(header) != 110 or header[:6] not in (b"070701", b"070702"):
                raise ValueError(f"{path.name}: invalid newc initramfs header")
            fields = [int(header[offset:offset + 8], 16) for offset in range(6, 110, 8)]
            size, name_size = fields[6], fields[11]
            if not 1 <= name_size <= 4096:
                raise ValueError(f"{path.name}: invalid initramfs member name length")
            name = stream.read(name_size)
            pad = -(110 + name_size) % 4
            if len(name) != name_size or name[-1:] != b"\0" or len(stream.read(pad)) != pad:
                raise ValueError(f"{path.name}: truncated initramfs member")
            if name == b"TRAILER!!!\0":
                unpacked += 110 + name_size + pad
                prefix = stream.read(4)
                while prefix and not any(prefix):
                    unpacked += len(prefix)
                    if unpacked > 128 * 1024 * 1024:
                        raise ValueError(f"{path.name}: initramfs exceeds the RAM-stage unpacking budget")
                    prefix = stream.read(4)
                if not prefix:
                    break
                continue
            member = name[:-1].removeprefix(b"./").lstrip(b"/")
            names.add(member)
            unpacked += 110 + name_size + pad + size + (-size % 4)
            if unpacked > 128 * 1024 * 1024:
                raise ValueError(f"{path.name}: initramfs exceeds the RAM-stage unpacking budget")
            data_left = size + (-size % 4)
            if member in softfloat:
                elf = stream.read(min(size, 40))
                if (len(elf) != 40 or elf[:6] != b"\x7fELF\x01\x01" or
                        struct.unpack_from("<H", elf, 18)[0] != 40 or
                        struct.unpack_from("<I", elf, 36)[0] & 0x600 != 0x200):
                    raise ValueError(f"{path.name}: {member.decode()} is not ARM soft-float EABI")
                data_left -= len(elf)
            for offset in range(0, data_left, 64 * 1024):
                count = min(data_left - offset, 64 * 1024)
                if len(stream.read(count)) != count:
                    raise ValueError(f"{path.name}: truncated initramfs file payload")
            prefix = stream.read(4)
    required = softfloat | {b"lib/ld-musl-arm.so.1", b"sbin/netifd", b"etc/openwrt_release",
                            b"lib/firmware/hsan/fermion-woe.bin"}
    if not required.issubset(names):
        missing = ", ".join(n.decode() for n in sorted(required - names))
        raise ValueError(f"{path.name}: OpenWrt initramfs members missing: {missing}")
    return unpacked


def images(args):
    names = [args.kernel, args.dtb, args.initrd]
    if len(set(names)) != len(names) or any(not re.fullmatch(r"[A-Za-z0-9_.-]+", name) for name in names):
        raise ValueError("use distinct TFTP basenames")
    directory = args.directory.resolve()
    if not directory.is_relative_to(ARCHIVE.resolve()):
        raise ValueError("image inputs must be in the Stage 8a TFTP archive")
    manifest = hashes(args.manifest or directory / "SHA256SUMS")
    files = tuple(directory / name for name in names)
    for file in files:
        if file.is_symlink() or sha256(file) != manifest.get(file.name):
            raise ValueError(f"{file.name}: Stage 8a SHA-256 manifest mismatch")
    kernel, dtb, initrd = files
    if sha256(dtb) != sha256(SEALED_DTB):
        raise ValueError("DTB differs from the sealed Stage 7b-2 reserved-memory and read-only MTD layout")
    kernel_payload = uimage(kernel, 2)
    if len(kernel_payload) < 48 or struct.unpack_from("<I", kernel_payload, 0x24)[0] != 0x016F2818:
        raise ValueError("legacy kernel payload is missing the ARM zImage magic")
    initrd_payload = uimage(initrd, 3)
    segments = (
        ("relocated zImage", KERNEL_EXEC, len(kernel_payload)),
        (kernel.name, KERNEL_ADDRESS, kernel.stat().st_size),
        (dtb.name, DTB_ADDRESS, dtb.stat().st_size + 0x4000),
        (initrd.name, INITRD_ADDRESS, initrd.stat().st_size),
    )
    end = RAM_MIN
    for label, start, length in sorted(segments, key=lambda region: region[1]):
        if start < end or start + length > RAM_LIMIT:
            raise ValueError(f"{label} intersects another image or reserved RAM")
        end = start + length
        print(f"{label}: {start:#010x}..{end - 1:#010x}, {length} bytes staged")
    unpacked = read_initramfs(initrd, initrd_payload)
    print(f"OpenWrt newc initramfs: {unpacked} bytes before gzip compression")
    for file in files:
        print(f"{file.name}: SHA-256 {manifest[file.name]}, CRC32 {zlib.crc32(file.read_bytes()):08x}")
    return files


@contextmanager
def uart(ram, log_path, *, append=False):
    with (log_path.open("ab" if append else "xb", buffering=0) as log,
          ram.serial.Serial(port=None, baudrate=115200, bytesize=8, parity="N", stopbits=1,
                            timeout=0.15, write_timeout=2, xonxoff=False, rtscts=False,
                            dsrdtr=False) as port):
        port.port = "COM4"
        port.dtr = port.rts = False
        port.open()
        yield ram.Console(port, log)


def uboot_check(console, ram, optical, memory=True):
    console.send(b"\x03", "Confirm U-Boot prompt on COM4")
    console.wait_for(ram.UBOOT, 5, stop_autoboot=True)
    optical.preflight(console)
    level, = optical.uboot_words(console, 0x10109050, 1)
    if not level & 4:
        raise RuntimeError("U-Boot GPIO A[2] input is low")
    reset, = optical.uboot_words(console, 0x51001018, 1)
    console.note(f"U-Boot NNI reset={reset:#010x}, sds_tx[12]={int(bool(reset & 0x1000))}")
    if not memory:
        return
    bdinfo = console.uboot("bdinfo")
    memory_range = re.search(rb"memory\[0\]\s+\[(0x[0-9a-f]+)-(0x[0-9a-f]+)\]", bdinfo, re.I)
    if not memory_range or not int(memory_range[1], 16) <= RAM_MIN <= RAM_LIMIT - 1 <= int(memory_range[2], 16):
        raise RuntimeError("U-Boot LMB RAM range does not cover the Stage 8a image windows")
    spans = re.findall(rb"reserved\[\d+\]\s+\[(0x[0-9a-f]+)-(0x[0-9a-f]+)\]", bdinfo, re.I)
    if not spans or any(int(start, 16) < RAM_LIMIT and int(end, 16) >= RAM_MIN for start, end in spans):
        raise RuntimeError("U-Boot LMB reservations changed in the Stage 8a image window")
    console.note(f"LMB staging window {RAM_MIN:#010x}..{RAM_LIMIT - 1:#010x} is clear")


def linux_prompt(console, timeout=10, askfirst=False):
    if askfirst:
        console.send(b"\r", "Activate the OpenWrt serial console")
    else:
        console.send(b"\x03", "Confirm the OpenWrt prompt on COM4")
    output = console.wait_for(LINUX_PROMPT + b"|" + ASKFIRST, timeout, stop_autoboot=True)
    if not re.search(LINUX_PROMPT, output):
        console.send(b"\r", "Enter the OpenWrt serial login shell")
        console.wait_for(LINUX_PROMPT, 12, stop_autoboot=True)


def boot(console, files):
    for command in (
        "setenv ipaddr 192.168.6.253",
        "setenv serverip 192.168.6.172",
        "setenv autostart no",
        "setenv fdt_high 0xffffffff",
        "setenv initrd_high 0xffffffff",
        f"setenv bootargs {UBOOT_ARGS}",
    ):
        console.uboot(command)
    for address, path in zip((KERNEL_ADDRESS, DTB_ADDRESS, INITRD_ADDRESS), files):
        console.transfer(address, path)
    args = f"{KERNEL_ADDRESS:#010x} {INITRD_ADDRESS:#010x} {DTB_ADDRESS:#010x}"
    probe = console.uboot(f"bootm start {args}", timeout=15)
    for marker in (b"Booting kernel from Legacy Image", b"Loading init Ramdisk from Legacy Image",
                   b"Booting using the fdt blob"):
        if marker not in probe:
            raise RuntimeError(f"U-Boot bootm preflight missing {marker!r}")
    if probe.count(b"Verifying Checksum ... OK") != 2:
        raise RuntimeError("U-Boot failed per-image checksums")
    command = f"bootm {args}"
    console.send(command.encode() + b"\r", command)
    first = console.wait_for(LINUX_PROMPT + b"|" + ASKFIRST, 130, stop_autoboot=True)
    if not re.search(LINUX_PROMPT, first):
        linux_prompt(console, 25, askfirst=True)
    # Let askconsole finish handing the terminal to ash before its first command.
    time.sleep(0.5)
    linux_prompt(console)


def shell(console, command, timeout=20, *, secret=False):
    token = secrets.token_hex(6).encode()
    marker = b"STAGE8A_" + token
    label = "Set the ephemeral Wi-Fi test key" if secret else command
    if len(command.encode()) > 350:
        # BusyBox ash on this image has a 512-byte interactive editor buffer.
        console.note(f"TX {label}")
        for offset in range(0, len(command), 80):
            chunk = shlex.quote(command[offset:offset + 80])
            previous = '"$stage8a_command"' if offset else ''
            console.port.write(f"stage8a_command={previous}{chunk}\r".encode())
            console.wait_for(LINUX_PROMPT, 5, stop_autoboot=True)
        command = 'eval "$stage8a_command"'
        label = "Run the staged serial command"
    line = f"( {command} ); printf '\\nSTAGE8A_%s:%d\\n' {token.decode()} \"$?\""
    console.send(line.encode() + b"\r", label)
    marker_pattern = rb"(?m)^" + marker + rb":[0-9]+\r?$"
    response = console.wait_for(marker_pattern + rb"|(?m:^\S*ash: syntax error:)",
                                timeout, stop_autoboot=True)
    match = re.search(rb"(?m)^" + marker + rb":([0-9]+)\r?$", response)
    if not match:
        raise RuntimeError(f"OpenWrt console rejected the command line: {label}")
    if int(match[1]):
        raise RuntimeError(f"OpenWrt command returned {match[1].decode()}: {label}")
    return response[:match.start()]


def exact_output(output, expected):
    if expected not in (line.strip() for line in output.splitlines()):
        raise RuntimeError(f"missing live response {expected.decode()}")


def verify_identity(console):
    out = shell(console, "cat /etc/openwrt_release /proc/1/comm /proc/cmdline; uname -r; "
                         "cat /sys/devices/system/cpu/online; ubus call system board")
    for marker in (b"procd", b"0-1", UBOOT_ARGS.encode()):
        exact_output(out, marker)
    if not re.search(rb"(?m)^6\.18\.65(?:-[^\s]+)?\r?$", out):
        raise RuntimeError("running kernel is not Linux 6.18.65")
    if not re.search(rb'(?m)^\s*"(?:board_name|model)"\s*:\s*"[^"]*(?:tiangong1|HBMB)', out, re.I):
        raise RuntimeError("ubus board identity is not HBMB/Tiangong1")
    if not re.search(rb"(?m)^DISTRIB_ID='OpenWrt'\r?$", out):
        raise RuntimeError("OpenWrt release identification missing")


def mounts(console):
    out = shell(console, "cat /proc/mounts /proc/meminfo; test -f /overlay/.hsan-stage8a")
    entries = {}
    for row in out.splitlines():
        fields = row.split()
        if len(fields) != 6 or fields[-2:] != [b"0", b"0"]:
            continue
        source, mountpoint, fs_type, options = fields[:4]
        if (source.startswith((b"/dev/mtd", b"ubi", b"/dev/ubi", b"/dev/ubiblock", b"mtd:"))
                or fs_type in (b"jffs2", b"ubifs")):
            raise RuntimeError("persistent flash-backed filesystem detected")
        entries[mountpoint] = (fs_type, options)
    if entries.get(b"/overlay", (None,))[0] != b"tmpfs":
        raise RuntimeError("/overlay is not tmpfs")
    if entries.get(b"/", (None,))[0] not in (b"rootfs", b"tmpfs", b"ramfs", b"overlay"):
        raise RuntimeError("root filesystem is not RAM-backed")
    if (entries[b"/"][0] != b"overlay"
            and entries.get(b"/etc/config", (None,))[0] not in (b"overlay", b"tmpfs")):
        raise RuntimeError("/etc/config is not mounted on the RAM overlay")
    for point, (fs_type, options) in entries.items():
        if fs_type != b"overlay":
            continue
        dirs = re.findall(rb"(?:^|,)(?:upperdir|workdir)=([^,]+)", options)
        if len(dirs) != 2 or not all(path.startswith(b"/overlay/") for path in dirs):
            raise RuntimeError(f"{point.decode()}: overlayfs upper or work directory is outside RAM")
    console.note("OpenWrt root and /overlay are RAM-backed")


def mtd(console):
    expected = []
    for line in (SEALED / "flash-layout.tsv").read_text().splitlines():
        words = line.split()
        if words[0].startswith("partition@"):
            _, name, start, length, protection = words
            if protection != "read-only":
                raise ValueError("sealed layout contains a writable MTD partition")
            expected.append((name, int(start, 16), int(length, 16)))
    out = shell(console, 'cat /proc/mtd; for n in $(seq 0 10); do '
                         'd=/sys/class/mtd/mtd$n; test -c "/dev/mtd${n}ro" || exit 1; '
                         'printf "MTD%s %s %s %s %s\\n" "$n" "$(cat "$d/name")" '
                         '"$(cat "$d/offset")" "$(cat "$d/size")" "$(cat "$d/flags")"; done')
    rows = re.findall(rb'(?m)^mtd(\d+): [0-9a-f]+ [0-9a-f]+ "([^"]+)"\r?$', out)
    if rows != [(str(i).encode(), name.encode()) for i, (name, _, _) in enumerate(expected)]:
        raise RuntimeError("unexpected /proc/mtd partition count, names or order")
    row_pattern = rb"(?m)^MTD(\d+) (\S+) (\d+) (\d+) (0x[0-9a-f]+)\r?$"
    details = re.findall(row_pattern, out)
    if len(details) != len(expected) or len(details) != 11:
        raise RuntimeError("missing MTD partition flags")
    for i, row in enumerate(details):
        number, name, offset, size, flags = row
        if int(number) != i or (name.decode(), int(offset), int(size)) != expected[i] or int(flags, 16) & 0x400:
            raise RuntimeError(f"MTD partition {i} layout differs or MTD_WRITEABLE is set")
    console.note("Eleven Stage 7b-2 MTD partitions matched, all MTD_WRITEABLE bits clear")


def watchdog(console):
    start = shell(console, f'cat /proc/uptime /proc/sys/kernel/random/boot_id; '
                           f'cat {WATCHDOG}/identity {WATCHDOG}/state {WATCHDOG}/timeout {WDT_REGS}; '
                           'ubus call system watchdog; '
                           f'grep -qx DRIVER=dw_wdt {WATCHDOG}/device/uevent || exit 1; '
                           'for fd in /proc/1/fd/*; do target=$(readlink "$fd"); '
                           'case "$target" in /watchdog|/watchdog0|/dev/watchdog|/dev/watchdog0) '
                           'test -c "$fd" && echo "PID1_WATCHDOG $fd $target" && exit 0;; esac; done; exit 1')
    exact_output(start, b"active")
    control = re.search(rb"(?m)^cr\s*=\s*0x([a-f0-9]+)", start, re.I)
    torr = re.search(rb"(?m)^torr\s*=\s*0x([a-f0-9]+)", start, re.I)
    if not control or not int(control[1], 16) & 1 or not torr or int(torr[1], 16) != 0x0F:
        raise RuntimeError("live dw_wdt register CR/TORR differs from the board baseline")
    intervals = 47
    out = shell(console, f'i=0; while [ "$i" -le {intervals} ]; do '
                         f'printf "STAGE8A_WDT %s %s %s\\n" "$i" "$(cat {WATCHDOG}/timeleft)" '
                         f'"$(awk \'$1 == "ccvr" {{print $3}}\' {WDT_REGS})"; '
                         f'[ "$i" -eq {intervals} ] || sleep 1 || exit 1; i=$((i+1)); done; '
                         'cat /proc/uptime /proc/sys/kernel/random/boot_id', timeout=60)
    samples = [(int(i), int(seconds), int(count, 16)) for i, seconds, count in
               re.findall(rb"(?mi)^STAGE8A_WDT (\d+) (\d+) (0x[0-9a-f]+)\r?$", out)]
    if [i for i, _, _ in samples] != list(range(intervals + 1)) or any(s <= 0 for _, s, _ in samples):
        raise RuntimeError("watchdog time-left samples were incomplete or zero")
    reloads = sum(after > before for (_, _, before), (_, _, after) in zip(samples, samples[1:]))
    boot_ids = [re.findall(rb"(?m)^[a-f0-9-]{36}\r?$", data) for data in (start, out)]
    uptimes = [re.findall(rb"(?m)^(\d+\.\d+) \d+\.\d+\r?$", data) for data in (start, out)]
    if not boot_ids[0] or boot_ids[0] != boot_ids[1] or any(len(matches) != 1 for matches in uptimes):
        raise RuntimeError("Watchdog stable-boot evidence is incomplete")
    elapsed = float(uptimes[1][0]) - float(uptimes[0][0])
    if elapsed < 45:
        raise RuntimeError("Watchdog observation did not span the hardware timeout")
    console.note(f"PID 1 procd owns dw_wdt, with {reloads} sampled counter rises and {elapsed:.2f}s of stable uptime")


def check_cold(stage7, optical, data):
    ddm = data.rsplit(b"BOSA_DDM_SNAPSHOT", 1)[-1]
    rssi = re.findall(rb"(?m)^rx_rssi_adc=(0x[0-9a-f]{4})\r?$", ddm)
    if rssi not in ([b"0x0000"], [b"0x0001"]):
        raise RuntimeError(f"Cold optical RSSI is outside its observed zero-input floor: {rssi}")
    expected = {**stage7.DDM_FIELDS, b"rx_rssi_adc": rssi[0]}
    with patch.object(stage7, "DDM_FIELDS", expected):
        stage7.check_cold(optical, data)


def pie_isolation(console):
    # IFC lookup entry at offset 0x50020. Port eligibility occupies the upper halfword.
    lookup = shell(console, f"devmem {PIE_LOOKUP:#010x} 32")
    value = re.search(rb"(?m)^0x([0-9a-f]{8})\r?$", lookup, re.I)
    if not value or int(value[1], 16) & 0x10000 or not int(value[1], 16) & 0x04000000:
        raise RuntimeError("PIE ingress lookup did not show port 0 fenced and GEMAC2 eligible")
    console.note(f"PIE ingress lookup {PIE_LOOKUP:#010x}=0x{value[1].decode()}, port 0 excluded")


def board(console, optical, stage7, gemac, led_check=True):
    shell(console, "dmesg -n 4")
    shell(console, f'n=0; until test -s /etc/board.json && ip -4 address show dev {gemac} | '
                   "grep -qF '192.168.6.253/24' && pidof netifd >/dev/null; do "
                   '[ "$n" -lt 50 ] || exit 1; sleep 1; n=$((n+1)); done', timeout=60)
    verify_identity(console)
    mounts(console)
    mtd(console)
    shell(console, 'test -r /sys/kernel/debug/10128000.watchdog/registers || '
                   'mount -t debugfs debugfs /sys/kernel/debug')
    dmesg = shell(console, "dmesg", timeout=45)
    live_regions = {name.decode(): (int(start, 16), int(end, 16) + 1) for start, end, name in
                    re.findall(rb"OF: reserved mem: 0x([0-9a-f]+)\.\.0x([0-9a-f]+)[^\n]* ([\w@-]+)\r?$",
                               dmesg, re.M)}
    if live_regions != RESERVED:
        raise RuntimeError(f"running DT reserved-memory layout differs: {live_regions}")
    for marker in (b"PIE port 10, MDIO0 PHY 3 id 20669a22", b"PIE port 11, MDIO0 PHY 4 id 20669a22"):
        if marker not in dmesg:
            raise RuntimeError("missing expected HBMB PHY from kernel boot log")
    if stage7.KERNEL_FAILURE.search(dmesg):
        raise RuntimeError("kernel log contains a board-level crash, interrupt or watchdog fault")
    eth = f"/sys/class/net/{gemac}"
    shell(console, f'test "$(cat {eth}/carrier)" = 1 && test "$(cat {eth}/speed)" = 1000 && '
                   f'test "$(cat {eth}/duplex)" = full && ip -4 address show dev {gemac} | '
                   "grep -F '192.168.6.253/24' && "
                   f"ethtool {gemac} && ubus call network.interface dump && "
                   "test -s /etc/board.json && cat /etc/board.json && pidof netifd")
    guard = lambda command: shell(console, command)
    stage7.check_log(optical, stage7.kernel_log(guard))
    optical.optical_registry(guard)
    for index in range(6):
        console.note(f"Cold PON/DDM sample {index + 1}")
        check_cold(stage7, optical, stage7.collect_cold(optical, guard, pause=bool(index)))
    pie_isolation(console)
    if led_check:
        for name in ("power", "wlan", "pon", "los"):
            led = f"/sys/class/leds/hbmb:{name}"
            shell(console, f'd={led}; old=$(sed -n "s/.*\\[\\([^]]*\\)\\].*/\\1/p" "$d/trigger"); '
                           'level=$(cat "$d/brightness"); test -n "$old" && test -n "$level" || exit 1; '
                           'echo "led=$d trigger=$old brightness=$level"; '
                           'trap \'echo "$level" >"$d/brightness"; echo "$old" >"$d/trigger"\' EXIT; '
                           'echo none >"$d/trigger" && echo 0 >"$d/brightness" && '
                           'test "$(cat "$d/brightness")" = 0 && '
                           'echo 1 >"$d/brightness" && test "$(cat "$d/brightness")" = 1')
    watchdog(console)
    console.note("Stage 8a OpenWrt RAM, board and cold PON checks completed")


def verify_backups():
    backup = ROOT / "backup"
    manifest = hashes(backup / "SHA256SUMS.txt")
    expected = {}
    for number, name in AUDIT.items():
        path = backup / f"{name}.bin"
        digest = sha256(path)
        if digest != manifest.get(path.name):
            raise RuntimeError(f"backup SHA-256 mismatch: {path.name}")
        expected[number] = digest
    return expected


def audit(console, expected):
    mtd(console)
    for number, digest in expected.items():
        path = f"/dev/mtd{number}ro"
        out = shell(console, f"sha256sum {path}", timeout=150)
        exact_output(out, f"{digest}  {path}".encode())
        console.note(f"{AUDIT[number]} read via {path} matches backup SHA-256")


def return_to_uboot(console, ram):
    console.send(b"reboot -f\r", "Return RAM-booted OpenWrt to U-Boot")
    console.wait_for(ram.UBOOT, 55, stop_autoboot=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("inspect", "preflight", "boot", "collect", "audit-return"))
    parser.add_argument("--directory", type=Path, default=ARCHIVE / "openwrt-hsan-tiangong1-initramfs-5")
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--kernel", default="uImage")
    parser.add_argument("--dtb", default="hsan-tiangong1.dtb")
    parser.add_argument("--initrd", default="uInitrd")
    parser.add_argument("--gemac", default="eth1")
    parser.add_argument("--log", type=Path)
    parser.add_argument("--no-fiber-confirmed", action="store_true")
    args = parser.parse_args()
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", args.gemac):
        parser.error("invalid GEMAC2 Linux interface")
    if args.action in ("inspect", "boot"):
        files = images(args)
    if args.action == "inspect":
        return
    if args.action in ("boot", "collect") and not args.no_fiber_confirmed:
        parser.error("confirm the bench fiber is disconnected")
    if args.log is None or not args.log.resolve().is_relative_to(OUT.resolve()) or args.log.exists():
        parser.error("--log must name a new file under analysis/stage8a_openwrt_ram")
    args.log.parent.mkdir(parents=True, exist_ok=True)
    ram = load("stage8a_ram_boot", "tools/ram_boot.py")
    optical = load("stage8a_cold_optics", "port/stage7a3_pon_bosa/qualify-stage7a3.py")
    stage7 = load("stage8a_stage7b2_checks", "port/stage7b2_pon_rx/qualify-pon-gpon-rx.py")

    if args.action == "boot":
        args.log.touch(exist_ok=False)
        with tempfile.TemporaryDirectory(prefix="stage8a-tftp-") as tmp:
            temp = Path(tmp)
            staged = tuple(Path(shutil.copyfile(file, temp / file.name)) for file in files)
            with ram.ram_session(temp, args.log) as console:
                uboot_check(console, ram, optical)
                boot(console, staged)
                board(console, optical, stage7, args.gemac)
    elif args.action == "audit-return":
        expected = verify_backups()
        returned = False
        try:
            with uart(ram, args.log) as console:
                linux_prompt(console)
                verify_identity(console)
                mounts(console)
                try:
                    audit(console, expected)
                finally:
                    return_to_uboot(console, ram)
                    returned = True
        finally:
            if returned:
                with uart(ram, args.log, append=True) as console:
                    uboot_check(console, ram, optical, memory=False)
                    console.note("The U-Boot prompt, GPIO A[2] and watchdog were independently verified")
    else:
        with uart(ram, args.log) as console:
            if args.action == "preflight":
                uboot_check(console, ram, optical)
            else:
                linux_prompt(console)
                board(console, optical, stage7, args.gemac)


if __name__ == "__main__":
    main()
