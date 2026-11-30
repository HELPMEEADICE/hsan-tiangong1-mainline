"""Run the stock HBMB kernel from RAM and audit NAND from mainline on exit."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
from zlib import crc32

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from ram_boot import SHELL, UBOOT, add_connection_arguments, ram_session
from stage2 import reboot, shell, watchdog_open
from stage3 import PARTITIONS, verify_manifest, verify_partitions
import stage6_wifi as windows
from tx_snapshot import capture


STOCK_ARGS = "console=ttyAMA0,115200 earlycon cma=0 rdinit=/bin/sh init=/bin/sh root=/dev/ram0 ro panic=5"
STOCK_SHELL = rb"HBMB-stock510# "
STOCK_INITIAL = rb"(?m)^(?:/ )?# "
STATUS = rb"(?m)^HBMB_STOCK_STATUS:(\d+)\r?\n"
LOG = ROOT / "analysis/stage6c_wifi/board.log"
TRACING = "/sys/kernel/tracing"
STOCK_FILES = ("stock510.uImage", "stock510-isolated.dtb", "stock510.uInitrd")
MAINLINE_FILES = ("uImage-hbmb-stage6b-wifi", "hsan-tiangong1-hbmb-stage6b-wifi.dtb", "uInitrd-hbmb-stage6b-wifi")


def boot(console, args, directory, files, expect, stock=False):
    for command in (
        f"setenv ipaddr {args.board_ip}", f"setenv serverip {args.host_ip}", "setenv autostart no",
        "setenv fdt_high 0xffffffff", "setenv initrd_high 0xffffffff",
        "setenv bootargs " + (STOCK_ARGS if stock else ""),
    ):
        console.uboot(command)
    for address, filename in zip((0x86000000, 0x85800000, 0x87000000), files, strict=True):
        console.transfer(address, directory / filename)
    boot_args = "0x86000000 0x87000000 0x85800000"
    output = console.uboot(f"bootm start {boot_args}", 15)
    if any(marker not in output for marker in (
        b"Booting kernel from Legacy Image", b"RAMDisk", b"Booting using the fdt blob"
    )) or output.count(b"Verifying Checksum ... OK") < 2:
        raise RuntimeError("U-Boot did not verify the explicit RAM kernel and initrd")
    console.send(f"bootm {boot_args}\r".encode(), f"bootm {boot_args}")
    return console.wait_for(expect, 45, stop_autoboot=True)


def stock_shell(console, command, timeout=12, required=True):
    console.send((command + "; printf 'HBMB_%s:%d\\n' STOCK_STATUS \"$?\"\r").encode(), command)
    output = console.wait_for(STATUS + STOCK_SHELL, timeout, stop_autoboot=True)
    if required and re.search(STATUS, output)[1] != b"0":
        raise RuntimeError(f"Stock shell command failed: {command}")
    return output


def stock_checks(console):
    console.send(b"export PS1='HBMB-stock510# '; export PATH=/bin:/usr/bin\r", "Set stock RAM prompt and PATH")
    console.wait_for(rb"(?m)^" + STOCK_SHELL, 5, stop_autoboot=True)
    stock_shell(console, "mount -t proc proc /proc && mount -t sysfs sysfs /sys && mount -t devtmpfs devtmpfs /dev")
    output = stock_shell(console, "cat /proc/version /proc/cmdline /proc/mtd /proc/mounts; "
                         "hexdump -C /sys/firmware/devicetree/base/fmc@102a0000/status; ls -l /dev/watchdog* || true")
    if (b"Linux" not in output or b"5.10.0" not in output or
            b"rdinit=/bin/sh" not in output or b"disabled" not in output or
            re.search(rb"(?m)^mtd\d+:|^/dev/(?:mtd|ubi)", output)):
        raise RuntimeError("Stock RAM isolation evidence is incomplete")
    watchdog = stock_shell(console, "devmem 0x10128000 32; devmem 0x10128008 32")
    words = re.findall(rb"(?mi)^0x([0-9a-f]{8})\r?$", watchdog)
    if len(words) != 2 or not int(words[0], 16) & 1:
        raise RuntimeError("Stock watchdog was not enabled by U-Boot")
    stock_shell(console, "devmem 0x1012800c 32 0x76 && devmem 0x10128008 32")


def stop_stock(console):
    console.send(b"reboot -f\r", "reboot -f (stock RAM shell)")
    return console.wait_for(UBOOT, 55, stop_autoboot=True)


def stock_windows_session(console, ssid, bssid, password, callback):
    profile = f"Tiangong1-stock-{secrets.token_hex(4)}"
    xml = f"""<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
  <name>{profile}</name>
  <SSIDConfig><SSID><name>{ssid}</name></SSID><nonBroadcast>true</nonBroadcast></SSIDConfig>
  <connectionType>ESS</connectionType><connectionMode>manual</connectionMode>
  <MSM><security><authEncryption><authentication>WPA2PSK</authentication><encryption>AES</encryption>
  <useOneX>false</useOneX></authEncryption><sharedKey><keyType>passPhrase</keyType>
  <protected>false</protected><keyMaterial>{password}</keyMaterial></sharedKey></security></MSM>
</WLANProfile>"""

    def wlan(*args):
        result = subprocess.run(("netsh", "wlan", *args), capture_output=True, timeout=8, check=True)
        return result.stdout

    with TemporaryDirectory(prefix="hbmb-stock-ap-") as temp:
        config = Path(temp) / "stock-profile.xml"
        config.write_text(xml, encoding="ascii")
        console.record(wlan("add", "profile", f"filename={config}", "user=current"))
        try:
            console.record(wlan("connect", f"name={profile}", f"ssid={ssid}"))
            for _ in range(22):
                status = wlan("show", "interfaces")
                result = stock_shell(console, "printf . >&9; grep 'pairwise key handshake completed' "
                                     "/tmp/hostapd.log | tail -n 1; sleep 1")
                if (b"AX211" in status and bssid.lower() in status.lower() and ssid.encode() in status
                        and re.search(rb"(?m)^wlan0: STA .*pairwise key handshake completed", result)):
                    console.record(status)
                    return callback(console)
            raise RuntimeError("AX211 association and stock WPA2 handshake were not both observed")
        finally:
            console.record(wlan("delete", "profile", f"name={profile}"))


def start_ipc_trace(console):
    # Trace only startup, station and TX-ring configuration events.
    events = (12, 41, 59, 60, 63, 64, 65, 76, 115, 800, 2002, 2003, 2005)
    event_filter = " || ".join(f"id == {event}" for event in events)
    stock_shell(console, f"printf . >&9; mount -t tracefs tracefs {TRACING} && "
                "echo 'p:stage6c/hcc wifi_plat:hcc_msg_tx type=+0(+280(%r0)):x8 vap=+3(+280(%r0)):u8 "
                "size=+4(+280(%r0)):u16 id=+6(+280(%r0)):u16 "
                "w0=+12(+280(%r0)):x32 w1=+16(+280(%r0)):x32 w2=+20(+280(%r0)):x32' "
                f">{TRACING}/kprobe_events && echo '{event_filter}' >{TRACING}/events/stage6c/hcc/filter && "
                f"echo 1 >{TRACING}/events/stage6c/hcc/enable && echo 1 >{TRACING}/tracing_on")


def stock_ap(console, cpu, trace_control, trace_ipc, output):
    ssid = "Tiangong1-Stock510-" + secrets.token_hex(2)
    password = secrets.token_hex(12)
    port = windows.TCP_PORT
    ap, station = windows.AP_ADDRESS, windows.CLIENT_ADDRESS
    local_mac = (b"\x02" + secrets.token_bytes(5)).hex(":")
    stock_shell(console, "printf . >&9; echo 'Hisilicon0 create wlan0 ap 2g' >/sys/hisys/hipriv && "
                f"test -d /sys/class/net/wlan0 && ip link set dev wlan0 address {local_mac} && iw dev")
    settings = (
        "interface=wlan0", "driver=nl80211", f"ssid={ssid}", "hw_mode=g", "channel=6",
        "ieee80211n=1", "ieee80211ax=1", "wmm_enabled=1", "auth_algs=1",
        "ctrl_interface=/tmp/hostapd", "wpa=2", "wpa_key_mgmt=WPA-PSK", "rsn_pairwise=CCMP",
    )
    config = " ".join(f"'{line}'" for line in settings)
    stock_shell(console, f"printf . >&9; umask 077; printf '%s\\n' {config} >/tmp/hostapd.conf; stty -echo")
    console.send((f"printf '%s\\n' wpa_passphrase={password} >>/tmp/hostapd.conf; "
                  "stty echo; printf 'HBMB_%s:%d\\n' STOCK_STATUS \"$?\"\r").encode(),
                 "Install ephemeral stock AP credential")
    console.wait_for(STATUS + STOCK_SHELL, 5, stop_autoboot=True)
    outcome = stock_shell(console, "printf . >&9; hostapd -d /tmp/hostapd.conf </dev/null "
                          ">/tmp/hostapd.log 2>&1 & sleep 3; cat /tmp/hostapd.log; iw dev", 14)
    if b"AP-ENABLED" not in outcome:
        outcome = stock_shell(console, "printf . >&9; /bin/hostapd-stock -h 2>&1 | head -n 30; "
                              "/bin/hostapd-stock -d /tmp/hostapd.conf </dev/null >/tmp/hostapd.log 2>&1 & "
                              "sleep 3; cat /tmp/hostapd.log; iw dev", 14)
        if b"AP-ENABLED" not in outcome:
            raise RuntimeError("Stock wlan0 did not reach AP-ENABLED")
    bssid = re.search(rb"(?mi)^\s*addr ([0-9a-f:]{17})\s*$", outcome)
    if not bssid:
        raise RuntimeError("Stock AP BSSID is missing")
    stock_shell(console, f"printf . >&9; ip addr add {ap}/24 dev wlan0 && "
                f"printf '%s\\n' 'interface wlan0' 'start {station}' 'end {station}' "
                "'max_leases 1' 'option subnet 255.255.255.0' 'option lease 600' "
                "'lease_file /tmp/wlan.leases' 'pidfile /tmp/wlan-dhcp.pid' >/tmp/wlan-dhcp.conf && "
                ": >/tmp/wlan.leases && (udhcpd -f /tmp/wlan-dhcp.conf </dev/null >/tmp/wlan-dhcp.log 2>&1 &)")

    def guarded_read(tty, command):
        return stock_shell(tty, "printf . >&9 && " + command, 18)

    def verify_traffic(tty):
        if trace_ipc:
            return
        for _ in range(12):
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                try:
                    probe.bind((station, 0))
                    break
                except OSError:
                    stock_shell(tty, "printf . >&9; sleep 1")
        else:
            stock_shell(tty, "cat /tmp/wlan-dhcp.log; ip link show dev wlan0")
            raise RuntimeError("AX211 did not obtain its isolated DHCP lease")
        stock_shell(tty, "printf . >&9; dmesg -n 1; ip link show dev wlan0")
        filename = "stock510-cpu-snapshot.txt" if cpu else "stock510-snapshot.txt"
        if trace_control:
            filename = "stock510-cpu-enqueue.txt"
        with (output / filename).open("w", encoding="ascii") as report:
            report.write(f"Stock Linux 5.10, {'CPU' if cpu else 'WOE'} TX, WPA2-PSK/CCMP, channel 6, RAM initramfs\n")
            before = capture(report, tty, guarded_read, "associated idle")
            if trace_control:
                tracing = "/sys/kernel/tracing"
                fetch = " ".join(f"h{i}={i - 20:+d}(+280(%r2)):x32" for i in range(0, 20, 4))
                stock_shell(tty, "printf . >&9; mount -t tracefs tracefs " + tracing + " && "
                            f"echo 'p:stage6c/msdu wifi_host:tg1_set_tx_msdu_info_ring addr=+0(%r1):x32 "
                            f"len=+4(%r1):u32 {fetch}' >{tracing}/kprobe_events && "
                            f"echo 1 >{tracing}/events/stage6c/msdu/enable && echo 1 >{tracing}/tracing_on")
            stock_shell(tty, "printf . >&9; dd if=/dev/zero of=/tmp/stock-tx.bin bs=1M count=4 && "
                        f"(bench-tcp {ap} {port} /tmp/stock-tx.bin 5 </dev/null >/tmp/bench-tcp.log 2>&1 &)")

            def receive():
                with socket.create_connection((ap, port), 12, (station, 0)) as peer:
                    peer.settimeout(12)
                    count = 0
                    while buffer := peer.recv(65536):
                        count += len(buffer)
                    return count

            with ThreadPoolExecutor(max_workers=1) as worker:
                result = worker.submit(receive)
                stock_shell(tty, "printf . >&9; sleep 2; ip link show dev wlan0")
                if trace_control:
                    trace = stock_shell(tty, f"printf . >&9; echo 0 >{tracing}/tracing_on; "
                                        f"head -n 35 {tracing}/trace")
                    report.write("\n[Stock enqueue entry before MAC] \n" + trace.decode(errors="backslashreplace"))
                active = capture(report, tty, guarded_read, "board to AX211 TCP active")
                while not result.done():
                    stock_shell(tty, "printf . >&9; sleep 2")
                count = result.result()
            after = capture(report, tty, guarded_read, "after TCP drain")
            report.write(f"AX211 TCP bytes={count}\n")
            advanced = any(any(values[1]) and values[1] != before.get(key, (0, (0, 0, 0, 0)))[1]
                           for sample in (active, after) for key, values in sample.items())
            report.write(f"MAC consumer advanced={advanced}\n")
            if count != 4 * 1024 * 1024 or not advanced:
                raise RuntimeError("Stock TCP delivery or native MAC consumer advance not established")
            return True

    try:
        windows.request_windows_scan(console)
        stock_windows_session(console, ssid, bssid[1], password, verify_traffic)
    finally:
        if trace_ipc:
            trace = stock_shell(console, f"printf . >&9; echo 0 >{TRACING}/tracing_on; cat {TRACING}/trace", 15)
            (output / "stock510-cpu-ipc.txt").write_bytes(trace)


def nand_audit(console, hashes, all_partitions=False):
    verify_partitions(console)
    flags = shell(console, "for n in 0 1 2 3 4 5 6 7 8 9 10; do cat /sys/class/mtd/mtd$n/flags; done")
    values = re.findall(rb"(?m)^0x([0-9a-fA-F]+)\r?$", flags)
    if len(values) != 11 or any(int(value, 16) & 0x400 for value in values):
        raise RuntimeError("Expected eleven MTD partitions without MTD_WRITEABLE")
    selected = range(len(PARTITIONS)) if all_partitions else (3, 7, 9, 10)
    for index in selected:
        name = PARTITIONS[index][0]
        path = f"/dev/mtd{index}ro"
        output = f"/tmp/nand-{name}.sha256"
        shell(console, f"printf . >&9; (sha256sum {path} >{output}; echo $? >{output}.status) </dev/null & true")
        for _ in range(100):
            result = shell(console, f"printf . >&9; if test -f {output}.status; then cat {output} {output}.status; "
                           "else sleep 2; fi", 7)
            expected = hashes[name + ".bin"].encode()
            if re.search(rb"(?m)^" + expected + rb"\s+" + path.encode() + rb"\r?\n0\r?$", result):
                console.note(f"NAND SHA-256 matches backup for {name}")
                break
            if re.search(rb"(?m)^[0-9a-f]{64}\s+" + path.encode(), result):
                raise RuntimeError(f"NAND SHA-256 mismatch reading {name}")
        else:
            raise RuntimeError(f"NAND SHA-256 read did not complete for {name}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    add_connection_arguments(parser)
    parser.add_argument("--tftp-root", type=Path, default=ROOT / "tftp",
                        help="parent of stage6c_wifi and stage6b_wifi artifact directories")
    parser.add_argument("--backup", type=Path, default=ROOT / "backup", help="directory with NAND SHA256SUMS.txt")
    parser.add_argument("--log", type=Path, default=LOG, help="console log and directory for stock snapshots")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--audit-only", action="store_true")
    mode.add_argument("--boot-only", action="store_true", help="verify stock isolation before module load")
    mode.add_argument("--capture", action="store_true", help="associate AX211 and sample stock traffic")
    parser.add_argument("--cpu", action="store_true", help="load stock wifi_host with g_close_np_flag=1")
    parser.add_argument("--all-partitions", action="store_true", help="compare all 11 read-only NAND partitions")
    parser.add_argument("--trace-control", action="store_true", help="sample stock CPU TX before handoff to the MAC")
    parser.add_argument("--trace-ipc", action="store_true", help="capture the stock CPU control messages through association")
    args = parser.parse_args()
    if args.host_ip == args.board_ip:
        parser.error("--host-ip and --board-ip must be distinct")
    if (args.trace_control or args.trace_ipc) and not (args.cpu and args.capture):
        parser.error("tracing requires --capture --cpu")
    if args.trace_control and args.trace_ipc:
        parser.error("use one tracing mode per RAM boot")
    stock = args.tftp_root / "stage6c_wifi"
    mainline = args.tftp_root / "stage6b_wifi"
    if not args.audit_only and not set(STOCK_FILES).issubset(verify_manifest(stock, "SHA256SUMS")):
        parser.error("stock artifact manifest must include the kernel, isolated DTB and initramfs")
    if not set(MAINLINE_FILES).issubset(verify_manifest(mainline, "SHA256SUMS")):
        parser.error("mainline artifact manifest must include the Stage 6b kernel, DTB and initramfs")
    hashes = dict(reversed(line.split()) for line in (args.backup / "SHA256SUMS.txt").read_text().splitlines())
    if any(not re.fullmatch(r"[0-9a-f]{64}", hashes.get(name + ".bin", "")) for name, _, _ in PARTITIONS):
        parser.error("the NAND backup manifest must contain a valid SHA-256 for each partition")
    args.log.parent.mkdir(parents=True, exist_ok=True)
    with ram_session(args.tftp_root, args.log, args.serial_port, args.host_ip) as console:
        console.send(b"\x03", "U-Boot prompt probe")
        console.wait_for(UBOOT, 4, stop_autoboot=True)
        # U-Boot TFTP requests use relative paths under the read-only server root.
        def transfer(address, image):
            result = console.uboot(f"tftpboot 0x{address:08x} {image.relative_to(args.tftp_root).as_posix()}", 35)
            data = image.read_bytes()
            if not re.search(rb"Bytes transferred = " + str(len(data)).encode() + rb"\b", result):
                raise RuntimeError(f"RAM length mismatch for {image.name}")
            result = console.uboot(f"crc32 0x{address:08x} 0x{len(data):x}")
            if not re.search(rb"==> " + f"{crc32(data):08x}".encode() + rb"\b", result, re.I):
                raise RuntimeError(f"RAM CRC32 mismatch for {image.name}")
        console.transfer = transfer
        error = None
        if not args.audit_only:
            try:
                boot(console, args, stock, STOCK_FILES, STOCK_INITIAL, stock=True)
                try:
                    stock_checks(console)
                    if not args.boot_only:
                        stock_shell(console, "/bin/stock-wifi base", timeout=17)
                        stock_shell(console, "test -c /dev/watchdog && exec 9>/dev/watchdog && printf . >&9")
                        path = "cpu" if args.cpu else "woe"
                        if args.trace_ipc:
                            stock_shell(console, "printf . >&9 && /bin/stock-wifi transport", 18)
                            start_ipc_trace(console)
                        mode = "host" if args.trace_ipc else "wifi"
                        wifi = stock_shell(console, f"printf . >&9 && dmesg -n 8 && /bin/stock-wifi {mode} {path}",
                                           timeout=32, required=False)
                        stock_shell(console, "printf . >&9; cat /sys/module/wifi_host/parameters/g_close_np_flag; "
                                    "iw dev; ip link; dmesg | tail -n 90")
                        if re.search(STATUS, wifi)[1] != b"0":
                            raise RuntimeError("Stock Wi-Fi module setup failed; see the kernel log")
                        if args.capture:
                            stock_ap(console, args.cpu, args.trace_control, args.trace_ipc, args.log.parent)
                finally:
                    stop_stock(console)
            except Exception as exception:
                error = exception
                console.note(str(exception))
                console.send(b"\x03\r", "Recover a fresh bootloader prompt")
                console.wait_for(UBOOT, 55, stop_autoboot=True)

        boot(console, args, mainline, MAINLINE_FILES, rb"(?m)^" + SHELL)
        try:
            watchdog_open(console)
            nand_audit(console, hashes, args.all_partitions)
        finally:
            reboot(console)
        if error:
            raise error


if __name__ == "__main__":
    main()
