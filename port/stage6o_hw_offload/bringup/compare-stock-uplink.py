"""Read uplink counters on the archived FMC-disabled stock RAM fixture."""

import argparse
from concurrent.futures import ThreadPoolExecutor, wait
from getpass import getpass
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import re
import sys
from unittest.mock import patch


sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TFTP = ROOT / "tftp"
OUT = ROOT / "analysis/stage6o_hw_offload"
IMAGE = TFTP / "stage6h_hw_offload/stage2/stock-evidence"


def load(name, file):
    spec = spec_from_file_location(name, file)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--password-stdin", action="store_true")
    parser.add_argument("--run", type=int, required=True)
    args = parser.parse_args()
    if args.run < 1:
        parser.error("use a positive run number")
    tag = f"stock510-uplink-{args.run}"
    if any(OUT.glob(f"{tag}-*")):
        parser.error("use a fresh run number")
    password = (sys.stdin.readline().rstrip("\r\n") if args.password_stdin else
                getpass("Linux fixture SSH password: "))
    evidence = load("stage6o_stock_evidence", ROOT / "port/stage6h_hw_offload/stage2/stock-evidence.py")
    counters = load("stage6o_stock_registers", HERE / "uplink_counters.py")
    stock, previous, forward = evidence.stock, evidence.previous, evidence.forward
    helper_hash = stock.verify_manifest(IMAGE, "SHA256SUMS")["watchdog-proof"].encode()
    base_reader = TFTP / "stage6d_wifi/stock/tx-peek"
    reader_manifest = stock.verify_manifest(base_reader.parent, "SHA256SUMS")
    reader_hash = reader_manifest[base_reader.name].encode()

    def guarded(console, command, timeout=18, required=True):
        if re.search(r"(?<![a-z0-9_-])iw(?![a-z0-9_-])", command):
            raise RuntimeError("Unexpected stock wireless query")
        control = ('test "$(cat /sys/firmware/devicetree/base/fmc@102a0000/status)" = disabled && '
                   '''test "$(cat /proc/mtd)" = 'dev:    size   erasesize  name' && '''
                   'test "$(devmem 0x10128000 32)" = 0x00000001 && '
                   '{ case "$(devmem 0x10128004 32)" in 0x0000000[fF]) true;; *) false;; esac; } && printf . >&9 && ')
        return evidence.stock_shell(console, control + "{ " + command + "; }", timeout, required)

    def stock_preflight(console):
        stock.stock_checks(console)
        evidence.stock_shell(console, "/bin/stock-wifi base", timeout=18)
        identity = evidence.stock_shell(console, "sha256sum /bin/watchdog-proof; cat /sys/class/watchdog/watchdog0/device/uevent")
        if helper_hash + b"  /bin/watchdog-proof" not in identity or b"DRIVER=dw_wdt" not in identity.splitlines():
            raise RuntimeError("Stock watchdog driver or archived ioctl probe differs")
        output = evidence.stock_shell(console, "test -c /dev/watchdog && exec 9>/dev/watchdog && "
                                      "(/bin/watchdog-proof --arm || true) && sleep 2 && "
                                      "(/bin/watchdog-proof || true) && printf . >&9 && "
                                      "(/bin/watchdog-proof || true)")
        readings = [(int(timeout), int(left)) for timeout, left in re.findall(
            rb"(?m)^watchdog_timeout=(\d+) watchdog_timeleft=(\d+)\r?$", output)]
        if (output.count(b"watchdog_identity=Synopsys DesignWare Watchdog") != 3 or len(readings) != 3 or
                len({timeout for timeout, _ in readings}) != 1 or
                not all(0 < left <= timeout <= 45 for timeout, left in readings) or
                not readings[1][1] < readings[2][1]):
            raise RuntimeError("Stock watchdog ioctl readback did not show a live keepalive")

    def stock_ap_shell(console, command, *params, **kwargs):
        command = command.replace("create wlan0 ap 2g", "create wlan0 ap 5g")
        command = command.replace("'hw_mode=g' 'channel=6'", "'hw_mode=a' 'channel=149' 'country_code=CN' "
                                  "'ieee80211d=1' 'ieee80211ac=1' 'ht_capab=[HT40+]' "
                                  "'vht_oper_chwidth=1' 'vht_oper_centr_freq_seg0_idx=155' "
                                  "'he_oper_chwidth=1' 'he_oper_centr_freq_seg0_idx=155'")
        command = command.replace(" hostapd -d /tmp/hostapd.conf", " /bin/hostapd-stock -d /tmp/hostapd.conf")
        command = command.replace("iw dev", "printf 'addr %s\\n' \"$(cat /sys/class/net/wlan0/address)\"")
        command = command.replace("/tmp/wlan-dhcp.log 2>&1 &)",
                                  "/tmp/wlan-dhcp.log 2>&1 & echo $! >/tmp/stage6g-dhcp.pid)")
        return guarded(console, command, *params, **kwargs)

    def measure(console):
        previous.wait_for_lease(console, guarded)
        ba_trace = guarded(console, "echo 0 >/sys/kernel/tracing/tracing_on && "
                           "grep -F 'woe_ba_add:' /sys/kernel/tracing/trace || true")
        port = forward.select_port(console, guarded)
        guarded(console, "kill $(cat /tmp/stage6g-dhcp.pid) && ip addr del 192.168.77.1/24 dev wlan0 && "
                f"/bin/brctl-stock addbr offlab && /bin/brctl-stock addif offlab {port} && "
                "/bin/brctl-stock addif offlab wlan0 && ip link set offlab up && /bin/brctl-stock show")
        original = forward.PEER_SCRIPT
        stages = "(('warmup-wlan-to-lan', warmup), ('warmup-lan-to-wlan', warmup),\n" \
                 "                             ('wlan-to-lan', length), ('lan-to-wlan', length))"
        if original.count(stages) != 1:
            raise RuntimeError("Could not isolate the stock uplink phases")
        with patch.object(forward, "PEER_SCRIPT", original.replace(stages, "(('warmup-wlan-to-lan', warmup), ('wlan-to-lan', length))")):
            command = forward.peer_command(100 * 1024 * 1024)
        reads = " && ".join(f"/bin/tx-peek {address:#x} {size:#x}" for address, size in counters.REGIONS)
        reads = "cat /proc/uptime && grep '^cpu[01] ' /proc/stat && " + reads
        with ((OUT / f"{tag}-counters.txt").open("xb") as report,
              forward.remote.connect(password) as client, client.get_transport().open_session(timeout=5) as channel,
              ThreadPoolExecutor(max_workers=1) as worker):
            report.write(b"[Association RX BA mailbox]\n" + ba_trace + b"\n")
            forward.remote.PinnedHostKey().missing_host_key(client, forward.remote.HOST,
                                                            client.get_transport().get_remote_server_key())
            channel.set_combine_stderr(True)
            channel.exec_command(command)
            channel.sendall((password + "\n").encode())
            channel.shutdown_write()
            forward.wait_peer(channel, report, b"REFERENCE_READY")

            def transfer(length):
                pending = worker.submit(forward.transfer, "wlan-to-lan", length)
                while not wait([pending], timeout=1).done:
                    guarded(console, "true")
                return pending.result()

            transfer(2 * 1024 * 1024)
            report.write(b"\n[before-wlan-to-lan]\n" + guarded(console, reads))
            count, digest, _ = transfer(100 * 1024 * 1024)
            report.write(b"\n[after-wlan-to-lan]\n" + guarded(console, reads))
            output = forward.wait_peer(channel, report)
            result = re.search(rb"(?m)^wlan-to-lan (\d+) ([0-9a-f]{64}) ([\d.]+)$", output)
            if not result or count != 100 * 1024 * 1024 or int(result[1]) != count or result[2].decode() != digest:
                raise RuntimeError("Stock uplink length or SHA-256 differed across endpoints")
            report.write(f"\nStock WOE uplink {count} bytes SHA-256 {digest} {count * 8 / float(result[3]) / 1e6:.3f} Mb/s\n".encode())
        return True

    associate = stock.stock_windows_session
    try:
        with (stock.ram_session(TFTP, OUT / f"{tag}-board.log") as console,
              patch.object(previous, "TFTP", TFTP), patch.object(previous, "stock_read", guarded)):
            previous.return_to_bootloader(console)
            console.transfer = lambda address, path: previous.transfer(console, address, path)
            try:
                stock.boot(console, IMAGE, previous.STOCK_FILES, stock.STOCK_INITIAL, stock=True)
                stock_preflight(console)
                result = guarded(console, "sha256sum /bin/tx-peek && devmem 0x10128004 32 && cat /proc/mounts")
                if reader_hash + b"  /bin/tx-peek" not in result or b"0x0000000f" not in result.lower():
                    raise RuntimeError("Stock watchdog TOP or verified register reader is missing")
                if re.search(rb"(?m)^(?:/dev/(?:mtd|ubi)|ubi\d+:)", result):
                    raise RuntimeError("Stock RAM loaded a flash-backed mount")
                guarded(console, "dmesg -n 1")
                guarded(console, "/bin/stock-wifi transport", timeout=32)
                evidence.reference.load_stock_lan(console)
                guarded(console, "/bin/stock-wifi host woe", timeout=32)
                guarded(console, 'test "$(cat /sys/module/wifi_host/parameters/g_close_np_flag)" = 0')
                guarded(console, "mount -t tracefs tracefs /sys/kernel/tracing && "
                        "echo 0 >/sys/kernel/tracing/tracing_on")
                with patch.object(evidence, "read", guarded):
                    evidence.probe(console, "woe_ba_add", "p:@EVENT@ hi_lsw_woe:hi_woe_add_user_rx_ba "
                                   "peer=%r0:u16 tid=%r1:u8 ba=%r2:x32")
                guarded(console, "echo >/sys/kernel/tracing/trace && echo 1 >/sys/kernel/tracing/tracing_on")
                with (patch.object(stock, "stock_shell", stock_ap_shell),
                      patch.object(stock, "stock_windows_session",
                                   lambda tty, ssid, bssid, key, _: associate(tty, ssid, bssid, key, measure))):
                    stock.stock_ap(console, False, False, False)
            finally:
                stock.stop_stock(console)
    finally:
        with stock.ram_session(TFTP, OUT / f"{tag}-uboot-confirmed.log") as console:
            console.send(b"\x03", "Independently verify the U-Boot prompt")
            console.wait_for(stock.UBOOT, 5, stop_autoboot=True)


if __name__ == "__main__":
    main()
