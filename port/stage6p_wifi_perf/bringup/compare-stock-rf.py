"""Collect AX211 channel-149 RSSI from the verified FMC-disabled stock RAM image."""

import argparse
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import re
import sys
from time import monotonic, sleep
from unittest.mock import patch

sys.dont_write_bytecode = True
from ax211_link import LinkSampler


ROOT = Path(__file__).resolve().parents[3]
TFTP = ROOT / "tftp"
OUT = ROOT / "analysis/stage6p_wifi_perf"
IMAGE = TFTP / "stage6h_hw_offload/stage2/stock-evidence"
RF_READ = " && ".join(("/bin/tx-peek 0x2309e840 0x20", "/bin/tx-peek 0x2309e864 0x0c",
                       "/bin/tx-peek 0x2309f6a4 0x120", "/bin/tx-peek 0x2309fd14 4"))
WDT = (
    'test "$(cat /sys/firmware/devicetree/base/fmc@102a0000/status)" = disabled && '
    '''test "$(cat /proc/mtd)" = 'dev:    size   erasesize  name' && '''
    "! grep -Eq '(^/dev/(mtd|ubi)|^ubi[0-9]+:| (ubifs|jffs2|squashfs) )' /proc/mounts && "
    'test "$(devmem 0x10128000 32)" = 0x00000001 && '
    '{ case "$(devmem 0x10128004 32)" in 0x0000000[fF]) true;; *) false;; esac; } && printf . >&9 && '
)


def load_evidence():
    path = ROOT / "port/stage6h_hw_offload/stage2/stock-evidence.py"
    spec = spec_from_file_location("stock_rf_evidence", path)
    evidence = module_from_spec(spec)
    spec.loader.exec_module(evidence)
    return evidence


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=int, required=True)
    parser.add_argument("--seconds", type=int, default=8, choices=range(1, 21), metavar="1-20")
    args = parser.parse_args()
    if args.run < 1:
        parser.error("use a positive run number")
    tag = f"stock510-rf-{args.run}"
    if any(OUT.glob(f"{tag}-*")):
        parser.error("use a fresh run number")

    evidence = load_evidence()
    stock, previous = evidence.stock, evidence.previous
    helper_hash = stock.verify_manifest(IMAGE, "SHA256SUMS")["watchdog-proof"].encode()
    readers = TFTP / "stage6d_wifi/stock"
    reader_hash = stock.verify_manifest(readers, "SHA256SUMS")["tx-peek"].encode()

    def guarded(console, command, timeout=18, required=True):
        if re.search(r"(?<![a-z0-9_-])iw(?![a-z0-9_-])", command):
            raise RuntimeError("Stock iw invocation in guarded command")
        return evidence.stock_shell(console, WDT + "{ " + command + "; }", timeout, required)

    def stock_ap_shell(console, command, *params, **kwargs):
        command = command.replace("create wlan0 ap 2g", "create wlan0 ap 5g")
        command = command.replace("'hw_mode=g' 'channel=6'", "'hw_mode=a' 'channel=149' 'country_code=CN' "
                                  "'ieee80211d=1' 'ieee80211ac=1' 'ht_capab=[HT40+]' "
                                  "'vht_oper_chwidth=1' 'vht_oper_centr_freq_seg0_idx=155' "
                                  "'he_oper_chwidth=1' 'he_oper_centr_freq_seg0_idx=155'")
        command = command.replace(" hostapd -d /tmp/hostapd.conf",
                                  " /bin/hostapd-stock -d /tmp/hostapd.conf")
        command = command.replace("iw dev", "printf 'addr %s\\n' \"$(cat /sys/class/net/wlan0/address)\"")
        return guarded(console, command, *params, **kwargs)

    associate = stock.stock_windows_session

    def collect(tty, ssid, bssid, password, _):
        def record(console):
            from subprocess import run

            interfaces = run(("netsh", "wlan", "show", "interfaces"), capture_output=True, timeout=7,
                             check=True).stdout
            guid = re.search(rb"(?mi)^\s*GUID\s*:\s*([0-9a-f-]{36})\s*$", interfaces)
            if not guid:
                raise RuntimeError("AX211 InterfaceGuid missing")
            guarded(console, 'printf \'%s\\n\' "channel=149 center=155 width=80" && '
                    'cat /sys/class/net/wlan0/address')
            with LinkSampler(guid[1].decode()) as link, (OUT / f"{tag}-ax211.jsonl").open("x", encoding="utf-8") as log:
                start = monotonic()
                expected_bssid = bssid.decode().lower()
                for index in range(args.seconds * 4):
                    record = link.sample()
                    if record.get("bssid") is not None and record["bssid"] != expected_bssid:
                        raise RuntimeError("AX211 changed BSSID during the stock RSSI capture")
                    if index % 4 == 0:
                        record.update(link.cached_bss(expected_bssid))
                    log.write(json.dumps(record) + "\n")
                    log.flush()
                    sleep(max(0, start + (index + 1) / 4 - monotonic()))
            guarded(console, RF_READ + " && cat /proc/mounts && cat /proc/mtd", required=False)
            return True

        return associate(tty, ssid, bssid, password, record)

    try:
        with (stock.ram_session(TFTP, OUT / f"{tag}-board.log") as console,
              patch.object(previous, "TFTP", TFTP), patch.object(previous, "stock_read", guarded)):
            previous.return_to_bootloader(console)
            console.transfer = lambda address, path: previous.transfer(console, address, path)
            try:
                stock.boot(console, IMAGE, previous.STOCK_FILES, stock.STOCK_INITIAL, stock=True)
                stock.stock_checks(console)
                evidence.stock_shell(console, "/bin/stock-wifi base", timeout=18)
                identity = evidence.stock_shell(console, "sha256sum /bin/watchdog-proof && "
                                                "cat /sys/class/watchdog/watchdog0/device/uevent")
                if helper_hash + b"  /bin/watchdog-proof" not in identity or b"DRIVER=dw_wdt" not in identity.splitlines():
                    raise RuntimeError("Stock watchdog driver or archived ioctl helper differs")
                result = evidence.stock_shell(console, "test -c /dev/watchdog && exec 9>/dev/watchdog && "
                                              "(/bin/watchdog-proof --arm || true) && sleep 2 && "
                                              "(/bin/watchdog-proof || true) && printf . >&9 && "
                                              "(/bin/watchdog-proof || true)")
                readings = [(int(timeout), int(left)) for timeout, left in re.findall(
                    rb"(?m)^watchdog_timeout=(\d+) watchdog_timeleft=(\d+)\r?$", result)]
                if (result.count(b"watchdog_identity=Synopsys DesignWare Watchdog") != 3 or len(readings) != 3 or
                        len({timeout for timeout, _ in readings}) != 1 or
                        not all(0 < left <= timeout <= 45 for timeout, left in readings) or
                        not readings[1][1] < readings[2][1]):
                    raise RuntimeError("Stock watchdog ioctl readback did not show a live keepalive")
                identity = guarded(console, "sha256sum /bin/tx-peek && devmem 0x10128004 32 && cat /proc/mounts")
                if reader_hash + b"  /bin/tx-peek" not in identity or b"0x0000000f" not in identity.lower():
                    raise RuntimeError("Stock watchdog TOP or register reader verification failed")
                guarded(console, "dmesg -n 1")
                guarded(console, "/bin/stock-wifi transport", timeout=32)
                evidence.reference.load_stock_lan(console)
                calibration = guarded(console, "/bin/stock-wifi host woe", timeout=32)
                if len(re.findall(rb"(?m)^Hisilicon0  alg:\[SUCC\]\r?$", calibration)) != 8:
                    raise RuntimeError("Factory RF trim did not acknowledge all eight commands")
                guarded(console, 'test "$(cat /sys/module/wifi_host/parameters/g_close_np_flag)" = 0')
                with (patch.object(stock, "stock_shell", stock_ap_shell),
                      patch.object(stock, "stock_windows_session", collect)):
                    stock.stock_ap(console, False, False, False)
            finally:
                stock.stop_stock(console)
    finally:
        with stock.ram_session(TFTP, OUT / f"{tag}-uboot-confirmed.log") as console:
            console.send(b"\x03", "Independently verify the U-Boot prompt")
            console.wait_for(stock.UBOOT, 5, stop_autoboot=True)


if __name__ == "__main__":
    main()
