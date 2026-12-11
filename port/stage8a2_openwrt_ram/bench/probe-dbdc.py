"""Capture the CH6 START_AP result on the inherited single-radio WOE path."""

from argparse import ArgumentParser
from contextlib import contextmanager
import re
from secrets import token_hex
import sys
import time

sys.dont_write_bytecode = True
from ram_session import OUT, ram_config_backup, session


TRACEFS = "/sys/kernel/tracing"
GROUP = "stage8a2"
BEACON = b"Failed to set beacon parameters"
AP_STATUS = "hostapd_cli -p /var/run/hostapd -i wlan0 status"
SYSLOG_AP = re.compile(rb"(?m)^.*\b\w+\.\w+ (?:hostapd|netifd)(?:\[\d+\])?: ([^\r\n]+)\r?$")


def record(report, title, payload):
    report.write(f"\n[{title}]\n".encode() + payload + b"\n")
    report.flush()


@contextmanager
def start_ap_trace(guard, tag):
    instance = f"{TRACEFS}/instances/{tag}"
    event = f"{instance}/events/{GROUP}/{tag}/enable"
    control = f"{TRACEFS}/kprobe_events"
    mount = guard(f"if [ ! -r {control} ]; then mount -t tracefs tracefs {TRACEFS} && "
                  "echo STAGE8A2_TRACEFS_MOUNTED; fi")
    owned_mount = re.search(rb"(?m)^STAGE8A2_TRACEFS_MOUNTED\r?$", mount)
    try:
        guard("grep -w 'tg1_start_ap' /proc/kallsyms && "
              f"mkdir {instance}")
        try:
            definition = f"r:{GROUP}/{tag} tg1_start_ap errno=$retval:s32"
            guard(f"printf '%s\\n' '{definition}' >> {control}")
            try:
                guard(f"echo 1 > {event} && echo 1 > {instance}/tracing_on")
                yield instance
            finally:
                guard(f"echo 0 > {event}; printf '%s\\n' '-:{GROUP}/{tag}' >> {control}")
        finally:
            guard(f"rmdir {instance}")
    finally:
        if owned_mount:
            guard(f"umount {TRACEFS}")


def probe(guard, secret, report):
    wiphy = guard("iw phy")
    devices = guard("iw dev")
    record(report, "Registered wiphy capabilities", wiphy)
    record(report, "Registered wireless interfaces", devices)
    if (len(re.findall(rb"(?m)^Wiphy [^\r\n]+\r?$", wiphy)) != 1 or
            re.findall(rb"(?m)^\s*Interface (\S+)\r?$", devices) != [b"wlan0"] or
            not re.search(rb"(?s)#\{ AP \} <= 1,\s*total <= 1, #channels <= 1", wiphy)):
        raise RuntimeError("Single-radio CH6 probe requires the inherited one-AP, one-channel wiphy")
    record(report, "Guarded WOE registration", guard(
        "test -e /sys/class/net/wlan0/phy80211 && "
        "grep -x 5 /tmp/hsan-wifi-phase && "
        "(logread | grep -F 'WCPU calibrated and WOE WLAN registered' || true)"))
    guard("test \"$(uci -q get wireless.default_radio0.ifname)\" = wlan0 && "
          "test \"$(uci -q get wireless.radio0.disabled)\" = 1")

    nonce = token_hex(4)
    tag = f"ch6_{nonce}"
    ssid = f"Tiangong1-CH6-{nonce}"
    indication = f"logread | awk '/{tag}/{{seen=1}} seen && /{tag}|Failed to set beacon parameters|AP-DISABLED|AP-ENABLED/'"
    with ram_config_backup(guard, "wireless", reload_command="wifi reload"), start_ap_trace(guard, tag) as trace:
        secret(f"uci set wireless.default_radio0.key={token_hex(12)}")
        guard("uci set wireless.radio0.band=2g && uci set wireless.radio0.channel=6 && "
              "uci set wireless.radio0.htmode=HE20 && uci set wireless.radio0.require_mode=ax && "
              "uci set wireless.radio0.country=CN && "
              "uci set wireless.radio0.disabled=0 && uci set wireless.default_radio0.encryption=psk2+ccmp && "
              f"uci set wireless.default_radio0.ssid={ssid} && uci commit wireless")
        record(report, "Requested UCI mode", guard(
            "for value in band channel htmode country; do uci get wireless.radio0.$value; done; "
            "uci get wireless.default_radio0.encryption"))
        guard(f"logger -t stage8a2dbdc {tag} && wifi reload")

        cutoff = time.monotonic() + 25
        while True:
            output = guard(f"cat {trace}/trace")
            messages = guard(indication)
            ap_log = SYSLOG_AP.findall(messages)
            beacon_failed = any(BEACON in line for line in ap_log)
            rejected = re.search(rb"(?m)^.*\berrno=-95\b", output)
            if rejected and beacon_failed:
                break
            if time.monotonic() >= cutoff:
                break
            time.sleep(1)
        record(report, "Kernel return from tg1_start_ap", output)
        record(report, "Hostapd outcome since the UCI reload marker", messages)
        state = guard(f"iw dev wlan0 info 2>/dev/null; {AP_STATUS} 2>/dev/null || true")
        record(report, "Resulting AP state", state)
        if b"state=ENABLED" in state or any(b"AP-ENABLED" in line for line in ap_log):
            raise RuntimeError("CH6 started unexpectedly; record the observed result before drawing a DBDC conclusion")
        if not (rejected and beacon_failed):
            raise RuntimeError("Exact CH6 WOE rejection requires both the callback return -95 and the beacon error")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=int, default=1)
    args = parser.parse_args()
    if args.run < 1:
        parser.error("use a positive run number")
    stem = f"dbdc-ch6-probe-{args.run}"
    OUT.mkdir(parents=True, exist_ok=True)
    with (OUT / f"{stem}.log").open("xb") as report:
        with session(stem) as (guard, secret):
            probe(guard, secret, report)
        record(report, "Result", b"Observed CH6 HE20 WOE AP-start errno -95 and hostapd beacon failure on the one-radio path")


if __name__ == "__main__":
    main()
