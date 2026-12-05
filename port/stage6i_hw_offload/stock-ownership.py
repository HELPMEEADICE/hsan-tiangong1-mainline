"""Run stock mailbox, native TX and live VRN observations in isolated RAM."""

import argparse
from getpass import getpass
import re
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from unittest.mock import patch


def load_reference():
    path = Path(__file__).with_name("stock-evidence.py")
    spec = spec_from_file_location("stage6i_stock", path)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


stock_test = load_reference()
install_reference = stock_test.install_session_probes
XOE_PATH = "/lib/hisilicon/ko/hi_lsw_xoe.ko"
XOE_SHA256 = "65704eafae5727ca8d3023273c9a0d47d7448e571cf2ab8fc5d3ae68235129c1"
WIFI_HOST_PATH = "/lib/hisilicon/ko/wifi_host.ko"
WIFI_HOST_SHA256 = "11b444a05610dca7e39b8195af0bf6cb30d31e894c5a28bb8b3d5d9637710805"


def install_mailbox_probes(console):
    install_reference(console)
    module = stock_test.read(console, f"sha256sum {XOE_PATH} && cat /sys/module/hi_lsw_xoe/sections/.text")
    if not re.search(rb"(?m)^" + XOE_SHA256.encode() + rb"\s+" + XOE_PATH.encode() + rb"\r?$", module):
        raise RuntimeError("Stock XOE does not match the ARM instruction offsets")
    location = re.search(rb"(?m)^0x([0-9a-fA-F]+)\r?$", module)
    if location is None:
        raise RuntimeError("Stock XOE did not expose its load address")
    base = int(location[1], 16)
    if base < 0x80000000 or base % 4:
        raise RuntimeError("Invalid ARM stock XOE text address")

    # 0x1068 follows the actual scratch-read callback, with its raw return in r0.
    # 0x11a4 follows the post-publish poll, with the original message in r5.
    probe = stock_test.probe
    probe(console, "mailbox_polled",
          f"p:@EVENT@ {base + 0x1068:#x} idx=%r6:u32 word=%r0:x32",
          "idx == 1 && (word == 0 || word == 0x82000080 || word == 0x85000080)")
    probe(console, "mailbox_post",
          f"p:@EVENT@ {base + 0x11A4:#x} idx=%r6:u32 cmd=+8(%r5):x32 result=%r0:s32",
          "idx == 1 && (cmd == 0x20000 || cmd == 0x50000)")
    # Filter host-side noise while preserving both per-user flush publications.
    trace = stock_test.TRACE
    stock_test.read(console, "echo 'idx == 1 && (word == 0x82000080 || word == 0x85000080)' "
                    f">{trace}/events/stage6i/quark_scratch/filter")
    probe(console, "native_push", "p:@EVENT@ wifi_host:hmac_tx_msdu_ring_push "
          "peer=+18(%r1):u16 tid_raw=+31(%r2):u8")
    probe(console, "native_pn", "p:@EVENT@ wifi_host:hmac_update_pn_seqnum "
          "peer=+18(%r0):u16 tid=%r1:u8")
    probe(console, "native_publish", "p:@EVENT@ wifi_host:tg1_update_tx_msdu_table_cell_write_index "
          "index=%r1:u16", required=False)
    probe(console, "wcpu_seq_restore", "p:@EVENT@ wifi_plat:ete_s_tx_queue_handle+0x1d0 "
          "kind=+0(%r6):u8 length=+4(%r6):u16 id=+6(%r6):u16",
          "kind == 0 && id == 65", required=False)


def install_native_stores(console):
    install_mailbox_probes(console)
    module = stock_test.read(console, f"sha256sum {WIFI_HOST_PATH}")
    if not re.search(rb"(?m)^" + WIFI_HOST_SHA256.encode() + rb"\s+" + WIFI_HOST_PATH.encode() + rb"\r?$", module):
        raise RuntimeError("Stock Wi-Fi host does not match the native PN/SN instruction offsets")
    probe = stock_test.probe
    probe(console, "cpu_pn_write", "p:@EVENT@ wifi_host:hmac_update_pn_seqnum+0x58 "
          "low=%r3:x32 high=+132(%r2):u32 tid=%r4:u32", "tid == 0")
    probe(console, "cpu_sn_write", "p:@EVENT@ wifi_host:hmac_update_pn_seqnum+0x70 "
          "sn=%r3:u16 tid=%r4:u32", "tid == 0")
    probe(console, "cpu_desc_sn", "p:@EVENT@ wifi_host:tg1_update_tx_msdu_desc_pn_seqnum "
          "sn=%r1:u16", required=False)


def dump_drain_trace(console, run):
    trace = stock_test.TRACE
    events = ("tracing_mark_write|priv_ioctl|queue_ioctl|queue_ioctl_result|wcpu_empty|pnsn_event|"
              "wcpu_seq_restore|user_flush|cfe_notify|cfe_dev_flush|capa_del|ifc_del|ifc_del_result|"
              "quark_send|quark_scratch|mailbox_polled|mailbox_post|release_read|release_value|key|key_result")
    output = stock_test.read(console, f"echo 0 >{trace}/tracing_on && cat {trace}/kprobe_profile && "
                            f"head -n 5 {trace}/trace && grep -E ': ({events}):' {trace}/trace | tail -n 110",
                            timeout=25)
    (stock_test.OUT / f"stock-{run}-transit-drain.trace").write_bytes(output)


def run_active_vrn(run, password):
    raw = stock_test.local_module("bridge-raw-pulse")
    pcap = stock_test.local_module("ax211-pcap")
    read = stock_test.read
    station_mac = stock_test.STA

    def measure(console, report, cold, peer, ssid, bssid):
        lan = stock_test.forward.select_port(console, read)
        read(console, "(set -e; kill $(cat /tmp/stage6g-dhcp.pid); ip addr del 192.168.77.1/24 dev wlan0; "
             f"brctl-stock addbr offlab; brctl-stock addif offlab {lan}; brctl-stock addif offlab wlan0; "
             "ip link set offlab up; brctl-stock show)")
        stock_test.reset_trace(console)
        try:
            stock_test.query_empty(console, report, "vrn_associated")
            with raw.open_fixture(stock_test.forward, report, password, station_mac) as (channel, nonce, sender):
                with pcap.capture_ax211(stock_test.AX_GUID, station_mac, ssid, bssid.decode("ascii"), sender,
                                        report) as capture:
                    stable_ifc_delta = 0
                    count = 0
                    for burst in (0, 1):
                        count = 0
                        stock_test.marker(console, f"raw_vrn_before_pulse_{burst}")
                        before = stock_test.observe(console, report, f"before raw VRN pulse {burst}", cold, peer)
                        channel.sendall(f"start {burst}\n".encode())
                        try:
                            count, _ = pcap.receive_pulse(capture, nonce, burst, raw.COUNTS[burst], timeout=4)
                            report.write(f"pulse {burst}: {count}/{raw.COUNTS[burst]} verified on AX211\n".encode())
                        except RuntimeError as error:
                            if not str(error).startswith("AX211 captured 0/"):
                                raise
                            report.write(f"{error}\n".encode())
                        sent = stock_test.forward.wait_peer(channel, report, f"RAW_END {burst}".encode(), timeout=5)
                        if f"RAW_END {burst} sent={raw.COUNTS[burst]}".encode() not in sent:
                            raise RuntimeError("Fixture transmitter did not finish the expected UDP burst")
                        after = stock_test.observe(console, report, f"after raw VRN pulse {burst}", cold, peer)
                        stable_ifc_delta = after["ifc_stat_1_frames"] - before["ifc_stat_1_frames"]
                        flow = read(console, "brctl-stock showmacs offlab; head -n 16 /proc/hsan/cfe/table/flow")
                        report.write(flow)
                    minimum_ifc = 32 if count >= 32 else int(raw.COUNTS[1] * 0.9)
                    if stable_ifc_delta < minimum_ifc or b"status=hw_acc,flow_id=1073741836" not in flow:
                        raise RuntimeError("The fixture did not demonstrate a LAN-to-AX211 hardware-flow hit")
                    stock_test.query_empty(console, report, "before_active_vrn")

                    def remove_port():
                        stock_test.marker(console, "raw_vrn_active")
                        stock_test.observe(console, report, "active VRN pulse before IFC removal", cold, peer)
                        stock_test.marker(console, "wired_netdev_down")
                        report.write(read(console, f"ip link set dev {lan} down && "
                                          "head -n 16 /proc/hsan/cfe/table/flow"))
                        for sample, delay in enumerate((0, 1, 1, 1, 2)):
                            if delay:
                                read(console, f"sleep {delay}")
                            empty = stock_test.query_empty(console, report, f"after_netdev_down_vrn_{sample}")
                            if empty == 1:
                                break
                        stock_test.observe(console, report, "after WCPU queue queries before disconnect", cold, peer)
                        stock_test.marker(console, "ax211_disconnect")
                        stock_test.disconnect_ax211()
                        stock_test.marker(console, "ax211_disconnect_returned")
                        stock_test.observe(console, report, "immediately after VRN STA disconnect", cold, peer)

                    before = stock_test.observe(console, report, "immediately before starting active burst", cold, peer)
                    channel.sendall(b"start 2\n")
                    stock_test.forward.wait_peer(channel, report, b"RAW_START 2", timeout=4)
                    try:
                        count, _ = pcap.receive_pulse(capture, nonce, 2, raw.COUNTS[2], timeout=2.5,
                                                      on_active=remove_port)
                        report.write(f"pulse 2: {count} verified before teardown callback\n".encode())
                    except RuntimeError as error:
                        if not str(error).startswith("AX211 captured "):
                            raise
                        active = stock_test.observe(console, report, "active hardware-only sample", cold, peer)
                        if active["ifc_stat_1_frames"] - before["ifc_stat_1_frames"] < 32:
                            raise RuntimeError("No qualifying AX211 capture or hardware hit before teardown") from error
                        report.write(f"{error}\nTeardown triggered by independently sampled IFC hits.\n".encode())
                        remove_port()
            read(console, "sleep 2")
            stock_test.observe(console, report, "settled after VRN STA disconnect", cold, peer)
            report.write(read(console, "head -n 16 /proc/hsan/cfe/table/flow"))
        finally:
            dump_drain_trace(console, run)
        return True

    def prepare(console):
        read(console, "echo 'wlan0 vrn enable 1' >/sys/hisys/hipriv")

    stock_test.run_stock(run, lambda console: stock_test.trial(console, run, password, False, False,
                                                               prepare=prepare, measure=measure))


def run_native_control(run):
    def measure(console, report, cold, peer, ssid, bssid):
        stock_test.previous.wait_for_lease(console, stock_test.read)
        stock_test.reset_trace(console)
        stock_test.marker(console, "native_cpu_origin")
        try:
            count = stock_test.previous.stock_tcp(console, stock_test.read, 1024 * 1024)
            report.write(f"Native control TCP bytes={count}\n".encode())
            if count != 1024 * 1024:
                raise RuntimeError("Native CPU comparison did not deliver the bounded TCP payload")
        finally:
            stock_test.dump_trace(console, stock_test.OUT / f"stock-{run}-native-tx.trace", limit=160)
        return True

    stock_test.run_stock(run, lambda console: stock_test.trial(console, run, None, False, False,
                                                               measure=measure, host_mode="cpu"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", required=True, type=int)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--vrn-active", action="store_true")
    mode.add_argument("--native-control", action="store_true")
    args = parser.parse_args()
    if args.native_control:
        with patch.object(stock_test, "install_session_probes", install_native_stores):
            run_native_control(args.run)
        return
    with patch.object(stock_test, "install_session_probes", install_mailbox_probes):
        password = getpass("Linux fixture SSH password: ")
        if args.vrn_active:
            run_active_vrn(args.run, password)
            return
        stock_test.run_stock(args.run, lambda console: stock_test.trial(console, args.run, password, False, False))


if __name__ == "__main__":
    main()
