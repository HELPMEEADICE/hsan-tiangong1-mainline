"""Capture stock OPP, EQM and PIE routing during the isolated WPA2 session."""

import argparse
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import re
import sys
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[3]
OUT = ROOT / "analysis/stage6m_hw_offload"
sys.dont_write_bytecode = True

spec = spec_from_file_location("stock_capture", ROOT / "port/stage6l_hw_offload/bringup/capture-stock.py")
capture = module_from_spec(spec)
spec.loader.exec_module(capture)
evidence = capture.evidence

REGIONS = (
    (0x12081000, 4), (0x12083000, 32), (0x12083200, 12), (0x12083404, 8),
    (0x12083504, 24), (0x1520047c, 4), (0x15280b00, 32), (0x15280b80, 32),
    (0x12083700, 4),
    (0x15282080, 36), (0x15282310, 36), (0x16300070, 4), (0x16400070, 4),
    (0x164000b0, 4), (0x164000c0, 4), (0x164001b4, 4), (0x16442880, 32),
    (0x164459b4, 12),
)
ADMISSION_REGIONS = (
    (0x15080428, 4), (0x15080580, 4), (0x15200018, 4), (0x15200038, 12),
    (0x152000a4, 4), (0x152002a4, 4), (0x152002b0, 16), (0x15200600, 64),
    (0x15202000, 64), (0x152023b0, 4), (0x15206024, 4), (0x15206070, 4),
    (0x16443800, 4), (0x164438e0, 4), (0x16443900, 4), (0x16443a00, 4),
    (0x16443b00, 4),
)
WCPU_TX_REGIONS = (
    (0x17513eb0, 4), (0x17513ee0, 4), (0x17514f60, 4), (0x2308c6d0, 4),
    (0x2308c700, 4), (0x2308d780, 4), (0x2719e6f4, 4), (0x2305fe5c, 4),
    (0x272978fc, 4), (0x2305f8d0, 16), (0x24010948, 16),
    (0x2305f0a8, 4), (0x27317274, 4), (0x10103044, 12), (0x10103120, 16),
    (0x10103308, 4), (0x10108220, 4), (0x10108420, 4), (0x10113180, 4),
    (0x998ac540, 4), (0x998ac550, 8), (0x17800800, 12),
    (0x17000630, 8), (0x17000700, 8), (0x17000820, 8), (0x17000850, 8),
    (0x170010c8, 12),
)


def experiment(console, run, tx_a9, admission, wcpu_tx, rx_ethernet):
    regions = (*REGIONS, *ADMISSION_REGIONS) if admission else REGIONS
    if wcpu_tx:
        regions = (*regions, *WCPU_TX_REGIONS)
    registers = [address for base, size in regions for address in range(base, base + size, 4)]
    if tx_a9:
        registers += [0x12082000, 0x12082004, 0x12082008, 0x1208200c, 0x12082010, 0x12082014,
                      0x12082018, 0x1208201c, 0x12082200, 0x152820e0, 0x998ac4f8, 0x998ac4fc,
                      0x1508101c, 0x15081020, 0x15081024, 0x15081028, 0x1508102c, 0x15081030,
                      0x15081034, 0x15081344, 0x15081348, 0x1508135c,
                      0x16301000, 0x16301004, 0x16301018, 0x16401000, 0x16401004]
    samples = []

    def sample(tty, name):
        for offset in range(0, len(registers), 10):
            group = registers[offset:offset + 10]
            values = capture.snapshot(tty, group)
            samples.extend((name, address, value) for address, value in zip(group, values, strict=True))

    def prepare(tty):
        sample(tty, "before-ax211")
        if not tx_a9 or rx_ethernet:
            install_rx_probe(tty)
        evidence.reset_trace(tty)

    def text_base(tty):
        section = evidence.read(tty, "cat /sys/module/hi_kpie/sections/.text")
        start = re.search(rb"(?mi)^0x([0-9a-f]+)\r?$", section)
        return int(start[1], 16) if start else None

    def install_rx_probe(tty):
        base = text_base(tty)
        if base:
            address = base + 0x1908
            if rx_ethernet:
                evidence.probe(tty, "pie_woe_eth_desc", f"p:@EVENT@ {address:#x} "
                               "status=+0(%r0):x32 reason=+8(%r0):u8 source=+9(%r0):u8 "
                               "w1=+4(%r0):x32 w2=+8(%r0):x32 w3=+12(%r0):x32 "
                               "w4=+16(%r0):x32 w7=+28(%r0):x32",
                               "source == 8 || source == 9")
                evidence.probe(tty, "pie_eth_rx_channel", f"p:@EVENT@ {base + 0x3718:#x} ch=%r1:u32")
                return
            evidence.probe(tty, "pie_woe_desc", f"p:@EVENT@ {address:#x} "
                           "status=+0(%r0):x32 reason=+8(%r0):u8 w2=+8(%r0):x32 "
                           "w4=+16(%r0):x32 w7=+28(%r0):x32",
                           "reason == 109 || reason == 237", required=False)

    def measure_a9(tty, report):
        evidence.previous.wait_for_lease(tty, evidence.read)
        base = text_base(tty)
        if not base:
            raise RuntimeError("Stock PIE .text address unavailable")
        # The instruction after the v300 TX descriptor callback still holds the
        # descriptor pointer in r0 and precedes cache sync and doorbell publish.
        fields = " ".join(f"w{i}=+{i * 4}(%r0):x32" for i in range(8))
        evidence.probe(tty, "pie_tx_desc", f"p:@EVENT@ {base + 0x2b18:#x} {fields}")
        evidence.probe(tty, "pie_tx_wptr", f"p:@EVENT@ {base + 0x1fa8:#x} ch=%r1:u32 next=%r2:u32")
        evidence.probe(tty, "pie_tx_prefix", "p:@EVENT@ hi_kpie:hi_net_dev_xmit_lock len=+200(%r0):u32 "
                       "p0=+0(+280(%r0)):x32 p1=+4(+280(%r0)):x32 "
                       "p2=+8(+280(%r0)):x32 p3=+12(+280(%r0)):x32", required=False)
        if wcpu_tx:
            evidence.probe(tty, "wcpu_sched_notify", "p:@EVENT@ wifi_host:hmac_intr_tx_sched_notify "
                           "vap=%r0:u8 chip=%r1:u8 mode=%r2:u32 request0=+0(%r3):x32 "
                           "request1=+4(%r3):x32", required=False)
            evidence.probe(tty, "quark_sched_rearm", "p:@EVENT@ hi_kfermion:hi_quk_write_scratch "
                           "scratch=%r0:u32 value=%r1:x32", required=False)
        evidence.reset_trace(tty)
        sample(tty, "before-a9")
        count = evidence.previous.stock_tcp(tty, evidence.read, 1024)
        report.write(f"AX211 A9 TCP count {count} bytes\n".encode("ascii"))
        sample(tty, "after-a9")
        limit = 210 if rx_ethernet else 180 if wcpu_tx else 105
        trace = evidence.dump_trace(tty, OUT / f"stock-{run}-pie-tx.trace", limit=limit)
        if count != 1024 or b"pie_tx_desc:" not in trace:
            raise RuntimeError("The stock A9 data or descriptor evidence is incomplete")

    def measure(tty, report, *_):
        try:
            sample(tty, "associated")
            if tx_a9:
                measure_a9(tty, report)
        finally:
            with (OUT / f"stock-{run}-pie-registers.tsv").open("x", encoding="ascii") as output:
                output.write("sample\tregister\tvalue\n")
                for name, address, value in samples:
                    output.write(f"{name}\t{address:#010x}\t{value:#010x}\n")
        return True

    evidence.trial(console, run, None, False, False, prepare=prepare, measure=measure)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=int, required=True)
    parser.add_argument("--tx-a9", action="store_true", help="capture stock special TX during an A9 TCP probe")
    parser.add_argument("--admission", action="store_true", help="also read IPS and EQM admission registers")
    parser.add_argument("--wcpu-tx", action="store_true", help="read WCPU scheduler and DMA state")
    parser.add_argument("--rx-ethernet", action="store_true", help="capture original Band 1 PIE RX metadata during local A9 TCP")
    args = parser.parse_args()
    if args.rx_ethernet and not args.tx_a9:
        parser.error("--rx-ethernet requires the stock A9 TCP fixture")
    torr = evidence.WDT_MAX.replace("$((wd_torr & 15))", "$((wd_torr))")
    with (patch.object(evidence, "OUT", OUT), patch.object(evidence, "WDT_MAX", torr),
          patch.object(evidence, "STOCK", capture.STOCK_IMAGE),
          patch.object(evidence, "read_ptk_selector", lambda *_: None)):
        evidence.run_stock(args.run, lambda console: experiment(console, args.run, args.tx_a9,
                                                                args.admission, args.wcpu_tx, args.rx_ethernet))


if __name__ == "__main__":
    main()
