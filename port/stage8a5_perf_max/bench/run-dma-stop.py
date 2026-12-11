"""Exercise last-user GEMAC2 stop and reopen over the RAM serial session."""

from argparse import ArgumentParser
from pathlib import Path
import re
from runpy import run_path
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
OUT = ROOT / "analysis/stage8a5_perf_max"
PIE_LOG = re.compile(rb"(?m)^\[\s*\d+\.\d+\] hsan-pie 12080000\.ethernet eth1: PIE (?:DMA|reset) [^\r\n]+")
STOP = re.compile(rb"PIE DMA stop: GEMAC enable=([0-9a-f]{8}) RX ctl=([0-9a-f]{8}) "
                  rb"producer=(\d+) posted=([0-9a-f]{8}) TX read=(\d+) write=(\d+) head=(\d+) tail=(\d+)$")
RETIRED = re.compile(rb"PIE DMA rings retired by verified reset: RX base=00000000 "
                     rb"TX base=00000000 RX ctl=([0-9a-f]{8})$")


def dma_log(guard):
    raw = guard(r"dmesg | grep -E 'hsan-pie 12080000\.ethernet eth1: PIE (DMA|reset) ' || true")
    return PIE_LOG.findall(raw)


def capture_retirement(guard, log):
    before = dma_log(guard)
    guard("ip link set dev eth1 down && flags=$(cat /sys/class/net/eth1/flags) && test \"$((flags & 1))\" -eq 0")
    after = dma_log(guard)
    if after[:len(before)] != before:
        raise RuntimeError("The eligible kernel log rolled over while stopping GEMAC2")
    captured = after[len(before):]
    log.write(b"\n".join(captured) + b"\n")
    log.flush()
    stopped = [match for row in captured if (match := STOP.search(row))]
    retired = [match for row in captured if (match := RETIRED.search(row))]
    if (len(stopped) != 1 or len(retired) != 1
            or any(b"failed" in row for row in captured)):
        raise RuntimeError("No verified GEMAC2 PIE retirement. The interface remains down for the UART audit.")
    mac, control, producer, posted, *tx = stopped[0].groups()
    producer = int(producer)
    posted = int(posted, 16)
    if (int(mac, 16) or int(control, 16) & 1 or int(retired[0][1], 16) & 1 or
            posted >> 16 != producer or (posted & 0xffff) != ((producer - 1) & 127) or len(set(tx)) != 1):
        raise RuntimeError("GEMAC2 stop and reset registers disagree. The interface remains down for the UART audit.")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--no-fiber-confirmed", required=True, action="store_true")
    parser.add_argument("--log", required=True, type=Path)
    args = parser.parse_args()
    log = args.log.resolve()
    uart_log = log.with_name(f"{log.stem}-uart.log")
    if log.parent != OUT or log.suffix != ".log" or log.exists() or uart_log.exists() or log == uart_log:
        parser.error(f"choose a new .log directly under {OUT}, with an unused companion UART log")

    session = run_path(str(ROOT / "port/stage8a2_openwrt_ram/bench/ram_session.py"))["session"]
    bench = run_path(str(HERE / "sealed-bench.py"))
    with (log.open("xb") as stream, patch.dict(session.__wrapped__.__globals__, {"OUT": OUT}),
          bench["candidate_session"](session, "r41", "on"), session(log.stem) as (guard, _)):
        ready = guard("set -e; "
                      "p0=$(cat /sys/class/net/eth0/flags); p1=$(cat /sys/class/net/eth1/flags); "
                      "test \"$((p1 & 1))\" -eq 1; grep -Fx 1 /sys/class/net/eth1/carrier; "
                      "if [ \"$((p0 & 1))\" -eq 1 ]; then "
                      "grep -Fx 0 /sys/class/net/eth0/carrier; printf 'GEMAC3_ADMIN_UP\\n'; fi; "
                      "printf 'GEMAC3_FLAGS %s GEMAC2_FLAGS %s\\n' \"$p0\" \"$p1\"")
        stream.write(ready)
        restore_gemac3 = b"GEMAC3_ADMIN_UP" in ready.splitlines()
        if restore_gemac3:
            stream.write(guard("grep -Fx 0 /sys/class/net/eth0/carrier && ip link set dev eth0 down"))
        stream.write(guard("p0=$(cat /sys/class/net/eth0/flags) && test \"$((p0 & 1))\" -eq 0 && "
                           "printf 'GEMAC3_DOWN_FLAGS %s\\n' \"$p0\""))
        capture_retirement(guard, stream)
        recovery = guard("ip link set dev eth1 up && "
                         "{ i=0; until grep -Fxq 1 /sys/class/net/eth1/carrier 2>/dev/null; do "
                         "i=$((i + 1)); test \"$i\" -lt 15 || exit 1; sleep 1 || exit 1; done; } && "
                         "grep -Fx 1000 /sys/class/net/eth1/speed && grep -Fx full /sys/class/net/eth1/duplex && "
                         "ip -4 address show dev br-lan.1 | grep -F '192.168.6.253/24'")
        stream.write(recovery)
        if restore_gemac3:
            stream.write(guard("ip link set dev eth0 up && p0=$(cat /sys/class/net/eth0/flags) && "
                               "test \"$((p0 & 1))\" -eq 1 && printf 'GEMAC3_RESTORED_FLAGS %s\\n' \"$p0\""))
        stream.write(bench["verify_gemac2_rps"](guard))
        print(f"GEMAC2 PIE retirement and return to 1000/Full verified in {log.name}")


if __name__ == "__main__":
    main()
