"""Read the running stock WOE image from the NAND-isolated RAM bench."""

import argparse
import hashlib
import importlib.util
from pathlib import Path
import re
import sys
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[3]
OUT = ROOT / "analysis/stage6l_hw_offload"
IMEM_SIZE = 0x11B80
STOCK_IMAGE = ROOT / "tftp/stage6l_hw_offload/stock-imem"
ENTRY = (0x906, 0x4, 0x13AE, 0x1531, 0xD2B, 0x151A, 0x1012, 0)
sys.dont_write_bytecode = True

spec = importlib.util.spec_from_file_location(
    "stock_evidence", ROOT / "port/stage6i_hw_offload/stock-evidence.py")
evidence = importlib.util.module_from_spec(spec)
spec.loader.exec_module(evidence)


def snapshot(console, addresses):
    offsets = " ".join(hex(address) for address in addresses)
    command = (f'for reg in {offsets}; do word=$(devmem "$reg" 32) || exit 1; '
               'echo "$reg=$word"; done')
    dump = evidence.read(console, f"( {command} )")
    words = {int(address, 16): int(value, 16) for address, value in re.findall(
        rb"(?mi)^(0x[0-9a-f]+)=(0x[0-9a-f]{8})\r?$", dump)}
    if set(words) != set(addresses):
        raise RuntimeError("The stock register snapshot is incomplete")
    return [words[address] for address in addresses]


def capture(console, run, helper_hash):
    evidence.trial(console, run, None, False, True)
    boot = evidence.read(console, "dmesg | grep 'npc_w:'")
    entries = [(int(thread), int(written, 16), int(read, 16))
               for thread, written, read in re.findall(
                   rb"thread (\d+) npc_w:(0x[0-9a-f]+) npc_r:(0x[0-9a-f]+)", boot)]
    if entries != [(thread, entry, entry) for thread, entry in enumerate(ENTRY)]:
        raise RuntimeError("The stock loader did not log all eight entry acknowledgements")
    addresses = [0x17000018, 0x17000028, 0x17000030, 0x17000634]
    for thread in range(8):
        base = 0x17001000 + 0x20 * thread
        addresses.extend((base + 8, base + 0x10))
    ready_samples = []
    for _ in range(3):
        words = snapshot(console, addresses)
        if any((word & 1) != 1 for word in words[:3]):
            raise RuntimeError("The stock Quark register snapshot is incomplete")
        if any(((status >> 18) & 3) == 0 or (status & 0x7fff) == 0x7fff
               for status in words[5::2]):
            raise RuntimeError("The stock threads did not all leave their initial PC")
        ready_samples.append(words)

    helper = evidence.read(console, "sha256sum /bin/stock-read-imem")
    if not re.search(rb"(?m)^" + helper_hash.encode() + rb"\s+/bin/stock-read-imem\r?$", helper):
        raise RuntimeError("Stock IMEM observer differs from the verified RAM fixture")
    evidence.read(console, "/bin/stock-read-imem >/tmp/fermion-imem")
    output = evidence.read(console,
                           "sha256sum /tmp/fermion-imem && printf 'IMEM_%s\\n' BEGIN && "
                           "hexdump -v -e '32/1 \"%02x\" \"\\n\"' /tmp/fermion-imem && "
                           "printf 'IMEM_%s\\n' END", timeout=28)
    match = re.search(rb"(?m)^IMEM_BEGIN\r?$\n(.*?)^IMEM_END\r?$", output, re.S)
    checksum = re.search(rb"(?m)^([a-f0-9]{64})\s+/tmp/fermion-imem\r?$", output)
    if not match or not checksum:
        raise RuntimeError("The stock IMEM serial transfer is incomplete")
    payload = bytes.fromhex(match[1].decode("ascii"))
    if len(payload) != IMEM_SIZE or hashlib.sha256(payload).hexdigest().encode() != checksum[1]:
        raise RuntimeError("The stock IMEM capture did not pass its board SHA-256")
    prefix = OUT / f"stock-{run}"
    with prefix.with_name(prefix.name + "-imem-visible.bin").open("xb") as result:
        result.write(payload)
    with prefix.with_name(prefix.name + "-threads.tsv").open("x", encoding="ascii") as result:
        result.write("sample\tthread\tnpc\tstatus\tstate\tpc\n")
        states = ("halt", "run", "wait", "wait_npkt")
        for sample, words in enumerate(ready_samples):
            for thread, (entry, status) in enumerate(zip(words[4::2], words[5::2], strict=True)):
                result.write(f"{sample}\t{thread}\t{entry:#06x}\t{status:#010x}\t"
                             f"{states[(status >> 18) & 3]}\t{status & 0x7fff:#06x}\n")
    console.note(f"Stock IMEM SHA-256 {hashlib.sha256(payload).hexdigest()}")
    registers = list(range(0x17401000, 0x17401034, 4))
    registers += list(range(0x17401400, 0x174014A4, 4))
    registers += [0x17801028, 0x17802408, 0x17804400, 0x17802424, 0x17804424]
    values = []
    for index in range(0, len(registers), 12):
        values.extend(snapshot(console, registers[index:index + 12]))
    with prefix.with_name(prefix.name + "-queue-config.tsv").open("x", encoding="ascii") as result:
        result.write("register\tvalue\n")
        for address, word in zip(registers, values, strict=True):
            result.write(f"{address:#010x}\t{word:#010x}\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=int, required=True)
    args = parser.parse_args()
    exact_top = evidence.WDT_MAX.replace("$((wd_torr & 15))", "$((wd_torr))")
    manifest = evidence.stock.verify_manifest(STOCK_IMAGE, "SHA256SUMS")
    with (patch.object(evidence, "OUT", OUT), patch.object(evidence, "WDT_MAX", exact_top),
          patch.object(evidence, "STOCK", STOCK_IMAGE)):
        evidence.run_stock(args.run, lambda console: capture(console, args.run, manifest["stock-read-imem"]))


if __name__ == "__main__":
    main()
