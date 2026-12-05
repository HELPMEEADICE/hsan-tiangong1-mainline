"""Qualify Fermion runtime relocations and export a byte-checked BE32 IMEM image."""

import argparse
from collections import Counter, defaultdict
import ctypes
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
STOCK = ROOT / "analysis/stage6i_hw_offload"
FORMAT = ROOT / "analysis/stage6h_hw_offload/stage2/fermion-image.py"
SOURCE_SHA256 = "27f8353dff369205e62e04e568dfb520a884ceb68b5bc49ad3ab6527cd109573"
STOCK_IMEM_SHA256 = "1872f64479620ca2d1a7c9b27496e0b058084ce91b5da63b2d954b7d6a23145a"
LINE_BYTES = 32
RELOCATION_COUNT = 490

sys.dont_write_bytecode = True
spec = spec_from_file_location("fermion_image", FORMAT)
firmware = module_from_spec(spec)
spec.loader.exec_module(firmware)


def stock_symbols(path, names):
    values = {}
    for name, value_hex in re.findall(r': reloc: .*? symbol="(\w+)" value=(0x[0-9a-f]+)',
                                     path.read_text(encoding="utf-8")):
        value = int(value_hex, 16)
        if name in values and values[name] != value:
            raise ValueError(f"{path.name}: conflicting values for {name}")
        values[name] = value
    return exact_symbols({name: values[name] for name in names if name in values}, names)


def exact_symbols(values, names):
    if not isinstance(values, dict):
        raise ValueError("Runtime symbol map must be a JSON object")
    missing = sorted(set(names) - values.keys())
    extra = sorted(values.keys() - set(names))
    if missing or extra:
        raise ValueError(f"Unexpected runtime symbol set. Missing: {missing}, extra: {extra}")
    for name, value in values.items():
        if type(value) is not int or not 0 <= value <= 0xFFFFFFFF:
            raise ValueError(f"Expected a 32-bit unsigned integer for {name}")
    return values


def unique_json(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Repeated runtime symbol {key}")
        result[key] = value
    return result


def visible(imem):
    image = bytearray(imem)
    for end in range(LINE_BYTES, len(image) + 1, LINE_BYTES):
        image[end - 2] &= 0xFE
        image[end - 1] = 0
    return bytes(image)


def make_diff(imem, patched, relocations, values):
    symbol_counts = Counter(name for name, _ in relocations.values())
    symbols = ["symbol\tvalue\trelocations"]
    pcs = ["pc\trow\tlane\tsymbol\tshift\tbefore\tafter"]
    rows = ["row\timem_offset\tchanged\tpcs\tbefore_be32\tafter_be32"]
    by_row = defaultdict(list)
    for name, count in sorted(symbol_counts.items()):
        symbols.append(f"{name}\t{values[name]:#010x}\t{count}")
    for pc, (name, shift) in sorted(relocations.items()):
        row, lane = divmod(pc, 4)
        before = firmware.relocation_immediate(imem, pc)
        after = firmware.relocation_immediate(patched, pc)
        if before != 0xFEFE or after != (values[name] >> shift) & 0xFFFF:
            raise ValueError(f"Relocation immediate mismatch at {pc:#x}")
        by_row[row].append(f"{pc:#06x}")
        pcs.append(f"{pc:#06x}\t{row:#05x}\t{lane}\t{name}\t{shift}\t{before:#06x}\t{after:#06x}")
    changed = 0
    for row, start in enumerate(range(0, len(imem), LINE_BYTES)):
        before = imem[start:start + LINE_BYTES]
        after = patched[start:start + LINE_BYTES]
        differs = before != after
        if differs and row not in by_row:
            raise ValueError(f"Changed row lacks a relocation at IMEM+{start:#x}")
        changed += differs
        rows.append(f"{row:#05x}\t{start:#07x}\t{int(differs)}\t{','.join(by_row[row])}"
                    f"\t{before.hex()}\t{after.hex()}")
    return symbols, pcs, rows, changed


def compare_readback(projected, observed):
    if len(observed) != len(projected):
        raise ValueError(f"Readback length differs: {len(observed)} bytes")
    differing_offsets = []
    rows = ["row\timem_offset\tmatch\texpected_visible_be32\tobserved_be32"]
    for row, offset in enumerate(range(0, len(projected), LINE_BYTES)):
        expected = projected[offset:offset + LINE_BYTES]
        actual = observed[offset:offset + LINE_BYTES]
        if expected != actual:
            differing_offsets.append(offset)
        rows.append(f"{row:#05x}\t{offset:#07x}\t{int(expected == actual)}\t{expected.hex()}\t{actual.hex()}")
    return rows, differing_offsets


def compare_stock_writes(imem, patched, relocations, values, masks):
    path = STOCK / "stock-6-imem-writes.trace"
    writes = [(int(offset, 16), int(word, 16)) for offset, word in re.findall(
        r': imem_write: .*? off=(0x[0-9a-f]+) word=(0x[0-9a-f]+)',
        path.read_text(encoding="utf-8"))]
    # This filtered trace retains four complete writes, in relocation order.
    patch_pcs = (0x1737, 0x1736, 0x172C, 0x172B)
    partial = {}
    finished = set()
    if len(writes) != len(patch_pcs) * 8:
        raise ValueError("Stock-6 IMEM write count changed")
    for index, pc in enumerate(patch_pcs):
        offset = (pc // 4) * LINE_BYTES
        words = writes[index * 8:index * 8 + 8]
        if [address for address, _ in words] != list(range(offset, offset + LINE_BYTES, 4)):
            raise ValueError(f"Stock-6 trace write order changed at {offset:#x}")
        partial[pc] = relocations[pc]
        current = firmware.relocated_image(imem, partial, values, masks)
        observed = firmware.IMEM_LINE.pack(*(word for _, word in words))
        if current[offset:offset + LINE_BYTES] != observed:
            raise ValueError(f"Stock-6 trace differs from predicted write at PC {pc:#x}")
        if current[offset:offset + LINE_BYTES] == patched[offset:offset + LINE_BYTES]:
            finished.add(offset)
    print(f"Stock-6 write trace: {len(writes)} exact 32-bit words across {len(patch_pcs)} writes, "
          f"including {len(finished)} final IMEM rows")


def table_sources(names, relocations, masks, entries):
    disclaimer = "/* Generated by fermion-reloc.py from the pinned WOE firmware and loader. */"
    symbol_lines = ["/* SPDX-License-Identifier: GPL-2.0-only */", disclaimer,
                    "#ifndef HSAN_FERMION_RELOC_SYMBOLS_H", "#define HSAN_FERMION_RELOC_SYMBOLS_H",
                    "", "enum hsan_fermion_symbol {"]
    symbol_lines.extend(f"\tHSAN_FERMION_SYM_{name}," for name in names)
    symbol_lines.extend(("\tHSAN_FERMION_SYMBOL_COUNT,", "};", "", "#endif", ""))
    data = ["/* SPDX-License-Identifier: GPL-2.0-only */", disclaimer,
            "", "const u32 hsan_fermion_thread_entry[HSAN_FERMION_THREADS] = {"]
    data.extend(f"\t{entry:#06x}," for entry in entries)
    data.extend(("};", "", "static const u32 ecc_masks[9][8] = {"))
    for mask in masks:
        words = [(mask >> (index * 32)) & 0xFFFFFFFF for index in range(8)]
        data.extend(("\t{", "\t\t" + ", ".join(f"{word:#010x}" for word in words[:4]) + ",",
                     "\t\t" + ", ".join(f"{word:#010x}" for word in words[4:]) + ",", "\t},"))
    data.extend(("};", "", "static const struct hsan_fermion_relocation relocations[] = {"))
    for pc, (name, shift) in sorted(relocations.items()):
        data.append(f"\t{{ {pc:#06x}, HSAN_FERMION_SYM_{name}, {shift} }},")
    data.extend(("};", ""))
    return {"hsan-fermion-reloc-symbols.h": "\n".join(symbol_lines),
            "hsan-fermion-reloc-data.h": "\n".join(data)}


def verify_c(compiler, names, values, imem, patched, entries):
    class SymbolMap(ctypes.Structure):
        _fields_ = (("values", ctypes.c_uint32 * len(names)), ("present", ctypes.c_uint64))

    with TemporaryDirectory(prefix="stage6l-reloc-check-") as temp:
        shared = Path(temp) / ("reloc.dll" if sys.platform == "win32" else "reloc.so")
        subprocess.run([compiler, "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2", "-shared", "-fPIC",
                        str(HERE / "hsan-fermion-reloc.c"), "-o", str(shared)], check=True)
        lib = ctypes.CDLL(str(shared))
        try:
            lib.hsan_fermion_relocate.argtypes = (ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(SymbolMap))
            lib.hsan_fermion_set_symbol.argtypes = (ctypes.POINTER(SymbolMap), ctypes.c_int, ctypes.c_uint32)
            lib.hsan_fermion_verify_imem.argtypes = (ctypes.c_void_p, ctypes.c_size_t)
            symbol_map = SymbolMap()
            image = ctypes.create_string_buffer(imem, len(imem))
            if lib.hsan_fermion_relocate(image, len(imem), ctypes.byref(symbol_map)) >= 0 or image.raw != imem:
                raise ValueError("C relocation accepted a missing map or altered the image on failure")
            if lib.hsan_fermion_set_symbol(ctypes.byref(symbol_map), len(names), 0) >= 0:
                raise ValueError("C relocation accepted an out-of-range symbol ID")
            for index, name in enumerate(names):
                if lib.hsan_fermion_set_symbol(ctypes.byref(symbol_map), index, values[name]):
                    raise ValueError(f"C symbol setter rejected {name}")
            if lib.hsan_fermion_relocate(image, len(imem) - 1, ctypes.byref(symbol_map)) >= 0 or image.raw != imem:
                raise ValueError("C relocation accepted a truncated image")
            corrupt = ctypes.create_string_buffer(imem, len(imem))
            corrupt[0] = bytes((imem[0] ^ 1,))
            corrupt_input = corrupt.raw
            if (lib.hsan_fermion_relocate(corrupt, len(imem), ctypes.byref(symbol_map)) >= 0 or
                    corrupt.raw != corrupt_input):
                raise ValueError("C relocation accepted corrupt IMEM or altered it on failure")
            if lib.hsan_fermion_relocate(image, len(imem), ctypes.byref(symbol_map)) or image.raw != patched:
                raise ValueError("C runtime relocation differs from the Python reference")
            if lib.hsan_fermion_verify_imem(image, len(imem)):
                raise ValueError("C runtime parity/ECC verification rejected the relocated image")
            if patched != imem and (lib.hsan_fermion_relocate(image, len(imem), ctypes.byref(symbol_map)) >= 0 or
                                    image.raw != patched):
                raise ValueError("C relocation accepted an already relocated image or modified it on failure")
            if tuple((ctypes.c_uint32 * 8).in_dll(lib, "hsan_fermion_thread_entry")) != entries:
                raise ValueError("C thread entries differ from the firmware symbol table")
        finally:
            if sys.platform == "win32":
                ctypes.windll.kernel32.FreeLibrary(ctypes.c_void_p(lib._handle))
    print(f"C runtime match: {len(imem):,} bytes, {len(entries)} entries; missing/bad map, "
          "truncated/corrupt/already-patched input rejected without mutation")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--stock-reference", action="store_true", help="replay archived stock-6/7/14 values")
    source.add_argument("--symbol-map", type=Path, help="current 51 values as JSON unsigned integers")
    parser.add_argument("--output", type=Path, help="new directory for row and symbol diffs")
    parser.add_argument("--write-image", type=Path, help="new file for the BE32 IMEM upload image")
    parser.add_argument("--readback", type=Path, help="compare a full BE32 read-port capture")
    parser.add_argument("--verify-c", metavar="COMPILER", help="cross-check the C runtime using host GCC or Clang")
    parser.add_argument("--update-tables", action="store_true", help="regenerate the committed Stage 6l C tables")
    args = parser.parse_args()
    data = (firmware.ARCHIVE / "firmware/lsw/hi_fermion_fw_woe.bin").read_bytes()
    if sha256(data).hexdigest() != SOURCE_SHA256:
        raise ValueError("Original Fermion WOE firmware hash differs")
    _, _, threads, relocations, offset, imem = firmware.read_image(data)
    entries = tuple(pc for _, pc in sorted(threads.items()))
    if (offset, len(imem), len(entries), len(relocations)) != (0x18C, 0x11B80, 8, RELOCATION_COUNT):
        raise ValueError("Unexpected Fermion WOE IMEM or relocation metadata")
    masks = firmware.ecc_masks()
    firmware.verify_imem(imem, masks)
    names = tuple(sorted({name for name, _ in relocations.values()}))
    if args.stock_reference:
        values = stock_symbols(STOCK / "stock-14-cold-start.trace", names)
        for run in (6, 7):
            if stock_symbols(STOCK / f"stock-{run}-cold-start.trace", names) != values:
                raise ValueError(f"Stock-{run} map differs from stock-14")
    else:
        values = exact_symbols(json.loads(args.symbol_map.read_text(encoding="utf-8"),
                                         object_pairs_hook=unique_json), names)
    patched = firmware.relocated_image(imem, relocations, values, masks)
    firmware.verify_imem(patched, masks)
    projected = visible(patched)
    symbols, pcs, rows, changed = make_diff(imem, patched, relocations, values)
    digest = sha256(patched).hexdigest()
    if args.stock_reference:
        if digest != STOCK_IMEM_SHA256 or changed != 312:
            raise ValueError("Stock relocation replay diverged from the original Stage 6k hash")
        compare_stock_writes(imem, patched, relocations, values, masks)
    for name, contents in table_sources(names, relocations, masks, entries).items():
        path = HERE / name
        if args.update_tables:
            path.write_text(contents, encoding="ascii", newline="\n")
        elif path.read_text(encoding="ascii") != contents:
            raise ValueError(f"Generated table differs: {name}")
    if args.verify_c:
        verify_c(args.verify_c, names, values, imem, patched, entries)
    reports = {"symbols.tsv": symbols, "relocation-sites.tsv": pcs, "imem-rows.tsv": rows}
    differing_offsets = []
    if args.readback:
        observed = args.readback.read_bytes()
        readback_rows, differing_offsets = compare_readback(projected, observed)
        reports["readback-rows.tsv"] = readback_rows
        matched = len(observed) // LINE_BYTES - len(differing_offsets)
        print(f"Board readback SHA-256: {sha256(observed).hexdigest()}, {matched:,} visible IMEM rows match")
    if args.output:
        args.output.mkdir()
        for name, lines in reports.items():
            (args.output / name).write_text("\n".join(lines) + "\n", encoding="ascii", newline="\n")
        (args.output / "symbol-map.json").write_text(json.dumps(values, indent=2, sort_keys=True) + "\n",
                                                     encoding="ascii", newline="\n")
    if differing_offsets:
        raise ValueError(f"Visible readback differs in {len(differing_offsets)} rows, "
                         f"first at {differing_offsets[0]:#x}")
    if args.write_image:
        with args.write_image.open("xb") as output:
            output.write(patched)
    print(f"Relocations: {len(relocations)} instruction sites, {len(names)} values, {changed} changed rows")
    print(f"Parity/ECC: {len(patched) // LINE_BYTES:,} original and patched IMEM rows verified")
    print(f"Threads 0..7: {', '.join(hex(pc) for pc in entries)}")
    print(f"BE32 load SHA-256: {digest}")
    print(f"Read-port projection SHA-256: {sha256(projected).hexdigest()}")


if __name__ == "__main__":
    main()
