"""Export WCPU TX and stock host IPC evidence from a local IDA copy."""

from pathlib import Path
import struct
import traceback

import ida_auto
import ida_bytes
import ida_funcs
import ida_hexrays
import ida_ida
import ida_nalt
import ida_pro
import ida_segment
import idautils
import idc


OUTPUT = Path(__file__).resolve().parents[2] / "analysis/stage6e_wifi/ida_wcpu"
FIRMWARE = OUTPUT.parents[2] / "analysis/stage6_wifi/stock/rootfsa/lib/firmware/hi_wifi"
WCPU_TARGETS = {
    0x2d624: "schedule mailbox", 0x35938: "scheduler", 0x37ccc: "TX selection",
    0x380c0: "TX selection", 0x38408: "TX dispatch", 0x3868c: "PPDU preparation caller",
    0x387f8: "PPDU preparation", 0x3a168: "bus to WCPU address", 0x3a1a8: "WCPU to bus address",
    0x3a328: "PPDU per-user descriptor builder", 0x3a7bc: "band state",
    0x3bf1e: "MAC current queue occupancy", 0x3bf40: "submit PPDU to MAC",
    0x3c148: "PPDU builder", 0x3f37c: "chip resource selector",
    0x3edb2: "MSDU cell setup", 0x3ee96: "MSDU cell setup",
    0x3eed8: "MSDU cell lookup", 0x3ef08: "MSDU cell lookup",
    0x42e68: "peer context", 0x42e98: "link peer context", 0x42ec8: "peer context lookup",
    0x8b5428: "completion descriptor decode", 0x8c49f2: "direct/indexed path selection",
    0x8c640c: "peer/TID scheduler", 0x8c71fc: "peer/TID selection",
    0x8dff34: "PPDU finalization", 0x9080d8: "resource pool index",
    0x90812c: "resource pool validation", 0x8e0d7c: "MAC init",
    0x8e6f44: "MAC queue occupancy", 0x8e6f4e: "MAC queue occupancy",
    0x8e6f58: "MAC queue doorbell", 0x8e6fa0: "MAC LUT low pointer read",
    0x8f9188: "MAC LUT setup", 0x39bdc: "PPU report routing", 0x39c44: "PPU report event",
}
HOST_SYMBOLS = (
    "hcc_msg_tx", "hcc_msg_tx_to_core", "hcc_queue_get_by_msg", "hcc_queue_add_msg", "ete_s_tx_queue_handle",
    "hmac_tx_msdu_ring_push", "tg1_set_tx_msdu_info_ring", "tg1_irq_host_tx_complete_isr",
    "hmac_tx_schedule_notify", "hmac_intr_tx_sched_notify",
    "tg1_update_tx_msdu_table_cell_write_index", "tg1_set_msdu_info_ring_ptr_table_base",
    "tg1_host_chip_irq_init", "tg1_host_mac_irq_callback", "hmac_tx_msdu_info_ring_table_addr_init",
)
LITERALS = {
    0x26043000, 0x26043074, 0x26043078, 0x26044000, 0x26044500,
    0x26054000, 0x2605409c, 0x26054528, 0x2720b360, 0x2720d360,
    0x00a0b360, 0x00a0d360, 0x21010924, 0x21010948, 0x61628,
}


def export_functions(out, functions):
    for address, label in sorted(functions.items()):
        function = ida_funcs.get_func(address)
        start = function.start_ea if function else address
        out.write(f"\n/* {address:#010x} {idc.get_func_name(address)} | {label} */\n")
        for ref in idautils.XrefsTo(address):
            out.write(f"// xref {ref.frm:#010x} {idc.get_func_name(ref.frm)} "
                      f"{idc.generate_disasm_line(ref.frm, 0)}\n")
        try:
            out.write(f"{ida_hexrays.decompile(start)}\n")
        except ida_hexrays.DecompilationFailure as error:
            out.write(f"// {error}\n")
        if function:
            for item in idautils.FuncItems(start):
                if ida_bytes.is_code(ida_bytes.get_full_flags(item)):
                    out.write(f"// {item:#010x} {idc.generate_disasm_line(item, 0)}\n")


def export_wcpu(out):
    out.write(f"Processor {ida_ida.inf_get_procname()}, image base {ida_nalt.get_imagebase():#x}, "
              f"big endian {ida_ida.inf_is_be()}\n")
    for start in idautils.Segments():
        segment = ida_segment.getseg(start)
        out.write(f"Segment {ida_segment.get_segm_name(segment)} {start:#x}..{segment.end_ea:#x}\n")
    out.write("\n/* reset vectors and literal table */\n")
    for address in range(0, 0x3c, 4):
        out.write(f"{address:#x} {ida_bytes.get_dword(address):08x} "
                  f"{idc.generate_disasm_line(address, 0)}\n")
    out.write("\n/* literal references in the original image files */\n")
    for name, base in (("FIRMWARE.bin", 0), ("WCPU_DDR.bin", 0x800000)):
        blob = (FIRMWARE / name).read_bytes()
        for offset in range(0, len(blob) - 3, 2):
            value, = struct.unpack_from("<I", blob, offset)
            if value not in LITERALS:
                continue
            address = base + offset
            out.write(f"{address:#010x} = {value:#010x}\n")
            for ref in idautils.XrefsTo(address):
                out.write(f"  {ref.frm:#010x} {idc.get_func_name(ref.frm)} "
                          f"{idc.generate_disasm_line(ref.frm, 0)}\n")
    export_functions(out, WCPU_TARGETS)


try:
    OUTPUT.mkdir(parents=True, exist_ok=True)
    ida_auto.auto_wait()
    if not ida_hexrays.init_hexrays_plugin():
        raise RuntimeError("ARM Hex-Rays plugin unavailable")
    input_name = ida_nalt.get_root_filename().lower()
    if input_name == "firmware.bin":
        with (OUTPUT / "tx-gates.txt").open("w", encoding="utf-8") as out:
            export_wcpu(out)
    else:
        with (OUTPUT / f"{Path(input_name).stem}-ipc.txt").open("w", encoding="utf-8") as out:
            functions = {ea: name for ea, name in idautils.Names() if name in HOST_SYMBOLS or
                         ("ba_info" in name and ("isr" in name or "process" in name))}
            if not functions:
                raise RuntimeError(f"No relevant symbols in {input_name}")
            export_functions(out, functions)
except Exception:
    traceback.print_exc()
finally:
    ida_pro.qexit(0)
