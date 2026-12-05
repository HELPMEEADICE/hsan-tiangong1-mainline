"""Export HBMB datapath initializers from an offline copy of its ARM IDA database."""

from pathlib import Path
import re
import traceback

import ida_auto
import ida_bytes
import ida_hexrays
import ida_pro
import idautils
import idc


DP_PATTERN = re.compile(
    r"^(?:hi_fam_.*|hi_dp_get_fam_cell_status|hi_dp_irq.*|hi_dp_handle.*"
    r"|hi_eqm_(?:write_tab|read_tab|tab_ready|get_que_port)|hi_queue_get_qid|hi_dp_tab_init)$"
)
DP_LOCAL_FUNCTIONS = {0xA5C, 0x2978, 0x2A28, 0x2AD4, 0x2BFC, 0x2DF0, 0x3260, 0x396C}


def main():
    ida_auto.auto_wait()
    if not ida_hexrays.init_hexrays_plugin():
        raise RuntimeError("ARM Hex-Rays unavailable")
    targets = {ea for ea, name in idautils.Names() if DP_PATTERN.fullmatch(name)} | DP_LOCAL_FUNCTIONS
    with Path(idc.ARGV[1]).open("w", encoding="utf-8") as out:
        for address in sorted(targets):
            name = idc.get_func_name(address)
            out.write(f"\n/* {address:#x} {name} */\n")
            for ref in idautils.XrefsTo(address):
                out.write(f"// {ref.frm:#x} {idc.get_func_name(ref.frm)}\n")
            if idc.get_func_attr(address, idc.FUNCATTR_START) != address:
                out.write("// Data or imported symbol.\n")
                continue
            try:
                out.write(str(ida_hexrays.decompile(address)) + "\n")
            except ida_hexrays.DecompilationFailure as error:
                out.write(f"// {error}\n")
        data = idc.get_segm_start(idc.get_name_ea_simple("g_fam_intrpt_enable"))
        out.write(f"\n/* Datapath .data at {data:#x} */\n")
        for offset in range(0x78, 0x648, 4):
            out.write(f"{offset:#05x} {ida_bytes.get_dword(data + offset):#010x}\n")


try:
    main()
except Exception:
    traceback.print_exc()
    ida_pro.qexit(1)
ida_pro.qexit(0)
