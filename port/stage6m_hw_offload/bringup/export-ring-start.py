"""Export the stock HBMB WOE cold-start firmware operations with idat."""

from pathlib import Path
import traceback

import ida_auto
import ida_bytes
import ida_hexrays
import ida_pro
import idautils
import idc


def main():
    ida_auto.auto_wait()
    if not ida_hexrays.init_hexrays_plugin():
        raise RuntimeError("ARM Hex-Rays unavailable")
    with Path(idc.ARGV[1]).open("w", encoding="utf-8") as output:
        if idc.ARGV[2] == "lsw":
            targets = {0x10C4, 0x3FE0, 0x4064, 0x48B8, 0x56D8, 0x5744, 0x6B68}
            for offset in (32, 124, 128, 160):
                address = ida_bytes.get_dword(0xBF8C + offset)
                output.write(f"fw_ops + {offset:#x}: {address:#x}\n")
        elif idc.ARGV[2] == "device":
            targets = {0x15A0}
        elif idc.ARGV[2] == "dp":
            targets = {0xA5C, 0x1554}
        elif idc.ARGV[2] == "mqoe":
            targets = {idc.get_name_ea_simple(name) for name in
                       ("hi_mqoe_dfx_show_comp_ring_ptr", "hi_mqoe_get_dma_channel_addr",
                        "hi_mqoe_get_chn_stat", "hi_mqoe_int_get", "hi_mqoe_get_chn_cnt")}
        else:
            targets = {idc.get_name_ea_simple(name) for name in
                       ("hi_quk_dfx_dump_all_sta", "hi_quk_dfx_show_errors_cnt")}
        for address in sorted(targets):
            output.write(f"\n{address:#x} {idc.get_func_name(address)}\n")
            for ref in idautils.CodeRefsTo(address, False):
                output.write(f"  called from {ref:#x} {idc.get_func_name(ref)}\n")
            output.write(str(ida_hexrays.decompile(address)) + "\n")


try:
    main()
except Exception:
    traceback.print_exc()
    ida_pro.qexit(1)
ida_pro.qexit(0)
