"""Export the WCPU peer, aggregation and management paths from a copied IDB."""

from pathlib import Path
import re
import traceback

import ida_auto
import ida_bytes
import ida_funcs
import ida_hexrays
import ida_idp
import ida_pro
import ida_segregs
import ida_ua
import idautils
import idc


OUT = Path(__file__).resolve().parents[2] / "analysis/stage6f_wifi"
FUNCTIONS = {
    0x8BAB38, 0x8BA8F8, 0x8BD138, 0x8B9F90, 0x8BA240, 0x8BA684,
    0x8C49F2, 0x8C640C, 0x8C71FC, 0x8C81A8, 0x90EB62, 0x88F5FC,
    0x90F840, 0x90F84E, 0x90FADC, 0x90F760, 0x90F7BC, 0x3C148,
    0x387F8, 0x3A328, 0x8B5428,
    0x80E340, 0x36074, 0x8C6090, 0x8C60DC, 0x8C4F18, 0x8B322C,
    0x33358, 0x80E584, 0x88FA20, 0x1F70C, 0x1FD84, 0x8BA7A4, 0x8C6308,
    0x8BAD30, 0x8C6F20, 0x8E4FE4,
    0x2FCE4, 0x8C9BEC, 0x91386C, 0x91391C, 0x9138A8, 0x322EC,
    0x88AB30, 0x88EC04, 0x898054, 0x88F660, 0x37044, 0x887C04,
    0x35DC4, 0x42E68, 0x2FCA8, 0x8C63E0,
}

try:
    ida_auto.auto_wait()
    for addr in FUNCTIONS:
        if not ida_funcs.get_func(addr):
            ida_segregs.split_sreg_range(addr, ida_idp.str2reg("T"), 1, ida_segregs.SR_user)
            ida_ua.create_insn(addr)
            ida_funcs.add_func(addr)
    ida_auto.auto_wait()
    if not ida_hexrays.init_hexrays_plugin():
        raise RuntimeError("ARM Hex-Rays plugin unavailable")
    OUT.mkdir(parents=True, exist_ok=True)
    with (OUT / "ida-wcpu-ba.c").open("w", encoding="utf-8") as out:
        for addr in sorted(FUNCTIONS):
            try:
                out.write(f"\n/* {addr:#x} */\n{ida_hexrays.decompile(addr)}\n")
            except ida_hexrays.DecompilationFailure as error:
                out.write(f"/* {error} */\n")
    offsets = re.compile(r"\[R\d+,#0x(?:3D5|1B7|1B0|17C|4A0)\]|#0x(?:13AE|7D4|1DB)\b")
    with (OUT / "ida-wcpu-ba-offsets.txt").open("w", encoding="utf-8") as out:
        for addr in idautils.Functions():
            for item in idautils.FuncItems(addr):
                if not ida_bytes.is_code(ida_bytes.get_full_flags(item)):
                    continue
                line = idc.generate_disasm_line(item, 0)
                if offsets.search(line):
                    out.write(f"{addr:#x} {item:#x} {line}\n")
        for member in (0x8E4FE4, 0x8C6F20, 0x33358, 0x8C7CDC, 0x8BD138, 0x8BCF88, 0x89025C):
            out.write(f"\n{member:#x} callers\n")
            for ref in idautils.XrefsTo(member):
                out.write(f"{ref.frm:#x} {idc.get_func_name(ref.frm)}\n")
                if not ida_bytes.is_code(ida_bytes.get_full_flags(ref.frm)):
                    for item in range(ref.frm - 48, ref.frm + 64, 4):
                        out.write(f"  {item:#x} {ida_bytes.get_dword(item):#010x}\n")
except Exception:
    traceback.print_exc()
    ida_pro.qexit(1)
ida_pro.qexit(0)
