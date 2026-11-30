"""Find firmware references to the MAC Global and PPDU ring register differences."""

from pathlib import Path
import re
import traceback

import ida_auto
import ida_hexrays
import ida_pro
import idautils
import idc


OUT = Path(__file__).resolve().parents[2] / "analysis/stage6d_wifi/wcpu-mmio-ida.txt"
ABSOLUTE = re.compile(r"(?:2605333c|26053340|26053000|26045000|26045134|2604524c)", re.I)
OFFSETS = re.compile(r"#0x(?:33c|340|134|13c|24c|254)\b", re.I)
TARGETS = (0x8f9a8c, 0x8e5fb8, 0x8e691c, 0x8e6932, 0x8e6948, 0x39bdc)


try:
    ida_auto.auto_wait()
    if not ida_hexrays.init_hexrays_plugin():
        raise RuntimeError("ARM Hex-Rays unavailable")
    OUT.parent.mkdir(parents=True, exist_ok=True)
    with OUT.open("w", encoding="utf-8") as out:
        for ea in idautils.Functions():
            references = []
            for instruction in idautils.FuncItems(ea):
                line = idc.generate_disasm_line(instruction, 0) or ""
                if ABSOLUTE.search(line) or (
                        "[SP," not in line and line.startswith(("LDR", "STR")) and OFFSETS.search(line)):
                    references.append((instruction, line))
            if not references:
                continue
            out.write(f"\n/* {idc.get_func_name(ea)} {ea:#x} */\n")
            for address, disasm in references:
                out.write(f"// {address:08x}  {disasm}\n")
            try:
                out.write(f"{ida_hexrays.decompile(ea)}\n")
            except ida_hexrays.DecompilationFailure as error:
                out.write(f"// {error}\n")
        for target in TARGETS:
            for reference in idautils.XrefsTo(target):
                caller = idc.get_func_attr(reference.frm, idc.FUNCATTR_START)
                out.write(f"\n/* {target:#x} caller {caller:#x} from {reference.frm:#x} */\n")
                try:
                    out.write(f"{ida_hexrays.decompile(caller)}\n")
                except ida_hexrays.DecompilationFailure as error:
                    out.write(f"// {error}\n")
    print(f"Stage 6d MMIO export complete: {OUT}")
except Exception:
    traceback.print_exc()
finally:
    ida_pro.qexit(0)
