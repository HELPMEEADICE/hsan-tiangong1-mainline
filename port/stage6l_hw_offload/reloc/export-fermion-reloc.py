"""Export the ARM loader, relocation, ECC and start routines with idat."""

from pathlib import Path
import traceback

import ida_auto
import ida_hexrays
import ida_lines
import ida_name
import ida_pro
import idautils
import idc


FUNCTIONS = (
    "hi_load_fw",
    "hi_firmware_assign_redirect_symbol_value",
    "hi_firmware_load_redirect_symbol",
    "hi_quk_im_entry_calc_par",
    "hi_quk_im_entry_calc_ecc",
    "hi_quk_start_threads",
    "hi_quk_start_module_threads",
)


try:
    ida_auto.auto_wait()
    if not ida_hexrays.init_hexrays_plugin():
        raise RuntimeError("ARM decompiler unavailable")
    with Path(idc.ARGV[1]).open("x", encoding="utf-8") as output:
        for name in FUNCTIONS:
            address = ida_name.get_name_ea(idc.BADADDR, name)
            if address == idc.BADADDR:
                raise RuntimeError(f"Missing symbol {name}")
            print(f"/* {name} at {address:#x} */", file=output)
            print(ida_hexrays.decompile(address), file=output)
            for item in idautils.FuncItems(address):
                insn = ida_lines.tag_remove(idc.generate_disasm_line(item, 0) or "")
                print(f"{item:06x}  {insn}", file=output)
            print(file=output)
except Exception:
    traceback.print_exc()
    ida_pro.qexit(1)
ida_pro.qexit(0)
