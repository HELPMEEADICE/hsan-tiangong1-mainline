"""Export station and descriptor setup functions from a copy of a stock ARM IDB."""

from pathlib import Path
import traceback

import ida_auto
import ida_hexrays
import ida_pro
import idautils
import idc


def main():
    ida_auto.auto_wait()
    if not ida_hexrays.init_hexrays_plugin():
        raise RuntimeError("ARM Hex-Rays unavailable")
    with Path(idc.ARGV[1]).open("x", encoding="utf-8") as output:
        for name in idc.ARGV[2:]:
            address = int(name, 16) if name.startswith("0x") else idc.get_name_ea_simple(name)
            output.write(f"\n{address:#x} {name}\n")
            for caller in idautils.CodeRefsTo(address, False):
                output.write(f"  caller {caller:#x} {idc.get_func_name(caller)}\n")
            output.write(str(ida_hexrays.decompile(address)) + "\n")


try:
    main()
except Exception:
    traceback.print_exc()
    ida_pro.qexit(1)
ida_pro.qexit(0)
