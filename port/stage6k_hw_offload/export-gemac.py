"""Export the factory GEMAC loopback and MIB routines from a scratch IDB."""

from pathlib import Path

import ida_auto
import ida_hexrays
import ida_name
import ida_pro
import idc


FUNCTIONS = (
    "hi_mac_hw_sel_loopback",
    "hi_mac_hw_get_loop_status",
    "himac_set_loopback",
    "hi_mac_hw_get_stats64",
    "hi_mac_hw_read_stats",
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
            print(f"/* {name} at 0x{address:x} */", ida_hexrays.decompile(address),
                  "", sep="\n", file=output)
except Exception:
    import traceback

    traceback.print_exc()
    ida_pro.qexit(1)
ida_pro.qexit(0)
