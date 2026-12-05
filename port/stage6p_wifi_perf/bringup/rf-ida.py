"""Export RF, A-MSDU and EDCA functions from copies of the stock IDA databases."""

import os
from pathlib import Path
import traceback

import ida_auto
import ida_funcs
import ida_hexrays
import ida_idp
import ida_pro
import ida_segregs
import ida_ua
import idautils
import idc


TARGETS = {
    "wifi_host": (
        0x17408C, 0x174FB4, 0x19D2EC, 0x19D5A0, 0x19D850, 0x1A1600,
        0x73074, 0x34584, 0x640C, 0x93374, 0x14AD5C,
    ),
    "wifi_plat": (0x80BC, 0x822C, 0x95AC),
    "wcpu": (
        0x838510, 0x838D74, 0x8392C0, 0x839390, 0x8393EC, 0x8CFF9A,
        0x83951C, 0x83952C, 0x83997C, 0x88E404, 0x88E450, 0x88E49C, 0x88E4E8,
        0x8A6958, 0x8B9F90, 0x8BA240, 0x8BCF88, 0x8F0AB0, 0x0003A328, 0x8385C4, 0x84EA60,
        0x84E600, 0x8E6954, 0x8F67A0,
    ),
}


def export():
    ida_auto.auto_wait()
    if not ida_hexrays.init_hexrays_plugin():
        raise RuntimeError("ARM Hex-Rays unavailable")
    module = os.environ["STAGE6P_RF_IDA_TARGET"]
    result = Path(os.environ["STAGE6P_RF_IDA_OUT"]) / f"rf-{module}-ida.txt"
    with result.open("w", encoding="utf-8") as out:
        for address in TARGETS[module]:
            function = ida_funcs.get_func(address)
            if function is None and module == "wcpu":
                ida_segregs.split_sreg_range(address, ida_idp.str2reg("T"), 1, ida_segregs.SR_user)
                ida_ua.create_insn(address)
                ida_funcs.add_func(address)
                ida_auto.auto_wait()
                function = ida_funcs.get_func(address)
            if function is None or function.start_ea != address:
                raise RuntimeError(f"Unresolved {module} function at {address:#x}")
            out.write(f"\n/* {module} {ida_funcs.get_func_name(address)} at {address:#x} */\n")
            out.write(str(ida_hexrays.decompile(address)) + "\n")
            if address == 0x14AD5C or 0x88E404 <= address <= 0x88E4E8:
                for source in idautils.FuncItems(address):
                    out.write(f"{source:#010x} {idc.generate_disasm_line(source, 0)}\n")


try:
    export()
except Exception:
    traceback.print_exc()
    ida_pro.qexit(1)
ida_pro.qexit(0)
