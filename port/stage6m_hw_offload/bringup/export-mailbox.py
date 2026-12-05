"""Export the stock mailbox queue or SRAM accessors from a module copy."""

import os

import ida_auto
import ida_hexrays
import ida_pro
import idc
import idautils


def main():
    ida_auto.auto_wait()
    if not ida_hexrays.init_hexrays_plugin():
        raise RuntimeError("ARM Hex-Rays unavailable")
    with open(os.environ["HSAN_STAGE6L_IDA_OUTPUT"], "w", encoding="utf-8") as output:
        addresses = os.environ["HSAN_STAGE6L_IDA_ADDRESSES"].split()
        for address in (int(item, 0) for item in addresses):
            output.write(f"\n{address:#x}\n{ida_hexrays.decompile(address)}\n")
            for item in idautils.FuncItems(address):
                output.write(f"{item:08x} {idc.generate_disasm_line(item, 0)}\n")


try:
    main()
except Exception:
    import traceback
    traceback.print_exc()
    ida_pro.qexit(1)
ida_pro.qexit(0)
