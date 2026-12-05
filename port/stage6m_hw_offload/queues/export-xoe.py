"""Export XOE and COP definitions from a copy of the original ARM IDA database."""

from pathlib import Path
import re
import traceback

import ida_auto
import ida_bytes
import ida_hexrays
import ida_pro
import idautils
import idc


PATTERN = re.compile(
    r"^dpu_(?:get_fw|read_fw|write_fw|read_msg|write_msg|set_msg|queue_|prefetch_|get_msg|mqoe_|set_xoe_int_cfg)"
    r"|^hi_(?:xoe_plat_regist|xoe_set_msgbuf_access|xoe_get_fw_plat|xoe_woe_.*"
    r"|mqoe_handle_irq|mqoe_irq_init|mqoe_set_oe_ovtime_interupt|mqow_clr_oe_ovtime_int_status"
    r"|cop_(?:hw_init|int_cfg_set|set_que_prof|cp_req.*|dp_access_queue|get_cfg|reg_write)"
    r"|quk_(?:irq_init|handle_irq))"
)


def main():
    ida_auto.auto_wait()
    if not ida_hexrays.init_hexrays_plugin():
        raise RuntimeError("ARM Hex-Rays unavailable")
    names = dict(idautils.Names())
    with Path(idc.ARGV[1]).open("w", encoding="utf-8") as out:
        for address, name in sorted(names.items()):
            if not PATTERN.search(name) or idc.get_func_attr(address, idc.FUNCATTR_START) != address:
                continue
            out.write(f"\n/* {address:#x} {name} */\n")
            try:
                out.write(str(ida_hexrays.decompile(address)) + "\n")
            except ida_hexrays.DecompilationFailure as error:
                out.write(f"// {error}\n")
            if name == "hi_mqoe_irq_init":
                out.write("\n/* ARM instruction order */\n")
                for item in idautils.FuncItems(address):
                    out.write(f"{item:#06x} {idc.generate_disasm_line(item, 0)}\n")
            if name != "hi_xoe_plat_regist":
                continue
            targets = {
                ref
                for item in idautils.FuncItems(address)
                for ref in idautils.DataRefsFrom(item)
                if ida_bytes.is_loaded(ref)
            }
            for ref in sorted(targets):
                out.write(f"\n/* direct data reference {ref:#x} {names.get(ref, '')} */\n")
                for offset in range(0, 128, 16):
                    out.write(f"{ref + offset:#06x} " + " ".join(
                        f"{ida_bytes.get_dword(ref + offset + col):08x}" for col in range(0, 16, 4)
                    ) + "\n")


try:
    main()
except Exception:
    traceback.print_exc()
    ida_pro.qexit(1)
ida_pro.qexit(0)
