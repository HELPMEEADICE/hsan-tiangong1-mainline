"""Export the stock ARM thread launch and thread order tables in IDA."""

import os

import ida_auto
import ida_bytes
import ida_funcs
import ida_idaapi
import ida_lines
import ida_name
import ida_pro
import idautils


def export(output):
    ida_auto.auto_wait()
    for name in ("hi_quk_init", "hi_quk_start_threads", "hi_quk_start_module_threads"):
        address = ida_name.get_name_ea(ida_idaapi.BADADDR, name)
        function = ida_funcs.get_func(address)
        if function is None:
            raise RuntimeError(f"Missing stock {name}")
        output.write(f"\n{name} {address:#x}\n")
        for item in idautils.FuncItems(address):
            line = ida_lines.tag_remove(ida_lines.generate_disasm_line(item, 0))
            output.write(f"{item:08x} {line}\n")
    for name in ("dword_6690", "dword_66B4"):
        address = ida_name.get_name_ea(ida_idaapi.BADADDR, name)
        if address == ida_idaapi.BADADDR:
            raise RuntimeError(f"Missing stock {name}")
        raw = ida_bytes.get_bytes(address, 36)
        output.write(f"\n{name} {address:#x} selector={int.from_bytes(raw[:4], 'little'):#x}\n")
        for index in range(4, len(raw), 4):
            entry = raw[index:index + 4]
            output.write(f"thread={int.from_bytes(entry[:2], 'little')} "
                         f"module={entry[2]} flags={entry[3]} bytes={entry.hex()}\n")


def main():
    with open(os.environ["HSAN_STAGE6L_IDA_OUTPUT"], "w", encoding="utf-8") as output:
        export(output)
    ida_pro.qexit(0)


try:
    main()
except Exception:
    import traceback
    traceback.print_exc()
    ida_pro.qexit(1)
