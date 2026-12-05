"""Export WOE receive hooks from copies of the original ARM IDA databases."""

from pathlib import Path
import traceback

import ida_auto
import ida_bytes
import ida_hexrays
import ida_name
import ida_pro
import ida_segment
import idautils
import idc


MODULES = {
    "device": (0x4C38, 0x4EBC, 0x509C, 0x5100),
    "pie": (0x1908, 0x50AC, 0x5348, 0x53B8),
    "lsw": (0x17F4, 0x1FF0),
    "lsw-dfx": (0x6598, 0x6EA8, 0x7180, 0x7330),
    "lsw-vap": (0x10F0, 0x3604),
    "pfe-vap": (0x3CF8, 0x4554, 0x45D4, 0x4654),
    "pfe-punt": (0x1090, 0x31DC, 0x3840, 0x3894, 0x9084),
    "dp-cpu-map": (0x5D00, 0x5DF8, 0x5EAC),
    "dp-queue-counters": (0x1554, 0x538C, 0x6A7C, 0x6E44),
    "dp-ingress": (0x920, 0x9AC, 0xA5C, 0xDFC, 0x697C),
    "dp-scheduling": (0x4E4, 0x61C, 0x22A8, 0x2C88, 0x2DF0, 0x3228,
                      0x32E0, 0x396C, 0x5518),
    "pie-rx-config": (0x1908, 0x1F84, 0x20BC, 0x3BF4),
    "pie-rx-ethernet": (0x1908, 0x2254, 0x3718, 0x38CC, 0x3F90),
}


def main():
    ida_auto.auto_wait()
    if not ida_hexrays.init_hexrays_plugin():
        raise RuntimeError("ARM decompiler unavailable")
    with Path(idc.ARGV[1]).open("w", encoding="utf-8") as output:
        for address in MODULES[idc.ARGV[2]]:
            output.write(f"\n{address:#x} {idc.get_func_name(address)}\n")
            for reference in idautils.XrefsTo(address):
                output.write(f"  ref {reference.frm:#x} {idc.get_func_name(reference.frm)}\n")
            output.write(f"{ida_hexrays.decompile(address)}\n")
        if idc.ARGV[2] == "lsw-dfx":
            base = ida_name.get_name_ea(idc.BADADDR, "g_woe_dfx_cnt_status_1")
            if base == idc.BADADDR:
                raise RuntimeError("WOE counter label array unavailable")
            for index in range(256):
                raw = ida_bytes.get_bytes(base + 56 * index, 56)
                name = raw.split(b"\0", 1)[0].decode("ascii", errors="replace")
                if name:
                    output.write(f"{index}\t{name}\n")
        if idc.ARGV[2] == "dp-scheduling":
            for address in (0x8EEC, 0x8EF0):
                segment = ida_segment.getseg(address)
                output.write(f"\n{ida_segment.get_segm_name(segment)} {address:#x} "
                             f"={ida_bytes.get_wide_dword(address):#010x}\n")
                for reference in idautils.XrefsTo(address):
                    output.write(f"  ref {reference.frm:#x} {idc.get_func_name(reference.frm)}\n")


try:
    main()
except Exception:
    traceback.print_exc()
    ida_pro.qexit(1)
ida_pro.qexit(0)
