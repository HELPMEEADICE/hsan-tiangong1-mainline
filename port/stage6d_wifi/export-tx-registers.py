"""Export stock TX ring code and its register accessors in IDA batch mode."""

from pathlib import Path
import re
import traceback

import ida_auto
import ida_hexrays
import ida_name
import ida_nalt
import ida_pro
import idautils
import idc


OUT = Path(__file__).resolve().parents[2] / "analysis/stage6d_wifi"
RING = re.compile(r"msdu.*(ring|table)|tx_ba_info|hal_chip_init|np_wifi_cfg|"
                  r"^tg1_(?:irq_host|host_mac_irq|host_chip_irq|host_mac_reg)|"
                  r"^hmac_(?:check_read_index|get_ml_read_index)|rpt_host_intr_rptr|"
                  r"^tg1_set_(?:host_.*intr|cfg_ring_table)|"
                  r"(?:tx|rx)_ppdu_host_desc|tx_monitor_info|^tg1_pfm_.*init|^tg1.*ppdu.*queue|"
                  r"^bus_hostpa_to_devca|^rox_peri_reg_init|^bus_init", re.I)
REG = re.compile(r"(mac|wlan|wifi|woe|tx_lut|wcpu|tcm|remap|acp|sysctrl)", re.I)
ACCESS = re.compile(r"(cfg|reg|mode|base|bypass|enable|mask|clock|reset|ctrl|ptr)", re.I)


try:
    ida_auto.auto_wait()
    if not ida_hexrays.init_hexrays_plugin():
        raise RuntimeError("ARM Hex-Rays unavailable")
    OUT.mkdir(parents=True, exist_ok=True)
    out = OUT / f"{Path(ida_nalt.get_root_filename()).stem}-ida-tx.txt"
    with out.open("w", encoding="utf-8") as report:
        regs = ida_name.get_name_ea(idc.BADADDR, "g_mac_ppu_reg_base_addr")
        ppu_owners = {idc.get_func_attr(x.frm, idc.FUNCATTR_START) for x in idautils.XrefsTo(regs)}
        for ea in idautils.Functions():
            name = ida_name.get_name(ea)
            if ea in ppu_owners or RING.search(name) or (REG.search(name) and ACCESS.search(name)):
                report.write(f"\n/* {name} at {ea:#x} */\n")
                try:
                    report.write(f"{ida_hexrays.decompile(ea)}\n")
                except ida_hexrays.DecompilationFailure as error:
                    report.write(f"// {error}\n")
    print(f"Stage 6d export complete: {out}")
except Exception:
    traceback.print_exc()
finally:
    ida_pro.qexit(0)
