"""Export stock TG1 station and Block Ack paths from the ARM Hex-Rays database."""

from pathlib import Path
import re
import traceback

import ida_auto
import ida_hexrays
import ida_pro
import idautils
import idc


PATTERN = re.compile(
    r"^(hmac_(?:mgmt_(?:[rt]x_(?:addba|delba|ampdu)|rx_action|encap_addba)|config_user_(?:rate_info|info|cap|num_spatial_stream_cap|"
    r"asoc_state|mpdu_info_depth)|config_(?:set_ampdu|ampdu|auto_ba|set_vap_disable_ampdu|set_baw)|"
    r"(?:[rt]x_)?ba_(?:tx_|rx_|add|del|need)|tx_ampdu|tx_mgmt_send_event|user_add_notify_alg|vap_sync_update|tx_get_max_ampdu_num|"
    r"pfm_(?:user_info_update|urp_info_update|user_change_notify)|update_(?:user_tid|vap)_txq_table|"
    r"txq_table_init|tx_sched_proc|tx_get_max_ampdu_num|check_tx_sched_notify)|hdpp_vap_sync_write|sub_93920|sub_FB5C8|hmac_(?:"
    r"proc_(?:he|vht)_cap_ie|vap_check_ht_capabilities_ap)|mac_ie_(?:parse_he_cap|proc_ht_sta)|mac_user_(?:[gs]et_(?:he|ht|vht)_hdl)|hdpp_user_sync_write|hal_irq_host_rx_complete_isr|"
    r"tg1_(?:tx_ba_info_dscr_get|host_chip_irq_init|host_mac_irq_callback|irq_host_|.*rx.*ba_lut))"
)
outdir = Path(__file__).resolve().parents[2] / "analysis/stage6f_wifi"

try:
    ida_auto.auto_wait()
    if not ida_hexrays.init_hexrays_plugin():
        raise RuntimeError("ARM Hex-Rays plugin unavailable")
    outdir.mkdir(parents=True, exist_ok=True)
    with (outdir / "ida-stock-sta-ba.c").open("w", encoding="utf-8") as out:
        import ida_bytes

        for table, start in (("Band", 0x1ecf48), ("Common", 0x1ecfc8)):
            out.write(f"/* {table} MAC IRQ dispatch\n")
            for bit in range(32):
                pointer = ida_bytes.get_dword(start + 4 * bit)
                out.write(f" * {bit:2d} {pointer:#09x} {idc.get_func_name(pointer) if pointer else '(empty)'}\n")
            out.write(" */\n")
        targets = {addr: name for addr, name in idautils.Names() if PATTERN.match(name)}
        targets.update({0x93920: "vap_sync_fields", 0xFB5C8: "write_user_tid_queue_table",
                        0xF85D8: "tx_frame_control", 0xFB0A0: "tx_pn_sequence", 0xFB2D4: "tx_amsdu",
                        0x1A6B4C: "tx_msdu_first", 0x1A6B90: "tx_msdu_amsdu_count"})
        for addr, name in sorted(targets.items()):
            out.write(f"\n/* {addr:#x} {name} */\n")
            for ref in idautils.XrefsTo(addr):
                out.write(f"// {ref.frm:#x} {idc.get_func_name(ref.frm)}\n")
            try:
                out.write(str(ida_hexrays.decompile(addr)) + "\n")
            except ida_hexrays.DecompilationFailure as error:
                out.write(f"// {error}\n")
except Exception:
    traceback.print_exc()
    ida_pro.qexit(1)
ida_pro.qexit(0)
