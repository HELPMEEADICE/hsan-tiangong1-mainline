"""Read the HBMB WOE uplink stages through the existing watchdog guard."""

import re


PIE_STATUS = "/sys/kernel/debug/hsan-pie-stage1/status"
DFX = 0x998AC380  # XOE 787, one 32-bit word per counter.

DFX_FIELDS = {
    0: "normal_cell_get", 1: "normal_cell_free", 2: "small_cell_get", 3: "small_cell_free",
    4: "normal_cell_get_fail", 5: "normal_cell_idle_low",
    6: "small_cell_get_fail", 7: "small_cell_idle_low",
    12: "rx_dcp_ring_full", 13: "rx_80211", 14: "rx_key_search_fail", 15: "rx_mic_fail",
    18: "rx_data_type_to_cpu", 19: "band1_mpdu", 21: "band1_complete_msdu",
    24: "rx_status_error", 26: "rx_pn_check_error", 27: "rx_in_redundance_drop",
    30: "rx_right_redundance_drop", 32: "rx_drop_free_cell",
    33: "rx_reorder_window", 34: "rx_reorder_in_window", 35: "rx_reorder_left_window",
    36: "rx_reorder_right_window", 68: "rx_chip_reorder_left_drop",
    69: "rx_micro_reorder_timeout", 70: "rx_chip_reorder_timeout", 71: "rx_mld_reorder_timeout",
    88: "rx_dcp_full_free_fail", 97: "band1_tx_retry", 103: "msg_user_rx_ba_timeout",
    139: "rx_desc_invalid", 140: "rx_desc_success", 141: "rx_desc_duplicate",
    142: "rx_desc_fcs_fail", 143: "rx_desc_key_search_fail", 144: "rx_desc_mic_fail",
    145: "rx_desc_icv_fail", 146: "rx_desc_too_big", 147: "rx_desc_ring_error",
    148: "rx_desc_unexpected_done", 150: "rx_proc_report", 151: "rx_proc_buffer",
    152: "rx_proc_outside_drop", 153: "rx_proc_duplicate_drop", 154: "rx_proc_ppdu_check",
}

# The IPS and EPS offsets are for the physical WOE ingress and GEMAC2 egress.
DP_COUNTERS = {
    0x15081134: "ips_woe_rx", 0x15081138: "ips_woe_sop_drop",
    0x1508113C: "ips_woe_eop_drop", 0x15081140: "ips_woe_exlong_drop",
    0x15081144: "ips_woe_exshort_drop", 0x15081148: "ips_woe_mac_error_drop",
    0x1508114C: "ips_woe_burr_drop",
    0x15081344: "iqm_to_pfe", 0x15081348: "iqm_drop_reason",
    0x1508134C: "iqm_plb_max_drop", 0x15081350: "iqm_plb_ifb_max_drop",
    0x15081354: "iqm_th0_drop", 0x15081358: "iqm_th1_drop", 0x1508135C: "iqm_to_eqm",
    0x15202000: "eqm_in_q", 0x15202004: "eqm_drop_total", 0x15202008: "eqm_to_eps",
    0x1520200C: "eqm_over_share_drop", 0x15202010: "eqm_qtail_drop",
    0x15202014: "eqm_gtail_drop", 0x15202018: "eqm_gchip_drop", 0x1520201C: "eqm_cong_drop",
    0x15202024: "eqm_qmc_drop", 0x15202028: "eqm_sch_drop", 0x15202030: "eqm_rx_total",
    0x15202034: "eqm_rx_q2_total", 0x15202038: "eqm_q2_drop", 0x1520203C: "eqm_in_q2",
    0x152023B0: "eqm_retran_tail_drop", 0x15282090: "eps_gemac2", 0x15283010: "eps_drop",
}

GEMAC_COUNTERS = {
    0x14400400: "gemac2_rx_packets", 0x14400420: "gemac2_rx_pause",
    0x144004A0: "gemac2_rx_fcs_error", 0x144004B0: "gemac2_rx_fifo_overrun",
    0x144004D0: "gemac2_tx_packets", 0x144004F0: "gemac2_tx_pause",
    0x14400540: "gemac2_tx_crc_error", 0x14400548: "gemac2_tx_single_collision",
    0x14400550: "gemac2_tx_multi_collision", 0x14400558: "gemac2_tx_excess_collision",
    0x14400560: "gemac2_tx_late_collision", 0x14400570: "gemac2_tx_carrier_lost",
    0x14400578: "gemac2_tx_abort", 0x14400580: "gemac2_tx_fifo_underrun",
}

REGIONS = (
    (DFX, 37 * 4), (DFX + 68 * 4, 4 * 4), (DFX + 88 * 4, 4), (DFX + 97 * 4, 4),
    (DFX + 103 * 4, 4), (DFX + 139 * 4, 16 * 4),
    (0x15081134, 0x1C), (0x15081344, 0x1C), (0x15202000, 0x20),
    (0x15202024, 8), (0x15202030, 0x10), (0x152023B0, 4),
    (0x15282090, 4), (0x15283010, 4), (0x14400100, 4),
    (0x14400400, 8), (0x14400420, 8), (0x144004A0, 8), (0x144004B0, 8),
    (0x144004D0, 8), (0x144004F0, 8), (0x14400540, 0x28), (0x14400570, 0x18),
    # WOE user 0 control and the TID 0 RX reorder row.
    (0x1750D680, 16), (0x1750FC80, 16),
)

WORD = re.compile(rb"(?mi)^([0-9a-f]{8}) ([0-9a-f]{8})\r?$")
PIPELINE = re.compile(rb"(?m)^(NAPT_PIPE|NAPT_L3|NAPT_L3_DIAG) (.*)\r?$")


def snapshot(guard):
    reads = [f"/bin/tx-peek {address:#x} {size:#x}" for address, size in REGIONS]
    status = f"awk '/^NAPT_(PIPE |L3 |L3_DIAG )/ {{ print }}' {PIE_STATUS}"
    return guard(" && ".join(["cat /proc/uptime", *reads, status]))


def decode(output):
    words = {int(address, 16): int(value, 16) for address, value in WORD.findall(output)}
    counters = {f"woe_{name}": words[DFX + 4 * index] for index, name in DFX_FIELDS.items()}
    counters.update({name: words[address] for address, name in DP_COUNTERS.items()})
    for address, name in GEMAC_COUNTERS.items():
        counters[name] = words[address] | words[address + 4] << 32
    pipeline = {group: fields for group, fields in PIPELINE.findall(output)}
    for group in (b"NAPT_PIPE", b"NAPT_L3", b"NAPT_L3_DIAG"):
        for field in pipeline[group].split():
            name, value = field.split(b"=", 1)
            counters[f"{group.decode().lower()}_{name.decode()}"] = int(value)
    return counters, words[0x14400100]


def delta(before, after):
    """Return modular deltas for counter snapshots taken within one board boot."""
    start, _ = decode(before)
    end, _ = decode(after)
    wide = set(GEMAC_COUNTERS.values())
    return {name: (end[name] - value) % (1 << (64 if name in wide else 32))
            for name, value in start.items()}
