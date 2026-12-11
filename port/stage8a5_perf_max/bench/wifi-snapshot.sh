#!/bin/sh
# Run on the OpenWrt RAM image immediately before, during and after a test.
set -eu
export LC_ALL=C

usage() {
	printf '%s\n' 'Usage: wifi-snapshot.sh LABEL [wlan0|wlan1|none] [ETHERNET] [--pie] [--station] [--registers] [--wcpu-peer] [--eqm-detail] [--eqm-queues]' >&2
	exit 2
}

[ "$#" -ge 1 ] || usage
label=$1
shift
wlan=wlan0
ethernet=eth1
pie=0
station=0
registers=0
wcpu_peer=0
eqm_detail=0
eqm_queues=0

case "${1-}" in
	wlan0|wlan1|none) wlan=$1; shift ;;
	''|--*) ;;
	*) usage ;;
esac
case "${1-}" in
	''|--*) ;;
	*) ethernet=$1; shift ;;
esac
case "$ethernet" in
	''|-*|*[!a-zA-Z0-9_.-]*) usage ;;
esac
while [ "$#" -gt 0 ]; do
	case "$1" in
		--pie) pie=1 ;;
		--station) station=1 ;;
		--registers) registers=1 ;;
		--wcpu-peer) wcpu_peer=1 ;;
		--eqm-detail) eqm_detail=1 ;;
		--eqm-queues) eqm_queues=1 ;;
		*) usage ;;
	esac
	shift
done

section() {
	printf '\n[%s]\n' "$1"
}

run_optional() {
	if command -v "$1" >/dev/null 2>&1; then
		"$@" || printf 'unavailable: %s\n' "$*"
	else
		printf 'unavailable: %s\n' "$1"
	fi
}

read_ch6_eqm_queues() (
	bringup=/sys/bus/platform/devices/20000000.wifi/bringup
	[ -w "$bringup" ] || return 1
	previous=$(dmesg | awk '/WOE EQM table80 scanned / { last=$0 } END { print last }')
	# The existing locked driver command reads the table without clearing or changing queues.
	printf '%s\n' woe-cpu-queues > "$bringup" || return 1
	dmesg | awk -v previous="$previous" '
		/WOE EQM table81 qid=[0-9]+ out=/ {
			id=$0
			sub(/^.* qid=/, "", id)
			sub(/ .*/, "", id)
			id+=0
			if (id == 0) {
				count=1
				extra_count=0
				rows[1]=$0
			} else if (id >= 33 && id <= 72 && count && id == count + 32) {
				rows[++count]=$0
			} else if (count == 9 && ((id >= 97 && id <= 104 && id == extra_count + 97) ||
						 (id == 124 && extra_count == 8))) {
				extras[++extra_count]=$0
			}
		}
		/WOE EQM table80 scanned / {
			complete=(count == 41 && $0 != previous)
			extras_complete=(complete && extra_count == 9)
			count=0
		}
		END {
			if (!complete || count)
				exit 1
			for (i=1; i<=41; i++)
				print rows[i]
			print "\n[eqm-ch6-dp33-and-qid124]"
			if (extras_complete) {
				for (i=1; i<=9; i++)
					print extras[i]
			} else {
				print "Complete EQM table81 qids 97-104,124 unavailable"
			}
		}'
)

wcpu_read_word() {
	word=$(devmem "$1" 32 2>/dev/null) || return 1
	[ "${#word}" -eq 10 ] || return 1
	case "$word" in 0x*) ;; *) return 1 ;; esac
	case "${word#0x}" in *[!0-9a-fA-F]*) return 1 ;; esac
	printf '%s\n' "$word"
}

read_band0_txq0() (
	# Called only after WID 489, WCPU pool and peer 64 identity are verified.
	wifi_dt=$dt/wifi@20000000
	wifi_reg=23000000000b000024000000000a00002600000000200000
	if ! [ -r "$dt/compatible" ] ||
		! tr '\000' '\n' < "$dt/compatible" | grep -Fxq 'hsan,tiangong1-hbmb' ||
		! [ -e /sys/bus/platform/drivers/hsan-tg1-wifi/20000000.wifi ] ||
		! [ -r "$wifi_dt/compatible" ] ||
		! tr '\000' '\n' < "$wifi_dt/compatible" | grep -Fxq 'hisilicon,hsan-tiangong1-wifi' ||
		! [ -r "$wifi_dt/reg-names" ] || ! [ -r "$wifi_dt/reg" ] ||
		[ "$(tr '\000' '\n' < "$wifi_dt/reg-names" | sed -n '2p;4p')" != "$(printf 'tcm\nwifi-peri')" ] ||
		[ "$(dd if="$wifi_dt/reg" bs=1 skip=8 count=24 2>/dev/null | hexdump -v -e '1/1 "%02x"')" != "$wifi_reg" ] ||
		! iw dev wlan1 info | grep -Eq '^[[:space:]]*channel 6 [(]2437 MHz[)], width: 20 MHz([,[:space:]]|$)'; then
		printf '%s\n' 'WCPU Band 0 TX queue 0 board mapping or CH6 HE20 context unverified'
		return 1
	fi

	# A fixed VAP 3 slot and zero displacement select this WCPU policy word.
	slot=$(wcpu_read_word 0x23061e1c) && displacement=$(wcpu_read_word 0x23062058) || return 1
	if [ "$((slot))" -eq $((0x00091340)) ] && [ "$((displacement >> 16))" -eq 0 ]; then
		policy=$(wcpu_read_word 0x23091df4) && tid_gate=$(wcpu_read_word 0x230914bc) || return 1
		if [ "$(wcpu_read_word 0x23091df4)" = "$policy" ] &&
			[ "$(wcpu_read_word 0x230914bc)" = "$tid_gate" ] &&
			[ "$(wcpu_read_word 0x23061e1c)" = "$slot" ] &&
			[ "$(wcpu_read_word 0x23062058)" = "$displacement" ]; then
			printf 'band0_vap3_aggr_policy slot=%s displacement=%s word=%s tid_gate=%s\n' "$slot" "$displacement" "$policy" "$tid_gate"
		fi
	fi

	# The MAC publishes a bus address. Do not translate other aliases or follow its links.
	queue=0x2605409c
	descriptor=$(wcpu_read_word "$queue") || return 1
	if [ "$((descriptor & 3))" -ne 0 ] || [ "$((descriptor))" -lt $((0x23000000)) ] ||
		[ "$((descriptor + 167))" -ge $((0x230b0000)) ]; then
		printf 'WCPU Band 0 TX queue 0 pointer outside the guarded TCM range: %s\n' "$descriptor"
		return 1
	fi
	peer_word=$(printf '0x%08x' "$((descriptor + 132))")
	aggr_word=$(printf '0x%08x' "$((descriptor + 148))")
	window_word=$(printf '0x%08x' "$((descriptor + 164))")
	peer_start=$(wcpu_read_word "$peer_word") || return 1
	if [ "$((peer_start & 0xfff))" -ne 64 ]; then
		printf 'WCPU Band 0 TX queue 0 transient descriptor %s peer field: %s\n' "$descriptor" "$peer_start"
		return 1
	fi
	aggr=$(wcpu_read_word "$aggr_word") && window=$(wcpu_read_word "$window_word") || return 1
	# A reusable slot can change even when the address does not. Confirm the captured words too.
	[ "$(wcpu_read_word "$aggr_word")" = "$aggr" ] && [ "$(wcpu_read_word "$window_word")" = "$window" ] &&
		[ "$(wcpu_read_word "$peer_word")" = "$peer_start" ] && [ "$(wcpu_read_word "$queue")" = "$descriptor" ] &&
		[ "$(wcpu_read_word "$id_address")" = "$record_id" ] || return 1
	enabled=$((aggr >> 31 & 1))  # D+151 bit 7
	window_minus_one=$((window >> 4 & 0x3ff))  # LE16(D+164) bits 13:4
	configured_window=disabled
	[ "$enabled" -eq 0 ] || configured_window=$((window_minus_one + 1))
	printf 'band0_txq0 descriptor=%s peer=64 aggr_word=%s window_word=%s enabled=%s configured_window=%s\n' \
		"$descriptor" "$aggr" "$window" "$enabled" "$configured_window"
)

read_wcpu_peer() {
	case "$wlan" in wlan0) id=32 ;; wlan1) id=64 ;; *) return 0 ;; esac
	last=$(dmesg | awk '/WID 489 peer / {for (i=2;i<NF;i++) if ($i=="peer" && $(i-1)=="489") id=$(i+1)} END {print id}')
	if [ "$last" != "$id" ]; then
		printf 'Expected peer %s was not the last WID 489 observation\n' "$id"
		return 0
	fi
	capacity=$(devmem 0x2306206c 32) || return 1
	stride=$(devmem 0x23062070 32) || return 1
	base=$(devmem 0x23062080 32) || return 1
	printf 'peer=%s capacity=%s stride=%s base=%s\n' "$id" "$capacity" "$stride" "$base"
	case "$capacity:$stride:$base" in
		0x00000140:0x00000450:0x00[Aa]99080) ;;
		*) printf 'Unrecognized WCPU peer pool\n'; return 0 ;;
	esac
	start=$((base + id * stride))
	[ "$start" -ge $((0x00800000)) ] && [ "$((start + stride))" -le $((0x00c00000)) ] || return 1
	peer_ddr=$((0x27000000 + start - 0x00800000))
	id_address=$(printf '0x%08x' "$((peer_ddr + 24))")
	record_id=$(wcpu_read_word "$id_address") || return 1
	printf 'record_id %s %s\n' "$id_address" "$record_id"
	if [ "$((record_id & 0xffff))" -ne "$id" ]; then
		printf 'Peer record identity mismatch\n'
		return 0
	fi
	for offset in 16 20 32 36 56 60 68 72 76 80 84 88 156 400 408; do
		address=$(printf '0x%08x' "$((peer_ddr + offset))")
		value=$(devmem "$address" 32) || return 1
		printf 'offset_%03x %s %s\n' "$offset" "$address" "$value"
	done
	if [ "$wlan" = wlan1 ]; then
		# Bit 15 gates one WCPU HE scheduling branch in the captured firmware.
		value=$(devmem 0x2725fb00 32 2>/dev/null) || value=unavailable
		printf 'he_scheduler_global 0x2725fb00 %s\n' "$value"
		case "$label" in
			ch6-down-p[14]+[0-9]s|ch6-down-p[14]+[0-9][0-9]s)
				section wcpu-band0-tid0-state
				for offset in 276 280 420 432 436 440 444 972 980; do
					address=$(printf '0x%08x' "$((peer_ddr + offset))")
					value=$(wcpu_read_word "$address") || return 1
					printf 'offset_%03x %s %s\n' "$offset" "$address" "$value"
				done
				[ "$(wcpu_read_word "$id_address")" = "$record_id" ] || return 1
				section wcpu-band0-txq0-configuration
				captured=0
				for attempt in 1 2 3 4; do
					if sample=$(read_band0_txq0); then
						captured=1
						break
					fi
				done
				[ -z "$sample" ] || printf '%s\n' "$sample"
				[ "$captured" -ne 0 ] || printf '%s\n' 'WCPU Band 0 TX queue 0 witness unavailable'
				;;
		esac
		case "$label" in
			ch6-down-p[14]-before|ch6-down-p[14]-after|ch6-down-p[14]+[0-9]s|ch6-down-p[14]+[0-9][0-9]s)
				probe=${0%/*}/rate-context.sh
				if [ -r "$probe" ]; then
					section wcpu-band0-rate-context
					sh "$probe" "$label" || :
				fi ;;
		esac
	fi
}

printf '\n=== snapshot begin: %s wlan=%s ethernet=%s ===\n' "$label" "$wlan" "$ethernet"
cat /proc/uptime

section cpu
awk '/^cpu([0-9]+)? /' /proc/stat
section softirqs
awk 'NR == 1 || /NET_TX:|NET_RX:|TIMER:/' /proc/softirqs
section softnet
cat /proc/net/softnet_stat
section interrupts
awk 'NR == 1 || tolower($0) ~ /gmac|gemac|pie|woe|wlan|wifi|hcc|tg1|mac-rx|eth[0-9]|twd|arch_timer/' /proc/interrupts

section netdev
awk -v ethernet="$ethernet" -v wlan="$wlan" '
	NR < 3 { print; next }
	{ split($0, fields, ":"); gsub(/[[:space:]]/, "", fields[1]) }
	fields[1] == ethernet || fields[1] == wlan { print }
' /proc/net/dev

section "ethtool -S $ethernet"
run_optional ethtool -S "$ethernet"

wifi_flow=/sys/bus/platform/devices/20000000.wifi/tx_flow
section wlan-tx-flow
if [ -r "$wifi_flow" ]; then
	cat "$wifi_flow"
else
	printf 'unavailable: %s\n' "$wifi_flow"
fi

if [ "$wlan" != none ]; then
	section "qdisc $wlan"
	run_optional tc -s qdisc show dev "$wlan"
fi

if [ "$wlan" = wlan1 ] && [ "$wcpu_peer" = 1 ]; then
	section woe-band0-tx
	band0_tx=/sys/bus/platform/devices/20000000.wifi/woe_band0_tx
	if [ -r "$band0_tx" ]; then
		cat "$band0_tx" || printf 'WOE Band 0 TX snapshot unavailable\n'
	else
		printf 'unavailable: %s\n' "$band0_tx"
	fi
fi

if [ "$pie" = 1 ]; then
	# The driver accumulates clear-on-read IFC rows into software counters.
	# One read serves all filters. Avoid polling this shared diagnostic excessively.
	pie_status=/sys/kernel/debug/hsan-pie-stage1/status
	section pie-offload
	if [ -r "$pie_status" ]; then
		awk '/^(NAPT_PIPE|WOE_FLOW_TABLE|WOE_IFC|WOE_STATIC|GEMAC3_LOOP) / ||
			(/^WOE_FLOW / && ++flows <= 16) { print }
			END { if (flows > 16) printf "WOE_FLOW omitted=%d\n", flows - 16 }
		' "$pie_status"
	else
		printf 'unavailable: %s\n' "$pie_status"
	fi
fi

if [ "$registers" = 1 ]; then
	section fermion-rx-and-egress
	# XOE 787 in the sealed pool layout, plus the documented PIE egress counters.
	while read -r name offset; do
		address=$(printf '0x%08x' "$((0x998ac380 + offset * 4))")
		value=$(devmem "$address" 32 2>/dev/null) || value=unavailable
		printf '%s %s %s\n' "$name" "$address" "$value"
	done <<'EOF'
normal_cell_get_fail 4
small_cell_get_fail 6
rx_dcp_ring_full 12
band1_mpdu 19
band0_mpdu 20
band1_complete_msdu 21
band0_complete_msdu 22
rx_status_error 24
rx_pn_check_error 26
rx_reorder_in_window 34
rx_reorder_right_window 36
tx_receive_pkt 40
tx_release_full 41
tx_end_aggr 46
tx_non_push_txq_fail 60
tx_mld_push_txq_fail 61
tx_non_mld_end_aggr 67
rx_micro_reorder_timeout 69
rx_chip_reorder_timeout 70
tx_soft_ba 72
tx_invalid_user 84
tx_invalid_link 85
txq_send_ba_add_fail 86
rx_desc_fcs_fail 142
rx_desc_mic_fail 144
EOF
	for pair in ips_woe_rx:0x15081134 eqm_drop_total:0x15202004 eps_gemac2:0x15282090 eps_drop:0x15283010; do
		address=${pair#*:}
		value=$(devmem "$address" 32 2>/dev/null) || value=unavailable
		printf '%s %s %s\n' "${pair%:*}" "$address" "$value"
	done
	section woe-user-rx-dfx
	# XOE 796 holds two u32 maintenance entries per WOE user, drop then retry.
	for user in 0 1 2; do
		for field in drop retry; do
			offset=$((user * 8))
			[ "$field" = drop ] || offset=$((offset + 4))
			address=$(printf '0x%08x' "$((0x998aff80 + offset))")
			value=$(devmem "$address" 32 2>/dev/null) || value=unavailable
			printf 'user%s_%s %s %s\n' "$user" "$field" "$address" "$value"
		done
	done
fi

dt=/sys/firmware/devicetree/base
pie_dt=$dt/ethernet@12080000
if [ "$eqm_detail" = 1 ] && [ "$wlan" != none ] && [ "$ethernet" = eth1 ]; then
	section eqm-classified-registers
	if ! [ -r "$dt/compatible" ] ||
		! tr '\000' '\n' < "$dt/compatible" | grep -Fxq 'hsan,tiangong1-hbmb' ||
		! [ -e /sys/bus/platform/drivers/hsan-pie/12080000.ethernet ] ||
		! [ -r "$pie_dt/reg-names" ] || ! [ -r "$pie_dt/reg" ] ||
		[ "$(tr '\000' '\n' < "$pie_dt/reg-names" | sed -n '4p')" != eqm ] ||
		[ "$(dd if="$pie_dt/reg" bs=1 skip=24 count=8 2>/dev/null | hexdump -v -e '8/1 "%02x"')" != 1520000000001000 ]; then
		printf '%s\n' 'EQM optional diagnostic unavailable for this board mapping'
	else
	# Fixed EQM words read by stock hi_dp_dfx_dump_cnt on this SoC.
	# A second read of each nonzero class helps detect a destructive read.
		while read -r name offset; do
			address=$(printf '0x%08x' "$((0x15200000 + offset))")
			value=$(devmem "$address" 32 2>/dev/null) || value=unavailable
			printf '%s %s %s\n' "$name" "$address" "$value"
			case "$name:$value" in
				*_drop:0x00000000) ;;
				*_drop:0x*)
					again=$(devmem "$address" 32 2>/dev/null) || again=unavailable
					printf '%s_repeat %s %s\n' "$name" "$address" "$again"
					;;
			esac
		done <<'EOF'
eqm_in_q 0x2000
eqm_to_eps 0x2008
eqm_over_share_drop 0x200c
eqm_qtail_drop 0x2010
eqm_gtail_drop 0x2014
eqm_gchip_drop 0x2018
eqm_cong_drop 0x201c
eqm_qmc_drop 0x2024
eqm_sch_drop 0x2028
eqm_rx_total 0x2030
eqm_rx_q2_total 0x2034
eqm_q2_drop 0x2038
eqm_in_q2 0x203c
eqm_retran_tail_drop 0x23b0
eqm_last_in 0x6024
eqm_last_out 0x6070
EOF
		if [ "$eqm_queues" = 1 ] && [ "$wlan" = wlan0 ]; then
			section eqm-gemac2-queues
			bringup=/sys/bus/platform/devices/20000000.wifi/bringup
			if [ -w "$bringup" ] && printf '%s\n' woe-gemac2-queues > "$bringup"; then
				dmesg | awk '/WOE EQM table81 qid=8[1-8] /' | tail -n 8
				dmesg | awk '/WOE EQM tail (profile|occupancy) qid=81 /' | tail -n 2
			else
				printf '%s\n' 'EQM per-queue diagnostic unavailable'
			fi
		elif [ "$eqm_queues" = 1 ]; then
			section eqm-ch6-queues
			read_ch6_eqm_queues || printf '%s\n' 'Complete EQM table81 qids 0,33-72 unavailable'
		fi
	fi
fi

if [ "$station" = 1 ] && [ "$wlan" != none ]; then
	section "iw $wlan"
	run_optional iw dev "$wlan" info
	run_optional iw dev "$wlan" link
	run_optional iw dev "$wlan" station dump
	case "$wlan" in wlan0) client=192.168.77.2 ;; wlan1) client=192.168.78.2 ;; esac
	peer=$(ip -4 neigh show dev "$wlan" | awk -v client="$client" '$1 == client {
		for (i=2; i<NF; i++) if ($i == "lladdr") {print $(i+1); exit}
	}')
	if [ -n "$peer" ]; then run_optional iw dev "$wlan" station get "$peer"; fi
	if [ "$wcpu_peer" = 1 ] && [ -n "$peer" ]; then
		section wcpu-peer-protocol-width
		read_wcpu_peer || printf 'WCPU peer snapshot unavailable\n'
		section pl310-registers
		for register in cache_id:0x7f000000 control:0x7f000100 aux_control:0x7f000104; do
			value=$(devmem "${register#*:}" 32 2>/dev/null) || value=unavailable
			printf '%s %s %s\n' "${register%:*}" "${register#*:}" "$value"
		done
	fi
	section wlan-rate-and-ba-kernel-log
	dmesg | awk '/WID 489 peer|[RT]X ADDBA/ { print }' | tail -n 12
	if [ "$wlan" = wlan1 ] && [ "$wcpu_peer" = 1 ]; then
		section wlan-band0-wid2007
		dmesg | awk '/Band 0 WID 2007/ { print }' | tail -n 8
		section wlan-band0-link-caps
		dmesg | awk '/Band 0 CH6 link caps WID 2001/ { print }' | tail -n 4
	fi
fi

cat /proc/uptime
printf '=== snapshot end: %s ===\n' "$label"
