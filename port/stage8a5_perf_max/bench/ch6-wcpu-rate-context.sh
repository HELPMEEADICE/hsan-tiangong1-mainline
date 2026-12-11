#!/bin/sh
# Standalone read-only probe for the boundaries and midpoint of a CH6 downlink.
set -eu
export LC_ALL=C

status() {
	printf 'ch6_wcpu_rate status=%s reason=%s\n' "$1" "$2"
	exit 1
}

case "${1-}:$#" in
	ch6-down-p[14]-before:1|ch6-down-p[14]-after:1|ch6-down-p[14]+[0-9]s:1|ch6-down-p[14]+[0-9][0-9]s:1) ;;
	*) status unsupported ch6-down-label-required ;;
esac

dt=/proc/device-tree
wifi_dt=$dt/wifi@20000000
wifi_driver=/sys/bus/platform/drivers/hsan-tg1-wifi/20000000.wifi
mac=70:1a:b8:e7:15:3a
if ! [ -r "$dt/compatible" ] ||
	! tr '\000' '\n' < "$dt/compatible" | grep -Fxq 'hsan,tiangong1-hbmb' ||
	! [ -e "$wifi_driver" ] || ! [ -r "$wifi_dt/compatible" ] ||
	! tr '\000' '\n' < "$wifi_dt/compatible" | grep -Fxq 'hisilicon,hsan-tiangong1-wifi' ||
	! [ -r "$wifi_dt/reg-names" ] || ! [ -r "$wifi_dt/reg" ] ||
	[ "$(tr '\000' '\n' < "$wifi_dt/reg-names" | sed -n '2p;4p')" != "$(printf 'tcm\nwifi-peri')" ] ||
	[ "$(dd if="$wifi_dt/reg" bs=1 skip=8 count=24 2>/dev/null | hexdump -v -e '1/1 "%02x"')" != '23000000000b000024000000000a00002600000000200000' ]; then
	status unsupported board-mapping
fi

active_peer() {
	iw dev wlan1 info | grep -Eq '^[[:space:]]*channel 6 [(]2437 MHz[)], width: 20 MHz([,[:space:]]|$)' &&
	iw dev wlan1 station get "$mac" | awk -v mac="$mac" '
		$1 == "Station" && tolower($2) == mac { station=1 }
		$1 == "authorized:" && $2 == "yes" { authz=1 }
		$1 == "authenticated:" && $2 == "yes" { authn=1 }
		$1 == "associated:" && $2 == "yes" { assoc=1 }
		END { exit !(station && authz && authn && assoc) }' &&
	[ "$(dmesg | awk '/WID 489 peer / {for (i=2;i<NF;i++) if ($i=="peer" && $(i-1)=="489") id=$(i+1)} END {print id}')" = 64 ]
}

word() {
	value=$(devmem "$(printf '0x%08x' "$1")" 32 2>/dev/null) || return 1
	[ "${#value}" -eq 10 ] || return 1
	case "$value" in 0x*) ;; *) return 1 ;; esac
	case "${value#0x}" in *[!0-9a-fA-F]*) return 1 ;; esac
	printf '0x%08x\n' "$((value))"
}

rate_gates() {
	gate=$(word "$((rate + 84))") || gate=unavailable
	gate_bits=unavailable
	if [ "$gate" != unavailable ]; then
		gate_bits=$((gate >> 25 & 3)) # R+87[2:1], selected by the TX path.
	fi
	algo=$(word "$((rate + 1476))") || algo=unavailable
	algo_byte=unavailable
	if [ "$algo" = 0x00059d5c ] && algo_word=$(word 0x23059d5c); then
		algo_byte=$((algo_word >> 16 & 0xff))
	fi
	protocol=$(word "$((rate + 76))") || protocol=unavailable
	protocol_byte=unavailable
	if [ "$protocol" != unavailable ]; then
		protocol_byte=$((protocol >> 8 & 0xff)) # R+77
	fi
	printf 'rate_gate_word=%s rate_gate_bits=%s rate_algo_ptr=%s rate_algo_byte2=%s rate_protocol_word=%s rate_protocol_byte=%s' \
		"$gate" "$gate_bits" "$algo" "$algo_byte" "$protocol" "$protocol_byte"
}

rate_tx_completion() {
	# sub_12958 increments two LE16 interval counters in either rate-control branch.
	primary_short=$(word "$((rate + 248))") && primary_long=$(word "$((rate + 260))") &&
		secondary_short=$(word "$((rate + 328))") && secondary_long=$(word "$((rate + 340))") || {
		printf 'unavailable'
		return
	}
	printf '%u/%u:%u/%u' "$((primary_short >> 16))" "$((primary_long >> 16))" \
		"$((secondary_short & 0xffff))" "$((secondary_long & 0xffff))"
}

capture() {
	capacity=$(word 0x2306206c) && stride=$(word 0x23062070) && pool=$(word 0x23062080) || status unavailable peer-pool-read
	[ "$capacity:$stride:$pool" = 0x00000140:0x00000450:0x00a99080 ] || status unsupported peer-pool-layout
	# With the verified pool, peer 64 lives at ACP 0x272aa480 / WCPU 0x00aaa480.
	mac_low=$(word 0x272aa490) && mac_high=$(word 0x272aa494) && id=$(word 0x272aa498) &&
	peer_mode=$(word 0x272aa49c) && caps=$(word 0x272aa4c4) || status unavailable peer-record-read
	[ "$((mac_low >> 16))" -eq $((0x1a70)) ] && [ "$mac_high" = 0x3a15e7b8 ] &&
		[ "$((id & 0xffff))" -eq 64 ] || status unsupported peer-record-identity
	[ "$((peer_mode & 1))" -eq 0 ] || status unsupported peer-rate-path

	vap=$(word 0x23061e1c) && displacement=$(word 0x23062058) || status unavailable vap-lookup-read
	[ "$vap" = 0x00091340 ] && [ "$((displacement >> 16))" -eq 0 ] || status unsupported vap-lookup
	vap_mode_ptr=$(word 0x23091828) || status unavailable vap-rate-pointer-read
	[ "$vap_mode_ptr" = 0x0005ff50 ] || status unsupported vap-rate-pointer
	vap_mode=$(word 0x2305ff50) && band_alg=$(word 0x23059d5c) && tid_ac=$(word 0x230502d0) || status unavailable vap-rate-table-read
	[ "$((vap_mode >> 8 & 0xff))" -eq 0 ] && [ "$((band_alg >> 16 & 0xff))" -eq 0 ] &&
		[ "$((tid_ac >> 16 & 0xff))" -eq 0 ] || status unsupported vap-rate-mode-or-ac

	# sub_5318 and sub_544C resolve this peer's active rate-control slot.
	slot_word=$(word 0x230576a4) || status unavailable rate-slot-read
	slot=$((slot_word >> 16 & 0xff))
	[ "$((slot_word >> 27 & 1))" -eq 1 ] && [ "$slot" -lt 64 ] || status unsupported rate-slot-inactive
	rate=$((0x27180820 + 0x5d8 * slot))
	valid=$(word "$((rate + 80))") && owner=$(word "$((rate + 1480))") &&
		lookup=$(word "$((rate + 212))") || status unavailable rate-context-read
	[ "$((valid & 0x40))" -ne 0 ] && [ "$owner" = 0x00aaa480 ] &&
		[ "$((lookup & 0xffff))" -eq 64 ] || status unsupported rate-context-owner-or-validity

	selector=$(word 0x2725e394) && variant=$(word "$((rate + 148))") || status unavailable selector-read
	block_offset=376
	[ "$((variant & 0xff))" -eq 0 ] || block_offset=448
	block0=$(word "$((rate + block_offset))") && block4=$(word "$((rate + block_offset + 4))") || status unavailable selector-block-read
	row_offset=1036
	branch=ordinary
	indices=unused
	if [ "$((selector & 0xff))" -eq 1 ] && [ "$((block0 & 0xff))" -ne 0 ] &&
		[ "$((block0 >> 8 & 0xff))" -ne 0 ]; then
		if [ "$block4" = 0xffffffff ]; then
			[ "$((block0 >> 16 & 0xff))" -eq 0 ] || status unsupported alternate-row-family
			indices=$(word "$((rate + 868))") || status unavailable alternate-indices-read
			group=$((indices >> 8 & 0xff))
			entry=$((indices >> 16 & 0xff))
			[ "$group" -lt 2 ] && [ "$entry" -lt 14 ] || status unsupported alternate-row-index
			row_offset=$((532 + 168 * group + 12 * entry))
			branch=alternate
		elif [ "$((block0 >> 24 & 0xff))" -gt 100 ]; then
			status unsupported selector-reinitializes-rate-context
		fi
	fi
	row0=$(word "$((rate + row_offset))") && row4=$(word "$((rate + row_offset + 4))") || status unavailable rate-row-read
	if [ "$branch" = alternate ]; then
		class=$((row0 & 0xff))
	else
		# The ordinary row stores protocol enum in byte 1 bits 7:4.
		case "$((row0 >> 12 & 0xf))" in
			0) class=1 ;;
			1) class=2 ;;
			2|3) class=5 ;;
			4) class=6 ;;
			8|10|11) class=10 ;;
			12|13) class=13 ;;
			*) status unsupported ordinary-row-protocol ;;
		esac
	fi
	[ "$class" -le 17 ] || status unsupported class-outside-mode-table
	mode_address=$((0x23049372 + class))
	mode_word=$(word "$((mode_address & ~3))") || status unavailable mode-table-read
	mode=$((mode_word >> ((mode_address & 3) * 8) & 0xff))
	[ "$mode" -le 5 ] || status unsupported aggregation-mode-table

	printf 'peer=64 id=%s mac_fields=%s:%s caps=%s peer_mode=%s vap_lookup=%s:%s vap_rate=%s:%s:%s slot=%s slot_raw=%s rate=0x%08x valid=%s owner=%s lookup=%s selector=%s variant=%s selector_block=%s:%s indices=%s branch=%s row_offset=%s row=%s:%s class_candidate=%s mode_candidate=%s mode_raw=%s|' \
		"$id" "$mac_low" "$mac_high" "$caps" "$peer_mode" "$vap" "$displacement" "$vap_mode" "$band_alg" "$tid_ac" \
		"$slot" "$slot_word" "$rate" "$valid" "$owner" "$lookup" "$selector" "$variant" "$block0" "$block4" "$indices" \
		"$branch" "$row_offset" "$row0" "$row4" "$class" "$mode" "$mode_word"
	rate_gates
	printf '|'
	rate_tx_completion
}

active_peer || status unsupported authorized-ch6-peer-context
if ! first=$(capture); then
	printf '%s\n' "$first"
	exit 1
fi
second=$(capture) || status unstable second-capture-failed
[ "${first%%|*}" = "${second%%|*}" ] || status unstable rate-context-changed
active_peer || status unstable authorized-ch6-peer-context-changed
first_fields=${first#*|}
second_fields=${second#*|}
gates=${first_fields%%|*}
[ "$gates" = "${second_fields%%|*}" ] || gates=rate_gates=unstable
printf 'ch6_wcpu_rate status=stable label=%s %s %s rate_tx_completion_first=%s rate_tx_completion_second=%s\n' \
	"$1" "${first%%|*}" "$gates" "${first_fields#*|}" "${second_fields#*|}"
