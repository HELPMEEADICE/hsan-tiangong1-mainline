#!/bin/sh
# Run immediately before, during, and after a benchmark window.
# Optional arguments select interfaces. With no arguments, capture both GEMACs.

show_file() {
	[ -r "$1" ] || return 0
	printf '\n[%s]\n' "$1"
	cat "$1"
}

show_value() {
	[ -r "$1" ] || return 0
	if value=$(cat "$1" 2>/dev/null); then
		printf '%s=%s\n' "$1" "$value"
	else
		printf '%s=unavailable\n' "$1"
	fi
}

mib=0
if [ "${1-}" = --gemac2-mib ]; then
	mib=1
	shift
fi

show_gemac2_mib() {
	dt=/sys/firmware/devicetree/base
	node=$dt/ethernet@12080000
	if ! [ -r "$dt/compatible" ] ||
	   ! tr '\000' '\n' < "$dt/compatible" | grep -Fxq 'hsan,tiangong1-hbmb' ||
	   ! [ -e /sys/bus/platform/drivers/hsan-pie/12080000.ethernet ] ||
	   ! [ -r "$node/reg-names" ] || ! [ -r "$node/reg" ] ||
	   [ "$(tr '\000' '\n' < "$node/reg-names" | sed -n '2p')" != gemac ] ||
	   [ "$(dd if="$node/reg" bs=1 skip=8 count=8 2>/dev/null | hexdump -v -e '8/1 "%02x"')" != 1440000000010000 ]; then
		printf 'GEMAC2 MIB mapping unavailable\n'
		return
	fi
	# Same low-then-high order as the driver's lo_hi_readq() MAC MIB accessor.
	for pair in rx_frames:0x14400400 tx_frames:0x144004d0; do
		low_at=${pair#*:}
		high_at=$(printf '0x%08x' "$((low_at + 4))")
		low=$(devmem "$low_at" 32 2>/dev/null) || low=unavailable
		high=$(devmem "$high_at" 32 2>/dev/null) || high=unavailable
		printf '%s low=%s high=%s\n' "${pair%:*}" "$low" "$high"
	done
}

[ "$#" -gt 0 ] || set -- eth1 eth0
for interface do
	case "$interface" in
		''|*[!a-zA-Z0-9_.:-]*)
			printf 'Invalid interface name: %s\n' "$interface" >&2
			exit 2
			;;
	esac
done

printf '[snapshot start UTC] %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
show_file /proc/uptime
show_file /proc/sys/kernel/random/boot_id
show_file /proc/stat
show_file /proc/softirqs
show_file /proc/net/softnet_stat
show_file /proc/net/dev

if [ "$mib" = 1 ]; then
	printf '\n[GEMAC2 hardware frame totals]\n'
	show_gemac2_mib
fi

printf '\n[IPv4 and UDP socket counters]\n'
awk '/^(Ip|Udp):/' /proc/net/snmp

if interrupts=$(cat /proc/interrupts); then
	printf '\n[/proc/interrupts]\n%s\n' "$interrupts"
	printf '\n[IRQ affinity]\n'
	irq_numbers=$(printf '%s\n' "$interrupts" | awk '/^[[:space:]]*[0-9]+:/ { sub(/:$/, "", $1); print $1 }')
	for irq in $irq_numbers; do
		show_value "/proc/irq/$irq/smp_affinity_list"
		show_value "/proc/irq/$irq/effective_affinity_list"
	done
fi

printf '\n[CPU policy]\n'
show_value /sys/devices/system/cpu/online
for policy in /sys/devices/system/cpu/cpufreq/policy*; do
	[ -d "$policy" ] || continue
	for attribute in affected_cpus scaling_driver scaling_governor scaling_cur_freq scaling_min_freq scaling_max_freq; do
		show_value "$policy/$attribute"
	done
done

printf '\n[PL310 registers]\n'
# The original HBMB DT and stock boot log identify this controller aperture.
for register in cache_id:0x7f000000 control:0x7f000100 aux_control:0x7f000104; do
	value=$(devmem "${register#*:}" 32 2>/dev/null) || value=unavailable
	printf '%s %s %s\n' "${register%:*}" "${register#*:}" "$value"
done

if [ -r /proc/device-tree/ethernet@12080000/interrupt-names ]; then
	printf '\n[PIE RX interrupt registers]\n'
	for register in pending0:0x12080300 mask0:0x12080400 pending7:0x1208031c mask7:0x1208041c; do
		value=$(devmem "${register#*:}" 32 2>/dev/null) || value=unavailable
		printf '%s %s %s\n' "${register%:*}" "${register#*:}" "$value"
	done
fi

printf '\n[Network parameters]\n'
for key in rmem_max wmem_max netdev_max_backlog netdev_budget netdev_budget_usecs rps_sock_flow_entries; do
	show_value "/proc/sys/net/core/$key"
done
for key in tcp_rmem tcp_wmem tcp_congestion_control tcp_available_congestion_control tcp_timestamps; do
	show_value "/proc/sys/net/ipv4/$key"
done
for key in rx_batch_doorbell rx_refill_batch8; do
	show_value "/sys/module/hsan_pie/parameters/$key"
done

for interface do
	device="/sys/class/net/$interface"
	printf '\n[Interface %s]\n' "$interface"
	if [ ! -d "$device" ]; then
		printf 'Interface unavailable\n'
		continue
	fi
	for attribute in carrier speed duplex mtu; do
		show_value "$device/$attribute"
	done
	ip -s link show dev "$interface"
	if command -v ethtool >/dev/null 2>&1; then
		for option in -S -k -g -c -a; do
			printf '\n[ethtool %s %s]\n' "$option" "$interface"
			ethtool "$option" "$interface" 2>&1
		done
	fi
	printf '\n[Queue affinity and limits]\n'
	for queue in "$device"/queues/rx-* "$device"/queues/tx-*; do
		[ -d "$queue" ] || continue
		for attribute in rps_cpus rps_flow_cnt xps_cpus xps_rxqs byte_queue_limits/limit byte_queue_limits/inflight; do
			show_value "$queue/$attribute"
		done
	done
done

printf '\n[snapshot end UTC] %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
show_file /proc/uptime
