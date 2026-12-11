#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only

# OpenWrt calls the platform hook at boot and on network/firewall reload.
mode=$1
flows=$(uci -q get 'network.@globals[0].steering_flows')
case "$flows" in
	''|*[!0-9]*) flows=0 ;;
esac
/usr/libexec/network/packet-steering.uc -l "$flows" "$mode" || exit

[ "$(cat /tmp/sysinfo/board_name)" = 'hsan,tiangong1-hbmb' ] || exit 0
[ "$mode" != 0 ] || exit 0
grep -Fxq '0-1' /sys/devices/system/cpu/online || exit 0

device=/sys/class/net/eth1
[ "$(basename "$(readlink -f "$device/device/driver")")" = hsan-pie ] || exit 0
set -- "$device"/queues/rx-*
[ -f "$1/rps_cpus" ] || exit 1

# The board has one hardware RX queue. Allow up to 4096 active socket flows.
# RFS uses the receiving socket's CPU when a flow has a socket-table hit.
global=/proc/sys/net/core/rps_sock_flow_entries
total=$(cat "$global") || exit
if [ "$total" -lt 4096 ]; then
	printf '4096\n' > "$global" || exit
fi
entries=$((4096 / $#))
for queue do
	printf '2\n' > "$queue/rps_cpus" || exit
	if [ "$(cat "$queue/rps_flow_cnt")" -ne "$entries" ]; then
		printf '%s\n' "$entries" > "$queue/rps_flow_cnt" || exit
	fi
done
