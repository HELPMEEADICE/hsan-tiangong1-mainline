#!/bin/busybox-stage6e sh
set -eu

case $1 in
    0|32) peer=$1 ;;
    *) exit 2 ;;
esac

out=/tmp/stage6e
bb=/bin/busybox-stage6e
"$bb" mkdir -p "$out"
peek=/bin/tx-peek
mem=/bin/wcpu-mem

"$peek" 0x26043070 0x10 >"$out/mac-table.txt"
"$peek" 0x2605409c 0x38 >"$out/mac-queue-before.txt"
"$peek" 0x26044500 4 >"$out/ba-cursor.txt"
grep -qx '26043074 2720b360' "$out/mac-table.txt"
grep -qx '26043078 00000000' "$out/mac-table.txt"

cell=$((0x2720b360 + peer * 256))
"$mem" "$cell" 32 >"$out/active-cell.bin"
set -- $("$bb" hexdump -v -e '8/4 "%08x " "\n"' "$out/active-cell.bin")
control_hex=$1
pointers_hex=$2
control=$((0x$control_hex))
pointers=$((0x$pointers_hex))
meta=$((0x$3))
consumer=$((0x$5))
printf 'peer=%u tid=0 cell=%08x producer=%04x consumer0=%04x control=%s pointers=%s\n' \
    "$peer" "$cell" "$((meta & 65535))" "$((consumer & 65535))" "$control_hex" "$pointers_hex" \
    >"$out/slots.txt"

while read -r reg address; do
    case $address in
        230[0-9a]????|240[0-9]????|27[0-3]?????)
            if "$mem" "0x$address" 224 >"$out/ppdu-$reg.bin"; then
                printf 'queue=%u ppdu=%s\n' "$(((0x$reg - 0x2605409c) / 4))" "$address" \
                    >>"$out/slots.txt"
            else
                : >"$out/ppdu-$reg.bin"
            fi ;;
    esac
done <"$out/mac-queue-before.txt"

if [ "$control" -ge "$((0x80200000))" ] && [ "$control" -lt "$((0x9fffffec))" ] &&
   [ "$pointers" -ge "$((0x80200000))" ] && [ "$pointers" -lt "$((0x9fffffec))" ]; then
    "$mem" "0x$control_hex" 20 >"$out/slot-control.bin"
    "$mem" "0x$pointers_hex" 20 >"$out/slot-address.bin"
    set -- $("$bb" hexdump -v -e '5/4 "%08x " "\n"' "$out/slot-control.bin")
    controls="$*"
    set -- $("$bb" hexdump -v -e '5/4 "%08x " "\n"' "$out/slot-address.bin")
    slot=0
    for ctl in $controls; do
        addr_hex=$1
        addr=$((0x$addr_hex))
        shift
        size=$(((0x$ctl & 4095) + 20))
        if [ "$addr" -ge "$((0x80200000))" ] && [ "$size" -gt 20 ] &&
           [ "$((addr + size))" -lt "$((0x9ffffffd))" ]; then
            shift_bytes=$((addr & 3))
            start=$(printf '%s%x' "${addr_hex%?}" "$((0x${addr_hex#???????} & 12))")
            length=$(((shift_bytes + size + 3) & ~3))
            "$mem" "0x$start" "$length" >"$out/frame-$slot.bin"
            printf 'slot=%d control=%s pointer=%s base=%s length=%u\n' \
                "$slot" "$ctl" "$addr_hex" "$start" "$size" >>"$out/slots.txt"
        else
            printf 'slot=%d control=%s pointer=%s unavailable\n' \
                "$slot" "$ctl" "$addr_hex" >>"$out/slots.txt"
        fi
        slot=$((slot + 1))
    done
fi

"$peek" 0x2605409c 0x38 >"$out/mac-queue-after.txt"
printf . >&9
"$mem" 0x23000000 0xb0000 >"$out/tcm.bin"
"$mem" 0x24000000 0xa0000 >"$out/packet-ram.bin"
"$mem" 0x27000000 0x400000 >"$out/wifi-ddr.bin"
"$mem" "$cell" 32 >"$out/active-cell-after.bin"
printf . >&9
