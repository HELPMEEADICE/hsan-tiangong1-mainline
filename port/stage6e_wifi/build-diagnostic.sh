#!/usr/bin/env bash
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
build="$root/build/stage6e_wifi"
baseline="$root/build/stage6b_wifi"
source="$baseline/source/linux-6.18.65"
cross=${CROSS_COMPILE:-arm-linux-gnueabi-}
cc=${BUSYBOX_CC:-${cross}gcc}

case ${1:-all} in
    all|tools|kernel|link-peer|release) mode=${1:-all} ;;
    *) exit 2 ;;
esac

if [[ $mode == all || $mode == tools ]]; then
    mkdir -p "$build/tools" "$build/transfer-busybox"
    "$cc" -march=armv7-a -mtune=cortex-a9 -static -Os -Wall -Wextra -Werror -s \
        "$root/port/stage6e_wifi/wcpu-mem.c" -o "$build/tools/wcpu-mem"
    busybox=(make -s -C "$root/src/busybox-1.37.0" "O=$build/transfer-busybox"
             ARCH=arm "CROSS_COMPILE=$cross" "CC=$cc")
    "${busybox[@]}" allnoconfig > "$build/transfer-busybox/config.log"
    "$source/scripts/config" --file "$build/transfer-busybox/.config" \
        -e STATIC -e LFS -e GZIP -e BASE64 -e HEXDUMP -e MKDIR \
        -e ASH -e SH_IS_ASH -e ASH_PRINTF -e ASH_ECHO -e ASH_TEST -e FEATURE_SH_MATH
    "${busybox[@]}" oldconfig </dev/null >> "$build/transfer-busybox/config.log"
    "${busybox[@]}" -j"${JOBS:-8}" busybox
    install -m 0755 "$build/transfer-busybox/busybox" "$build/tools/wcpu-transfer"
fi

if [[ $mode != tools ]]; then
    variant=trace
    if [[ $mode == link-peer || $mode == release ]]; then
        variant=$mode
        driver=drivers/net/wireless/hisilicon/hsan-wifi/boot.c
        trial="$build/link-peer-source"
        if [[ ! -f "$trial/Makefile" ]]; then
            cp -a --reflink=auto "$source" "$trial"
        fi
        tr -d '\r' < "$source/$driver" > "$trial/$driver"
        patch --batch --forward "$trial/$driver" "$root/port/stage6e_wifi/link-peer-offset.patch"
        if [[ $mode == release ]]; then
            patch --batch --forward "$trial/$driver" "$root/port/stage6e_wifi/native-default.patch"
            patch --batch --forward "$trial/$driver" "$root/port/stage6e_wifi/native-band.patch"
            patch --batch --forward "$trial/$driver" "$root/port/stage6e_wifi/native-band-link.patch"
        fi
        cmp "$source/drivers/mtd/nand/hsan-fmc.c" "$trial/drivers/mtd/nand/hsan-fmc.c"
        source="$trial"
    fi
    out="$build/$variant-kernel"
    if [[ $mode == release ]]; then
        out="$build/link-peer-kernel"
    fi
    mkdir -p "$out" "$build/$variant"
    cp "$baseline/kernel/.config" "$out/.config"
    "$source/scripts/config" --file "$out/.config" \
        -e KPROBES -e KPROBE_EVENTS -e FTRACE -e TRACING -e KALLSYMS -e KALLSYMS_ALL
    make_args=(make -s -C "$source" "O=$out" ARCH=arm "CROSS_COMPILE=$cross")
    "${make_args[@]}" olddefconfig
    grep -qx 'CONFIG_KPROBE_EVENTS=y' "$out/.config"
    "${make_args[@]}" -j"${JOBS:-12}" zImage
    grep -E ' t tg1_(submit|mailbox_send)$' "$out/System.map"
    mkimage -A arm -O linux -T kernel -C none -a 0x85000000 -e 0x85000000 \
        -n "Linux 6.18.65 HBMB 6e $variant" -d "$out/arch/arm/boot/zImage" \
        "$build/$variant/uImage-hbmb-stage6b-wifi"
    install -m 0644 "$out/.config" "$build/$variant/kernel-hbmb-stage6e-$variant.config"
fi
