#!/usr/bin/env bash
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
stage="$root/build/stage6f_wifi"
baseline="$root/build/stage6e_wifi"
source="$stage/source"
out="$stage/kernel"
driver=drivers/net/wireless/hisilicon/hsan-wifi/boot.c
fmc=drivers/mtd/nand/hsan-fmc.c
dtb=hsan-tiangong1-hbmb-stage6f-wifi
cross=${CROSS_COMPILE:-arm-linux-gnueabi-}
variant=${1:-compat}
case $variant in
    compat|fixed-count) ;;
    *) echo "Usage: $0 [compat|fixed-count]" >&2; exit 2 ;;
esac

mkdir -p "$stage" "$out" "$stage/images"
if [[ ! -f "$source/Makefile" ]]; then
    cp -a --reflink=auto "$baseline/link-peer-source" "$source"
fi
if ! cmp -s "$source/$fmc" "$root/build/stage6b_wifi/source/linux-6.18.65/$fmc"; then
    echo "HSAN FMC differs from the read-only baseline" >&2
    exit 1
fi
tr -d '\r' < "$root/port/stage6f_wifi/compat/boot.c" > "$source/$driver"
if [[ $variant == fixed-count ]]; then
    patch --batch --forward "$source/$driver" "$root/port/stage6f_wifi/fixed-count.patch"
fi
tr -d '\r' < "$root/port/stage6f_wifi/$dtb.dts" > "$source/arch/arm/boot/dts/hisilicon/$dtb.dts"
if [[ ! -f "$out/.config" ]]; then
    cp "$baseline/release/kernel-hbmb-stage6e-release.config" "$out/.config"
fi
kernel_make=(make -C "$source" "O=$out" ARCH=arm "CROSS_COMPILE=$cross")
"${kernel_make[@]}" olddefconfig
cmp "$out/.config" "$baseline/release/kernel-hbmb-stage6e-release.config"
"${kernel_make[@]}" -j"${JOBS:-24}" zImage "hisilicon/$dtb.dtb"
mkimage -A arm -O linux -T kernel -C none -a 0x85000000 -e 0x85000000 \
    -n 'Linux 6.18.65 HBMB 6f' -d "$out/arch/arm/boot/zImage" \
    "$stage/images/uImage-hbmb-stage6b-wifi"
install -m 0644 "$out/.config" "$stage/images/kernel-hbmb-stage6f.config"
install -m 0644 "$out/arch/arm/boot/dts/hisilicon/$dtb.dtb" \
    "$stage/images/hsan-tiangong1-hbmb-stage6b-wifi.dtb"
sha256sum "$source/$driver" "$source/$fmc" "$stage/images/uImage-hbmb-stage6b-wifi"
