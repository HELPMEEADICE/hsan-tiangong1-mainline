#!/usr/bin/env bash
set -euo pipefail

stage=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$stage/../../.." && pwd)
baseline="$root/build/stage6h_hw_offload/stage0"
result="$root/build/stage6h_hw_offload/stage1"
source="$result/source"
out="$result/kernel"
images="$result/images"
driver=drivers/net/ethernet/hisilicon/hsan-pie.c
wifi=drivers/net/wireless/hisilicon/hsan-wifi/boot.c
fmc=drivers/mtd/nand/hsan-fmc.c
dtb=hsan-tiangong1-hbmb-stage6h-stage1
cross=${CROSS_COMPILE:-$HOME/hg680kd-mainline/source/gcc-14.2.0-nolibc/arm-linux-gnueabi/bin/arm-linux-gnueabi-}

mkdir -p "$out" "$images"
if [[ ! -f "$source/Makefile" ]]; then
    cp -a --reflink=auto "$baseline/wid2007-source" "$source"
fi
cmp "$source/$fmc" "$baseline/wid2007-source/$fmc"
printf '%s  %s\n' 66d529a49a1af848d3db91b872688b9feebc010710d834c42b8327e9655c066f "$source/$fmc" | sha256sum --check
cmp "$source/$wifi" "$baseline/wid2007-source/$wifi"
printf '%s  %s\n' 780c3f582d14b227a71f9a0be4fadc4b13b2781b0444cf899d515ef81f9e484a "$baseline/wid2007-source/$driver" | sha256sum --check
cp "$baseline/wid2007-source/$driver" "$source/$driver"
patch --batch --forward -d "$source" -p1 < "$stage/hsan-pie-stage1.patch"
tr -d '\r' < "$stage/$dtb.dts" > "$source/arch/arm/boot/dts/hisilicon/$dtb.dts"
install -m 0644 "$baseline/wid2007-images/kernel-hbmb-stage6f.config" "$out/.config"
kernel_make=(make -s -C "$source" "O=$out" ARCH=arm "CROSS_COMPILE=$cross")
"${kernel_make[@]}" olddefconfig
cmp "$baseline/wid2007-images/kernel-hbmb-stage6f.config" "$out/.config"
"${kernel_make[@]}" -j"${JOBS:-24}" zImage "hisilicon/$dtb.dtb"

mkimage -A arm -O linux -T kernel -C none -a 0x85000000 -e 0x85000000 \
    -n 'Linux 6.18.65 HBMB Stage 6h IFC' -d "$out/arch/arm/boot/zImage" "$images/uImage-hbmb-stage6b-wifi"
install -m 0644 "$out/arch/arm/boot/dts/hisilicon/$dtb.dtb" "$images/hsan-tiangong1-hbmb-stage6b-wifi.dtb"
install -m 0644 "$out/.config" "$images/kernel-hbmb-stage6f.config"
"$HOME/hg680kd-mainline/out/musl/bin/musl-gcc" -D_FILE_OFFSET_BITS=64 -std=gnu11 \
    -march=armv7-a -mtune=cortex-a9 -static -Os -Wall -Wextra -Werror \
    "$stage/ifc-capture.c" -o "$images/ifc-capture"

sha256sum "$source/$driver" "$source/$fmc" "$source/$wifi"
cd "$images"
sha256sum uImage-hbmb-stage6b-wifi hsan-tiangong1-hbmb-stage6b-wifi.dtb kernel-hbmb-stage6f.config ifc-capture > SHA256SUMS
