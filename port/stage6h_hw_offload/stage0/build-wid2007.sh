#!/usr/bin/env bash
set -euo pipefail

stage=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$stage/../../.." && pwd)
result="$root/build/stage6h_hw_offload/stage0"
source="$result/wid2007-source"
out="$result/wid2007-kernel"
images="$result/wid2007-images"
readonly fmc=drivers/mtd/nand/hsan-fmc.c
readonly driver=drivers/net/wireless/hisilicon/hsan-wifi/boot.c
readonly dtb=hsan-tiangong1-hbmb-stage6f-wifi
cross=${CROSS_COMPILE:-$HOME/hg680kd-mainline/source/gcc-14.2.0-nolibc/arm-linux-gnueabi/bin/arm-linux-gnueabi-}

mkdir -p "$result" "$out" "$images"
if [[ ! -f "$source/Makefile" ]]; then
    cp -a --reflink=auto "$root/build/stage6e_wifi/link-peer-source" "$source"
fi
cmp "$source/$fmc" "$root/build/stage6b_wifi/source/linux-6.18.65/$fmc"
printf '%s  %s\n' 66d529a49a1af848d3db91b872688b9feebc010710d834c42b8327e9655c066f "$source/$fmc" | sha256sum --check
printf '%s  %s\n' bb4154446a27a0143ff78cf8df9a2c3e162c32a40e246c02659bd64ef43dece6 "$stage/boot.c" | sha256sum --check
printf '%s  %s\n' 8e48be6e70c2e6b8362dc16e8084fcd28f6b1b9c3eebcad5a73faaf9cea0bfd9 "$stage/$dtb.dts" | sha256sum --check
printf '%s  %s\n' c5f4f271204ace516021dd9b4b84a3f717c2e6ef3a09bed1c3dd5fe411964da0 "$stage/kernel-hbmb-stage6f.config" | sha256sum --check

tr -d '\r' < "$stage/boot.c" > "$source/$driver"
patch --batch --forward "$source/$driver" "$stage/wid2007.patch"
tr -d '\r' < "$stage/$dtb.dts" > "$source/arch/arm/boot/dts/hisilicon/$dtb.dts"
tr -d '\r' < "$stage/kernel-hbmb-stage6f.config" > "$out/.config"
cp "$out/.config" "$out/compat.config"
kernel_make=(make -C "$source" "O=$out" ARCH=arm "CROSS_COMPILE=$cross")
"${kernel_make[@]}" olddefconfig
cmp "$out/compat.config" "$out/.config"
"${kernel_make[@]}" -j"${JOBS:-24}" zImage "hisilicon/$dtb.dtb"

mkimage -A arm -O linux -T kernel -C none -a 0x85000000 -e 0x85000000 \
    -n 'Linux 6.18.65 HBMB Stage 6h CPU' -d "$out/arch/arm/boot/zImage" "$images/uImage-hbmb-stage6b-wifi"
dtb_file="$out/arch/arm/boot/dts/hisilicon/$dtb.dtb"
printf '%s  %s\n' 1e6b083ccc0aaa1921e43862c22e514250b33a51518b2616c11715920e8b9a9a "$dtb_file" | sha256sum --check
install -m 0644 "$dtb_file" "$images/hsan-tiangong1-hbmb-stage6b-wifi.dtb"
install -m 0644 "$out/.config" "$images/kernel-hbmb-stage6f.config"
sha256sum "$source/$driver" "$source/$fmc"
cd "$images"
sha256sum uImage-hbmb-stage6b-wifi hsan-tiangong1-hbmb-stage6b-wifi.dtb kernel-hbmb-stage6f.config > SHA256SUMS
