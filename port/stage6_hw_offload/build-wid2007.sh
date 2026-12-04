#!/usr/bin/env bash
set -euo pipefail

stage=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$stage/../.." && pwd)
result="$root/build/stage6_hw_offload"
source="$result/wid2007-source"
out="$result/wid2007-kernel"
images="$root/tftp/stage6_hw_offload/wid2007"
baseline="$root/build/stage6e_wifi"
compat="$root/port/stage6f_wifi"
config="$baseline/release/kernel-hbmb-stage6e-release.config"
readonly fmc=drivers/mtd/nand/hsan-fmc.c
readonly driver=drivers/net/wireless/hisilicon/hsan-wifi/boot.c
readonly dtb=hsan-tiangong1-hbmb-stage6f-wifi
readonly ramdisk=uInitrd-hbmb-stage6b-wifi
release="$root/tftp/stage6e_wifi/release"
initrd="$release/$ramdisk"
cross=${CROSS_COMPILE:-arm-linux-gnueabi-}

check_sha256() {
    printf '%s  %s\n' "$1" "$2" | sha256sum --check
}

check_sha256 bb4154446a27a0143ff78cf8df9a2c3e162c32a40e246c02659bd64ef43dece6 "$compat/compat/boot.c"
check_sha256 8e48be6e70c2e6b8362dc16e8084fcd28f6b1b9c3eebcad5a73faaf9cea0bfd9 "$compat/$dtb.dts"
check_sha256 c5f4f271204ace516021dd9b4b84a3f717c2e6ef3a09bed1c3dd5fe411964da0 "$config"
initrd_digest=$(awk -v name="$ramdisk" '$2 == name { print $1 }' "$release/SHA256SUMS")
if [[ ! $initrd_digest =~ ^[0-9a-f]{64}$ ]]; then
    echo "Missing or invalid $ramdisk SHA-256 in $release/SHA256SUMS" >&2
    exit 1
fi
check_sha256 "$initrd_digest" "$initrd"

mkdir -p "$result" "$out" "$images"
if [[ ! -f "$source/Makefile" ]]; then
    cp -a --reflink=auto "$baseline/link-peer-source" "$source"
fi
cmp "$source/$fmc" "$root/build/stage6b_wifi/source/linux-6.18.65/$fmc"
check_sha256 66d529a49a1af848d3db91b872688b9feebc010710d834c42b8327e9655c066f "$source/$fmc"

tr -d '\r' < "$compat/compat/boot.c" > "$source/$driver"
patch --batch --forward "$source/$driver" "$stage/wid2007.patch"
tr -d '\r' < "$compat/$dtb.dts" > "$source/arch/arm/boot/dts/hisilicon/$dtb.dts"
tr -d '\r' < "$config" > "$out/.config"
kernel_make=(make -C "$source" "O=$out" ARCH=arm "CROSS_COMPILE=$cross")
"${kernel_make[@]}" olddefconfig
cmp "$config" "$out/.config"
"${kernel_make[@]}" -j"${JOBS:-24}" zImage "hisilicon/$dtb.dtb"

dtb_file="$out/arch/arm/boot/dts/hisilicon/$dtb.dtb"
check_sha256 1e6b083ccc0aaa1921e43862c22e514250b33a51518b2616c11715920e8b9a9a "$dtb_file"
mkimage -A arm -O linux -T kernel -C none -a 0x85000000 -e 0x85000000 \
    -n 'Linux 6.18.65 HBMB WID 2007' -d "$out/arch/arm/boot/zImage" "$images/uImage-hbmb-stage6b-wifi"
install -m 0644 "$dtb_file" "$images/hsan-tiangong1-hbmb-stage6b-wifi.dtb"
install -m 0644 "$out/.config" "$images/kernel-hbmb-stage6f.config"
install -m 0644 "$initrd" "$images/$ramdisk"
sha256sum "$source/$driver" "$source/$fmc"
cd "$images"
sha256sum uImage-hbmb-stage6b-wifi hsan-tiangong1-hbmb-stage6b-wifi.dtb \
    kernel-hbmb-stage6f.config "$ramdisk" > SHA256SUMS
