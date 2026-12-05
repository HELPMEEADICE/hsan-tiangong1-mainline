#!/usr/bin/env bash
set -euo pipefail

stage=$(cd -- "$(dirname -- "$0")" && pwd)
root=$(cd -- "$stage/../../.." && pwd)
base="$root/build/stage6k_hw_offload/diagnostic"
result="$root/build/stage6k_hw_offload/netfilter"
source="$result/source"
out="$result/kernel"
images="$result/images"
driver=drivers/net/ethernet/hisilicon/hsan-pie.c
wifi=drivers/net/wireless/hisilicon/hsan-wifi/boot.c
fmc=drivers/mtd/nand/hsan-fmc.c
dtb=hsan-tiangong1-hbmb-stage6k-ingress
config=kernel-hbmb-stage6f.config
cross=${CROSS_COMPILE:-$HOME/hg680kd-mainline/source/gcc-14.2.0-nolibc/arm-linux-gnueabi/bin/arm-linux-gnueabi-}

verify_base() {
    local tree=$1 base_config=$2 base_dtb=$3
    printf '%s  %s\n' \
        5ddd612a8fd2eca136a5b6eced1bbcd5ba238422c1b2419dc75d9a48d40171f7 "$base_dtb" \
        1e4800686c74f1c97326a31ddee97ee5c41f432b1998d65ddcb8ba26fd6b7320 "$base_config" \
        c6fda7ff16a4c6ebc435a3a0dcc5263f4676ec94624ba3cc861a6d54e6683af0 "$tree/$driver" \
        d2c37d868ab89e4be32ee903aafe03f56e7077c7baea30731df6ac390de81664 "$tree/$wifi" \
        66d529a49a1af848d3db91b872688b9feebc010710d834c42b8327e9655c066f "$tree/$fmc" | sha256sum --check
}

mkdir -p -- "$out" "$images"
exec 8>"$result/.build.lock"
flock -x 8
if [[ ! -f "$source/Makefile" ]]; then
    (
        flock -s 9
        verify_base "$base/source" "$base/images/$config" "$base/images/hsan-tiangong1-hbmb-stage6b-wifi.dtb"
        snapshot=$(mktemp -d "$result/source.XXXXXX")
        cp -a --reflink=auto "$base/source/." "$snapshot"
        cp -- "$base/images/$config" "$result/base.config"
        cp -- "$base/images/hsan-tiangong1-hbmb-stage6b-wifi.dtb" "$result/base.dtb"
        mv -T -- "$snapshot" "$source"
    ) 9<"$base/.build.lock"
fi
verify_base "$source" "$result/base.config" "$result/base.dtb"

test "$(make -s -C "$source" kernelversion)" = 6.18.65
"$source/scripts/kconfig/merge_config.sh" -m -O "$out" "$result/base.config" "$stage/nft-flowtable.config"
kernel_make=(make -s -C "$source" "O=$out" ARCH=arm "CROSS_COMPILE=$cross")
"${kernel_make[@]}" olddefconfig
while IFS= read -r option; do
    case "$option" in CONFIG_*=y) grep -Fx "$option" "$out/.config" ;; esac
done < "$stage/nft-flowtable.config"
diff -u <(grep -E '^(# )?CONFIG_MTD[=_]' "$result/base.config") \
    <(grep -E '^(# )?CONFIG_MTD[=_]' "$out/.config")
"$source/scripts/diffconfig" "$result/base.config" "$out/.config" | tee "$result/config.diff"
"${kernel_make[@]}" -j"${JOBS:-24}" zImage "hisilicon/$dtb.dtb"

dtb_path="$out/arch/arm/boot/dts/hisilicon/$dtb.dtb"
cmp -- "$result/base.dtb" "$dtb_path"
printf 'DTB byte-identical to Stage 6k diagnostic-7\n'
dtc -q -I dtb -O dts "$dtb_path" > "$result/board.dts"
test "$(grep -c 'read-only;' "$result/board.dts")" -eq 11
sha256sum "$source/$driver" "$source/$wifi" "$source/$fmc"
mkimage -A arm -O linux -T kernel -C none -a 0x85000000 -e 0x85000000 \
    -n 'Linux 6.18.65 HBMB 6k Netfilter' -d "$out/arch/arm/boot/zImage" "$images/uImage-hbmb-stage6b-wifi"
install -m 0644 "$dtb_path" "$images/hsan-tiangong1-hbmb-stage6b-wifi.dtb"
install -m 0644 "$out/.config" "$images/$config"
cd -- "$images"
sha256sum uImage-hbmb-stage6b-wifi hsan-tiangong1-hbmb-stage6b-wifi.dtb "$config" > SHA256SUMS
