#!/usr/bin/env bash
set -euo pipefail

stage=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$stage/../.." && pwd)
base="$root/build/stage6h_hw_offload/stage1"
variant=${1:-napt}
case "$variant" in napt|napt-queue-probe|napt-l3if|napt-pipeline) ;; *) exit 2;; esac
result="$root/build/stage6j_hw_offload/napt"
source="$result/source"
out="$result/kernel"
images="$result/images/$variant"
driver=drivers/net/ethernet/hisilicon/hsan-pie.c
wifi=drivers/net/wireless/hisilicon/hsan-wifi/boot.c
fmc=drivers/mtd/nand/hsan-fmc.c
dtb=hsan-tiangong1-hbmb-stage6j-napt
cross=${CROSS_COMPILE:-$HOME/hg680kd-mainline/source/gcc-14.2.0-nolibc/arm-linux-gnueabi/bin/arm-linux-gnueabi-}

mkdir -p "$out" "$images"
exec 9>"$result/.build.lock"
flock -x 9
if [[ ! -f "$source/Makefile" ]]; then
    source_copy=$(mktemp -d "$result/source.XXXXXX")
    cp -a --reflink=auto "$base/source/." "$source_copy"
    mv -T "$source_copy" "$source"
fi
test "$(make -s -C "$source" kernelversion)" = 6.18.65
printf '%s  %s\n' 66d529a49a1af848d3db91b872688b9feebc010710d834c42b8327e9655c066f "$source/$fmc" \
    5885007437b384039716a9ab0958d79a77884dd7410b971e032817e020337a0a "$base/source/$wifi" \
    02bf9ecde868478d91944c2d95a7c9a98879e73b0d1d9d5411be66092f276801 "$base/source/$driver" \
    | sha256sum --check
cp "$base/source/$driver" "$source/$driver"
cp "$base/source/$wifi" "$source/$wifi"
patch --batch --forward -d "$source" -p1 < "$stage/hsan-pie-napt-test.patch"
if [[ "$variant" != napt ]]; then
    patch --batch --forward -d "$source" -p1 < "$stage/hsan-pie-napt-diag.patch"
fi
if [[ "$variant" == napt-l3if || "$variant" == napt-pipeline ]]; then
    patch --batch --forward -d "$source" -p1 < "$stage/hsan-pie-napt-l3if.patch"
fi
if [[ "$variant" == napt-pipeline ]]; then
    patch --batch --forward -d "$source" -p1 < "$stage/hsan-pie-napt-engine-init.patch"
    patch --batch --forward -d "$source" -p1 < "$stage/hsan-pie-napt-ifc-no-fwd.patch"
    patch --batch --forward -d "$source" -p1 < "$stage/hsan-pie-napt-l3-count.patch"
fi
if [[ "$variant" == napt-queue-probe ]]; then
    patch --batch --forward -d "$source" -p1 < "$stage/hsan-wifi-wcpu-queue-probe.patch"
fi
tr -d '\r' < "$stage/$dtb.dts" > "$source/arch/arm/boot/dts/hisilicon/$dtb.dts"
if [[ "$variant" == napt-pipeline ]]; then
    dtb=hsan-tiangong1-hbmb-stage6j-l3-count
    tr -d '\r' < "$stage/$dtb.dts" > "$source/arch/arm/boot/dts/hisilicon/$dtb.dts"
fi
install -m 0644 "$base/images/kernel-hbmb-stage6f.config" "$out/.config"
kernel_make=(make -s -C "$source" "O=$out" ARCH=arm "CROSS_COMPILE=$cross")
"${kernel_make[@]}" olddefconfig
! grep -Eq '^CONFIG_RUST=[ym]$' "$out/.config"
diff -u <(sed '/^CONFIG_RUSTC_VERSION=/d' "$base/images/kernel-hbmb-stage6f.config") \
        <(sed '/^CONFIG_RUSTC_VERSION=/d' "$out/.config")
grep '^CONFIG_RUSTC_VERSION=' "$base/images/kernel-hbmb-stage6f.config" "$out/.config"
"${kernel_make[@]}" -j"${JOBS:-24}" zImage "hisilicon/$dtb.dtb"

mkimage -A arm -O linux -T kernel -C none -a 0x85000000 -e 0x85000000 \
    -n 'Linux 6.18.65 HBMB Stage 6j NAPT' -d "$out/arch/arm/boot/zImage" "$images/uImage-hbmb-stage6b-wifi"
install -m 0644 "$out/arch/arm/boot/dts/hisilicon/$dtb.dtb" "$images/hsan-tiangong1-hbmb-stage6b-wifi.dtb"
install -m 0644 "$out/.config" "$images/kernel-hbmb-stage6f.config"
"$HOME/hg680kd-mainline/out/musl/bin/musl-gcc" -D_FILE_OFFSET_BITS=64 -std=gnu11 \
    -march=armv7-a -mtune=cortex-a9 -static -Os -Wall -Wextra -Werror \
    "$stage/napt-capture.c" -o "$images/napt-capture"
sha256sum "$source/$driver" "$source/$fmc" "$source/$wifi"
cd "$images"
sha256sum uImage-hbmb-stage6b-wifi hsan-tiangong1-hbmb-stage6b-wifi.dtb kernel-hbmb-stage6f.config napt-capture > SHA256SUMS
