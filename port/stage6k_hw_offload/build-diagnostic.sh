#!/usr/bin/env bash
set -euo pipefail

stage=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$stage/../../.." && pwd)
base="$root/build/stage6h_hw_offload/stage1"
result="$root/build/stage6k_hw_offload/diagnostic"
source="$result/source"
out="$result/kernel"
images="$result/images"
driver=drivers/net/ethernet/hisilicon/hsan-pie.c
wifi=drivers/net/wireless/hisilicon/hsan-wifi/boot.c
fmc=drivers/mtd/nand/hsan-fmc.c
dtb=hsan-tiangong1-hbmb-stage6j-l3-count
variant=${1:-standard}
case "$variant" in
    standard) level=0 ;;
    ingress) level=1 ;;
    admission) level=2 ;;
    profile) level=3 ;;
    priority) level=4 ;;
    direct) level=5 ;;
    selector) level=6 ;;
    arbitration) level=7 ;;
    retirement) level=8 ;;
    complement) level=9 ;;
    *) exit 2 ;;
esac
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
for name in test diag l3if engine-init ifc-no-fwd l3-count; do
    patch --batch --forward -d "$source" -p1 < "$stage/hsan-pie-napt-$name.patch"
done
patch --batch --forward -d "$source" -p1 < "$stage/hsan-wifi-wcpu-queue-probe.patch"
patch --batch --forward -d "$source" -p1 < "$stage/hsan-pie-gemac3-loopback.patch"
patch --batch --forward -d "$source" -p1 < "$stage/hsan-pie-napt-lookup-dnat.patch"
patch --batch --forward -d "$source" -p1 < "$stage/hsan-pie-napt-match-counters.patch"
for name in hsan-tiangong1-hbmb-stage6j-napt "$dtb"; do
    tr -d '\r' < "$stage/$name.dts" > "$source/arch/arm/boot/dts/hisilicon/$name.dts"
done
if ((level >= 1)); then
    patch --batch --forward -d "$source" -p1 < "$stage/hsan-pie-napt-ingress-status.patch"
    dtb=hsan-tiangong1-hbmb-stage6k-ingress
    tr -d '\r' < "$stage/$dtb.dts" > "$source/arch/arm/boot/dts/hisilicon/$dtb.dts"
fi
if ((level >= 2)); then
    for name in napt-direct-stat ifc-ip-admission gemac3-test-carrier; do
        patch --batch --forward --fuzz=0 -d "$source" -p1 < "$stage/hsan-pie-$name.patch"
    done
fi
if ((level >= 3)); then
    patch --batch --forward --fuzz=0 -d "$source" -p1 < "$stage/hsan-pie-napt-pa-port10.patch"
fi
if ((level >= 4)); then
    patch --batch --forward --fuzz=0 -d "$source" -p1 < "$stage/hsan-pie-ifc-ip-priority.patch"
fi
if ((level >= 5)); then
    patch --batch --forward --fuzz=0 -d "$source" -p1 < "$stage/hsan-pie-ifc-gemac3-direct.patch"
fi
if ((level >= 6)); then
    patch --batch --forward --fuzz=0 -d "$source" -p1 < "$stage/hsan-pie-napt-slot-query.patch"
    patch --batch --forward --fuzz=0 -d "$source" -p1 < "$stage/hsan-pie-ifc-selector.patch"
fi
if ((level >= 7)); then
    patch --batch --forward --fuzz=0 -d "$source" -p1 < "$stage/hsan-pie-ifc-slot0-bypass.patch"
fi
if ((level >= 8)); then
    patch --batch --forward --fuzz=0 -d "$source" -p1 < "$stage/hsan-pie-napt-keep-admission.patch"
fi
if ((level >= 9)); then
    patch --batch --forward --fuzz=0 -d "$source" -p1 < "$stage/hsan-pie-ifc-cpu-complement.patch"
fi
config="$base/images/kernel-hbmb-stage6f.config"
install -m 0644 "$config" "$out/.config"
kernel_make=(make -s -C "$source" "O=$out" ARCH=arm "CROSS_COMPILE=$cross")
"${kernel_make[@]}" olddefconfig
! grep -Eq '^CONFIG_RUST=[ym]$' "$out/.config"
diff -u <(sed '/^CONFIG_RUSTC_VERSION=/d' "$config") \
        <(sed '/^CONFIG_RUSTC_VERSION=/d' "$out/.config")
"${kernel_make[@]}" -j"${JOBS:-24}" zImage "hisilicon/$dtb.dtb"

mkimage -A arm -O linux -T kernel -C none -a 0x85000000 -e 0x85000000 \
    -n 'Linux 6.18.65 HBMB Stage 6k NAPT' -d "$out/arch/arm/boot/zImage" "$images/uImage-hbmb-stage6b-wifi"
install -m 0644 "$out/arch/arm/boot/dts/hisilicon/$dtb.dtb" "$images/hsan-tiangong1-hbmb-stage6b-wifi.dtb"
install -m 0644 "$out/.config" "$images/kernel-hbmb-stage6f.config"
sha256sum "$source/$driver" "$source/$fmc" "$source/$wifi"
cd "$images"
sha256sum uImage-hbmb-stage6b-wifi hsan-tiangong1-hbmb-stage6b-wifi.dtb kernel-hbmb-stage6f.config > SHA256SUMS
if ((level >= 1)); then
    "$HOME/hg680kd-mainline/out/musl/bin/musl-gcc" -std=gnu11 -march=armv7-a -mtune=cortex-a9 \
        -static -Os -Wall -Wextra -Werror "$stage/loopback-send.c" -o loopback-send
    sha256sum loopback-send >> SHA256SUMS
fi
if ((level >= 3)); then
    "$HOME/hg680kd-mainline/out/musl/bin/musl-gcc" -std=gnu11 -march=armv7-a -mtune=cortex-a9 \
        -static -Os -Wall -Wextra -Werror "$stage/napt-ddr-capture.c" -o napt-ddr-capture
    sha256sum napt-ddr-capture >> SHA256SUMS
fi
