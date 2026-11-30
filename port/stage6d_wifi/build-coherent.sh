#!/usr/bin/env bash
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
baseline="$root/build/stage6b_wifi"
build="$root/build/stage6d_wifi"
source="$build/source"
kernel="$build/kernel"
variant=${1:-coherent}
case "$variant" in
    coherent|coherent-offset) ;;
    *) printf 'Unknown TX diagnostic variant: %s\n' "$variant" >&2; exit 2 ;;
esac
artifacts="$build/$variant"
cross=${CROSS_COMPILE:-arm-linux-gnueabi-}
driver=drivers/net/wireless/hisilicon/hsan-wifi/boot.c
dt=hsan-tiangong1-hbmb-stage6b-wifi.dtb

mkdir -p "$kernel" "$artifacts"
if [[ ! -f "$source/Makefile" ]]; then
    cp -a --reflink=auto "$baseline/source/linux-6.18.65" "$source"
fi
cmp "$baseline/source/linux-6.18.65/drivers/mtd/nand/hsan-fmc.c" "$source/drivers/mtd/nand/hsan-fmc.c"
tr -d '\r' < "$baseline/source/linux-6.18.65/$driver" > "$build/boot.c"
patch --batch --forward --quiet "$build/boot.c" "$root/port/stage6d_wifi/native-coherent.patch"
if [[ "$variant" = coherent-offset ]]; then
    patch --batch --forward --quiet "$build/boot.c" "$root/port/stage6d_wifi/native-coherent-offset.patch"
fi
install -m 0644 "$build/boot.c" "$source/$driver"
cp "$baseline/kernel/.config" "$kernel/.config"
make_args=(-s -C "$source" "O=$kernel" ARCH=arm "CROSS_COMPILE=$cross")
make "${make_args[@]}" olddefconfig
make "${make_args[@]}" -j"${JOBS:-$(nproc)}" zImage "hisilicon/$dt"
install -m 0644 "$kernel/arch/arm/boot/dts/hisilicon/$dt" "$artifacts/$dt"
install -m 0644 "$kernel/.config" "$artifacts/kernel-hbmb-stage6d-$variant.config"
[[ $(fdtget -l "$artifacts/$dt" /reserved-memory | wc -l) = 7 ]]
[[ $(dtc -q -I dtb -O dts "$artifacts/$dt" | grep -c 'read-only;') = 11 ]]
mkimage -A arm -O linux -T kernel -C none -a 0x85000000 -e 0x85000000 \
    -n 'Linux 6.18.65 HBMB Stage 6d DMA probe' -d "$kernel/arch/arm/boot/zImage" \
    "$artifacts/uImage-hbmb-stage6b-wifi"
cd "$artifacts"
sha256sum uImage-hbmb-stage6b-wifi "$dt" "kernel-hbmb-stage6d-$variant.config" > SHA256SUMS
