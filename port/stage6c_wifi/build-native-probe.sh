#!/usr/bin/env bash
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
stage="$root/port/stage6c_wifi"
baseline="$root/build/stage6b_wifi"
build="$root/build/stage6c_wifi/mainline"
source="$build/source"
kernel="$build/kernel"
patch_name=${1:-native-ring-probe.patch}
case "$patch_name" in
    native-ring-probe.patch|native-peer-probe.patch|native-ipc-probe.patch|native-sched-flag-probe.patch) ;;
    *) printf 'Unknown TX diagnostic patch: %s\n' "$patch_name" >&2; exit 2 ;;
esac
artifacts="$build/${patch_name%.patch}"
cross=${CROSS_COMPILE:-arm-linux-gnueabi-}
driver=drivers/net/wireless/hisilicon/hsan-wifi/boot.c
fmc=drivers/mtd/nand/hsan-fmc.c
dt=hsan-tiangong1-hbmb-stage6b-wifi.dtb

mkdir -p "$build" "$kernel" "$artifacts"
if [[ ! -f "$source/Makefile" ]]; then
    cp -a --reflink=auto "$baseline/source/linux-6.18.65" "$source"
fi
cmp "$baseline/source/linux-6.18.65/$fmc" "$source/$fmc"
patched="$build/boot.c"
tr -d '\r' < "$baseline/source/linux-6.18.65/$driver" > "$patched"
patch --batch --forward --quiet "$patched" "$stage/$patch_name"
install -m 0644 "$patched" "$source/$driver"
if [[ ! -s "$kernel/.config" ]]; then
    cp "$baseline/kernel/.config" "$kernel/.config"
fi
make_args=(-s -C "$source" "O=$kernel" ARCH=arm "CROSS_COMPILE=$cross")
make "${make_args[@]}" olddefconfig
make "${make_args[@]}" -j"${JOBS:-$(nproc)}" zImage "hisilicon/$dt"
install -m 0644 "$kernel/arch/arm/boot/dts/hisilicon/$dt" "$artifacts/$dt"
install -m 0644 "$kernel/.config" "$artifacts/kernel-hbmb-stage6c-native-probe.config"
[[ $(fdtget -l "$artifacts/$dt" /reserved-memory | wc -l) = 7 ]]
[[ $(dtc -q -I dtb -O dts "$artifacts/$dt" | grep -c 'read-only;') = 11 ]]
mkimage -A arm -O linux -T kernel -C none -a 0x85000000 -e 0x85000000 \
    -n 'Linux 6.18.65 HBMB Stage 6c TX probe' -d "$kernel/arch/arm/boot/zImage" \
    "$artifacts/uImage-hbmb-stage6b-wifi"
cd "$artifacts"
sha256sum uImage-hbmb-stage6b-wifi "$dt" kernel-hbmb-stage6c-native-probe.config > SHA256SUMS
