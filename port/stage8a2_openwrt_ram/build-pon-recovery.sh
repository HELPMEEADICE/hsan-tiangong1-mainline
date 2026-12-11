#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

root=$PWD/build/stage8a2_openwrt_ram
sealed=$root/openwrt-hsan-tiangong1-initramfs-6
target=$root/pon-soft-disable-recovery
cross=${CROSS_COMPILE:-$HOME/hg680kd-mainline/source/gcc-14.2.0-nolibc/arm-linux-gnueabi/bin/arm-linux-gnueabi-}
test ! -e "$target"
(cd "$sealed" && sha256sum -c SHA256SUMS)
working=$(mktemp -d "$root/pon-recovery.XXXXXX")
source=$working/source
output=$working/build
artifact=$working/artifact
cp -a --reflink=auto "$root/kernel-source" "$source"
mkdir "$output" "$artifact"
driver=drivers/hwmon/hsan-bosa-ro.c
expected=$(awk -v p="$driver" '$2 == p {print $1}' "$sealed/kernel-inputs.sha256")
printf '%s  %s\n' "$expected" "$source/$driver" | sha256sum -c
python3 "$root/input/prepare-pon-recovery.py" "$source/$driver"
diff -u --label "a/$driver" --label "b/$driver" "$root/kernel-source/$driver" "$source/$driver" \
    > "$artifact/pon-soft-disable-recovery.diff" || test $? = 1
test -s "$artifact/pon-soft-disable-recovery.diff"
cp "$sealed/kernel.config" "$output/.config"
make -s -C "$source" O="$output" ARCH=arm CROSS_COMPILE="$cross" \
    -j"${1:-28}" zImage hisilicon/hsan-tiangong1-hbmb-stage6m.dtb
cmp "$sealed/kernel.config" "$output/.config"
cmp "$output/arch/arm/boot/dts/hisilicon/hsan-tiangong1-hbmb-stage6m.dtb" "$sealed/hsan-tiangong1.dtb"
mkimage -A arm -O linux -T kernel -C none -a 0x85000000 -e 0x85000000 \
    -n 'HBMB RAM PON disable recovery' -d "$output/arch/arm/boot/zImage" "$artifact/uImage"
cp "$sealed"/{hsan-tiangong1.dtb,uInitrd,initramfs-cpio.bytes} "$artifact/"
stat -c %s "$output/arch/arm/boot/Image" > "$artifact/kernel-image.bytes"
(cd "$artifact" && sha256sum uImage hsan-tiangong1.dtb uInitrd *.bytes *.diff > SHA256SUMS && sha256sum -c SHA256SUMS)
mv -T "$artifact" "$target"
