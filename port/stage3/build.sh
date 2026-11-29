#!/usr/bin/env bash
set -euo pipefail

stage=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$stage/../.." && pwd)
baseline="$root/build/stage2"
build="$root/build/stage3"
src="$root/src/linux-6.18.65"
linux="$build/source/linux-6.18.65"
busybox="$root/src/busybox-1.37.0"
kernel_out="$build/kernel"
busybox_out="$build/busybox"
artifacts="$build/artifacts"
compiler=${CROSS_COMPILE:-arm-linux-gnueabi-}
userspace_cc=${BUSYBOX_CC:-${compiler}gcc}
jobs=${JOBS:-$(nproc)}

if [ ! -s "$baseline/kernel/.config" ] || [ ! -s "$baseline/busybox/.config" ] ||
   [ ! -s "$baseline/initramfs.list" ]; then
    echo "Run bash port/stage2/build.sh to prepare the Stage 2 baseline first." >&2
    exit 1
fi
qemu=${QEMU_ARM:-qemu-arm}
if [ -z "${QEMU_ARM:-}" ] && ! command -v "$qemu" >/dev/null; then
    qemu=qemu-arm-static
fi
command -v "$qemu" >/dev/null
mkdir -p "$build/source" "$kernel_out" "$busybox_out" "$artifacts"
if [ ! -d "$linux" ]; then
    cp -a --reflink=auto "$src" "$build/source/"
fi
wire=(patch -d "$linux" -p1 --fuzz=0 -i "$stage/kernel-wiring.patch")
if ! "${wire[@]}" --reverse --force --dry-run >/dev/null 2>&1; then
    "${wire[@]}" --forward --batch --dry-run
    "${wire[@]}" --forward --batch
fi
while IFS= read -r -d '' file; do
    target="$linux/${file#"$stage/kernel/"}"
    if ! cmp -s "$file" "$target"; then
        install -D -m 0644 "$file" "$target"
    fi
done < <(find "$stage/kernel" -type f -print0)

bb=(make -s -C "$busybox" "O=$busybox_out" ARCH=arm "CROSS_COMPILE=$compiler" "CC=$userspace_cc")
cp "$baseline/busybox/.config" "$busybox_out/.config"
"$linux/scripts/config" --file "$busybox_out/.config" -e SHA256SUM
"${bb[@]}" oldconfig </dev/null > "$build/busybox-config.log"
"${bb[@]}" -j"$jobs" busybox
"$qemu" -cpu cortex-a9 "$busybox_out/busybox" --list > "$build/busybox-applets.txt"
for name in sha256sum dd reboot; do
    grep -qx "$name" "$build/busybox-applets.txt"
done

sed -e '/^slink /d' -e "s|$baseline/busybox/busybox|$busybox_out/busybox|" \
    "$baseline/initramfs.list" > "$build/initramfs.list"
while IFS= read -r applet; do
    [ "$applet" = busybox ] && continue
    printf 'slink /bin/%s busybox 0777 0 0\n' "$applet"
done < "$build/busybox-applets.txt" >> "$build/initramfs.list"
"$userspace_cc" -static -Os -Wall -Wextra -Werror -s "$stage/mtd-check.c" -o "$build/mtd-check"
printf 'file /bin/stage3-mtd-check %s 0755 0 0\n' "$build/mtd-check" >> "$build/initramfs.list"

k=(make -s -C "$linux" "O=$kernel_out" ARCH=arm "CROSS_COMPILE=$compiler")
cp "$baseline/kernel/.config" "$kernel_out/.config"
cfg=("$linux/scripts/config" --file "$kernel_out/.config")
"${cfg[@]}" -e BLOCK -e MTD -e MTD_HSAN_FMC -d MTD_PARTITIONED_MASTER \
    -d MTD_BLOCK -e MTD_BLOCK_RO -e MTD_UBI -e SQUASHFS -e SQUASHFS_XZ \
    --set-str INITRAMFS_SOURCE "$build/initramfs.list" --set-str LOCALVERSION "-hbmb-stage3"
"${k[@]}" olddefconfig
for symbol in ARCH_HSAN SMP BLOCK MTD MTD_OF_PARTS MTD_HSAN_FMC MTD_BLOCK_RO MTD_UBI SQUASHFS SQUASHFS_XZ; do
    grep -qx "CONFIG_$symbol=y" "$kernel_out/.config"
done

dt_name=hsan-tiangong1-hbmb-stage3
"${k[@]}" -j"$jobs" zImage "hisilicon/$dt_name.dtb"
install -m 0644 "$kernel_out/arch/arm/boot/zImage" "$artifacts/zImage-hbmb-stage3"
install -m 0644 "$kernel_out/arch/arm/boot/dts/hisilicon/$dt_name.dtb" "$artifacts/$dt_name.dtb"
install -m 0644 "$kernel_out/.config" "$artifacts/kernel-hbmb-stage3.config"
install -m 0644 "$busybox_out/.config" "$artifacts/busybox-hbmb-stage3.config"
mkimage -A arm -O linux -T kernel -C none -a 0x85000000 -e 0x85000000 \
    -n 'Linux 6.18.65 HBMB Stage 3' -d "$artifacts/zImage-hbmb-stage3" "$artifacts/uImage-hbmb-stage3"
cd "$artifacts"
sha256sum zImage-hbmb-stage3 "$dt_name.dtb" uImage-hbmb-stage3 \
    kernel-hbmb-stage3.config busybox-hbmb-stage3.config | tee SHA256SUMS
