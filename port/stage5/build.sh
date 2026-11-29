#!/usr/bin/env bash
set -euo pipefail

stage=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$stage/../.." && pwd)
baseline="$root/build/stage4"
build="$root/build/stage5"
linux="$build/source/linux-6.18.65"
kernel_out="$build/kernel"
busybox="$root/src/busybox-1.37.0"
busybox_out="$build/busybox"
artifacts="$build/artifacts"
compiler=${CROSS_COMPILE:-arm-linux-gnueabi-}
userspace_cc=${BUSYBOX_CC:-${compiler}gcc}
qemu=${QEMU_ARM:-qemu-arm}
if [ -z "${QEMU_ARM:-}" ] && ! command -v "$qemu" >/dev/null; then
    qemu=qemu-arm-static
fi
command -v "$qemu" >/dev/null
jobs=${JOBS:-$(nproc)}

for required in "$baseline/kernel/.config" "$baseline/busybox/.config" "$baseline/initramfs.list"; do
    test -s "$required" || { echo "Missing Stage 4 input $required" >&2; exit 1; }
done
mkdir -p "$build/source" "$kernel_out" "$busybox_out" "$artifacts"
if [ ! -d "$linux" ]; then
    cp -a --reflink=auto "$baseline/source/linux-6.18.65" "$build/source/"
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
"$linux/scripts/config" --file "$busybox_out/.config" -e NC -e NC_SERVER -e IP -e FEATURE_IP_ADDRESS \
    -e FEATURE_IP_LINK -e FEATURE_IP_NEIGH -e WC -e OD -e TIMEOUT
"${bb[@]}" oldconfig </dev/null > "$build/busybox-config.log"
"${bb[@]}" -j"$jobs" busybox
"$qemu" -cpu cortex-a9 "$busybox_out/busybox" --list > "$build/busybox-applets.txt"
for applet in ip nc sha256sum wc od timeout; do
    grep -qx "$applet" "$build/busybox-applets.txt"
done

sed -e '/^slink /d' -e "s|$baseline/busybox/busybox|$busybox_out/busybox|" \
    "$baseline/initramfs.list" > "$build/initramfs.list"
while IFS= read -r applet; do
    [ "$applet" = busybox ] && continue
    printf 'slink /bin/%s busybox 0777 0 0\n' "$applet"
done < "$build/busybox-applets.txt" >> "$build/initramfs.list"

"$userspace_cc" -march=armv7-a -mtune=cortex-a9 -static -Os -Wall -Wextra \
    "$stage/ethtool-stats.c" -o "$build/ethtool"
printf 'file /bin/ethtool %s 0755 0 0\n' "$build/ethtool" >> "$build/initramfs.list"

k=(make -s -C "$linux" "O=$kernel_out" ARCH=arm "CROSS_COMPILE=$compiler")
cp "$baseline/kernel/.config" "$kernel_out/.config"
cfg=("$linux/scripts/config" --file "$kernel_out/.config")
"${cfg[@]}" -e PINCTRL -e PINCTRL_SINGLE -e GPIOLIB -e GPIO_DWAPB -e NEW_LEDS -e LEDS_CLASS -e LEDS_GPIO \
    -e INPUT -e INPUT_KEYBOARD -e KEYBOARD_GPIO -e INPUT_EVDEV -e IPV6 \
    -e HIGH_RES_TIMERS -e SLUB_DEBUG \
    --set-str INITRAMFS_SOURCE "$build/initramfs.list" --set-str LOCALVERSION "-hbmb-stage5"
"${k[@]}" olddefconfig
for symbol in ARCH_HSAN SMP MTD_HSAN_FMC HSAN_HBMB_PIE IPV6 HIGH_RES_TIMERS \
              PINCTRL_SINGLE GPIO_DWAPB LEDS_GPIO KEYBOARD_GPIO INPUT_EVDEV; do
    grep -qx "CONFIG_$symbol=y" "$kernel_out/.config"
done

dt=hsan-tiangong1-hbmb-stage5
"${k[@]}" -j"$jobs" zImage "hisilicon/$dt.dtb"
install -m 0644 "$kernel_out/arch/arm/boot/zImage" "$artifacts/zImage-hbmb-stage5"
install -m 0644 "$kernel_out/arch/arm/boot/dts/hisilicon/$dt.dtb" "$artifacts/$dt.dtb"
install -m 0644 "$kernel_out/.config" "$artifacts/kernel-hbmb-stage5.config"
install -m 0644 "$busybox_out/.config" "$artifacts/busybox-hbmb-stage5.config"
mkimage -A arm -O linux -T kernel -C none -a 0x85000000 -e 0x85000000 \
    -n 'Linux 6.18.65 HBMB Stage 5' -d "$artifacts/zImage-hbmb-stage5" "$artifacts/uImage-hbmb-stage5"
cd "$artifacts"
sha256sum zImage-hbmb-stage5 "$dt.dtb" uImage-hbmb-stage5 \
    kernel-hbmb-stage5.config busybox-hbmb-stage5.config | tee SHA256SUMS
