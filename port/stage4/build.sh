#!/usr/bin/env bash
set -euo pipefail

stage=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$stage/../.." && pwd)
baseline="$root/build/stage3"
build="$root/build/stage4"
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
    echo "Run bash port/stage3/build.sh to prepare the Stage 3 baseline first." >&2
    exit 1
fi
qemu=${QEMU_ARM:-qemu-arm}
if [ -z "${QEMU_ARM:-}" ] && ! command -v "$qemu" >/dev/null; then
    qemu=qemu-arm-static
fi
command -v "$qemu" >/dev/null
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
"$linux/scripts/config" --file "$busybox_out/.config" -e IFCONFIG -e FEATURE_IFCONFIG_HW -e PING -e FEATURE_FANCY_PING
"${bb[@]}" oldconfig </dev/null > "$build/busybox-config.log"
"${bb[@]}" -j"$jobs" busybox
"$qemu" -cpu cortex-a9 "$busybox_out/busybox" --list > "$build/busybox-applets.txt"
for name in ifconfig ping sha256sum reboot; do
    grep -qx "$name" "$build/busybox-applets.txt"
done

sed -e '/^slink /d' -e "s|$baseline/busybox/busybox|$busybox_out/busybox|" \
    "$baseline/initramfs.list" > "$build/initramfs.list"
while IFS= read -r applet; do
    [ "$applet" = busybox ] && continue
    printf 'slink /bin/%s busybox 0777 0 0\n' "$applet"
done < "$build/busybox-applets.txt" >> "$build/initramfs.list"

k=(make -s -C "$linux" "O=$kernel_out" ARCH=arm "CROSS_COMPILE=$compiler")
cp "$baseline/kernel/.config" "$kernel_out/.config"
cfg=("$linux/scripts/config" --file "$kernel_out/.config")
"${cfg[@]}" -e NET -e INET -e NETDEVICES -e ETHERNET -e NET_VENDOR_HISILICON \
    -e PHYLIB -e HSAN_HBMB_PIE -d IPV6 \
    --set-str INITRAMFS_SOURCE "$build/initramfs.list" --set-str LOCALVERSION "-hbmb-stage4"
"${k[@]}" olddefconfig
for symbol in ARCH_HSAN SMP MTD_HSAN_FMC NET INET PHYLIB OF_MDIO HSAN_HBMB_PIE; do
    grep -qx "CONFIG_$symbol=y" "$kernel_out/.config"
done

dt_name=hsan-tiangong1-hbmb-stage4
"${k[@]}" -j"$jobs" zImage "hisilicon/$dt_name.dtb"
install -m 0644 "$kernel_out/arch/arm/boot/zImage" "$artifacts/zImage-hbmb-stage4"
install -m 0644 "$kernel_out/arch/arm/boot/dts/hisilicon/$dt_name.dtb" "$artifacts/$dt_name.dtb"
install -m 0644 "$kernel_out/.config" "$artifacts/kernel-hbmb-stage4.config"
install -m 0644 "$busybox_out/.config" "$artifacts/busybox-hbmb-stage4.config"
mkimage -A arm -O linux -T kernel -C none -a 0x85000000 -e 0x85000000 \
    -n 'Linux 6.18.65 HBMB Stage 4' -d "$artifacts/zImage-hbmb-stage4" "$artifacts/uImage-hbmb-stage4"
cd "$artifacts"
sha256sum zImage-hbmb-stage4 "$dt_name.dtb" uImage-hbmb-stage4 \
    kernel-hbmb-stage4.config busybox-hbmb-stage4.config | tee SHA256SUMS
