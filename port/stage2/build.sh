#!/usr/bin/env bash
set -euo pipefail

stage=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$stage/../.." && pwd)
linux="$root/src/linux-6.18.65"
busybox="$root/src/busybox-1.37.0"
baseline="$root/build"
build="$root/build/stage2"
kernel_out="$build/kernel"
busybox_out="$build/busybox"
artifacts="$build/artifacts"
compiler=${CROSS_COMPILE:-arm-linux-gnueabi-}
userspace_cc=${BUSYBOX_CC:-${compiler}gcc}
jobs=${JOBS:-$(nproc)}

if [ ! -f "$linux/arch/arm/boot/dts/hisilicon/hsan-tiangong1-hbmb.dts" ] ||
   [ ! -s "$baseline/kernel/.config" ] || [ ! -s "$baseline/busybox/.config" ] ||
   [ ! -s "$baseline/initramfs.list" ]; then
    echo "Run bash port/build.sh to prepare the Stage 1 baseline first." >&2
    exit 1
fi
qemu=${QEMU_ARM:-qemu-arm}
if [ -z "${QEMU_ARM:-}" ] && ! command -v "$qemu" >/dev/null; then
    qemu=qemu-arm-static
fi
command -v "$qemu" >/dev/null
mkdir -p "$kernel_out" "$busybox_out" "$artifacts"

wire=(patch -d "$linux" -p1 --fuzz=0 -i "$stage/kernel-wiring.patch")
if ! "${wire[@]}" --reverse --force --dry-run >/dev/null 2>&1; then
    "${wire[@]}" --forward --batch --dry-run
    "${wire[@]}" --forward --batch
fi
while IFS= read -r -d '' file; do
    target="$linux/${file#"$stage/kernel/"}"
    if ! cmp -s "$file" "$target"; then
        install -m 0644 "$file" "$target"
    fi
done < <(find "$stage/kernel" -type f -print0)

bb=(make -C "$busybox" "O=$busybox_out" ARCH=arm "CROSS_COMPILE=$compiler" "CC=$userspace_cc")
cp "$baseline/busybox/.config" "$busybox_out/.config"
bb_config=("$linux/scripts/config" --file "$busybox_out/.config")
"${bb_config[@]}" -e ASH_TEST -e AWK -e DD -e FEATURE_DD_IBS_OBS -e GREP -e LS \
    -e MD5SUM -e REBOOT -e SYNC -e TASKSET -e TEST -e UMOUNT
"${bb[@]}" oldconfig < <(yes '')
"${bb[@]}" -j"$jobs" busybox
"$qemu" -cpu cortex-a9 "$busybox_out/busybox" --list > "$build/busybox-applets.txt"
for name in awk dd grep ls md5sum reboot sync taskset test umount; do
    grep -qx "$name" "$build/busybox-applets.txt"
done

# Keep the Stage 1 root layout and init, and link the Stage 2 applets.
sed -e '/^slink /d' -e "s|$baseline/busybox/busybox|$busybox_out/busybox|" \
    "$baseline/initramfs.list" > "$build/initramfs.list"
while IFS= read -r applet; do
    [ "$applet" = busybox ] && continue
    printf 'slink /bin/%s busybox 0777 0 0\n' "$applet"
done < "$build/busybox-applets.txt" >> "$build/initramfs.list"

k=(make -C "$linux" "O=$kernel_out" ARCH=arm "CROSS_COMPILE=$compiler")
cp "$baseline/kernel/.config" "$kernel_out/.config"
cfg=("$linux/scripts/config" --file "$kernel_out/.config")
"${cfg[@]}" -e ARCH_HSAN -d ARCH_HIP01 -e SMP --set-val NR_CPUS 2 -d HOTPLUG_CPU \
    -e WATCHDOG_SYSFS -e DEBUG_FS --set-val CMA_SIZE_MBYTES 0 \
    --set-str INITRAMFS_SOURCE "$build/initramfs.list" --set-str LOCALVERSION "-hbmb-stage2"
"${k[@]}" olddefconfig

for symbol in ARCH_HSAN SMP HAVE_ARM_SCU HAVE_ARM_TWD ARM_GIC ARM_GLOBAL_TIMER \
    COMMON_CLK RESET_CONTROLLER DEBUG_FS WATCHDOG_SYSFS WATCHDOG_HANDLE_BOOT_ENABLED DW_WATCHDOG; do
    grep -qx "CONFIG_$symbol=y" "$kernel_out/.config"
done
grep -qx '# CONFIG_MTD is not set' "$kernel_out/.config"
grep -qx 'CONFIG_NR_CPUS=2' "$kernel_out/.config"
dt_name=hsan-tiangong1-hbmb-stage2
"${k[@]}" -j"$jobs" zImage "hisilicon/$dt_name.dtb" "hisilicon/$dt_name-lowmem.dtb"

install -m 0644 "$kernel_out/arch/arm/boot/zImage" "$artifacts/zImage-hbmb-stage2"
for dtb in "$dt_name.dtb" "$dt_name-lowmem.dtb"; do
    install -m 0644 "$kernel_out/arch/arm/boot/dts/hisilicon/$dtb" "$artifacts/$dtb"
done
install -m 0644 "$kernel_out/.config" "$artifacts/kernel-hbmb-stage2.config"
install -m 0644 "$busybox_out/.config" "$artifacts/busybox-hbmb-stage2.config"
mkimage -A arm -O linux -T kernel -C none -a 0x85000000 -e 0x85000000 \
    -n 'Linux 6.18.65 HBMB Stage 2' -d "$artifacts/zImage-hbmb-stage2" "$artifacts/uImage-hbmb-stage2"
cd "$artifacts"
sha256sum zImage-hbmb-stage2 "$dt_name.dtb" "$dt_name-lowmem.dtb" uImage-hbmb-stage2 \
    kernel-hbmb-stage2.config busybox-hbmb-stage2.config | tee SHA256SUMS
