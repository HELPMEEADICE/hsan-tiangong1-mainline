#!/usr/bin/env bash
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
linux="$root/src/linux-6.18.65"
busybox="$root/src/busybox-1.37.0"
build="$root/build"
kernel_out="$build/kernel"
busybox_out="$build/busybox"
compiler=${CROSS_COMPILE:-arm-linux-gnueabi-}
userspace_cc=${BUSYBOX_CC:-${compiler}gcc}
jobs=${JOBS:-$(nproc)}

if [ ! -f "$linux/Makefile" ] || [ ! -f "$busybox/Makefile" ]; then
    echo "Extract Linux 6.18.65 and BusyBox 1.37.0 into $root/src/ first." >&2
    exit 1
fi
qemu=${QEMU_ARM:-qemu-arm}
if [ -z "${QEMU_ARM:-}" ] && ! command -v "$qemu" >/dev/null; then
    qemu=qemu-arm-static
fi
command -v "$qemu" >/dev/null
mkdir -p "$kernel_out" "$busybox_out" "$build/artifacts"
bb=(make -C "$busybox" "O=$busybox_out" ARCH=arm "CROSS_COMPILE=$compiler" "CC=$userspace_cc")
"${bb[@]}" allnoconfig
bb_config=("$linux/scripts/config" --file "$busybox_out/.config")
"${bb_config[@]}" -e BUSYBOX -e STATIC -e LFS -e ASH -e SH_IS_ASH -d SH_IS_NONE -e ASH_JOB_CONTROL \
    -e MOUNT -e UNAME -e CAT -e FREE -e DMESG -e SLEEP -e ECHO -e PRINTF \
    --set-str EXTRA_CFLAGS "-march=armv7-a -mtune=cortex-a9 -mfloat-abi=soft"
"${bb[@]}" oldconfig < <(yes '')
"${bb[@]}" -j"$jobs" busybox

file "$busybox_out/busybox"
if readelf -l "$busybox_out/busybox" | grep -q 'INTERP'; then
    echo "BusyBox contains a dynamic loader" >&2
    exit 1
fi
"$qemu" -cpu cortex-a9 "$busybox_out/busybox" --list | tee "$build/busybox-applets.txt"
for name in sh mount uname cat free dmesg sleep; do
    grep -qx "$name" "$build/busybox-applets.txt"
done

cat > "$build/initramfs.list" <<EOF
dir /bin 0755 0 0
dir /dev 0755 0 0
dir /proc 0755 0 0
dir /sys 0755 0 0
dir /tmp 1777 0 0
nod /dev/console 0600 0 0 c 5 1
nod /dev/null 0666 0 0 c 1 3
file /init $root/port/init 0755 0 0
file /bin/busybox $busybox_out/busybox 0755 0 0
EOF
while IFS= read -r applet; do
    [ "$applet" = busybox ] && continue
    printf 'slink /bin/%s busybox 0777 0 0\n' "$applet"
done < "$build/busybox-applets.txt" >> "$build/initramfs.list"

dt_name=hsan-tiangong1-hbmb
dt_dir="$linux/arch/arm/boot/dts/hisilicon"
install -m 0644 "$root/port/$dt_name.dts" "$dt_dir/"
entry="dtb-\$(CONFIG_ARCH_HISI) += $dt_name.dtb"
grep -Fxq "$entry" "$dt_dir/Makefile" || printf '%s\n' "$entry" >> "$dt_dir/Makefile"

k=(make -C "$linux" "O=$kernel_out" ARCH=arm "CROSS_COMPILE=$compiler")
"${k[@]}" multi_v7_defconfig
cfg=("$linux/scripts/config" --file "$kernel_out/.config")
while IFS= read -r symbol; do
    "${cfg[@]}" -d "$symbol"
done < <(sed -n 's/^config \(ARCH_[A-Z0-9_]*\)$/\1/p' "$linux"/arch/arm/mach-*/Kconfig | sort -u)
"${cfg[@]}" -e ARCH_HISI -e ARCH_HIP01 -d SMP -d MODULES -d BLOCK -d NET \
    -d MTD -d MMC -d PCI -d ATA -d SCSI -d USB_SUPPORT -d MEDIA_SUPPORT \
    -d I2C -d SPI -d INPUT -d SOUND -d DRM -d FB -d SERIAL_8250 \
    -d CPU_FREQ -d CPU_IDLE -d SUSPEND -d EFI -d FTRACE \
    -e BLK_DEV_INITRD --set-str INITRAMFS_SOURCE "$build/initramfs.list" \
    -e ARM_APPENDED_DTB -d ARM_ATAG_DTB_COMPAT -e DEVTMPFS -e TMPFS \
    -e PROC_FS -e SYSFS -e SERIAL_AMBA_PL011 -e SERIAL_AMBA_PL011_CONSOLE \
    -e DEBUG_LL -e DEBUG_LL_UART_PL01X -e EARLY_PRINTK \
    --set-val DEBUG_UART_PHYS 0x10119000 --set-val DEBUG_UART_VIRT 0xf1019000 \
    -e WATCHDOG -e WATCHDOG_HANDLE_BOOT_ENABLED -e DW_WATCHDOG \
    --set-str LOCALVERSION "-hbmb" -d LOCALVERSION_AUTO
"${k[@]}" olddefconfig

for symbol in ARM_GIC ARM_GLOBAL_TIMER USE_OF ARM_APPENDED_DTB AUTO_ZRELADDR \
    BLK_DEV_INITRD SERIAL_AMBA_PL011_CONSOLE DEBUG_LL EARLY_PRINTK WATCHDOG_HANDLE_BOOT_ENABLED DW_WATCHDOG; do
    grep -qx "CONFIG_$symbol=y" "$kernel_out/.config"
done
grep -qx 'CONFIG_DEBUG_UART_PHYS=0x10119000' "$kernel_out/.config"
grep -qx '# CONFIG_MTD is not set' "$kernel_out/.config"
"${k[@]}" -j"$jobs" zImage "hisilicon/$dt_name.dtb"

artifacts="$build/artifacts"
install -m 0644 "$kernel_out/arch/arm/boot/zImage" "$artifacts/zImage-hbmb"
install -m 0644 "$kernel_out/arch/arm/boot/dts/hisilicon/$dt_name.dtb" "$artifacts/$dt_name.dtb"
install -m 0644 "$kernel_out/.config" "$artifacts/kernel-hbmb.config"
install -m 0644 "$busybox_out/.config" "$artifacts/busybox-hbmb.config"
mkimage -A arm -O linux -T kernel -C none -a 0x85000000 -e 0x85000000 \
    -n 'Linux 6.18.65 HBMB' -d "$artifacts/zImage-hbmb" "$artifacts/uImage-hbmb"
mkimage -A arm -O linux -T kernel -C none -a 0x80408000 -e 0x80408000 \
    -n 'Linux 6.18.65 HBMB raw' -d "$kernel_out/arch/arm/boot/Image" "$artifacts/uImage-hbmb-raw"
cd "$artifacts"
sha256sum zImage-hbmb "$dt_name.dtb" uImage-hbmb uImage-hbmb-raw \
    kernel-hbmb.config busybox-hbmb.config | tee SHA256SUMS
