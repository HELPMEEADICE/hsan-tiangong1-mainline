#!/usr/bin/env bash
set -euo pipefail

stage=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$stage/../.." && pwd)
baseline="$root/build/stage5"
build="$root/build/stage6_wifi"
linux="$build/source/linux-6.18.65"
kernel_out="$build/kernel"
artifacts="$build/artifacts"
cross=${CROSS_COMPILE:-arm-linux-gnueabi-}
userspace_cc=${BUSYBOX_CC:-${cross}gcc}
firmware=${TG1_FIRMWARE_DIR:-$stage/firmware}
busybox="$root/src/busybox-1.37.0"
busybox_out="$build/bench-busybox"
jobs=${JOBS:-$(nproc)}
dt=hsan-tiangong1-hbmb-stage6-wifi
driver=drivers/net/wireless/hisilicon/hsan-wifi

for required in "$baseline/source/linux-6.18.65/Makefile" "$baseline/kernel/.config" "$baseline/initramfs.list"; do
    test -s "$required" || { echo "Missing Stage 5 input $required" >&2; exit 1; }
done

mkdir -p "$build/source" "$kernel_out" "$artifacts"
if [[ ! -e "$linux/Makefile" ]]; then
    cp -a --reflink=auto "$baseline/source/linux-6.18.65" "$build/source/"
fi
find "$stage/kernel" -type f -print0 | while IFS= read -r -d '' file; do
    target="$linux/${file#"$stage/kernel/"}"
    if ! cmp -s "$file" "$target"; then
        install -D -m 0644 "$file" "$target"
    fi
done

dt_makefile="$linux/arch/arm/boot/dts/hisilicon/Makefile"
wireless="$linux/drivers/net/wireless"
if ! grep -Fq "$dt.dtb" "$dt_makefile"; then
    printf '\ndtb-$(CONFIG_ARCH_HSAN) += %s.dtb\n' "$dt" >> "$dt_makefile"
fi
if ! grep -Fq "$driver/Kconfig" "$wireless/Kconfig"; then
    sed -i "/^endif # WLAN$/i source \"$driver/Kconfig\"\n" "$wireless/Kconfig"
    printf '\nobj-$(CONFIG_HSAN_TG1_WIFI) += hisilicon/hsan-wifi/\n' >> "$wireless/Makefile"
fi

fmc=drivers/mtd/nand/hsan-fmc.c
cmp "$baseline/source/linux-6.18.65/$fmc" "$linux/$fmc"

payload="$build/wifi-initramfs.list"
: > "$payload"
for dir in /lib /lib/firmware /lib/firmware/hi_wifi; do
    printf 'dir %s 0755 0 0\n' "$dir" >> "$payload"
done
for fw in FIRMWARE.bin WCPU_DDR.bin wifi_cali_data.kv wifi.cal cfg_tg1_6w22c_ipa_6w25c_epa_layer4.ini; do
    test -s "$firmware/$fw" || { echo "Missing local factory input $firmware/$fw" >&2; exit 1; }
    printf 'file /lib/firmware/hi_wifi/%s %s 0644 0 0\n' "$fw" "$firmware/$fw" >> "$payload"
done
python3 "$stage/pack-rf-config.py" "$firmware/cfg_tg1_6w22c_ipa_6w25c_epa_layer4.ini" "$build/tg1-rf-config.bin"
printf 'file /lib/firmware/hi_wifi/tg1-rf-config.bin %s 0644 0 0\n' "$build/tg1-rf-config.bin" >> "$payload"
for tool in iw hostapd hostapd_cli; do
    test -s "$build/tools/$tool" || { echo "Build Stage 6 user tools with $stage/build-tools.sh" >&2; exit 1; }
    printf 'file /bin/%s %s 0755 0 0\n' "$tool" "$build/tools/$tool" >> "$payload"
done
if [[ ! -s "$busybox_out/busybox" || "$stage/build.sh" -nt "$busybox_out/busybox" ]]; then
    mkdir -p "$busybox_out"
    bb=(make -s -C "$busybox" "O=$busybox_out" ARCH=arm "CROSS_COMPILE=$cross" "CC=$userspace_cc")
    "${bb[@]}" allnoconfig > "$busybox_out/config.log"
    "$linux/scripts/config" --file "$busybox_out/.config" \
        -e STATIC -e LFS -e UDHCPD -e STTY -e FEATURE_IPV6 -e PING6 -e FEATURE_FANCY_PING -d BUSYBOX
    "${bb[@]}" oldconfig </dev/null >> "$busybox_out/config.log"
    "${bb[@]}" -j"$jobs" busybox
fi
printf 'file /bin/udhcpd %s 0755 0 0\nslink /bin/stty udhcpd 0777 0 0\nslink /bin/ping6 udhcpd 0777 0 0\n' \
    "$busybox_out/busybox" >> "$payload"
"$userspace_cc" -march=armv7-a -mtune=cortex-a9 -static -Os -Wall -Wextra \
    "$stage/bench-tcp.c" -o "$build/bench-tcp"
printf 'file /bin/bench-tcp %s 0755 0 0\n' "$build/bench-tcp" >> "$payload"

cp "$baseline/kernel/.config" "$kernel_out/.config"
"$linux/scripts/config" --file "$kernel_out/.config" \
    -e WLAN -e CFG80211 -e HSAN_TG1_WIFI -e FW_LOADER -e RD_GZIP -e PACKET -e UNIX \
    -d KERNEL_GZIP -e KERNEL_XZ \
    --set-str INITRAMFS_SOURCE "$baseline/initramfs.list" --set-str LOCALVERSION "-hbmb-stage6-wifi"
k=(make -s -C "$linux" "O=$kernel_out" ARCH=arm "CROSS_COMPILE=$cross")
"${k[@]}" olddefconfig
for symbol in ARCH_HSAN SMP DW_WATCHDOG MTD_HSAN_FMC HSAN_HBMB_PIE CFG80211 HSAN_TG1_WIFI KERNEL_XZ PACKET UNIX; do
    grep -qx "CONFIG_$symbol=y" "$kernel_out/.config"
done
"${k[@]}" -j"$jobs" zImage "hisilicon/$dt.dtb"

install -m 0644 "$kernel_out/arch/arm/boot/zImage" "$artifacts/zImage-hbmb-stage6-wifi"
install -m 0644 "$kernel_out/arch/arm/boot/dts/hisilicon/$dt.dtb" "$artifacts/$dt.dtb"
install -m 0644 "$kernel_out/.config" "$artifacts/kernel-hbmb-stage6-wifi.config"
[[ $(fdtget -l "$artifacts/$dt.dtb" /reserved-memory | wc -l) -eq 7 ]]
[[ $(dtc -q -I dtb -O dts "$artifacts/$dt.dtb" | grep -c 'read-only;') -eq 11 ]]
[[ $(stat -c %s "$artifacts/zImage-hbmb-stage6-wifi") -lt $((0x800000)) ]]
"$kernel_out/usr/gen_init_cpio" "$payload" | gzip -n -9 > "$build/wifi-initramfs.cpio.gz"
mkimage -A arm -O linux -T ramdisk -C gzip -a 0 -e 0 \
    -n 'HBMB WLAN firmware and userspace' -d "$build/wifi-initramfs.cpio.gz" "$artifacts/uInitrd-hbmb-stage6-wifi"
mkimage -A arm -O linux -T kernel -C none -a 0x85000000 -e 0x85000000 \
    -n 'Linux 6.18.65 HBMB Stage 6 WiFi' -d "$artifacts/zImage-hbmb-stage6-wifi" "$artifacts/uImage-hbmb-stage6-wifi"
cd "$artifacts"
sha256sum "$dt.dtb" uImage-hbmb-stage6-wifi uInitrd-hbmb-stage6-wifi zImage-hbmb-stage6-wifi \
    kernel-hbmb-stage6-wifi.config > SHA256SUMS
