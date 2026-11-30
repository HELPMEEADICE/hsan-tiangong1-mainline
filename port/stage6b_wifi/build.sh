#!/usr/bin/env bash
set -euo pipefail

stage=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$stage/../.." && pwd)
baseline="$root/build/stage5"
build="$root/build/stage6b_wifi"
linux="$build/source/linux-6.18.65"
kernel_out="$build/kernel"
artifacts="$build/artifacts"
cross=${CROSS_COMPILE:-arm-linux-gnueabi-}
userspace_cc=${BUSYBOX_CC:-${cross}gcc}
busybox="$root/src/busybox-1.37.0"
busybox_out="$build/bench-busybox"
firmware=${HSAN_WIFI_FIRMWARE_DIR:-"$root/port/stage6_wifi/firmware"}
jobs=${JOBS:-$(nproc)}
dt=hsan-tiangong1-hbmb-stage6b-wifi
driver=drivers/net/wireless/hisilicon/hsan-wifi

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
regdb="$build/regdb"
(cd "$regdb" && sha256sum -c "$stage/regdb.sha256")
for db in regulatory.db regulatory.db.p7s; do
    printf 'file /lib/firmware/%s %s 0644 0 0\n' "$db" "$regdb/$db" >> "$payload"
done
for fw in FIRMWARE.bin WCPU_DDR.bin wifi_cali_data.kv wifi.cal cfg_tg1_6w22c_ipa_6w25c_epa_layer4.ini; do
    test -s "$firmware/$fw"
    printf 'file /lib/firmware/hi_wifi/%s %s 0644 0 0\n' "$fw" "$firmware/$fw" >> "$payload"
done
python3 "$stage/pack-rf-config.py" "$firmware/cfg_tg1_6w22c_ipa_6w25c_epa_layer4.ini" "$build/tg1-rf-config.bin"
printf 'file /lib/firmware/hi_wifi/tg1-rf-config.bin %s 0644 0 0\n' "$build/tg1-rf-config.bin" >> "$payload"
wifi_tools=(iw hostapd hostapd_cli)
if [[ ${WPA_STATION_BENCH:-0} == 1 ]]; then
    wifi_tools+=(wpa_supplicant wpa_cli)
fi
for tool in "${wifi_tools[@]}"; do
    test -s "$build/tools/$tool"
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
    --set-str INITRAMFS_SOURCE "$baseline/initramfs.list" --set-str LOCALVERSION "-hbmb-stage6b-wifi"
k=(make -s -C "$linux" "O=$kernel_out" ARCH=arm "CROSS_COMPILE=$cross")
"${k[@]}" olddefconfig
for symbol in ARCH_HSAN SMP DW_WATCHDOG MTD_HSAN_FMC HSAN_HBMB_PIE CFG80211 HSAN_TG1_WIFI PACKET UNIX; do
    grep -qx "CONFIG_$symbol=y" "$kernel_out/.config"
done
"${k[@]}" -j"$jobs" zImage "hisilicon/$dt.dtb"

install -m 0644 "$kernel_out/arch/arm/boot/zImage" "$artifacts/zImage-hbmb-stage6b-wifi"
install -m 0644 "$kernel_out/arch/arm/boot/dts/hisilicon/$dt.dtb" "$artifacts/$dt.dtb"
install -m 0644 "$kernel_out/.config" "$artifacts/kernel-hbmb-stage6b-wifi.config"
[[ $(fdtget -l "$artifacts/$dt.dtb" /reserved-memory | wc -l) -eq 7 ]]
[[ $(dtc -q -I dtb -O dts "$artifacts/$dt.dtb" | grep -c 'read-only;') -eq 11 ]]
[[ $(stat -c %s "$artifacts/zImage-hbmb-stage6b-wifi") -lt $((0x800000)) ]]
"$kernel_out/usr/gen_init_cpio" "$payload" | gzip -n -9 > "$build/wifi-initramfs.cpio.gz"
mkimage -A arm -O linux -T ramdisk -C gzip -a 0 -e 0 \
    -n 'HBMB WLAN firmware and userspace' -d "$build/wifi-initramfs.cpio.gz" "$artifacts/uInitrd-hbmb-stage6b-wifi"
mkimage -A arm -O linux -T kernel -C none -a 0x85000000 -e 0x85000000 \
    -n 'Linux 6.18.65 HBMB Stage 6b WiFi' -d "$artifacts/zImage-hbmb-stage6b-wifi" "$artifacts/uImage-hbmb-stage6b-wifi"
cd "$artifacts"
sha256sum "$dt.dtb" uImage-hbmb-stage6b-wifi uInitrd-hbmb-stage6b-wifi zImage-hbmb-stage6b-wifi \
    kernel-hbmb-stage6b-wifi.config > SHA256SUMS
