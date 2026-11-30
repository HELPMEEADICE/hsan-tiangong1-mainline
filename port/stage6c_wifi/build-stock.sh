#!/usr/bin/env bash
set -euo pipefail

stage=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$stage/../.." && pwd)
build="$root/build/stage6c_wifi"
artifacts="$build/artifacts"
backup=${HSAN_STOCK_BACKUP_DIR:-"$root/backup"}
stock=${HSAN_STOCK_ROOTFS:-"$root/analysis/rootfsa-squashfs"}
stock_dtb=${HSAN_STOCK_DTB:-"$root/analysis/stock_600.dtb"}
firmware=${HSAN_WIFI_FIRMWARE_DIR:-"$root/port/stage6_wifi/firmware"}
linux="$root/build/stage6b_wifi/source/linux-6.18.65"
cross=${CROSS_COMPILE:-arm-linux-gnueabi-}
cc=${BUSYBOX_CC:-${cross}gcc}
board_args='console=ttyAMA0,115200 earlycon cma=0 rdinit=/bin/sh init=/bin/sh root=/dev/ram0 ro panic=5'

mkdir -p "$artifacts" "$build/busybox"
python3 "$stage/stock-image.py" "$backup/kernela.bin" "$artifacts/stock510.uImage"
cp "$stock_dtb" "$artifacts/stock510-isolated.dtb"
dtb="$artifacts/stock510-isolated.dtb"
fmc=/fmc@102a0000
[[ $(fdtget -t s "$dtb" "$fmc" compatible) = 'hsan,fmc hsan,acp-fmc' ]]
fdtput -t s "$dtb" "$fmc" status disabled
mapfile -t parts < <(fdtget -l "$dtb" "$fmc/partitions")
[[ ${#parts[@]} = 11 ]]
for partition in "${parts[@]}"; do
    fdtput "$dtb" "$fmc/partitions/$partition" read-only
    fdtget -p "$dtb" "$fmc/partitions/$partition" | grep -x read-only
done
fdtput -t s "$dtb" /chosen bootargs "$board_args"
# The generic U-Boot fixup truncates /memory/reg to the bootloader's 224 MiB bank.
fdtput -t x "$dtb" /memory linux,usable-memory 80200000 1fe00000
[[ $(fdtget -t s "$dtb" "$fmc" status) = disabled ]]
[[ $(fdtget -t s "$dtb" /chosen bootargs) = "$board_args" ]]

bb=(make -s -C "$root/src/busybox-1.37.0" "O=$build/busybox" ARCH=arm "CROSS_COMPILE=$cross" "CC=$cc")
if [[ ! -x "$build/busybox/busybox" || "$stage/build-stock.sh" -nt "$build/busybox/busybox" ]]; then
    "${bb[@]}" allnoconfig > "$build/busybox-config.log"
    "$linux/scripts/config" --file "$build/busybox/.config" \
        -e STATIC -e LFS -e BUSYBOX -e SH_IS_ASH -e ASH -e ASH_JOB_CONTROL \
        -e ASH_PRINTF -e ASH_ECHO -e ASH_TEST -e ASH_OPTIMIZE_FOR_SIZE -e FEATURE_SH_MATH \
        -e CAT -e CUT -e CMP -e DD -e DEVMEM -e DMESG -e ECHO -e GREP -e HEAD \
        -e HEXDUMP -e INSMOD -e FEATURE_CMDLINE_MODULE_OPTIONS -e IP -e FEATURE_IP_ADDRESS -e FEATURE_IP_LINK \
        -e LS -e MKDIR -e MOUNT -e FEATURE_MOUNT_FLAGS -e NC -e NC_SERVER \
        -e PING -e FEATURE_FANCY_PING -e PRINTF -e PS -e REBOOT -e SED \
        -e SLEEP -e SHA256SUM -e STTY -e TAIL -e TEST -e TIMEOUT -e UDHCPD
    "${bb[@]}" oldconfig </dev/null >> "$build/busybox-config.log"
    "${bb[@]}" -j"${JOBS:-$(nproc)}" busybox
fi

list="$build/stock-initramfs.list"
: > "$list"
for dir in /bin /sbin /dev /proc /sys /etc /tmp /run /var /var/log /log /log/wifi /usr /usr/bin \
           /usr/lib /usr/local /usr/local/factory /lib /lib/hisilicon /lib/hisilicon/ko \
           /lib/firmware /lib/firmware/hi_wifi /lib/firmware/lsw /config /config/work /config/work/firmware; do
    printf 'dir %s 0755 0 0\n' "$dir" >> "$list"
done
printf 'nod /dev/console 0600 0 0 c 5 1\nnod /dev/null 0666 0 0 c 1 3\n' >> "$list"
printf 'slink /init /bin/sh 0777 0 0\nslink /sbin/init /bin/sh 0777 0 0\n' >> "$list"
add_file() {
    test -s "$2"
    printf 'file %s %s %s 0 0\n' "$1" "$2" "${3:-0644}" >> "$list"
}
add_file /bin/busybox "$build/busybox/busybox" 0755
for applet in sh cat cut cmp dd devmem dmesg echo grep head hexdump insmod ip ls mkdir \
              mount nc ping printf ps reboot sed sleep sha256sum stty tail test timeout udhcpd; do
    printf 'slink /bin/%s busybox 0777 0 0\n' "$applet" >> "$list"
done
for name in hostapd hostapd_cli iw; do
    add_file "/bin/$name" "$root/build/stage6b_wifi/tools/$name" 0755
done
add_file /bin/bench-tcp "$root/build/stage6b_wifi/bench-tcp" 0755
"$cc" -march=armv7-a -mtune=cortex-a9 -static -Os -Wall -Wextra -Werror \
    "$stage/tx-peek.c" -o "$artifacts/tx-peek"
add_file /bin/tx-peek "$artifacts/tx-peek" 0755
add_file /bin/iwpriv "$stock/bin/iwpriv" 0755
add_file /bin/hostapd-stock "$stock/bin/hostapd" 0755
add_file /lib/libc.so "$stock/lib/libc.so" 0755
printf 'slink /lib/ld-musl-arm.so.1 libc.so 0777 0 0\n' >> "$list"
for name in libatomic.so.1 libgcc_s.so.1; do
    add_file "/lib/$name" "$stock/lib/$name" 0755
done
for name in libnl-3.so.200 libnl-genl-3.so.200 libcrypto.so.3; do
    add_file "/usr/lib/$name" "$stock/usr/lib/$name" 0755
done
add_file /usr/bin/wifi_cal_init.sh "$stock/usr/bin/wifi_cal_init.sh" 0755
add_file /bin/stock-wifi "$stage/stock-wifi.sh" 0755
for module in hi_kpie hi_kcfe_pub hi_kcfe_lrn hi_khslink hi_cryp hi_lsw_pub hi_lsw_dp \
              hi_lsw_pfe hi_kfermion hi_lsw_xoe hi_lsw_woe hi_woe_wifi_tg hi_kwoe_dev wifi_plat wifi_host; do
    add_file "/lib/hisilicon/ko/$module.ko" "$stock/lib/hisilicon/ko/$module.ko"
done
for name in hi_fermion_fw.bin hi_fermion_fw_woe.bin; do
    add_file "/lib/firmware/lsw/$name" "$stock/lib/firmware/lsw/$name"
done
for name in FIRMWARE.bin WCPU_DDR.bin cfg_tg1_6w22c_ipa_6w25c_epa_layer4.ini; do
    add_file "/lib/firmware/hi_wifi/$name" "$firmware/$name"
done
for name in regulatory.db regulatory.db.p7s; do
    add_file "/lib/firmware/$name" "$root/build/stage6b_wifi/regdb/$name"
done
for name in wifi.cal wifi_cali_data.kv; do
    add_file "/usr/local/factory/$name" "$firmware/$name"
done
sed 's!^host_ini_path=.*!host_ini_path=/lib/firmware/hi_wifi/cfg_tg1_6w22c_ipa_6w25c_epa_layer4.ini!' \
    "$stock/lib/firmware/hi_wifi/wifi_cfg" > "$build/wifi_cfg"
add_file /config/work/firmware/wifi_cfg "$build/wifi_cfg"

"$root/build/stage6b_wifi/kernel/usr/gen_init_cpio" -t 0 "$list" | gzip -n -9 > "$build/stock-initramfs.cpio.gz"
gzip -dc "$build/stock-initramfs.cpio.gz" | cpio -it --quiet > "$build/stock-initramfs.paths"
grep -x 'bin/sh' "$build/stock-initramfs.paths"
grep -x 'bin/devmem' "$build/stock-initramfs.paths"
if grep -E '(^|/)[^/]*(mtd|ubi|nand)[^/]*$' "$build/stock-initramfs.paths"; then
    echo 'Unexpected flash utilities or files in the stock RAM archive' >&2
    exit 1
fi
mkimage -A arm -O linux -T ramdisk -C gzip -a 0 -e 0 \
    -n 'HBMB Stock 5.10 RAM only' -d "$build/stock-initramfs.cpio.gz" "$artifacts/stock510.uInitrd"
cd "$artifacts"
sha256sum stock510.uImage stock510.uInitrd stock510-isolated.dtb tx-peek > SHA256SUMS
