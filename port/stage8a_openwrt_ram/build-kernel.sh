#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

# Run from the build server's tiangong1-mainline directory.
root=$PWD/build/stage8a_openwrt_ram
seed=$PWD/build/stage6m_hw_offload/source
sealed=$PWD/build/stage7b2_pon_rx/attempt-2/revisions/pon-gpon-rx-1
source_dir=$root/kernel-source
output=$root/kernel-build
images=$root/kernel-output
config=kernel-hbmb-stage6f.config
dtb=hsan-tiangong1-hbmb-stage6b-wifi.dtb
fmc=drivers/mtd/nand/hsan-fmc.c
cross=${CROSS_COMPILE:-$HOME/hg680kd-mainline/source/gcc-14.2.0-nolibc/arm-linux-gnueabi/bin/arm-linux-gnueabi-}

exec 9>"$root/.kernel.lock"
flock -n 9
test ! -e "$images"
test "$(make -s -C "$seed" kernelversion)" = 6.18.65
printf '%s  %s\n' \
    66d529a49a1af848d3db91b872688b9feebc010710d834c42b8327e9655c066f "$seed/$fmc" |
    sha256sum -c
(cd "$sealed/images" && sha256sum -c SHA256SUMS)
cmp "$sealed/images/kernel-inputs.sha256" "$sealed/kernel-inputs.sha256"

if [[ ! -e "$source_dir" ]]; then
    working=$(mktemp -d "$root/kernel-source.XXXXXX")
    cp -a --reflink=auto "$seed/." "$working"
    tar -xf "$sealed/kernel-inputs.tar" -C "$working"
    mv -T "$working" "$source_dir"
fi
(cd "$source_dir" && sha256sum -c "$sealed/images/kernel-inputs.sha256")
cmp "$seed/$fmc" "$source_dir/$fmc"
mkdir -p "$output"
install -m 0644 "$sealed/images/$config" "$output/.config"

kernel_config=("$source_dir/scripts/config" --file "$output/.config")
"${kernel_config[@]}" --set-str INITRAMFS_SOURCE '' \
    --disable MTD_UBI --disable JFFS2_FS --disable UBIFS_FS --disable PSTORE_BLK \
    --disable MTD_BLOCK --disable I2C_CHARDEV \
    --enable OVERLAY_FS --enable LEDS_TRIGGER_NETDEV --enable MODULES --enable MODULE_UNLOAD
required=(
    NF_CONNTRACK_MARK NF_CONNTRACK_ZONES NF_CONNTRACK_EVENTS NF_CT_NETLINK
    NF_NAT NF_LOG_SYSLOG NF_REJECT_IPV4 NF_REJECT_IPV6
    NFT_FIB_INET NFT_FIB_IPV4 NFT_FIB_IPV6 NFT_HASH NFT_LIMIT NFT_LOG
    NFT_MASQ NFT_NAT NFT_NUMGEN NFT_QUOTA NFT_REDIR NFT_REJECT NFT_REJECT_INET
    NF_TABLES_NETDEV NETFILTER_INGRESS NF_FLOW_TABLE NF_FLOW_TABLE_INET NFT_FLOW_OFFLOAD
)
for option in "${required[@]}"; do
    "${kernel_config[@]}" --enable "$option"
done

kernel_make=(make -s -C "$source_dir" "O=$output" ARCH=arm "CROSS_COMPILE=$cross")
"${kernel_make[@]}" olddefconfig
for option in "${required[@]}" HSAN_HBMB_PIE HSAN_TG1_WIFI CFG80211 MTD_HSAN_FMC \
    SENSORS_HSAN_BOSA_RO DW_WATCHDOG OVERLAY_FS LEDS_TRIGGER_NETDEV NF_CONNTRACK_PROCFS; do
    grep -Fx "CONFIG_$option=y" "$output/.config"
done
for option in MTD_UBI MTD_BLOCK I2C_CHARDEV JFFS2_FS PSTORE_BLK; do
    grep -Fx "# CONFIG_$option is not set" "$output/.config"
done
"${kernel_make[@]}" -j"${1:-24}" zImage hisilicon/hsan-tiangong1-hbmb-stage6m.dtb
compiled_dtb=$output/arch/arm/boot/dts/hisilicon/hsan-tiangong1-hbmb-stage6m.dtb
cmp "$compiled_dtb" "$sealed/images/$dtb"
image_size=$(stat -c %s "$output/arch/arm/boot/Image")
test "$image_size" -lt "$((0x85000000 - 0x80500000))"
printf 'Uncompressed ARM Image: %s bytes\n' "$image_size"

working=$(mktemp -d "$root/kernel-output.XXXXXX")
mkimage -A arm -O linux -T kernel -C none -a 0x85000000 -e 0x85000000 \
    -n 'Linux 6.18.65 HBMB OpenWrt RAM' -d "$output/arch/arm/boot/zImage" "$working/uImage"
install -m 0644 "$compiled_dtb" "$working/hsan-tiangong1.dtb"
install -m 0644 "$output/.config" "$working/kernel.config"
install -m 0644 "$sealed/images/kernel-inputs.sha256" "$working/kernel-inputs.sha256"
"$source_dir/scripts/diffconfig" "$sealed/images/$config" "$output/.config" > "$working/kernel-config.diff"
mv -T "$working" "$images"
