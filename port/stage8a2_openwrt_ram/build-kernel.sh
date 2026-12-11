#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

base=$PWD/build/stage8a_openwrt_ram
root=$PWD/build/stage8a2_openwrt_ram
sealed=$base/openwrt-hsan-tiangong1-initramfs-5
source_dir=$root/kernel-source
output=$root/kernel-build
cross=${CROSS_COMPILE:-$HOME/hg680kd-mainline/source/gcc-14.2.0-nolibc/arm-linux-gnueabi/bin/arm-linux-gnueabi-}

mkdir -p "$root"
exec 9>"$root/.kernel.lock"
flock -n 9
(cd "$sealed" && sha256sum -c SHA256SUMS)
test ! -e "$root/kernel-output"
if [[ ! -d "$source_dir" ]]; then
    cp -a --reflink=auto "$base/kernel-source" "$source_dir"
fi
(cd "$source_dir" && sha256sum -c "$sealed/kernel-inputs.sha256")
mkdir -p "$output"
cp "$sealed/kernel.config" "$output/.config"
options=(BRIDGE BRIDGE_VLAN_FILTERING VLAN_8021Q)
for option in "${options[@]}"; do
    "$source_dir/scripts/config" --file "$output/.config" --enable "$option"
done

kernel_make=(make -s -C "$source_dir" "O=$output" ARCH=arm "CROSS_COMPILE=$cross")
"${kernel_make[@]}" olddefconfig
for option in "${options[@]}"; do
    grep -Fx "CONFIG_$option=y" "$output/.config"
done
"${kernel_make[@]}" -j"${1:-24}" zImage hisilicon/hsan-tiangong1-hbmb-stage6m.dtb
image_size=$(stat -c %s "$output/arch/arm/boot/Image")
test "$image_size" -lt "$((0x85000000 - 0x80500000))"
dtb=$output/arch/arm/boot/dts/hisilicon/hsan-tiangong1-hbmb-stage6m.dtb
cmp "$dtb" "$sealed/hsan-tiangong1.dtb"

working=$(mktemp -d "$root/kernel-output.XXXXXX")
mkimage -A arm -O linux -T kernel -C none -a 0x85000000 -e 0x85000000 \
    -n 'Linux 6.18.65 HBMB Stage 8a-2' -d "$output/arch/arm/boot/zImage" "$working/uImage"
install -m 0644 "$dtb" "$working/hsan-tiangong1.dtb"
install -m 0644 "$output/.config" "$working/kernel.config"
install -m 0644 "$sealed/kernel-inputs.sha256" "$working/kernel-inputs.sha256"
"$source_dir/scripts/diffconfig" "$sealed/kernel.config" "$output/.config" > "$working/kernel-config.diff"
printf '%s\n' "$image_size" > "$working/kernel-image.bytes"
mv -T "$working" "$root/kernel-output"
