#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

base=$PWD/build/stage8a2_openwrt_ram
root=$PWD/build/stage8a4_openwrt_ram
bundle=$root/input
sealed=$base/openwrt-hsan-tiangong1-initramfs-6
source_dir=$root/kernel-source
output=$root/kernel-build
cross=${CROSS_COMPILE:-$HOME/hg680kd-mainline/source/gcc-14.2.0-nolibc/arm-linux-gnueabi/bin/arm-linux-gnueabi-}
bosa_driver=drivers/hwmon/hsan-bosa-ro.c
dtb_name=hisilicon/hsan-tiangong1-hbmb-stage6m.dtb

mkdir -p "$root"
exec 9>"$root/.kernel.lock"
flock -n 9
(cd "$sealed" && sha256sum -c SHA256SUMS)

if [[ ! -d "$source_dir" ]]; then
    seed=$(mktemp -d "$root/kernel-source.XXXXXX")
    cp -a --reflink=auto "$base/kernel-source/." "$seed/"
    (cd "$seed" && sha256sum -c "$sealed/kernel-inputs.sha256")
    mv -T "$seed" "$source_dir"
fi
if [[ ${1:-} == seed ]]; then
    exit 0
fi

test ! -e "$root/kernel-output"
mapfile -t replacements < <(cd "$bundle/kernel" && find . -type f -printf '%P\n' | sort)
test "${#replacements[@]}" -gt 0
for file in "$bosa_driver" "${replacements[@]}"; do
    cp -p -- "$base/kernel-source/$file" "$source_dir/$file"
done
(cd "$source_dir" && sha256sum -c "$sealed/kernel-inputs.sha256")
patch --directory="$source_dir" -p1 --batch --fuzz=0 \
    --input="$bundle/kernel-patches/pon-cold-boot.patch"
for file in "${replacements[@]}"; do
    install -m 0644 -- "$bundle/kernel/$file" "$source_dir/$file"
done
for fix in wifi-ap-reload wifi-band0-tx wifi-rx-addba \
           wifi-xoe-link-vap wifi-factory-retention; do
    patch --directory="$source_dir" -p1 --batch --fuzz=0 \
        --input="$bundle/kernel-patches/$fix.patch"
done

mkdir -p "$output"
cp "$sealed/kernel.config" "$output/.config"
kernel_make=(make -s -C "$source_dir" "O=$output" ARCH=arm "CROSS_COMPILE=$cross")
"${kernel_make[@]}" olddefconfig
cmp "$sealed/kernel.config" "$output/.config"
"${kernel_make[@]}" -j"${1:-24}" zImage "$dtb_name"

image_size=$(stat -c %s "$output/arch/arm/boot/Image")
test "$image_size" -lt "$((0x85000000 - 0x80500000))"
zimage=$output/arch/arm/boot/zImage
test "$(stat -c %s "$zimage")" -le "$((0x85800000 - 0x85000000))"
dtb=$output/arch/arm/boot/dts/$dtb_name

# Check the expected Wi-Fi DT changes against the sealed tree.
old_regs=$(fdtget -t x "$sealed/hsan-tiangong1.dtb" /wifi@20000000 reg)
new_regs=$(fdtget -t x "$dtb" /wifi@20000000 reg)
[[ $old_regs == *' 164e1000 10' ]]
test "$new_regs" = "${old_regs% 10} 20"
if mac=$(fdtget -t bx "$dtb" /wifi@20000000 local-mac-address 2>/dev/null); then
    test -z "$(fdtget -t bx "$sealed/hsan-tiangong1.dtb" /wifi@20000000 local-mac-address 2>/dev/null)"
    test "$mac" = 'ae 8a 60 4b 25 e8'
    normalized_dtb=$(mktemp "$root/normalized-dtb.XXXXXX")
    cp "$dtb" "$normalized_dtb"
    fdtput -d "$normalized_dtb" /wifi@20000000 local-mac-address
else
    normalized_dtb=$dtb
fi
cmp <(dtc -q -s -I dtb -O dts "$sealed/hsan-tiangong1.dtb" | sed 's/0x164e1000 0x10>/0x164e1000 0x20>/') \
    <(dtc -q -s -I dtb -O dts "$normalized_dtb")
if [[ $normalized_dtb != "$dtb" ]]; then
    rm -- "$normalized_dtb"
fi
test "$(fdtget -l "$dtb" /reserved-memory | wc -l)" -eq 7
test "$(( $(stat -c %s "$dtb") + 0x4000 ))" -le "$((0x86000000 - 0x85800000))"

working=$(mktemp -d "$root/kernel-output.XXXXXX")
mkimage -A arm -O linux -T kernel -C none -a 0x85000000 -e 0x85000000 \
    -n 'Linux 6.18.65 HBMB Stage 8a-4' -d "$zimage" "$working/uImage"
test "$(stat -c %s "$working/uImage")" -le "$((0x87000000 - 0x86000000))"
install -m 0644 "$dtb" "$working/hsan-tiangong1.dtb"
install -m 0644 "$output/.config" "$working/kernel.config"
(
    cd "$source_dir"
    { awk '{print $2}' "$sealed/kernel-inputs.sha256"; printf '%s\n' "${replacements[@]}"; } |
        sort -u | xargs -d '\n' sha256sum
) > "$working/kernel-inputs.sha256"
"$source_dir/scripts/diffconfig" "$sealed/kernel.config" "$output/.config" > "$working/kernel-config.diff"
printf '%s\n' "$image_size" > "$working/kernel-image.bytes"
mv -T "$working" "$root/kernel-output"
