#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

root=$PWD/build/stage8a5_perf_max
variant=${2:-r41}
release=openwrt-hsan-tiangong1-initramfs-9
case $variant in
    r41) previous=r39
         patches=(wifi-band0-wid2007-ptk-once-experiment wired-r41-rx-slot0-rotate
                  wired-r41-dma-stop wired-r41-dma-start-fix wifi-ch6-tx-feedback-witness)
         allowed='^(drivers/net/ethernet/hisilicon/hsan-pie[.]c|drivers/net/wireless/hisilicon/hsan-wifi/(boot[.]c|woe-owner[.]c|hsan-woe-ring[.][ch])|include/linux/hsan-woe[.]h)$' ;;
    r42) previous=r41
         patches=(wifi-ch6-negotiated-link-caps-experiment)
         allowed='^drivers/net/wireless/hisilicon/hsan-wifi/boot[.]c$' ;;
    r43) previous=r41
         patches=(wired-rx-refill-batch8-experiment)
         allowed='^drivers/net/ethernet/hisilicon/hsan-pie[.]c$' ;;
    *) printf 'Unsupported Stage 8a-5 candidate %s\n' "$variant" >&2; exit 2 ;;
esac
reference=$root/$previous/$release
seed=$root/$previous-build/kernel-source
input=$root/$variant-input
build=$root/$variant-build
source_dir=$build/kernel-source
output=$build/kernel-build
target=$root/$variant/$release
dtb=hisilicon/hsan-tiangong1-hbmb-stage6m.dtb
cross=${CROSS_COMPILE:-$HOME/hg680kd-mainline/source/gcc-14.2.0-nolibc/arm-linux-gnueabi/bin/arm-linux-gnueabi-}
for index in "${!patches[@]}"; do
    patches[$index]=$input/${patches[$index]}.patch
done

mkdir -p "$build" "$output" "$(dirname "$target")"
exec 9>"$build/.build.lock"
flock -n 9
test ! -e "$target"
(cd "$reference" && sha256sum -c SHA256SUMS)
(cd "$seed" && sha256sum -c --quiet "$reference/kernel-inputs.sha256")

if [[ ! -d "$source_dir" ]]; then
    working=$(mktemp -d "$build/kernel-source.XXXXXX")
    trap 'rm -rf -- "$working"' EXIT
    cp -a --reflink=always "$seed/." "$working/"
    for file in "${patches[@]}"; do
        patch -d "$working" -p1 --batch --fuzz=0 -i "$file"
    done
    (cd "$working" && awk '{print $2}' "$reference/kernel-inputs.sha256" |
        xargs -d '\n' sha256sum) > "$build/kernel-inputs.sha256"
    (cd "$reference" && diff -u kernel-inputs.sha256 "$build/kernel-inputs.sha256" > "$build/kernel-inputs.diff") || test "$?" -eq 1
    # Preserve every reference input outside the drivers under test.
    (cd "$working" && awk -v pattern="$allowed" '$2 !~ pattern' "$reference/kernel-inputs.sha256" |
        sha256sum -c --quiet -)
    sha256sum "${patches[@]}" > "$build/patch.sha256"
    mv -T "$working" "$source_dir"
    trap - EXIT
fi
sha256sum -c "$build/patch.sha256"
(cd "$source_dir" && sha256sum -c --quiet "$build/kernel-inputs.sha256")
if [[ ${1:-} == seed ]]; then
    exit 0
fi

cp "$reference/kernel.config" "$output/.config"
make_kernel=(make -s -C "$source_dir" O="$output" ARCH=arm CROSS_COMPILE="$cross")
"${make_kernel[@]}" olddefconfig
cmp "$output/.config" "$reference/kernel.config"
"${make_kernel[@]}" -j"${1:-24}" zImage "$dtb"
cmp "$output/arch/arm/boot/dts/$dtb" "$reference/hsan-tiangong1.dtb"

image_size=$(stat -c %s "$output/arch/arm/boot/Image")
test "$image_size" -lt "$((0x85000000 - 0x80500000))"
zimage=$output/arch/arm/boot/zImage
test "$(stat -c %s "$zimage")" -le "$((0x85800000 - 0x85000000))"
working=$(mktemp -d "$root/$variant/image.XXXXXX")
trap 'rm -rf -- "$working"' EXIT
cp "$reference/"{hsan-tiangong1.dtb,firmware.sha256,kernel.config,kernel-config.diff,openwrt.config,openwrt.diffconfig,*.commit} "$working/"
cp "$build/kernel-inputs.sha256" "$working/"
printf '%s\n' "$image_size" > "$working/kernel-image.bytes"
mkimage -A arm -O linux -T kernel -C none -a 0x85000000 -e 0x85000000 \
    -n "Linux 6.18.65 HBMB ${variant^^}" -d "$zimage" "$working/uImage"
test "$(stat -c %s "$working/uImage")" -le "$((0x87000000 - 0x86000000))"
if [[ $variant == r41 ]]; then
    python3 "$input/pack-ram-root.py" "$reference/uInitrd" "$input/packet-steering.sh" "$working/uInitrd" \
        > "$working/initramfs-cpio.bytes"
else
    cp "$reference/"{uInitrd,initramfs-cpio.bytes} "$working/"
fi
test "$(stat -c %s "$working/uInitrd")" -le "$((0x8c600000 - 0x87000000))"
(cd "$working" && sha256sum -- * > SHA256SUMS && sha256sum -c SHA256SUMS)
mv -T "$working" "$target"
trap - EXIT
