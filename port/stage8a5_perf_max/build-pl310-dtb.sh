#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

variant=${2:-r22}
extra_patch=
case "$variant" in
    r22) parent_variant=r16 ;;
    r25) parent_variant=r18 ;;
    r28) parent_variant=r27; extra_patch=board-pl310-shared.patch ;;
    r29) parent_variant=r27; extra_patch=board-pmu-count.patch ;;
    *) printf 'Usage: %s [jobs] [r22|r25|r28|r29]\n' "${0##*/}" >&2; exit 2 ;;
esac

base=$PWD/build/stage8a4_openwrt_ram
root=$PWD/build/stage8a5_perf_max
image=openwrt-hsan-tiangong1-initramfs-9
sealed=$base/$image
parent=$root/$parent_variant/$image
reference=$root/r22/$image
target_dir=$root/$variant
target=$target_dir/$image
patch_file=$root/input/board-pl310.patch
jobs=${1:-18}
cross=${CROSS_COMPILE:-$HOME/hg680kd-mainline/source/gcc-14.2.0-nolibc/arm-linux-gnueabi/bin/arm-linux-gnueabi-}
dts=arch/arm/boot/dts/hisilicon/hsan-tiangong1-hbmb-stage6m.dts
dtb=hisilicon/hsan-tiangong1-hbmb-stage6m.dtb

mkdir -p "$target_dir"
exec 9>"$target_dir/.build.lock"
flock -n 9
test ! -e "$target"
test -f "$patch_file"
(cd "$sealed" && sha256sum -c SHA256SUMS)
(cd "$parent" && sha256sum -c SHA256SUMS)
if [[ -z "$extra_patch" ]]; then
    cmp "$sealed/hsan-tiangong1.dtb" "$parent/hsan-tiangong1.dtb"
else
    test -f "$root/input/$extra_patch"
fi
if [[ "$variant" != r22 ]]; then
    (cd "$reference" && sha256sum -c SHA256SUMS)
fi

work=$(mktemp -d "$target_dir/.build.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
source_dir=$work/kernel-source
output=$work/kernel-build
package=$work/image
mkdir "$source_dir" "$output" "$package"
cp -a --reflink=always "$base/kernel-source/." "$source_dir/"
(cd "$source_dir" && sha256sum -c "$sealed/kernel-inputs.sha256")
cp "$sealed/kernel.config" "$output/.config"
make_dtb=(make -s -C "$source_dir" O="$output" ARCH=arm CROSS_COMPILE="$cross")
"${make_dtb[@]}" olddefconfig
cmp "$output/.config" "$sealed/kernel.config"
"${make_dtb[@]}" -j"$jobs" "$dtb"
compiled_dtb=$output/arch/arm/boot/dts/$dtb
cmp "$compiled_dtb" "$sealed/hsan-tiangong1.dtb"

patch_and_build_dtb() {
    patch -d "$source_dir" -p1 --batch --fuzz=0 -i "$1"
    patch -d "$source_dir" -p1 --batch --fuzz=0 -R --dry-run -i "$1"
    (cd "$source_dir" && awk -v dts="$dts" '$2 != dts' "$sealed/kernel-inputs.sha256" |
        sha256sum -c --quiet -)
    "${make_dtb[@]}" -j"$jobs" "$dtb"
}

patch_and_build_dtb "$patch_file"
if cmp -s "$compiled_dtb" "$sealed/hsan-tiangong1.dtb"; then
    printf 'PL310 DTB matches the sealed DTB after applying the patch\n' >&2
    exit 1
fi
if [[ "$variant" != r22 ]]; then
    cmp "$compiled_dtb" "$reference/hsan-tiangong1.dtb"
fi
if [[ -n "$extra_patch" ]]; then
    cmp "$compiled_dtb" "$parent/hsan-tiangong1.dtb"
    old_hash=$(sha256sum "$source_dir/$dts")
    old_hash=${old_hash%% *}
    patch_and_build_dtb "$root/input/$extra_patch"
    if cmp -s "$compiled_dtb" "$reference/hsan-tiangong1.dtb"; then
        printf 'DTB is unchanged after applying %s\n' "$extra_patch" >&2
        exit 1
    fi
else
    old_hash=$(awk -v dts="$dts" '$2 == dts {print $1}' "$sealed/kernel-inputs.sha256")
fi

cp -a "$parent/." "$package/"
cp "$compiled_dtb" "$package/hsan-tiangong1.dtb"
new_hash=$(sha256sum "$source_dir/$dts")
new_hash=${new_hash%% *}
awk -v dts="$dts" -v old_hash="$old_hash" -v new_hash="$new_hash" '
    $2 == dts {
        if ($1 != old_hash) exit 1
        count++
        print new_hash "  " dts
        next
    }
    {print}
    END {if (count != 1) exit 1}
' "$parent/kernel-inputs.sha256" > "$package/kernel-inputs.sha256"
rm -- "$package/SHA256SUMS"
(cd "$package" && sha256sum -- * > "$work/manifest" &&
    mv -- "$work/manifest" SHA256SUMS && sha256sum -c SHA256SUMS)
mv -T "$package" "$target"
