#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

root="$PWD/build/stage6n_hw_offload"
revision=$1
variant=$2
jobs=$3
run="$root/revisions/$revision"
work="$root/work/$variant"
seed="$PWD/build/stage6m_hw_offload/source"
out="$work/kernel"
images="$run/images"
config=kernel-hbmb-stage6f.config
fmc=drivers/mtd/nand/hsan-fmc.c
fmc_node=/fmc@102a0000
partitions="$fmc_node/partitions"
baseline_dtb=hsan-tiangong1-hbmb-stage6k-ingress
arch_dtb=hsan-tiangong1-hbmb-stage6m
output_dtb=hsan-tiangong1-hbmb-stage6b-wifi.dtb
image=uImage-hbmb-stage6b-wifi
cross=${CROSS_COMPILE:-$HOME/hg680kd-mainline/source/gcc-14.2.0-nolibc/arm-linux-gnueabi/bin/arm-linux-gnueabi-}

printf '%s  %s\n' \
    836641cd8d12454c62525d7d39401701c62b3841acf89eedd4b1febbcb3113cd "$run/$config" \
    5ddd612a8fd2eca136a5b6eced1bbcd5ba238422c1b2419dc75d9a48d40171f7 "$run/$output_dtb" \
    66d529a49a1af848d3db91b872688b9feebc010710d834c42b8327e9655c066f "$seed/$fmc" \
    | sha256sum --check
test "$(make -s -C "$seed" kernelversion)" = 6.18.65

mkdir -p -- "$out"
exec 9>"$work/.build.lock"
flock -x 9

if [[ "$variant" == baseline ]]; then
    source=$seed
    arch_dtb=$baseline_dtb
else
    source="$work/source"
    if [[ ! -f "$source/Makefile" ]]; then
        copy=$(mktemp -d "$work/source.XXXXXX")
        cp -a --reflink=auto "$seed/." "$copy"
        mv -T -- "$copy" "$source"
    fi

    mkdir -- "$run/tree"
    tar -xf "$run/kernel-inputs.tar" -C "$run/tree"
    (cd -- "$run/tree" && sha256sum --check "$run/kernel-inputs.sha256")
    touch -- "$work/overlay.files"
    sort -u "$work/overlay.files" "$run/overlay.files" >"$run/overlay-union.files"
    cp -- "$run/overlay-union.files" "$work/overlay.files"
    comm -23 "$run/overlay-union.files" "$run/overlay.files" |
        while IFS= read -r path; do
            if [[ -f "$seed/$path" ]]; then
                install -D -m 0644 "$seed/$path" "$source/$path"
            else
                rm -f -- "$source/$path"
            fi
        done
    while IFS= read -r path; do
        if ! cmp -s -- "$run/tree/$path" "$source/$path"; then
            install -D -m 0644 "$run/tree/$path" "$source/$path"
        fi
    done <"$run/overlay.files"
    cp -- "$run/overlay.files" "$work/overlay.files"
    (cd -- "$source" && sha256sum --check "$run/kernel-inputs.sha256")
fi

install -m 0644 "$run/$config" "$out/.config"
if [[ "$variant" == candidate ]]; then
    "$source/scripts/config" --file "$out/.config" --enable NF_CONNTRACK_PROCFS
fi
kernel_make=(make -s -C "$source" "O=$out" ARCH=arm "CROSS_COMPILE=$cross")
"${kernel_make[@]}" olddefconfig
if [[ "$variant" == candidate ]]; then
    grep -Fx 'CONFIG_NF_CONNTRACK_PROCFS=y' "$out/.config"
fi
diff -u <(grep -E '^(# )?CONFIG_MTD[=_]' "$run/$config") \
    <(grep -E '^(# )?CONFIG_MTD[=_]' "$out/.config")
for option in CONFIG_MTD_HSAN_FMC CONFIG_DW_WATCHDOG CONFIG_HSAN_HBMB_PIE CONFIG_HSAN_TG1_WIFI \
    CONFIG_FW_LOADER CONFIG_NETFILTER_INGRESS CONFIG_NFT_CT CONFIG_NF_FLOW_TABLE \
    CONFIG_NF_FLOW_TABLE_INET CONFIG_NFT_FLOW_OFFLOAD; do
    grep -Fx "$option=y" "$out/.config"
done

"${kernel_make[@]}" -j"$jobs" zImage "hisilicon/$arch_dtb.dtb"
dtb="$out/arch/arm/boot/dts/hisilicon/$arch_dtb.dtb"

partition_map() {
    local dtb=$1 node names label range
    fdtget -t s "$dtb" "$fmc_node" compatible
    fdtget -t x "$dtb" "$fmc_node" reg
    fdtget -t x "$dtb" "$fmc_node" hisilicon,chip-select
    fdtget -t s -d okay "$dtb" "$fmc_node" status
    fdtget -t s "$dtb" "$partitions" compatible
    fdtget -t x "$dtb" "$partitions" '#address-cells'
    fdtget -t x "$dtb" "$partitions" '#size-cells'
    names=$(fdtget -l "$dtb" "$partitions")
    test "$(wc -l <<<"$names")" -eq 11
    while IFS= read -r node; do
        fdtget -p "$dtb" "$partitions/$node" | grep -qx read-only
        test -z "$(fdtget -t x "$dtb" "$partitions/$node" read-only)"
        label=$(fdtget -t s "$dtb" "$partitions/$node" label)
        range=$(fdtget -t x "$dtb" "$partitions/$node" reg)
        printf '%s\t%s\t%s\tread-only\n' "$node" "$label" "$range"
    done <<<"$names"
}

mkdir -- "$images"
partition_map "$run/$output_dtb" >"$run/flash-layout-base.tsv"
partition_map "$dtb" >"$images/flash-layout.tsv"
diff -u "$run/flash-layout-base.tsv" "$images/flash-layout.tsv"
reserved=$(fdtget -l "$dtb" /reserved-memory)
test "$(wc -l <<<"$reserved")" -eq 7
printf '%s\n' "$reserved" >"$images/reserved-memory.txt"
printf '%s  %s\n' 66d529a49a1af848d3db91b872688b9feebc010710d834c42b8327e9655c066f "$source/$fmc" \
    | sha256sum --check
if [[ "$variant" == baseline ]]; then
    cmp -- "$run/$output_dtb" "$dtb"
else
    cp -- "$run/kernel-inputs.sha256" "$images/"
    cc=${BUSYBOX_CC:-$HOME/hg680kd-mainline/out/musl/bin/musl-gcc}
    "$cc" -std=c11 -Wall -Wextra -Werror -Os -march=armv7-a -mtune=cortex-a9 -static \
        -Wl,--build-id=none -o "$images/stage6m-arp" "$run/stage6m-arp.c"
    "$cross"strip --strip-all "$images/stage6m-arp"
    "$cross"readelf -h "$images/stage6m-arp" | grep -E 'Machine:[[:space:]]+ARM$'
    program_headers=$("$cross"readelf -l "$images/stage6m-arp")
    if grep -Eq '^[[:space:]]+(INTERP|DYNAMIC)[[:space:]]' <<<"$program_headers"; then
        printf '%s\n' 'The ARP helper must be statically linked' >&2
        exit 1
    fi
fi

"$source/scripts/diffconfig" "$run/$config" "$out/.config" >"$images/config.diff"
mkimage -A arm -O linux -T kernel -C none -a 0x85000000 -e 0x85000000 \
    -n 'Linux 6.18.65 HBMB Stage 6n' -d "$out/arch/arm/boot/zImage" "$images/$image"
install -m 0644 "$dtb" "$images/$output_dtb"
install -m 0644 "$out/.config" "$images/$config"
cd -- "$images"
sha256sum -- * >SHA256SUMS
