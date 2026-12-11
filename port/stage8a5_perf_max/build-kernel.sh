#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

base=$PWD/build/stage8a4_openwrt_ram
sealed=$base/openwrt-hsan-tiangong1-initramfs-9
root=$PWD/build/stage8a5_perf_max
input=$root/input
variant=${2:-r1}
prerequisites=()
extra_source=
board_patch=
input_reference=
input_overlay=
case $variant in
    r1) build=$root; patch_name=wifi-band0-woe-tx ;;
    r2) build=$root/r2-build; patch_name=wired-pie-dma ;;
    r3) build=$root/r3-build; patch_name=wifi-he160-rx-amsdu ;;
    r4) build=$root/r4-build; patch_name=wired-tx-reclaim ;;
    r5) build=$root/r5-build; patch_name=wired-tx-doorbell ;;
    r6) build=$root/r6-build; prerequisites=(wifi-band0-woe-tx); patch_name=wifi-band0-rate-sample ;;
    r7) build=$root/r7-build; prerequisites=(wifi-band0-woe-tx wifi-band0-rate-sample)
        patch_name=wifi-cfg80211-cac-idle; extra_source=net/wireless/sme.c ;;
    r8) build=$root/r8-build; patch_name=wired-rx-refill ;;
    r9) build=$root/r9-build; patch_name=wired-pie-poll-cpu0 ;;
    r10) build=$root/r10-build; prerequisites=(wifi-band0-woe-tx wifi-band0-rate-sample wifi-cfg80211-cac-idle)
         patch_name=wifi-band0-he20-2ss; extra_source=net/wireless/sme.c ;;
    r11) build=$root/r11-rev2-build; patch_name=wired-ipv4-tx-checksum ;;
    r12) build=$root/r12-build
         prerequisites=(wifi-band0-woe-tx wifi-band0-rate-sample wifi-cfg80211-cac-idle wifi-band0-he20-2ss)
         patch_name=wifi-band0-wid2007; extra_source=net/wireless/sme.c ;;
    r13) build=$root/r13-build; prerequisites=(wired-ipv4-tx-checksum); patch_name=wired-tx-sg-skb ;;
    r14) build=$root/r14-build; prerequisites=(wifi-band0-woe-tx wifi-band0-rate-sample wifi-cfg80211-cac-idle)
         patch_name=wifi-he160-rx-amsdu; extra_source=net/wireless/sme.c ;;
    r15) build=$root/r15-build
         prerequisites=(wifi-band0-woe-tx wifi-band0-rate-sample wifi-cfg80211-cac-idle wifi-band0-he20-2ss)
         patch_name=wifi-band0-wid524-bisect; extra_source=net/wireless/sme.c ;;
    r16) build=$root/r16-build
         prerequisites=(wifi-band0-woe-tx wifi-band0-rate-sample wifi-cfg80211-cac-idle wifi-he160-rx-amsdu)
         patch_name=wired-pie-poll-cpu0; extra_source=net/wireless/sme.c ;;
    r17) build=$root/r17-build; prerequisites=(wifi-band0-woe-tx wifi-band0-rate-sample wifi-cfg80211-cac-idle)
         patch_name=wifi-band0-he20-ap-map; extra_source=net/wireless/sme.c ;;
    r18) build=$root/r18-rev3-build; prerequisites=(wired-ipv4-tx-checksum wired-tx-sg-skb)
         patch_name=wired-gso-csum-preserve ;;
    r19) build=$root/r19-build
         prerequisites=(wifi-band0-woe-tx wifi-band0-rate-sample wifi-cfg80211-cac-idle
                        wifi-band0-he20-2ss wifi-band0-wid524-bisect)
         patch_name=wifi-band0-wid2007; extra_source=net/wireless/sme.c ;;
    r20) build=$root/r20-build
         prerequisites=(wifi-band0-woe-tx wifi-band0-rate-sample wifi-cfg80211-cac-idle
                        wifi-band0-he20-2ss wifi-band0-wid524-bisect)
         patch_name=wifi-band0-wid2001; extra_source=net/wireless/sme.c ;;
    r21) build=$root/r21-build
         prerequisites=(wired-ipv4-tx-checksum wired-tx-sg-skb wired-gso-csum-preserve)
         patch_name=wired-rx-copy-csum ;;
    r23) build=$root/r23-build
         prerequisites=(wifi-band0-woe-tx wifi-band0-rate-sample wifi-cfg80211-cac-idle
                        wifi-band0-he20-2ss wifi-band0-wid524-bisect wifi-band0-wid2001)
         patch_name=wifi-band0-ht-ampdu; extra_source=net/wireless/sme.c ;;
    r24) build=$root/r24-build
         prerequisites=(wifi-band0-woe-tx wifi-band0-rate-sample wifi-cfg80211-cac-idle
                        wifi-he160-rx-amsdu wired-pie-poll-cpu0)
         patch_name=wired-pie-rx-irq; board_patch=board-pie-rx-irq; extra_source=net/wireless/sme.c ;;
    r26) build=$root/r26-build
         prerequisites=(wifi-band0-woe-tx wifi-band0-rate-sample wifi-cfg80211-cac-idle
                        wifi-band0-he20-2ss wifi-band0-wid524-bisect wifi-band0-wid2001 wifi-band0-ht-ampdu)
         patch_name=wifi-band0-ht-ampdu-isolated; extra_source=net/wireless/sme.c ;;
    r27) build=$root/r27-build
         prerequisites=(wifi-band0-woe-tx wifi-band0-rate-sample wifi-cfg80211-cac-idle
                        wifi-he160-rx-amsdu wired-pie-poll-cpu0)
         patch_name=wired-rx-refill; board_patch=board-pl310; extra_source=net/wireless/sme.c ;;
    r30) build=$root/r30-build
         prerequisites=(wifi-band0-woe-tx wifi-band0-rate-sample wifi-cfg80211-cac-idle
                        wifi-he160-rx-amsdu wired-pie-poll-cpu0 wired-rx-refill
                        wired-ipv4-tx-checksum wired-tx-sg-skb wired-gso-csum-preserve)
         patch_name=board-pl310; board_patch=board-pl310-shared; extra_source=net/wireless/sme.c
         input_reference=$root/r28/openwrt-hsan-tiangong1-initramfs-9
         checked_source=drivers/net/ethernet/hisilicon/hsan-pie.c
         expected_source_hash=088cc4f16fb8aad730e5642fcdec30f1541ae5e7f59a22ea317321b4317f7ef1 ;;
    r31) build=$root/r31-build
         prerequisites=(wifi-band0-woe-tx wifi-band0-rate-sample wifi-cfg80211-cac-idle
                        wifi-he160-rx-amsdu wired-pie-poll-cpu0)
         patch_name=wifi-gemac2-eqm-queues; extra_source=net/wireless/sme.c ;;
    r33) build=$root/r33-build
         prerequisites=(wifi-band0-woe-tx wifi-band0-rate-sample wifi-cfg80211-cac-idle
                        wifi-he160-rx-amsdu wired-pie-poll-cpu0 wifi-gemac2-eqm-queues)
         patch_name=wifi-woe-verify-refill-wait; extra_source=net/wireless/sme.c
         input_reference=$root/r31/openwrt-hsan-tiangong1-initramfs-9
         checked_source=drivers/net/wireless/hisilicon/hsan-wifi/woe-owner.c
         expected_source_hash=e597fc1b2aeffce8a57cd38fc954e6e445ffa6bf07623ec79170ddf24b10642b ;;
    r34) build=$root/r34-build
         prerequisites=(wifi-band0-woe-tx wifi-band0-rate-sample wifi-cfg80211-cac-idle
                        wifi-he160-rx-amsdu wired-pie-poll-cpu0 wifi-gemac2-eqm-queues
                        wifi-woe-verify-refill-wait)
         patch_name=wifi-band0-rx-amsdu; extra_source=net/wireless/sme.c
         input_reference=$root/r33/openwrt-hsan-tiangong1-initramfs-9
         checked_source=drivers/net/wireless/hisilicon/hsan-wifi/boot.c
         expected_source_hash=933f4ba4ee6f6cf59a868433f17e272bbbace49bada855f6b345c8d891b76ac2 ;;
    r35|r36|r37|r38|r39|r40) build=$root/$variant-build
         prerequisites=(wifi-band0-woe-tx wifi-band0-rate-sample wifi-cfg80211-cac-idle
                        wifi-he160-rx-amsdu wired-pie-poll-cpu0 wired-rx-refill
                        wired-ipv4-tx-checksum wired-tx-sg-skb wired-gso-csum-preserve
                        wifi-gemac2-eqm-queues wifi-woe-verify-refill-wait wifi-band0-rx-amsdu)
         patch_name=board-pl310; board_patch=board-pl310-shared; extra_source=net/wireless/sme.c
         input_reference=$root/r30/openwrt-hsan-tiangong1-initramfs-9
         input_overlay=$root/r34/openwrt-hsan-tiangong1-initramfs-9
         overlay_sources='^(drivers/net/wireless/hisilicon/hsan-wifi/(boot|woe-owner)[.]c|include/linux/hsan-woe[.]h)$'
         checked_source=drivers/net/ethernet/hisilicon/hsan-pie.c
         expected_source_hash=eb96a3b420514d6f137ef3d544c79ab2ecf30b1a9c0de98d88165b6cca16eeea
         if [[ $variant == r36 ]]; then
             build=$root/r36-rev2-build
             prerequisites+=(wired-rx-arm-unroll64-experiment-rev2 wired-rx-skb-align-experiment-rev2)
             input_reference=$root/r35/openwrt-hsan-tiangong1-initramfs-9
             input_overlay=
             expected_source_hash=a4fa6336657ba32d368c41f8922a3fb8c1560d1af8842463141a6a6db8f5dd84
         elif [[ $variant == r37 ]]; then
             prerequisites+=(wifi-band0-wid2007-ptk-once-experiment)
             input_reference=$root/r35/openwrt-hsan-tiangong1-initramfs-9
             input_overlay=
             checked_source=drivers/net/wireless/hisilicon/hsan-wifi/boot.c
             expected_source_hash=437699134e8fec7c16b5207d45ac9c72fd8de51ae17e4a8bf9eee406928adae5
         elif [[ $variant == r38 ]]; then
             prerequisites+=(r38-eqm-tail-profile-read-only)
             input_reference=$root/r35/openwrt-hsan-tiangong1-initramfs-9
             input_overlay=
             expected_source_hash=2986adeded8b3811117c394b4f096fcea40477e5312a526920a7d7c4a0a50ce3
         elif [[ $variant == r39 ]]; then
             prerequisites+=(wired-rx-arm-unroll64-experiment-rev2 wired-rx-skb-align-experiment-rev2
                            wired-rx-copy-peel32-experiment)
             input_reference=$root/r36/openwrt-hsan-tiangong1-initramfs-9
             input_overlay=
             expected_source_hash=9ac6e5b37254cabd08cd9f6cb29bd195c4ba708c62df8d16f2fd8906315a944d
         elif [[ $variant == r40 ]]; then
             prerequisites+=(wired-rx-slot0-rotate-experiment)
             input_reference=$root/r35/openwrt-hsan-tiangong1-initramfs-9
             input_overlay=
             expected_source_hash=ed75bd06160aa3ee070aaad9de0beb5b9483a9cea7ad75369b167a751da7c149
         fi ;;
    *) printf 'Unsupported candidate %s\n' "$variant" >&2; exit 2 ;;
esac
source_dir=$build/kernel-source
output=$build/kernel-build
target=$root/$variant/openwrt-hsan-tiangong1-initramfs-9
cross=${CROSS_COMPILE:-$HOME/hg680kd-mainline/source/gcc-14.2.0-nolibc/arm-linux-gnueabi/bin/arm-linux-gnueabi-}
dtb=hisilicon/hsan-tiangong1-hbmb-stage6m.dtb

mkdir -p "$build"
exec 9>"$build/.build.lock"
flock -n 9
(cd "$sealed" && sha256sum -c SHA256SUMS)
if [[ ! -d $source_dir ]]; then
    seed=$(mktemp -d "$build/kernel-source.XXXXXX")
    cp -a --reflink=always "$base/kernel-source/." "$seed/"
    (cd "$seed" && sha256sum -c "$sealed/kernel-inputs.sha256")
    mv -T "$seed" "$source_dir"
fi
if [[ ${1:-} == seed ]]; then
    exit 0
fi

test ! -e "$target"
if [[ -n $input_reference ]]; then
    (cd "$input_reference" && sha256sum -c SHA256SUMS)
fi
if [[ -n $input_overlay ]]; then
    (cd "$input_overlay" && sha256sum -c SHA256SUMS)
fi
patches=()
for name in "${prerequisites[@]}" "$patch_name"; do
    patches+=("$input/$name.patch")
done
if [[ -n $board_patch ]]; then
    patches+=("$input/$board_patch.patch")
fi
if (cd "$source_dir" && sha256sum -c --quiet "$sealed/kernel-inputs.sha256"); then
    if [[ -n $extra_source ]]; then
        printf '%s  %s\n' fa86f28bc9525ea0f4ebcc1e08906d8c8dbfdbc53b1af146292466ea0a5d2fbe "$extra_source" |
            (cd "$source_dir" && sha256sum -c -)
    fi
    sha256sum "${patches[@]}" > "$build/patch.sha256"
    for file in "${patches[@]}"; do
        patch -d "$source_dir" -p1 --batch --fuzz=0 -i "$file"
    done
else
    sha256sum -c "$build/patch.sha256"
    if [[ -z $input_reference ]]; then
        for file in "${patches[@]}"; do
            patch -d "$source_dir" -p1 --batch --fuzz=0 -R --dry-run -i "$file"
        done
    fi
fi
if [[ -n $extra_source ]]; then
    printf '%s  %s\n' f9bf82da87bf097763b25de1935fec42ec1cb2c619f88c5bd3e5ad9c19a4f16e "$extra_source" |
        (cd "$source_dir" && sha256sum -c -)
fi
if [[ -n $input_overlay ]]; then
    (cd "$source_dir" &&
        awk -v pattern="$overlay_sources" -v source="$checked_source" '$2 !~ pattern && $2 != source' "$input_reference/kernel-inputs.sha256" |
            sha256sum -c --quiet - &&
        awk -v pattern="$overlay_sources" '$2 ~ pattern' "$input_overlay/kernel-inputs.sha256" | sha256sum -c - &&
        printf '%s  %s\n' "$expected_source_hash" "$checked_source" | sha256sum -c -)
elif [[ -n $input_reference ]]; then
    # Applied patches can overlap. Verify the composed source and all other reference inputs.
    (cd "$source_dir" &&
        awk -v source="$checked_source" '$2 != source' "$input_reference/kernel-inputs.sha256" | sha256sum -c --quiet - &&
        printf '%s  %s\n' "$expected_source_hash" "$checked_source" | sha256sum -c -)
fi

mkdir -p "$output"
cp "$sealed/kernel.config" "$output/.config"
kernel_make=(make -s -C "$source_dir" O="$output" ARCH=arm CROSS_COMPILE="$cross")
"${kernel_make[@]}" olddefconfig
cmp "$output/.config" "$sealed/kernel.config"
"${kernel_make[@]}" -j"${1:-18}" zImage "$dtb"
if [[ -n $input_reference ]]; then
    cmp "$output/arch/arm/boot/dts/$dtb" "$input_reference/hsan-tiangong1.dtb"
elif [[ -z $board_patch ]]; then
    cmp "$output/arch/arm/boot/dts/$dtb" "$sealed/hsan-tiangong1.dtb"
fi

image_size=$(stat -c %s "$output/arch/arm/boot/Image")
test "$image_size" -lt "$((0x85000000 - 0x80500000))"
zimage=$output/arch/arm/boot/zImage
test "$(stat -c %s "$zimage")" -le "$((0x85800000 - 0x85000000))"
mkdir -p "$(dirname "$target")"
working=$(mktemp -d "$root/$variant/image.XXXXXX")
cp "$sealed/"{uInitrd,hsan-tiangong1.dtb,firmware.sha256,kernel.config,kernel-config.diff,initramfs-cpio.bytes,openwrt.config,openwrt.diffconfig,*.commit} "$working/"
if [[ -n $board_patch ]]; then
    cp "$output/arch/arm/boot/dts/$dtb" "$working/hsan-tiangong1.dtb"
fi
mkimage -A arm -O linux -T kernel -C none -a 0x85000000 -e 0x85000000 \
    -n "Linux 6.18.65 HBMB Stage 8a-5 ${variant^^}" -d "$zimage" "$working/uImage"
test "$(stat -c %s "$working/uImage")" -le "$((0x87000000 - 0x86000000))"
printf '%s\n' "$image_size" > "$working/kernel-image.bytes"
(cd "$source_dir" && awk '{print $2}' "$sealed/kernel-inputs.sha256" | xargs -d '\n' sha256sum) > "$working/kernel-inputs.sha256"
if [[ -n $extra_source ]]; then
    (cd "$source_dir" && sha256sum "$extra_source") >> "$working/kernel-inputs.sha256"
fi
(cd "$working" && sha256sum -- * > manifest.tmp && mv manifest.tmp SHA256SUMS && sha256sum -c SHA256SUMS)
mv -T "$working" "$target"
