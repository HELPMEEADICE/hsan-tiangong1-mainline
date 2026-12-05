#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

# Run from the remote tiangong1-mainline directory with the Stage 8a input bundle.
root=$PWD/build/stage8a_openwrt_ram
bundle=$root/input
tree=${STAGE8A_OPENWRT_TREE:-$root/openwrt}
images=$root/kernel-output
kernel=$root/kernel-build
source_dir=$root/kernel-source
sealed_initrd=$root/uInitrd-hbmb-stage6b-wifi
openwrt_ref=4da53efc2fe744601e6189492dbd06b8930d72b8
arch=arm_cortex-a9_musl_eabi
revision=${STAGE8A_REVISION:-openwrt-hsan-tiangong1-initramfs-5}
[[ "$revision" =~ ^openwrt-hsan-tiangong1-initramfs-[1-9][0-9]*$ ]]
export PATH="$root/host/usr/bin:$PATH"

exec 9>"$root/.openwrt.lock"
flock -n 9
if [[ ! -d "$tree/.git" ]]; then
    git clone --depth 1 --branch v25.12.0 https://github.com/openwrt/openwrt.git "$tree"
fi
cd "$tree"
test "$(git rev-parse HEAD)" = "$openwrt_ref"

prepare() {
    cp -a "$bundle/openwrt/." .
    find target/linux/hsan/base-files/etc/board.d target/linux/hsan/base-files/etc/uci-defaults \
        target/linux/hsan/base-files/etc/init.d -type f -exec chmod 0755 {} +
    local patch
    for patch in "$bundle"/patches/openwrt-*.patch; do
        if ! git apply -R --check "$patch" 2>/dev/null; then
            git apply "$patch"
        fi
    done
    if [[ ! -d feeds/packages || ! -s feeds/packages.index ]]; then
        scripts/feeds update packages
    fi
    scripts/feeds install iperf3 conntrack ethtool
    cp "$bundle/diffconfig" .config
    printf 'CONFIG_DEVEL=y\nCONFIG_EXTERNAL_KERNEL_TREE="%s"\nCONFIG_DOWNLOAD_FOLDER="%s"\n' \
        "$source_dir" "$root/downloads" >> .config
    make defconfig
    for config in TARGET_hsan TARGET_hsan_DEVICE_hsan_tiangong1 TARGET_ROOTFS_INITRAMFS \
        TARGET_ROOTFS_INITRAMFS_SEPARATE PACKAGE_hostapd-utils DRIVER_11AC_SUPPORT DRIVER_11AX_SUPPORT \
        PACKAGE_procd PACKAGE_netifd PACKAGE_uci PACKAGE_dropbear PACKAGE_wpad-openssl \
        PACKAGE_wifi-scripts PACKAGE_iw PACKAGE_firewall4 PACKAGE_nftables-json \
        PACKAGE_kmod-nft-offload PACKAGE_conntrack PACKAGE_iperf3 PACKAGE_ethtool; do
        grep -Fx "CONFIG_$config=y" .config
    done
    grep -Fx "CONFIG_EXTERNAL_KERNEL_TREE=\"$source_dir\"" .config
    grep -Fx 'CONFIG_TARGET_ARCH_PACKAGES="arm_cortex-a9"' .config
    grep -Fx 'CONFIG_SOFT_FLOAT=y' .config
    if grep -E '^CONFIG_(TARGET_ROOTFS_(SQUASHFS|JFFS2|EXT4|TARGZ)|PACKAGE_(fstools|mtd|ubi-utils|kmod-cfg80211|kmod-mac80211))=[ym]' .config; then
        return 1
    fi
}

packages() {
    local openwrt_kernel="build_dir/target-$arch/linux-hsan_/linux-6.18.65"
    test -r "$images/kernel.config"
    cmp "$kernel/.config" "$images/kernel.config"
    grep -Eq '^6\.18\.65(-[[:alnum:]._-]+)?$' "$kernel/include/config/kernel.release"
    mkdir -p "$(dirname "$openwrt_kernel")"
    if [[ ! -e "$openwrt_kernel" ]]; then
        ln -s "$kernel" "$openwrt_kernel"
    fi
    test "$(readlink -f "$openwrt_kernel")" = "$kernel"
    grep '=[ym]$' "$kernel/.config" | sort | md5sum | cut -d ' ' -f 1 > "$kernel/.vermagic"

    make -j"${jobs}" package/compile
    make -j1 package/install
}

image() {
    local filesystem="build_dir/target-$arch/root-hsan"
    local target="$root/$revision"
    test ! -e "$target"
    test -d "$filesystem"
    for command in init procd netifd; do
        test -x "$filesystem/sbin/$command"
    done
    readelf -l "$filesystem/sbin/init" | grep -F '[Requesting program interpreter: /lib/ld-musl-arm.so.1]'
    for command in sbin/mount_root sbin/mtd sbin/sysupgrade usr/sbin/ubiattach; do
        test ! -e "$filesystem/$command"
    done
    if rg -n '\bmount_root\b' "$filesystem/lib/preinit" "$filesystem/etc/init.d"; then
        return 1
    fi

    local working
    working=$(mktemp -d "$root/$revision.XXXXXX")
    cp -a "$filesystem" "$working/rootfs"
    ln -s sbin/init "$working/rootfs/init"
    python3 "$bundle/stage-firmware.py" "$sealed_initrd" "$working/rootfs" > "$working/firmware.sha256"
    (cd "$working/rootfs" && sha256sum -c "$working/firmware.sha256")
    local device_nodes="$PWD/target/linux/generic/image/initramfs-base-files.txt"
    (cd "$kernel" && "$source_dir/usr/gen_initramfs.sh" -o "$working/initramfs.cpio" \
        -u squash -g squash "$working/rootfs" "$device_nodes")
    gzip -n -9 "$working/initramfs.cpio"
    mkimage -A arm -O linux -T ramdisk -C gzip -a 0 -e 0 \
        -n 'OpenWrt HSAN Stage 8a RAM' -d "$working/initramfs.cpio.gz" "$working/uInitrd"
    cp "$images"/* "$working/"
    cp .config "$working/openwrt.config"
    scripts/diffconfig.sh > "$working/openwrt.diffconfig"
    printf '%s\n' "$openwrt_ref" > "$working/openwrt.commit"
    git -C feeds/packages rev-parse HEAD > "$working/packages.commit"
    (cd "$working" && sha256sum uImage hsan-tiangong1.dtb uInitrd firmware.sha256 \
        kernel.config kernel-config.diff kernel-inputs.sha256 openwrt.config openwrt.diffconfig \
        openwrt.commit packages.commit > SHA256SUMS && sha256sum -c SHA256SUMS)
    mv -T "$working" "$target"
}

jobs=${2:-24}
case "${1:-all}" in
    prepare) prepare ;;
    packages) packages ;;
    image) image ;;
    all)
        prepare
        make -j"${jobs}" tools/install
        make -j"${jobs}" toolchain/install
        packages
        image
        ;;
    *) printf 'usage: %s [prepare|packages|image|all] [jobs]\n' "$0" >&2; exit 2 ;;
esac
