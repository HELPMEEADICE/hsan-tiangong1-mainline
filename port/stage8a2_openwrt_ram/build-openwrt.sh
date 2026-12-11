#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

base=$PWD/build/stage8a_openwrt_ram
root=$PWD/build/stage8a2_openwrt_ram
bundle=$root/input
tree=$root/openwrt
kernel=$root/kernel-build
images=$root/kernel-output
sealed=$base/openwrt-hsan-tiangong1-initramfs-5
target=$root/openwrt-hsan-tiangong1-initramfs-6
arch=arm_cortex-a9_musl_eabi
openwrt_ref=4da53efc2fe744601e6189492dbd06b8930d72b8
luci_ref=27a9c0c94264063894d40420956696d19b175744
export PATH="$base/host/usr/bin:$PATH"

exec 9>"$root/.openwrt.lock"
flock -n 9
if [[ ! -d "$tree" ]]; then
    temp=$(mktemp -d "$root/openwrt.XXXXXX")
    cp -a --reflink=auto "$base/openwrt-soft/." "$temp"
    mv -T "$temp" "$tree"
fi
if [[ ! -d "$root/downloads" ]]; then
    cp -a --reflink=auto "$base/downloads" "$root/downloads"
fi
cd "$tree"
test "$(git rev-parse HEAD)" = "$openwrt_ref"
test "$(git -C feeds/packages rev-parse HEAD)" = "$(cat "$sealed/packages.commit")"

prepare() {
    if [[ ! -d feeds/luci || ! -s feeds/luci.index ]]; then
        scripts/feeds update luci
    fi
    test "$(git -C feeds/luci rev-parse HEAD)" = "$luci_ref"
    scripts/feeds install -p luci luci-light
    cp "$sealed/openwrt.diffconfig" .config
    cat "$bundle/diffconfig" >> .config
    sed -i -E '/^CONFIG_(EXTERNAL_KERNEL_TREE|DOWNLOAD_FOLDER)=/d' .config
    printf 'CONFIG_EXTERNAL_KERNEL_TREE="%s"\nCONFIG_DOWNLOAD_FOLDER="%s"\n' \
        "$root/kernel-source" "$root/downloads" >> .config
    make defconfig
    for config in TARGET_hsan_DEVICE_hsan_tiangong1 TARGET_ROOTFS_INITRAMFS \
        TARGET_ROOTFS_INITRAMFS_SEPARATE SOFT_FLOAT PACKAGE_wpad-openssl \
        PACKAGE_firewall4 PACKAGE_kmod-nft-offload PACKAGE_ip-bridge PACKAGE_luci-light \
        PACKAGE_luci-mod-admin-full PACKAGE_luci-theme-bootstrap PACKAGE_luci-app-firewall \
        PACKAGE_rpcd PACKAGE_uhttpd PACKAGE_uhttpd-mod-ubus; do
        grep -Fx "CONFIG_$config=y" .config
    done
    if grep -E '^CONFIG_(TARGET_ROOTFS_(SQUASHFS|JFFS2|EXT4|TARGZ)|PACKAGE_(fstools|mtd|ubi-utils))=[ym]' .config; then
        return 1
    fi
}

packages() {
    cmp "$kernel/.config" "$images/kernel.config"
    cp -a "$bundle/openwrt/." .
    find target/linux/hsan/base-files/etc/board.d target/linux/hsan/base-files/etc/uci-defaults \
        target/linux/hsan/base-files/etc/init.d -type f -exec chmod 0755 {} +
    local openwrt_kernel="build_dir/target-$arch/linux-hsan_/linux-6.18.65"
    test -L "$openwrt_kernel"
    ln -sfn "$kernel" "$openwrt_kernel"
    grep '=[ym]$' "$kernel/.config" | sort | md5sum | cut -d ' ' -f 1 > "$kernel/.vermagic"
    test "$(readlink -f "$openwrt_kernel")" = "$kernel"
    make package/base-files/clean
    make -j"${1:-24}" package/compile
    make -j1 package/install
}

image() {
    local filesystem="build_dir/target-$arch/root-hsan"
    test ! -e "$target"
    for command in sbin/init sbin/procd sbin/netifd usr/sbin/uhttpd usr/sbin/bridge; do
        test -x "$filesystem/$command"
        readelf -h "$filesystem/$command" | grep -F 'soft-float ABI'
    done
    readelf -l "$filesystem/sbin/init" | grep -F '[Requesting program interpreter: /lib/ld-musl-arm.so.1]'
    test -x "$filesystem/www/cgi-bin/luci"
    for command in sbin/mount_root sbin/mtd sbin/sysupgrade usr/sbin/ubiattach; do
        test ! -e "$filesystem/$command"
    done
    if rg -n '\bmount_root\b' "$filesystem/lib/preinit" "$filesystem/etc/init.d"; then
        return 1
    fi

    local working
    working=$(mktemp -d "$root/initramfs-6.XXXXXX")
    cp -a "$filesystem" "$working/rootfs"
    ln -s sbin/init "$working/rootfs/init"
    python3 "$base/input/stage-firmware.py" "$base/uInitrd-hbmb-stage6b-wifi" \
        "$working/rootfs" > "$working/firmware.sha256"
    cmp "$sealed/firmware.sha256" "$working/firmware.sha256"
    (cd "$working/rootfs" && sha256sum -c "$working/firmware.sha256")
    local device_nodes="$PWD/target/linux/generic/image/initramfs-base-files.txt"
    (cd "$kernel" && "$root/kernel-source/usr/gen_initramfs.sh" -o "$working/initramfs.cpio" \
        -u squash -g squash "$working/rootfs" "$device_nodes")
    stat -c %s "$working/initramfs.cpio" > "$working/initramfs-cpio.bytes"
    gzip -n -9 "$working/initramfs.cpio"
    mkimage -A arm -O linux -T ramdisk -C gzip -a 0 -e 0 \
        -n 'OpenWrt HSAN Stage 8a-2 RAM' -d "$working/initramfs.cpio.gz" "$working/uInitrd"
    cp "$images"/* "$working/"
    cp .config "$working/openwrt.config"
    scripts/diffconfig.sh > "$working/openwrt.diffconfig"
    printf '%s\n' "$openwrt_ref" > "$working/openwrt.commit"
    git -C feeds/packages rev-parse HEAD > "$working/packages.commit"
    git -C feeds/luci rev-parse HEAD > "$working/luci.commit"
    (cd "$working" && sha256sum uImage hsan-tiangong1.dtb uInitrd *.sha256 *.config \
        kernel-config.diff openwrt.diffconfig *.commit *.bytes > SHA256SUMS && sha256sum -c SHA256SUMS)
    mv -T "$working" "$target"
}

case "${1:-}" in
    prepare) prepare ;;
    packages) packages "${2:-24}" ;;
    image) image ;;
    *) printf 'usage: %s {prepare|packages|image} [jobs]\n' "$0" >&2; exit 2 ;;
esac
