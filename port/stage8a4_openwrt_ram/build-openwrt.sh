#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

version=${1:-8}
case "$version" in
    8|9) ;;
    *) printf 'Unsupported Stage 8a-4 image version: %s\n' "$version" >&2; exit 2 ;;
esac

firmware_base=$PWD/build/stage8a_openwrt_ram
base=$PWD/build/stage8a2_openwrt_ram
root=$PWD/build/stage8a4_openwrt_ram
bundle=$root/input
sealed=$base/openwrt-hsan-tiangong1-initramfs-6
tree=$base/openwrt
filesystem=$tree/build_dir/target-arm_cortex-a9_musl_eabi/root-hsan
kernel=$root/kernel-build
images=$root/kernel-output
release_name=openwrt-hsan-tiangong1-initramfs-$version
target=$root/$release_name
overlay=$bundle/openwrt/target/linux/hsan/base-files

exec 9>"$root/.openwrt.lock"
flock -n 9
test ! -e "$target"
(cd "$sealed" && sha256sum -c SHA256SUMS)
cmp "$kernel/.config" "$images/kernel.config"
cmp "$sealed/openwrt.config" "$tree/.config"
test "$(git -C "$tree" rev-parse HEAD)" = "$(cat "$sealed/openwrt.commit")"
test "$(git -C "$tree/feeds/packages" rev-parse HEAD)" = "$(cat "$sealed/packages.commit")"
test "$(git -C "$tree/feeds/luci" rev-parse HEAD)" = "$(cat "$sealed/luci.commit")"

working=$(mktemp -d "$root/initramfs-$version.XXXXXX")
trap 'rm -rf -- "$working"' EXIT
rootfs=$working/rootfs
artifact=$working/image
mkdir "$artifact"
cp -a --reflink=auto "$filesystem" "$rootfs"
cp -a "$overlay/." "$rootfs/"
(cd "$rootfs" && sha256sum -c - <<'EOF'
5934c91f0920f7b16ff390f112d9c55011f2a202d0c413fc759fbc0a4322e5db  usr/share/hostap/hostapd.uc
EOF
)
patch --directory="$rootfs" -p1 --batch --fuzz=0 \
    --input="$bundle/openwrt-patches/hostapd-second-fixed-bssid.patch"
if [[ $version == 9 ]]; then
    (cd "$rootfs" && sha256sum -c - <<'EOF'
739f23db05e3d6d9e01b8897fe7779d5c72a13a1d949ae7e40295963319f59a7  lib/netifd/wireless/mac80211.sh
EOF
    )
    patch --directory="$rootfs" -p1 --batch --fuzz=0 \
        --input="$bundle/openwrt-patches/hsan-default-phy-controls.patch"
    patch --directory="$rootfs" -p1 --batch --fuzz=0 \
        --input="$bundle/openwrt-patches/hostapd-restart-hsan-aps.patch"
    printf '%s\n' "$release_name" > "$rootfs/etc/hsan-stage8a4-release"
fi
find "$rootfs/etc/board.d" "$rootfs/etc/init.d" "$rootfs/etc/uci-defaults" \
    -type f -exec chmod 0755 {} +
ln -s sbin/init "$rootfs/init"

grep -Fx "$release_name" "$rootfs/etc/hsan-stage8a4-release"
test -x "$rootfs/www/cgi-bin/luci"
for command in sbin/init sbin/procd sbin/netifd usr/sbin/uhttpd usr/sbin/bridge usr/sbin/wpad; do
    test -x "$rootfs/$command"
    readelf -h "$rootfs/$command" | grep -F 'soft-float ABI'
done
readelf -l "$rootfs/sbin/init" | grep -F '[Requesting program interpreter: /lib/ld-musl-arm.so.1]'
for command in sbin/mount_root sbin/mtd sbin/sysupgrade usr/sbin/ubiattach; do
    test ! -e "$rootfs/$command"
done
if rg -n '\bmount_root\b' "$rootfs/lib/preinit" "$rootfs/etc/init.d"; then
    exit 1
fi

# The sealed RAM root only carries kernel built-in metadata.
test -z "$(find "$rootfs/lib/modules" -type f -name '*.ko*' -print -quit)"
release=$(cat "$kernel/include/config/kernel.release")
test -d "$rootfs/lib/modules/$release"
install -m 0644 "$kernel/modules.builtin" "$kernel/modules.builtin.modinfo" \
    "$rootfs/lib/modules/$release/"

python3 "$firmware_base/input/stage-firmware.py" "$firmware_base/uInitrd-hbmb-stage6b-wifi" \
    "$rootfs" > "$artifact/firmware.sha256"
cmp "$sealed/firmware.sha256" "$artifact/firmware.sha256"
(cd "$rootfs" && sha256sum -c "$artifact/firmware.sha256")

device_nodes=$tree/target/linux/generic/image/initramfs-base-files.txt
(cd "$kernel" && "$root/kernel-source/usr/gen_initramfs.sh" -o "$working/initramfs.cpio" \
    -u squash -g squash "$rootfs" "$device_nodes")
stat -c %s "$working/initramfs.cpio" > "$artifact/initramfs-cpio.bytes"
gzip -n -9 "$working/initramfs.cpio"
mkimage -A arm -O linux -T ramdisk -C gzip -a 0 -e 0 \
    -n 'OpenWrt HSAN Stage 8a-4 RAM' -d "$working/initramfs.cpio.gz" "$artifact/uInitrd"
test "$(stat -c %s "$artifact/uInitrd")" -le "$((0x8c600000 - 0x87000000))"
cp "$images"/* "$artifact/"
cp "$sealed"/openwrt.config "$sealed"/openwrt.diffconfig "$sealed"/*.commit "$artifact/"
(
    cd "$artifact"
    sha256sum uImage hsan-tiangong1.dtb uInitrd *.sha256 *.config \
        kernel-config.diff openwrt.diffconfig *.commit *.bytes > SHA256SUMS
    sha256sum -c SHA256SUMS
)
mv -T "$artifact" "$target"
