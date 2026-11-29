#!/usr/bin/env bash
set -euo pipefail

stage=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$stage/../.." && pwd)
out="$root/build/stage6_wifi"
cross=${CROSS_COMPILE:-arm-linux-gnueabi-}
cc=${BUSYBOX_CC:-${cross}gcc}
qemu=${QEMU_ARM:-qemu-arm}
if [[ -z ${QEMU_ARM:-} ]] && ! command -v "$qemu" >/dev/null; then
    qemu=qemu-arm-static
fi
command -v "$qemu" >/dev/null
jobs=${JOBS:-$(nproc)}
prefix="$out/toolchain"

mkdir -p "$out/downloads" "$out/source" "$out/tools" "$prefix"
cd "$out/downloads"
sha256sum -c "$stage/userspace-sources.sha256"
for archive in iw-6.17.tar.xz hostapd-2.12.tar.gz libnl-3.11.0.tar.gz; do
    tar -xf "$archive" -C "$out/source"
done
patch -d "$out/source/hostapd-2.12" -p1 < "$stage/hostapd-ap-only.patch"
cd "$out/source/libnl-3.11.0"
CC="$cc" CFLAGS='-Os -march=armv7-a -mtune=cortex-a9' \
    ./configure --host=arm-linux-gnueabi --prefix="$prefix" --disable-shared --enable-static
make -j"$jobs"
make install

export PKG_CONFIG_LIBDIR="$prefix/lib/pkgconfig"
cd "$out/source/iw-6.17"
make -j"$jobs" CC="$cc" LDFLAGS=-static
install -m 0755 iw "$out/tools/iw"

cd "$out/source/hostapd-2.12/hostapd"
cat > .config <<EOF
CONFIG_DRIVER_NL80211=y
CONFIG_LIBNL32=y
CONFIG_TLS=internal
CONFIG_INTERNAL_LIBTOMMATH=y
CONFIG_INTERNAL_LIBTOMMATH_FAST=y
CONFIG_NO_RADIUS=y
CONFIG_NO_ACCOUNTING=y
CONFIG_IEEE80211N=y
CONFIG_IEEE80211AC=y
CONFIG_IEEE80211AX=y
CFLAGS += -I$prefix/include/libnl3 -Os -march=armv7-a -mtune=cortex-a9
LDFLAGS += -L$prefix/lib -static
EOF
make -j"$jobs" CC="$cc" hostapd hostapd_cli
install -m 0755 hostapd hostapd_cli "$out/tools/"

for name in iw hostapd hostapd_cli; do
    "$cross"strip "$out/tools/$name"
done
"$qemu" -cpu cortex-a9 "$out/tools/iw" --version
hostapd_version_status=0
hostapd_version=$("$qemu" -cpu cortex-a9 "$out/tools/hostapd" -v 2>&1) || hostapd_version_status=$?
[[ $hostapd_version_status -eq 1 && $hostapd_version == "hostapd v2.12"* ]]
printf '%s\n' "$hostapd_version"
"$qemu" -cpu cortex-a9 "$out/tools/hostapd_cli" -v
