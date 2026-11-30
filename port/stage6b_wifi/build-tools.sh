#!/usr/bin/env bash
set -euo pipefail

stage=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$stage/../.." && pwd)
out="$root/build/stage6b_wifi"
cross=${CROSS_COMPILE:-arm-linux-gnueabi-}
cc=${BUSYBOX_CC:-${cross}gcc}
qemu=${QEMU_ARM:-qemu-arm}
if [[ -z ${QEMU_ARM:-} ]] && ! command -v "$qemu" >/dev/null; then
    qemu=qemu-arm-static
fi
command -v "$qemu" >/dev/null
jobs=${JOBS:-$(nproc)}
prefix="$out/toolchain"

regdb="$out/regdb"
mkdir -p "$out/source" "$out/tools" "$prefix" "$regdb"
if ! (cd "$regdb" && sha256sum --status -c "$stage/regdb.sha256"); then
    release=wireless-regdb-2026.09.03
    curl -fsSL "https://cdn.kernel.org/pub/software/network/wireless-regdb/$release.tar.xz" \
        -o "$regdb/upstream.tar.xz"
    echo 'b22e0901227b820cd1c280abe681a15b773a5103a5e10dc442e94ebb34cbf58d  upstream.tar.xz' |
        (cd "$regdb" && sha256sum -c -)
    tar -xf "$regdb/upstream.tar.xz" -C "$regdb" --strip-components=1 \
        "$release/regulatory.db" "$release/regulatory.db.p7s"
fi
(cd "$regdb" && sha256sum -c "$stage/regdb.sha256")
cd "$root/build/stage6_wifi/downloads"
sha256sum -c "$stage/userspace-sources.sha256"
hostapd_src=$(mktemp -d "$out/source/hostapd.XXXXXXXX")
archives=$PWD
tar -xf hostapd-2.12.tar.gz -C "$hostapd_src"
for archive in iw-6.17.tar.xz libnl-3.11.0.tar.gz; do
    tar -xf "$archive" -C "$out/source"
done
cd "$out/source/libnl-3.11.0"
CC="$cc" CFLAGS='-Os -march=armv7-a -mtune=cortex-a9' \
    ./configure --host=arm-linux-gnueabi --prefix="$prefix" --disable-shared --enable-static
make -j"$jobs"
make install

export PKG_CONFIG_LIBDIR="$prefix/lib/pkgconfig"
cd "$out/source/iw-6.17"
make -j"$jobs" CC="$cc" LDFLAGS=-static
install -m 0755 iw "$out/tools/iw"

cd "$hostapd_src/hostapd-2.12/hostapd"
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
capa=hostapd-2.12/src/drivers/driver_nl80211_capa.c
tar -xOf "$archives/hostapd-2.12.tar.gz" "$capa" | cmp - "$hostapd_src/$capa"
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
