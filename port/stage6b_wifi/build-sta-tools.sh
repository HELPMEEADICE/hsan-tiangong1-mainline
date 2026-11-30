#!/usr/bin/env bash
set -euo pipefail

stage=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$stage/../.." && pwd)
out="$root/build/stage6b_wifi"
prefix="$out/toolchain"
cross=${CROSS_COMPILE:-arm-linux-gnueabi-}
cc=${BUSYBOX_CC:-${cross}gcc}
qemu=${QEMU_ARM:-qemu-arm}
if [[ -z ${QEMU_ARM:-} ]] && ! command -v "$qemu" >/dev/null; then
    qemu=qemu-arm-static
fi
command -v "$qemu" >/dev/null
version=2.12
archive=${1:-"$out/source/tg1-wpa_supplicant-$version.tar.gz"}
digest=08e23937e16d0155e55cab2b51f51fbe10d80a1aa91c4e15442645059b737ef6
test -s "$prefix/lib/libnl-3.a"
mkdir -p "$out/source" "$out/tools"
if [[ ! -s "$archive" ]]; then
    curl -fsSL --max-time 60 "https://w1.fi/releases/wpa_supplicant-$version.tar.gz" -o "$archive"
fi
printf '%s  %s\n' "$digest" "$archive" | sha256sum -c -
src=$(mktemp -d "$out/source/wpa.XXXXXXXX")
tar -xf "$archive" -C "$src"
cd "$src/wpa_supplicant-$version/wpa_supplicant"

cat > .config <<EOF
CONFIG_DRIVER_NL80211=y
CONFIG_LIBNL32=y
CONFIG_TLS=internal
CONFIG_INTERNAL_LIBTOMMATH=y
CONFIG_INTERNAL_LIBTOMMATH_FAST=y
CONFIG_BACKEND=file
CONFIG_CTRL_IFACE=y
CONFIG_NO_CONFIG_WRITE=y
CFLAGS += -I$prefix/include/libnl3 -Os -march=armv7-a -mtune=cortex-a9
LDFLAGS += -L$prefix/lib -static
EOF
export PKG_CONFIG_LIBDIR="$prefix/lib/pkgconfig"
make -j"${JOBS:-$(nproc)}" CC="$cc" wpa_supplicant wpa_cli
"${cross}strip" wpa_supplicant wpa_cli
install -m 0755 wpa_supplicant wpa_cli "$out/tools/"
"$qemu" "$out/tools/wpa_supplicant" -v
