#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

# Use the matching OpenWrt release's ARMv7 Cortex-A9 soft-float toolchain.
root=$PWD/build/stage8a_openwrt_ram
tree=${STAGE8A_OPENWRT_TREE:-$root/openwrt-soft}
release=openwrt-sdk-25.12.0-bcm53xx-generic_gcc-14.3.0_musl_eabi.Linux-x86_64
archive=$root/sdk/$release.tar.zst
digest=61c5e05b02dc3ad8c9feca853f5ddf1919da09758ac88d1d199cbae27c2fe028
test ! -e "$tree"
mkdir -p "$root/sdk"
if [[ ! -f "$archive" ]]; then
    curl --fail --location --retry 2 \
        "https://downloads.openwrt.org/releases/25.12.0/targets/bcm53xx/generic/$release.tar.zst" \
        -o "$archive.part"
    printf '%s  %s\n' "$digest" "$archive.part" | sha256sum -c
    mv "$archive.part" "$archive"
fi
printf '%s  %s\n' "$digest" "$archive" | sha256sum -c
if [[ ! -d "$root/sdk/$release" ]]; then
    unpacked=$(mktemp -d "$root/sdk/unpack.XXXXXX")
    tar --zstd -xf "$archive" -C "$unpacked"
    mv -T "$unpacked/$release" "$root/sdk/$release"
    rmdir "$unpacked"
fi
sdk=$root/sdk/$release/staging_dir
toolchain=toolchain-arm_cortex-a9_gcc-14.3.0_musl_eabi
test -e "$sdk/$toolchain/lib/ld-musl-arm.so.1"
git clone --depth 1 --branch v25.12.0 https://github.com/openwrt/openwrt.git "$tree"
mkdir -p "$tree/staging_dir"
cp -a --reflink=auto "$sdk/host" "$sdk/$toolchain" "$tree/staging_dir/"
