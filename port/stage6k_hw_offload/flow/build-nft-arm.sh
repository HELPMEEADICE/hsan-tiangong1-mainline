#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 1 || ! $1 =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]]; then
    printf 'Usage: %s RUN_NAME\n' "$0" >&2
    exit 2
fi

stage=$(cd -- "$(dirname -- "$0")" && pwd)
root=$(cd -- "$stage/../../.." && pwd)
build_root="$root/build/stage6k_hw_offload/nft-userspace"
work="$build_root/$1"
prefix="$work/prefix"
release="$work/release"
cross="$HOME/hg680kd-mainline/source/gcc-14.2.0-nolibc/arm-linux-gnueabi/bin/arm-linux-gnueabi-"
musl="$HOME/hg680kd-mainline/out/musl"

mkdir -p -- "$build_root"
mkdir -- "$work"
mkdir -- "$prefix" "$release"
cd -- "$work"

download() {
    local project=$1 archive=$2 checksum=$3

    if [[ -n ${NFT_SOURCE_CACHE:-} && -f "$NFT_SOURCE_CACHE/$archive" ]]; then
        cp -- "$NFT_SOURCE_CACHE/$archive" "$archive.part"
    else
        curl --fail --location --silent --show-error --retry 2 --connect-timeout 10 \
            --max-time 180 --output "$archive.part" \
            "https://www.netfilter.org/projects/$project/files/$archive"
    fi
    printf '%s  %s\n' "$checksum" "$archive.part" | sha256sum --check
    mv -- "$archive.part" "$archive"
    printf '%s  %s\n' "$checksum" "$archive" >> "$work/SOURCE-SHA256SUMS"
    tar -xf "$archive"
}

download libmnl libmnl-1.0.5.tar.bz2 274b9b919ef3152bfb3da3a13c950dd60d6e2bcd54230ffeca298d03b40d0525
download libnftnl libnftnl-1.3.2.tar.xz c97abc3409f8fa396b4462b2bb7f147a3a47a4ddc97cfa0b2f18890c9cfde8b0
download nftables nftables-1.1.7.tar.xz a6fbf060d8d4fff001517a2b94f356bb4366bfbf0ba366366f9d27cc38caa58f

build_triplet=$(cc -dumpmachine)
export CC="$musl/bin/musl-gcc" AR="${cross}ar" RANLIB="${cross}ranlib" STRIP="${cross}strip"
export CFLAGS='-Os -march=armv7-a -mtune=cortex-a9 -mfloat-abi=soft'
export LDFLAGS=-static
export PKG_CONFIG_PATH= PKG_CONFIG_LIBDIR="$prefix/lib/pkgconfig"

"$CC" --version
sha256sum "$musl/lib/libc.a"

build_package() (
    local package=$1 install_prefix=$2 install_root=$3
    shift 3
    cd -- "$work/$package"
    local log="$work/$package.log"

    printf 'Building %s for arm-linux-gnueabi\n' "$package"
    if ! ./configure --build="$build_triplet" --host=arm-linux-gnueabi \
        --prefix="$install_prefix" --enable-static --disable-shared "$@" > "$log" 2>&1; then
        tail -n 60 "$log"
        return 1
    fi
    if ! make -j"${JOBS:-8}" >> "$log" 2>&1 ||
        ! make install DESTDIR="$install_root" >> "$log" 2>&1; then
        tail -n 80 "$log"
        return 1
    fi
)

build_package libmnl-1.0.5 "$prefix" ''
build_package libnftnl-1.3.2 "$prefix" ''
pkg-config --modversion libmnl libnftnl
pkg-config --static --cflags --libs libmnl libnftnl
build_package nftables-1.1.7 /usr "$work/nft-install" --sysconfdir=/etc \
    --with-mini-gmp --without-cli --without-json \
    --disable-man-doc --disable-pdf-doc --disable-python

install -m 0755 "$work/nft-install/usr/sbin/nft" "$release/nft"
"$STRIP" --strip-unneeded "$release/nft"
file "$release/nft"
"${cross}readelf" -h -l -d -A "$release/nft" | tee "$work/nft-elf.log"
grep -q 'Machine:.*ARM' "$work/nft-elf.log"
grep -q 'Version5 EABI, soft-float ABI' "$work/nft-elf.log"
grep -q 'Tag_CPU_arch: v7' "$work/nft-elf.log"
if grep -Eq 'INTERP|NEEDED' "$work/nft-elf.log"; then
    printf 'The ARM nft executable requires a runtime loader or library.\n' >&2
    exit 1
fi

if command -v qemu-arm-static >/dev/null; then
    qemu-arm-static --version
    if emulator_output=$(qemu-arm-static -cpu cortex-a9 "$release/nft" -V 2>&1); then
        printf '%s\n' "$emulator_output"
    else
        emulator_status=$?
        printf '%s\n' "$emulator_output"
        if [[ "$emulator_output" != *'Unable to initialize Netlink socket: Protocol not supported'* ]]; then
            exit "$emulator_status"
        fi
        printf 'QEMU linux-user reached nft startup but cannot open NETLINK_NETFILTER.\n'
    fi
fi

cp -- "$work/SOURCE-SHA256SUMS" "$release/SOURCE-SHA256SUMS"
cd -- "$release"
sha256sum nft > SHA256SUMS
sha256sum --check SHA256SUMS
printf 'ARTIFACT_DIR=%s\n' "$release"
