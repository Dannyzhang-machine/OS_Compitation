#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
version=11.0.3
sha=da5fcffc32762820568b828ed430a728864d34d50b6d2f30358597760cbb0523
cache="${XDG_CACHE_HOME:-$HOME/.cache}/maqueos-qemu"
mkdir -p "$cache" "$root/.runtime/qemu11/bin"
archive="$cache/qemu-$version.tar.xz"
if [[ ! -f "$archive" ]]; then
    if [[ -f "/opt/nf-build/qemu-$version.tar.xz" ]]; then
        cp "/opt/nf-build/qemu-$version.tar.xz" "$archive"
    else
        curl -fL "https://download.qemu.org/qemu-$version.tar.xz" -o "$archive"
    fi
fi
echo "$sha  $archive" | sha256sum --check
if [[ ! -d "$cache/qemu-$version" ]]; then tar -xf "$archive" -C "$cache"; fi
python3 "$root/tools/platform/patch_qemu.py" "$cache/qemu-$version"
mkdir -p "$cache/build"
cd "$cache/build"
extra=()
if [[ -f /opt/qemu-nf/lib/x86_64-linux-gnu/libfdt.a ]]; then
    extra+=(--extra-cflags=-I/opt/qemu-nf/include --extra-ldflags=-L/opt/qemu-nf/lib/x86_64-linux-gnu)
fi
"$cache/qemu-$version/configure" --target-list=loongarch64-softmmu --enable-plugins \
    --disable-docs --disable-werror --disable-tools --disable-guest-agent --disable-slirp \
    --enable-vnc --disable-gtk --disable-sdl "${extra[@]}"
ninja -j "${JOBS:-8}" qemu-system-loongarch64
cp qemu-system-loongarch64 "$root/.runtime/qemu11/bin/"
cp "$cache/qemu-$version/include/plugins/qemu-plugin.h" "$root/tools/tcg/include/"
make -C "$root/tools/tcg"
"$root/.runtime/qemu11/bin/qemu-system-loongarch64" --version
