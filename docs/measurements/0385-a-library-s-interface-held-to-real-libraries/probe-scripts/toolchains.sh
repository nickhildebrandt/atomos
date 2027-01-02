#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Fetches and verifies LLVM 23.1.8 (official Linux x86_64 archive) and GCC
# 16.2.0, builds GCC (C, C++) into a scratch prefix, and fetches the
# libraries' sources. Runs on a build VM, from a checkout of the tree.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
W=/srv/work/slots/$(id -un)/rkprobe
mkdir -p "$W/dl" "$W/log" "$W/src"
export GNUPGHOME=$W/gnupg
mkdir -p -m 700 "$GNUPGHOME"
cd "$W/dl"
J=$(( $(nproc) - 8 ))

fetch() { # url file
    [ -s "$2" ] || timeout 2400 curl -fsSL --retry 3 -o "$2.part" "$1" && { [ -s "$2" ] || mv "$2.part" "$2"; }
}

llvm() {
    local A=LLVM-23.1.8-Linux-X64.tar.zst
    local want=d14d3b1a4aa77813d489e79ea27c9dd8f9d560f6be416ece307dffaf8e3a4c0b
    fetch "https://github.com/llvm/llvm-project/releases/download/llvmorg-23.1.8/$A" "$A"
    fetch "https://github.com/llvm/llvm-project/releases/download/llvmorg-23.1.8/$A.jsonl" "$A.jsonl"
    echo "== LLVM sha256 (GitHub API asset digest $want)"
    sha256sum "$A" "$A.jsonl"
    echo "$want  $A" | sha256sum -c
    echo "== LLVM attestation bundle"
    mkdir -p "$W/dl/att"
    python3 -I "$here/bundle.py" "$A.jsonl" "$want" "$W/dl/att"
    openssl x509 -inform DER -in att/leaf0.der -noout -subject -issuer -dates -ext subjectAltName
    openssl x509 -inform DER -in att/leaf0.der -noout -text | grep -A1 -E "1.3.6.1.4.1.57264.1.(9|12|14|18|21)" || true
    openssl x509 -inform DER -in att/leaf0.der -pubkey -noout > att/leaf0.pub
    echo "== DSSE signature under the leaf certificate's key"
    openssl dgst -sha256 -verify att/leaf0.pub -signature att/sig0 att/pae0
    if [ ! -x "$W/llvm23/bin/clang" ]; then
        rm -rf "$W/llvm23.part"; mkdir -p "$W/llvm23.part"
        timeout 1800 tar -I 'zstd -d --long=31' -xf "$A" -C "$W/llvm23.part" --strip-components=1
        mv "$W/llvm23.part" "$W/llvm23"
    fi
    "$W/llvm23/bin/clang" --version
    "$W/llvm23/bin/ld.lld" --version
    "$W/llvm23/bin/llvm-ifs" --version | head -3
}

gcc16() {
    local V=16.2.0
    fetch "https://ftpmirror.gnu.org/gcc/gcc-$V/gcc-$V.tar.xz" "gcc-$V.tar.xz"
    fetch "https://ftp.gnu.org/gnu/gcc/gcc-$V/gcc-$V.tar.xz.sig" "gcc-$V.tar.xz.sig"
    fetch "https://ftp.gnu.org/gnu/gnu-keyring.gpg" gnu-keyring.gpg
    echo "== GCC signature"
    sha256sum "gcc-$V.tar.xz" "gcc-$V.tar.xz.sig" gnu-keyring.gpg
    gpgv --keyring "$W/dl/gnu-keyring.gpg" "gcc-$V.tar.xz.sig" "gcc-$V.tar.xz"
    if [ ! -x "$W/gcc16/bin/gcc" ]; then
        rm -rf "$W/gcc-src" "$W/gcc-build"; mkdir -p "$W/gcc-src" "$W/gcc-build"
        tar -xf "gcc-$V.tar.xz" -C "$W/gcc-src" --strip-components=1
        cd "$W/gcc-build"
        echo "== GCC configure"
        "$W/gcc-src/configure" --prefix="$W/gcc16" --enable-languages=c,c++ \
            --disable-bootstrap --disable-multilib --enable-default-pie \
            --build=x86_64-linux-gnu --host=x86_64-linux-gnu --target=x86_64-linux-gnu \
            > "$W/log/gcc-configure.log" 2>&1 || { tail -50 "$W/log/gcc-configure.log"; return 1; }
        echo "== GCC make -j$J"
        timeout 3600 make -j"$J" > "$W/log/gcc-make.log" 2>&1 || { tail -80 "$W/log/gcc-make.log"; return 1; }
        timeout 900 make install > "$W/log/gcc-install.log" 2>&1 || { tail -40 "$W/log/gcc-install.log"; return 1; }
        cd "$W/dl"
    fi
    "$W/gcc16/bin/gcc" -v 2>&1 | tail -3
    "$W/gcc16/bin/gcc" -print-prog-name=ld
    "$W/gcc16/bin/gcc" -print-prog-name=as
}

sources() {
    cd "$W/dl"
    echo "== sources"
    fetch https://github.com/trifectatechfoundation/zlib-rs/archive/refs/tags/v0.6.10.tar.gz zlib-rs-0.6.10.tar.gz
    fetch https://github.com/trifectatechfoundation/zlib-rs/archive/refs/tags/v0.6.9.tar.gz zlib-rs-0.6.9.tar.gz
    fetch https://github.com/pnggroup/libpng/archive/refs/tags/v1.6.59.tar.gz libpng-1.6.59.tar.gz
    fetch https://github.com/pnggroup/libpng/archive/refs/tags/v1.6.58.tar.gz libpng-1.6.58.tar.gz
    for v in 3.5.10 3.5.9; do
        fetch "https://github.com/openssl/openssl/releases/download/openssl-$v/openssl-$v.tar.gz" "openssl-$v.tar.gz"
        fetch "https://github.com/openssl/openssl/releases/download/openssl-$v/openssl-$v.tar.gz.asc" "openssl-$v.tar.gz.asc"
    done
    for v in 2.90.3 2.90.2; do
        fetch "https://download.gnome.org/sources/glib/2.90/glib-$v.tar.xz" "glib-$v.tar.xz"
    done
    sha256sum zlib-rs-0.6.10.tar.gz zlib-rs-0.6.9.tar.gz libpng-1.6.59.tar.gz libpng-1.6.58.tar.gz \
        openssl-3.5.10.tar.gz openssl-3.5.9.tar.gz glib-2.90.3.tar.xz glib-2.90.2.tar.xz
    sha256sum -c <<'EOF'
a8a304c285d037b1cf224cdacb9aff1838a03a8cf8c3915d6c592043c0793a37  zlib-rs-0.6.10.tar.gz
809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03  openssl-3.5.10.tar.gz
603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a  openssl-3.5.9.tar.gz
03210c169b2e5f122fd7e12070c7423f4fbf9139cecdeb9c6a11ef4d46773574  glib-2.90.3.tar.xz
edf473b4f5ee70a31d2410622ee605dc4a2c8c46dbc0ec53c9abbaf3960232fd  glib-2.90.2.tar.xz
EOF
    gpg --batch --quiet --dearmor < "$(git -C "$here" rev-parse --show-toplevel)/crates/atomos-recipe/data/keys/openssl.asc" > openssl-keys.gpg
    sha256sum "$(git -C "$here" rev-parse --show-toplevel)/crates/atomos-recipe/data/keys/openssl.asc"
    for v in 3.5.10 3.5.9; do gpgv --keyring "$W/dl/openssl-keys.gpg" "openssl-$v.tar.gz.asc" "openssl-$v.tar.gz"; done
}

case "${1:-all}" in
    all)
        llvm > "$W/log/llvm.log" 2>&1 & l=$!
        sources > "$W/log/sources.log" 2>&1 & s=$!
        gcc16 > "$W/log/gcc.log" 2>&1 & g=$!
        rc=0
        wait $l || rc=1; echo "### llvm"; cat "$W/log/llvm.log"
        wait $s || rc=1; echo "### sources"; cat "$W/log/sources.log"
        wait $g || rc=1; echo "### gcc"; cat "$W/log/gcc.log"
        df -h "$W"; du -sh "$W"/* 2>/dev/null
        exit $rc ;;
    *) "$1" ;;
esac
