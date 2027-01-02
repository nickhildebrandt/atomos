#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Builds each library in four variants with each compiler into
# $W/out/<library>/<compiler>-<variant>/ (a DESTDIR tree under /usr):
#   o2     the line's profile (CFLAGS below; Rust: opt-level 3)
#   o1     the same with -O1 (Rust: opt-level 2)
#   patch  o2 with one harmless statement added to one exported function's body
#   prev   o2 of the previous point release
# Every build of one library runs in one fixed directory, so that paths in the
# objects are the same. Debug information is separated (objcopy
# --only-keep-debug into $W/debug, --strip-debug in place), as the line does.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
W=/srv/work/slots/$(id -un)/rkprobe
LLVM=$W/llvm23
GCC=$W/gcc16
mkdir -p "$W/out" "$W/log" "$W/b" "$W/debug"
J=${J:-20}
PROFILE_C="-march=x86-64-v3 -O2 -g -D_FORTIFY_SOURCE=3 -D_GLIBCXX_ASSERTIONS -fstack-protector-strong -fstack-clash-protection -fcf-protection=full -ftrivial-auto-var-init=zero -fstrict-flex-arrays=3 -ffunction-sections -fdata-sections"
PROFILE_L="-Wl,-z,relro,-z,now,-z,noexecstack -Wl,--as-needed -Wl,--gc-sections"
export SOURCE_DATE_EPOCH=1797362165

compiler() { # gcc|clang
    case "$1" in
        gcc) CC=$GCC/bin/gcc; CXX=$GCC/bin/g++; LDX="" ;;
        clang) CC=$LLVM/bin/clang; CXX=$LLVM/bin/clang++; LDX="-fuse-ld=lld" ;;
    esac
    export CC CXX
}
flags() { # variant
    CF=$PROFILE_C
    [ "$1" = o1 ] && CF=${CF/-O2/-O1}
    LF="$LDX $PROFILE_L"
}
unpack() { # archive directory
    rm -rf "$2"; mkdir -p "$2"
    tar -xf "$W/dl/$1" -C "$2" --strip-components=1
}
separate() { # tree name
    find "$1" -type f | while read -r f; do
        if [ "$(head -c4 "$f" | od -An -c | tr -d ' ')" = '177ELF' ]; then
            mkdir -p "$W/debug/$2/$(dirname "${f#$1/}")"
            objcopy --only-keep-debug "$f" "$W/debug/$2/${f#$1/}.debug"
            objcopy --strip-debug "$f"
        fi
    done
}

zlib-rs() { # cc variant
    local V=0.6.10 cc=$1 v=$2; [ "$v" = prev ] && V=0.6.9
    local S=$W/b/zlib-rs/src O=$W/out/zlib-rs/$cc-$v
    compiler "$cc"; flags "$v"
    unpack "zlib-rs-$V.tar.gz" "$S"
    patched "$v" python3 -I "$here/patch.py" "$S/libz-rs-sys/src/lib.rs" \
        "    adler32_z(adler, buf, len as size_t)" "    core::hint::black_box(0x5eed_u32);" || return 1
    cd "$S/libz-rs-sys-cdylib"
    local opt=3; [ "$v" = o1 ] && opt=2
    rustc -V; cargo -V
    CARGO_TARGET_DIR=$S/libz-rs-sys-cdylib/target \
    CARGO_PROFILE_RELEASE_OPT_LEVEL=$opt CARGO_PROFILE_RELEASE_LTO=fat \
    CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1 CARGO_PROFILE_RELEASE_PANIC=abort \
    CARGO_PROFILE_RELEASE_STRIP=symbols CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true \
    RUSTFLAGS="-C target-cpu=x86-64-v3" \
        timeout 1800 cargo rustc --release --lib --crate-type staticlib --locked --features gz || return 1
    # shellcheck disable=SC2086
    set -x
    $CC -shared -Wl,--whole-archive target/release/libz_rs.a -Wl,--no-whole-archive \
        -Wl,--version-script="$S/libz-rs-sys-cdylib/include/zlib.map" -Wl,--undefined-version \
        -Wl,-soname,libz.so.1 $LF -lc -o target/release/libz.so.1 || { set +x; return 1; }
    set +x
    rm -rf "$O"; mkdir -p "$O/usr/lib" "$O/usr/include"
    install -m 0644 target/release/libz.so.1 "$O/usr/lib/libz.so.1"
    install -m 0644 include/zlib.h include/zconf.h "$O/usr/include/"
    ln -s libz.so.1 "$O/usr/lib/libz.so"
}

libpng() { # cc variant
    local V=1.6.59 cc=$1 v=$2; [ "$v" = prev ] && V=1.6.58
    local S=$W/b/libpng/src B=$W/b/libpng/build O=$W/out/libpng/$cc-$v
    local Z=$W/out/zlib-rs/$cc-o2/usr
    compiler "$cc"; flags "$v"
    unpack "libpng-$V.tar.gz" "$S"; rm -rf "$B"
    patched "$v" python3 -I "$here/patch.py" "$S/png.c" \
        '   png_debug(1, "in png_create_info_struct");' '   { volatile int atomos_probe = 1; (void)atomos_probe; }' || return 1
    local L="$LF -Wl,-rpath-link,$Z/lib"
    set -x
    timeout 600 cmake -S "$S" -B "$B" -G Ninja -DCMAKE_BUILD_TYPE=None \
        -DCMAKE_C_COMPILER="$CC" -DCMAKE_C_FLAGS="$CF" \
        -DCMAKE_EXE_LINKER_FLAGS="$L" -DCMAKE_SHARED_LINKER_FLAGS="$L" -DCMAKE_MODULE_LINKER_FLAGS="$L" \
        -DCMAKE_INSTALL_PREFIX=/usr -DCMAKE_INSTALL_LIBDIR=lib \
        -DPNG_STATIC=OFF -DPNG_TESTS=OFF \
        -DZLIB_INCLUDE_DIR="$Z/include" -DZLIB_LIBRARY="$Z/lib/libz.so" || { set +x; return 1; }
    set +x
    grep -E "HAVE_LD_VERSION_SCRIPT|PNG_LINK|SYMBOL_PREFIX" "$B/CMakeCache.txt" || true
    timeout 1200 ninja -C "$B" -j"$J" || return 1
    rm -rf "$O"; DESTDIR=$O timeout 600 ninja -C "$B" install > /dev/null || return 1
}

openssl() { # cc variant
    local V=3.5.10 cc=$1 v=$2; [ "$v" = prev ] && V=3.5.9
    local S=$W/b/openssl/src O=$W/out/openssl/$cc-$v
    compiler "$cc"; flags "$v"
    unpack "openssl-$V.tar.gz" "$S"
    patched "$v" python3 -I "$here/patch.py" "$S/crypto/mem.c" \
        "    INCREMENT(malloc_count);" "    { volatile int atomos_probe = 1; (void)atomos_probe; }" || return 1
    cd "$S"
    set -x
    CFLAGS=$CF CXXFLAGS=$CF LDFLAGS=$LF timeout 600 ./Configure linux-x86_64 --prefix=/usr --libdir=/usr/lib \
        --openssldir=/etc/ssl enable-ktls enable-ec_nistp_64_gcc_128 enable-tls1 enable-tls1_1 \
        enable-legacy enable-md4 enable-des enable-rc4 enable-deprecated no-aria no-bf no-camellia \
        no-cast no-comp no-docs no-ec2m no-engine no-gost no-idea no-mdc2 no-psk no-quic no-rc2 \
        no-rc5 no-seed no-sm2 no-sm3 no-sm4 no-srp no-weak-ssl-ciphers no-whirlpool no-ssl3 \
        no-ssl3-method no-dtls1 no-dtls1-method || { set +x; return 1; }
    set +x
    timeout 2400 make -j"$J" > "$W/log/openssl-make-$cc-$v.log" 2>&1 || { tail -40 "$W/log/openssl-make-$cc-$v.log"; return 1; }
    rm -rf "$O"; timeout 600 make DESTDIR="$O" install_sw install_ssldirs > /dev/null || return 1
}

glib() { # cc variant
    local V=2.90.3 cc=$1 v=$2; [ "$v" = prev ] && V=2.90.2
    local S=$W/b/glib/src B=$W/b/glib/build O=$W/out/glib/$cc-$v
    compiler "$cc"; flags "$v"
    unpack "glib-$V.tar.xz" "$S"; rm -rf "$B"
    patched "$v" python3 -I "$here/patch.py" "$S/glib/ghash.c" \
        "  return g_hash_table_insert_internal (hash_table, key, value, FALSE);" \
        "  { volatile int atomos_probe = 1; (void) atomos_probe; }" || return 1
    set -x
    CFLAGS=$CF CXXFLAGS=$CF LDFLAGS=$LF timeout 600 meson setup "$B" "$S" --prefix=/usr --libdir=lib \
        --buildtype=plain --wrap-mode=nodownload -Dtests=false -Dinstalled_tests=false \
        -Dintrospection=disabled -Dlibmount=disabled -Dselinux=disabled -Dman-pages=disabled \
        -Ddocumentation=false -Dsysprof=disabled -Dnls=disabled -Dlibelf=disabled || { set +x; return 1; }
    set +x
    timeout 1800 ninja -C "$B" -j"$J" > "$W/log/glib-ninja-$cc-$v.log" 2>&1 || { tail -40 "$W/log/glib-ninja-$cc-$v.log"; return 1; }
    rm -rf "$O"; DESTDIR=$O timeout 600 meson install -C "$B" --no-rebuild > /dev/null || return 1
}

patched() { # variant command...: runs the command for the patch variant
    [ "$1" = patch ] || return 0
    shift; "$@"
}

one() { # library cc variant
    local log=$W/log/build-$1-$2-$3.log t0=$SECONDS
    if ( "$1" "$2" "$3" ) > "$log" 2>&1; then
        separate "$W/out/$1/$2-$3" "$1/$2-$3"
        echo "built $1 $2-$3 in $((SECONDS - t0)) s"
    else
        echo "FAILED $1 $2-$3 after $((SECONDS - t0)) s; its log's end:"; tail -60 "$log"
        return 1
    fi
}
series() { # library [variants]
    local lib=$1 rc=0; shift
    for v in "${@:-o2 o1 patch prev}"; do
        for cc in gcc clang; do one "$lib" "$cc" "$v" || rc=1; done
    done
    return $rc
}

if [ $# -gt 0 ]; then "$@"; exit $?; fi
"$GCC/bin/gcc" --version | head -1; "$LLVM/bin/clang" --version | head -1
( series zlib-rs o2 o1 patch prev && series libpng o2 o1 patch prev ) > "$W/log/series-zlib-png.log" 2>&1 & a=$!
series openssl o2 o1 patch prev > "$W/log/series-openssl.log" 2>&1 & b=$!
series glib o2 o1 patch prev > "$W/log/series-glib.log" 2>&1 & c=$!
rc=0
wait $a || rc=1; wait $b || rc=1; wait $c || rc=1
cat "$W/log/series-zlib-png.log" "$W/log/series-openssl.log" "$W/log/series-glib.log"
du -sh "$W"/out/* 2>/dev/null
exit $rc
