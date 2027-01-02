#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Links one program per library build with each linker (clang 23 + lld,
# GCC 16 + BFD ld 2.44), PIE and non-PIE, from one fixed path, lays the
# probe's directories out for two views of each build (outputs, linked) and
# runs the interface probe on each; then the llvm-ifs stubs.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
block=$(git -C "$here" rev-parse --show-toplevel)
W=/srv/work/slots/$(id -un)/rkprobe
LLVM=$W/llvm23
GCC=$W/gcc16
PROFILE_C="-march=x86-64-v3 -O2 -g -D_FORTIFY_SOURCE=3 -D_GLIBCXX_ASSERTIONS -fstack-protector-strong -fstack-clash-protection -fcf-protection=full -ftrivial-auto-var-init=zero -fstrict-flex-arrays=3 -ffunction-sections -fdata-sections"
PROFILE_L="-Wl,-z,relro,-z,now,-z,noexecstack -Wl,--as-needed -Wl,--gc-sections"
LIBRARIES=${LIBRARIES:-zlib-rs libpng openssl glib}
ZLIB_FOR_PNG=$W/out/zlib-rs/gcc-o2
FIX=$W/fix

# link <library> <tree> <gcc|clang> <pie|nopie> <out>: the program, from the
# tree copied to one fixed path; prints its run against that tree.
link() {
    local lib=$1 tree=$2 linker=$3 pie=$4 out=$5
    rm -rf "$FIX"; mkdir -p "$FIX"; cp -a "$tree" "$FIX/tree"
    local T=$FIX/tree/usr
    local cc ldx="" pflags libs inc="-I$T/include" more=""
    case $linker in gcc) cc=$GCC/bin/gcc ;; clang) cc=$LLVM/bin/clang; ldx="-fuse-ld=lld" ;; esac
    case $pie in pie) pflags="-fPIE -pie" ;; nopie) pflags="-fno-PIE -no-pie" ;; esac
    case $lib in
        zlib-rs) libs="-lz" ;;
        libpng) libs="-lpng16"; cp -a "$ZLIB_FOR_PNG" "$FIX/zlib"; more="-Wl,-rpath-link,$FIX/zlib/usr/lib" ;;
        openssl) libs="-lssl -lcrypto" ;;
        glib) libs="-lglib-2.0"; inc="$inc -I$T/include/glib-2.0 -I$T/lib/glib-2.0/include" ;;
    esac
    cp "$here/programs/${PROGRAM:-$lib}.c" "$FIX/program.c"
    cd "$FIX" || return 1
    # shellcheck disable=SC2086
    $cc $PROFILE_C $pflags $inc program.c -o program $ldx $PROFILE_L -L"$T/lib" \
        -Wl,-rpath-link,"$T/lib" $more $libs || { echo "LINK FAILED: $lib $tree $linker $pie"; return 1; }
    printf '  ran %s %s %s: ' "${tree#$W/out/}" "$linker" "$pie"
    LD_LIBRARY_PATH=$T/lib:$FIX/zlib/usr/lib timeout 20 ./program || echo "(exit $?)"
    mkdir -p "$(dirname "$out")"; cp program "$out"
    cd "$W" || return 1
}

pairs() { # library: lines "pair a b"
    for cc in gcc clang; do
        echo "$cc-opt $cc-o2 $cc-o1"
        echo "$cc-patch $cc-o2 $cc-patch"
        echo "$cc-release $cc-prev $cc-o2"
    done
    echo "gcc-vs-clang gcc-o2 clang-o2"
}

programs() {
    for lib in $LIBRARIES; do
        echo "== programs of $lib"
        for tree in "$W/out/$lib"/*; do
            [ -d "$tree" ] || continue
            for linker in gcc clang; do
                for pie in pie nopie; do
                    link "$lib" "$tree" "$linker" "$pie" "$W/programs/$lib/$(basename "$tree").$linker.$pie" || true
                done
            done
        done
    done
}

layout() {
    rm -rf "$W/views" "$W/probe-outputs" "$W/probe-linked"
    for view in outputs linked; do
        for lib in $LIBRARIES; do
            for tree in "$W/out/$lib"/*; do
                python3 -I "$here/view.py" "$tree" "$W/views/$view/$lib/$(basename "$tree")" "$view" "$lib"
            done
            pairs | while read -r pair a b; do
                [ -d "$W/views/$view/$lib/$a" ] && [ -d "$W/views/$view/$lib/$b" ] || { echo "no $lib $a or $b"; continue; }
                for linker in gcc clang; do
                    for pie in pie nopie; do
                        local C=$W/probe-$view/$lib.$pair.$linker.$pie
                        [ -f "$W/programs/$lib/$a.$linker.$pie" ] && [ -f "$W/programs/$lib/$b.$linker.$pie" ] || continue
                        mkdir -p "$C"
                        cp -al "$W/views/$view/$lib/$a" "$C/a"
                        cp -al "$W/views/$view/$lib/$b" "$C/b"
                        cp "$W/programs/$lib/$a.$linker.$pie" "$C/a.program"
                        cp "$W/programs/$lib/$b.$linker.$pie" "$C/b.program"
                    done
                done
                echo "-- $view $lib $pair ($a vs $b): files that differ, shared libraries aside"
                diff -rq --no-dereference "$W/views/$view/$lib/$a" "$W/views/$view/$lib/$b" \
                    | grep -vE '\.so(\.[0-9]+)*( |$)|ossl-modules/legacy\.so' | sed "s|$W/views/$view/$lib/||g" | head -40
            done
        done
    done
}

probe() { # view
    echo "== interface probe, view $1"
    cd "$block" || return 1
    ATOMOS_INTERFACE_PROBE=$W/probe-$1 timeout 3000 cargo test --locked -p atomos-recipe \
        --test interface_probe -- --ignored --nocapture > "$W/log/harness-$1.log" 2>&1
    echo "harness exit $? (view $1)"
    grep -E "^test |test result|panicked|one interface digest" "$W/log/harness-$1.log" | head -20
    python3 -I "$here/summarise.py" "$W/log/harness-$1.log" > "$W/log/summary-$1.md"
    cat "$W/log/summary-$1.md"
    cd "$W" || return 1
}

# Where programs differ while interfaces differ: what of the programs differs.
explain() {
    echo "== program differences (view linked; one case per library pair and linker)"
    for C in "$W/probe-linked"/*; do
        cmp -s "$C/a.program" "$C/b.program" && continue
        echo "-- $(basename "$C"): $(cmp -l "$C/a.program" "$C/b.program" 2>/dev/null | wc -l) bytes differ"
        for s in a b; do
            readelf -W --dyn-syms -r -V -d -S "$C/$s.program" | sed -E 's/^ +[0-9]+: /   N: /' > "$W/log/re.$s"
        done
        diff "$W/log/re.a" "$W/log/re.b" | head -30
    done
}

ifs() {
    echo "== llvm-ifs"
    "$LLVM/bin/llvm-ifs" --version | head -2
    rm -rf "$W/ifs" "$W/probe-ifs"
    for lib in zlib-rs libpng openssl glib; do
        local real=$W/views/linked/$lib/clang-o2 stub=$W/ifs/$lib/stub
        [ -d "$real" ] || continue
        mkdir -p "$W/ifs/$lib"; cp -a "$real" "$stub"
        find "$stub" -type f -name '*.so*' | while read -r so; do
            [ "$(head -c4 "$so" | od -An -c | tr -d ' ')" = '177ELF' ] || continue
            case $so in */ossl-modules/*) continue ;; esac
            local name=${so#$stub/}
            "$LLVM/bin/llvm-ifs" --input-format=ELF --output-ifs="$W/ifs/$lib/$(basename "$so").ifs" "$real/$name"
            "$LLVM/bin/llvm-ifs" --input-format=ELF --output-elf="$so" "$real/$name" || echo "llvm-ifs failed on $name"
            echo "-- $lib $name: the .ifs text's head and its versioned names"
            head -12 "$W/ifs/$lib/$(basename "$so").ifs"
            echo "   symbols in .ifs: $(grep -c 'Name:' "$W/ifs/$lib/$(basename "$so").ifs"); with '@': $(grep -c '@' "$W/ifs/$lib/$(basename "$so").ifs")"
            echo "   real: $(readelf -W -V "$real/$name" | grep -cE 'Rev: 1.*Name:|Name: ') version entries; stub: $(readelf -W -V "$so" | grep -cE 'Name: ') version entries"
            readelf -W -S "$so" | grep -E 'gnu.version' || echo "   stub has no .gnu.version* sections"
            readelf -W --dyn-syms "$real/$name" | sed -n '4,8p'
            readelf -W --dyn-syms "$so" | sed -n '4,8p'
        done
        for linker in gcc clang; do
            for pie in pie nopie; do
                local C=$W/probe-ifs/$lib.real-vs-stub.$linker.$pie
                mkdir -p "$C"; cp -al "$real" "$C/a"; cp -al "$stub" "$C/b"
                link "$lib" "$real" "$linker" "$pie" "$C/a.program"
                link "$lib" "$stub" "$linker" "$pie" "$C/b.program"
                if cmp -s "$C/a.program" "$C/b.program"; then echo "   $lib $linker $pie: programs EQUAL"; else
                    echo "   $lib $linker $pie: programs differ; version needs (real | stub):"
                    readelf -W -V "$C/a.program" | sed -n '/.gnu.version_r/,$p' | grep -E 'File:|Name:' | head -8
                    echo "   |"
                    readelf -W -V "$C/b.program" | sed -n '/.gnu.version_r/,$p' | grep -E 'File:|Name:' | head -8
                    echo "   dynamic symbols of the program linked against the stub:"
                    readelf -W --dyn-syms "$C/b.program" | grep -vE ' (UND|ABS) +$' | sed -n '4,12p'
                fi
            done
        done
    done
    probe ifs
}

# Whether the order of a library's undefined symbols reaches a program that
# imports the same names: clang -O2 against -O1 builds, whose interfaces
# differ only in that order (zlib-rs, libpng, libcrypto).
order() {
    rm -rf "$W/probe-order"
    for lib in zlib-rs libpng openssl; do
        for linker in gcc clang; do
            for pie in pie nopie; do
                local C=$W/probe-order/$lib.clang-opt.$linker.$pie
                mkdir -p "$C"
                cp -al "$W/views/linked/$lib/clang-o2" "$C/a"; cp -al "$W/views/linked/$lib/clang-o1" "$C/b"
                PROGRAM=$lib-libc link "$lib" "$W/views/linked/$lib/clang-o2" "$linker" "$pie" "$C/a.program"
                PROGRAM=$lib-libc link "$lib" "$W/views/linked/$lib/clang-o1" "$linker" "$pie" "$C/b.program"
                if cmp -s "$C/a.program" "$C/b.program"; then echo "   $lib $linker $pie: programs EQUAL"; else
                    echo "   $lib $linker $pie: programs differ"
                    for s in a b; do readelf -W -p .dynstr "$C/$s.program" > "$W/log/ds.$s"; done
                    diff "$W/log/ds.a" "$W/log/ds.b" | head -12
                fi
            done
        done
    done
    probe order
}

# Two llvm-ifs stubs of libglib that differ in one data object's size:
# what the interface reader makes of an ELF file whose dynamic symbols are
# reachable through its section headers only (no PT_DYNAMIC, no PT_LOAD).
stubs() {
    local S=$W/stubs lib=usr/lib/libglib-2.0.so.0.9000.3 real=$W/views/linked/glib/clang-o2
    rm -rf "$S" "$W/probe-stubs"; mkdir -p "$S"
    cp -a "$real" "$S/A"; cp -a "$real" "$S/B"
    "$LLVM/bin/llvm-ifs" --input-format=ELF --output-ifs="$S/glib.ifs" "$real/$lib"
    grep -n "glib_major_version" "$S/glib.ifs"
    python3 -I "$here/stubedit.py" "$S/glib.ifs" "$S/glib-edited.ifs" glib_major_version 4 8 || return 1
    "$LLVM/bin/llvm-ifs" --input-format=IFS --output-elf="$S/A/$lib" "$S/glib.ifs"
    "$LLVM/bin/llvm-ifs" --input-format=IFS --output-elf="$S/B/$lib" "$S/glib-edited.ifs"
    cmp "$S/A/$lib" "$S/B/$lib" && echo "the two stubs are the same bytes"
    echo "-- the stub's program headers and sections"
    readelf -W -h "$S/A/$lib" | grep -E "Type:|Number of program headers|Number of section headers"
    readelf -W -l "$S/A/$lib" | head -5
    readelf -W -S "$S/A/$lib" | grep -E "^\s+\[" | head -12
    readelf -W --dyn-syms "$S/A/$lib" | grep -E " glib_major_version$"
    readelf -W --dyn-syms "$S/B/$lib" | grep -E " glib_major_version$"
    for linker in gcc clang; do
        for pie in pie nopie; do
            local C=$W/probe-stubs/glib.stub-vs-stub.$linker.$pie
            mkdir -p "$C"; cp -al "$S/A" "$C/a"; cp -al "$S/B" "$C/b"
            link glib "$S/A" "$linker" "$pie" "$C/a.program" && link glib "$S/B" "$linker" "$pie" "$C/b.program" \
                || { echo "   no programs for $linker $pie"; rm -rf "$C"; continue; }
            if cmp -s "$C/a.program" "$C/b.program"; then echo "   stub-vs-stub $linker $pie: programs EQUAL"; else
                echo "   stub-vs-stub $linker $pie: programs differ"
                for s in a b; do readelf -W -r "$C/$s.program" | grep -E "COPY|glib_major" ; readelf -W --dyn-syms "$C/$s.program" | grep -E " glib_major_version"; done
            fi
        done
    done
    probe stubs
}

if [ $# -gt 0 ]; then "$@"; exit $?; fi
programs
layout
probe outputs
probe linked
explain
ifs
du -sh "$W"
