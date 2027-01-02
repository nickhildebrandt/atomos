# 0480 -- the method: scripts as they ran

The runs went through `vm-run.sh` on the shared build VMs (atomos-build8
for lab5 to lab17, atomos-build5 for lab18 to lab28), never on the
workstation: `run-lab.sh <phases> <log>` packs `lab.sh`, `skeleton.py`
and the probes' sources, unpacks them in the slot's own directory on the
VM and runs `lab.sh` with the phases named. Every phase works under
`/srv/work/slots/<slot>/llvmrt`; the sources are fetched and held to
their SHA-256 there (`phase_prep`), and every compiler and program runs
in a bubblewrap sandbox over the VM's Debian with `/source`, `/build` and
`/destination` bound (`box`).

The phases, in the order a whole run takes them:

- **prep, root**: LLVM 23.1.8's source and official archive, glibc 2.44
  at the recipe's commit, Linux 7.3.10's headers; the stand-in root
  (glibc built by Debian 13's GCC 14 with the line's options).
- **passes, resheaders**: the toolchain's four runtime passes, each the
  CMake line the plan prints; `HARDENING` chooses libc++'s mode, and
  `NO_HEADERS` leaves out the fourth.
- **check**: the files' marks, symbols, imports and `.comment`, and
  what llvm-libgcc lacks of Debian's `libgcc_s.so.1`.
- **probes**: `shstk.c`, `bt.c`, `cxxthrow.cpp`, `t90041.cpp`,
  `pexit.cpp` and `rusty.rs` built against the root and run by its
  loader, with their breakers (`unmarked.c` the unmarked
  `libgcc_s.so.1`).
- **planprobes**: the toolchain's own probe -- `planc.c`, `plancpp.cpp`
  and `planbreaker.c` are copies of `probe.c`, `probe.cpp` and
  `breaker.c` of `crates/atomos-recipe/data/probe` -- each compiled and
  linked in one command by the line the plan prints.
- **resheadersvariants**: the headers pass's configure in four variants
  -- with and without the root's C++ line, with and without a static
  try-compile -- of which those without the C++ line fail LLVM's check of
  its C++ library.
- **hardening**: the time series of lab10 to lab17 (`ROUNDS` rounds of
  `opt`, `llc` and `xbench` against each mode's root), kept for the
  record; **callgrind** and **cgthrow**: the instruction counts the
  answer rests on (`XBENCH_ONLY` skips `opt` and `llc`), and the
  functions of the throwing kernel.
- **fixtures**: the base line's test fixtures, skeletons of the root's
  files made by `skeleton.py`, each checked against its original by
  `readelf`.
- **repeat**: the passes again into a fresh root, compared file by file.
- **shstkctl, native**: the shadow stack asked of the kernel by
  `shstkctl.c`, and the probes with the root as `/`.
- **counts**: instructions by `perf stat`, where a VM has performance
  counters; none had (`NO-PERF` or "not supported"), so callgrind counts.

The logs of every run (`lab5.log` to `lab28.log`) stay with the lane's
scratch; the record quotes their result lines.

## lab.sh

```bash
#!/bin/bash
# llvmruntimes' lab on one build VM (vm-run.sh): the LLVM release's runtimes built in the
# toolchain's runtime passes against a stand-in of the line's root, and held as the block's
# tests will hold them. Phases log "RESULT" lines. Large data under /srv/work/slots/<slot>.
set -u
J=${J:-48}
W=/srv/work/slots/$(id -un)/llvmrt
DL=$W/dl
HERE=$W/lab
mkdir -p "$DL" "$HERE"
log() { echo "[$(date -u +%T)] $*"; }
res() { echo "RESULT $*"; }
load() { cut -d' ' -f1-3 /proc/loadavg; }
avail=$(df --output=avail -B1G /srv/work | tail -1 | tr -d ' ')
log "host $(hostname) nproc $(nproc) load $(load) /srv/work free ${avail}G"
[ "$avail" -ge 60 ] || { log "less than 60G free on /srv/work"; exit 75; }
timed() {
    local label=$1; shift
    local l0; l0=$(load)
    /usr/bin/time -f '%e %U %S %M' -o "$W/time.$label" bash -c '"$@"' timed "$@"
    local rc=$? e u s m
    read -r e u s m < "$W/time.$label"
    res "$label exit $rc wall_s $e cpu_s $(awk "BEGIN{print $u+$s}") maxrss_kib $m load_start $l0 load_end $(load)"
    return $rc
}
fetch() { # url sha256(or -) file
    local f=$DL/$3
    if [ ! -s "$f" ]; then curl -fsSL --retry 5 --retry-all-errors --retry-delay 15 -o "$f.part" "$1" && mv "$f.part" "$f" || { log "fetch failed $1"; return 1; }; fi
    local got; got=$(sha256sum "$f" | cut -d' ' -f1)
    res "fetched $3 sha256 $got size $(stat -c %s "$f")"
    [ "$2" = - ] || [ "$2" = "$got" ] || { log "sha256 mismatch $3"; return 1; }
}
harden() { # harden <file>...
    local f; for f in "$@"; do
        [ -f "$f" ] || continue
        local dyn notes ph
        dyn=$(readelf -dW "$f" 2>/dev/null); notes=$(readelf -nW "$f" 2>/dev/null); ph=$(readelf -lW "$f" 2>/dev/null)
        local now=no relro=no stack=? ibt=no shstk=no
        grep -q -E 'BIND_NOW|FLAGS_1.*NOW' <<< "$dyn" && now=yes
        grep -q GNU_RELRO <<< "$ph" && relro=yes
        stack=$(awk '/GNU_STACK/{print $(NF-1)}' <<< "$ph")
        grep -q -E 'x86 feature:.*IBT' <<< "$notes" && ibt=yes
        grep -q -E 'x86 feature:.*SHSTK' <<< "$notes" && shstk=yes
        echo "HARDEN ${f#$W/} bind_now=$now relro=$relro stack=$stack ibt=$ibt shstk=$shstk comment=$(readelf -p .comment "$f" 2>/dev/null | grep -o -E '(GCC|clang|Debian|LLD|Linker|rustc)[^]]*' | sort -u | tr '\n' ';' | tr ' ' '_')"
    done
}
# The sandbox stand-in: the VM's own Debian 13 /usr and /etc read-only, the plan's places bound.
box() { # box <extra bwrap args...> -- <cmd...>
    local extra=()
    while [ "$1" != -- ]; do extra+=("$1"); shift; done; shift
    bwrap --unshare-all --die-with-parent --clearenv \
        --ro-bind /usr /usr --ro-bind /etc /etc \
        --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib64 /lib64 --symlink usr/sbin /sbin \
        --proc /proc --dev /dev --tmpfs /tmp \
        "${extra[@]}" \
        --setenv PATH "${BOXPATH:-/opt/llvm/bin:/usr/bin}" --setenv LC_ALL C --setenv TZ UTC --setenv HOME /build \
        --setenv SOURCE_DATE_EPOCH "${SDE:-1797871187}" --setenv PKG_CONFIG_LIBDIR "" \
        --chdir /build "$@"
}
export -f box log res load
LLVM_SHA=d14d3b1a4aa77813d489e79ea27c9dd8f9d560f6be416ece307dffaf8e3a4c0b
phase_prep() {
    gpg --version | head -1; cmake --version | head -1; ninja --version 2>/dev/null; bwrap --version
    grep -o -m1 -w user_shstk /proc/cpuinfo || echo "no user_shstk flag"
    fetch https://github.com/llvm/llvm-project/releases/download/llvmorg-23.1.8/llvm-project-23.1.8.src.tar.xz - llvm-project-23.1.8.src.tar.xz || return 1
    fetch https://github.com/llvm/llvm-project/releases/download/llvmorg-23.1.8/llvm-project-23.1.8.src.tar.xz.sig - llvm-project-23.1.8.src.tar.xz.sig || log "no .sig"
    fetch https://github.com/llvm/llvm-project/releases/download/llvmorg-23.1.8/llvm-project-23.1.8.src.tar.xz.jsonl - llvm-project-23.1.8.src.tar.xz.jsonl || log "no .jsonl"
    fetch https://releases.llvm.org/release-keys.asc - release-keys.asc || log "no release-keys.asc"
    curl -fsSL https://api.github.com/repos/llvm/llvm-project/releases/tags/llvmorg-23.1.8 -o "$DL/release.json" && python3 -c "import json,sys; r=json.load(open(sys.argv[1])); print('published_at', r.get('published_at')); [print('ASSET', a['name'], a.get('size'), a.get('digest')) for a in r['assets'] if 'src' in a['name'] or 'project' in a['name']]" "$DL/release.json"
    local g; g=$(mktemp -d)
    GNUPGHOME=$g gpg --batch --quiet --import "$DL/release-keys.asc" 2>&1 | tail -3
    GNUPGHOME=$g gpg --batch --status-fd 1 --verify "$DL/llvm-project-23.1.8.src.tar.xz.sig" "$DL/llvm-project-23.1.8.src.tar.xz" 2>&1 | grep -E 'GOODSIG|BADSIG|VALIDSIG|ERRSIG|NO_PUBKEY|Signature made|using'
    GNUPGHOME=$g gpg --batch --list-packets "$DL/llvm-project-23.1.8.src.tar.xz.sig" 2>&1 | head -12
    rm -rf "$g"
    fetch https://github.com/llvm/llvm-project/releases/download/llvmorg-23.1.8/LLVM-23.1.8-Linux-X64.tar.zst $LLVM_SHA LLVM-23.1.8-Linux-X64.tar.zst || return 1
    fetch https://cdn.kernel.org/pub/linux/kernel/v7.x/linux-7.3.10.tar.xz 42d0e97a7573f377b98f372b69a71c4e7551c9694937917134f076d4961030a1 linux.tar.xz || return 1
    if ! { fetch https://repo.or.cz/glibc.git/snapshot/21db70be62061aceded28ef1aa62606fde934463.tar.gz - glibc.tar.gz && gzip -t "$DL/glibc.tar.gz"; }; then
        rm -f "$DL/glibc.tar.gz"
        local gg=$W/glibc-git && rm -rf "$gg" && git init -q "$gg" \
            && git -C "$gg" fetch -q --depth=1 https://sourceware.org/git/glibc.git 21db70be62061aceded28ef1aa62606fde934463 \
            && git -C "$gg" archive --format=tar.gz --prefix=glibc/ FETCH_HEAD > "$DL/glibc.tar.gz" && rm -rf "$gg" || return 1
    fi
    rm -rf "$W/src" && mkdir -p "$W/src/glibc" "$W/llvm"
    tar -xzf "$DL/glibc.tar.gz" -C "$W/src/glibc" --strip-components=1
    tar -xJf "$DL/linux.tar.xz" -C "$W/src"
    tar -xJf "$DL/llvm-project-23.1.8.src.tar.xz" -C "$W/src"
    rm -rf "$W/llvm" && mkdir -p "$W/llvm" && zstd -d --long=31 -c "$DL/LLVM-23.1.8-Linux-X64.tar.zst" | tar -x -C "$W/llvm" --strip-components=1
    ls "$W/src" "$W/src/llvm-project-23.1.8.src"
    find "$W/llvm/include" -maxdepth 2 -name 'c++' ; find "$W/llvm/lib" -maxdepth 2 -name 'libc++.so*'; ls "$W/llvm/lib/clang/23/lib/"*/ | head -30
    "$W/llvm/bin/clang" --version | head -3
    # The text the recipe and its citations are read from, kept for reading over ssh.
    local s=$W/src/llvm-project-23.1.8.src t=$W/text
    rm -rf "$t" && mkdir -p "$t"
    (cd "$s" && find runtimes llvm-libgcc cmake libunwind/CMakeLists.txt libunwind/src/CMakeLists.txt libunwind/cmake \
        libcxx/CMakeLists.txt libcxx/cmake libcxx/src/CMakeLists.txt libcxx/include/CMakeLists.txt libcxx/docs \
        libcxxabi/CMakeLists.txt libcxxabi/src/CMakeLists.txt libcxxabi/cmake compiler-rt/CMakeLists.txt compiler-rt/cmake \
        compiler-rt/lib/builtins/CMakeLists.txt compiler-rt/lib/crt llvm/runtimes/CMakeLists.txt llvm/cmake/modules/HandleLLVMOptions.cmake \
        LICENSE.TXT libcxx/LICENSE.TXT libunwind/LICENSE.TXT compiler-rt/LICENSE.TXT llvm-libgcc/LICENSE.TXT libcxxabi/LICENSE.TXT \
        clang/lib/Driver/ToolChain.cpp clang/lib/Driver/ToolChains/Linux.cpp clang/lib/Driver/ToolChains/CommonArgs.cpp clang/lib/Driver/ToolChains/Gnu.cpp clang/docs/UsersManual.rst \
        -type f \( -name '*.txt' -o -name '*.cmake' -o -name '*.md' -o -name '*.rst' -o -name '*.TXT' -o -name '*.cpp' -o -name '*.c' -o -name '*.ver' -o -name '*.in' -o -name '*.py' \) 2>/dev/null | tar -cf - -T - | tar -xf - -C "$t")
    du -sh "$t"
}
phase_root() {
    # The stand-in of the line's root: Linux 7.3.10's headers and glibc 2.44 at the recipe's commit, built
    # in the box by Debian's GCC (the study debianbuild's build A); what develop's passes 6 and 7 make.
    local h=$W/hdr && rm -rf "$h" && mkdir -p "$h"
    timed headers make -C "$W/src/linux-7.3.10" -s ARCH=x86_64 headers_install INSTALL_HDR_PATH="$h/usr" || return 1
    local b=$W/glibc-build d=$W/root && rm -rf "$b" "$d" && mkdir -p "$b" "$d"
    local profile="-march=x86-64-v3 -O2 -g -fstack-clash-protection -fcf-protection=full -ffunction-sections -fdata-sections"
    BOXPATH=/usr/bin timed glibc-configure box --bind "$b" /build --bind "$d" /destination --ro-bind "$W/src/glibc" /source --ro-bind "$h" /headers \
        --setenv CFLAGS "$profile" --setenv CXXFLAGS "$profile" --setenv LDFLAGS "" -- \
        /source/configure --prefix=/usr --libdir=/usr/lib --sysconfdir=/etc --localstatedir=/var --runstatedir=/run \
        --enable-option-checking=fatal --enable-kernel=6.12 --enable-stack-protector=strong --enable-bind-now \
        --enable-fortify-source --enable-cet --with-rtld-early-cflags=-march=x86-64 --disable-nscd --disable-build-nscd \
        --disable-timezone-tools --without-selinux libc_cv_slibdir=/usr/lib libc_cv_rtlddir=/usr/lib \
        --with-headers=/headers/usr/include CC=gcc BUILD_CC=gcc > "$W/glibc.configure.log" 2>&1 || { tail -30 "$W/glibc.configure.log"; return 1; }
    BOXPATH=/usr/bin timed glibc-make box --bind "$b" /build --bind "$d" /destination --ro-bind "$W/src/glibc" /source --ro-bind "$h" /headers -- make -j"$J" > "$W/glibc.make.log" 2>&1 || { tail -40 "$W/glibc.make.log"; return 1; }
    BOXPATH=/usr/bin timed glibc-install box --bind "$b" /build --bind "$d" /destination --ro-bind "$W/src/glibc" /source --ro-bind "$h" /headers -- make install DESTDIR=/destination > "$W/glibc.install.log" 2>&1 || { tail -30 "$W/glibc.install.log"; return 1; }
    cp -a "$h/usr/include/." "$d/usr/include/"
    # The destination's links, as the toolchain lays them.
    ln -sfn usr/lib "$d/lib"; ln -sfn usr/lib "$d/lib64"; ln -sfn usr/sbin "$d/sbin"; ln -sfn lib "$d/usr/lib64"
    rm -rf "$W/root.clean" && cp -a "$d" "$W/root.clean"
    res "root files $(find "$d" -type f | wc -l)"
}

# The line's profile as the plan gives it to a CMake build into the destination, and the root's own
# compile and link line (the toolchain's, for every pass built by the official Clang against the root).
ROOTC=""
PROFC="-march=x86-64-v3 -g -D_FORTIFY_SOURCE=3 -fstack-protector-strong -fstack-clash-protection -fcf-protection=full -ftrivial-auto-var-init=zero -fstrict-flex-arrays=3 -ffunction-sections -fdata-sections"
ROOTL="-fuse-ld=lld --rtlib=compiler-rt -resource-dir=/destination/usr/lib/clang/23"
PROFL="-Wl,-z,relro,-z,now,-z,noexecstack -Wl,--as-needed -Wl,--gc-sections"
PROFC_PLAN="-g -D_FORTIFY_SOURCE=3 -fstack-protector-strong -fstack-clash-protection -fcf-protection=full -ftrivial-auto-var-init=zero -fstrict-flex-arrays=3 -ffunction-sections -fdata-sections"
COMMON=(-DCMAKE_SYSROOT=/destination -DCMAKE_C_COMPILER_TARGET=x86_64-pc-linux-gnu -DCMAKE_CXX_COMPILER_TARGET=x86_64-pc-linux-gnu -DCMAKE_ASM_COMPILER_TARGET=x86_64-pc-linux-gnu -DCMAKE_C_COMPILER_WORKS=ON -DCMAKE_CXX_COMPILER_WORKS=ON -DCMAKE_ASM_COMPILER_WORKS=ON
    -DLLVM_INCLUDE_TESTS=OFF)
CRT_OFF=(-DCOMPILER_RT_BUILD_SANITIZERS=OFF -DCOMPILER_RT_BUILD_XRAY=OFF -DCOMPILER_RT_BUILD_LIBFUZZER=OFF -DCOMPILER_RT_BUILD_PROFILE=OFF
    -DCOMPILER_RT_BUILD_MEMPROF=OFF -DCOMPILER_RT_BUILD_ORC=OFF -DCOMPILER_RT_BUILD_CTX_PROFILE=OFF -DCOMPILER_RT_BUILD_GWP_ASAN=OFF
    -DCOMPILER_RT_DEFAULT_TARGET_ONLY=ON)
DEST=$W/dest
runpass() { # runpass <n> <switches...>: configure, build, install as the plan does, in the box.
    local n=$1; shift
    local b=$W/b$n && rm -rf "$b" && mkdir -p "$b"
    local env=(--setenv SOURCE_DATE_EPOCH "${SDE_LLVM:-1797335171}" --setenv CC clang --setenv CXX clang++
        --setenv CFLAGS "$PROFC" --setenv CXXFLAGS "$PROFC" --setenv ASMFLAGS "$PROFC"
        --setenv LDFLAGS "$PROFL $ROOTL" --setenv DESTDIR /destination --setenv MAKEFLAGS "-j$J")
    local bind=(--ro-bind "$W/llvm" /opt/llvm --ro-bind "$W/src/llvm-project-23.1.8.src" /source --bind "$b" /build --bind "$DEST" /destination "${env[@]}")
    timed "pass$n-configure" box "${bind[@]}" -- cmake -S /source/runtimes -B /build --warn-uninitialized \
        -DCMAKE_INSTALL_PREFIX=/usr -DCMAKE_INSTALL_LIBDIR=/usr/lib -DCMAKE_INSTALL_SYSCONFDIR=/etc -DCMAKE_INSTALL_LOCALSTATEDIR=/var \
        -DCMAKE_BUILD_TYPE=Release -DCMAKE_FIND_USE_CMAKE_SYSTEM_PATH=OFF "${COMMON[@]}" "$@" > "$W/pass$n.configure.log" 2>&1 \
        || { tail -60 "$W/pass$n.configure.log"; return 1; }
    grep -n -i -E 'warning|not used|uninitialized|manually-specified' "$W/pass$n.configure.log" | head -30
    timed "pass$n-build" box "${bind[@]}" -- cmake --build /build > "$W/pass$n.build.log" 2>&1 || { grep -n -B5 -A20 -m3 'error' "$W/pass$n.build.log" | head -80; return 1; }
    find "$DEST" -newer "$W/pass$n.configure.log" -printf '' 2>/dev/null
    local before; before=$(mktemp); (cd "$DEST" && find . | sort) > "$before"
    timed "pass$n-install" box "${bind[@]}" -- cmake --install /build > "$W/pass$n.install.log" 2>&1 || { tail -30 "$W/pass$n.install.log"; return 1; }
    echo "LAID pass$n:"; (cd "$DEST" && find . | sort) | comm -13 "$before" - | while read -r f; do echo "  $f $(stat -c '%F %a %s' "$DEST/$f") $( [ -L "$DEST/$f" ] && readlink "$DEST/$f")"; done | grep -v '/include/c++/v1/' | head -120
    echo "LAID pass$n headers: $( (cd "$DEST" && find . | sort) | comm -13 "$before" - | grep -c '/include/c++/v1/')"
    rm -f "$before"
    grep -E '^(CMAKE_C_COMPILER_WORKS|CMAKE_CXX_COMPILER_WORKS|CMAKE_ASM_COMPILER_WORKS|LLVM_LIBGCC_EXPLICIT_OPT_IN|CMAKE_TRY_COMPILE_TARGET_TYPE|LLVM_DEFAULT_TARGET_TRIPLE|LLVM_ENABLE_PER_TARGET_RUNTIME_DIR|COMPILER_RT_INSTALL_PATH|LIBCXX_HARDENING_MODE|LIBCXXABI_USE_LLVM_UNWINDER|LIBUNWIND_ENABLE_CET|LLVM_INCLUDE_TESTS|COMPILER_RT_BUILD_CRT|LIBCXXABI_ENABLE_SHARED|LIBCXX_ENABLE_STATIC|LIBCXXABI_INSTALL_STATIC_LIBRARY|LIBCXXABI_ENABLE_CET|LIBCXX_INSTALL_MODULES|LIBCXXABI_HAS_GCC_S_LIB|LIBCXXABI_HAS_GCC_LIB|LIBCXX_HAS_GCC_S_LIB|LIBCXX_HAS_GCC_LIB)[:]' "$b/CMakeCache.txt"
}
phase_passes() {
    rm -rf "$DEST" && cp -a "$W/root.clean" "$DEST"
    runpass 1 -DLLVM_ENABLE_RUNTIMES=compiler-rt -DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY -DCOMPILER_RT_BUILD_BUILTINS=ON -DCOMPILER_RT_BUILD_CRT=ON \
        -DCOMPILER_RT_INSTALL_PATH=/usr/lib/clang/23 "${CRT_OFF[@]}" || return 1
    runpass 2 -DLLVM_ENABLE_RUNTIMES=llvm-libgcc -DLLVM_LIBGCC_EXPLICIT_OPT_IN=Yes -DLIBUNWIND_ENABLE_CET=ON -DCOMPILER_RT_BUILD_CRT=OFF "${CRT_OFF[@]}" || return 1
    runpass 3 "-DLLVM_ENABLE_RUNTIMES=libcxx;libcxxabi" -DLIBCXXABI_USE_LLVM_UNWINDER=OFF -DLIBCXX_ENABLE_STATIC_ABI_LIBRARY=ON \
        -DLIBCXX_HARDENING_MODE=${HARDENING:-extensive} -DLIBCXXABI_ENABLE_SHARED=OFF -DLIBCXX_ENABLE_STATIC=OFF -DLIBCXXABI_INSTALL_STATIC_LIBRARY=OFF \
        -DLIBCXX_INSTALL_MODULES=OFF -DLIBCXX_INCLUDE_BENCHMARKS=OFF || return 1
    [ -n "${NO_HEADERS:-}" ] || phase_resheaders || return 1
    rm -rf "$W/dest.${HARDENING:-extensive}" ; cp -a "$DEST" "$W/dest.${HARDENING:-extensive}"
}
phase_check() {
    # What the passes laid, held as the block's tests hold it.
    local d=$DEST
    for f in $(cd "$d" && find . -newer "$W/root.clean/usr/lib/libc.so.6" \( -type f \) \( -name '*.so*' -o -name '*.a' -o -name '*.o' \) | sort); do
        harden "$d/$f"
    done
    for f in libunwind.so.1 libc++.so.1; do
        local x; x=$(readlink -f "$d/usr/lib/$f")
        echo "DYN $f -> ${x##*/}: $(readelf -dW "$x" | grep -E 'NEEDED|SONAME|RUNPATH|RPATH|FLAGS' | sed 's/  */ /g' | tr '\n' '|')"
        echo "EXPORTS $f: $(readelf -W --dyn-syms "$x" | awk '$7!="UND" && ($5=="GLOBAL"||$5=="WEAK") {print $8}' | wc -l) defined; builtins exported: $(readelf -W --dyn-syms "$x" | awk '$7!="UND" {print $8}' | grep -c -E '^__(udiv|div|mod|umod|mul|popcount|clz|ctz|ashl|lshr|ashr|neg|fix|float|extend|trunc)')"
        echo "BUILTINS-NAMED $f: $(readelf -W --dyn-syms "$x" | awk '$7!="UND" {print $8}' | grep -E '^__(udiv|div|mod|umod|mul|popcount|clz|ctz|ashl|lshr|ashr|neg|fix|float|extend|trunc)' | head -5 | tr '\n' ' ')"
        echo "UNWIND-DEFS $f: $(readelf -W --dyn-syms "$x" | awk '$7!="UND" {print $8}' | grep -c '^_Unwind_RaiseException')"
        echo "VERSIONS $f: $(readelf -W -V "$x" | grep -o -E 'Name: [A-Z_0-9.]+' | sort -u | tr '\n' ' ')"
        echo "UNDEF $f: $(readelf -W --dyn-syms "$x" | awk '$7=="UND" {print $8}' | sort -u | tr '\n' ' ' | head -c 1500)"
    done
    for a in $(cd "$d" && find . -name '*.a' | sort); do
        echo "ARCHIVE $a: members $(llvm-ar t "$d/$a" 2>/dev/null | wc -l || "$W/llvm/bin/llvm-ar" t "$d/$a" | wc -l); _Unwind_RaiseException defined: $("$W/llvm/bin/llvm-nm" --defined-only "$d/$a" 2>/dev/null | grep -c ' T _Unwind_RaiseException')"
    done
    "$W/llvm/bin/llvm-readelf" -W --dyn-syms "$(readlink -f "$d/usr/lib/libunwind.so.1")" | awk '$7!="UND"{print $8}' | sed 's/@.*//' | sort -u > "$W/llvm-libgcc.defs"
    readelf -W --dyn-syms /usr/lib/x86_64-linux-gnu/libgcc_s.so.1 | awk '$4=="FUNC" && $7!="UND"{print $8}' | sed 's/@.*//' | sort -u > "$W/debian-libgcc.defs"
    readelf -W --dyn-syms "$(readlink -f "$d/usr/lib/libc++.so.1")" | awk '$7=="UND"{print $8}' | grep '@GCC_' | sed 's/@.*//' | sort -u > "$W/cxx.gccimports"
    echo "IMPORTS libc++ GCC_*: $(wc -l < "$W/cxx.gccimports"); undefined by libgcc_s: $(comm -23 "$W/cxx.gccimports" "$W/llvm-libgcc.defs" | tr '\n' ' ')"
    echo "MISSING list: $(comm -23 "$W/debian-libgcc.defs" "$W/llvm-libgcc.defs" | tr '\n' ' ')"
    echo "MISSING vs Debian's libgcc_s: $(comm -23 "$W/debian-libgcc.defs" "$W/llvm-libgcc.defs" | wc -l)"
    du -sh "$d/usr/lib/clang" "$d/usr/include/c++" 2>/dev/null
    (cd "$d" && find . -path ./usr/include -prune -o -newer "$W/root.clean/usr/lib/libc.so.6" -print | sort | grep -v '^\./usr/include' | head -80)
}

# The root's consumer line: what the toolchain's probe and later recipes take.
RCC="--target=x86_64-pc-linux-gnu --sysroot=/destination"
RC="$RCC -fuse-ld=lld --rtlib=compiler-rt -resource-dir=/destination/usr/lib/clang/23 --unwindlib=libgcc"
RCXX="-stdlib=libc++ -stdlib++-isystem /destination/usr/include/c++/v1"
phase_probes() {
    local p=$W/probes && rm -rf "$p" && mkdir -p "$p" && cp "$HERE"/*.c "$HERE"/*.cpp "$HERE"/*.rs "$p"/
    local bind=(--ro-bind "$W/llvm" /opt/llvm --ro-bind "$DEST" /destination --bind "$p" /build)
    local f cc extra
    for f in shstk.c bt.c cxxthrow.cpp t90041.cpp pexit.cpp; do
        case $f in *.cpp) cc=clang++; extra=$RCXX; lx=-stdlib=libc++ ;; *) cc=clang; extra=""; lx="" ;; esac
        box "${bind[@]}" -- $cc $RCC $extra $PROFC -O2 -pthread -c -o /build/${f%.*}.o /build/$f \
            && box "${bind[@]}" -- $cc $RC $lx -pthread $PROFL -Wl,-Map=/build/${f%.*}.map -o /build/${f%.*} /build/${f%.*}.o \
            || { log "probe $f failed to build"; continue; }
        echo "MAP ${f}: gcc files $(grep -c -E '/gcc/|libgcc-|libstdc|/x86_64-linux-gnu/|/opt/llvm/lib/' "$p/${f%.*}.map"); inputs $(grep -o -E '/destination/[^ ()]+\.(o|a|so[.0-9]*)' "$p/${f%.*}.map" | sort -u | tr '\n' ' ')"
        harden "$p/${f%.*}"
        echo "NEEDED ${f}: $(readelf -dW "$p/${f%.*}" | grep NEEDED | grep -o '\[.*\]' | tr '\n' ' ')"
    done
    mkdir -p "$p/unmarked" && box "${bind[@]}" -- clang $RCC -fcf-protection=none -fPIC -c -o /build/unmarked.o /build/unmarked.c \
        && box "${bind[@]}" -- clang $RC -shared -Wl,-z,now -Wl,-soname,libgcc_s.so.1 -o /build/unmarked/libgcc_s.so.1 /build/unmarked.o
    harden "$p/unmarked/libgcc_s.so.1"
    # Rust: rustc's std links -lgcc_s; linked by the official Clang against the root, run under its loader.
    if command -v rustc > /dev/null; then
        rustc --edition 2021 -O -C panic=unwind -C linker="$W/llvm/bin/clang" \
            -C link-args="--target=x86_64-pc-linux-gnu --sysroot=$DEST -fuse-ld=lld --rtlib=compiler-rt -resource-dir=$DEST/usr/lib/clang/23 --unwindlib=libgcc -Wl,-z,now -Wl,-Map=$p/rusty.map" \
            -o "$p/rusty" "$p/rusty.rs" && harden "$p/rusty" && echo "MAP rusty.rs: gcc files $(grep -c -E '/gcc/|libgcc-|libstdc|/x86_64-linux-gnu/|/opt/llvm/lib/' "$p/rusty.map")" \
            && echo "NEEDED rusty: $(readelf -dW "$p/rusty" | grep NEEDED | grep -o '\[.*\]' | tr '\n' ' ')"
    fi
    # The root without its unwinder, for the breakers.
    local nl=$W/nolibgcc && rm -rf "$nl" && cp -a "$DEST/usr/lib" "$nl" && rm -f "$nl/libgcc_s.so.1" "$nl/libgcc_s.so" "$nl/libgcc_s.so.1.0"
    local nu=$W/nounwind && rm -rf "$nu" && cp -a "$nl" "$nu" && rm -f "$nu/libunwind.so.1" "$nu/libunwind.so" "$nu/libunwind.so.1.0"
    local unm=$W/unmarkedlib && rm -rf "$unm" && cp -a "$DEST/usr/lib" "$unm" && rm -f "$unm/libgcc_s.so.1" && cp "$p/unmarked/libgcc_s.so.1" "$unm/libgcc_s.so.1"
    local run=(--ro-bind "$DEST" /destination --ro-bind "$p" /build --ro-bind "$nl" /nolibgcc --ro-bind "$unm" /unmarked --ro-bind "$nu" /nounwind)
    local prog mode
    for prog in shstk bt cxxthrow t90041 pexit rusty; do
        [ -x "$p/$prog" ] || continue
        for mode in off on; do
            local out rc
            out=$(timeout 60 bwrap --unshare-all --die-with-parent --clearenv --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 --proc /proc --dev /dev "${run[@]}" \
                --setenv GLIBC_TUNABLES "glibc.cpu.x86_shstk=$mode" -- /destination/usr/lib/ld-linux-x86-64.so.2 --inhibit-cache --library-path /destination/usr/lib /build/$prog 2>&1); rc=$?
            echo "PROBE $prog shstk=$mode exit $rc: $(echo "$out" | tr '\n' ' ' | head -c 400)"
            out=$(timeout 60 bwrap --unshare-all --die-with-parent --clearenv --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 --proc /proc --dev /dev "${run[@]}" \
                --setenv GLIBC_TUNABLES "glibc.cpu.x86_shstk=$mode" -- /destination/usr/lib/ld-linux-x86-64.so.2 --inhibit-cache --library-path /nolibgcc /build/$prog 2>&1); rc=$?
            echo "BREAKER $prog without-libgcc_s shstk=$mode exit $rc: $(echo "$out" | tr '\n' ' ' | head -c 300)"
            out=$(timeout 60 bwrap --unshare-all --die-with-parent --clearenv --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 --proc /proc --dev /dev "${run[@]}" \
                --setenv GLIBC_TUNABLES "glibc.cpu.x86_shstk=$mode" -- /destination/usr/lib/ld-linux-x86-64.so.2 --inhibit-cache --library-path /nounwind /build/$prog 2>&1); rc=$?
            echo "BREAKER $prog without-unwinder shstk=$mode exit $rc: $(echo "$out" | tr '\n' ' ' | head -c 300)"
        done
    done
    for mode in off on permissive; do
        local out rc
        out=$(timeout 60 bwrap --unshare-all --die-with-parent --clearenv --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 --proc /proc --dev /dev "${run[@]}" \
            --setenv GLIBC_TUNABLES "glibc.cpu.x86_shstk=$mode" -- /destination/usr/lib/ld-linux-x86-64.so.2 --inhibit-cache --library-path /unmarked /build/shstk 2>&1); rc=$?
        echo "BREAKER shstk unmarked-libgcc_s shstk=$mode exit $rc: $(echo "$out" | tr '\n' ' ' | head -c 300)"
    done
    # One object for both names: the C++ program (libc++ needs libunwind.so.1) cancelling a thread (glibc dlopens libgcc_s.so.1).
    local out
    out=$(timeout 60 bwrap --unshare-all --die-with-parent --clearenv --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 --proc /proc --dev /dev "${run[@]}" \
        --setenv LD_DEBUG libs -- /destination/usr/lib/ld-linux-x86-64.so.2 --inhibit-cache --library-path /destination/usr/lib /build/t90041 2>&1)
    echo "LDDEBUG t90041: calling init lines: $(echo "$out" | grep 'calling init' | sed 's/.*calling init: //' | tr '\n' ' ')"
    echo "LDDEBUG t90041: find library lines: $(echo "$out" | grep -E 'find library=|trying file=' | sed 's/^ *[0-9]*: *//' | tr '\n' '|' | head -c 1500)"
    # Timing: the throw probe 5 times.
    local i; for i in 1 2 3 4 5; do
        /usr/bin/time -f '%e %U %M' -o "$p/time.throw" bwrap --unshare-all --die-with-parent --clearenv --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 --proc /proc --dev /dev "${run[@]}" \
            -- /destination/usr/lib/ld-linux-x86-64.so.2 --inhibit-cache --library-path /destination/usr/lib /build/cxxthrow > /dev/null 2>&1
        echo "TIME cxxthrow run $i: $(cat "$p/time.throw")"
    done
}
phase_usefast() { rm -rf "$DEST" && cp -a "$W/dest.fast" "$DEST" && grep -h '_LIBCPP_HARDENING_MODE_DEFAULT' "$DEST/usr/include/c++/v1/__config_site"; }
phase_resheaders() {
    # Clang's own headers from the same source into the root's resource directory: LLVM configured with
    # clang against the root (after the three passes), nothing built, three install components laid.
    local b=$W/bhdr && rm -rf "$b" && mkdir -p "$b"
    local env=(--setenv SOURCE_DATE_EPOCH "${SDE_LLVM:-1797335171}" --setenv CC clang --setenv CXX clang++
        --setenv CFLAGS "$PROFC" --setenv CXXFLAGS "$PROFC ${RESHDR_CXX-$RCXX}" --setenv ASMFLAGS "$PROFC"
        --setenv LDFLAGS "$PROFL $ROOTL ${RESHDR_LD-}" --setenv DESTDIR /destination --setenv MAKEFLAGS "-j$J")
    local bind=(--ro-bind "$W/llvm" /opt/llvm --ro-bind "$W/src/llvm-project-23.1.8.src" /source --bind "$b" /build --bind "$DEST" /destination "${env[@]}")
    timed "resheaders-configure" box "${bind[@]}" -- cmake -S /source/llvm -B /build --warn-uninitialized \
        -DCMAKE_INSTALL_PREFIX=/usr -DCMAKE_INSTALL_LIBDIR=/usr/lib -DCMAKE_INSTALL_SYSCONFDIR=/etc -DCMAKE_INSTALL_LOCALSTATEDIR=/var \
        -DCMAKE_BUILD_TYPE=Release -DCMAKE_FIND_USE_CMAKE_SYSTEM_PATH=OFF "${COMMON[@]}" ${RESHDR_EXTRA--DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY} \
        -DLLVM_ENABLE_PROJECTS=clang -DLLVM_TARGETS_TO_BUILD=X86 > "$W/resheaders.configure.log" 2>&1 \
        || { tail -60 "$W/resheaders.configure.log"; return 1; }
    grep -n -i -E 'warning|not used|uninitialized|manually-specified' "$W/resheaders.configure.log" | head -30
    local c before; before=$(mktemp); (cd "$DEST" && find . | sort) > "$before"
    for c in core-resource-headers x86-resource-headers utility-resource-headers; do
        timed "resheaders-install-$c" box "${bind[@]}" -- cmake --install /build --component "$c" > "$W/resheaders.$c.log" 2>&1 || { tail -20 "$W/resheaders.$c.log"; return 1; }
    done
    echo "LAID resheaders: $( (cd "$DEST" && find . | sort) | comm -13 "$before" - | wc -l) entries; $( (cd "$DEST" && find . | sort) | comm -13 "$before" - | head -5 | tr '\n' ' ')"
    rm -f "$before"
    ls "$DEST/usr/lib/clang/23/include" | wc -l
    for f in stddef.h stdarg.h immintrin.h cpuid.h mm_malloc.h unwind.h stdatomic.h; do echo "HDR $f $(cmp -s "$DEST/usr/lib/clang/23/include/$f" "$W/llvm/lib/clang/23/include/$f" && echo same-as-archive || echo differs)"; done
    echo "ARCHIVE has $(ls "$W/llvm/lib/clang/23/include" | wc -l) entries; not laid: $(comm -23 <(ls "$W/llvm/lib/clang/23/include" | sort) <(ls "$DEST/usr/lib/clang/23/include" | sort) | tr '\n' ' ' | head -c 1500)"
}
phase_resheadersvariants() {
    # Which of the root's lines LLVM's configure needs to lay the headers: each variant on a fresh copy.
    local keep=$DEST v
    for v in "plainld|$RCXX|" "plainld-static|$RCXX||-DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY" "nocxx-static|||-DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY" "nocxx|||"; do
        IFS='|' read -r name cxx ld extra <<< "$v"
        DEST=$W/dest.variant && rm -rf "$DEST" && cp -a "$keep" "$DEST"
        RESHDR_CXX=$cxx RESHDR_LD=$ld RESHDR_EXTRA=$extra phase_resheaders > "$W/variant.$name.log" 2>&1; echo "VARIANT $name exit $? $(grep -E 'RESULT resheaders-configure|CMake Error|FATAL|must support' "$W/variant.$name.log" | head -3 | tr '\n' ' ' | cut -c1-300)"
    done
    DEST=$keep; rm -rf "$W/dest.variant"
}
phase_planprobes() {
    # The plan's own probe sources, built and run with exactly the plan's lines: one command each.
    local p=$W/planprobes && rm -rf "$p" && mkdir -p "$p" && cp "$HERE/planc.c" "$p/probe.c" && cp "$HERE/plancpp.cpp" "$p/probe.cpp" && cp "$HERE/planbreaker.c" "$p/breaker.c"
    local bind=(--ro-bind "$W/llvm" /opt/llvm --ro-bind "$DEST" /destination --bind "$p" /build)
    local line="--target=x86_64-pc-linux-gnu --sysroot=/destination -march=x86-64-v3 -O2 $PROFC_PLAN"
    local link="$PROFL -fuse-ld=lld --rtlib=compiler-rt -resource-dir=/destination/usr/lib/clang/23 --unwindlib=libgcc -pthread"
    box "${bind[@]}" -- clang $line $link -o /build/probe-c /build/probe.c; echo "PLANPROBE c build exit $?"
    box "${bind[@]}" -- clang++ $line -stdlib=libc++ -stdlib++-isystem /destination/usr/include/c++/v1 $link -o /build/probe-cpp /build/probe.cpp; echo "PLANPROBE cpp build exit $?"
    box "${bind[@]}" -- clang $line $link -o /build/breaker-c /build/breaker.c; echo "PLANPROBE breaker build exit $?"
    harden "$p/probe-c" "$p/probe-cpp" "$p/breaker-c"
    local run=(--ro-bind "$DEST" /destination --bind "$p" /build) prog out rc
    for prog in "probe-c" "probe-cpp" "breaker-c /destination/usr/lib /destination/usr/lib/ld-linux-x86-64.so.2 /build/probe-c /build/probe-cpp"; do
        out=$(timeout 120 bwrap --unshare-all --die-with-parent --clearenv --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 --proc /proc --dev /dev "${run[@]}" \
            -- /destination/usr/lib/ld-linux-x86-64.so.2 --inhibit-cache --library-path /destination/usr/lib /build/$prog 2>&1); rc=$?
        echo "PLANPROBE ${prog%% *} exit $rc: $(echo "$out" | tr '\n' ' ' | head -c 600)"
    done
    rm -rf "$p/without-unwinder" "$p/without-libgcc_s"
}
phase_repeat() {
    # The same machine, the three passes again into a fresh root: every file the same.
    local first=$W/dest.first && rm -rf "$first" && cp -a "$DEST" "$first"
    phase_passes > "$W/repeat.log" 2>&1 || { tail -30 "$W/repeat.log"; return 1; }
    grep RESULT "$W/repeat.log"
    (cd "$first" && find . -type f -print0 | sort -z | xargs -0 sha256sum) > "$W/sums.first"
    (cd "$DEST" && find . -type f -print0 | sort -z | xargs -0 sha256sum) > "$W/sums.second"
    echo "REPEAT files $(wc -l < "$W/sums.first") vs $(wc -l < "$W/sums.second"); differing: $(diff "$W/sums.first" "$W/sums.second" | grep -c '^<')"
    diff "$W/sums.first" "$W/sums.second" | head -20
}

phase_hardening() {
    # LIBCXX_HARDENING_MODE fast against extensive: two roots, the third pass built in each mode; xbench
    # and LLVM's opt and llc built against each, five interleaved runs, CPU time and max RSS.
    [ -d "$W/dest.extensive" ] || { log "no dest.extensive"; return 1; }
    if [ ! -d "$W/dest.fast" ]; then HARDENING=fast phase_passes > "$W/fast.log" 2>&1 || { tail -30 "$W/fast.log"; return 1; }; fi
    grep -h '_LIBCPP_HARDENING_MODE_DEFAULT' "$W/dest.fast/usr/include/c++/v1/__config_site" "$W/dest.extensive/usr/include/c++/v1/__config_site"
    local m h=$W/hard && mkdir -p "$h"
    cp "$HERE/xbench.cpp" "$h/"
    local ninja=""; command -v ninja > /dev/null && ninja="-G Ninja"
    for m in fast extensive; do
        local r=$W/dest.$m b=$h/llvm.$m
        local bind=(--ro-bind "$W/llvm" /opt/llvm --ro-bind "$r" /destination --ro-bind "$W/src/llvm-project-23.1.8.src" /source --bind "$h" /build)
        local rl="$RC -stdlib=libc++ -Wl,--dynamic-linker=/destination/usr/lib/ld-linux-x86-64.so.2 -Wl,-rpath,/destination/usr/lib"
        box "${bind[@]}" -- clang++ $RCC $RCXX $PROFC -O2 -std=c++23 -c -o /build/xbench.$m.o /build/xbench.cpp && \
            box "${bind[@]}" -- clang++ $rl $PROFL -o /build/xbench.$m /build/xbench.$m.o || { log "xbench $m failed"; return 1; }
        if [ ! -x "$b/bin/opt" ]; then
            rm -rf "$b" && mkdir -p "$b"
            timed "llvm-$m-configure" box "${bind[@]}" --setenv CC clang --setenv CXX clang++ \
                --setenv CFLAGS "$RCC $PROFC" --setenv CXXFLAGS "$RCC $RCXX $PROFC" --setenv LDFLAGS "$rl $PROFL" -- \
                cmake $ninja -S /source/llvm -B /build/llvm.$m -DCMAKE_BUILD_TYPE=Release -DLLVM_TARGETS_TO_BUILD=X86 \
                -DLLVM_ENABLE_PROJECTS= -DLLVM_INCLUDE_TESTS=OFF -DLLVM_INCLUDE_BENCHMARKS=OFF -DLLVM_INCLUDE_EXAMPLES=OFF \
                -DLLVM_ENABLE_ZLIB=OFF -DLLVM_ENABLE_ZSTD=OFF -DLLVM_ENABLE_LIBXML2=OFF -DLLVM_ENABLE_TERMINFO=OFF -DLLVM_ENABLE_LIBEDIT=OFF \
                -DCMAKE_EXPORT_COMPILE_COMMANDS=ON > "$h/llvm.$m.configure.log" 2>&1 || { tail -40 "$h/llvm.$m.configure.log"; return 1; }
            timed "llvm-$m-build" box "${bind[@]}" -- cmake --build /build/llvm.$m --target opt llc -j "$J" > "$h/llvm.$m.build.log" 2>&1 \
                || { grep -n -m3 -A10 'error' "$h/llvm.$m.build.log" | head -60; return 1; }
        fi
        echo "LIBS $m opt: $(readelf -dW "$b/bin/opt" | grep -E 'NEEDED|RUNPATH|RPATH' | grep -o '\[.*\]' | tr '\n' ' ')"
    done
    # The workload: LLVM's ScalarEvolution.cpp as unoptimised IR, by the official Clang with the build's own command.
    if [ ! -s "$h/work.bc" ]; then
        local cmd; cmd=$(python3 -c "import json,sys; c=[e for e in json.load(open(sys.argv[1])) if e['file'].endswith('lib/Analysis/ScalarEvolution.cpp')][0]; print(c['command'])" "$h/llvm.extensive/compile_commands.json")
        cmd=$(echo "$cmd" | sed -E 's/ -o [^ ]+/ -o \/build\/work.bc/; s/ -O[0-3s]/ -O0 -Xclang -disable-O0-optnone/; s/ -c / -emit-llvm -c /; s/ -g / /; s/ -Xclang -include-pch -Xclang [^ ]+//g; s/ -Xclang -include -Xclang [^ ]+//g')
        local bind=(--ro-bind "$W/llvm" /opt/llvm --ro-bind "$W/dest.extensive" /destination --ro-bind "$W/src/llvm-project-23.1.8.src" /source --bind "$h" /build)
        box "${bind[@]}" -- bash -c "cd /build/llvm.extensive && $cmd" || { log "work.bc failed: $cmd"; return 1; }
    fi
    ls -la "$h/work.bc"
    local i
    for i in $(seq 1 "${ROUNDS:-5}"); do
        for m in fast extensive; do
            local r=$W/dest.$m
            local run=(bwrap --unshare-all --die-with-parent --clearenv --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 --proc /proc --dev /dev --tmpfs /tmp --ro-bind "$r" /destination --ro-bind "$h" /build --chdir /tmp --)
            local t
            t=$("${run[@]}" /usr/bin/time -f 'TIME %e %U %S %M' /usr/bin/env LD_LIBRARY_PATH=/destination/usr/lib /build/llvm.$m/bin/opt -O3 -o /tmp/o.bc /build/work.bc 2>&1 | grep '^TIME'); echo "HARD run $i $m opt $(awk '{print "wall",$2,"cpu",$3+$4,"maxrss_kib",$5}' <<< "$t") load $(load)"
            t=$("${run[@]}" /usr/bin/time -f 'TIME %e %U %S %M' /usr/bin/env LD_LIBRARY_PATH=/destination/usr/lib /build/llvm.$m/bin/llc -O2 -filetype=obj -o /tmp/o.o /build/work.bc 2>&1 | grep '^TIME'); echo "HARD run $i $m llc $(awk '{print "wall",$2,"cpu",$3+$4,"maxrss_kib",$5}' <<< "$t") load $(load)"
            local x; x=$("${run[@]}" /usr/bin/time -f 'TIME %e %U %S %M' /usr/bin/env LD_LIBRARY_PATH=/destination/usr/lib /build/xbench.$m 2>&1); t=$(grep '^TIME' <<< "$x")
            echo "HARD run $i $m xbench $(awk '{print "wall",$2,"cpu",$3+$4,"maxrss_kib",$5}' <<< "$t") $(grep -v '^TIME' <<< "$x" | tr '\n' ' ')"
        done
    done
}

phase_callgrind() {
    # The hardening modes by instructions, which load does not move: valgrind's callgrind, each program
    # of phase_hardening once per mode (opt, llc, and xbench kernel by kernel), twice for xbench's total.
    local h=$W/hard m k
    valgrind --version
    local run=(bwrap --unshare-all --die-with-parent --clearenv --ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib64 /lib64 --proc /proc --dev /dev --tmpfs /tmp --ro-bind "$h" /build --chdir /tmp)
    counted() { # counted <mode> <label> <program> <args...>
        local m=$1 label=$2; shift 2
        local c; c=$("${run[@]}" --ro-bind "$W/dest.$m" /destination -- /usr/bin/valgrind --tool=callgrind --callgrind-out-file=/dev/null "$@" 2>&1 >/dev/null | grep -o 'Collected : [0-9]*' | tail -1 | grep -o '[0-9]*$')
        echo "IR $m $label $c"
    }
    for m in fast extensive; do
        [ -n "${XBENCH_ONLY:-}" ] || counted $m opt /build/llvm.$m/bin/opt -O3 -o /tmp/o.bc /build/work.bc
        [ -n "${XBENCH_ONLY:-}" ] || counted $m llc /build/llvm.$m/bin/llc -O2 -filetype=obj -o /tmp/o.o /build/work.bc
        # xbench under its root's loader: libunwind.so.1 needs libm.so.6, which the program's own
        # RUNPATH does not reach.
        local x=(/destination/usr/lib/ld-linux-x86-64.so.2 --inhibit-cache --library-path /destination/usr/lib /build/xbench.$m)
        counted $m xbench "${x[@]}"
        counted $m xbench-again "${x[@]}"
        for k in sort_int sort_string unordered_map map string_append_find ostringstream format to_from_chars regex shared_ptr_copy function_call throw_catch; do
            counted $m "xbench:$k" "${x[@]}" $k
        done
    done
}
phase_cgthrow() {
    # Where extensive's throwing spends its instructions: callgrind's functions of the throw_catch kernel.
    local h=$W/hard m
    local run=(bwrap --unshare-all --die-with-parent --clearenv --ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib64 /lib64 --proc /proc --dev /dev --tmpfs /tmp --bind "$h" /build --chdir /tmp)
    for m in fast extensive; do
        "${run[@]}" --ro-bind "$W/dest.$m" /destination -- /usr/bin/valgrind --tool=callgrind --callgrind-out-file=/build/cg.$m.out \
            /destination/usr/lib/ld-linux-x86-64.so.2 --inhibit-cache --library-path /destination/usr/lib /build/xbench.$m throw_catch > /dev/null 2>&1
        echo "TOP $m:"; callgrind_annotate --inclusive=no "$h/cg.$m.out" 2>/dev/null | grep -E '^ *[0-9,]+ ' | head -14
    done
}
phase_fixtures() {
    # Header skeletons of what the block's tests read: the runtime's two shipped files (the extensive
    # root) and two programs linked against it; readelf -D -s of each as readelf --dyn-syms of its file.
    local f=$W/fixtures && rm -rf "$f" && mkdir -p "$f"
    local src name
    # The breaker of the import and .comment checks: the same C++ program by Debian's GCC and libstdc++.
    g++ -O2 -o "$W/probes/cxxthrow-libstdcxx" "$HERE/cxxthrow.cpp" || return 1
    for src in "$W/dest.${HARDENING:-extensive}/usr/lib/libunwind.so.1.0" "$W/dest.${HARDENING:-extensive}/usr/lib/libc++.so.1.0" "$W/probes/cxxthrow" "$W/probes/rusty" "$W/probes/cxxthrow-libstdcxx"; do
        name=${src##*/}
        python3 -I "$HERE/skeleton.py" "$src" "$f/$name" || return 1
        local a b
        # Each symbol's value, type, binding, whether defined, and name with its version (a defined
        # symbol's section number names the file's own sections, which the skeleton does not keep).
        a=$(readelf -W --dyn-syms "$src" | awk 'NR>3 && $1 ~ /:$/ {print $2,$4,$5,($7=="UND"),$8}' | sort | sha256sum | cut -c1-16)
        b=$(readelf -W -D -s "$f/$name" 2>/dev/null | awk 'NR>3 && $1 ~ /:$/ {print $2,$4,$5,($7=="UND"),$8}' | sort | sha256sum | cut -c1-16)
        echo "FIXTURE $name dynsyms $a skeleton $b $( [ "$a" = "$b" ] && echo same || echo DIFFERENT) count $(readelf -W --dyn-syms "$src" | grep -c ': ')"
        harden "$f/$name"
        echo "COMMENTS $name: $(readelf -p .comment "$f/$name" 2>/dev/null | grep -o '\] .*' | tr '\n' '|')"
    done
    ls -la "$f"
}

phase_shstkctl() {
    # QA's control: the kernel asked for the shadow stack directly, by a program of the VM's own Debian
    # and by one of the root; the CPU's flag and the kernel's configuration beside it.
    grep -o -m1 -w user_shstk /proc/cpuinfo || echo "no user_shstk flag"
    grep -h X86_USER_SHADOW_STACK "/boot/config-$(uname -r)" 2>/dev/null; uname -r
    local p=$W/probes; cp "$HERE/shstkctl.c" "$p/"
    gcc -O2 -o "$p/shstkctl.debian" "$p/shstkctl.c" && echo "DEBIAN-PROGRAM $("$p/shstkctl.debian" 2>&1)"
    gcc -O2 -static -o "$p/shstkctl.static" "$p/shstkctl.c" 2>/dev/null && echo "STATIC-PROGRAM $("$p/shstkctl.static" 2>&1)"
    local bind=(--ro-bind "$W/llvm" /opt/llvm --ro-bind "$W/dest.extensive" /destination --bind "$p" /build)
    box "${bind[@]}" -- clang $RCC $PROFC -O2 -c -o /build/shstkctl.o /build/shstkctl.c && box "${bind[@]}" -- clang $RC $PROFL -o /build/shstkctl /build/shstkctl.o
    harden "$p/shstkctl"
    echo "ROOT-PROGRAM $(bwrap --unshare-all --die-with-parent --clearenv --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 --proc /proc --dev /dev --ro-bind "$W/dest.extensive" /destination --ro-bind "$p" /build \
        -- /destination/usr/lib/ld-linux-x86-64.so.2 --inhibit-cache --library-path /destination/usr/lib /build/shstkctl 2>&1)"
    # Started by its own PT_INTERP, the root's loader, not through the loader as a command.
    local rl="$RC -Wl,--dynamic-linker=/destination/usr/lib/ld-linux-x86-64.so.2 -Wl,-rpath,/destination/usr/lib"
    box "${bind[@]}" -- clang++ $rl -stdlib=libc++ -pthread $PROFL -o /build/cxxthrow.direct /build/cxxthrow.o
    box "${bind[@]}" -- clang $rl -pthread $PROFL -o /build/shstk.direct /build/shstk.o
    harden "$p/cxxthrow.direct" "$p/shstk.direct"
    for mode in on permissive off; do
        for prog in cxxthrow.direct shstk.direct; do
            echo "DIRECT $prog shstk=$mode: $(bwrap --unshare-all --die-with-parent --clearenv --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 --proc /proc --dev /dev --ro-bind "$W/dest.extensive" /destination --ro-bind "$p" /build \
                --setenv GLIBC_TUNABLES glibc.cpu.x86_shstk=$mode -- /build/$prog 2>&1 | tr '\n' ' ')"
        done
        echo "DIRECT LD_SHOW_AUXV hwcap2: $(bwrap --unshare-all --die-with-parent --clearenv --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 --proc /proc --dev /dev --ro-bind "$W/dest.extensive" /destination --ro-bind "$p" /build \
            --setenv LD_SHOW_AUXV 1 -- /build/shstk.direct 2>&1 | grep -E 'HWCAP2|AT_HWCAP2' | tr '\n' ' ')"
    done
    for mode in on permissive; do
        echo "ROOT-CXX shstk=$mode $(bwrap --unshare-all --die-with-parent --clearenv --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 --proc /proc --dev /dev --ro-bind "$W/dest.extensive" /destination --ro-bind "$p" /build \
            --setenv GLIBC_TUNABLES glibc.cpu.x86_shstk=$mode -- /destination/usr/lib/ld-linux-x86-64.so.2 --inhibit-cache --library-path /destination/usr/lib /build/cxxthrow 2>&1)"
    done
}

phase_native() {
    # The root as the process's own root: the programs by their own PT_INTERP, /lib64's loader of the
    # root, its default search path -- as an image runs them, no loader started as a command.
    local p=$W/probes r=$W/rootnative prog mode
    rm -rf "$r" && cp -a "$W/dest.extensive" "$r" && mkdir -p "$r/proc" "$r/dev" "$r/tmp" "$r/build"
    for prog in shstkctl shstk bt cxxthrow t90041 pexit rusty; do
        [ -x "$p/$prog" ] || continue
        for mode in default on permissive off; do
            local tun=(); [ "$mode" = default ] || tun=(--setenv GLIBC_TUNABLES "glibc.cpu.x86_shstk=$mode")
            echo "NATIVE $prog shstk=$mode: $(timeout 60 bwrap --unshare-all --die-with-parent --clearenv --bind "$r" / --proc /proc --dev /dev --tmpfs /tmp --ro-bind "$p" /build "${tun[@]}" -- /build/$prog 2>&1 | tr '\n' ' ' | head -c 300) exit ${PIPESTATUS[0]}"
        done
    done
    # The breaker where the shadow stack is on: an unmarked libgcc_s.so.1 dlopened.
    local u=$W/rootunmarked && rm -rf "$u" && cp -a "$r" "$u" && rm -f "$u/usr/lib/libgcc_s.so.1" && cp "$p/unmarked/libgcc_s.so.1" "$u/usr/lib/libgcc_s.so.1" && mkdir -p "$u/proc" "$u/dev" "$u/tmp" "$u/build"
    for mode in default on permissive; do
        local tun=(); [ "$mode" = default ] || tun=(--setenv GLIBC_TUNABLES "glibc.cpu.x86_shstk=$mode")
        echo "NATIVE-UNMARKED shstk shstk=$mode: $(timeout 60 bwrap --unshare-all --die-with-parent --clearenv --bind "$u" / --proc /proc --dev /dev --tmpfs /tmp --ro-bind "$p" /build "${tun[@]}" -- /build/shstk 2>&1 | tr '\n' ' ' | head -c 300)"
    done
    echo "NATIVE LDDEBUG t90041: $(timeout 60 bwrap --unshare-all --die-with-parent --clearenv --bind "$r" / --proc /proc --dev /dev --tmpfs /tmp --ro-bind "$p" /build --setenv LD_DEBUG libs -- /build/t90041 2>&1 | grep -E 'calling init|find library=libgcc_s|file=libgcc_s|file=libunwind' | sed 's/^ *[0-9]*: *//' | tr '\n' '|')"
}

phase_counts() {
    # Instructions retired, which the machine's load does not change: perf where the VM has it.
    command -v perf || { echo "NO-PERF"; ls /usr/bin/perf* 2>/dev/null; return 0; }
    local h=$W/hard i m
    for i in $(seq 1 "${ROUNDS:-5}"); do
        for m in fast extensive; do
            local r=$W/dest.$m
            local run=(bwrap --unshare-all --die-with-parent --clearenv --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 --proc /proc --dev /dev --tmpfs /tmp --ro-bind "$r" /destination --ro-bind "$h" /build --chdir /tmp --)
            local prog
            for prog in "opt -O3 -o /tmp/o.bc /build/work.bc" "llc -O2 -filetype=obj -o /tmp/o.o /build/work.bc" "xbench"; do
                local bin=${prog%% *} args=""; [ "$bin" = "$prog" ] || args=${prog#* }
                local path=/build/llvm.$m/bin/$bin; [ "$bin" = xbench ] && path=/build/xbench.$m
                local c; c=$(perf stat -x, -e instructions:u "${run[@]}" /usr/bin/env LD_LIBRARY_PATH=/destination/usr/lib $path $args 2>&1 >/dev/null | grep instructions | cut -d, -f1)
                echo "COUNT run $i $m $bin instructions $c"
            done
        done
    done
}
case "${1:-}" in
    "") for p in ${LAB_PHASES:-prep root}; do log ">>> phase $p (load $(load))"; "phase_$p"; log "<<< phase $p exit $?"; done ;;
esac
```

## run-lab.sh

```bash
#!/bin/bash
# run-lab.sh <phases> <log>: lab.sh on a build VM through vm-run.sh.
set -uo pipefail
here=$(dirname "$(realpath "$0")")
b64=$(tar -C "$here" -czf - lab.sh skeleton.py $(cd "$here" && ls *.cpp *.c *.rs 2>/dev/null | sort -u) 2>/dev/null | base64 -w0)
body="set -o pipefail; d=/srv/work/slots/\$(id -un)/llvmrt/lab; mkdir -p \$d && echo $b64 | base64 -d | tar -xzf - -C \$d && cd \$d && LAB_PHASES='$1' ROUNDS=${ROUNDS:-5} HARDENING=${HARDENING:-extensive} XBENCH_ONLY=${XBENCH_ONLY:-} bash \$d/lab.sh"
VM_RUN_TIMEOUT=${VM_RUN_TIMEOUT:-7200} nice -n 19 ~/tcc/atomos-coordination/vm-run.sh "$HOME/tcc/atomos-llvmruntimes" -- bash -c "$body" > "$2" 2>&1
echo "run-lab exit $?" >> "$2"
```

## skeleton.py

```python
# skeleton.py <in> <out>: a header skeleton of an ELF64 file, as tests/fixtures/interfaces/README.md
# makes one: the ELF header, the program headers and the bytes of the sections the loader reads for
# names, symbols, versions and protections, at their offsets; every other byte zero, and the file cut
# after its last segment (nothing the loader reads lies beyond). Then, past that end, the file's
# .comment section whole, a table of section names, and four section headers -- none, .comment, the
# dynamic segment as .dynamic, and the names -- so that what the compilers and linkers say of the file
# is read as from the file, and a reader that trusts section headers finds the dynamic section.
import struct, sys
data = open(sys.argv[1], 'rb').read()
out = bytearray(len(data))
(phoff, shoff) = struct.unpack_from('<QQ', data, 0x20)
(ehsize, phentsize, phnum, shentsize, shnum, shstrndx) = struct.unpack_from('<HHHHHH', data, 0x34)
out[0:ehsize] = data[0:ehsize]
out[phoff:phoff + phentsize * phnum] = data[phoff:phoff + phentsize * phnum]
end = phoff + phentsize * phnum
for i in range(phnum):
    p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz = struct.unpack_from('<IIQQQQ', data, phoff + i * phentsize)
    end = max(end, p_offset + p_filesz)
names_off = struct.unpack_from('<Q', data, shoff + shstrndx * shentsize + 0x18)[0]
kept = []
for i in range(shnum):
    name, typ, flags, addr, off, size = struct.unpack_from('<IIQQQQ', data, shoff + i * shentsize)
    n = data[names_off + name:data.index(b'\0', names_off + name)].decode()
    if n in ('.interp', '.gnu.hash', '.hash', '.dynsym', '.dynstr', '.gnu.version', '.gnu.version_d',
             '.gnu.version_r', '.dynamic') or n.startswith('.note'):
        out[off:off + size] = data[off:off + size]
        kept.append(n)
comment = b''
for i in range(shnum):
    name, typ, flags, addr, off, size = struct.unpack_from('<IIQQQQ', data, shoff + i * shentsize)
    if data[names_off + name:data.index(b'\0', names_off + name)] == b'.comment':
        comment = data[off:off + size]
body = bytearray(out[:end])
comment_off = len(body)
body += comment
names = b'\0.comment\0.dynamic\0.shstrtab\0'
dynamic = None
for i in range(phnum):
    p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz = struct.unpack_from('<IIQQQQ', data, phoff + i * phentsize)
    if p_type == 2:
        dynamic = (p_offset, p_vaddr, p_filesz)
names_at = len(body)
body += names
while len(body) % 8:
    body += b'\0'
table = len(body)
def header(name, typ, flags, addr, off, size, entsize, align):
    return struct.pack('<IIQQQQIIQQ', name, typ, flags, addr, off, size, 0, 0, align, entsize)
body += bytes(64)
body += header(1, 1, 0x30, 0, comment_off, len(comment), 1, 1)                  # .comment: PROGBITS, MERGE|STRINGS
body += header(10, 6, 0x3, dynamic[1], dynamic[0], dynamic[2], 16, 8)          # .dynamic: DYNAMIC, WRITE|ALLOC
body += header(19, 3, 0, 0, names_at, len(names), 0, 1)                         # .shstrtab: STRTAB
struct.pack_into('<Q', body, 0x28, table)
struct.pack_into('<HHH', body, 0x3a, 64, 4, 3)
open(sys.argv[2], 'wb').write(bytes(body))
kept.append('.comment')
print('SKELETON', sys.argv[1], len(data), '->', end, ' '.join(kept))
```

## xbench.cpp

```cpp
// The C++ library's own work: containers, strings, streams, conversions, regex, exceptions. ns per op.
// With an argument, the one kernel it names alone (for counting instructions kernel by kernel).
#include <algorithm>
#include <charconv>
#include <chrono>
#include <cstdio>
#include <format>
#include <functional>
#include <map>
#include <memory>
#include <random>
#include <regex>
#include <sstream>
#include <string>
#include <unordered_map>
#include <vector>
static double ns() { return std::chrono::duration<double, std::nano>(std::chrono::steady_clock::now().time_since_epoch()).count(); }
static volatile long sink;
static const char *only = nullptr;
// Each kernel its own function (never inlined into main), so that a throw unwinds its kernel's frame
// and not one main of every kernel: libunwind reads a frame's CFI from its function's start.
template <class F> [[gnu::noinline]] static void run(const char *name, long n, F f) { if (only && std::string(only) != name) return; double t = ns(); f(); std::printf("%s %.2f\n", name, (ns() - t) / n); }
int main(int argc, char **argv) {
    if (argc > 1) only = argv[1];
    std::mt19937 rng(42);
    std::vector<int> v(1000000); for (auto &x : v) x = (int)rng();
    run("sort_int", 1000000, [&] { auto w = v; std::sort(w.begin(), w.end()); sink += w[5]; });
    std::vector<std::string> sv(200000); for (auto &s : sv) s = std::to_string(rng()) + "_key";
    run("sort_string", 200000, [&] { auto w = sv; std::sort(w.begin(), w.end()); sink += w[5].size(); });
    run("unordered_map", 1000000, [&] { std::unordered_map<int, int> m; for (int i = 0; i < 1000000; i++) m[v[i]] = i; long s = 0; for (int i = 0; i < 1000000; i++) { auto it = m.find(v[(i * 7) % 1000000]); if (it != m.end()) s += it->second; } sink += s; });
    run("map", 300000, [&] { std::map<int, int> m; for (int i = 0; i < 300000; i++) m[v[i]] = i; sink += m.size(); });
    run("string_append_find", 200000, [&] { std::string s; for (int i = 0; i < 200000; i++) { s += "abc"; s += std::to_string(i); } sink += s.find("199999"); });
    run("ostringstream", 200000, [&] { for (int i = 0; i < 200000; i++) { std::ostringstream o; o << i << ' ' << 3.25 * i << " x"; sink += o.str().size(); } });
    run("format", 200000, [&] { for (int i = 0; i < 200000; i++) sink += std::format("{} {:.3f} {}", i, 3.25 * i, "x").size(); });
    run("to_from_chars", 1000000, [&] { char b[64]; double s = 0; for (int i = 0; i < 1000000; i++) { auto r = std::to_chars(b, b + 64, 1.0 / (i + 1)); double d; std::from_chars(b, r.ptr, d); s += d; } sink += (long)s; });
    run("regex", 20000, [&] { std::regex re("([a-z]+)_([0-9]+)"); std::smatch m; for (int i = 0; i < 20000; i++) { std::string s = "key_" + std::to_string(i); if (std::regex_match(s, m, re)) sink += m[2].length(); } });
    run("shared_ptr_copy", 10000000, [&] { auto p = std::make_shared<int>(1); for (int i = 0; i < 10000000; i++) { auto q = p; sink += *q; } });
    run("function_call", 10000000, [&] { std::function<int(int)> f = [](int x) { return x + 1; }; for (int i = 0; i < 10000000; i++) sink += f(i); });
    run("throw_catch", 100000, [&] { for (int i = 0; i < 100000; i++) { try { throw std::runtime_error("x"); } catch (const std::exception &e) { sink += e.what()[0]; } } });
    return 0;
}
```

## shstk.c

```c
/* Is the shadow stack on, and does glibc load libgcc_s.so.1 (dlopen, and pthread_cancel's unwinder)? */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
static void features(const char *when) {
    FILE *f = fopen("/proc/self/status", "r");
    char line[256];
    while (f && fgets(line, sizeof line, f))
        if (strncmp(line, "x86_Thread_features:", 20) == 0) { line[strcspn(line, "\n")] = 0; printf("%s [%s]; ", line, when); }
    if (f) fclose(f);
}
static void *sleeper(void *arg) { (void)arg; for (;;) pause(); return NULL; }
int main(void) {
    features("start");
    void *h = dlopen("libgcc_s.so.1", RTLD_NOW);
    printf("dlopen: %s; ", h ? "loaded" : dlerror());
    pthread_t t;
    pthread_create(&t, NULL, sleeper, NULL);
    pthread_cancel(t);
    void *r;
    pthread_join(t, &r);
    printf("cancel: %s; ", r == PTHREAD_CANCELED ? "joined canceled" : "other");
    features("end");
    printf("\n");
    return 0;
}
```

## bt.c

```c
/* glibc's backtrace(), which dlopens libgcc_s.so.1 for _Unwind_Backtrace. */
#include <execinfo.h>
#include <stdio.h>
__attribute__((noinline)) static int f(int n) { void *b[64]; return n ? f(n - 1) : backtrace(b, 64); }
int main(void) { printf("backtrace frames %d\n", f(10)); return 0; }
```

## cxxthrow.cpp

```cpp
// An exception thrown through frames and caught, under whatever shadow stack the process runs with.
#include <cstdio>
#include <cstring>
#include <stdexcept>
static void features(const char *when) {
    FILE *f = std::fopen("/proc/self/status", "r");
    char line[256];
    while (f && std::fgets(line, sizeof line, f))
        if (std::strncmp(line, "x86_Thread_features:", 20) == 0) { line[std::strcspn(line, "\n")] = 0; std::printf("%s [%s]; ", line, when); }
    if (f) std::fclose(f);
}
__attribute__((noinline)) static int deep(int n) { if (n == 0) throw std::runtime_error("deep"); return deep(n - 1) + 1; }
int main() {
    features("start");
    int caught = 0;
    for (int i = 0; i < 1000; i++) { try { deep(20); } catch (const std::exception &e) { caught += e.what()[0] == 'd'; } }
    std::printf("caught %d of 1000; ", caught);
    features("end");
    std::printf("\n");
    return caught == 1000 ? 0 : 1;
}
```

## t90041.cpp

```cpp
// llvm/llvm-project#90041: a std::thread cancelled while it sleeps in sleep_for (a cancellation
// point), joined; with the forced unwind running through libc++'s thread proxy.
#include <chrono>
#include <cstdio>
#include <pthread.h>
#include <thread>
int main() {
    std::thread t([] { for (;;) std::this_thread::sleep_for(std::chrono::seconds(10)); });
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    int c = pthread_cancel(t.native_handle());
    t.join();
    std::printf("90041: cancel %d, joined\n", c);
    return 0;
}
```

## pexit.cpp

```cpp
// pthread_exit from a C++ frame with a live destructor: the forced unwind runs it.
#include <cstdio>
#include <pthread.h>
static int ran;
struct Live { ~Live() { ran = 1; } };
__attribute__((noinline)) static void leave() { pthread_exit(nullptr); }
static void *body(void *) { Live live; leave(); return nullptr; }
int main() {
    pthread_t t;
    pthread_create(&t, nullptr, body, nullptr);
    pthread_join(t, nullptr);
    std::printf("pthread_exit: destructor ran %d\n", ran);
    return ran == 1 ? 0 : 1;
}
```

## rusty.rs

```rust
// A Rust panic unwound and caught: the unwinder is libgcc_s.so.1's.
fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    let caught = (0..1000).filter(|_| std::panic::catch_unwind(|| panic!("x")).is_err()).count();
    features();
    println!("rust caught {caught} of 1000");
}
fn features() {
    if let Ok(s) = std::fs::read_to_string("/proc/self/status") {
        for l in s.lines().filter(|l| l.starts_with("x86_Thread_features:")) { print!("{l}; "); }
    }
}
```

## unmarked.c

```c
/* A libgcc_s.so.1 without the shadow stack's marking, for dlopen under shadow stack (the breaker). */
int unmarked(void) { return 1; }
```

## shstkctl.c

```c
/* A positive control of the shadow stack that does not ask glibc: the kernel is asked by
   arch_prctl(ARCH_SHSTK_ENABLE, ARCH_SHSTK_SHSTK) directly, then the process reads its status.
   It never returns from main, whose return address predates the shadow stack. */
#include <stdio.h>
#include <string.h>
#include <unistd.h>
static void status(long rc) {
    FILE *f = fopen("/proc/self/status", "r");
    char line[256];
    printf("arch_prctl ARCH_SHSTK_ENABLE: %ld; ", rc);
    while (f && fgets(line, sizeof line, f))
        if (strncmp(line, "x86_Thread_features", 19) == 0) { line[strcspn(line, "\n")] = 0; printf("%s; ", line); }
    printf("\n");
    fflush(stdout);
}
int main(void) {
    long rc;
    __asm__ volatile("syscall" : "=a"(rc) : "0"(158L), "D"(0x5001L), "S"(1L) : "rcx", "r11", "memory");
    status(rc);
    _exit(0);
}
```

## Amendment of 2027-01-01: the runs of shadowstackprobe

The record's amendment of 2027-01-01 rests on three runs of the lane
shadowstackprobe through `vm-run.sh`: S1 on atomos-build19, S2 on
atomos-build3, S3 on atomos-build17 (their logs `lab1.log` to `lab3.log`
in the lane's evidence). `run-lab.sh` below packs `lab.sh` of this
method, unchanged, with `hwcaps.sh`, `status.c`, `retsmash.c`,
`dlunmarked.c` and the record's probes -- for S3 also `planc.c`,
`plancpp.cpp` and `planbreaker.c`, copies of `probe.c`, `probe.cpp` and
`breaker.c` of `crates/atomos-recipe/data/probe` at `0c22042ea20` -- and
runs `hwcaps.sh`, which reads `lab.sh` for its phases and functions and
runs the phases named: S1 and S2 `prep root passes probes shstkctl
native glibcsrc hwcaps`, S3 `prep root passes planhw`. S1 ran an earlier
`hwcaps.sh`: without `dlunmarked.c`, with the `PT_INTERP` builds linked
without `-Wl,--disable-new-dtags`, and with a `glibcsrc` that printed
`sysdeps/x86/dl-cet.c` whole, a file this glibc does not have, where
this one lists every source naming `_dl_cet` and prints each x86
`dl-cet.c`, `dl-cet.h` and `dl-prop.h` (S1's phase ended 1 there, its
other excerpts printed). S1 and S2 ran it before `phase_planhw` was
added; S3 ran it as it stands here.

### The results

S2's 170 rows. Each cell is the exit code and the state
`/proc/self/status` gave at the program's start -- "on" for
`x86_Thread_features: shstk`, "locked" for a non-empty
`x86_Thread_features_locked` (`shstk wrss` in every such row), "off" for
both empty -- and, where it differs, at its end or after its `dlopen`;
`shstkctl` reads its status after its own `arch_prctl`. A program's own
result was the same by all three starts of a setting.

`GLIBC_TUNABLES` unset:

| Program | result | loader | `PT_INTERP` | root as `/` |
|---|---|---|---|---|
| `shstk` | cancelled, joined | 0, off | 0, off | 0, off |
| `bt` | 5 frames | 0, off | 0, off | 0, off |
| `cxxthrow` | 1000 of 1000 caught | 0, off | 0, off | 0, off |
| `t90041` | cancel 0, joined | 0, off | 0, off | 0, off |
| `pexit` | destructor ran | 0, off | 0, off | 0, off |
| `retsmash` | reached the target | 2, off | 2, off | 2, off |
| `shstk.nocet` | cancelled, joined | 0, off | 0, off | 0, off |
| `dlunmarked` | loaded | 0, off | 0, off | 0, off |
| `rusty` | 1000 of 1000 caught | 0, off | 0, off | 0, off |
| `shstkctl` | arch_prctl 0 | 0, on | 0, on | 0, on |

`GLIBC_TUNABLES` `glibc.cpu.x86_shstk=on`:

| Program | result | loader | `PT_INTERP` | root as `/` |
|---|---|---|---|---|
| `shstk` | cancelled, joined | 0, off | 0, off | 0, off |
| `bt` | 5 frames | 0, off | 0, off | 0, off |
| `cxxthrow` | 1000 of 1000 caught | 0, off | 0, off | 0, off |
| `t90041` | cancel 0, joined | 0, off | 0, off | 0, off |
| `pexit` | destructor ran | 0, off | 0, off | 0, off |
| `retsmash` | reached the target | 2, off | 2, off | 2, off |
| `shstk.nocet` | cancelled, joined | 0, off | 0, off | 0, off |
| `dlunmarked` | loaded | 0, off | 0, off | 0, off |
| `rusty` | 1000 of 1000 caught | 0, off | 0, off | 0, off |
| `shstkctl` | arch_prctl 0 | 0, on | 0, on | 0, on |

`GLIBC_TUNABLES` `glibc.cpu.hwcaps=SHSTK`:

| Program | result | loader | `PT_INTERP` | root as `/` |
|---|---|---|---|---|
| `shstk` | cancelled, joined | 0, on, locked | 0, on, locked | 0, on, locked |
| `bt` | 5 frames | 0, on, locked | 0, on, locked | 0, on, locked |
| `cxxthrow` | 1000 of 1000 caught | 0, on, locked | 0, on, locked | 0, on, locked |
| `t90041` | cancel 0, joined | 0, on, locked | 0, on, locked | 0, on, locked |
| `pexit` | destructor ran | 0, on, locked | 0, on, locked | 0, on, locked |
| `retsmash` | SIGSEGV, si_code 10 | 3, on, locked | 3, on, locked | 3, on, locked |
| `shstk.nocet` | cancelled, joined | 0, off | 0, off | 0, off |
| `dlunmarked` | loaded | 0, on, locked | 0, on, locked | 0, on, locked |
| `rusty` | 1000 of 1000 caught | 0, off | 0, off | 0, off |
| `shstkctl` | arch_prctl -1 | 0, on, locked | 0, on, locked | 0, on, locked |

`GLIBC_TUNABLES` `glibc.cpu.hwcaps=SHSTK:glibc.cpu.x86_shstk=on`:

| Program | result | loader | `PT_INTERP` | root as `/` |
|---|---|---|---|---|
| `shstk` | cancelled, joined | 0, on, locked | 0, on, locked | 0, on, locked |
| `bt` | 5 frames | 0, on, locked | 0, on, locked | 0, on, locked |
| `cxxthrow` | 1000 of 1000 caught | 0, on, locked | 0, on, locked | 0, on, locked |
| `t90041` | cancel 0, joined | 0, on, locked | 0, on, locked | 0, on, locked |
| `pexit` | destructor ran | 0, on, locked | 0, on, locked | 0, on, locked |
| `retsmash` | SIGSEGV, si_code 10 | 3, on, locked | 3, on, locked | 3, on, locked |
| `shstk.nocet` | cancelled, joined | 0, off | 0, off | 0, off |
| `dlunmarked` | loaded | 0, on, locked | 0, on, locked | 0, on, locked |
| `rusty` | 1000 of 1000 caught | 0, off | 0, off | 0, off |
| `shstkctl` | arch_prctl -1 | 0, on, locked | 0, on, locked | 0, on, locked |

`GLIBC_TUNABLES` `glibc.cpu.hwcaps=SHSTK:glibc.cpu.x86_shstk=permissive`:

| Program | result | loader | `PT_INTERP` | root as `/` |
|---|---|---|---|---|
| `shstk` | cancelled, joined | 0, on | 0, on | 0, on |
| `bt` | 5 frames | 0, on | 0, on | 0, on |
| `cxxthrow` | 1000 of 1000 caught | 0, on | 0, on | 0, on |
| `t90041` | cancel 0, joined | 0, on | 0, on | 0, on |
| `pexit` | destructor ran | 0, on | 0, on | 0, on |
| `retsmash` | SIGSEGV, si_code 10 | 3, on | 3, on | 3, on |
| `shstk.nocet` | cancelled, joined | 0, off | 0, off | 0, off |
| `dlunmarked` | loaded | 0, on | 0, on | 0, on |
| `rusty` | 1000 of 1000 caught | 0, off | 0, off | 0, off |
| `shstkctl` | arch_prctl 0 | 0, on | 0, on | 0, on |

The unmarked `libgcc_s.so.1` in the root's place, through the loader
(`--library-path /unmarked`) and with the root as `/`:

| `GLIBC_TUNABLES` | program | result | loader | root as `/` |
|---|---|---|---|---|
| unset | `shstk` | `unwind-link.c:97` assertion | 134, off | 134, off |
| unset | `dlunmarked` | loaded | 0, off | 0, off |
| `glibc.cpu.x86_shstk=on` | `shstk` | `unwind-link.c:97` assertion | 134, off | 134, off |
| `glibc.cpu.x86_shstk=on` | `dlunmarked` | loaded | 0, off | 0, off |
| `glibc.cpu.hwcaps=SHSTK` | `shstk` | "libgcc_s.so.1 must be installed for pthread_cancel to work" | 134, on, locked | 134, on, locked |
| `glibc.cpu.hwcaps=SHSTK` | `dlunmarked` | "rebuild shared object with SHSTK support enabled" | 1, on, locked | 1, on, locked |
| `glibc.cpu.hwcaps=SHSTK:glibc.cpu.x86_shstk=on` | `shstk` | `unwind-link.c:97` assertion | 134, on, locked | 134, on, locked |
| `glibc.cpu.hwcaps=SHSTK:glibc.cpu.x86_shstk=on` | `dlunmarked` | loaded | 0, on, locked | 0, on, locked |
| `glibc.cpu.hwcaps=SHSTK:glibc.cpu.x86_shstk=permissive` | `shstk` | `unwind-link.c:97` assertion | 134, on | 134, on |
| `glibc.cpu.hwcaps=SHSTK:glibc.cpu.x86_shstk=permissive` | `dlunmarked` | loaded | 0, on, then off | 0, on, then off |

S1 has every loader and root-as-`/` row of S2 but those of
`dlunmarked`, 100 rows, each the same as S2's. Its 45 `PT_INTERP` rows,
linked with DT_RUNPATH: 20 exit 127 (`libm.so.6` not found), 10 exit 134
("libgcc_s.so.1 must be installed for pthread_cancel to work"), 5 exit 0
with `bt`'s 0 frames, and the 10 of `retsmash` and `shstkctl`, which
need neither library, as S2's.

S3, the toolchain's probe under three of the settings:

```text
PLANHW probe-c tunables=unset exit 0: atomos probe: glibc 2.44, thread cancelled 1, frames 5, shadow stack 0
PLANHW probe-cpp tunables=unset exit 0: atomos probe: libc++ caught 1000 of 1000, frames unwound 21000, destructor ran 1, sleeping thread cancelled 1, one unwinder 1
PLANHW probe-c tunables=glibc.cpu.hwcaps=SHSTK exit 0: atomos probe: glibc 2.44, thread cancelled 1, frames 5, shadow stack 1
PLANHW probe-cpp tunables=glibc.cpu.hwcaps=SHSTK exit 0: atomos probe: libc++ caught 1000 of 1000, frames unwound 21000, destructor ran 1, sleeping thread cancelled 1, one unwinder 1
PLANHW probe-c tunables=glibc.cpu.hwcaps=SHSTK:glibc.cpu.x86_shstk=permissive exit 0: atomos probe: glibc 2.44, thread cancelled 1, frames 5, shadow stack 1
PLANHW probe-cpp tunables=glibc.cpu.hwcaps=SHSTK:glibc.cpu.x86_shstk=permissive exit 0: atomos probe: libc++ caught 1000 of 1000, frames unwound 21000, destructor ran 1, sleeping thread cancelled 1, one unwinder 1
```

### hwcaps.sh

```bash
#!/bin/bash
# shadowstackprobe's lab (2027-01-01): measurement 0480's lab.sh, unchanged, read for its phases and
# functions; then glibc's source at the root's commit read for the shadow stack's switches, and
# 0480's probes run under glibc.cpu.hwcaps=SHSTK, alone and with glibc.cpu.x86_shstk=on and
# =permissive, through the root's loader as a command, by their own PT_INTERP, and with the root as
# /, each with the state of /proc/self/status read at its start and its end.
set -u
cd "$(dirname "$0")"
. ./lab.sh lib
export RUSTUP_TOOLCHAIN=${RUSTUP_TOOLCHAIN:-1.101.0}

phase_glibcsrc() {
    # What glibc at the root's commit says and does about the shadow stack and its switches.
    local g=$W/src/glibc
    echo "GLIBC-VERSION $(grep -E 'define (VERSION|RELEASE)' "$g/version.h" | tr '\n' ' ')"
    echo "=== NEWS (shadow stack)"; grep -n -i -B2 -A8 -E 'shadow stack|SHSTK' "$g/NEWS" | head -120
    echo "=== INSTALL (--enable-cet)"; grep -n -i -A16 -E '^.--enable-cet' "$g/INSTALL" | head -40
    echo "=== manual/tunables.texi (hwcaps, x86_shstk)"
    grep -n -i -B3 -A30 -E '@deftp Tunable glibc.cpu.(hwcaps|x86_shstk)' "$g/manual/tunables.texi" | head -120
    echo "=== files naming SHSTK"
    (cd "$g" && grep -rl -E 'SHSTK|shstk' sysdeps/x86 sysdeps/unix/sysv/linux/x86 sysdeps/unix/sysv/linux/x86_64 elf 2>/dev/null | sort)
    local f
    for f in sysdeps/x86/cpu-tunables.c sysdeps/x86/cpu-features.c sysdeps/x86/dl-cet.c sysdeps/unix/sysv/linux/x86/cpu-features.c \
        sysdeps/unix/sysv/linux/x86_64/dl-cet.h sysdeps/unix/sysv/linux/x86/dl-cet.h sysdeps/x86/dl-cet.h sysdeps/unix/sysv/linux/x86/dl-cet.c \
        sysdeps/x86/cet-control.h sysdeps/unix/sysv/linux/x86/cet-control.h sysdeps/x86/dl-procruntime.c sysdeps/x86/dl-tunables.list \
        sysdeps/x86/libc-start.h sysdeps/unix/sysv/linux/x86/include/asm/prctl.h sysdeps/unix/sysv/linux/x86_64/dl-cet.c; do
        [ -f "$g/$f" ] || continue
        echo "=== $f ($(wc -l < "$g/$f") lines): the lines naming SHSTK, CET or the tunables, with their context"
        grep -n -E -B4 -A10 'SHSTK|shstk|CET|cet_|hwcaps|feature_1|feature_control|rtld_running|_dl_cet' "$g/$f" | head -400
    done
    echo "=== every source naming _dl_cet or dl_x86_feature"
    (cd "$g" && grep -rl -E '_dl_cet|dl_x86_feature_(1|control)|cet_always_on|cet_permissive' --include='*.c' --include='*.h' --include='*.S' . | sort)
    for f in $(cd "$g" && find . -name 'dl-cet.c' -o -name 'dl-cet.h' -o -name 'cet-control.h' -o -name 'dl-prop.h' | grep -i x86 | sort); do
        echo "=== $f whole ($(wc -l < "$g/$f") lines)"; cat -n "$g/$f"
    done
}

phase_hwcaps() {
    grep -o -m1 -w user_shstk /proc/cpuinfo || echo "no user_shstk flag"
    grep -h X86_USER_SHADOW_STACK "/boot/config-$(uname -r)" 2>/dev/null; uname -r; grep -m1 'model name' /proc/cpuinfo
    local p=$W/probes r=$W/dest.extensive f cc lx
    cp "$HERE/status.c" "$HERE/retsmash.c" "$HERE/dlunmarked.c" "$p/"
    local bind=(--ro-bind "$W/llvm" /opt/llvm --ro-bind "$r" /destination --bind "$p" /build)
    # DT_RPATH, not DT_RUNPATH: the loader searches it for the dependencies of every object and for
    # glibc's own dlopen of libgcc_s.so.1, where a DT_RUNPATH serves only the program's own needs.
    local interp="-Wl,--dynamic-linker=/destination/usr/lib/ld-linux-x86-64.so.2 -Wl,-rpath,/destination/usr/lib -Wl,--disable-new-dtags"
    box "${bind[@]}" -- clang $RCC $PROFC -O2 -c -o /build/status.o /build/status.c || { log "status.o failed"; return 1; }
    box "${bind[@]}" -- clang $RCC $PROFC -O2 -fno-omit-frame-pointer -c -o /build/retsmash.o /build/retsmash.c || { log "retsmash.o failed"; return 1; }
    box "${bind[@]}" -- clang $RCC $PROFC -O2 -c -o /build/dlunmarked.o /build/dlunmarked.c || { log "dlunmarked.o failed"; return 1; }
    # The unmarked C control: shstk.c compiled by the same line with -fcf-protection=none last.
    box "${bind[@]}" -- clang $RCC $PROFC -fcf-protection=none -O2 -pthread -c -o /build/shstk.nocet.o /build/shstk.c || { log "shstk.nocet.o failed"; return 1; }
    # Each probe of 0480 from its own object as phase_probes made it, linked by the same line with
    # the status reporter beside it: <probe>.st by the system's loader path (for the root as /),
    # <probe>.dst with the root's loader as PT_INTERP (started directly over the VM's /usr).
    for f in shstk bt cxxthrow t90041 pexit retsmash shstk.nocet dlunmarked; do
        case $f in cxxthrow|t90041|pexit) cc=clang++; lx=-stdlib=libc++ ;; *) cc=clang; lx="" ;; esac
        box "${bind[@]}" -- $cc $RC $lx -pthread $PROFL -o /build/$f.st /build/$f.o /build/status.o || log "link $f.st failed"
        box "${bind[@]}" -- $cc $RC $interp $lx -pthread $PROFL -o /build/$f.dst /build/$f.o /build/status.o || log "link $f.dst failed"
    done
    box "${bind[@]}" -- clang $RC $interp $PROFL -o /build/shstkctl.dst /build/shstkctl.o || log "link shstkctl.dst failed"
    # The Rust control: rusty.rs as phase_probes builds it, the status reporter linked beside it.
    rustc --version
    rustc --edition 2021 -O -C panic=unwind -C linker="$W/llvm/bin/clang" \
        -C link-args="--target=x86_64-pc-linux-gnu --sysroot=$r -fuse-ld=lld --rtlib=compiler-rt -resource-dir=$r/usr/lib/clang/23 --unwindlib=libgcc -Wl,-z,now $p/status.o" \
        -o "$p/rusty.st" "$p/rusty.rs" || log "rusty.st failed"
    rustc --edition 2021 -O -C panic=unwind -C linker="$W/llvm/bin/clang" \
        -C link-args="--target=x86_64-pc-linux-gnu --sysroot=$r -fuse-ld=lld --rtlib=compiler-rt -resource-dir=$r/usr/lib/clang/23 --unwindlib=libgcc -Wl,-z,now -Wl,--dynamic-linker=/destination/usr/lib/ld-linux-x86-64.so.2 -Wl,-rpath,/destination/usr/lib -Wl,--disable-new-dtags $p/status.o" \
        -o "$p/rusty.dst" "$p/rusty.rs" || log "rusty.dst failed"
    for f in shstk bt cxxthrow t90041 pexit retsmash shstk.nocet dlunmarked rusty; do harden "$p/$f.st" "$p/$f.dst"; done
    harden "$p/shstkctl" "$p/shstkctl.dst" "$p/status.o" "$p/unmarked/libgcc_s.so.1" "$r/usr/lib/ld-linux-x86-64.so.2" "$r/usr/lib/libc.so.6" \
        "$(readlink -f "$r/usr/lib/libunwind.so.1")" "$(readlink -f "$r/usr/lib/libc++.so.1")"
    # The roots: the root's libraries, and the same with the unmarked libgcc_s.so.1 (phase_probes' breaker).
    local unm=$W/hw.unmarkedlib && rm -rf "$unm" && cp -a "$r/usr/lib" "$unm" && rm -f "$unm/libgcc_s.so.1" && cp "$p/unmarked/libgcc_s.so.1" "$unm/libgcc_s.so.1"
    local nr=$W/hw.rootnative && rm -rf "$nr" && cp -a "$r" "$nr" && mkdir -p "$nr/proc" "$nr/dev" "$nr/tmp" "$nr/build"
    local nu=$W/hw.rootunmarked && rm -rf "$nu" && cp -a "$nr" "$nu" && rm -f "$nu/usr/lib/libgcc_s.so.1" && cp "$p/unmarked/libgcc_s.so.1" "$nu/usr/lib/libgcc_s.so.1"
    local over=(bwrap --unshare-all --die-with-parent --clearenv --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 --proc /proc --dev /dev
        --ro-bind "$r" /destination --ro-bind "$p" /build --ro-bind "$unm" /unmarked)
    local tuns=("" "glibc.cpu.x86_shstk=on" "glibc.cpu.hwcaps=SHSTK" "glibc.cpu.hwcaps=SHSTK:glibc.cpu.x86_shstk=on" "glibc.cpu.hwcaps=SHSTK:glibc.cpu.x86_shstk=permissive")
    local t tun out rc how prog
    for t in "${tuns[@]}"; do
        tun=(); [ -z "$t" ] || tun=(--setenv GLIBC_TUNABLES "$t")
        echo "--- GLIBC_TUNABLES=${t:-unset}"
        # What the root's glibc says it set up: its loader's diagnostics under the same tunables.
        echo "DIAG loader tunables=${t:-unset}: $(timeout 60 "${over[@]}" "${tun[@]}" -- /destination/usr/lib/ld-linux-x86-64.so.2 --list-diagnostics 2>&1 \
            | grep -i -E 'feature_1|feature_control|shstk|cet|hwcap|tunables|x86\.cpu_features\.(isa_1|preferred)' | tr '\n' ' ' | head -c 2500)"
        for prog in shstk bt cxxthrow t90041 pexit retsmash shstk.nocet dlunmarked rusty shstkctl; do
            local st=$prog.st; [ "$prog" = shstkctl ] && st=shstkctl
            [ -x "$p/$st" ] || { echo "MISSING $st"; continue; }
            out=$(timeout 60 "${over[@]}" "${tun[@]}" -- /destination/usr/lib/ld-linux-x86-64.so.2 --inhibit-cache --library-path /destination/usr/lib /build/$st 2>&1); rc=$?
            echo "RUN loader $prog tunables=${t:-unset} exit $rc: $(echo "$out" | tr '\n' ' ' | head -c 700)"
            out=$(timeout 60 "${over[@]}" "${tun[@]}" -- /build/$prog.dst 2>&1); rc=$?
            echo "RUN direct $prog tunables=${t:-unset} exit $rc: $(echo "$out" | tr '\n' ' ' | head -c 700)"
            out=$(timeout 60 bwrap --unshare-all --die-with-parent --clearenv --bind "$nr" / --proc /proc --dev /dev --tmpfs /tmp --ro-bind "$p" /build "${tun[@]}" -- /build/$st 2>&1); rc=$?
            echo "RUN native $prog tunables=${t:-unset} exit $rc: $(echo "$out" | tr '\n' ' ' | head -c 700)"
        done
        # The breaker: libgcc_s.so.1 unmarked, dlopened by shstk and by glibc's cancellation.
        out=$(timeout 60 "${over[@]}" "${tun[@]}" -- /destination/usr/lib/ld-linux-x86-64.so.2 --inhibit-cache --library-path /unmarked /build/shstk.st 2>&1); rc=$?
        echo "RUN loader-unmarked-libgcc_s shstk tunables=${t:-unset} exit $rc: $(echo "$out" | tr '\n' ' ' | head -c 700)"
        out=$(timeout 60 bwrap --unshare-all --die-with-parent --clearenv --bind "$nu" / --proc /proc --dev /dev --tmpfs /tmp --ro-bind "$p" /build "${tun[@]}" -- /build/shstk.st 2>&1); rc=$?
        echo "RUN native-unmarked-libgcc_s shstk tunables=${t:-unset} exit $rc: $(echo "$out" | tr '\n' ' ' | head -c 700)"
        out=$(timeout 60 "${over[@]}" "${tun[@]}" -- /destination/usr/lib/ld-linux-x86-64.so.2 --inhibit-cache --library-path /unmarked /build/dlunmarked.st 2>&1); rc=$?
        echo "RUN loader-unmarked-libgcc_s dlunmarked tunables=${t:-unset} exit $rc: $(echo "$out" | tr '\n' ' ' | head -c 700)"
        out=$(timeout 60 bwrap --unshare-all --die-with-parent --clearenv --bind "$nu" / --proc /proc --dev /dev --tmpfs /tmp --ro-bind "$p" /build "${tun[@]}" -- /build/dlunmarked.st 2>&1); rc=$?
        echo "RUN native-unmarked-libgcc_s dlunmarked tunables=${t:-unset} exit $rc: $(echo "$out" | tr '\n' ' ' | head -c 700)"
        # The VM's own Debian glibc under the same tunables: its grep reading its own status.
        echo "DEBIAN grep tunables=${t:-unset}: $(env -i ${t:+GLIBC_TUNABLES=$t} /usr/bin/grep -h x86_Thread /proc/self/status | tr '\n' ' ')"
    done
    echo "DEBIAN glibc $(/usr/lib/x86_64-linux-gnu/libc.so.6 | head -1); grep marks: $(readelf -nW /usr/bin/grep | grep 'x86 feature' | tr -s ' ' | tr '\n' ' ')"
    echo "DEBIAN libc marks: $(readelf -nW /usr/lib/x86_64-linux-gnu/libc.so.6 | grep 'x86 feature' | tr -s ' ' | tr '\n' ' '); ld.so marks: $(readelf -nW /usr/lib64/ld-linux-x86-64.so.2 | grep 'x86 feature' | tr -s ' ' | tr '\n' ' ')"
}

phase_planhw() {
    # The toolchain's own probe (crates/atomos-recipe/data/probe of the measured tree), built by
    # phase_planprobes with exactly the plan's lines, run by the root's loader under each tunable.
    phase_planprobes
    local p=$W/planprobes r=$W/dest.extensive t prog out rc
    local tuns=("" "glibc.cpu.hwcaps=SHSTK" "glibc.cpu.hwcaps=SHSTK:glibc.cpu.x86_shstk=permissive")
    for t in "${tuns[@]}"; do
        local tun=(); [ -z "$t" ] || tun=(--setenv GLIBC_TUNABLES "$t")
        for prog in probe-c probe-cpp; do
            out=$(timeout 120 bwrap --unshare-all --die-with-parent --clearenv --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 --proc /proc --dev /dev \
                --ro-bind "$r" /destination --ro-bind "$p" /build "${tun[@]}" -- /destination/usr/lib/ld-linux-x86-64.so.2 --inhibit-cache --library-path /destination/usr/lib /build/$prog 2>&1); rc=$?
            echo "PLANHW $prog tunables=${t:-unset} exit $rc: $(echo "$out" | tr '\n' ' ' | head -c 600)"
        done
    done
}

for ph in ${LAB_PHASES:-hwcaps}; do
    log ">>> phase $ph (load $(load))"
    "phase_$ph"; rc=$?
    log "<<< phase $ph exit $rc"
    case $ph in prep|root|passes) [ "$rc" = 0 ] || { log "stopping: $ph failed"; exit 1; } ;; esac
done
```

### run-lab.sh of the amendment

```bash
#!/bin/bash
# run-lab.sh <phases> <log>: hwcaps.sh (with 0480's lab.sh) on a build VM through vm-run.sh.
set -uo pipefail
here=$(dirname "$(realpath "$0")")
b64=$(tar -C "$here" -czf - lab.sh hwcaps.sh skeleton.py $(cd "$here" && ls *.cpp *.c *.rs 2>/dev/null | sort -u) | base64 -w0)
body="set -o pipefail; d=/srv/work/slots/\$(id -un)/llvmrt/lab; mkdir -p \$d && echo $b64 | base64 -d | tar -xzf - -C \$d && cd \$d && J=\${CARGO_BUILD_JOBS:-48} LAB_PHASES='$1' HARDENING=extensive bash \$d/hwcaps.sh"
VM_RUN_TIMEOUT=${VM_RUN_TIMEOUT:-9000} timeout 9600 nice -n 19 ~/tcc/atomos-coordination/vm-run.sh "$HOME/tcc/atomos-shadowstackprobe" -- bash -c "$body" > "$2" 2>&1
echo "run-lab exit $?" >> "$2"
```

### status.c

```c
/* The process's shadow-stack state as the kernel reports it in /proc/self/status, read at the
   program's start (a constructor, after the loader's CET set-up) and at its end (a destructor):
   both lines, x86_Thread_features and x86_Thread_features_locked. Linked beside a probe's own
   object, it changes nothing the probe does. */
#include <stdio.h>
#include <string.h>
static void report(const char *when) {
    FILE *f = fopen("/proc/self/status", "r");
    char line[256];
    while (f && fgets(line, sizeof line, f))
        if (strncmp(line, "x86_Thread_features", 19) == 0) { line[strcspn(line, "\n")] = 0; fprintf(stderr, "STATUS[%s] %s; ", when, line); }
    if (f) fclose(f);
}
__attribute__((constructor)) static void at_start(void) { report("start"); }
__attribute__((destructor)) static void at_end(void) { report("end"); }
```

### retsmash.c

```c
/* Does the shadow stack protect a return address? A function overwrites its own return address
   with another function's. Without a shadow stack the return goes there ("reached"), exit 2;
   with one the processor refuses the return (#CP) and the kernel sends SIGSEGV with si_code
   SEGV_CPERR (10), exit 3. Built with the frame pointer, so that the return address lies one
   word above it; the target only writes and exits, as it is entered with the stack misaligned. */
#define _GNU_SOURCE
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
static void say(const char *s) { (void)!write(1, s, strlen(s)); }
static void on_segv(int sig, siginfo_t *si, void *ctx) {
    (void)sig; (void)ctx;
    char b[96];
    int n = snprintf(b, sizeof b, "SIGSEGV si_code %d (SEGV_CPERR is 10)\n", si->si_code);
    (void)!write(1, b, (size_t)n);
    _exit(3);
}
static void target(void) { say("return address replaced: control reached the target\n"); _exit(2); }
__attribute__((noinline)) static void victim(void) {
    void *volatile *ra = (void *volatile *)__builtin_frame_address(0) + 1;
    *ra = (void *)target;
}
int main(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = on_segv;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSEGV, &sa, NULL);
    say("victim: ");
    victim();
    say("returned normally\n");
    return 1;
}
```

### dlunmarked.c

```c
/* What glibc does when libgcc_s.so.1 is dlopened under the process's shadow stack: dlopen's
   answer (dlerror when it refuses) and the state of /proc/self/status after it, written to
   stderr unbuffered, so that nothing is lost if the process ends abnormally afterwards. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>
static void features(const char *when) {
    FILE *f = fopen("/proc/self/status", "r");
    char line[256];
    while (f && fgets(line, sizeof line, f))
        if (strncmp(line, "x86_Thread_features", 19) == 0) { line[strcspn(line, "\n")] = 0; fprintf(stderr, "%s [%s]; ", line, when); }
    if (f) fclose(f);
}
int main(void) {
    void *h = dlopen("libgcc_s.so.1", RTLD_NOW);
    fprintf(stderr, "dlopen libgcc_s.so.1: %s; ", h ? "loaded" : dlerror());
    features("after dlopen");
    fprintf(stderr, "\n");
    return h ? 0 : 1;
}
```
