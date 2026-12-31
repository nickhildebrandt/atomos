# 0571 -- the method: scripts as they ran

Each ran through `vm-run.sh` on a build VM, in a scratch directory of the
block's own target (`target/ldm`), never on the workstation: `build.sh` and
`measure.sh` and `measure2.sh` on atomos-build12; `measure4.sh` -- the block's
tests, then `build.sh` again from nothing and the call chains, three
scripts run as one, so that a second `#!/bin/bash` stands inside it -- on
atomos-build8, where the VMs' choice of host had put the block. The bench
command is 05-benchcommand's, built from its commit efbc9b84f26 (handed, not
on develop) by `build.sh`. Each arm differs from `base` in one flag alone.

## build.sh

```bash
#!/bin/bash
# linkdefaults measurement, stage "build": OpenSSL 3.5.10, systemd v263 and
# Mesa 26.3.3, each in three arms that differ in one flag alone:
#   base  the profile as this block leaves it (the line's common part with
#         -Wformat -Werror=format-security and --hash-style=gnu)
#   fp    base + -fno-omit-frame-pointer -mno-omit-leaf-frame-pointer
#   relr  base + -Wl,-z,pack-relative-relocs
# Compiler: Debian's Clang 19.1.7 with LLD 19 (the build VMs'), standing in
# for M24.5's official Clang, as measurement 0449 did. Sources held to the
# recipes' SHA-256.
set -u
BLOCK=/srv/work/blocks/atomos-linkdefaults
W=$BLOCK/target/ldm
mkdir -p "$W"/dl "$W"/src "$W"/tools "$W"/deps "$W"/arms
cd "$W" || exit 2
exec > >(tee -a "$W/build.log") 2>&1
echo "== $(date -u +%FT%TZ) $(hostname) load: $(cut -d' ' -f1-3 /proc/loadavg)"

fetch() { # name url sha256
  local f="dl/$1.tar"
  [ -s "$f" ] || curl -fsSL --retry 3 -o "$f" "$2" || { echo "FETCH-FAIL $1"; return 1; }
  local got; got=$(sha256sum "$f" | cut -d' ' -f1)
  if [ -n "$3" ] && [ "$got" != "$3" ]; then echo "SHA-MISMATCH $1 $got"; rm -f "$f"; return 1; fi
  echo "OK $1 $got"
  [ -d "src/$1" ] || { mkdir -p "src/$1" && tar -xf "$f" -C "src/$1" --strip-components=1; }
}
fetch openssl https://github.com/openssl/openssl/releases/download/openssl-3.5.10/openssl-3.5.10.tar.gz 809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03 || exit 3
fetch systemd https://github.com/systemd/systemd/archive/refs/tags/v263.tar.gz 0749f85aab882f95d0125077682276e4b3553af9e818ac10a8e16844f46c6851 || exit 3
fetch mesa https://archive.mesa3d.org/mesa-26.3.3.tar.xz 36d5dd6f96244ceb3ab27e93cd20da63c8c57800151d032955d4d7adc81df025 || exit 3
fetch util-linux https://www.kernel.org/pub/linux/utils/util-linux/v2.42/util-linux-2.42.4.tar.xz fbd62a100ab7bb8746ba0661255c3c48185b1e9021507c624da01fbc696330ec || exit 3
# gperf: a build tool of systemd's alone, which the build VMs lack; its
# digest is recorded, not held (no recipe pins it).
fetch gperf https://ftp.gnu.org/gnu/gperf/gperf-3.1.tar.gz "" || exit 3

export CC=clang-19 CXX=clang++-19
J=$(nproc)
# The build tools systemd needs, laid apart: gperf, and libmount's headers.
if [ ! -x tools/bin/gperf ]; then
  (cd src/gperf && CC=gcc CXX=g++ ./configure --prefix="$W/tools" >/dev/null && make -j"$J" >/dev/null && make install >/dev/null) || { echo "GPERF-FAIL"; exit 4; }
fi
if [ ! -e deps/lib/pkgconfig/mount.pc ]; then
  (mkdir -p src/util-linux/b && cd src/util-linux/b && CC=gcc ../configure --prefix="$W/deps" --disable-all-programs --enable-libmount --enable-libblkid --disable-nls --without-python --without-systemd >/dev/null && make -j"$J" >/dev/null && make install >/dev/null) || { echo "LIBMOUNT-FAIL"; exit 4; }
fi
export PATH="$W/tools/bin:$PATH"

COMMON="-march=x86-64-v3 -g -D_FORTIFY_SOURCE=3 -fstack-protector-strong -fstack-clash-protection -fcf-protection=full -ftrivial-auto-var-init=zero -fstrict-flex-arrays=3 -ffunction-sections -fdata-sections -Wformat -Werror=format-security"
LINK="-fuse-ld=lld -Wl,-z,relro,-z,now,-z,noexecstack -Wl,--as-needed -Wl,--gc-sections -Wl,--hash-style=gnu"

for arm in base fp relr; do
  extra_c=""; extra_l=""
  case $arm in
    fp) extra_c="-fno-omit-frame-pointer -mno-omit-leaf-frame-pointer" ;;
    relr) extra_l="-Wl,-z,pack-relative-relocs" ;;
  esac
  A="$W/arms/$arm"; mkdir -p "$A"
  echo "== arm $arm $(date -u +%T) load: $(cut -d' ' -f1-3 /proc/loadavg)"
  # OpenSSL: its release's -O3 first (the recipe's release flags).
  if [ ! -x "$A/openssl/bin/openssl" ]; then
    rm -rf "$A/openssl-build"; cp -a src/openssl "$A/openssl-build"
    ( cd "$A/openssl-build" && CFLAGS="-O3 $COMMON $extra_c" CXXFLAGS="-O3 $COMMON $extra_c" LDFLAGS="$LINK $extra_l" \
        ./Configure linux-x86_64 shared no-tests no-docs --prefix="$A/openssl" --libdir=lib >/dev/null \
      && make -j"$J" build_sw >"$A/openssl-make.log" 2>&1 && make install_sw >/dev/null ) \
      && echo "BUILT openssl $arm" || { echo "BUILD-FAIL openssl $arm"; tail -30 "$A/openssl-make.log"; }
  fi
  # systemd: meson's release, no auto feature (as the recipe), the tools measured.
  if [ ! -x "$A/systemd-build/systemd-hwdb" ]; then
    rm -rf "$A/systemd-build"
    ( PKG_CONFIG_PATH="$W/deps/lib/pkgconfig" CFLAGS="$COMMON $extra_c" CXXFLAGS="$COMMON $extra_c" LDFLAGS="$LINK $extra_l -Wl,-rpath,$W/deps/lib" \
        meson setup "$A/systemd-build" src/systemd --buildtype=release -Dauto_features=disabled -Dmode=release -Dtests=false -Dinstall-tests=false >"$A/systemd-setup.log" 2>&1 \
      && ninja -C "$A/systemd-build" systemd-hwdb udevadm journalctl systemd-analyze >"$A/systemd-make.log" 2>&1 ) \
      && echo "BUILT systemd $arm" || { echo "BUILD-FAIL systemd $arm"; tail -40 "$A/systemd-setup.log" "$A/systemd-make.log"; }
  fi
  # Mesa: meson's release; the GLSL compiler, Mesa's shader compiler front
  # end, as its own program.
  if [ ! -x "$A/mesa-build/src/compiler/glsl/glsl_compiler" ]; then
    rm -rf "$A/mesa-build"
    ( CFLAGS="$COMMON $extra_c" CXXFLAGS="$COMMON $extra_c" LDFLAGS="$LINK $extra_l" \
        meson setup "$A/mesa-build" src/mesa --buildtype=release -Dauto_features=disabled -Dgallium-drivers=softpipe -Dvulkan-drivers= -Dplatforms= -Dglx=disabled -Degl=disabled -Dgbm=disabled -Dgles1=disabled -Dgles2=disabled -Dllvm=disabled -Dtools=glsl -Dvideo-codecs= >"$A/mesa-setup.log" 2>&1 \
      && ninja -C "$A/mesa-build" src/compiler/glsl/glsl_compiler >"$A/mesa-make.log" 2>&1 ) \
      && echo "BUILT mesa $arm" || { echo "BUILD-FAIL mesa $arm"; tail -40 "$A/mesa-setup.log" "$A/mesa-make.log"; }
  fi
done
echo "== built $(date -u +%T)"
for arm in base fp relr; do for f in arms/$arm/openssl/bin/openssl arms/$arm/openssl/lib/libcrypto.so.3 arms/$arm/openssl/lib/libssl.so.3 arms/$arm/systemd-build/src/shared/libsystemd-shared-263.so arms/$arm/systemd-build/systemd-hwdb arms/$arm/mesa-build/src/compiler/glsl/glsl_compiler; do [ -e "$f" ] && printf '%s\t%s\t%s\n' "$arm" "$(stat -c %s "$f")" "$f"; done; done
# The benchcommand tool (05-benchcommand, efbc9b84f26), built from its commit.
if [ ! -x bench/target/tooling/atomos-xtask ]; then
  if git -C "$BLOCK" cat-file -e 'efbc9b84f26^{commit}' 2>/dev/null; then
    rm -rf bench; mkdir bench && git -C "$BLOCK" archive efbc9b84f26 | tar -x -C bench \
      && (cd bench && CARGO_TARGET_DIR="$W/bench/target" nice cargo build --locked --profile tooling -p atomos-xtask >"$W/bench-build.log" 2>&1) \
      && echo "BUILT bench" || { echo "BENCH-BUILD-FAIL"; tail -30 "$W/bench-build.log"; }
  else
    echo "BENCH-COMMIT-ABSENT"
  fi
fi
echo "== end $(date -u +%T)"
```

## measure.sh

```bash
#!/bin/bash
# linkdefaults measurement, stage "measure": facts, sizes, instructions,
# call chains, and the bench's verdicts (05-benchcommand's tool, built from
# efbc9b84f26 in build.sh), for the arms base, fp and relr of build.sh.
set -u
BLOCK=/srv/work/blocks/atomos-linkdefaults
W=$BLOCK/target/ldm
cd "$W" || exit 2
OUT=$W/out; rm -rf "$OUT"; mkdir -p "$OUT" "$W/in"
exec > >(tee "$OUT/measure.log") 2>&1
echo "== $(date -u +%FT%TZ) $(hostname) nproc $(nproc) load: $(cut -d' ' -f1-3 /proc/loadavg)"
grep -m1 'model name' /proc/cpuinfo
BENCH=$W/bench/target/tooling/atomos-xtask
T=$(mktemp -d -p "$W")

echo "== facts: the linkers' own hash style"
printf 'int f(void){return 1;}\n' > "$T/f.c"; clang-19 -fPIC -c "$T/f.c" -o "$T/f.o"
ld.lld-19 -shared "$T/f.o" -o "$T/lld.so"; printf 'lld default: '; readelf -d "$T/lld.so" | grep -o -E '\((GNU_)?HASH\)' | tr '\n' ' '; echo
ld.bfd -shared "$T/f.o" -o "$T/bfd.so"; printf 'bfd default: '; readelf -d "$T/bfd.so" | grep -o -E '\((GNU_)?HASH\)' | tr '\n' ' '; echo
echo "== facts: Debian GCC's and Clang's own defaults (the breakers' ground)"
printf 'int g(const char *s){char b[64]; __builtin_strcpy(b,s); return b[0];}\n' > "$T/g.c"
for c in gcc clang-19; do printf '%s: ' $c; $c -O2 -c "$T/g.c" -o "$T/g.o" && { readelf -n "$T/g.o" | grep -o 'IBT\|SHSTK' | tr '\n' ' '; nm "$T/g.o" | grep -c __stack_chk_fail; }; done
printf 'int main(void){ return undeclared(); }\n' > "$T/i.c"
for c in gcc clang-19; do printf '%s implicit declaration: ' $c; $c -c "$T/i.c" -o /dev/null 2>&1 | grep -o -m1 'error\|warning'; done
printf 'int main(void){ int *p = 0; long *q = p; return (int)(long)q; }\n' > "$T/p.c"
for c in gcc clang-19; do printf '%s incompatible pointers: ' $c; $c -c "$T/p.c" -o /dev/null 2>&1 | grep -o -m1 'error\|warning'; done
printf 'int main(void){ int i = (char *)0; return i; }\n' > "$T/n.c"
for c in gcc clang-19; do printf '%s int conversion: ' $c; $c -c "$T/n.c" -o /dev/null 2>&1 | grep -o -m1 'error\|warning'; done

echo "== facts: llvm-objcopy's separation as debug.rs asks it"
L=arms/base/openssl/lib/libssl.so.3
cp "$L" "$T/s.so"
llvm-objcopy-19 --only-keep-debug --compress-debug-sections=zstd "$T/s.so" "$T/s.so.debug" && echo "keep: ok"
llvm-objcopy-19 --strip-all --keep-section=.comment --add-gnu-debuglink="$T/s.so.debug" "$T/s.so" && echo "strip: ok"
printf 'stripped sections: '; readelf -S -W "$T/s.so" | grep -o -E '\.(symtab|comment|gnu_debuglink|dynsym|debug_info)' | sort -u | tr '\n' ' '; echo
printf 'debug file sections: '; readelf -S -W "$T/s.so.debug" | grep -o -E '\.(symtab|debug_info|debug_line)' | sort -u | tr '\n' ' '; echo
printf 'debug compressed: '; readelf -t -W "$T/s.so.debug" | grep -c ZSTD
readelf -s -W "$T/s.so.debug" | grep -c ' FUNC ' | sed 's/^/debug file FUNC symbols: /'
readelf -d "$T/s.so" | grep -c NEEDED | sed 's/^/stripped NEEDED: /'
nm -D "$T/s.so" | grep -c ' T ' | sed 's/^/stripped exports: /'

echo "== sizes (file bytes after llvm-objcopy --strip-all; and .rela.dyn/.relr.dyn)"
files="openssl/bin/openssl openssl/lib/libcrypto.so.3 openssl/lib/libssl.so.3 systemd-build/src/shared/libsystemd-shared-263.so systemd-build/systemd-hwdb systemd-build/udevadm systemd-build/journalctl systemd-build/systemd-analyze mesa-build/src/compiler/glsl/glsl_compiler"
for arm in base fp relr; do
  for f in $files; do
    p=arms/$arm/$f; [ -e "$p" ] || { echo "MISSING $p"; continue; }
    llvm-objcopy-19 --strip-all "$p" "$T/x"
    rela=$(readelf -S -W "$p" | awk '$2==".rela.dyn"{print strtonum("0x"$6)}'); relr=$(readelf -S -W "$p" | awk '$2==".relr.dyn"{print strtonum("0x"$6)}')
    printf 'size\t%s\t%s\t%s\trela=%s\trelr=%s\n' "$arm" "$f" "$(stat -c %s "$T/x")" "${rela:-0}" "${relr:-0}"
  done
done
echo "== the symbol rule: strip-debug against strip-all, and the debug file by compression (base)"
for f in $files; do
  p=arms/base/$f
  llvm-objcopy-19 --strip-debug "$p" "$T/a"; llvm-objcopy-19 --strip-all --keep-section=.comment "$p" "$T/b"
  llvm-objcopy-19 --only-keep-debug "$p" "$T/d0"; llvm-objcopy-19 --only-keep-debug --compress-debug-sections=zlib "$p" "$T/dz"; llvm-objcopy-19 --only-keep-debug --compress-debug-sections=zstd "$p" "$T/ds"
  printf 'symtab\t%s\tstrip-debug=%s\tstrip-all=%s\tdebug-none=%s\tdebug-zlib=%s\tdebug-zstd=%s\n' "$f" "$(stat -c %s "$T/a")" "$(stat -c %s "$T/b")" "$(stat -c %s "$T/d0")" "$(stat -c %s "$T/dz")" "$(stat -c %s "$T/ds")"
done
s=$(date +%s.%N); for f in $files; do llvm-objcopy-19 --only-keep-debug --compress-debug-sections=zlib "arms/base/$f" "$T/dz"; done; e=$(date +%s.%N); echo "zlib all: $(echo "$e - $s" | bc) s"
s=$(date +%s.%N); for f in $files; do llvm-objcopy-19 --only-keep-debug --compress-debug-sections=zstd "arms/base/$f" "$T/ds"; done; e=$(date +%s.%N); echo "zstd all: $(echo "$e - $s" | bc) s"

echo "== inputs"
for i in $(seq 40); do cat /etc/ssl/certs/ca-certificates.crt; done > in/bundle.pem
for i in $(seq 4); do cat /etc/ssl/certs/ca-certificates.crt; done > in/bundle-small.pem
grep -c 'BEGIN CERT' in/bundle.pem
rm -rf in/hwdb; mkdir -p in/hwdb/usr/lib/udev/hwdb.d in/hwdb/etc/udev; cp src/systemd/hwdb.d/*.hwdb in/hwdb/usr/lib/udev/hwdb.d/; du -sh in/hwdb
python3 - "$W/in" <<'PY'
import sys, random
r = random.Random(20261231)
d = sys.argv[1]
for n in range(6):
    lines = ["#version 460", "layout(location = 0) out vec4 colour;", "uniform sampler2D image;", "uniform vec4 weights[64];"]
    for k in range(120):
        a, b = r.randint(2, 9), r.randint(2, 9)
        lines.append(f"vec4 f{k}(vec4 v, float t) {{")
        lines.append("  vec4 s = v;")
        lines.append(f"  for (int i = 0; i < {a}; i++) {{ s = s * weights[(i + {k}) % 64] + sin(s * t + float(i)); if (s.x > {b}.0) s = normalize(s); }}")
        lines.append(f"  return mix(s, texture(image, s.xy * {b}.0), clamp(t, 0.0, 1.0));")
        lines.append("}")
    lines.append("void main() {")
    lines.append("  vec4 v = vec4(gl_FragCoord.xy, 0.5, 1.0);")
    for k in range(120):
        lines.append(f"  v = f{k}(v, {r.random():.4f});")
    lines.append("  colour = v;")
    lines.append("}")
    open(f"{d}/shader{n}.frag", "w").write("\n".join(lines) + "\n")
PY
ls in/*.frag | wc -l

cmd() { # arm scenario [small]
  local A=$W/arms/$1
  case $2 in
    openssl) echo env LD_LIBRARY_PATH=$A/openssl/lib $A/openssl/bin/openssl crl2pkcs7 -nocrl -certfile $W/in/bundle${3:+-small}.pem -print_certs -text -out /dev/null ;;
    systemd) echo $A/systemd-build/systemd-hwdb --root=$W/in/hwdb update ;;
    mesa) if [ -n "${3:-}" ]; then echo $A/mesa-build/src/compiler/glsl/glsl_compiler --version 460 $W/in/shader0.frag; else echo $A/mesa-build/src/compiler/glsl/glsl_compiler --version 460 $W/in/shader0.frag $W/in/shader1.frag $W/in/shader2.frag $W/in/shader3.frag $W/in/shader4.frag $W/in/shader5.frag; fi ;;
  esac
}
echo "== each scenario once, timed (base)"
for sc in openssl systemd mesa; do
  c=$(cmd base $sc); /usr/bin/time -f "$sc: %e s %U user, exit %x" $c > "$T/o" 2>"$T/e"; tail -1 "$T/e"; head -c 300 "$T/o" | head -3
done

echo "== instructions retired (cachegrind, no cache simulation; smaller inputs)"
for sc in openssl systemd mesa; do for arm in base fp relr; do
  c=$(cmd $arm $sc small)
  n=$(valgrind --tool=cachegrind --cache-sim=no --cachegrind-out-file=/dev/null $c 2>&1 >/dev/null | awk '/I *refs:/{gsub(",","",$NF); print $NF}')
  printf 'instructions\t%s\t%s\t%s\n' "$sc" "$arm" "$n"
done; done

echo "== call chains by frame pointers (perf, cpu-clock:u)"
for sc in openssl systemd mesa; do for arm in base fp; do
  c=$(cmd $arm $sc)
  if perf record -q -e cpu-clock:u -F 1999 --call-graph fp -o "$T/p.data" -- $c >/dev/null 2>"$T/perf.err"; then
    perf script -i "$T/p.data" 2>/dev/null | awk -v sc=$sc -v arm=$arm '
      /^$/ { if (n) { total++; if (whole) reached++ } n=0; whole=0; next }
      { n++; if ($2 ~ /^(main|__libc_start_call_main|__libc_start_main)/ || $0 ~ / main\+| main \(/) whole=1 }
      END { if (n) { total++; if (whole) reached++ } printf "chains\t%s\t%s\tsamples=%d\treach-main=%d\t%.1f%%\n", sc, arm, total, reached, (total? 100*reached/total : 0) }'
  else
    echo "PERF-FAIL $sc $arm: $(head -3 "$T/perf.err" | tr '\n' ' ')"
  fi
done; done

echo "== the bench (05-benchcommand's bench command, efbc9b84f26): A/A, then A/B"
judge() { # name a-arm b-arm scenario
  local into=$OUT/bench/$1
  local args=(bench command --name "$1" --into "$into" --least 1 --rounds 12)
  for w in $(cmd $2 $4); do args+=(--a "$w"); done
  for w in $(cmd $3 $4); do args+=(--b "$w"); done
  "$BENCH" "${args[@]}" > "$OUT/bench-$1.said" 2>&1; local rc=$?
  echo "bench $1 exit $rc load: $(cut -d' ' -f1-3 /proc/loadavg)"
  [ -f "$into/verdicts.tsv" ] && sed 's/^/  /' "$into/verdicts.tsv" || tail -5 "$OUT/bench-$1.said"
}
for sc in openssl systemd mesa; do
  judge "$sc-aa" base base $sc
  judge "$sc-fp" base fp $sc
  judge "$sc-relr" base relr $sc
done
rm -rf "$T"
echo "== end $(date -u +%T) load: $(cut -d' ' -f1-3 /proc/loadavg)"
cd "$OUT" && tar -czf "$W/out.tar.gz" . && echo "OUT $(stat -c %s "$W/out.tar.gz") bytes"
```

## measure2.sh

```bash
#!/bin/bash
# linkdefaults measurement, stage 2: OpenSSL's scenario mended, call chains
# by perf asked for user space alone, two of atomos's services built in
# the three arms, and two builds of one recipe compared.
set -u
BLOCK=/srv/work/blocks/atomos-linkdefaults
W=$BLOCK/target/ldm
cd "$W" || exit 2
OUT=$W/out2; rm -rf "$OUT"; mkdir -p "$OUT"
exec > >(tee "$OUT/measure2.log") 2>&1
echo "== $(date -u +%FT%TZ) $(hostname) load: $(cut -d' ' -f1-3 /proc/loadavg)"
BENCH=$W/bench/target/tooling/atomos-xtask
T=$(mktemp -d -p "$W")
grep -E 'Seccomp|NoNewPrivs' /proc/self/status
uname -r

echo "== OpenSSL's scenario: a PKCS #7 bundle of every CA certificate x40, printed as text"
env LD_LIBRARY_PATH=arms/base/openssl/lib arms/base/openssl/bin/openssl crl2pkcs7 -nocrl -certfile in/bundle.pem -out in/bundle.p7 2>&1 | tail -2
env LD_LIBRARY_PATH=arms/base/openssl/lib arms/base/openssl/bin/openssl crl2pkcs7 -nocrl -certfile in/bundle-small.pem -out in/bundle-small.p7 2>&1 | tail -2
ls -l in/bundle.p7 in/bundle-small.p7
ossl() { echo env LD_LIBRARY_PATH=$W/arms/$1/openssl/lib $W/arms/$1/openssl/bin/openssl pkcs7 -in $W/in/bundle$2.p7 -print_certs -text -noout; }
c=$(ossl base ""); /usr/bin/time -f "openssl: %e s %U user, exit %x" $c 2>&1 >/dev/null | tail -2
for arm in base fp relr; do
  n=$(valgrind --tool=cachegrind --cache-sim=no --cachegrind-out-file=/dev/null $(ossl $arm -small) 2>&1 >/dev/null | awk '/I *refs:/{gsub(",","",$NF); print $NF}')
  printf 'instructions\topenssl\t%s\t%s\n' "$arm" "$n"
done
judge() { # name a-command... -- b-command...
  local name=$1; shift; local into=$OUT/bench/$name; local args=(bench command --name "$name" --into "$into" --least 1 --rounds 12) side=--a
  for w in "$@"; do if [ "$w" = "--" ]; then side=--b; else args+=("$side" "$w"); fi; done
  "$BENCH" "${args[@]}" > "$OUT/bench-$name.said" 2>&1; local rc=$?
  echo "bench $name exit $rc load: $(cut -d' ' -f1-3 /proc/loadavg)"; [ -f "$into/verdicts.tsv" ] && sed 's/^/  /' "$into/verdicts.tsv" || tail -5 "$OUT/bench-$name.said"
}
judge openssl-aa $(ossl base "") -- $(ossl base "")
judge openssl-fp $(ossl base "") -- $(ossl fp "")
judge openssl-relr $(ossl base "") -- $(ossl relr "")

echo "== call chains by frame pointers: perf, user space alone"
for opts in "-e cpu-clock:u --call-graph fp --user-callchains" "-e cpu-clock:u --call-graph fp"; do
  perf record -q $opts -o "$T/probe.data" -- true >/dev/null 2>"$T/perf.err" && echo "perf ok: $opts" || echo "perf refused: $opts: $(head -2 "$T/perf.err" | tr '\n' ' ')"
done

echo "== two of atomos's services, release, in the three arms"
BASEFLAGS="-C target-cpu=x86-64-v3 -C link-arg=-Wl,--compress-debug-sections=zlib -C link-arg=-Wl,--hash-style=gnu"
for arm in base fp relr; do
  extra=""; case $arm in fp) extra="-C force-frame-pointers=yes";; relr) extra="-C link-arg=-Wl,-z,pack-relative-relocs";; esac
  ( cd "$BLOCK" && RUSTFLAGS="$BASEFLAGS $extra" CARGO_TARGET_DIR="$W/rust-$arm" nice cargo build --locked --release -p atomos-printd -p atomos-scand >"$OUT/rust-$arm.log" 2>&1 ) && echo "BUILT rust $arm" || { echo "RUST-BUILD-FAIL $arm"; tail -20 "$OUT/rust-$arm.log"; }
  for p in atomos-printd atomos-scand; do f=$W/rust-$arm/release/$p; [ -e "$f" ] && printf 'size\t%s\t%s\t%s\trelr-section=%s\n' "$arm" "$p" "$(stat -c %s "$f")" "$(readelf -S -W "$f" | grep -c '\.relr\.dyn')"; done
done
for arm in base relr; do readelf -d "$W/rust-$arm/release/atomos-printd" | grep -E 'RELR|NEEDED' | head -5; done
objdump -d --no-show-raw-insn "$W/rust-fp/release/atomos-printd" | grep -c 'push   %rbp' | sed 's/^/fp arm push rbp: /'
objdump -d --no-show-raw-insn "$W/rust-base/release/atomos-printd" | grep -c 'push   %rbp' | sed 's/^/base arm push rbp: /'
for arm in base fp relr; do "$W/rust-$arm/release/atomos-printd" --help >/dev/null 2>&1; echo "printd $arm --help exit $?"; done

echo "== two builds of one recipe: OpenSSL built twice in one place, SOURCE_DATE_EPOCH as a plan sets it"
COMMON="-march=x86-64-v3 -g -D_FORTIFY_SOURCE=3 -fstack-protector-strong -fstack-clash-protection -fcf-protection=full -ftrivial-auto-var-init=zero -fstrict-flex-arrays=3 -ffunction-sections -fdata-sections -Wformat -Werror=format-security"
LINK="-fuse-ld=lld -Wl,-z,relro,-z,now,-z,noexecstack -Wl,--as-needed -Wl,--gc-sections -Wl,--hash-style=gnu -Wl,-z,pack-relative-relocs"
rep() {
  rm -rf arms/rep/build arms/rep/openssl; mkdir -p arms/rep; cp -a src/openssl arms/rep/build
  ( cd arms/rep/build && SOURCE_DATE_EPOCH=1767225600 CC=clang-19 CFLAGS="-O3 $COMMON" LDFLAGS="$LINK" ./Configure linux-x86_64 shared no-tests no-docs --prefix="$W/arms/rep/openssl" --libdir=lib >/dev/null && SOURCE_DATE_EPOCH=1767225600 make -j"$(nproc)" build_sw >/dev/null 2>&1 && make install_sw >/dev/null )
}
rep && mv arms/rep/openssl arms/rep/first && rep && echo "BUILT twice"
for f in bin/openssl lib/libcrypto.so.3 lib/libssl.so.3 lib/ossl-modules/legacy.so; do
  a=arms/rep/first/$f; b=arms/rep/openssl/$f
  printf 'same\t%s\t%s\t' "$f" "$(cmp -s "$a" "$b" && echo identical || echo DIFFERENT)"
  llvm-objcopy-19 --only-keep-debug --compress-debug-sections=zstd "$a" "$T/a.debug"; llvm-objcopy-19 --only-keep-debug --compress-debug-sections=zstd "$b" "$T/b.debug"
  cp "$a" "$T/a"; cp "$b" "$T/b"
  llvm-objcopy-19 --strip-all --keep-section=.comment --add-gnu-debuglink="$T/a.debug" "$T/a"; llvm-objcopy-19 --strip-all --keep-section=.comment --add-gnu-debuglink="$T/a.debug" "$T/b"
  printf 'separated: debug %s, stripped %s\n' "$(cmp -s "$T/a.debug" "$T/b.debug" && echo identical || echo DIFFERENT)" "$(cmp -s "$T/a" "$T/b" && echo identical || echo DIFFERENT)"
done
rm -rf "$T"
echo "== end $(date -u +%T)"
```

## measure4.sh

```bash
set -u
cd /srv/work/blocks/atomos-linkdefaults || exit 2
export CARGO_TERM_COLOR=never
nice cargo test --locked --no-fail-fast -p atomos-cargo -p atomos-elf -p atomos-recipe -p atomos-recipe-runner 2>&1 | grep -E "^test result|FAILED|panicked|^---- |error\[|^  left|^ right" | head -80; echo "tests exit ${PIPESTATUS[0]}"
#!/bin/bash
# linkdefaults measurement, stage "build": OpenSSL 3.5.10, systemd v263 and
# Mesa 26.3.3, each in three arms that differ in one flag alone:
#   base  the profile as this block leaves it (the line's common part with
#         -Wformat -Werror=format-security and --hash-style=gnu)
#   fp    base + -fno-omit-frame-pointer -mno-omit-leaf-frame-pointer
#   relr  base + -Wl,-z,pack-relative-relocs
# Compiler: Debian's Clang 19.1.7 with LLD 19 (the build VMs'), standing in
# for M24.5's official Clang, as measurement 0449 did. Sources held to the
# recipes' SHA-256.
set -u
BLOCK=/srv/work/blocks/atomos-linkdefaults
W=$BLOCK/target/ldm
mkdir -p "$W"/dl "$W"/src "$W"/tools "$W"/deps "$W"/arms
cd "$W" || exit 2
echo "== $(date -u +%FT%TZ) $(hostname) load: $(cut -d' ' -f1-3 /proc/loadavg)"

fetch() { # name url sha256
  local f="dl/$1.tar"
  [ -s "$f" ] || curl -fsSL --retry 3 -o "$f" "$2" || { echo "FETCH-FAIL $1"; return 1; }
  local got; got=$(sha256sum "$f" | cut -d' ' -f1)
  if [ -n "$3" ] && [ "$got" != "$3" ]; then echo "SHA-MISMATCH $1 $got"; rm -f "$f"; return 1; fi
  echo "OK $1 $got"
  [ -d "src/$1" ] || { mkdir -p "src/$1" && tar -xf "$f" -C "src/$1" --strip-components=1; }
}
fetch openssl https://github.com/openssl/openssl/releases/download/openssl-3.5.10/openssl-3.5.10.tar.gz 809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03 || exit 3
fetch systemd https://github.com/systemd/systemd/archive/refs/tags/v263.tar.gz 0749f85aab882f95d0125077682276e4b3553af9e818ac10a8e16844f46c6851 || exit 3
fetch mesa https://archive.mesa3d.org/mesa-26.3.3.tar.xz 36d5dd6f96244ceb3ab27e93cd20da63c8c57800151d032955d4d7adc81df025 || exit 3
fetch util-linux https://www.kernel.org/pub/linux/utils/util-linux/v2.42/util-linux-2.42.4.tar.xz fbd62a100ab7bb8746ba0661255c3c48185b1e9021507c624da01fbc696330ec || exit 3
# gperf: a build tool of systemd's alone, which the build VMs lack; its
# digest is recorded, not held (no recipe pins it).
fetch gperf https://ftp.gnu.org/gnu/gperf/gperf-3.1.tar.gz "" || exit 3

export CC=clang-19 CXX=clang++-19
J=$(nproc)
# The build tools systemd needs, laid apart: gperf, and libmount's headers.
if [ ! -x tools/bin/gperf ]; then
  (cd src/gperf && CC=gcc CXX=g++ ./configure --prefix="$W/tools" >/dev/null && make -j"$J" >/dev/null && make install >/dev/null) || { echo "GPERF-FAIL"; exit 4; }
fi
if [ ! -e deps/lib/pkgconfig/mount.pc ]; then
  (mkdir -p src/util-linux/b && cd src/util-linux/b && CC=gcc ../configure --prefix="$W/deps" --disable-all-programs --enable-libmount --enable-libblkid --disable-nls --without-python --without-systemd >/dev/null && make -j"$J" >/dev/null && make install >/dev/null) || { echo "LIBMOUNT-FAIL"; exit 4; }
fi
export PATH="$W/tools/bin:$PATH"

COMMON="-march=x86-64-v3 -g -D_FORTIFY_SOURCE=3 -fstack-protector-strong -fstack-clash-protection -fcf-protection=full -ftrivial-auto-var-init=zero -fstrict-flex-arrays=3 -ffunction-sections -fdata-sections -Wformat -Werror=format-security"
LINK="-fuse-ld=lld -Wl,-z,relro,-z,now,-z,noexecstack -Wl,--as-needed -Wl,--gc-sections -Wl,--hash-style=gnu"

for arm in base fp relr; do
  extra_c=""; extra_l=""
  case $arm in
    fp) extra_c="-fno-omit-frame-pointer -mno-omit-leaf-frame-pointer" ;;
    relr) extra_l="-Wl,-z,pack-relative-relocs" ;;
  esac
  A="$W/arms/$arm"; mkdir -p "$A"
  echo "== arm $arm $(date -u +%T) load: $(cut -d' ' -f1-3 /proc/loadavg)"
  # OpenSSL: its release's -O3 first (the recipe's release flags).
  if [ ! -x "$A/openssl/bin/openssl" ]; then
    rm -rf "$A/openssl-build"; cp -a src/openssl "$A/openssl-build"
    ( cd "$A/openssl-build" && CFLAGS="-O3 $COMMON $extra_c" CXXFLAGS="-O3 $COMMON $extra_c" LDFLAGS="$LINK $extra_l" \
        ./Configure linux-x86_64 shared no-tests no-docs --prefix="$A/openssl" --libdir=lib >/dev/null \
      && make -j"$J" build_sw >"$A/openssl-make.log" 2>&1 && make install_sw >/dev/null ) \
      && echo "BUILT openssl $arm" || { echo "BUILD-FAIL openssl $arm"; tail -30 "$A/openssl-make.log"; }
  fi
  # systemd: meson's release, no auto feature (as the recipe), the tools measured.
  if [ ! -x "$A/systemd-build/systemd-hwdb" ]; then
    rm -rf "$A/systemd-build"
    ( PKG_CONFIG_PATH="$W/deps/lib/pkgconfig" CFLAGS="$COMMON $extra_c" CXXFLAGS="$COMMON $extra_c" LDFLAGS="$LINK $extra_l -Wl,-rpath,$W/deps/lib" \
        meson setup "$A/systemd-build" src/systemd --buildtype=release -Dauto_features=disabled -Dmode=release -Dtests=false -Dinstall-tests=false >"$A/systemd-setup.log" 2>&1 \
      && ninja -C "$A/systemd-build" systemd-hwdb udevadm journalctl systemd-analyze >"$A/systemd-make.log" 2>&1 ) \
      && echo "BUILT systemd $arm" || { echo "BUILD-FAIL systemd $arm"; tail -40 "$A/systemd-setup.log" "$A/systemd-make.log"; }
  fi
  # Mesa: meson's release; the GLSL compiler, Mesa's shader compiler front
  # end, as its own program.
  if [ ! -x "$A/mesa-build/src/compiler/glsl/glsl_compiler" ]; then
    rm -rf "$A/mesa-build"
    ( CFLAGS="$COMMON $extra_c" CXXFLAGS="$COMMON $extra_c" LDFLAGS="$LINK $extra_l" \
        meson setup "$A/mesa-build" src/mesa --buildtype=release -Dauto_features=disabled -Dgallium-drivers=softpipe -Dvulkan-drivers= -Dplatforms= -Dglx=disabled -Degl=disabled -Dgbm=disabled -Dgles1=disabled -Dgles2=disabled -Dllvm=disabled -Dtools=glsl -Dvideo-codecs= >"$A/mesa-setup.log" 2>&1 \
      && ninja -C "$A/mesa-build" src/compiler/glsl/glsl_compiler >"$A/mesa-make.log" 2>&1 ) \
      && echo "BUILT mesa $arm" || { echo "BUILD-FAIL mesa $arm"; tail -40 "$A/mesa-setup.log" "$A/mesa-make.log"; }
  fi
done
echo "== built $(date -u +%T)"
for arm in base fp relr; do for f in arms/$arm/openssl/bin/openssl arms/$arm/openssl/lib/libcrypto.so.3 arms/$arm/openssl/lib/libssl.so.3 arms/$arm/systemd-build/src/shared/libsystemd-shared-263.so arms/$arm/systemd-build/systemd-hwdb arms/$arm/mesa-build/src/compiler/glsl/glsl_compiler; do [ -e "$f" ] && printf '%s\t%s\t%s\n' "$arm" "$(stat -c %s "$f")" "$f"; done; done
echo "== built"

cd "$W"
mkdir -p in
[ -s in/bundle.pem ] || for i in $(seq 40); do cat /etc/ssl/certs/ca-certificates.crt; done > in/bundle.pem
[ -s in/bundle-small.pem ] || for i in $(seq 4); do cat /etc/ssl/certs/ca-certificates.crt; done > in/bundle-small.pem
env LD_LIBRARY_PATH=arms/base/openssl/lib arms/base/openssl/bin/openssl crl2pkcs7 -nocrl -certfile in/bundle.pem -out in/bundle.p7
env LD_LIBRARY_PATH=arms/base/openssl/lib arms/base/openssl/bin/openssl crl2pkcs7 -nocrl -certfile in/bundle-small.pem -out in/bundle-small.p7
rm -rf in/hwdb; mkdir -p in/hwdb/usr/lib/udev/hwdb.d in/hwdb/etc/udev; cp src/systemd/hwdb.d/*.hwdb in/hwdb/usr/lib/udev/hwdb.d/
python3 - "$W/in" <<'PY'
import sys, random
r = random.Random(20261231)
d = sys.argv[1]
for n in range(6):
    lines = ["#version 460", "layout(location = 0) out vec4 colour;", "uniform sampler2D image;", "uniform vec4 weights[64];"]
    for k in range(120):
        a, b = r.randint(2, 9), r.randint(2, 9)
        lines.append(f"vec4 f{k}(vec4 v, float t) {{")
        lines.append("  vec4 s = v;")
        lines.append(f"  for (int i = 0; i < {a}; i++) {{ s = s * weights[(i + {k}) % 64] + sin(s * t + float(i)); if (s.x > {b}.0) s = normalize(s); }}")
        lines.append(f"  return mix(s, texture(image, s.xy * {b}.0), clamp(t, 0.0, 1.0));")
        lines.append("}")
    lines.append("void main() {")
    lines.append("  vec4 v = vec4(gl_FragCoord.xy, 0.5, 1.0);")
    for k in range(120):
        lines.append(f"  v = f{k}(v, {r.random():.4f});")
    lines.append("  colour = v;")
    lines.append("}")
    open(f"{d}/shader{n}.frag", "w").write("\n".join(lines) + "\n")
PY
echo "== $(date -u +%FT%TZ) $(hostname) load: $(cut -d' ' -f1-3 /proc/loadavg)"
T=$(mktemp -d -p "$W")
for arm in base fp relr; do
  n=$(LD_LIBRARY_PATH=$W/arms/$arm/openssl/lib valgrind --tool=cachegrind --cache-sim=no --cachegrind-out-file=/dev/null $W/arms/$arm/openssl/bin/openssl pkcs7 -in $W/in/bundle-small.p7 -print_certs -text -noout 2>&1 >/dev/null | awk '/I *refs:/{gsub(",","",$NF); print $NF}')
  printf 'instructions\topenssl\t%s\t%s\n' "$arm" "$n"
done
chains() { # scenario arm command...
  local sc=$1 arm=$2; shift 2
  if perf record -q -e cpu-clock:u -F 4999 --call-graph fp --user-callchains -o "$T/p.data" -- "$@" >/dev/null 2>"$T/perf.err"; then
    perf script -i "$T/p.data" -F ip,sym,dso 2>/dev/null > "$T/p.txt"
    awk -v sc="$sc" -v arm="$arm" '
      function done() { if (n) { total++; if (whole) reached++; depth += n } n=0; whole=0 }
      /^[[:space:]]*$/ { done(); next }
      { n++; if ($2 == "main" || $2 ~ /^__libc_start_call_main/) whole=1 }
      END { done(); printf "chains\t%s\t%s\tsamples=%d\treach-main=%d\t%.1f%%\tmean-depth=%.1f\n", sc, arm, total, reached, (total ? 100*reached/total : 0), (total ? depth/total : 0) }' "$T/p.txt"
    if [ "$arm" = fp ]; then echo "-- $sc $arm: the frames where chains end without main, by module (top 8)"; awk '
      /^[[:space:]]*$/ { if (n && !whole) print last; n=0; whole=0; next }
      { n++; last=$3" "$2; if ($2 == "main" || $2 ~ /^__libc_start_call_main/) whole=1 }' "$T/p.txt" | sort | uniq -c | sort -rn | head -8; fi
  else
    echo "PERF-FAIL $sc $arm: $(head -2 "$T/perf.err" | tr '\n' ' ')"
  fi
}
for arm in base fp; do
  A=$W/arms/$arm
  chains openssl $arm env LD_LIBRARY_PATH=$A/openssl/lib $A/openssl/bin/openssl pkcs7 -in $W/in/bundle.p7 -print_certs -text -noout
  chains systemd $arm $A/systemd-build/systemd-hwdb --root=$W/in/hwdb update
  chains mesa $arm $A/mesa-build/src/compiler/glsl/glsl_compiler --version 460 $W/in/shader0.frag $W/in/shader1.frag $W/in/shader2.frag $W/in/shader3.frag $W/in/shader4.frag $W/in/shader5.frag
done
for arm in base fp; do
  f=$W/rust-$arm/release/atomos-printd
  [ -x "$f" ] && chains printd-help $arm "$f" --help
done
rm -rf "$T"
echo "== end $(date -u +%T)"
```

## facts.sh

On atomos-build12; its last part, the official LLVM's archive, failed to
unpack (tar's zstd wants a longer window) and was run again by `facts2.sh`.

```bash
#!/bin/bash
# linkdefaults evidence, stage "facts": what the drivers, rustc and Clang do
# by their own default; where glibc chooses its own link; whether the
# official LLVM 23.1.8's llvm-objcopy writes zstd.
set -u
BLOCK=/srv/work/blocks/atomos-linkdefaults
W=$BLOCK/target/ldm
mkdir -p "$W"/dl "$W"/facts
cd "$W/facts" || exit 2
echo "== $(date -u +%FT%TZ) $(hostname) load: $(cut -d' ' -f1-3 /proc/loadavg)"

echo "== gcc $(gcc -dumpfullversion): the specs' link lines"
gcc -dumpspecs | grep -n -o -E -- '--hash-style=[a-z]+|%\{!fsanitize=\*:--as-needed\}|%\{!r:--build-id\}|--build-id|-z relro|%\{shared: -Bsymbolic\}' | sort -u
echo "== rustc: the link line of a program"
rustc --version
printf 'fn main() {}\n' > m.rs
rustc --edition 2021 -C opt-level=2 --print link-args m.rs -o m 2>&1 | tr ' ' '\n' | grep -n -E -- '^"?-fuse-ld|as-needed|relro|now|noexecstack|hash-style|build-id|pie' | head -20

echo "== the compilers' own defaults: a buffer function, no hardening flag"
cat > b.c <<'C'
#include <string.h>
int copied(const char *text, unsigned long length) {
    char buffer[64];
    memcpy(buffer, text, length);
    return buffer[0] + buffer[length / 2];
}
C
for cc in gcc clang-19; do
  $cc -O2 -c b.c -o b-$cc.o
  printf '%s\tcet-note=%s\tstack-protector=%s\tfortify=%s\n' "$cc" \
    "$(readelf -n b-$cc.o | grep -c 'x86 feature: IBT')" \
    "$(nm b-$cc.o | grep -c __stack_chk_fail)" \
    "$(nm b-$cc.o | grep -c __memcpy_chk)"
done
echo "== the compilers' errors by default"
printf 'int f(void) { return g(); }\n' > implicit.c
printf 'int *f(long *p) { return p; }\n' > pointer.c
printf 'int *f(int v) { return v; }\n' > integer.c
for cc in gcc clang-19; do for f in implicit pointer integer; do
  if $cc -c $f.c -o /dev/null 2>/dev/null; then r=compiles; else r=refused; fi
  printf '%s\t%s\t%s\n' "$cc" "$f" "$r"
done; done

echo "== glibc 21db70be: where it chooses its own hash table and relocations"
G=$W/glibc
if [ ! -d "$G" ]; then
  curl -fsSL --retry 3 -o "$W/dl/glibc.tar.gz" https://repo.or.cz/glibc.git/snapshot/21db70be62061aceded28ef1aa62606fde934463.tar.gz || echo "FETCH-FAIL glibc"
  mkdir -p "$G" && tar -xzf "$W/dl/glibc.tar.gz" -C "$G" --strip-components=1
fi
( cd "$G" && grep -n -i -E 'hash-style|hashstyle|hash_style|gnu_hash|pack-relative-relocs|dt-relr|dt_relr|DT_RELR' configure.ac Makeconfig Makerules elf/Makefile config.make.in aclocal.m4 2>/dev/null | head -60 )

echo "== the official LLVM 23.1.8: llvm-objcopy and zstd"
L=$W/llvm-23
if [ ! -x "$L/bin/llvm-objcopy" ]; then
  f=$W/dl/LLVM-23.1.8-Linux-X64.tar.zst
  [ -s "$f" ] || curl -fsSL --retry 3 -o "$f" https://github.com/llvm/llvm-project/releases/download/llvmorg-23.1.8/LLVM-23.1.8-Linux-X64.tar.zst || echo "FETCH-FAIL llvm"
  echo "sha256 $(sha256sum "$f" | cut -d' ' -f1) (pinned d14d3b1a4aa77813d489e79ea27c9dd8f9d560f6be416ece307dffaf8e3a4c0b)"
  mkdir -p "$L" && tar --zstd -xf "$f" -C "$L" --strip-components=1 --wildcards '*/bin/llvm-objcopy' '*/bin/llvm-readelf' '*/bin/llvm-readobj' '*/bin/llvm-config' '*/lib/libLLVM*.so*' 2>&1 | tail -3
fi
ls -l "$L/bin" 2>&1 | head
"$L/bin/llvm-config" --has-zstd 2>&1 | sed 's/^/llvm-config --has-zstd: /'
gcc -O2 -g -c b.c -o g.o
"$L/bin/llvm-objcopy" --only-keep-debug --compress-debug-sections=zstd g.o g.debug; echo "keep exit $?"
"$L/bin/llvm-readelf" -S g.debug | grep -E 'debug_info|debug_line' | head -3
readelf -t g.debug | grep -A3 'debug_info' | grep -i -E 'zstd|zlib|COMPRESS' | head -3
"$L/bin/llvm-objcopy" --strip-all --keep-section=.comment --add-gnu-debuglink=g.debug g.o g.stripped 2>&1; echo "strip exit $?"
echo "== end $(date -u +%T)"
```

## facts2.sh

On atomos-build13, in one run before the block's own checks.

```bash
#!/bin/bash
# linkdefaults evidence, stage "facts 2": rustc's own link arguments whole;
# where glibc defines its hash style; the official LLVM 23.1.8's
# llvm-objcopy writing zstd; the machine.
set -u
BLOCK=/srv/work/blocks/atomos-linkdefaults
W=$BLOCK/target/ldm
mkdir -p "$W"/facts
cd "$W/facts" || exit 2
echo "== $(date -u +%FT%TZ) $(hostname) load: $(cut -d' ' -f1-3 /proc/loadavg)"
echo "== the machine: $(nproc) processors; $(free -g | awk '/^Mem:/{print $2" GiB of memory"}'); $(df -h --output=source,size "$BLOCK" | tail -1)"
echo "== rustc: the link line of a program, but its libraries' paths"
rustc --version
printf 'fn main() {}\n' > m.rs
rustc --edition 2021 -C opt-level=2 --print link-args m.rs -o m 2>&1 | tr ' ' '\n' | grep -v -E 'rlib"?$|^"?/|^"?PATH=|^"?LC_ALL|^"?VSLANG' | head -60
mkdir -p "$W/dl"
printf '#include <string.h>\nint copied(const char *t, unsigned long n) { char b[64]; memcpy(b, t, n); return b[0] + b[n / 2]; }\n' > b.c
echo "== glibc 21db70be: hashstyle-LDFLAGS defined"
G=$W/glibc
if [ ! -d "$G" ]; then
  curl -fsSL --retry 3 -o "$W/dl/glibc.tar.gz" https://repo.or.cz/glibc.git/snapshot/21db70be62061aceded28ef1aa62606fde934463.tar.gz || echo "FETCH-FAIL glibc"
  mkdir -p "$G" && tar -xzf "$W/dl/glibc.tar.gz" -C "$G" --strip-components=1
fi
( cd "$G" && grep -rn -E 'hashstyle-LDFLAGS|have-hash-style|libc_cv_hashstyle' --include='*' . 2>/dev/null | grep -v '^./ChangeLog' | head -20 )
( cd "$G" && grep -n -E '^LDFLAGS|\$\(LDFLAGS\)|\+?= *\$\(LDFLAGS' Makeconfig Makerules | head -20 )
echo "== the official LLVM 23.1.8: llvm-objcopy and zstd"
L=$W/llvm-23
f=$W/dl/LLVM-23.1.8-Linux-X64.tar.zst
[ -s "$f" ] || curl -fsSL --retry 3 -o "$f" https://github.com/llvm/llvm-project/releases/download/llvmorg-23.1.8/LLVM-23.1.8-Linux-X64.tar.zst || echo "FETCH-FAIL llvm"
echo "sha256 $(sha256sum "$f" | cut -d' ' -f1) (pinned d14d3b1a4aa77813d489e79ea27c9dd8f9d560f6be416ece307dffaf8e3a4c0b)"
if [ ! -x "$L/bin/llvm-objcopy" ]; then
  mkdir -p "$L" && zstd -q -d --long=31 -c "$f" | tar -x -C "$L" --strip-components=1 --wildcards '*/bin/llvm-objcopy' '*/bin/llvm-readelf' '*/bin/llvm-readobj' '*/bin/llvm-config' 2>&1 | tail -3
fi
ls -l "$L/bin" 2>&1 | head
"$L/bin/llvm-config" --has-zstd 2>&1 | sed 's/^/llvm-config --has-zstd: /'
"$L/bin/llvm-objcopy" --version | head -2
gcc -O2 -g -c b.c -o g.o
"$L/bin/llvm-objcopy" --only-keep-debug --compress-debug-sections=zstd g.o g.debug; echo "keep exit $?"
"$L/bin/llvm-readelf" -S g.debug | grep -E 'debug_info|debug_line' | head -3
readelf -t g.debug | grep -A3 '\.debug_info$' | head -4
"$L/bin/llvm-objcopy" --strip-debug --add-gnu-debuglink=g.debug g.o g.stripped 2>&1; echo "strip exit $?"
readelf -S g.stripped | grep -c -E '\.symtab|\.gnu_debuglink'
echo "== end $(date -u +%T)"
```

## recipes-build.py

The recipes' builds ("The recipes built with the profile"): run by
`vm-run.sh` as `recipes-build.py <work> <block> <recipe>...` in a work
directory outside the atomos workspace. Its first run, with a place
mapping that missed `-I/inputs/...` and inside the workspace (where cargo
took zlib-rs for a member of atomos's), is not kept; runs 2 and 3, in
`results.txt`, had the earlier forms of the glibc snapshot's fetch and of
libgcrypt's pkg-config, which this form mends.

Runs 6 and 7 (cut 5's recipes, on 2e09ef8e6bc) took this code from this
page on the VM (the Python block below, sha256 `71feafc0851c842f...` of
the text between its fences). Between the harness's calls, each input's
libtool archive that its recipe leaves out was removed by its name
(`rm -f -- <work>/b/gmp/destination/usr/lib/libgmp.la`, and the same for
libmpfr, libgsl, libgslcblas and libmpfi). A run that stopped at the first
of them, MPFI against MPFR's archive, was stopped and is not kept.

Run 8 (sha256 `9bdfc28b4af7e3c3...`) took the harness with a plan's
`remove, as` step and with each path a recipe leaves out (`left_out`)
removed after its build, so nothing is removed by hand any more and the
ELF files counted are those the recipe lays. The speed run against the
base (run 9, sha256 `b360386acddce760...`) took it with the hash style
among the settings a breaker leaves out (`ADDED`), so a breaker build is
the profile as it was before this block.

```python
#!/usr/bin/env python3
"""linkdefaults: the line's autotools recipes and glibc built on a build VM
by their plans as the plans golden prints them, with the profile as this
block leaves it (format-security, the hash style, packed relocations).

A measurement instrument, never shipped. Usage on a build VM (vm-run.sh):
  recipes-build.py <work> <block> <recipe>...

Each recipe's plan is carried out as the runner carries it out
(crates/atomos-recipe-runner): its environment over the runner's facility
variables and the sandbox's fixed ones, then its steps in order -- `create`,
`run in`, `capture in`, `install`, `link` -- with the sandbox's fixed places
(/source, /build, /destination, /inputs/<name>, /crates, /effective)
mapped into <work>/b/<recipe>/. What stands in for the line, as measurement
0449 and mallocpad did: the official LLVM 23.1.8 (/opt/llvm) unpacked into
<work>/llvm, and the build VM's Debian 13 root for the line's root; for
glibc, Debian's GCC 14 for the line's GCC 16.2 (its toolchain pass's
--build/--host/--target dropped, its headers the VM's). The plans' `hold`
steps (the effective switches) are not carried out: the question is whether
each recipe builds.
"""
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tarfile

JOBS = "64"
LLVM_URL = "https://github.com/llvm/llvm-project/releases/download/llvmorg-23.1.8/LLVM-23.1.8-Linux-X64.tar.zst"
LLVM_SHA = "d14d3b1a4aa77813d489e79ea27c9dd8f9d560f6be416ece307dffaf8e3a4c0b"
PLACES = ("/source", "/build", "/destination", "/crates", "/effective")


def sh(cmd, **kw):
    return subprocess.run(cmd, shell=isinstance(cmd, str), check=True, **kw)


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def fetch(work, url, want):
    dl = os.path.join(work, "dl")
    os.makedirs(dl, exist_ok=True)
    path = os.path.join(dl, os.path.basename(url))
    for attempt in range(10):
        if not os.path.exists(path):
            sh(["curl", "-fsSL", "--retry", "5", "--retry-all-errors", "-o", path + ".part", url])
            os.rename(path + ".part", path)
        # A snapshot made on demand may answer with a page first.
        if not path.endswith(".gz") or subprocess.run(["gzip", "-t", path], stderr=subprocess.DEVNULL).returncode == 0:
            break
        print(f"{os.path.basename(path)}: no gzip, fetched again in 60 s (attempt {attempt + 1})", flush=True)
        os.remove(path)
        import time
        time.sleep(60)
    got = sha256(path)
    if want is not None and got != want:
        os.remove(path)
        sys.exit(f"{url}: sha256 {got}, pinned {want}")
    print(f"source {os.path.basename(url)} sha256 {got} {'held' if want else 'content-pinned, bytes unheld'}", flush=True)
    return path


def plans(block):
    """Every plan of both goldens by its heading's recipe: (name, lines)."""
    found = {}
    for golden in ("plans.txt", "toolchain.txt"):
        path = os.path.join(block, "crates/atomos-base-line/tests/fixtures/plans", golden)
        name, lines = None, []
        for line in open(path):
            line = line.rstrip("\n")
            if line.startswith("== "):
                if name:
                    found.setdefault(name, lines)
                head = line[3:]
                # The toolchain's glibc pass that the line ships.
                if head.startswith("glibc, destination:"):
                    name, lines = "glibc", []
                elif golden == "plans.txt" and " build)" in head:
                    name, lines = head.split()[0], []
                else:
                    name, lines = None, []
            elif name:
                lines.append(line)
        if name:
            found.setdefault(name, lines)
    return found


def source_of(block, name):
    """The release's first url and its SHA-256 (None where the content alone is pinned)."""
    text = open(os.path.join(block, "crates/atomos-base-line/data/recipes", name + ".yaml")).read()
    part = text[text.index("\nsource:"):]
    url = re.search(r"\n\s+url: (\S+)", part).group(1)
    pinned = re.search(r"\n\s+sha256: ([0-9a-f]{64})", part[: part.find("url:", part.find("url:") + 4)])
    return url, (pinned.group(1) if pinned else None)


def crates_of(block, name):
    text = open(os.path.join(block, "crates/atomos-base-line/data/recipes", name + ".yaml")).read()
    return re.findall(r"- name: (\S+)\n\s+version: (\S+)\n\s+sha256: ([0-9a-f]{64})", text)


# A fixed place begins a word, follows `=`, `:` or a quote, or follows
# the compiler's -I or -L.
START = r"(?:(?<=^)|(?<=[\s=:,'\"])|(?<=-I)|(?<=-L))"


def mapped(text, base, work):
    for place in PLACES:
        text = re.sub(rf"{START}{re.escape(place)}(?=/|\b|$)", base + place, text)
    text = re.sub(rf"{START}/inputs/([\w.+-]+)", lambda m: os.path.join(work, "b", m.group(1), "destination"), text)
    return text


def environment(work, base, plan_env):
    env = {
        "PATH": f"{work}/llvm/bin:/usr/bin:/bin",
        "HOME": f"{work}/home",
        "MAKEFLAGS": f"-j{JOBS}",
        "CARGO_BUILD_JOBS": JOBS,
        "LC_ALL": "C.UTF-8",
        "TZ": "UTC",
        "LANG": "C.UTF-8",
        "LOGNAME": "root",
        "PERL_HASH_SEED": "0",
        "PERL_PERTURB_KEYS": "0",
        "PYTHONHASHSEED": "0",
        "SHELL": "/bin/sh",
        "TMPDIR": f"{work}/tmp",
        "USER": "root",
    }
    for key, value in plan_env:
        env[key] = mapped(value, base, work)
    if "CARGO_PROFILE_RELEASE_OPT_LEVEL" in env:
        sysroot = subprocess.run(["rustc", "--print", "sysroot"], capture_output=True, text=True, check=True).stdout.strip()
        env["PATH"] = f"{sysroot}/bin:" + env["PATH"]
        env["CARGO_HOME"] = f"{work}/cargo-home"
    return env


GPERF = ("https://ftp.gnu.org/gnu/gperf/gperf-3.1.tar.gz", None)
GPG_ERROR = ("https://gnupg.org/ftp/gcrypt/libgpg-error/libgpg-error-1.62.tar.bz2", None)


def tool(work, name, url_digest, configure):
    """A build tool or library no recipe lays yet, built into <work>/tools
    by the VM's GCC, as the recipe's own evidence build had it."""
    marker = os.path.join(work, "tools", f".{name}")
    if os.path.exists(marker):
        return
    archive = fetch(work, *url_digest)
    src = os.path.join(work, "tools-src", name)
    if os.path.exists(src):
        shutil.rmtree(src)
    os.makedirs(src)
    sh(["tar", "-xf", archive, "-C", src, "--strip-components=1"])
    sh(f"cd {src} && CC=gcc CXX=g++ ./configure --prefix={work}/tools {configure} >/dev/null && make -j{JOBS} >/dev/null && make install >/dev/null")
    open(marker, "w").close()


def kernel_headers(work, block):
    """The kernel's interface as the line's linux-headers pass lays it
    (make headers_install INSTALL_HDR_PATH=/sysroot/usr), from its recipe's release."""
    sysroot = os.path.join(work, "sysroot")
    if os.path.isdir(os.path.join(sysroot, "usr", "include", "asm")):
        return sysroot
    url, want = source_of(block, "linux-headers")
    archive = fetch(work, url, want)
    src = os.path.join(work, "linux-src")
    if os.path.exists(src):
        shutil.rmtree(src)
    os.makedirs(src)
    sh(["tar", "-xf", archive, "-C", src, "--strip-components=1"])
    sh(["make", "-C", src, "ARCH=x86_64", "LLVM=1", f"PATH={work}/llvm/bin:/usr/bin:/bin",
        "headers_install", f"INSTALL_HDR_PATH={sysroot}/usr"], stdout=subprocess.DEVNULL)
    return sysroot


GLIBC_COMMIT = "21db70be62061aceded28ef1aa62606fde934463"
GLIBC_TREE = "b79cb11720f8c66a368753ba93b2aad9aa34b475"


def lay_glibc(work, source):
    """glibc's pinned commit, fetched by git and held to the recipe's tree
    (its content is pinned, not a snapshot's bytes), laid at `source`."""
    repo = os.path.join(work, "glibc.git")
    if not os.path.isdir(repo):
        sh(["git", "init", "-q", "--bare", repo])
    for remote in ("https://sourceware.org/git/glibc.git", "https://repo.or.cz/glibc.git"):
        if subprocess.run(["git", "-C", repo, "cat-file", "-e", GLIBC_COMMIT + "^{commit}"],
                          stderr=subprocess.DEVNULL).returncode == 0:
            break
        subprocess.run(["git", "-C", repo, "fetch", "-q", "--depth", "1", remote, GLIBC_COMMIT])
    tree = subprocess.run(["git", "-C", repo, "rev-parse", GLIBC_COMMIT + "^{tree}"],
                          capture_output=True, text=True, check=True).stdout.strip()
    if tree != GLIBC_TREE:
        sys.exit(f"glibc: tree {tree}, pinned {GLIBC_TREE}")
    print(f"source glibc {GLIBC_COMMIT} by git, tree {tree} held", flush=True)
    sh(f"git -C {repo} archive {GLIBC_COMMIT} | tar -x -C {source}")


# The profile's settings this block adds, which a breaker build leaves out:
# what is left is the profile on the base.
ADDED = ("-Wformat", "-Werror=format-security", "-Wl,--hash-style=gnu",
         "-Wl,-z,pack-relative-relocs")


def build(work, block, name, plan, breaker=False):
    base = os.path.join(work, "b", name)
    if os.path.exists(base):
        shutil.rmtree(base)
    for place in PLACES:
        os.makedirs(base + place)
    if name == "glibc":
        lay_glibc(work, base + "/source")
    else:
        url, want = source_of(block, name)
        archive = fetch(work, url, want)
        sh(["tar", "-xf", archive, "-C", base + "/source", "--strip-components=1"])
    for crate, version, digest in crates_of(block, name):
        path = fetch(work, f"https://static.crates.io/crates/{crate}/{crate}-{version}.crate", digest)
        sh(["tar", "-xzf", path, "-C", base + "/crates"])
        with open(os.path.join(base, "crates", f"{crate}-{version}", ".cargo-checksum.json"), "w") as f:
            json.dump({"files": {}, "package": digest}, f)
    plan_env, steps = [], []
    for line in plan:
        if line.startswith("environment "):
            key, _, value = line[len("environment "):].partition("=")
            plan_env.append((key, value))
        elif line.startswith(("run in ", "capture in ", "install ", "link ", "create ", "remove, as ")):
            steps.append(line)
    env = environment(work, base, plan_env)
    sysroot = None
    if name == "glibc":
        env.update({"CC": "gcc", "CXX": "g++"})
        sysroot = kernel_headers(work, block)
    if name == "libseccomp":
        tool(work, "gperf", GPERF, "")
        env["PATH"] = f"{work}/tools/bin:" + env["PATH"]
    if name == "libgcrypt":
        tool(work, "libgpg-error", GPG_ERROR, "--disable-doc --disable-nls --disable-tests")
        env["PATH"] = f"{work}/tools/bin:" + env["PATH"]
        env["PKG_CONFIG_LIBDIR"] = f"{work}/tools/lib/pkgconfig"
    if breaker:
        for key in ("CFLAGS", "CXXFLAGS", "LDFLAGS"):
            if key in env:
                env[key] = " ".join(w for w in env[key].split() if w not in ADDED)
    log_path = os.path.join(work, "logs", name + ".log")
    os.makedirs(os.path.dirname(log_path), exist_ok=True)
    with open(log_path, "w") as log:
        log.write("environment " + json.dumps(env, sort_keys=True) + "\n")
        for step in steps:
            if step.startswith("create "):
                path = mapped(step.split()[1].rstrip(","), base, work)
                open(path, "a").close()
                continue
            if step.startswith("remove, as "):
                # The release's files the plan removes before the build
                # (roadmap M24.86): each by its path, a link as itself.
                for word in shlex.split(step.partition(": ")[2]):
                    path = mapped(word, base, work)
                    if os.path.isdir(path) and not os.path.islink(path):
                        shutil.rmtree(path)
                    elif os.path.lexists(path):
                        os.remove(path)
                log.write(f"\n$ removed: {step.partition(': ')[2]}\n")
                continue
            if step.startswith("install "):
                _, src, _, dst, mode = step.split()
                src, dst = mapped(src, base, work), mapped(dst, base, work)
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                shutil.copyfile(src, dst)
                os.chmod(dst, int(mode, 8))
                continue
            if step.startswith("link "):
                _, path, _, target = step.split()
                path = mapped(path, base, work)
                os.makedirs(os.path.dirname(path), exist_ok=True)
                os.symlink(target, path)
                continue
            capture = step.startswith("capture in ")
            rest = step[len("capture in "):] if capture else step[len("run in "):]
            directory, _, command = rest.partition(": ")
            into = None
            if capture:
                command, _, into = command.rpartition(" into ")
            words = [mapped(word, base, work) for word in shlex.split(command)]
            if name == "glibc" and words and words[0].endswith("/configure"):
                # The stand-in: Debian's GCC under its own name, the VM's headers.
                words = [w for w in words if not w.startswith(("--build=", "--host=", "--target="))]
                words = [(f"--with-headers={sysroot}/usr/include" if w.startswith("--with-headers=") else w) for w in words]
                words = [("BUILD_CC=clang-19" if w == "BUILD_CC=clang" else w) for w in words]
            log.write(f"\n$ (in {mapped(directory, base, work)}) {shlex.join(words)}\n")
            log.flush()
            ran = subprocess.run(words, cwd=mapped(directory, base, work), env=env,
                                 stdout=subprocess.PIPE if capture else log, stderr=log, text=True)
            if capture and ran.stdout is not None:
                with open(mapped(into, base, work), "w") as out:
                    out.write(ran.stdout)
            if ran.returncode != 0:
                return f"FAILED at: {shlex.join(words)[:200]} (exit {ran.returncode})", log_path
    # What the recipe leaves out of what it lays (`left_out`), as the
    # runner's outputs do: a later recipe finds it not at /inputs/<name>.
    for kept_out in left_out(block, name):
        path = os.path.join(base, "destination", kept_out.lstrip("/"))
        if os.path.lexists(path) and not os.path.isdir(path):
            os.remove(path)
    return "BUILT", log_path


def left_out(block, name):
    """The paths the recipe's `left_out` names."""
    text = open(os.path.join(block, "crates/atomos-base-line/data/recipes", name + ".yaml")).read()
    if "\n  left_out:" not in text:
        return []
    part = text[text.index("\n  left_out:") + 1:]
    end = re.search(r"\n\S", part)
    part = part[: end.start()] if end else part
    return re.findall(r"\n\s+- path: (\S+)", part)


def relr(path):
    try:
        out = subprocess.run(["readelf", "-d", path], capture_output=True, text=True).stdout
    except OSError:
        return "?"
    return "relr" if "(RELR)" in out else ("dyn" if "(NEEDED)" in out or "(SONAME)" in out else "-")


def main():
    work, block, names = sys.argv[1], sys.argv[2], sys.argv[3:]
    os.makedirs(os.path.join(work, "home"), exist_ok=True)
    os.makedirs(os.path.join(work, "tmp"), exist_ok=True)
    if not os.path.isdir(os.path.join(work, "llvm", "bin")):
        archive = fetch(work, LLVM_URL, LLVM_SHA)
        os.makedirs(os.path.join(work, "llvm"), exist_ok=True)
        sh(f"zstd -q -d --long=31 -c {archive} | tar -x -C {work}/llvm --strip-components=1")
    every = plans(block)
    failed = 0
    for asked in names:
        name, _, how = asked.partition(":")
        plan = every.get(name)
        if plan is None:
            print(f"RESULT {name}: no plan in the goldens", flush=True)
            failed += 1
            continue
        try:
            verdict, log_path = build(work, block, name, plan, breaker=(how == "breaker"))
            name = asked
        except (subprocess.CalledProcessError, OSError, SystemExit, tarfile.TarError, ValueError, AttributeError) as error:
            verdict, log_path = f"FAILED to lay: {error}", None
        print(f"RESULT {name}: {verdict}", flush=True)
        if log_path:
            said = [line for line in open(log_path, errors="replace")
                    if "[-Werror,-Wformat-security]" in line or "[-Werror=format-security]" in line
                    or "[-Wformat-security]" in line]
            print(f"  {name}| format-security diagnostics: {len(said)}", flush=True)
            for line in said[:5]:
                print(f"  {name}|   {line.strip()[:250]}", flush=True)
        if verdict != "BUILT":
            failed += 1
            if log_path:
                text = open(log_path, errors="replace").read()
                for line in text.splitlines():
                    if "format-security" in line or "error:" in line:
                        print(f"  {name}| {line[:300]}", flush=True)
                print(f"  {name}| ... last lines:", flush=True)
                for line in text.splitlines()[-25:]:
                    print(f"  {name}| {line[:300]}", flush=True)
        else:
            dest = os.path.join(work, "b", name, "destination")
            elves = 0
            kinds = {}
            for top, _, files in os.walk(dest):
                for f in files:
                    p = os.path.join(top, f)
                    if os.path.islink(p) or not os.path.isfile(p):
                        continue
                    with open(p, "rb") as fh:
                        if fh.read(4) != b"\x7fELF":
                            continue
                    elves += 1
                    k = relr(p)
                    kinds[k] = kinds.get(k, 0) + 1
            print(f"  {name}| ELF files {elves}, by DT_RELR: {kinds}", flush=True)
    print(f"END failed={failed} of {len(names)}", flush=True)


if __name__ == "__main__":
    main()
```

## The speed against the base (run 9)

After the owner laid `.cargo/config.toml`'s change (2026-12-31), the
profile was held against the base: the recipes' C by zstd's and xz's plans
built by the harness as it is and as breakers (`ADDED` left out, which is
the profile before this block), xz's library driven by Debian's `xz -6`
over 8 MB under cachegrind in alternating arms; atomos's Rust by
`atomos-printd` meant to be built with and without `-C
link-arg=-Wl,--hash-style=gnu` (both arms had it; see below).
Run by `vm-run.sh` as `bash -c "$(cat speed9.sh)"`. Its Rust base arm
sets `CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS`, which cargo joins
to `.cargo/config.toml`'s rustflags, so that arm kept the hash style; run
10 measures it again.

```sh
set -u
BLOCK=/srv/work/blocks/atomos-linkdefaults
W=/srv/work/slots/$(id -un)/linkdefaults-ldr
mkdir -p "$W" || exit 2
echo "HEAD $(git -C $BLOCK rev-parse HEAD); host $(hostname); work $W: $(df -h --output=avail /srv/work | tail -1) free; valgrind $(valgrind --version)"
M=$BLOCK/docs/measurements/0571-frame-pointers-and-packed-relocations/method.md
awk '/^```python$/{f=1;next} /^```$/{if(f){exit}} f' "$M" > "$W/recipes-build.py"
echo "harness: $(wc -l < "$W/recipes-build.py") lines from method.md, sha256 $(sha256sum "$W/recipes-build.py" | cut -c1-16)"
cd "$W" || exit 2
rm -rf "$W/arms"; mkdir -p "$W/arms"
for arm in new base; do
  if [ $arm = new ]; then names="zstd xz"; else names="zstd:breaker xz:breaker"; fi
  timeout 3000 nice -n 19 python3 -I "$W/recipes-build.py" "$W" "$BLOCK" $names 2>&1 | grep -E "^(RESULT|END|  [a-z:]+\| (format|ELF))"
  for r in zstd xz; do mkdir -p "$W/arms/$arm/$r"; cp -a "$W/b/$r/destination/usr" "$W/arms/$arm/$r/"; done
done
for r in zstd xz; do
  for arm in new base; do
    for f in $(find "$W/arms/$arm/$r/usr/lib" -name '*.so.*.*' -type f); do
      echo "$arm $r $(basename $f): $(stat -c %s $f) bytes; dynamic: $(readelf -d $f | grep -oE '\((GNU_HASH|HASH|RELR|RELRSZ)\)' | sort -u | tr '\n' ' '); .text $(size -A $f | awk '$1==".text"{print $2}')"
      llvm=$W/llvm/bin; "$llvm/llvm-objcopy" -O binary --only-section=.text "$f" "/tmp/speed9-$arm-$r.text"
    done
  done
  cmp -s /tmp/speed9-new-$r.text /tmp/speed9-base-$r.text && echo "$r: .text the same bytes in both arms" || echo "$r: .text differs"
done
head -c 8000000 "$W/llvm/bin/lld" > /tmp/speed9.in
for arm in new base; do
  L=$W/arms/$arm/zstd/usr/lib; echo "$arm zstd loads: $(LD_LIBRARY_PATH=$L ldd /usr/bin/zstd | grep libzstd)"
  L=$W/arms/$arm/xz/usr/lib; echo "$arm xz loads: $(LD_LIBRARY_PATH=$L ldd /usr/bin/xz | grep liblzma)"
done
for round in 1 2; do
  for arm in new base base new; do
    z=$(LD_LIBRARY_PATH=$W/arms/$arm/zstd/usr/lib valgrind --tool=cachegrind --cache-sim=no --cachegrind-out-file=/dev/null /usr/bin/zstd -q -3 -T1 -c /tmp/speed9.in 2>&1 >/dev/null | awk '/I *refs:/{gsub(",","",$NF); print $NF}')
    x=$(LD_LIBRARY_PATH=$W/arms/$arm/xz/usr/lib valgrind --tool=cachegrind --cache-sim=no --cachegrind-out-file=/dev/null /usr/bin/xz -q -6 -T1 -c /tmp/speed9.in 2>&1 >/dev/null | awk '/I *refs:/{gsub(",","",$NF); print $NF}')
    echo "instructions round $round $arm: zstd -3 $z; xz -6 $x"
  done
done
rm -f /tmp/speed9.in /tmp/speed9-*.text
echo "== atomos's Rust: atomos-printd, release, with the hash style and without"
cd "$BLOCK" || exit 2
mkdir -p target
for arm in new base; do
  if [ $arm = base ]; then export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS="-C target-cpu=x86-64-v3 -C link-arg=-Wl,--compress-debug-sections=zlib"; fi
  timeout 3000 nice -n 19 cargo build --locked --release -p atomos-printd --target-dir target/speed9-$arm > /tmp/speed9-$arm.log 2>&1; echo "$arm build exit $?"; rm -f /tmp/speed9-$arm.log
  p=target/speed9-$arm/release/atomos-printd
  echo "$arm atomos-printd: $(stat -c %s $p) bytes; $(readelf -d $p | grep -oE '\((GNU_HASH|HASH)\)' | sort -u | tr '\n' ' '); .text $(size -A $p | awk '$1==".text"{print $2}')"
  objcopy -O binary --only-section=.text $p /tmp/speed9-rust-$arm.text
done
unset CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS
cmp -s /tmp/speed9-rust-new.text /tmp/speed9-rust-base.text && echo "atomos-printd: .text the same bytes in both arms" || echo "atomos-printd: .text differs"
for arm in new base base new; do
  n=$(valgrind --tool=cachegrind --cache-sim=no --cachegrind-out-file=/dev/null target/speed9-$arm/release/atomos-printd --version 2>&1 >/dev/null | awk '/I *refs:/{gsub(",","",$NF); print $NF}')
  echo "instructions $arm: atomos-printd --version $n"
done
rm -f /tmp/speed9-rust-*.text
echo "SPEED9-END"
```

## atomos's Rust against the base, again (run 10)

The base arm by `RUSTFLAGS`, which cargo takes in place of the
configuration's rustflags; rustc's flags and the link line printed for
each arm (`cargo rustc -v -- --print link-args`); the binaries copied to
paths of one length, since the program's path is part of what the loader
does; and the `cc` crates' own tests in both arms. Run by `vm-run.sh` as
`bash -c "$(cat run10.sh)"`:

```sh
set -u
cd /srv/work/blocks/atomos-linkdefaults || exit 2
export CARGO_TERM_COLOR=never
mkdir -p target
echo "HEAD $(git rev-parse HEAD); host $(hostname); cc $(cc --version | head -1)"
echo "== Debian's GCC specs on the hash style: $(gcc -dumpspecs | grep -oE -- '--hash-style=[a-z]+' | sort -u | tr '\n' ' ')"
echo "== the Rust arms: new (the config) and base (RUSTFLAGS alone, which cargo takes in place of the config's)"
for arm in new bas; do
  if [ $arm = bas ]; then export RUSTFLAGS="-C target-cpu=x86-64-v3 -C link-arg=-Wl,--compress-debug-sections=zlib"; else unset RUSTFLAGS; fi
  TD=target/s10-$arm
  timeout 3000 nice cargo rustc --locked --release -p atomos-printd --bin atomos-printd --target-dir $TD -v -- --print link-args > /tmp/c16-$arm.log 2>&1; echo "$arm build exit $?"
  r=$(grep -F -- "--crate-name atomos_printd" /tmp/c16-$arm.log | grep -F -- "--crate-type bin" | tail -1)
  echo "$arm rustc's flags for the program: hash-style $(echo "$r" | grep -o -- '--hash-style=gnu' | wc -l), target-cpu $(echo "$r" | grep -o 'target-cpu=x86-64-v3' | wc -l), compress $(echo "$r" | grep -o 'compress-debug-sections=zlib' | wc -l)"
  l=$(grep -E '^LC_ALL="C" .*"-fuse-ld=lld"|^"cc" ' /tmp/c16-$arm.log | tail -1)
  [ -z "$l" ] && l=$(grep -F -- '-fuse-ld=lld' /tmp/c16-$arm.log | tail -1)
  echo "$arm link line: hash-style $(echo "$l" | grep -o -- '--hash-style=gnu' | wc -l); $(echo "$l" | grep -oE -- '"-Wl,[^"]*"' | grep -vE 'Bstatic|Bdynamic|whole-archive|-plugin|--version-script|--gc-sections|--as-needed|-z,(relro|now|noexecstack)|-O1|--eh-frame-hdr|--start-group|--end-group' | tr '\n' ' ' | cut -c1-300)"
  mkdir -p /tmp/s10/$arm; cp $TD/release/atomos-printd /tmp/s10/$arm/p
  p=/tmp/s10/$arm/p
  echo "$arm atomos-printd: $(stat -c %s $p) bytes; $(readelf -d $p | grep -oE '\((GNU_HASH|HASH)\)' | sort -u | tr '\n' ' '); .text $(size -A $p | awk '$1==".text"{print $2}')"
  objcopy -O binary --only-section=.text $p /tmp/s10/$arm.text
done
unset RUSTFLAGS
cmp -s /tmp/s10/new.text /tmp/s10/bas.text && echo "atomos-printd: .text the same bytes in both arms" || echo "atomos-printd: .text differs"
cmp -s /tmp/s10/new/p /tmp/s10/bas/p && echo "atomos-printd: the whole file the same bytes" || echo "atomos-printd: the files differ in $(cmp -l /tmp/s10/new/p /tmp/s10/bas/p | wc -l) bytes"
for arm in new bas bas new; do
  n=$(valgrind --tool=cachegrind --cache-sim=no --cachegrind-out-file=/dev/null /tmp/s10/$arm/p --version 2>&1 >/dev/null | awk '/I *refs:/{gsub(",","",$NF); print $NF}')
  echo "instructions $arm: atomos-printd --version $n"
done
rm -rf /tmp/s10 /tmp/c16-*.log /tmp/c16*.log /tmp/c16-profile.rs
echo "== the C crates' own tests, base arm with RUSTFLAGS alone and the base's CFLAGS"
for arm in new bas; do
  if [ $arm = bas ]; then export RUSTFLAGS="-C target-cpu=x86-64-v3 -C link-arg=-Wl,--compress-debug-sections=zlib" CFLAGS_x86_64_unknown_linux_gnu="-march=x86-64-v3"; else unset RUSTFLAGS CFLAGS_x86_64_unknown_linux_gnu; fi
  for c in bzip2-sys liblzma-sys libz-sys zstd-sys psm stacker wayland-backend; do
    nice cargo test --locked -p $c --target-dir target/c16-$arm > /tmp/c16x.log 2>&1; rc=$?
    echo "$arm $c exit $rc: $(grep -E '^test result' /tmp/c16x.log | awk '{p+=$4; f+=$6} END {print p" passed, "f" failed"}') $(grep -m1 -F 'cannot be tested' /tmp/c16x.log | cut -c1-160)"
  done
done
rm -f /tmp/c16x.log
echo "CHECK16-END"
```
