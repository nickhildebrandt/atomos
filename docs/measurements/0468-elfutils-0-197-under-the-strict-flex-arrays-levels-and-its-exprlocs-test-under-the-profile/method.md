# 0468 -- the method: scripts as they ran

The runs went through `vm-run.sh` on the shared build VMs, in a scratch
directory of their own, never on the workstation:
- elfutils 0.197's release was fetched there from
  `https://sourceware.org/elfutils/ftp/0.197/elfutils-0.197.tar.bz2` and
  held to the recipe's SHA-256,
  `1fdf525f22dcf796d99a99ba3ea00a1f7b1ae5421bc62e8443a708920b99b904`.
- `elfmatrix.sh` lays a Debian 13 build root by mmdebstrap (unshare mode,
  nothing installed on the VM; GCC 14.2.0-19, binutils 2.44) and runs
  `inner-elf.sh` in it: each arm configures, builds with `make -k`, runs
  the suite or one test of it, then varlocs itself on the arm's
  `libelf.so` and readelf's dump of its DWARF.

Run 1 (atomos-build11) ran the first form below. Its single-flag arms
(`f1-*`, `up-gc`) gave no verdict: they asked `make check
TESTS=run-exprlocs-self.sh` at the top level, where no directory but
`tests` has that test, so make failed in `libelf` before it ran; and its
varlocs probe ran without the build's libraries on `LD_LIBRARY_PATH`.
Run 2 (atomos-build10) ran the second form, which builds every test
program first and runs the one test in `tests`.

The root has no `free` (procps), so `run-large-elf-file.sh` skips there
for want of a reading of free memory: 10 skipped where the lab's Mesa
root, which has it, skips 9.

### `elfmatrix.sh`

```bash
#!/bin/bash
# Lab only (never lands): a Debian 13 build root (mmdebstrap, unshare) with
# GCC 14 and elfutils 0.197's release, and inner-elf.sh in it.
set -uo pipefail
W=/srv/work/slots/$(id -un)/mesarecipe
L=$(cd "$(dirname "$0")" && pwd)
OUT=$W/out/${OUTNAME:-elfmatrix}
rm -rf "$OUT"; mkdir -p "$OUT" "$W/tmp"; export TMPDIR=$W/tmp
mmdebstrap --mode=unshare --variant=buildd \
  --include=pkgconf,bison,flex,gawk,m4,zlib1g-dev,libzstd-dev,binutils,file,bzip2,xz-utils,zstd \
  --customize-hook='mkdir -p "$1/logs" "$1/work" "$1/src/elfutils"' \
  --customize-hook="sync-in $W/dl/elfutils-0.197 /src/elfutils" \
  --customize-hook="upload $L/inner-elf.sh /inner-elf.sh" \
  --customize-hook="chroot \"\$1\" env ARMS='${ARMS:-all}' bash -c 'bash /inner-elf.sh > /logs/inner.log 2>&1; echo inner exit \$? >> /logs/inner.log'; true" \
  --customize-hook="sync-out /logs $OUT/logs" \
  trixie /dev/null > "$OUT/mmdebstrap.log" 2>&1
echo "mmdebstrap exit $?"; tail -n 3 "$OUT/mmdebstrap.log"
cat "$OUT/logs/inner.log"
```

## Run 1

### `inner-elf.sh, run 1`

```bash
#!/bin/bash
# Lab only (never lands): elfutils 0.197 by GCC under the strict-flex-arrays
# levels, and the cause of run-exprlocs-self.sh, inside a Debian 13 root.
set -uo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
JOBS=$(nproc)
COMMON='-g -D_FORTIFY_SOURCE=3 -D_GLIBCXX_ASSERTIONS -fstack-protector-strong -fstack-clash-protection -fcf-protection=full -ftrivial-auto-var-init=zero -fstrict-flex-arrays=3 -ffunction-sections -fdata-sections'
PLAN="-march=x86-64-v3 -O2 $COMMON"
LDF='-Wl,-z,relro,-z,now,-z,noexecstack -Wl,--as-needed -Wl,--gc-sections'
EARGS='--prefix=/usr --libdir=/usr/lib --sysconfdir=/etc --localstatedir=/var --runstatedir=/run --enable-option-checking=fatal --with-zlib --with-zstd --without-bzlib --without-lzma --disable-libdebuginfod --disable-debuginfod'
echo "gcc: $(gcc --version | head -n1); ld: $(ld --version | head -n1)"
arm() { # name cflags ldflags configure-args check(full|exprlocs|no)
  local name=$1 cflags=$2 ldflags=$3 args=$4 check=$5 d=/work/$1
  rm -rf $d; cp -a /src/elfutils $d; mkdir -p /logs/$name
  echo "== $name: CFLAGS=[$cflags] LDFLAGS=[$ldflags] ARGS=[$args]" | tee /logs/$name/arm.txt
  ( cd $d && if [ "$cflags" = default ]; then env -i PATH="$PATH" HOME=/nonexistent LC_ALL=C SOURCE_DATE_EPOCH=1792454242 CC=gcc ./configure $args; \
            else env -i PATH="$PATH" HOME=/nonexistent LC_ALL=C SOURCE_DATE_EPOCH=1792454242 CC=gcc CFLAGS="$cflags" CXXFLAGS="$cflags" LDFLAGS="$ldflags" ./configure $args; fi ) > /logs/$name/configure.txt 2>&1 || { echo "$name: configure failed"; return 1; }
  ( cd $d && make -k -j $JOBS ) > /logs/$name/make.txt 2>&1; local rc=$?
  echo "$name: make exit $rc, $(grep -c ' error: ' /logs/$name/make.txt) error lines"
  grep -o 'error: .*' /logs/$name/make.txt | sed 's/[0-9]\+//g' | sort | uniq -c | sort -rn | head -n 6
  grep -E '^[a-z/_.-]+\.[ch]:[0-9]+:[0-9]+: error' /logs/$name/make.txt | cut -d: -f1,2 | sort | uniq -c | sort -rn | head -n 12
  [ $rc = 0 ] || return 1
  case $check in
    full) ( cd $d && timeout 3600 make -j $JOBS check ) > /logs/$name/check.txt 2>&1; echo "$name: make check exit $?"
          grep -E '^# (TOTAL|PASS|SKIP|XFAIL|FAIL|XPASS|ERROR)' /logs/$name/check.txt | tail -n 7 | tr '\n' ' '; echo
          grep -E '^FAIL: ' /logs/$name/check.txt; cp $d/tests/test-suite.log /logs/$name/ 2>/dev/null ;;
    exprlocs) ( cd $d && make -j $JOBS check TESTS=run-exprlocs-self.sh ) > /logs/$name/check.txt 2>&1; echo "$name: run-exprlocs-self.sh: make check exit $?"
          grep -E '^(PASS|FAIL): run-exprlocs' /logs/$name/check.txt ;;
  esac
  # What varlocs meets in the built libelf.so: functions whose DWARF starts at address 0
  ( cd $d && tests/varlocs --exprlocs -e libelf/libelf.so > /dev/null 2> /logs/$name/varlocs.err; echo "$name: varlocs on libelf.so exit $?"; head -n 3 /logs/$name/varlocs.err )
  echo "$name: DW_AT_low_pc 0 in libelf.so's DWARF: $(readelf --debug-dump=info $d/libelf/libelf.so 2>/dev/null | grep -cE 'DW_AT_low_pc +: 0x0$')"
}
want() { [ "${ARMS:-all}" = all ] || [[ ",$ARMS," == *",$1,"* ]]; }
# Upstream's own default build with this compiler: its configure's flags (-g -O2), no LDFLAGS
want up-plain && arm up-plain default '' '' full
want up-args && arm up-args default '' "$EARGS" full
# The plan's flags with each strict-flex-arrays level
want flex3 && arm flex3 "$PLAN" "$LDF" "$EARGS" no
want flex2 && arm flex2 "${PLAN/-fstrict-flex-arrays=3/-fstrict-flex-arrays=2}" "$LDF" "$EARGS" full
want flex1 && arm flex1 "${PLAN/-fstrict-flex-arrays=3/-fstrict-flex-arrays=1}" "$LDF" "$EARGS" full
# The cause of run-exprlocs-self.sh: the plan at level 1 without one part at a time
F1="${PLAN/-fstrict-flex-arrays=3/-fstrict-flex-arrays=1}"
want f1-nogc && arm f1-nogc "$F1" "${LDF/ -Wl,--gc-sections/}" "$EARGS" exprlocs
want f1-nosections && arm f1-nosections "${F1/ -ffunction-sections -fdata-sections/}" "$LDF" "$EARGS" exprlocs
want f1-nozero && arm f1-nozero "${F1/ -ftrivial-auto-var-init=zero/}" "$LDF" "$EARGS" exprlocs
want f1-nocf && arm f1-nocf "${F1/ -fcf-protection=full/}" "$LDF" "$EARGS" exprlocs
want up-gc && arm up-gc "-g -O2 -ffunction-sections -fdata-sections" "-Wl,--gc-sections" "$EARGS" exprlocs
echo "== done $(date -u +%FT%TZ)"
```

## Run 2

### `inner-elf.sh, run 2`

```bash
#!/bin/bash
# Lab only (never lands): elfutils 0.197 by GCC under the strict-flex-arrays
# levels, and the cause of run-exprlocs-self.sh, inside a Debian 13 root.
set -uo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
JOBS=$(nproc)
COMMON='-g -D_FORTIFY_SOURCE=3 -D_GLIBCXX_ASSERTIONS -fstack-protector-strong -fstack-clash-protection -fcf-protection=full -ftrivial-auto-var-init=zero -fstrict-flex-arrays=3 -ffunction-sections -fdata-sections'
PLAN="-march=x86-64-v3 -O2 $COMMON"
LDF='-Wl,-z,relro,-z,now,-z,noexecstack -Wl,--as-needed -Wl,--gc-sections'
EARGS='--prefix=/usr --libdir=/usr/lib --sysconfdir=/etc --localstatedir=/var --runstatedir=/run --enable-option-checking=fatal --with-zlib --with-zstd --without-bzlib --without-lzma --disable-libdebuginfod --disable-debuginfod'
echo "gcc: $(gcc --version | head -n1); ld: $(ld --version | head -n1)"
arm() { # name cflags ldflags configure-args check(full|exprlocs|no)
  local name=$1 cflags=$2 ldflags=$3 args=$4 check=$5 d=/work/$1
  rm -rf $d; cp -a /src/elfutils $d; mkdir -p /logs/$name
  echo "== $name: CFLAGS=[$cflags] LDFLAGS=[$ldflags] ARGS=[$args]" | tee /logs/$name/arm.txt
  ( cd $d && if [ "$cflags" = default ]; then env -i PATH="$PATH" HOME=/nonexistent LC_ALL=C SOURCE_DATE_EPOCH=1792454242 CC=gcc ./configure $args; \
            else env -i PATH="$PATH" HOME=/nonexistent LC_ALL=C SOURCE_DATE_EPOCH=1792454242 CC=gcc CFLAGS="$cflags" CXXFLAGS="$cflags" LDFLAGS="$ldflags" ./configure $args; fi ) > /logs/$name/configure.txt 2>&1 || { echo "$name: configure failed"; return 1; }
  ( cd $d && make -k -j $JOBS ) > /logs/$name/make.txt 2>&1; local rc=$?
  echo "$name: make exit $rc, $(grep -c ' error: ' /logs/$name/make.txt) error lines"
  grep -o 'error: .*' /logs/$name/make.txt | sed 's/[0-9]\+//g' | sort | uniq -c | sort -rn | head -n 6
  grep -E '^[a-z/_.-]+\.[ch]:[0-9]+:[0-9]+: error' /logs/$name/make.txt | cut -d: -f1,2 | sort | uniq -c | sort -rn | head -n 12
  [ $rc = 0 ] || return 1
  case $check in
    full) ( cd $d && timeout 3600 make -j $JOBS check ) > /logs/$name/check.txt 2>&1; echo "$name: make check exit $?"
          grep -E '^# (TOTAL|PASS|SKIP|XFAIL|FAIL|XPASS|ERROR)' /logs/$name/check.txt | tail -n 7 | tr '\n' ' '; echo
          grep -E '^FAIL: ' /logs/$name/check.txt; cp $d/tests/test-suite.log /logs/$name/ 2>/dev/null ;;
    exprlocs) ( cd $d && make -j $JOBS check TESTS= && make -C tests check TESTS=run-exprlocs-self.sh ) > /logs/$name/check.txt 2>&1; echo "$name: run-exprlocs-self.sh: make check exit $?"
          grep -E '^(PASS|FAIL): run-exprlocs' /logs/$name/check.txt; cp $d/tests/run-exprlocs-self.sh.log /logs/$name/ 2>/dev/null ;;
  esac
  # What varlocs meets in the built libelf.so: functions whose DWARF starts at address 0
  ( cd $d && LD_LIBRARY_PATH=$d/libelf:$d/libdw:$d/backends:$d/libasm tests/varlocs --exprlocs -e libelf/libelf.so > /logs/$name/varlocs.out 2> /logs/$name/varlocs.err; echo "$name: varlocs on libelf.so exit $?"; head -n 3 /logs/$name/varlocs.err; echo "-- last DIEs before it:"; tail -n 8 /logs/$name/varlocs.out )
  readelf --debug-dump=info $d/libelf/libelf.so > /logs/$name/info.txt 2>&1
  echo "$name: DW_AT_low_pc of 0 in libelf.so's DWARF: $(grep -cE 'DW_AT_low_pc[[:space:]]*:[[:space:]]*0x0[[:space:]]*$' /logs/$name/info.txt); subprograms: $(grep -c DW_TAG_subprogram /logs/$name/info.txt)"
}
want() { [ "${ARMS:-all}" = all ] || [[ ",$ARMS," == *",$1,"* ]]; }
F2="${PLAN/-fstrict-flex-arrays=3/-fstrict-flex-arrays=2}"
NOGC="${LDF/ -Wl,--gc-sections/}"
# Control: upstream's own default build (configure's -g -O2, no LDFLAGS)
want up-plain && arm up-plain default '' "$EARGS" exprlocs
# Upstream's flags plus section splitting, without and with the linker's section collection
want up-sec && arm up-sec "-g -O2 -ffunction-sections -fdata-sections" "" "$EARGS" exprlocs
want up-gc && arm up-gc "-g -O2 -ffunction-sections -fdata-sections" "-Wl,--gc-sections" "$EARGS" exprlocs
want up-gconly && arm up-gconly "-g -O2" "-Wl,--gc-sections" "$EARGS" exprlocs
# The plan at level 2, whole and without the linker's section collection (whole suite)
want f2 && arm f2 "$F2" "$LDF" "$EARGS" exprlocs
want f2-nogc && arm f2-nogc "$F2" "$NOGC" "$EARGS" full
echo "== done $(date -u +%FT%TZ)"
```

## Run 4

Run 4 (atomos-build3, 2026-12-28) is the elfutils part of the lab's chain
(measurement 0457's `build.sh` and `inner.sh`, the same Debian 13 build root
with the official Clang 23.1.8 and GCC 14.2.0-19), with no test built or
run. The radeonsi check read the installed files afterwards: libgallium's
undefined `elf_*` symbols with their versions against the planned
`libelf.so.1`'s defined ones (`nm -D`), and `ldd -r` with the planned
elfutils first on `LD_LIBRARY_PATH`.

### `inner.sh`, run 4: the flags and the elfutils part

```bash
FLAGS='-march=x86-64-v3 -g -D_FORTIFY_SOURCE=3 -D_GLIBCXX_ASSERTIONS -fstack-protector-strong -fstack-clash-protection -fcf-protection=full -ftrivial-auto-var-init=zero -fstrict-flex-arrays=3 -ffunction-sections -fdata-sections'
LDF='-Wl,-z,relro,-z,now,-z,noexecstack -Wl,--as-needed -Wl,--gc-sections'
...
# elfutils 0.197 (signed 2026-10-19T23:57:22Z): no suite built or run (D-20261225-0414-8). By Clang, as
# every recipe is, where its libraries build so -- one try (the coordinator, 2026-12-28): the profile
# unchanged, then -fstrict-flex-arrays=2 in level 3's place (D-20261227-1936, measurement 0468) with the
# profile's --gc-sections; GCC's builds beside it for the fallback and for the ABI comparison with the
# former plan (GCC, level 2, no --gc-sections); the planned compiler's -O3 for the tuning row.
EARGS='--prefix=/usr --libdir=/usr/lib --sysconfdir=/etc --localstatedir=/var --runstatedir=/run --enable-option-checking=fatal --with-zlib --with-zstd --without-bzlib --without-lzma --disable-libdebuginfod --disable-debuginfod'
EPLAN="-march=x86-64-v3 -O2 ${FLAGS#-march=x86-64-v3 }"
elf_build() { # dir flags destdir ldflags cc
  local dir=$1 flags=$2 dest=$3 ldflags=$4 cc=$5 cxx=g++; [ "$cc" = clang ] && cxx=clang++
  rm -rf "$dir"; cp -a /src/elfutils "$dir"
  ( cd "$dir" && env -i PATH="$PATH" HOME=/nonexistent LC_ALL=C SOURCE_DATE_EPOCH=1792454242 CC=$cc CXX=$cxx CFLAGS="$flags" CXXFLAGS="$flags" LDFLAGS="$ldflags" PKG_CONFIG_LIBDIR=/usr/lib/pkgconfig:/usr/share/pkgconfig:/usr/lib/x86_64-linux-gnu/pkgconfig \
      bash -c "./configure $EARGS && make -k -j $JOBS && make install DESTDIR=$dest" )
}
if want elfutils; then
  mkdir -p /logs/elfutils /out/elfutils /out/elfutils-o3
  EFL="${EPLAN/ -fstrict-flex-arrays=3/} -fstrict-flex-arrays=2"
  ELDF="${LDF/ -Wl,--gc-sections/}"
  { echo "profile CFLAGS: $EPLAN"; echo "planned CFLAGS: $EFL; LDFLAGS: $LDF"; } > /logs/elfutils/attempts.txt
  for arm in "clang-l3|$EPLAN|$LDF|clang" "clang-l2|$EFL|$LDF|clang" "gcc-l2|$EFL|$LDF|gcc" "gcc-former|$EFL|$ELDF|gcc"; do
    IFS='|' read -r name fl ld cc <<< "$arm"
    elf_build /src/elfutils-$name "$fl" /out/elfutils-$name "$ld" "$cc" > /logs/elfutils/$name.txt 2>&1; rc=$?
    echo "elfutils $name ($cc): exit $rc, $(grep -c ' error: ' /logs/elfutils/$name.txt) errors" | tee -a /logs/elfutils/attempts.txt
    grep -o 'error: .*' /logs/elfutils/$name.txt | sed 's/[0-9]\+//g' | sort | uniq -c | sort -rn | head -n 6 | tee -a /logs/elfutils/attempts.txt
    grep -E '^[a-z/_.-]+\.[ch]:[0-9]+:[0-9]+: error' /logs/elfutils/$name.txt | cut -d: -f1,2 | sort | uniq -c | sort -rn | head -n 8 | tee -a /logs/elfutils/attempts.txt
  done
  if [ -f /out/elfutils-clang-l2/usr/lib/libelf-0.197.so ]; then PCC=clang; else PCC=gcc; fi
  echo "planned compiler: $PCC" | tee -a /logs/elfutils/attempts.txt
  cp -a /out/elfutils-$PCC-l2/. /out/elfutils/
  elf_build /src/elfutils-o3 "${EFL/ -O2 / -O3 }" /out/elfutils-o3 "$LDF" "$PCC" > /logs/elfutils/o3.txt 2>&1; echo "elfutils -O3 ($PCC): exit $?" | tee -a /logs/elfutils/attempts.txt
  # The former plan against the new one: exported symbols with their versions, and abidiff over the
  # builds' own debug information.
  for lib in libelf/libelf.so libdw/libdw.so libasm/libasm.so; do
    a=/src/elfutils-gcc-former/$lib; b=/src/elfutils-$PCC-l2/$lib
    nm -D --defined-only --with-symbol-versions "$a" | awk '{print $NF, $(NF-1)}' | sort > /tmp/a.txt
    nm -D --defined-only --with-symbol-versions "$b" | awk '{print $NF, $(NF-1)}' | sort > /tmp/b.txt
    echo "symbols $lib: former $(wc -l < /tmp/a.txt), planned $(wc -l < /tmp/b.txt), differing $(diff /tmp/a.txt /tmp/b.txt | grep -c '^[<>]')" | tee -a /logs/elfutils/attempts.txt
    abidiff "$a" "$b" > /logs/elfutils/abidiff-$(basename $lib).txt 2>&1; echo "abidiff $lib: exit $?" | tee -a /logs/elfutils/attempts.txt
    head -n 12 /logs/elfutils/abidiff-$(basename $lib).txt
    echo "size $lib: former $(stat -c %s $a) planned $(stat -c %s $b)" | tee -a /logs/elfutils/attempts.txt
  done
  [ -d /out/elfutils/usr ] && installed elfutils
fi
```
