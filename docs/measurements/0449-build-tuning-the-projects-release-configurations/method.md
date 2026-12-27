# 0449 -- the method: scripts as they ran

The runs went through `vm-run.sh` on the shared build VMs, in a scratch
directory of their own (the sources fetched and held to the recipes'
SHA-256 there, `fetch.sh`), never on the workstation. Each run rebuilt its
arms from the sources: a run's block is synced afresh, so nothing of an
earlier run was reused. The builds are bit for bit the same from run to run
and machine to machine (expat's two libraries hash
`19882e5f...` and `cb4675e8...` in runs 1, 3 and 4: `builds.txt`).

- **Run 1** (`mbench.sh` with 21 rounds and without the `lib-` cases), atomos-build3, load 0.37 to 0.90 a core (the rows' `load1` over 64): `run1-build3.tsv`.
- **Run 2** (`mbench2.sh`), atomos-build3, load 1.88 to 2.46 a core: `run2-build3.tsv`.
- **Run 3** (`mbench.sh` as below, 31 rounds), atomos-build11, load 1.83 to 3.69 a core: `run3-build11.tsv`.
- **Run 4** (`mbench4.sh`): instructions retired, valgrind 3.24's cachegrind without cache simulation, on inputs a tenth the size, atomos-build19: `instructions.txt`; **run 5** (`mbench5.sh`): the same per function, `pcre2-zeroing-by-function.txt`, atomos-build8.
- **The Rust run** (`rbench.sh`), atomos-build20, load 2.52 to 2.66 a core, the tree of develop `cd29e401d4`: `rust-frame-pointers.tsv`, and its two instruction counts in `instructions.txt`.

The compilers are the build VMs' own (Debian's Clang 19.1.7, Rust 1.101.0),
standing in for M24.5's toolchain (the official Clang release), and the
flags are the line's common part with x86-64-v3; each arm differs from the
other in one flag alone.

The statistic is `ab.py`'s, measurement 0218's driver with its arms renamed
(`a`, `b`; `ab` the A/A twin): the Hodges-Lehmann factor of the processor
times (user and system, from `wait4`'s rusage) with the exact Mann-Whitney
interval at 99 %, a paired signed-rank reading and the ratio of the
fastest runs; the arm going first alternates round by round, and each case
is run once unmeasured first. It is a port of `atomos-ci`'s
`bench::statistics`, a second implementation of the one statistic, and
is not used again: the brief 05-benchcommand (the coordinator's ruling of
2026-12-27) adds a scenario that times a program's command to the bench,
which then judges such an A/B by its own statistic; PCRE2's rerun on the
test laptop and the Rust PGO and allocator rows go through it.

## sources.tsv

```
binutils	https://ftp.gnu.org/gnu/binutils/binutils-2.47.tar.xz	154ab23b60070e8f27013c22977f1129425d67d1e8acd6e13010e617811e4cff
expat	https://github.com/libexpat/libexpat/releases/download/R_2_11_0/expat-2.11.0.tar.xz	61e7614b602201c28a189dafee78f5bceaee192bbde46a930752ff09cf5542fa
libgcrypt	https://gnupg.org/ftp/gcrypt/libgcrypt/libgcrypt-1.12.5.tar.bz2	e44f3071bd66b6b06b7982af42bef28001984f7ea240f9fa74b575202686cbdd
libseccomp	https://github.com/seccomp/libseccomp/releases/download/v2.6.2/libseccomp-2.6.2.tar.gz	6b845d352c6d7887d8d134c43d86850d40f5dcee11ad1675c18197ae4d869d42
libtirpc	https://downloads.sourceforge.net/project/libtirpc/libtirpc/1.3.8/libtirpc-1.3.8.tar.bz2	8839959bfcc7a0f4c609d8e4f53f1c67ae33de23775ec35beb39ff15adf11920
mpfr	https://www.mpfr.org/mpfr-4.2.2/mpfr-4.2.2.tar.xz	b67ba0383ef7e8a8563734e2e889ef5ec3c3b898a01d00fa0a6869ad81c6ce01
util-linux-libraries	https://www.kernel.org/pub/linux/utils/util-linux/v2.42/util-linux-2.42.4.tar.xz	fbd62a100ab7bb8746ba0661255c3c48185b1e9021507c624da01fbc696330ec
xz	https://github.com/tukaani-project/xz/releases/download/v5.8.5/xz-5.8.5.tar.xz	753b33d20371fc0765e202763ef7771000b255fcb0b73951cf8c2baa86be47d2
openssl	https://github.com/openssl/openssl/releases/download/openssl-3.5.10/openssl-3.5.10.tar.gz	809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03
pcre2	https://github.com/PCRE2Project/pcre2/releases/download/pcre2-10.50/pcre2-10.50.tar.bz2	7fab184d17d8f24f52deb4eb3782af7484541913cbc75295c5d292b1cf9e1a1d
brotli	https://github.com/google/brotli/archive/refs/tags/v1.2.1.tar.gz	98d35d11a78dc453aebb7d10c3748f3f73ff78c8267c0dc697b8631f67bf7e8f
libpsl	https://github.com/rockdaboot/libpsl/releases/download/0.23.3/libpsl-0.23.3.tar.gz	93941f85a1e7bd593fa94f299233cb5dfc91cd144fd9a78a6ceb75001c5b03be
systemd	https://github.com/systemd/systemd/archive/refs/tags/v263.tar.gz	0749f85aab882f95d0125077682276e4b3553af9e818ac10a8e16844f46c6851
gcc	https://ftp.gnu.org/gnu/gcc/gcc-16.2.0/gcc-16.2.0.tar.xz	e6738e29597f733270731aa90600f37ffdc045079dfc27ec7e8192cc81085c3e
```

## fetch.sh

```bash
#!/bin/bash
# Fetch each release, hold it to the recipe's SHA-256, unpack it under src/<name>.
set -u
here=$(pwd); mkdir -p dl src
while IFS=$'\t' read -r name url sum; do
  f="dl/$name.$(basename "$url" | sed 's/.*\.tar\./tar./')"
  [ -s "$f" ] || curl -fsSL --retry 3 -o "$f" "$url" || { echo "FETCH-FAIL $name"; continue; }
  got=$(sha256sum "$f" | cut -d' ' -f1)
  if [ "$got" != "$sum" ]; then echo "SHA-MISMATCH $name $got"; rm -f "$f"; continue; fi
  if [ ! -d "src/$name" ]; then mkdir -p "src/$name" && tar -xf "$f" -C "src/$name" --strip-components=1; fi
  echo "OK $name"
done < sources.tsv
echo "== tools"; for t in gcc clang clang-19 clang-20 clang-21 meson cmake ninja hyperfine perf; do printf '%s: ' $t; command -v $t >/dev/null && $t --version 2>&1 | head -1 || echo none; done
nproc; uptime
```

## gen.py (the inputs: a 112 MB XML document, a 152 MB log of 2,000,000 lines)

```python
#!/usr/bin/env python3
"""Fixed inputs for the benches: an XML document and a log text, seeded."""
import random, sys
r = random.Random(20261227)
with open(sys.argv[1], "w") as x:
    x.write('<?xml version="1.0" encoding="UTF-8"?>\n<feed xmlns="urn:example">\n')
    for i in range(400000):
        x.write(f'  <entry id="e{i}" kind="{r.choice(["a","bb","ccc"])}" n="{r.randint(0,10**9)}"><title>Item {i} &amp; more</title>'
                f'<body lang="en">{"".join(r.choice("abcdefghij klmno") for _ in range(r.randint(40,200)))}</body>'
                f'<link href="https://example.org/{i}/{r.randint(0,999)}"/></entry>\n')
    x.write('</feed>\n')
with open(sys.argv[2], "w") as t:
    for i in range(2000000):
        t.write(f'2026-12-27T01:{i%60:02d}:{i%60:02d} host{r.randint(0,99)} unit{r.randint(0,999)}.service '
                f'key{r.randint(0,9)}={r.randint(0,99999)} status={r.choice(["ok","ok","ok","fail"])} took={r.randint(1,9999)}ms\n')
```

## mbench.sh (runs 1 and 3)

```bash
#!/bin/bash
# Measurement for buildtuning: expat -O2 against -O3 (row 15's first),
# PCRE2's interpreter with and without -ftrivial-auto-var-init=zero.
set -eu
./fetch.sh >/dev/null
top=$(pwd); J=$(nproc); J=$((J/2))
export CC=clang CXX=clang++
CF="-march=x86-64-v3 -g -D_FORTIFY_SOURCE=3 -D_GLIBCXX_ASSERTIONS -fstack-protector-strong -fstack-clash-protection -fcf-protection=full -ftrivial-auto-var-init=zero -fstrict-flex-arrays=3 -ffunction-sections -fdata-sections"
LD="-Wl,-z,relro,-z,now,-z,noexecstack -Wl,--as-needed -Wl,--gc-sections"
export SOURCE_DATE_EPOCH=1795456668
clang --version | head -1
mkdir -p data; [ -s data/big.xml ] || python3 gen.py data/big.xml data/log.txt
ls -l data
# expat: a = its release (-O2), b = -O3
for arm in a b; do
  lvl=-O2; [ $arm = b ] && lvl=-O3
  rm -rf b-expat-$arm inst-expat-$arm; cp -a src/expat b-expat-$arm
  (cd b-expat-$arm && CFLAGS="$lvl $CF" CXXFLAGS="$lvl $CF" LDFLAGS="$LD" ./configure -q --prefix=$top/inst-expat-$arm --disable-static --without-docbook >/dev/null && make -s -j$J >/dev/null && make -s install >/dev/null)
done
(cd b-expat-b && make -s -j$J check > ../expat-b-check.log 2>&1; echo "expat -O3 make check exit $?")
sha256sum inst-expat-a/lib/libexpat.so.1.* inst-expat-b/lib/libexpat.so.1.*
# PCRE2: a = the profile (zero-init on), b = without -ftrivial-auto-var-init=zero
for arm in a b; do
  f="$CF"; [ $arm = b ] && f="${CF/ -ftrivial-auto-var-init=zero/}"
  rm -rf b-pcre2-$arm
  CFLAGS="$f" LDFLAGS="$LD" cmake -S src/pcre2 -B b-pcre2-$arm -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=ON -DBUILD_STATIC_LIBS=OFF -DPCRE2_SUPPORT_JIT=OFF -DPCRE2_BUILD_PCRE2GREP=ON -DPCRE2_BUILD_TESTS=ON -DPCRE2_SUPPORT_UNICODE=ON >/dev/null
  cmake --build b-pcre2-$arm -j$J >/dev/null
done
(cd b-pcre2-b && ctest -j$J > ../pcre2-b-ctest.log 2>&1; echo "pcre2 without zero-init ctest exit $?")
(cd b-pcre2-a && ctest -j$J > ../pcre2-a-ctest.log 2>&1; echo "pcre2 profile ctest exit $?")
grep -rn "PCRE2_KEEP_UNINITIALIZED" src/pcre2/src/*.c | head
grep -c "ftrivial-auto-var-init" b-pcre2-a/CMakeCache.txt b-pcre2-b/CMakeCache.txt || true
cat > cases.tsv <<CASES
aa:expat-xmlwf	31	LD_LIBRARY_PATH=$top/inst-expat-{L}/lib $top/inst-expat-{L}/bin/xmlwf $top/data/big.xml
expat-xmlwf	31	LD_LIBRARY_PATH=$top/inst-expat-{L}/lib $top/inst-expat-{L}/bin/xmlwf $top/data/big.xml
aa:pcre2grep	31	$top/b-pcre2-{L}/pcre2grep -c 'key[0-9]=([0-9]+) status=(ok|fail) took=[0-9]{3,}ms' $top/data/log.txt
pcre2grep	31	$top/b-pcre2-{L}/pcre2grep -c 'key[0-9]=([0-9]+) status=(ok|fail) took=[0-9]{3,}ms' $top/data/log.txt
aa:pcre2grep-short	31	$top/b-pcre2-{L}/pcre2grep -c 'fail' $top/data/log.txt
pcre2grep-short	31	$top/b-pcre2-{L}/pcre2grep -c 'fail' $top/data/log.txt
aa:lib-pcre2grep	31	LD_LIBRARY_PATH=$top/b-pcre2-{L} $top/b-pcre2-a/pcre2grep -c 'key[0-9]=([0-9]+) status=(ok|fail) took=[0-9]{3,}ms' $top/data/log.txt
lib-pcre2grep	31	LD_LIBRARY_PATH=$top/b-pcre2-{L} $top/b-pcre2-a/pcre2grep -c 'key[0-9]=([0-9]+) status=(ok|fail) took=[0-9]{3,}ms' $top/data/log.txt
lib-pcre2grep-short	31	LD_LIBRARY_PATH=$top/b-pcre2-{L} $top/b-pcre2-a/pcre2grep -c 'fail' $top/data/log.txt
CASES
LD_LIBRARY_PATH=$top/b-pcre2-b ldd b-pcre2-a/pcre2grep | grep pcre2
perf stat -e instructions:u -x, true 2>&1 | tail -2 || true
rm -f results.tsv
python3 ab.py run cases.tsv results.tsv
echo "== judged, least change 3 % (speed rule)"; python3 ab.py judge results.tsv 0.03
echo "== judged, least change 1 % (hardening rule)"; python3 ab.py judge results.tsv 0.01
cat /proc/loadavg
mkdir -p keep && cp results.tsv cases.tsv expat-b-check.log pcre2-*-ctest.log keep/
echo "== raw"; cat results.tsv
```

## mbench2.sh (run 2)

```bash
#!/bin/bash
# Measurement for buildtuning: PCRE2's library alone with and without
# -ftrivial-auto-var-init=zero, the same pcre2grep program (arm a's).
set -eu
./fetch.sh >/dev/null
top=$(pwd); J=$(nproc); J=$((J/2))
export CC=clang CXX=clang++
CF="-march=x86-64-v3 -g -D_FORTIFY_SOURCE=3 -D_GLIBCXX_ASSERTIONS -fstack-protector-strong -fstack-clash-protection -fcf-protection=full -ftrivial-auto-var-init=zero -fstrict-flex-arrays=3 -ffunction-sections -fdata-sections"
LD="-Wl,-z,relro,-z,now,-z,noexecstack -Wl,--as-needed -Wl,--gc-sections"
export SOURCE_DATE_EPOCH=1795456668
clang --version | head -1
mkdir -p data; [ -s data/big.xml ] || python3 gen.py data/big.xml data/log.txt
ls -l data
# PCRE2: a = the profile (zero-init on), b = without -ftrivial-auto-var-init=zero
for arm in a b; do
  f="$CF"; [ $arm = b ] && f="${CF/ -ftrivial-auto-var-init=zero/}"
  rm -rf b-pcre2-$arm
  CFLAGS="$f" LDFLAGS="$LD" cmake -S src/pcre2 -B b-pcre2-$arm -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=ON -DBUILD_STATIC_LIBS=OFF -DPCRE2_SUPPORT_JIT=OFF -DPCRE2_BUILD_PCRE2GREP=ON -DPCRE2_BUILD_TESTS=ON -DPCRE2_SUPPORT_UNICODE=ON >/dev/null
  cmake --build b-pcre2-$arm -j$J >/dev/null
done
(cd b-pcre2-b && ctest -j$J > ../pcre2-b-ctest.log 2>&1; echo "pcre2 without zero-init ctest exit $?")
(cd b-pcre2-a && ctest -j$J > ../pcre2-a-ctest.log 2>&1; echo "pcre2 profile ctest exit $?")
grep -rn "PCRE2_KEEP_UNINITIALIZED" src/pcre2/src/ | head
readelf -d b-pcre2-a/pcre2grep | grep -i "path" || true
ls -l b-pcre2-a/libpcre2-8.so* b-pcre2-b/libpcre2-8.so*
cat > cases2.tsv <<CASES
aa:lib-pcre2grep	31	LD_LIBRARY_PATH=$top/b-pcre2-{L} $top/b-pcre2-a/pcre2grep -c 'key[0-9]=([0-9]+) status=(ok|fail) took=[0-9]{3,}ms' $top/data/log.txt
lib-pcre2grep	31	LD_LIBRARY_PATH=$top/b-pcre2-{L} $top/b-pcre2-a/pcre2grep -c 'key[0-9]=([0-9]+) status=(ok|fail) took=[0-9]{3,}ms' $top/data/log.txt
lib-pcre2grep-short	31	LD_LIBRARY_PATH=$top/b-pcre2-{L} $top/b-pcre2-a/pcre2grep -c 'fail' $top/data/log.txt
CASES
LD_LIBRARY_PATH=$top/b-pcre2-b ldd b-pcre2-a/pcre2grep | grep pcre2
rm -f results2.tsv
python3 ab.py run cases2.tsv results2.tsv
echo "== judged, least change 1 % (hardening rule)"; python3 ab.py judge results2.tsv 0.01
cat /proc/loadavg
echo "== raw"; cat results2.tsv
```

## mbench4.sh (run 4)

```bash
#!/bin/bash
# Measurement for buildtuning, instructions retired (valgrind's cachegrind,
# no cache simulation): deterministic, whatever the machine's load.
set -eu
./fetch.sh >/dev/null
top=$(pwd); J=$(nproc); J=$((J/2))
export CC=clang CXX=clang++
CF="-march=x86-64-v3 -g -D_FORTIFY_SOURCE=3 -D_GLIBCXX_ASSERTIONS -fstack-protector-strong -fstack-clash-protection -fcf-protection=full -ftrivial-auto-var-init=zero -fstrict-flex-arrays=3 -ffunction-sections -fdata-sections"
LD="-Wl,-z,relro,-z,now,-z,noexecstack -Wl,--as-needed -Wl,--gc-sections"
export SOURCE_DATE_EPOCH=1795456668
clang --version | head -1
mkdir -p data; [ -s data/big.xml ] || python3 gen.py data/big.xml data/log.txt
head -c 11000000 data/big.xml | sed '$d' > data/small.xml; echo "</feed>" >> data/small.xml
head -n 200000 data/log.txt > data/small.txt
ls -l data
# expat: a = its release (-O2), b = -O3
for arm in a b; do
  lvl=-O2; [ $arm = b ] && lvl=-O3
  rm -rf b-expat-$arm inst-expat-$arm; cp -a src/expat b-expat-$arm
  (cd b-expat-$arm && CFLAGS="$lvl $CF" CXXFLAGS="$lvl $CF" LDFLAGS="$LD" ./configure -q --prefix=$top/inst-expat-$arm --disable-static --without-docbook >/dev/null && make -s -j$J >/dev/null && make -s install >/dev/null)
done
(cd b-expat-b && make -s -j$J check > ../expat-b-check.log 2>&1; echo "expat -O3 make check exit $?")
sha256sum inst-expat-a/lib/libexpat.so.1.* inst-expat-b/lib/libexpat.so.1.*
# PCRE2: a = the profile (zero-init on), b = without -ftrivial-auto-var-init=zero
for arm in a b; do
  f="$CF"; [ $arm = b ] && f="${CF/ -ftrivial-auto-var-init=zero/}"
  rm -rf b-pcre2-$arm
  CFLAGS="$f" LDFLAGS="$LD" cmake -S src/pcre2 -B b-pcre2-$arm -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=ON -DBUILD_STATIC_LIBS=OFF -DPCRE2_SUPPORT_JIT=OFF -DPCRE2_BUILD_PCRE2GREP=ON -DPCRE2_BUILD_TESTS=ON -DPCRE2_SUPPORT_UNICODE=ON >/dev/null
  cmake --build b-pcre2-$arm -j$J >/dev/null
done
(cd b-pcre2-b && ctest -j$J > ../pcre2-b-ctest.log 2>&1; echo "pcre2 without zero-init ctest exit $?")
(cd b-pcre2-a && ctest -j$J > ../pcre2-a-ctest.log 2>&1; echo "pcre2 profile ctest exit $?")
grep -rn "PCRE2_KEEP_UNINITIALIZED" src/pcre2/src/*.c | head
grep -c "ftrivial-auto-var-init" b-pcre2-a/CMakeCache.txt b-pcre2-b/CMakeCache.txt || true
sha256sum b-pcre2-a/libpcre2-8.so.0.* b-pcre2-b/libpcre2-8.so.0.* inst-expat-a/lib/libexpat.so.1.* inst-expat-b/lib/libexpat.so.1.*
ir() { valgrind --tool=cachegrind --cache-sim=no --cachegrind-out-file=/dev/null "$@" 2>&1 >/dev/null | sed -n 's/.*I *refs: *//p' | tr -d ','; }
P='key[0-9]=([0-9]+) status=(ok|fail) took=[0-9]{3,}ms'
for arm in a b; do
  echo "pcre2 whole $arm $(ir b-pcre2-$arm/pcre2grep -c "$P" data/small.txt)"
  echo "pcre2 library $arm $(LD_LIBRARY_PATH=$top/b-pcre2-$arm ir b-pcre2-a/pcre2grep -c "$P" data/small.txt)"
  echo "pcre2 library-short $arm $(LD_LIBRARY_PATH=$top/b-pcre2-$arm ir b-pcre2-a/pcre2grep -c fail data/small.txt)"
  echo "expat $arm $(LD_LIBRARY_PATH=$top/inst-expat-$arm/lib ir inst-expat-$arm/bin/xmlwf data/small.xml)"
done
# the same run twice: the count is the program's, not the machine's
echo "pcre2 library a-again $(LD_LIBRARY_PATH=$top/b-pcre2-a ir b-pcre2-a/pcre2grep -c "$P" data/small.txt)"
```

## mbench5.sh (run 5)

```bash
#!/bin/bash
# Measurement for buildtuning, instructions retired (valgrind's cachegrind,
# no cache simulation): deterministic, whatever the machine's load.
set -eu
./fetch.sh >/dev/null
top=$(pwd); J=$(nproc); J=$((J/2))
export CC=clang CXX=clang++
CF="-march=x86-64-v3 -g -D_FORTIFY_SOURCE=3 -D_GLIBCXX_ASSERTIONS -fstack-protector-strong -fstack-clash-protection -fcf-protection=full -ftrivial-auto-var-init=zero -fstrict-flex-arrays=3 -ffunction-sections -fdata-sections"
LD="-Wl,-z,relro,-z,now,-z,noexecstack -Wl,--as-needed -Wl,--gc-sections"
export SOURCE_DATE_EPOCH=1795456668
clang --version | head -1
mkdir -p data; [ -s data/big.xml ] || python3 gen.py data/big.xml data/log.txt
head -c 11000000 data/big.xml | sed '$d' > data/small.xml; echo "</feed>" >> data/small.xml
head -n 200000 data/log.txt > data/small.txt
ls -l data
# expat: a = its release (-O2), b = -O3
for arm in a b; do
  lvl=-O2; [ $arm = b ] && lvl=-O3
  rm -rf b-expat-$arm inst-expat-$arm; cp -a src/expat b-expat-$arm
  (cd b-expat-$arm && CFLAGS="$lvl $CF" CXXFLAGS="$lvl $CF" LDFLAGS="$LD" ./configure -q --prefix=$top/inst-expat-$arm --disable-static --without-docbook >/dev/null && make -s -j$J >/dev/null && make -s install >/dev/null)
done
(cd b-expat-b && make -s -j$J check > ../expat-b-check.log 2>&1; echo "expat -O3 make check exit $?")
sha256sum inst-expat-a/lib/libexpat.so.1.* inst-expat-b/lib/libexpat.so.1.*
# PCRE2: a = the profile (zero-init on), b = without -ftrivial-auto-var-init=zero
for arm in a b; do
  f="$CF"; [ $arm = b ] && f="${CF/ -ftrivial-auto-var-init=zero/}"
  rm -rf b-pcre2-$arm
  CFLAGS="$f" LDFLAGS="$LD" cmake -S src/pcre2 -B b-pcre2-$arm -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=ON -DBUILD_STATIC_LIBS=OFF -DPCRE2_SUPPORT_JIT=OFF -DPCRE2_BUILD_PCRE2GREP=ON -DPCRE2_BUILD_TESTS=ON -DPCRE2_SUPPORT_UNICODE=ON >/dev/null
  cmake --build b-pcre2-$arm -j$J >/dev/null
done
(cd b-pcre2-b && ctest -j$J > ../pcre2-b-ctest.log 2>&1; echo "pcre2 without zero-init ctest exit $?")
(cd b-pcre2-a && ctest -j$J > ../pcre2-a-ctest.log 2>&1; echo "pcre2 profile ctest exit $?")
grep -rn "PCRE2_KEEP_UNINITIALIZED" src/pcre2/src/*.c | head
grep -c "ftrivial-auto-var-init" b-pcre2-a/CMakeCache.txt b-pcre2-b/CMakeCache.txt || true
sha256sum b-pcre2-a/libpcre2-8.so.0.* b-pcre2-b/libpcre2-8.so.0.* inst-expat-a/lib/libexpat.so.1.* inst-expat-b/lib/libexpat.so.1.*
for arm in a b; do
  LD_LIBRARY_PATH=$top/b-pcre2-$arm valgrind --tool=cachegrind --cache-sim=no --cachegrind-out-file=$top/cg-$arm.out b-pcre2-a/pcre2grep -c fail data/small.txt >/dev/null 2>&1
done
cg_diff cg-a.out cg-b.out > cg-diff.out
cg_annotate --auto=no cg-diff.out 2>/dev/null | sed -n 1,60p
echo "== a by function"; cg_annotate --auto=no cg-a.out 2>/dev/null | sed -n 1,40p
```

## rbench.sh (the Rust run, given to `bash -c` in the repository's tree)

```bash
set -eu
top=/var/tmp/buildtuning-rbench; src=$(pwd)
mkdir -p $top && rm -rf $top/tree && mkdir $top/tree
git -C $src rev-parse HEAD
git -C $src archive HEAD | tar -x -C $top/tree
# (ab.py, as below, written to $top/ab.py)
cd $top/tree
cargo --version; rustc --version
CARGO_TARGET_DIR=$top/ta cargo build --locked --release -p atomos-cli --bin atomos 2>&1 | tail -2
CARGO_TARGET_DIR=$top/tb CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS="-C target-cpu=x86-64-v3 -C force-frame-pointers=yes" cargo build --locked --release -p atomos-cli --bin atomos 2>&1 | tail -2
ls -l $top/ta/release/atomos $top/tb/release/atomos
sha256sum $top/ta/release/atomos $top/tb/release/atomos
for d in office studio lobby ci laptop-desktop; do $top/ta/release/atomos validate examples/$d --plan > /dev/null 2>&1 && echo "validate $d exit 0" || echo "validate $d exit $?"; done
cd $top
cat > rcases.tsv <<CASES
aa:validate-examples	31	cd $top/tree && for d in office studio lobby ci laptop-desktop; do $top/t{L}/release/atomos validate examples/\$d --plan >/dev/null || exit 1; done
validate-examples	31	cd $top/tree && for d in office studio lobby ci laptop-desktop; do $top/t{L}/release/atomos validate examples/\$d --plan >/dev/null || exit 1; done
CASES
rm -f rresults.tsv
python3 ab.py run rcases.tsv rresults.tsv
echo "== judged, least change 1 %"; python3 ab.py judge rresults.tsv 0.01
cd $top/tree
for arm in a b; do echo "validate-office Ir $arm $(valgrind --tool=cachegrind --cache-sim=no --cachegrind-out-file=/dev/null $top/t$arm/release/atomos validate examples/office --plan 2>&1 >/dev/null | sed -n 's/.*I *refs: *//p' | tr -d ',')"; done
cat /proc/loadavg
echo "== raw"; cat $top/rresults.tsv
```

## ab.py

```python
#!/usr/bin/env python3
"""A/B (and A/A) timing of two builds of one release, interleaved (copied from isav3measure ab.py; arms a and b).

Usage: ab.py run <cases.tsv> <out.tsv> [<case-name>...]
       ab.py judge <out.tsv> [<least-change>]

cases.tsv: name <TAB> rounds <TAB> command template (bash), where {L} is replaced
by the level (v2 or v3) and {A} by the arm name. A line "aa:" before the name runs
the v3 command twice (arms v3 and v3b) instead: the noise of the method.

Per round both arms run once; the arm going first alternates (A B, B A, ...).
Measured per run: processor time (user + system of the child and every
descendant it waited for, from wait4's rusage) and wall time.

The statistic is benchgate's (atomos-ci bench::statistics, commit 21e9ffc66):
Hodges-Lehmann factor of the log times (median of all pairwise differences,
exponentiated) with the exact Mann-Whitney interval at 99 % (Bauer 1972).
factor < 1 means v3 takes less processor time than v2.
"""
import math
import os
import subprocess
import sys
import time


def run_once(cmd):
    start = time.monotonic()
    proc = subprocess.Popen(["bash", "-c", cmd], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    out = proc.stdout.read()
    _, status, ru = os.wait4(proc.pid, 0)
    wall = time.monotonic() - start
    code = os.waitstatus_to_exitcode(status)
    return ru.ru_utime + ru.ru_stime, ru.ru_utime, ru.ru_stime, wall, code, out


def load_cases(path):
    cases = []
    with open(path) as f:
        for line in f:
            line = line.rstrip("\n")
            if not line or line.startswith("#"):
                continue
            name, rounds, template = line.split("\t", 2)
            aa = name.startswith("aa:")
            cases.append((name, int(rounds), template, aa))
    return cases


def cmd_run(cases_path, out_path, only):
    cases = load_cases(cases_path)
    new = not os.path.exists(out_path)
    with open(out_path, "a") as out:
        if new:
            out.write("case\tround\tarm\torder\tcpu_s\tuser_s\tsys_s\twall_s\texit\tload1\tnote\n")
        for name, rounds, template, aa in cases:
            if only and name not in only:
                continue
            arms = [("a", "a"), ("ab", "a")] if aa else [("a", "a"), ("b", "b")]
            # one untimed warm-up of each arm: page cache, lazy binding
            for arm, level in arms:
                run_once(template.replace("{L}", level).replace("{A}", arm))
            for r in range(rounds):
                order = arms if r % 2 == 0 else list(reversed(arms))
                for pos, (arm, level) in enumerate(order):
                    load = open("/proc/loadavg").read().split()[0]
                    cpu, user, sys_, wall, code, text = run_once(
                        template.replace("{L}", level).replace("{A}", arm))
                    note = text.decode(errors="replace").strip().splitlines()[-1][:300].replace("\t", " ") if text.strip() else ""
                    out.write(f"{name}\t{r}\t{arm}\t{pos}\t{cpu:.4f}\t{user:.4f}\t{sys_:.4f}\t{wall:.4f}\t{code}\t{load}\t{note}\n")
                    out.flush()
                    if code != 0:
                        sys.stderr.write(f"{name} {arm} round {r} exit {code}\n{text[-2000:].decode(errors='replace')}\n")
            judge_one(out_path, name)


def arrangements(n, m):
    width = n * m + 1
    rows = [[1] + [0] * (width - 1) for _ in range(m + 1)]
    for _ in range(n):
        nxt = [[1] + [0] * (width - 1)]
        for j in range(1, m + 1):
            row = []
            for u in range(width):
                beaten = rows[j][u - j] if u >= j else 0
                row.append(beaten + nxt[j - 1][u])
            nxt.append(row)
        rows = nxt
    return rows[m]


def interval(n, m, confidence=0.99):
    counts = arrangements(n, m)
    total = sum(counts)
    tail = (1 - confidence) / 2
    below, rank = 0.0, 0
    for u, c in enumerate(counts[: n * m // 2]):
        nxt = below + c / total
        if nxt > tail:
            break
        below, rank = nxt, u + 1
    rank = max(rank, 1) - 1
    outside = 2 * counts[0] / total if rank == 0 else 2 * below
    return rank, 1 - outside


def median(v):
    v = sorted(v)
    k = len(v) // 2
    return v[k] if len(v) % 2 else (v[k - 1] + v[k]) / 2


def compared(before, cand, confidence=0.99):
    diffs = sorted(math.log(c) - math.log(b) for c in cand for b in before)
    rank, attained = interval(len(cand), len(before), confidence)
    return math.exp(median(diffs)), math.exp(diffs[rank]), math.exp(diffs[len(diffs) - 1 - rank]), attained


def signed_rank_interval(d, confidence=0.99):
    """Paired reading: the Hodges-Lehmann estimate of the within-round log ratio
    (median of the Walsh averages) and its exact Wilcoxon signed-rank interval."""
    n = len(d)
    walsh = sorted((d[i] + d[j]) / 2 for i in range(n) for j in range(i, n))
    total = n * (n + 1) // 2
    counts = [1] + [0] * total
    for k in range(1, n + 1):
        for s_ in range(total, k - 1, -1):
            counts[s_] += counts[s_ - k]
    alpha = (1 - confidence) / 2
    cum, c = 0, -1
    for s_ in range(total + 1):
        if (cum + counts[s_]) / 2 ** n > alpha:
            break
        cum += counts[s_]
        c = s_
    k = c + 1
    if k < 1:
        return math.exp(median(walsh)), float("nan"), float("nan")
    return math.exp(median(walsh)), math.exp(walsh[k - 1]), math.exp(walsh[len(walsh) - k])


def rows_of(out_path):
    rows = []
    with open(out_path) as f:
        next(f)
        for line in f:
            p = line.rstrip("\n").split("\t")
            rows.append(p)
    return rows


def judge_one(out_path, name, least=0.05):
    rows = [r for r in rows_of(out_path) if r[0] == name and r[8] == "0"]
    arms = sorted({r[2] for r in rows})
    if len(arms) != 2:
        print(f"{name}: arms {arms}, not judged")
        return
    a, b = ("a", "b") if "b" in arms else ("a", "ab")
    for col, label in ((4, "cpu"), (7, "wall")):
        xa = [float(r[col]) for r in rows if r[2] == a]
        xb = [float(r[col]) for r in rows if r[2] == b]
        if len(xa) < 2 or len(xb) < 2 or min(xa + xb) <= 0:
            print(f"{name} {label}: too few runs")
            continue
        f, lo, hi, conf = compared(xa, xb)
        verdict = "b faster" if hi < 1 / (1 + least) else ("b slower" if lo > 1 + least else "within the line")
        sa = (max(xa) - min(xa)) / median(xa)
        sb = (max(xb) - min(xb)) / median(xb)
        rounds = {}
        for r in rows:
            rounds.setdefault(r[1], {})[r[2]] = float(r[col])
        d = [math.log(v[b]) - math.log(v[a]) for v in rounds.values() if a in v and b in v and v[a] > 0 and v[b] > 0]
        pf, plo, phi = signed_rank_interval(d) if len(d) >= 6 else (float("nan"),) * 3
        mins = min(xb) / min(xa)
        print(f"{name}\t{label}\tpaired x{pf:.4f} [{plo:.4f}, {phi:.4f}]\tmin-ratio x{mins:.4f}")
        print(f"{name}\t{label}\t{b}/{a}\tx{f:.4f}\t[{lo:.4f}, {hi:.4f}] @{conf:.3f}\tmedian {a} {median(xa):.4f}s {b} {median(xb):.4f}s\tn={len(xa)}/{len(xb)}\tspread {sa:.1%}/{sb:.1%}\t{verdict if label == 'cpu' else ''}")
    sys.stdout.flush()


def main():
    if sys.argv[1] == "run":
        cmd_run(sys.argv[2], sys.argv[3], set(sys.argv[4:]))
    elif sys.argv[1] == "judge":
        least = float(sys.argv[3]) if len(sys.argv) > 3 else 0.05
        names = []
        for r in rows_of(sys.argv[2]):
            if r[0] not in names:
                names.append(r[0])
        for n in names:
            judge_one(sys.argv[2], n, least)
    elif sys.argv[1] == "selftest":
        assert arrangements(3, 4) == [1, 1, 2, 3, 4, 4, 5, 4, 4, 3, 2, 1, 1]
        print(interval(6, 6), interval(12, 12), interval(20, 20))


if __name__ == "__main__":
    main()
```
