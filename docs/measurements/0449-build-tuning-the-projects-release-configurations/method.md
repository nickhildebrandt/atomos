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

Runs 1 to 3 and the Rust run were timed and judged by `ab.py`, measurement
0218's script with its arms renamed (`a`, `b`; `ab` the A/A twin): the
Hodges-Lehmann factor of the processor times (user and system, from
`wait4`'s rusage) with the exact Mann-Whitney interval at 99 %, a paired
signed-rank reading and the ratio of the fastest runs; the arm going first
alternated round by round, and each case ran once unmeasured first. It was
a port of the bench's statistic (`atomos_statistics::compared`), a second
implementation of the one statistic, and was deleted on 2026-12-28 with
its uses below (roadmap M15.147, the coordinator's ruling of 2026-12-27);
its text is in the repository's history of 0218's `method.md`. Such an A/B
is taken now by `cargo xtask bench command` ([the CI](../../ci.md), "The
performance gate"), and the rerun on the test laptop
([the record](../0449-build-tuning-the-projects-release-configurations.md),
"The rerun on the test laptop") was.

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
# (timed and judged by ab.py, deleted: see the statistic above)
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
# (timed and judged by ab.py, deleted: see the statistic above)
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
# (ab.py written to $top/ab.py: see the statistic above)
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
# (timed and judged by ab.py, deleted: see the statistic above)
cd $top/tree
for arm in a b; do echo "validate-office Ir $arm $(valgrind --tool=cachegrind --cache-sim=no --cachegrind-out-file=/dev/null $top/t$arm/release/atomos validate examples/office --plan 2>&1 >/dev/null | sed -n 's/.*I *refs: *//p' | tr -d ',')"; done
cat /proc/loadavg
echo "== raw"; cat $top/rresults.tsv
```

## The rerun on the test laptop (2026-12-28)

The builds, the input and the bench's program were made on atomos-build19 by
`benchcommand-lab.sh`, given to `vm-run.sh` in the lane's tree, which also
ran a short A/B there to prove the bundle (its record is not judged: the
VM's others kept 37 threads busy). The bundle -- the two libraries, arm a's
`pcre2grep`, `log.txt` and `atomos-xtask` -- went to the test laptop's
`/srv/work/benchcommand` with its `SHA256SUMS`, and QA ran the four
comparisons as below, as nick, in a unit of its own (`qa-benchcommand`),
the desktop stopped by `atomos-desktop.service` before and started after.
The bundle's sums, as the laptop checked them:

```text
4feceb6b0de0a751d552160aaf2773f0497885025dc6187f81d08a1e15330b58  a/libpcre2-8.so.0.17.0
3ad71d37a031f95381ed4eb6b1f2818644335bc8638aeed9fa0ba08490f0e52f  b/libpcre2-8.so.0.17.0
03739958cbfb2eea825a202327dd0ed996359448117860fa5f5dbf1583f2ddbc  bin/atomos-xtask
cfbf73b870318b5a2cf7fecc080d331763e57418d9d5fcc23e0d5836b99c2e5d  bin/pcre2grep
a8948d10217bc1ad266f44c8ba294c92c8f2f0aa2085355fd4dbc279706ce870  log.txt
```

That `atomos-xtask` was built before the bench's review, and its record
(processor times in hundredths) could not be recomputed; the record kept
is the second run's, 2026-12-28 23:44 to 23:51 on the image r21, with the
bench as it is now -- built on atomos-build12 from the lane's tree,
`cargo build --release --locked -p atomos-xtask`, and put beside the first
as `bin/atomos-xtask-fix1`, the rest of the bundle the same:

```text
2557569297f8912cac5677b0547c871ca715e943c43007281491850b6962dbb2  bin/atomos-xtask-fix1
```

The governor, the energy-performance preference and the charger were read
on the laptop by QA, by hand, before and after the runs (the bench records
no power facts until roadmap M3.262).

```bash
#!/bin/bash
# benchcommand (roadmap M15.147): PCRE2 10.50's two arms for the rerun of
# measurement 0449 on the test laptop, built as 0449's run 2 built them
# (method.md, mbench2.sh) -- a = the line's common part, b = the same without
# -ftrivial-auto-var-init=zero -- with no run path and no host library found
# (pcre2grep needs libpcre2-8 alone), the input 0449's gen.py wrote, and the
# bench's own program, `cargo xtask bench command`, built from this tree.
# Everything goes to target/benchcommand-lab/, which the sync leaves alone.
set -eu
top=$(pwd)/target/benchcommand-lab
mkdir -p "$top"; cd "$top"
url=https://github.com/PCRE2Project/pcre2/releases/download/pcre2-10.50/pcre2-10.50.tar.bz2
sum=7fab184d17d8f24f52deb4eb3782af7484541913cbc75295c5d292b1cf9e1a1d
[ -s pcre2.tar.bz2 ] || curl -fsSL --retry 3 -o pcre2.tar.bz2 "$url"
echo "$sum  pcre2.tar.bz2" | sha256sum -c -
rm -rf src; mkdir src; tar -xf pcre2.tar.bz2 -C src --strip-components=1
J=$(nproc); J=$((J/2))
export CC=clang CXX=clang++ SOURCE_DATE_EPOCH=1795456668
CF="-march=x86-64-v3 -g -D_FORTIFY_SOURCE=3 -D_GLIBCXX_ASSERTIONS -fstack-protector-strong -fstack-clash-protection -fcf-protection=full -ftrivial-auto-var-init=zero -fstrict-flex-arrays=3 -ffunction-sections -fdata-sections"
LD="-Wl,-z,relro,-z,now,-z,noexecstack -Wl,--as-needed -Wl,--gc-sections"
clang --version | head -1
for arm in a b; do
  f="$CF"; [ $arm = b ] && f="${CF/ -ftrivial-auto-var-init=zero/}"
  rm -rf build-$arm
  CFLAGS="$f" LDFLAGS="$LD" cmake -S src -B build-$arm -DCMAKE_BUILD_TYPE=Release \
    -DBUILD_SHARED_LIBS=ON -DBUILD_STATIC_LIBS=OFF -DPCRE2_SUPPORT_JIT=OFF \
    -DPCRE2_BUILD_PCRE2GREP=ON -DPCRE2_BUILD_TESTS=ON -DPCRE2_SUPPORT_UNICODE=ON \
    -DCMAKE_SKIP_RPATH=ON -DCMAKE_DISABLE_FIND_PACKAGE_BZip2=ON \
    -DCMAKE_DISABLE_FIND_PACKAGE_ZLIB=ON -DCMAKE_DISABLE_FIND_PACKAGE_Readline=ON \
    -DCMAKE_DISABLE_FIND_PACKAGE_Editline=ON >/dev/null
  cmake --build build-$arm -j$J >/dev/null
  (cd build-$arm && LD_LIBRARY_PATH=$top/build-$arm ctest -j$J >ctest.log 2>&1; echo "arm $arm ctest exit $?"; tail -3 ctest.log)
  grep -c -- "-ftrivial-auto-var-init=zero" build-$arm/CMakeCache.txt || true
done
rm -rf bundle; mkdir -p bundle/a bundle/b bundle/bin
cp -a build-a/libpcre2-8.so* bundle/a/; cp -a build-b/libpcre2-8.so* bundle/b/
cp build-a/pcre2grep bundle/bin/
readelf -d bundle/bin/pcre2grep | grep -E "NEEDED|RPATH|RUNPATH"
sha256sum bundle/a/libpcre2-8.so.0.* bundle/b/libpcre2-8.so.0.* bundle/bin/pcre2grep
# 0449's gen.py verbatim (method.md), its XML document thrown away: the log
# is the same bytes as 0449's.
[ -s bundle/log.txt ] || python3 -I - /dev/null bundle/log.txt <<'GEN'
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
GEN
ls -l bundle/log.txt; sha256sum bundle/log.txt
cd "$OLDPWD" 2>/dev/null || cd "$top/../.."
cargo build --release --locked -p atomos-xtask
cp target/release/atomos-xtask "$top/bundle/bin/"
ldd "$top/bundle/bin/atomos-xtask" | awk '{print $1}' | sort
b=$top/bundle
for arm in a b; do LD_LIBRARY_PATH=$b/$arm $b/bin/pcre2grep -c 'fail' $b/log.txt; done
rm -rf "$top/smoke"
set +e
"$b/bin/atomos-xtask" bench command --into "$top/smoke" --least 1 --rounds 6 --name smoke-short \
  --input "$b/log.txt" \
  --a env --a LD_LIBRARY_PATH=$b/a --a $b/bin/pcre2grep --a -c --a fail \
  --b env --b LD_LIBRARY_PATH=$b/b --b $b/bin/pcre2grep --b -c --b fail
echo "smoke exit $?"
cat "$top/smoke/verdicts.tsv" "$top/smoke/host.tsv"
du -sh "$b"
```

On the laptop:

```sh
B=/srv/work/benchcommand            # bundle/ copied here
cd $B && sha256sum -c SHA256SUMS
echo "2557569297f8912cac5677b0547c871ca715e943c43007281491850b6962dbb2  bin/atomos-xtask-fix1" | sha256sum -c -
[ -f log4.txt ] || cat log.txt log.txt log.txt log.txt > log4.txt     # 608 MB: runs of about half a second
# the lid open, the charger in; the desktop stopped by its units (as for an idle measurement)
P='key[0-9]=([0-9]+) status=(ok|fail) took=[0-9]{3,}ms'
run() {  # name, B's library, pattern
  $B/bin/atomos-xtask-fix1 bench command --into $B/out-fix1/$1 --name $1 --least 1 --rounds 50 \
    --input $B/log4.txt \
    --a env --a LD_LIBRARY_PATH=$B/a --a $B/bin/pcre2grep --a -c --a "$3" \
    --b env --b LD_LIBRARY_PATH=$B/$2 --b $B/bin/pcre2grep --b -c --b "$3"
  echo "$1 exit $?"
}
run aa-short a fail; run short b fail; run aa-capturing a "$P"; run capturing b "$P"
# the desktop started again by its units
```
