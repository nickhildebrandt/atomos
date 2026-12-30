# 0508 -- glibc by Debian stable's GCC

**Date:** 2026-12-27 (the study debianbuild), 2026-12-29 (the
configuration of the toolchain's glibc pass, brief toolchaindebian; the
passes and the three GCC-built recipes in the environment's own root, and
the reading of the rebuilders' difference, its review's fix round),
2026-12-30 (what five compilers make of the same sources, the second fix
round)
**Question:** Can glibc 2.44 at the line's commit be built by Debian 13's
own GCC 14.2 and binutils 2.44 in one native pass -- no GCC and no
binutils built, no cross compiler, no sysroot (D-20261227-0946) --
repeatably, with the line's hardening, and what does the older compiler
cost against GCC 16.2.0, which built it before (measurement 0355)?
**Answer:**
- **Yes, in one pass.** The kernel's headers, then glibc by `CC=gcc
  BUILD_CC=gcc` against them, with no `--build`, `--host` or `--target`:
  configure, `make` and `make install` exit 0, twice; the two builds are
  **bit for bit equal** (1463 entries, files and links). Nothing of GCC is
  compiled.
- **The hardening holds:** every one of the 291 ELF files with
  `BIND_NOW`, `PT_GNU_RELRO` and a stack that is not executable, every one
  of the 16 programs PIE, and all 291 marked for CET (IBT and SHSTK).
  `.comment` says `GCC: (Debian 14.2.0-19) 14.2.0`.
- **glibc's suite** (run here once, as a study; the recipe runs none,
  D-20261225-0414-8): 7262 PASS, 4 FAIL, 16 XFAIL, 150 UNSUPPORTED, no
  XPASS, ERROR or UNRESOLVED. Two failures are of the loaded VM's time
  limits and pass alone, three runs of three; `io/tst-openat2` and
  `io/tst-openat2-lfs` fail three of three, and `io/tst-openat2` fails the
  same way against GCC 16.2.0's build of the same commit -- the one that
  was compared does not point at the compiler; the cause is open.
- **The cost is small:** GCC 14.2's code is 2-4 % smaller in `libc.so.6`,
  `libm.so.6` and the loader, 15 % in `libresolv.so.2`; no speed is
  measurably lost or won (below). GCC 14.2 and binutils 2.44 are inside
  what glibc's `INSTALL` supports: "GCC 12.1 or newer" (`INSTALL:478`),
  "GNU 'binutils' 2.39 or later" (`INSTALL:501`) -- what the toolchain's
  `requires` holds the environment to.
- **In the environment's own root** -- its packages alone, no `g++`, `rsync`
  added since -- the same: the headers and glibc twice bit for bit, every
  shared object hardened, all marked for CET; GMP, MPFR and libxcrypt by
  that GCC pass their suites.
- **The rebuilders' difference, read whole:** its published texts are cut
  at 10 MiB; a rebuild by the buildinfo differs from the archive in 1,659
  of `cc1`'s 55,392 functions, 485 of them in machine code other than
  placement, order or layout, and a second rebuild of the same inputs
  differs from the first as much: a profile-built compiler is never the
  same twice, and reading its functions cannot end.
- **What it makes is the same:** glibc with the kernel's headers, GMP,
  MPFR and libxcrypt, by their plans, built by the archive's gcc-14 twice,
  by both rebuilds and by a gcc-14 of the same source bootstrapped from the
  official Clang without profile and without LTO, are **byte for byte
  equal**, every one of 2,500 entries; a compiler altered in one file's
  optimisation is caught. The condition of D-20261227-1347-2 is met in this
  form (the coordinator's ruling of 2026-12-29). At an update of the pin
  gcc-14 is held like every tool of the sandbox, by its signature and
  pinned checksum (the coordinator's ruling of 2026-12-31 on decisions-r56 N1); the
  comparison is not repeated ([the toolchain](../build/toolchain.md)).

## Setup

- **Hardware:** atomos-build8, Azure, AMD EPYC 9V45, 64 vCPU, 251 GiB,
  the work directory on XFS over a software RAID of Azure's local NVMe
  disks (3.5 TB), Debian 13.8, kernel 6.12.122+deb13-cloud-amd64; a shared
  build VM, at a load of 85 to 160 on 64 cores during every step, so the
  times below are wall times under that load. The repeat of run B's times
  and the PIE reading: atomos-build15, the same kind. The configure of
  2026-12-29: atomos-build11, the same kind.
- **Software:** Debian 13's packages as the VM has them: `gcc-14`
  14.2.0-19, `binutils` 2.44-3, `libc6` 2.41-12+deb13u6, `make` 4.4.1-2,
  `gawk` 5.2.1, `bison` 3.8.2, `perl` 5.40.1, `python3` 3.13.5. Every
  glibc step ran in `bwrap --unshare-all --clearenv` over the VM's own
  `/usr` and `/etc` read-only -- the stand-in for the build environment
  measurement 0355 used, not atomos's own sandbox -- with `/source`,
  `/headers`, `/build`, `/destination` bound, no network, `LC_ALL=C`,
  `TZ=UTC`, `SOURCE_DATE_EPOCH=1797871187` (glibc's recipe's `released`),
  `PATH=/usr/bin`, `make -j48`, `nice -n 19`.
- **Sources:** glibc at `21db70be62061aceded28ef1aa62606fde934463` of
  `release/2.44/master`, repo.or.cz's snapshot, its unpacked tree's
  `git write-tree` `b79cb11720f8c66a368753ba93b2aad9aa34b475` (the recipe's
  `tree`); Linux 7.3.10 (the recipe's SHA-256) for `headers_install`.
- **The box and the commands,** verbatim (`$b`, `$d`: the run's build and
  destination directories on the VM):

  ```sh
  bwrap --unshare-all --die-with-parent --clearenv \
      --ro-bind /usr /usr --ro-bind /etc /etc \
      --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib64 /lib64 --symlink usr/sbin /sbin \
      --proc /proc --dev /dev --tmpfs /tmp \
      --bind "$b" /build --bind "$d" /destination \
      --ro-bind "$W/src/glibc" /source --ro-bind "$W/hdr" /headers \
      --setenv PATH /usr/bin --setenv LC_ALL C --setenv TZ UTC --setenv HOME /build \
      --setenv SOURCE_DATE_EPOCH 1797871187 --setenv PKG_CONFIG_LIBDIR "" \
      --setenv CFLAGS "$PROFILE" --setenv CXXFLAGS "$PROFILE" --setenv LDFLAGS "" \
      --chdir /build \
      /source/configure --prefix=/usr --libdir=/usr/lib --sysconfdir=/etc --localstatedir=/var --runstatedir=/run \
      --enable-option-checking=fatal --enable-kernel=6.12 --enable-stack-protector=strong --enable-bind-now \
      --enable-fortify-source --enable-cet --with-rtld-early-cflags=-march=x86-64 --disable-nscd --disable-build-nscd \
      --disable-timezone-tools --without-selinux libc_cv_slibdir=/usr/lib libc_cv_rtlddir=/usr/lib \
      --with-headers=/headers/usr/include CC=gcc BUILD_CC=gcc
  ```

  then, in the same box, `make -j48` and `make install
  DESTDIR=/destination`; `PROFILE` was `-march=x86-64-v3 -O2 -g
  -D_GLIBCXX_ASSERTIONS -fstack-clash-protection -fcf-protection=full
  -ffunction-sections -fdata-sections` (the toolchain's plan gives glibc
  the same without `-D_GLIBCXX_ASSERTIONS`, a macro of libstdc++'s
  headers, which glibc's C sources do not include). The suite: `make check run-built-tests=yes` in
  the box, a failure again alone by `make test t=<test>`.
  `config.h` records `STACK_PROTECTOR_LEVEL 3`, `BIND_NOW 1`,
  `__LINUX_KERNEL_VERSION (6 * 65536 + 12 * 256 + 0)` and
  `DEFAULT_DL_X86_CET_CONTROL cet_elf_property`.
- **GCC 16.2.0 for the comparison** (run C): the recipe's tarball, SHA-256
  checked, built once in the same box by Debian's GCC 14, natively,
  `--disable-bootstrap`, C and C++, with the old recipe's switches and
  `--with-arch=x86-64-v3`; glibc built again by it, everything else equal.

## Results

| What | Result |
|---|---|
| `headers_install` (Linux 7.3.10) | exit 0, 21.5 s |
| configure / `make` / `make install`, run A | exit 0 / 0 / 0; 7.5 / 27.8 / 49.2 s (`make install` builds what `make` left); 1453 files, 116.9 MB (with `-g`, not split) |
| the same, run B (a fresh build and destination directory, the same paths in the box) | exit 0 / 0 / 0; 5.7 / 45.6 / 96.3 s; on atomos-build15 6.3 / 39.0 / 47.7 s |
| bits repeat | 1463 entries, 0 differing: tree digest `a0374be8978852be` for both |
| `make`'s warnings | 2, in 23,101 lines of log |
| `make check run-built-tests=yes` (`tst-setuid3` and `tst-nice` set apart by `configparms`, as 0355 did) | exit 2 after 878 s: 7262 PASS, 4 FAIL, 16 XFAIL, 150 UNSUPPORTED (0355, GCC 16.2: 7266 PASS, 2 FAIL -- the two set apart now --, 148 UNSUPPORTED). `malloc/tst-malloc-tcache-leak` and `nss/tst-nss-files-hosts-getent` timed out in the suite (load 150-200) and pass three of three alone (`make test t=...`); `io/tst-openat2` and `io/tst-openat2-lfs` fail three of three (`tst-openat2.c:297: not true: fd >= 0`); `io/tst-openat2` against run C fails the same way in all four runs, with the box's tmpfs `/tmp` and with `/tmp` on the VM's XFS; `-lfs` was not run against C |
| hardening of every ELF file | 291 of 291 with `BIND_NOW`, `PT_GNU_RELRO` and a stack not executable; 16 of 16 programs PIE (14 with an interpreter, `ldconfig` and `sln` static-pie); 291 of 291 with the IBT and SHSTK property notes; `libc.so.6`, `libm.so.6` and `libresolv.so.2` say `x86 ISA needed: x86-64-baseline` (the loader's early code, D-20261223-0809-7) |

**The older compiler against GCC 16.2.0,** the same glibc (`.text` by
`readelf -S -W`, in bytes):

| | by GCC 14.2 (Debian) | by GCC 16.2 | |
|---|---:|---:|---|
| `.text` of `libc.so.6` | 1,383,661 | 1,444,301 | GCC 16 +4.4 % |
| `.text` of `libm.so.6` | 484,278 | 493,409 | +1.9 % |
| `.text` of the loader | 167,091 | 171,555 | +2.7 % |
| `.text` of `libresolv.so.2` | 31,305 | 36,729 | +17 % |
| ELF files with every mark | 291 of 291 | 291 of 291 | equal |

Nanoseconds per operation, the median of five runs each, A and C
interleaved, each run by the built loader against its own libraries (the
VM at a load of 100 to 150, so differences under about 10 % are noise):

| | exp | log | pow | sin | malloc/free | snprintf | strtod | qsort | memcpy 64 KiB |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| GCC 14.2 | 3.3 | 4.0 | 10.4 | 10.6 | 85.1 | 305.8 | 425.6 | 130.3 | 1116.6 |
| GCC 16.2 | 3.3 | 3.8 | 10.2 | 10.4 | 78.4 | 266.0 | 425.5 | 131.8 | 1092.1 |

Each run, in the order taken (`spike/cbench.c`, built against each
destination and run by its own loader):

| run | exp | log | pow | sin | malloc/free | snprintf | strtod | qsort | memcpy 64 KiB |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 14.2, 1 | 3.30 | 3.92 | 9.99 | 10.72 | 85.00 | 476.17 | 926.24 | 145.61 | 1085.97 |
| 16.2, 1 | 3.28 | 14.24 | 19.58 | 10.50 | 78.36 | 299.68 | 453.22 | 142.67 | 1148.31 |
| 14.2, 2 | 3.34 | 3.98 | 10.43 | 10.60 | 100.63 | 323.41 | 425.65 | 126.61 | 1117.67 |
| 16.2, 2 | 3.35 | 3.81 | 10.70 | 10.50 | 75.63 | 266.00 | 396.25 | 131.79 | 1115.85 |
| 14.2, 3 | 3.28 | 3.99 | 10.48 | 10.20 | 107.21 | 305.82 | 397.81 | 130.28 | 1116.61 |
| 16.2, 3 | 3.21 | 3.84 | 10.23 | 10.42 | 93.74 | 305.52 | 398.74 | 120.68 | 1090.29 |
| 14.2, 4 | 3.24 | 3.94 | 10.26 | 10.22 | 85.11 | 302.98 | 473.88 | 129.11 | 1091.01 |
| 16.2, 4 | 3.15 | 3.72 | 10.02 | 10.20 | 73.49 | 257.64 | 425.49 | 129.60 | 1040.36 |
| 14.2, 5 | 3.95 | 4.83 | 11.34 | 11.35 | 83.25 | 236.44 | 406.64 | 151.77 | 1278.16 |
| 16.2, 5 | 4.00 | 3.66 | 8.60 | 10.07 | 93.16 | 240.38 | 434.69 | 136.07 | 1092.07 |

No difference in `libm`, sorting or copying (hand-written assembly chosen
by IFUNC, which the compiler does not touch); GCC 16's 8 % in `malloc`
and 13 % in `snprintf` lie within this VM's spread (`malloc`'s runs 75 to
107 ns for both).

**The toolchain's glibc pass configured (2026-12-29):** the plan the
toolchain's golden gives for glibc -- its variables and its configure line,
`--with-headers=/destination/usr/include`, `BUILD_CC=gcc` -- run on a build
VM in the same kind of box against Linux 7.3.10's headers installed by the
plan's headers step: configure exits 0, with `--enable-option-checking=fatal`.
Its environment: `gcc-14`
and `gcc-14-x86-64-linux-gnu` 14.2.0-19, `binutils` 2.44-3, `libc6-dev`
2.41-12+deb13u6, `make` 4.4.1-2, `gawk` 1:5.2.1-2+b1, `bison`
2:3.8.2+dfsg-1+b2, `perl` 5.40.1-6+deb13u1, `python3` 3.13.5-1. It records
`cross_compiling='no'`, `BUILD_CC='gcc'`, `sysheaders='/destination/usr/include'`
and `SYSINCLUDES='-nostdinc -isystem /usr/lib/gcc/x86_64-linux-gnu/14/include
-isystem /destination/usr/include'`. The box was the VM's own `/usr`, which
holds `g++`, where the toolchain's environment lays none: configure found
a C++ compiler; the run below, in the environment's own root, replaced
that `config.log` as the fixture `glibc-config.log` the effective
switches' test reads ([the recipes](../build/recipes.md)). The official LLVM 23.1.8 archive's
`bin` holds 179 programs, none of a GNU tool's name (`ld`, `as`, `ar`,
`cc`, `gcc` among them): the toolchain's `PATH`, LLVM's first, finds the
environment's GCC and binutils.

**In the environment's own root (2026-12-29, the review of
toolchaindebian, findings 2 and 5).** The runs above stood on the VM's own
`/usr`, which holds more than the environment lays. Run again in a root
laid from the toolchain's `environment` alone: `mmdebstrap --mode=unshare
--variant=minbase` of trixie, trixie-updates and trixie-security with the
packages `toolchain.yaml` names, the official LLVM 23.1.8 archive at
`/opt/llvm`, every step `env -i` with the plan's variables, `PATH` and
lines from the toolchain's golden, `TZ=UTC`, `LC_ALL=C.UTF-8`,
`MAKEFLAGS=-j48`, as root of the namespace (atomos-build12, the same kind;
three runs, the third read below). The root's packages, 141, among them
`gcc-14` and `cpp-14` 14.2.0-19, `binutils` 2.44-3, `libc6-dev`
2.41-12+deb13u6, `make` 4.4.1-2, `gawk` 1:5.2.1-2+b1, `bison`
2:3.8.2+dfsg-1+b2, `m4` 1.4.19-8, `perl` 5.40.1-6+deb13u1, `python3`
3.13.5-1, `sed` 4.9-2+deb13u1, `xz-utils` 5.8.1-1+deb13u2: every
requirement of the toolchain met, as its test holds for this set
(`atomos-engine` `tests/toolchain.rs`).

| What | Result |
|---|---|
| the kernel's headers pass, without `rsync` | exit 2: `headers_install` copies by `rsync` (Linux 7.3.10, `Makefile:1508`), which no package of the environment brought -- the VM's `/usr` had hidden it. `rsync` is a package of the environment since (3.5.0+ds1-0+deb13u2 measured) |
| with it: headers, then glibc's configure, `make`, `make install` | exit 0 / 0 / 0 / 0; `make` 54-74 s under the VM's load |
| `config.log` | `CXX=''` and `libc_cv_cxx_link_ok=no` (no `g++` in the environment: only glibc's tests would take one), `CC='gcc'`, `BUILD_CC='gcc'`, `cross_compiling='no'`, `sysheaders='/destination/usr/include'`, `SYSINCLUDES` as above: the fixture `glibc-config.log` since |
| `make`'s and `make install`'s warnings | 26 and 16 lines, all of glibc's own makefiles (`overriding recipe for target '/build/string/tst-strsignal.out'` and `tst-strerror.out`, ten each with their `ignoring old recipe`) and bison's two `-Wyacc` |
| bits repeat | two runs in fresh places of the same root: every file and link equal; glibc's own 943 entries (the root less the kernel's headers) digest `320ee7790c428df5` |
| what glibc installs | 300 ELF files: 291 shared objects, 9 relocatable; every shared object `BIND_NOW`, `PT_GNU_RELRO`, its stack `RW`; all 300 with IBT and SHSTK; 15 with an interpreter (14 programs and `libc.so.6`); `$ORIGIN` only in 14 of `usr/lib/gconv`; `.comment` `GCC: (Debian 14.2.0-19) 14.2.0` in 298, none in `crti.o` and `crtn.o` (assembly) |
| `.text` | `libc.so.6` 1,383,661, `libm.so.6` 484,278, the loader 167,091, `libresolv.so.2` 31,305 bytes: equal to run A's above |
| GMP 6.3.0 by its plan, then `make check` | exit 0; 177 PASS, 1 SKIP, 0 FAIL of 178 |
| MPFR 4.2.2, against that GMP laid into the root | exit 0; 195 PASS, 3 SKIP, 0 FAIL of 198 |
| libxcrypt 4.5.2 | exit 0; 19 PASS, 33 SKIP (the hashes and the old interface the recipe leaves out), 0 FAIL of 52 |
| what the three install | `libgmp.so.10.5.0`, `libmpfr.so.6.2.2`, `libcrypt.so.2.0.0`: `BIND_NOW`, `PT_GNU_RELRO`, stack `RW`, `.comment` `GCC: (Debian 14.2.0-19) 14.2.0`; **no IBT and SHSTK** -- they link Debian 13's `crti.o`, `crtn.o`, `Scrt1.o` and `libc_nonshared.a`, which carry none (Debian's glibc 2.41 is not built for CET), and the linker keeps a mark only where every input has it |

The last row holds for every recipe built in the Debian environment, by
Clang as by GCC, until the line's root is the environment its recipes
link against (M24.4); glibc is marked because it links its own start
files.

## The rebuilders' difference

D-20261227-1347-2: "Debian's gcc-14 builds glibc, GMP, libxcrypt and
MPFR although reproduce.debian.net has not reproduced it bit for bit: its
signature and pinned checksum are checked as for every other tool of the
sandbox; the difference is read once by 01-toolchaindebian and at every
update of the pin."

**The published texts are cut.** reproduce.debian.net's build 151149
(gcc-14 14.2.0-19, "bad") publishes a diffoscope text per differing
package; both end with "TRUNCATED DUE TO SIZE LIMIT: 10485760 bytes".
`cpp-14-x86-64-linux-gnu`'s holds only `cc1` and stops inside `readelf
--debug-dump=frames`, before any disassembly; `gcc-14-x86-64-linux-gnu`'s
stops inside `lto-dump-14`, no later file reached. Its rebuilt packages
are not kept (the build's attestation answers 404), so the texts cannot
be had whole: the difference was produced again, whole.

**A rebuild by the buildinfo** (atomos-build15, 2026-12-29, 96 min): the
buildinfo's 294 `Installed-Build-Depends`, each at its exact version
from snapshot.debian.org, laid alone (`mmdebstrap --mode=unshare
--variant=custom`, none other), the source by the archive's checksums,
`SOURCE_DATE_EPOCH=1742003262` and the build path
`/build/reproducible-path/gcc-14-14.2.0` as the buildinfo names them,
`dpkg-buildpackage -B`, `DEB_BUILD_OPTIONS="parallel=56 nocheck"` (the
buildinfo: `parallel=6`). Its two packages differ from the archive's as
the rebuilders' did: `cpp-14-x86-64-linux-gnu` `ef274b5379f5f97f`
(archive) against `59224ecc2b2b085b`, `gcc-14-x86-64-linux-gnu`
`a17ef039f1ba4820` against `b19c830be108cdcf`. diffoscope over the first
whole, no limit: 650,225,843 bytes.

**Function by function.** Every ELF file of the two packages, every
function of its debug symbols (the archive's `-dbgsym` packages of
trixie-debug, checked by their checksums and held by build ID; the
rebuild's own), disassembled from the shipped file and compared with an
address replaced by the symbol it names, a GOT slot by its relocation's
symbol, a constant in `.rodata` by its content, and an immediate equal
when either its value or its symbol is:

| File | Functions | Differ | Addresses only (0) | Order and layout (1-3) | Registers (4) | Code (5-6) |
|---|---:|---:|---:|---:|---:|---:|
| `cc1` | 55,392 | 1,659 | 758 | 346 | 70 | 485 |
| `lto1` | 53,549 | 1,774 | 729 | 355 | 74 | 616 |
| `lto-dump-14` | 53,604 | 1,868 | 717 | 347 | 71 | 733 |
| `lto-wrapper` | 1,488 | 26 | 0 | 7 | 0 | 19 |
| `collect2` | 1,294 | 4 | 0 | 3 | 0 | 1 |
| `gcc-14`, `cpp-14` | 1,711 each | 1 each | 0 | 1 | 0 | 0 |
| `gcc-ar-14`, `-nm-14`, `-ranlib-14` | 38 each | 1 each | 0 | 1 | 0 | 0 |

The classes: (0) equal instruction for instruction, each by its symbol
or by its value -- data placed elsewhere; (1) the same instructions in
another order; (2) the same instructions, branches to other places -- the
blocks laid out otherwise, a condition inverted; (3) the same
instructions but a branch more or less; (4) the same up to the registers
chosen; (5) other code, the same functions called; (6) other functions
called.

**The cause, from the source.** Debian builds gcc-14 by
`profiledbootstrap-lean` with `--with-build-config=bootstrap-lto-lean`
(the build log; the archive's `gcc -v`): the compiler's own code is
compiled with the counts a training run of the compiler gathered, and
partitioned for LTO by sizes those counts scale. Every kind above is one
such a profile steers -- block order and branch sense
(`do_add_prefix`: `jl` against `jge` with the block moved), instruction
scheduling and register allocation by frequency, what is inlined or split
cold and into which LTO partition a function falls (`schedule_block`
calls `schedule_insn` as a `.lto_priv` clone in the archive's
`lto-dump`, as itself in the rebuild), alignment padding. Not one
difference was found that the profile cannot make; but a profile is no
path, time or order, and classes 4 to 6 -- 485 functions of `cc1`, 2,069
of all -- are other machine code, which this reading does not prove
harmless function by function.

**A second rebuild** of the same inputs (atomos-build19, the same kind)
differs from the first too: `cpp-14-x86-64-linux-gnu` `d8277b14c92562ea`,
`gcc-14-x86-64-linux-gnu` `3925fe8d20744564`. The drivers, `collect2` and
`lto-wrapper` are equal between the two; `cc1` differs in 950 functions,
`lto1` in 961, `lto-dump-14` in 893, 496 of them in registers or code
(classes 4 to 6). The build makes other machine code from the same
inputs. Of the 2,069 functions of classes 4 to 6 between the archive and
rebuild 1, 375 differ so between the two rebuilds as well; 1,694 do not
(`cc1` 437, `lto1` 519, `lto-dump-14` 718, `lto-wrapper` 19, `collect2`
1). They fit a profile gathered on other hardware, the buildd's, and none
is proven harmless one by one; they are recorded in the raw data
(`unexplained.tsv`) and need no names explained (below).

**What the compilers make.** The coordinator's ruling of 2026-12-29
23:12 turned the question: "a profile-built compiler is never the same
twice. Ask another question, which can be answered: does Debian's gcc-14
make the same LIBRARIES as compilers we know the origin of?" Five
compilers built the four libraries the environment's GCC builds:

- **the archive's** gcc-14 14.2.0-19, as the lock lays it, twice;
- **rebuild 1 and rebuild 2** above, installed over it (`dpkg -i` of their
  `cpp-14-x86-64-linux-gnu` and `gcc-14-x86-64-linux-gnu`);
- **the clean one**: Debian's source package 14.2.0-19 with its patches
  (`debian/rules patch`) in the buildinfo's own root, configured as the
  archive's `gcc -v` names it less the languages but C, the offload
  targets, `--enable-offload-defaulted`,
  `--with-build-config=bootstrap-lto-lean` and
  `--enable-link-serialization`, and bootstrapped by `make bootstrap` from
  the official LLVM 23.1.8 release (`CC=clang CXX=clang++`): stage 1 by
  Clang, its `.comment` naming `clang version 23.1.8`, stages 2 and 3 by
  themselves, without profile and without LTO. Stage 3 against stage 2 by
  the build configuration's own comparison (bootstrap-debug,
  `contrib/compare-debug`): 922 objects, none differs. The bootstrap stops after
  stage 3's compiler is built, at the 32-bit `libgomp` the root does not
  link ("C compiler cannot create executables" for `-m32`), which no
  64-bit build uses; the compiler is taken from the build tree as `make
  install` copies it (`xgcc` as `x86_64-linux-gnu-gcc-14`, `cpp`, `cc1`,
  `collect2`, `lto-wrapper`, `lto1`). No binary of Debian's GCC took part
  in making its code, which breaks the chain by which a compiler could
  hand a fault on to its rebuilds (diverse double-compiling, Wheeler);
- **an altered one**: the archive's, its driver wrapped so that
  libxcrypt's `lib/crypt.c` is compiled at `-O1` -- the breaker.

Each built, in a root laid by `mmdebstrap` from trixie with the
environment's packages (`binutils` 2.44-3, `gcc-14` 14.2.0-19, `libc6-dev`
2.41-12+deb13u6, `make`, `gawk`, `bison`, `perl`, `python3`, `rsync`), the
kernel's headers and glibc by the toolchain's plan, then GMP, MPFR and
libxcrypt by their recipes' configure lines and flags, each at its
recipe's `SOURCE_DATE_EPOCH` in a fixed environment. Every installed file
and link was compared with the archive's first build, an ELF file that
differs function by function (atomos-build13; the clean one, with a
build by the archive's beside it, on atomos-build21; the night of
2026-12-29):

| Compiler | `cc1` (SHA-256) | Builds | Entries | Against the archive's first build |
|---|---|---|---:|---|
| the archive's | `02675980109a4a54` | all exit 0 | 2,500 | -- |
| the archive's, again | the same | all exit 0 | 2,500 | equal |
| rebuild 1 | `d67ccd9e79ada97c` | all exit 0 | 2,500 | equal |
| rebuild 2 | `b3392a9d985e7da7` | all exit 0 | 2,500 | equal |
| the clean one | `cb81b3f939168fbc` | all exit 0 | 2,500 | equal -- and the archive's build beside it on atomos-build21 equal to the first on atomos-build13 |
| altered | `02675980109a4a54` | all exit 0 | 2,500 | `libcrypt.so.2.0.0` alone: 9 of its 53 functions (`crypt_rn`, `crypt_ra`, `do_crypt`, `crypt_checksalt` and five more), 40 bytes shorter |

The 2,500 entries are 2,479 files and 21 links: glibc with the kernel's
headers 2,438 and 14, GMP 7 and 2, MPFR 20 and 2, libxcrypt 14 and 3.

**The condition is met in this form.** Of the sources the line gives it,
with the line's flags, Debian's gcc-14 makes exactly what a compiler of
known origin makes, and so do two rebuilds whose own code differs from it
and from each other: the functions in which the compilers differ make no
difference to these libraries. The 1,694 functions stay recorded and need
no names explained. At an update of the pin gcc-14 is held like every
tool of the sandbox, by its signature and pinned checksum (the
coordinator's ruling of 2026-12-31 on decisions-r56 N1;
[the toolchain](../build/toolchain.md)): the comparison is this
measurement's, not repeated.

## What follows

- The toolchain builds no GCC and no binutils: the kernel's headers, then
  glibc natively by the environment's GCC, then the runtime's passes
  ([the toolchain](../build/toolchain.md); roadmap M24.5 as amended
  2026-12-29).
- The compiler of glibc moves with Debian stable alone, by a change of the
  environment's lock: GCC 14.2 for Debian 13's whole life.
- The leak check allows the environment's GCC by its locked version and no
  other (`atomos_engine::contamination`).
- At every update of the pin, gcc-14 is held like every tool of the
  sandbox, by its signature and pinned checksum (the coordinator's ruling of 2026-12-31 on decisions-r56 N1):
  no clean compiler is built and compared.
- `rsync` is a package of the environment: without it the kernel's
  headers pass fails in the environment's own root.
- Not measured here, and waiting for the facility (M24.4): the passes run
  by the line in atomos's own sandbox and the leak check over the root it
  makes; the CET marks of what is linked against the line's root rather
  than Debian's start files. Open: the cause of `io/tst-openat2`'s
  failure.

## Raw data

The study's logs: `~/tcc/offload-logs/debianbuild-measure3.log` (runs A and
B), `debianbuild-run2-first.log` (the four failures alone),
`debianbuild-run2f.log` to `debianbuild-run2n.log` (run C, the
comparison), `measure3.log` (the speed runs, `RUN` lines), and the
scripts and probe sources under `~/tcc/offload-scratch/debianbuild/`
(`spike/run.sh`, the box and the glibc runs above; `spike/run2.sh`;
`spike/cbench.c`, 28 lines: each operation timed over a loop by
`clock_gettime(CLOCK_MONOTONIC)`), kept with the study's report on the
owner's workstation. Everything is regenerated from the pinned sources by
the commands above. The rebuilders' difference:
`~/tcc/offload-logs/toolchaindebian-gcc14-reading/` -- `rebuild.sh` (the
rebuild by the buildinfo), `compare.sh`, `funcs.py`, `cmpfuncs.py` and
`classify.py` (the reading), `archive-vs-rebuild1.tsv` (every differing
function, its file, class and size on both sides) and the normalised code
of each, both sides (`archive-vs-rebuild1-bodies.txt.gz`); the archive's
packages are fetched by their checksums, the rebuilds' are kept in
`~/tcc/offload-scratch/toolchaindebian-gcccmp/debs/` and `debs2/`; the
second rebuild's comparison is `rebuild1-vs-rebuild2.tsv` and
`compare2.sh`, the 1,694 functions `unexplained.tsv` (file, name, class
against the archive, class between the rebuilds). What the compilers make:
`~/tcc/offload-logs/toolchaindebian-ddc/` -- `ddc2/` (the archive's twice,
both rebuilds, the altered one: `ddc.sh`, `ddc-env-in.sh`, `results.txt`,
`compare.txt`, `manifests.tar.gz` with each build's SHA-256 of every file
and the root's packages) and `ddc3b/` (the clean compiler:
`ddc-gcc-in.sh`, its bootstrap's logs and comparison, and its builds the
same way; `ddc3-first-run.log`, a first run whose comparison of the
stages by plain `cmp` counted the debug information bootstrap-debug
leaves out of stage 2); the sources by the checksums the scripts hold.
