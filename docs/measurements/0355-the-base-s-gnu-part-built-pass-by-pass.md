# 0355 -- the base's GNU part built pass by pass

**Date:** 2026-12-24
**Superseded 2026-12-29** by [measurement 0508](0508-glibc-by-debian-stable-s-gcc.md)
(the owner, D-20261227-0946): no GCC and no binutils are built; glibc is
built natively by the build environment's GCC. This record stays as the
history of the cross build it measured.
**Question:** Which of toolchainboot's ten passes does the base line need
to make glibc 2.44 and GCC 16.2.0's runtime libraries from their own
sources alone, in the Debian stable build environment, started by the
official LLVM release (roadmap M24.5; brief gnupart; D-20261224-0014,
-0016, -0130, -0205)? Does what they make name anything of the
environment, does glibc's own suite pass, and does a program of each
language run on the result?
**Answer:**
- **Eight passes** (the [toolchain](../build/toolchain.md)'s order):
  the kernel's headers, binutils and a GCC without a C library for a
  first glibc in a sysroot, the whole cross GCC against it, then the
  line's root -- the headers, glibc built again by the whole GCC, and
  GCC's runtime libraries. Every build exited 0 with the official Clang
  23.1.8 building the tools, in both runs; no retry, no patch. glibc's
  suite exits 0 once its two tests the sandbox cannot run are set apart
  (the second run).
- **glibc built twice is needed; three times is not.** The first glibc
  (by the GCC without a C library) and the second (by the whole GCC)
  differ: `libc.so.6`, `ld-linux-x86-64.so.2`, `libm.so.6` and
  `libc_nonshared.a` differ in code, not only in the build ID the first
  GCC does not write; `crt1.o` and `Scrt1.o` are equal. The line ships
  the second, as glibc's `scripts/build-many-glibcs.py` tests the C
  library the whole compiler built. toolchainboot's third build into the
  sysroot and its binutils for the destination make nothing the line
  ships.
- **Nothing of the environment.** Every ELF file of the root -- every
  start file and static library member too (the second run) -- says
  `GCC: (GNU) 16.2.0` in `.comment` and nothing else, or, assembled from
  a `.S` file, has none; no file has a
  `DT_RUNPATH` or `DT_RPATH` but glibc's own `$ORIGIN` in 14 gconv modules;
  every `DT_NEEDED` is a library of the root; no file under `usr/lib`
  holds the string `x86_64-linux-gnu`.
- **glibc's suite:** 7266 PASS, 2 FAIL, 16 XFAIL, 148 UNSUPPORTED, no
  XPASS, ERROR or UNRESOLVED in the sandbox. Both failures are of the
  place it ran in (below), and nothing is waived: run alone against the
  very build in a QEMU guest as root at niceness 0, **both pass**
  (`nptl/tst-setuid3`, `posix/tst-nice`; the second run below), and the
  recipe sets them apart from the sandbox's suite by glibc's own
  `configparms`.
- **What ships is hardened as the line asks.** Every one of the root's
  294 ELF programs and shared objects -- GCC's `libgcc_s`, `libstdc++` and
  `libatomic` among them, now linked by `LDFLAGS_FOR_TARGET` -- has
  `BIND_NOW`, a `PT_GNU_RELRO` and a stack not executable (the second
  run).
- **The probe:** a C program and a C++ program built by the official
  Clang against the root alone (`--sysroot`, LLD) run under the root's own
  loader and print `atomos probe: glibc 2.44` and `atomos probe:
  libstdc++ unwinds`; their interpreter is `/lib64/ld-linux-x86-64.so.2`
  and they need only the root's libraries.
- **What builds the build machine's helpers** is the official Clang only
  where it is said: glibc's and GCC's configure otherwise take `gcc` from
  `PATH` for the programs they run while building (glibc's
  `configure.ac:54-56`, GCC's `configure.ac:1452-1457`), which the first
  glibc did. The passes now give `BUILD_CC=clang` and
  `CC_FOR_BUILD=clang`, `CXX_FOR_BUILD=clang++`.
- **glibc with `-ftrivial-auto-var-init=zero`** configures and builds
  (no line of its tree names the flag), and `elf/tst-tunables` fails, in
  three runs of three (below; three more failures of the first run were
  its load's): its recipe leaves the flag out.

## Setup

- **Hardware:** atomos-build12, Azure, AMD EPYC 9V45, 64 vCPU (32 cores
  of 2 threads, one socket), 251 GiB, no swap; a shared build VM.
- **Software:** Debian 13.8, kernel 6.12.122+deb13-cloud-amd64; git
  2.47.3. Every build step ran in `bwrap --unshare-all --clearenv` over the
  VM's own `/usr` and `/etc` read-only, which stood in for the Debian
  stable build environment; `MAKEFLAGS=-j48`, `LC_ALL=C`, `TZ=UTC`,
  `SOURCE_DATE_EPOCH=1766448000`, `PATH=/tools/bin:/opt/llvm/bin:/usr/bin`
  (passes 1 to 3, 5 to 8; pass 4 had `/tools/bin:/usr/bin`). Places as the
  plan has them: `/source`, `/build`, `/tools`, `/sysroot`,
  `/destination`, `/opt/llvm`.
- **Sources,** each held to its pin (SHA-256 and size of the recipes):
  Linux 7.3.10, binutils 2.47, GCC 16.2.0, GMP 6.3.0, MPFR 4.2.2 and MPC
  1.3.1 unpacked into GCC's tree, LLVM 23.1.8 (`LLVM-23.1.8-Linux-X64.tar.zst`,
  `d14d3b1a...3c0b`). glibc: the commit `21db70be62061aceded28ef1aa62606fde934463`
  of `release/2.44/master`, fetched from sourceware's repository
  (`git fetch --depth=1`), archived by `git archive --format=tar` twice --
  byte-equal, SHA-256 `4a344db8bf5bbb0276c23141709c421663de015a82583cd2d6902556c367da5d`,
  286658560 bytes -- and its unpacked tree's `git write-tree`,
  `b79cb11720f8c66a368753ba93b2aad9aa34b475`, equal to the commit's tree.
  The commit's time is 2026-12-21T13:39:47-03:00. GitHub's mirror
  `bminor/glibc` lacks the commit (its last push 2026-01-21) and
  sourceware's snapshots answered HTTP 429 that day; asked again on
  2026-12-24, sourceware's gitweb answers "403 - Snapshots not allowed"
  and its cgit 400, so the second run takes repo.or.cz's snapshot (below).
- **The LLVM archive** is compressed with a window of 1 GiB: `tar --zstd`
  refuses it (zstd's default limit is 128 MiB); `zstd -d --long=31` then
  `tar -xf` unpacks it.
- **Compile lines** as the plan gives them: the line's profile for the
  sysroot's and the destination's passes, less each recipe's
  constraints; no `CC` for them (the configure finds
  `x86_64-pc-linux-gnu-gcc` in `/tools/bin`), `CC=clang CXX=clang++` for
  the tools.

The commands of this first run were those of the toolchain's plans,
`crates/atomos-recipe/tests/fixtures/plans/toolchain.txt`, run by hand
one program at a time -- with three differences from the golden, which
the review of gnupart found (finding 8): `SOURCE_DATE_EPOCH` was
1766448000 in every pass, where the plan gives each recipe's own
`released` moment; pass 4 ran without `BUILD_CC=clang` and with
`PATH=/tools/bin:/usr/bin`, so its build-machine helpers were compiled by
Debian's `gcc`; and glibc's configure ran without `--target`. The second
run below follows the golden of the fix round word for word. The raw
logs of the first run were kept on the VM under
`/srv/work/slots/lane93/gnupart` for the lane's review and then removed.

## Results

| Pass | Step | Exit | Wall (s) |
|---|---|---|---|
| 1 linux-headers, sysroot | `make headers_install` | 0 | 0.95 |
| 2 binutils, tools | configure / make / install | 0 / 0 / 0 | 1.91 / 22.99 / 0.49 |
| 3 gcc, tools, no C library | configure / `all-gcc all-target-libgcc` / install | 0 / 0 / 0 | 1.81 / 160.81 / 7.21 |
| 4 glibc, sysroot | configure / make / install | 0 / 0 / 0 | 3.87 / 51.31 / 7.79 |
| 5 gcc, tools | configure / make / install | 0 / 0 / 0 | 1.77 / 246.26 / 4.68 |
| 6 linux-headers, destination | `make headers_install` | 0 | 0.45 |
| 7 glibc, destination | configure / make / check / install | 0 / 0 / 2 / 0 | 6.31 / 52.48 / 616.32 / 6.58 |
| 8 gcc, destination | configure / runtime libraries / install | 0 / 0 / 0 | 2.13 / 354.05 / 6.06 |
| probe | build C, C++ / run C, C++ | 0 / 0 / 0 / 0 | -- |

About 26 minutes of wall time on 48 jobs, 10 of them glibc's suite.

**glibc's suite** (`make check run-built-tests=yes`; `Makeconfig:776-783`
runs no test built for the host of a cross build unless asked):

- `nptl/tst-setuid3`: `setuid phase 1: Invalid argument`. In a user
  namespace that maps only the caller, `setuid(0)` gives `EINVAL`; the
  test expects `EPERM` (`sysdeps/pthread/tst-setuid3.c:58-60`).
- `posix/tst-nice`: `retval (19) of nice(10) != 29`. The run started at
  niceness 19, the cap; the test assumes it did not
  (`posix/tst-nice.c:49-55`).

Both depend on how the check is run -- the identities the sandbox maps,
and the niceness of the build -- not on the library: in a guest as root
at niceness 0 both pass (the second run). Nothing is waived (the
coordinator, 2026-12-24 21:41); the recipe sets the two apart.

**Pass 8 builds the compiler before the runtime libraries.**
`make all-target-libgcc all-target-libstdc++-v3 all-target-libatomic`
enters `gcc/` and links `xgcc`, `cc1`, `cc1plus`, `lto1` and the rest for
the target first, then compiles the libraries with the tools' cross
compiler, as the top-level Makefile's dependencies say -- most of its 354
s builds a compiler nothing uses. And libstdc++'s C++ module (`std`,
`std.compat`) does not compile there (`fenv_t has not been declared`):
the tools' compiler searches its own installed libstdc++ headers, so
`#include_next <fenv.h>` finds another copy of libstdc++'s header rather
than glibc's -- inferred from the command lines, not traced.
`libstdc++.modules.json` is installed regardless. Both are the follow-up
below.

**glibc with `-ftrivial-auto-var-init=zero`:** configure and `make` exit
0 (33 s); its suite (880 s) gives 7262 PASS and **6 FAIL**: the two
above and `elf/tst-tunables`, `malloc/tst-malloc-too-large-mcheck`,
`malloc/tst-malloc-too-large-threaded-worker` and
`nss/tst-nss-files-hosts-getent`, which pass without the flag. One run
each; repeated twice in the second run (below), only `elf/tst-tunables`
fails by the flag -- the other three were the load of a shared VM. glibc's recipe leaves the flag out (a departure
with this measurement), as basebuildplan section 5.2 row 1 asks.

**The environment's minimum versions** -- every tool and least version
glibc's `INSTALL` (`:467-591`) and GCC's `install.texi` (`:215-484`) name,
taken into `toolchain.yaml`'s `requires` where the environment's package
brings the tool: make 4.0 (glibc) and 3.80 (GCC), awk 3.1.2, bison 2.7,
Perl 5 and 5.6.1, Python 3.4, xz 5.0. The C and C++ compiler (GCC 12.1
for glibc; C++14 for GCC) and binutils (2.39) are the line's own and the
official LLVM. Debian 13.8 lays make 4.4.1, gawk 5.2.1, bison 3.8.2 and
Python 3.13.5, as glibc's configure reported.

## The second run (fix round 1, 2026-12-24 and 25)

The review of gnupart found the first run's commands other than the
golden's (above), and asked what it had not read: the shipped runtime
libraries' hardening, the start files' and static libraries' `.comment`,
glibc's record, and the two tests as root at niceness 0. The second run
took the eight passes again on atomos-build12, fresh sources and empty
build directories each, with the commands of the fix round's golden word
for word -- each recipe's own `SOURCE_DATE_EPOCH` (glibc 1797871187, GCC
1786091352, binutils 1785086752), `BUILD_CC=clang` and the plan's `PATH`
in both glibc passes, `--target` -- and what the fix round adds:
`--enable-option-checking=fatal` for glibc, `LDFLAGS_FOR_TARGET` for pass
8, and pass 7's two tests set apart. glibc's source was repo.or.cz's
snapshot of the commit (`.../snapshot/21db70be....tar.gz`, 41458237
bytes); its content -- git tree `b79cb11720f8c66a368753ba93b2aad9aa34b475`,
the commit's own, and the canonical SHA-256 `c17bcb0e...3ab79` -- is what
the recipe pins, and what `atomos_engine::content` names reading the
file (a one-off test on build13, not kept; the canonical form was first
computed apart, in Python). Done by hand otherwise than the plan: the destination's
links were laid before pass 1 rather than before pass 6 (nothing writes
the destination before), `configparms` was written by `sed`, and the
debug information was not separated (an engine step with no command
line).

| Pass | Step | Exit | Wall (s) |
|---|---|---|---|
| 1 linux-headers, sysroot | `make headers_install` | 0 | 0.75 |
| 2 binutils, tools | configure / make / install | 0 / 0 / 0 | 1.60 / 21.61 / 0.46 |
| 3 gcc, tools, no C library | configure / `all-gcc all-target-libgcc` / install | 0 / 0 / 0 | 1.77 / 80.61 / 3.82 |
| 4 glibc, sysroot | configure (fatal) / make / install | 0 / 0 / 0 | 2.30 / 23.68 / 6.91 |
| 5 gcc, tools | configure / make / install | 0 / 0 / 0 | 1.80 / 125.69 / 3.82 |
| 6 linux-headers, destination | `make headers_install` | 0 | 0.70 |
| 7 glibc, destination | configure (fatal) / make / check | 0 / 0 / 2, then 0 | 5.51 / 42.74 / 660.82, then 10.03 |
| 8 gcc, destination | configure / runtime libraries / install | 0 / 0 / 0 | 2.43 / 219.73 / 2.36 |

The same VM less loaded than the first time: GCC's three builds took 81,
126 and 220 s (160, 246 and 354 before).

- **glibc's switches, held.** Both glibc configures accepted every switch
  with fatal option checking. Pass 7's `config.log`, kept as
  `crates/atomos-recipe/tests/fixtures/effective/glibc-config.log`,
  records each switch as the recipe holds it: `__LINUX_KERNEL_VERSION (6
  * 65536 + 12 * 256 + 0)`, `STACK_PROTECTOR_LEVEL 3`, `BIND_NOW 1`,
  `DEFAULT_DL_X86_CET_CONTROL cet_elf_property`; `libc_cv_fortify_source`
  `yes`, `rtld_early_cflags` `-march=x86-64`, `use_nscd`, `build_nscd`,
  `enable_timezone_tools` and `have_selinux` `no`, `libc_cv_slibdir` and
  `libc_cv_rtlddir` `/usr/lib`, `sysheaders` `/sysroot/usr/include`,
  `BUILD_CC` `clang`. Pass 4's record differs from pass 7's only where
  the first GCC lacks C++ and `_FORTIFY_SOURCE=3` (it says 2).
- **The two tests, as root at niceness 0.** In a QEMU guest (KVM, the
  VM's own kernel, pass 7's build tree as its root), running as uid 0 at
  niceness 0 (read from `/proc/self/status` and `/proc/self/stat` by the
  built glibc's own `iconv`): `nptl/tst-setuid3` exits 0 and
  `posix/tst-nice` prints `PASS: nice(10) from 0 return: 10`, each run
  under the built loader as `make test` runs it. Run so too by the plan's own command -- `make test stop-on-test-failure=y t=<test>` as the guest's first process, root at niceness 0, over the VM's `/usr` and pass 7's source and build trees -- each says `PASS` and make exits 0. In the
  sandbox, `make test stop-on-test-failure=y t=<test>` exits 2 for both
  (the breaker); without `stop-on-test-failure` it exits 0 whatever the
  test does, which is why the plan sets it.
- **The suite.** `make check run-built-tests=yes` with `configparms` naming the two: 7266 PASS, 16 XFAIL, 150 UNSUPPORTED -- the first run's 148 and the two set apart -- no FAIL, exit 0. Its first full run (660.82 s) exited 2 with two FAIL results that the sandbox runs of the breaker had left in the tree before `configparms` was written (`Rules:440-447` takes a test's existing `.out` as up to date); with those two files removed by name it ran again (10.03 s, every other test up to date) and gave the counts above. In the plan's fresh build directory nothing is there but what the guest's runs leave, which the suite then does not run again.
- **Hardening.** `readelf -d -l` over the destination: all 294 ELF
  programs and shared objects (41, and 253 gconv modules) have
  `BIND_NOW`, `PT_GNU_RELRO` and a stack not executable; `libgcc_s.so.1`,
  `libstdc++.so.6.0.36` and `libatomic.so.1.2.0`, which had no `BIND_NOW`
  in the first run, have it, and a `PT_GNU_PROPERTY`.
- **Interpreters.** `libc.so.6` and every glibc program that has one ask
  for `/usr/lib/ld-linux-x86-64.so.2`, where `libc_cv_rtlddir` puts the
  loader (`Makeconfig:581`); `ldconfig` and `sln` are static PIE. The
  leak check takes that path as the line's, beside the psABI's.
- **`.comment` of every object.** 4381 start files and static library
  members read: the one string found is `GCC: (GNU) 16.2.0`; 768 have no
  `.comment`, each assembled from a `.S` file (`crti.o`, `crtn.o`, 335 of
  `libc.a`'s 2225 members, 386 of `libmvec.a`'s, 32 of `libm-2.44.a`'s,
  13 of `libgcc.a`'s) -- GNU as writes none, and the check holds them by
  their bytes alone.
- **`-ftrivial-auto-var-init=zero`, twice more.** glibc configured and
  built with the flag added to pass 7's compile line, its suite run with
  `configparms` in fresh trees, twice (00:47 and 01:00 on 2026-12-25, the
  VM's load 18 before the first): both exit 2 with 7265 PASS and one
  FAIL, `elf/tst-tunables`, which passes without the flag. The first
  run's three other extra failures (`malloc/tst-malloc-too-large-mcheck`,
  `malloc/tst-malloc-too-large-threaded-worker`,
  `nss/tst-nss-files-hosts-getent`) passed both times: they were the
  load's, not the flag's. The recipe's departure from the profile rests
  on the failure repeated, `elf/tst-tunables`, beside basebuildplan
  section 5.2 row 1.

## What follows

- The toolchain's passes are the eight above, each with its reason in the
  plan's golden; the line's glibc is the destination's.
- The leak property (`atomos_engine::contamination`) is held to the
  facts above: what this root has is what it accepts.
- glibc's two tests the sandbox cannot run as they ask are set apart by
  its recipe and run in a guest as root at niceness 0. **Amended
  2026-12-28** (block suitesout): that clause ended with the suite -- a
  foreign project's own suite is not run for what atomos only builds
  (the owner, D-20261225-0414-8), so glibc's recipe runs neither the suite
  nor the guest, and no plan has a step of a guest; the suite's results
  above stand as what this measurement found. glibc's switches
  are held by its `config.log`; GCC's runtime libraries are linked by
  `LDFLAGS_FOR_TARGET`; the leak check reads every start file and static
  library member, and takes glibc's own interpreter,
  `/usr/lib/ld-linux-x86-64.so.2`, as the line's.
- Open: pass 8's compiler build and
  libstdc++'s module (a configuration that builds the runtime libraries
  with the tools' compiler alone); Clang's search of its own
  `include/x86_64-unknown-linux-gnu` and `lib/x86_64-unknown-linux-gnu`
  before the sysroot, which every recipe Clang compiles against the root
  meets (the probe found nothing there to take, and the leak check holds
  what is built).
