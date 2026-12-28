# 0480 -- the line's runtime from LLVM's source

**Date:** 2026-12-28
**Question:** Does the runtime of LLVM 23.1.8 -- compiler-rt's builtins
and start files, llvm-libgcc's `libgcc_s.so.1`, libc++ -- build from the
release's source in passes of the official Clang against the line's root
alone, with the compiler's own headers beside them, with no file of any GCC, and do C, C++ and Rust programs
linked against it cancel, walk back, throw and panic through its one
unwinder (roadmap M24.89; brief llvmruntimes; D-20261227-0946)? Which
hardening mode does libc++ take?
**Answer:**
- **Four passes build, every time.** compiler-rt's builtins and start
  files alone, then llvm-libgcc, then libc++ with libc++abi linked in,
  each a CMake build of `runtimes` for `x86_64-pc-linux-gnu` with the
  root as its sysroot, the line's profile, and the link line
  `-fuse-ld=lld --rtlib=compiler-rt
  -resource-dir=/destination/usr/lib/clang/23`; together about 48 s of
  wall time on 48 jobs. The fourth lays Clang's own headers (`stddef.h`,
  `stdarg.h`, the x86 intrinsics and the rest, 173 entries) into that
  resource directory: a CMake configure of the release's `llvm` with
  Clang as its one project, against the root's libc++, and the three
  install components `core-resource-headers`, `x86-resource-headers` and
  `utility-resource-headers`, nothing built; about 20 s, and every header
  the same, byte for byte, as the official archive's of the same release.
  So a C file that includes `<stddef.h>` compiles and links against the
  root in one command, as autoconf and meson try. Built again on the same
  machine into a fresh root, **all 4354 files of the root are the same**,
  byte for byte, with libc++ in either hardening mode. The probes, the
  breakers and the toolchain's probe below ran against both roots
  alike.
- **Nothing of GCC's, nothing of the official archive's.** Every file the
  passes made says only `clang version 23.1.8 (...)` and
  `Linker: LLD 23.1.8 (...)` in `.comment`; every program's link map names
  the root's glibc start files (`Scrt1.o`, `crti.o`, `crtn.o`), compiler-rt's
  `clang_rt.crtbegin`/`crtend` from the root, and no file under `/gcc/`,
  `/x86_64-linux-gnu/` or `/opt/llvm/lib/`.
- **Hardened and marked.** `libunwind.so.1.0` (the file `libgcc_s.so.1`
  reaches) and `libc++.so.1.0`: BIND_NOW, RELRO, a stack that is not
  executable, IBT and SHSTK; so are the start files, the builtins and every
  C and C++ probe linked against them. A Rust program of the official
  rustc 1.101.0 carries no IBT or SHSTK: its standard library has none.
- **One unwinder.** Only `libunwind.so.1` defines `_Unwind_RaiseException`
  among the shipped files (`libgcc_eh.a`, a development file, holds its
  static copy). libc++ imports ten `GCC_3.0` symbols, all defined by
  `libunwind.so.1`; nothing imports a `GLIBCXX_*` or `CXXABI_*` symbol --
  where the same C++ probe linked by Debian's `g++` against libstdc++
  imports both, the base line's tests' breaker.
  A program linked with `-lgcc_s` names `libunwind.so.1` -- the soname of
  the file the link chain reaches -- and glibc's `dlopen("libgcc_s.so.1")`
  finds the same object: the loader's trace calls the initialiser of one
  `libunwind.so.1` and no second unwinder.
- **The probes pass; their breakers fail as they should.** Every probe run
  by the root's loader (`--inhibit-cache`, the root's libraries alone),
  with `glibc.cpu.x86_shstk=off` and `=on` alike:

| Probe | with the runtime | without `libgcc_s.so.1` (its three names) | without the unwinder (`libunwind.so*` too) |
|---|---|---|---|
| C: `pthread_cancel` of a thread in `pause()`, joined | joined, cancelled | **aborts**: "libgcc_s.so.1 must be installed for pthread_cancel to work" | the same |
| C: `backtrace()` | 5 frames | **0 frames** | **0 frames** |
| C++: `std::runtime_error` through 20 frames, 1000 times | 1000 caught | 1000 caught (the program names `libunwind.so.1`) | **does not start**: `libunwind.so.1` not found |
| C++: llvm/llvm-project#90041, a `std::thread` cancelled in `sleep_for`, joined | `pthread_cancel` 0, joined | **aborts** (as above) | **does not start** |
| C++: `pthread_exit` from a frame with a live destructor | the destructor ran | **aborts**: "... for pthread_exit to work" | **does not start** |
| Rust: `panic!` caught 1000 times | 1000 caught | 1000 caught (names `libunwind.so.1`) | **does not start** |

- **The toolchain's own probe passes, and its breakers fail as they
  should.** `probe.c`, `probe.cpp` and `breaker.c` of
  `crates/atomos-recipe/data/probe`, each compiled and linked in one
  command by exactly the line the plan prints -- the line's compile
  line, the profile's link line, then the root's -- and run by the
  root's loader: "glibc 2.44, thread cancelled 1, frames 5, shadow stack
  0" and "libc++ caught 1000 of 1000, frames unwound 21000, destructor
  ran 1, sleeping thread cancelled 1, one unwinder 1" (#90041, and
  `dlopen("libgcc_s.so.1")` the object `libunwind.so.1` already is), both
  exit 0; the breaker runs both from the root's libraries without
  `libgcc_s.so*`, and `probe.cpp` without `libunwind.so*` as well, and
  each of the four fails as it should, with glibc's "libgcc_s.so.1 must
  be installed" or the loader's "libunwind.so.1" not found. All three
  programs are marked IBT and SHSTK and bound now; "shadow stack 0" is
  the control that tells a machine where glibc turns it on.
- **The shadow stack: the machine grants it, the loader does not turn it
  on.** atomos-build8 (AMD EPYC 9V45, kernel 6.12.122+deb13-cloud,
  `CONFIG_X86_USER_SHADOW_STACK=y`, `user_shstk`) gives a process the
  shadow stack when it asks the kernel itself: after
  `arch_prctl(ARCH_SHSTK_ENABLE, ARCH_SHSTK_SHSTK)` its status says
  `x86_Thread_features: shstk` -- a Debian program, a static one, and one
  linked against the line's root (the control QA proposed). The root's
  loader, glibc 2.44 built `--enable-cet`, does not turn it on for a fully
  marked program started through it as a command, `glibc.cpu.x86_shstk=on`
  or not (`x86_Thread_features:` stays empty), nor natively: with the
  root as `/` (its own loader as `PT_INTERP`, in a sandbox), every probe
  passes as above with `glibc.cpu.x86_shstk` unset, `on`, `permissive`
  and `off` alike, and the process never has the shadow stack. So glibc's
  refusal of an unmarked `libgcc_s.so.1` under a shadow stack
  (`INSTALL:150-151`) is not shown here: an unmarked `libgcc_s.so.1`
  lacking the unwinder's interface fails glibc's own assertion
  (`unwind-link.c:97`) with the shadow stack off, which proves nothing of
  the marking.
- **libc++'s hardening mode is `extensive`.** It costs less than the
  brief's 3 %, counted in instructions by callgrind, exact from run to
  run (two runs of a program differ by a few hundred of billions):

| Program, against each root | `fast` | `extensive` | |
|---|---|---|---|
| LLVM's `opt -O3`, `ScalarEvolution.cpp` as IR | 11,378,032,750 | 11,406,900,624 | +0.25 % |
| LLVM's `llc -O2`, the same | 24,464,036,477 | 24,500,891,644 | +0.15 % |
| `xbench`, twelve kernels | 7,452,683,035 | 7,289,333,522 | -2.2 % |
| of it: throwing through 20 frames | 3,404,134,218 | 3,238,134,685 | -4.9 % |

  Each of the other eleven kernels (sorting, maps, strings, streams,
  `std::format`, `to_chars`/`from_chars`, regular expressions,
  `shared_ptr`, `std::function`), run alone, counts fewer instructions
  in `extensive` than in `fast`, by 0.2 to 10.8 million: the checks' own
  cost is below what moves with the code's layout. The first answer of this record, `fast`, rested on an
  artifact of the benchmark: with every kernel inlined into `main`,
  throwing in `extensive` counted 7.4 billion against 4.2 (+77 %, the
  whole program +39 %) -- libunwind's `parseFDEInstructions` alone 2.8
  billion against 0.7, as each throw parsed `main`'s longer call frame
  information -- and on the shared VM, whose time varied by a factor of
  two, its CPU times (+15 % by paired medians, +5 % by the best runs)
  could not tell that from the hardening. With each kernel a function of
  its own the artifact is gone.
- **What llvm-libgcc lacks of Debian's `libgcc_s.so.1`:** 42 functions
  Debian 13's exports and it does not -- `_BitInt` and `_Float16`/`bf16`
  conversions, `__cpu_indicator_init`, `__register_frame_info` and its
  kin, `__emutls_register_common`, `__hardcfr_check`, the nested-function
  trampolines and others; no file of the runtime and none of the probes
  imports one. A program from elsewhere built by a GCC that uses one fails
  to load on the line, named by the symbol.

## Method

On atomos-build8 (runs lab5 to lab17) and atomos-build5 (lab18 to
lab28), 2026-12-28, as llvmruntimes' lab -- its scripts and sources are
in [the method](0480-the-line-s-runtime-from-llvm-s-source/method.md):
the root a
stand-in of passes 6 and 7 -- glibc 2.44 at the recipe's commit built by
Debian 13's GCC 14 with the line's options (`--enable-cet`,
`--enable-bind-now`, `--enable-stack-protector=strong`), Linux 7.3.10's
headers, the destination's links -- and the official LLVM 23.1.8 archive
unpacked at `/opt/llvm`; each pass in a bubblewrap sandbox over the VM's
Debian with `/source`, `/build`, `/destination` bound, `CC=clang`,
`CXX=clang++`, the line's profile in `CFLAGS`, `CXXFLAGS` and `ASMFLAGS`
(`-march=x86-64-v3 -g -D_FORTIFY_SOURCE=3 -fstack-protector-strong
-fstack-clash-protection -fcf-protection=full
-ftrivial-auto-var-init=zero -fstrict-flex-arrays=3 -ffunction-sections
-fdata-sections`), `LDFLAGS` the profile's link line followed by the
root's, and the CMake line the plan prints
(`crates/atomos-base-line/tests/fixtures/plans/toolchain.txt`); the
headers pass with the root's C++ line (`-stdlib=libc++ -stdlib++-isystem
/destination/usr/include/c++/v1`) in `CXXFLAGS` as well, as LLVM's
configure checks its C++ library.
The source: `llvm-project-23.1.8.src.tar.xz`, SHA-256
`3c29e3e3f31b01df916fabbbf3590bb1901e6e88f96daa1891f9722a33916433`, its
signature good by Tobias Hieta's key
`D574BD5D1D0E98895E3BF90044F2485E45D59042` (from
`https://releases.llvm.org/release-keys.asc`), made 2026-12-15 11:46:11
UTC.

The probes (`shstk.c`, `bt.c`, `cxxthrow.cpp`, `t90041.cpp`, `pexit.cpp`,
`rusty.rs`; the study debianbuild's first four) were compiled by the
official Clang against the root (`--target=x86_64-pc-linux-gnu
--sysroot=/destination`, in C++ `-stdlib=libc++ -stdlib++-isystem
/destination/usr/include/c++/v1`), linked apart by the root's link line
with `--unwindlib=libgcc` and `-Wl,-Map`, and run by
`/destination/usr/lib/ld-linux-x86-64.so.2 --inhibit-cache --library-path
/destination/usr/lib`; the breakers by the same loader with a copy of the
root's `usr/lib` without `libgcc_s.so*`, and without `libunwind.so*` as
well. The Rust probe was built by the VM's rustc 1.101.0 with the
official Clang as its linker and the root's link line.

The hardening mode: the third pass built twice, `LIBCXX_HARDENING_MODE`
`fast` and `extensive` (each root's `__config_site` says which), and
against each root LLVM 23.1.8's `opt` and `llc` (its own release build,
`-DLLVM_TARGETS_TO_BUILD=X86`, by the official Clang with
`-stdlib=libc++`) and `xbench.cpp` (the lab's, C++23, `-O2` and the
line's profile, each kernel `[[gnu::noinline]]`, one kernel or all by
its argument); each program run once under valgrind 3.24's callgrind
inside the sandbox, through the root's loader with the root's libraries
alone, and its total instruction count read (`callgrind_annotate`);
`xbench` twice, and each kernel alone. The VMs have no performance
counters (`perf stat` reports instructions as not supported) and are
shared, so instructions, not time, are what is compared (lab22, lab24,
lab25, lab27); the time series of lab10 to lab17 stay in their logs.

**What it does not show.** The root is a stand-in: glibc built by
Debian's GCC 14, not by the line's GCC 16.2 of pass 7 -- what the
runtime's passes take of it is its headers, its start files and its
libraries' interfaces, the same release's. The shadow stack on in a
process, and glibc's refusal of an unmarked `libgcc_s.so.1` under it, are
QA's claim on a machine where glibc turns it on.
