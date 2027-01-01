# 0584 -- LLVM's variadic save lost behind the stack probe loop

**Date:** 2026-12-31
**Amended 2027-01-01:** the line's C recipes surveyed, what the reader
cannot tell refused, LLVM's mend named.
**Question:** Which instruction loses a variadic function's floating-point
arguments where Clang compiles it with `-fstack-clash-protection` and a
frame of more than a few pages ([measurement
0513](0513-the-libraries-proofs-and-the-variadic-fault.md)); from which
frame on, under which flags; is there a flag of the official release that
avoids it with the protection kept; and which functions of what the line
builds are exposed to it, read from the objects themselves?
**Answer:** **No instruction loses them: the instructions that save them
are never written.** LLVM's x86-64 backend puts the saving of the vector
registers a variadic function's floating-point arguments come in -- the
pseudo-instruction `VASTART_SAVE_XMM_REGS` -- at the start of the
function's first block, and expands it into its test of `%al` and its
eight `movaps` only where it finds it there (`X86ExpandPseudo.cpp:928-938`
at `llvmorg-23.1.8`, `expandPseudosWhichAffectControlFlow`). Where the
prologue probes the frame in a loop, the loop moves everything after it in
that block into a block of its own (`X86FrameLowering.cpp:946`,
`emitStackProbeInlineGenericLoop`; `:1379`, `BuildStackAlignAND`), so the
pseudo-instruction is never expanded, reaches the assembly printer as it
is and is written as nothing: `va_arg` reads the register save area
nobody wrote, zero on a fresh stack. The loop is written for a stack
allocation of more than eight probes -- 32 KiB at the default probe of
4,096 bytes (`:736`, `Offset > ProbeChunk`) -- not past 8 KiB as 0513
read it, and for any frame aligned to the probe size or more, however
small. At `-O0`, `-O1` and `-O2`, with and without a frame pointer, in
Clang 19.1.7 and the line's 23.1.8 alike; never by GCC 14.2.0, never
without the switch, never for a buffer whose size is known only when the
function runs (its probes are made after the save). No flag of the
release moves the loop but `-mstack-probe-size`, whose larger probes are
the weaker protection the line refuses, and whose smaller ones loop
sooner. So the line keeps the protection and its Clang, and refuses what
the fault reaches: the recipe runner reads every program, library and
object a C or C++ build installs, and every member of its static
libraries, and refuses a variadic function LLVM compiled with a looped
prologue (REQ-BUILD-795), whose recipe GCC builds.

## Input

- The official LLVM 23.1.8 release, `LLVM-23.1.8-Linux-X64.tar.zst`,
  SHA-256 `d14d3b1a…`, and its source, `llvm-project-23.1.8.src.tar.xz`,
  SHA-256 `3c29e3e3…`, each as the toolchain's and `llvm-runtimes`'
  recipes pin it; Debian 13's Clang 19.1.7 (`clang-19 1:19.1.7-3+b1`) and
  GCC 14.2.0 (`gcc-14 14.2.0-19`).
- The reproducer, eleven lines (`FRAME` the buffer's bytes):

  ```c
  #include <stdarg.h>
  #include <stdio.h>
  __attribute__((noinline)) double first(int n, ...) {
      char frame[FRAME];
      snprintf(frame, sizeof frame, "%d", n);
      va_list a;
      va_start(a, n);
      double d = va_arg(a, double);
      va_end(a);
      return d + (frame[0] - '1');
  }
  int main(void) { double d = first(1, -1.25); printf("%g\n", d); return d != -1.25; }
  ```

- The program of the reader's oracle test
  (`crates/atomos-elf/tests/variadic.rs`): seven variadic functions, each
  handing back the first double it is given, from a buffer of 4 KiB,
  32,000 bytes, 40 KiB, 64 KiB and 1 MiB, of 64 bytes aligned to a page,
  and of a size given when it runs.

## Hardware

The build VMs (Debian 13, 64 cores): the source and the reproducer on
atomos-build5, the reader's tests and the survey on atomos-build11, the
survey again with the independent count on atomos-build13; the line's
C recipes on atomos-build13, 51 of them, and on atomos-build2 GMP and
the three that read it, MPFR, MPFI and giac, as GMP's release server did
not answer atomos-build13; each by vm-run's own choice.

## Command lines

The line's profile, as `atomos_recipe::profile::PROFILE` and the line's
level give it:

```
PROFILE="-march=x86-64-v3 -O2 -g -D_FORTIFY_SOURCE=3 -fstack-protector-strong -fstack-clash-protection -fcf-protection=full -ftrivial-auto-var-init=zero -fstrict-flex-arrays=3 -ffunction-sections -fdata-sections"
$L/bin/clang $PROFILE -DFRAME=<n> -o r r.c && ./r        # each frame
$L/bin/clang $PROFILE -DFRAME=<n> -S -o - r.c            # the prologue
$L/bin/clang $PROFILE -DFRAME=65536 -c r.c -mllvm -print-after-all -mllvm -filter-print-funcs=first
$L/bin/llvm-objdump -d --disassemble-symbols=first r.o
$L/bin/llvm-dwarfdump --eh-frame --debug-info r.o
```

and the same with `-O0`, `-O1`, `-fno-omit-frame-pointer`, without
`-fstack-clash-protection`, with `-mstack-probe-size=2048` and `1024`, by
`clang` (19.1.7) and by `gcc`. The source read: `sed -n 820,960p
llvm/lib/Target/X86/X86ExpandPseudo.cpp`, `X86FrameLowering.cpp`'s
`emitStackProbeInlineGeneric`, `emitStackProbeInlineGenericLoop` and
`BuildStackAlignAND`, and every `cl::opt` of the three files of the
target that probe or expand.

## Results

**The threshold**, the reproducer by Clang 23.1.8 with the profile, what
`first` printed and its prologue's allocation:

| `FRAME` | printed | the prologue |
| --- | --- | --- |
| 32,000 | -1.25 | 7 probes `subq $4096, %rsp`, then `subq $3544, %rsp`: 32,216 bytes, one probe at a time |
| 32,600 | 0 | `movq %rsp, %r11; subq $32768, %r11`, the loop, then `subq $56, %rsp` |
| 32,700 to 33,000 | 0 | the same loop |
| 40,960, 65,536, 1,048,576 | 0 | the loop, by the frame |

So the loop, and the fault, begin where the allocation passes 32,768
bytes: eight probes of the default 4,096.

**The flags**, the reproducer at 64 KiB:

| Compiled | printed |
| --- | --- |
| Clang 23.1.8, `-O0 -fstack-clash-protection` | 0 |
| Clang 23.1.8, `-O1 -fstack-clash-protection` | 0 |
| Clang 23.1.8, the profile with `-fno-omit-frame-pointer` | 0 |
| Clang 23.1.8, the profile less `-fstack-clash-protection` | -1.25 |
| Clang 19.1.7, the profile | 0 |
| GCC 14.2.0, the profile | -1.25 |
| Clang 23.1.8, the profile with `-mstack-probe-size=2048`, `FRAME=20000` | 0 |
| Clang 23.1.8, the profile with `-mstack-probe-size=1024`, `FRAME=20000` | 0 |
| Clang 23.1.8, the profile, `_Alignas(4096) char frame[64]` | 0 (exit 1): `movq %rsp, %r11; andq $-4096, %r11` and its loop |
| Clang 23.1.8, the profile, `char frame[n]`, `n` = 65,536 | -1.25 |

**The machine code**, 64 KiB, Clang 23.1.8 with the profile: the object's
`first` stores the five general registers after the loop and goes on to
the stack protector's load; nothing between them tests `%al` or stores a
vector register:

```
  7: 49 89 e3                movq  %rsp, %r11
  a: 49 81 eb 00 00 01 00    subq  $0x10000, %r11
 11: 48 81 ec 00 10 00 00    subq  $0x1000, %rsp
 18: 48 c7 04 24 00 00 00 00 movq  $0x0, (%rsp)
 20: 4c 39 dc                cmpq  %r11, %rsp
 23: 75 ec                   jne   0x11
 25: 48 81 ec d8 00 00 00    subq  $0xd8, %rsp
 ...
 42: 4c 89 4c 24 28          movq  %r9, 0x28(%rsp)
 47: 64 48 8b 04 25 28 00 00 00  movq %fs:0x28, %rax
```

The assembly has `#VASTART_SAVE_XMM_REGS %al, (%rsp)` as a comment where
the saving belongs; the machine functions after every pass, through `X86
Assembly Printer`, still hold `VASTART_SAVE_XMM_REGS killed renamable $al,
$rsp, ... $xmm0, ..., $xmm7`, in the loop's tail block `bb.2`, never
expanded. GCC 14.2.0's `first` probes in a loop of its own (`lea
-0x10000(%rsp), %r11; sub $0x1000, %rsp; orq $0x0, (%rsp); cmp %r11, %rsp;
jne`) and then tests `%al` and stores `%xmm0` to `%xmm7`.

**The source**: `expandPseudosWhichAffectControlFlow` iterates
`MF.front().instrs()` alone and returns at the first
`VASTART_SAVE_XMM_REGS`; `emitStackProbeInlineGenericLoop` splices the
entry block from the probe to its end into its `tailMBB`; the realigning
`BuildStackAlignAND` splices the instructions before it into an
`entryMBB` of its own and makes the rest follow a loop. No `cl::opt` of
`X86FrameLowering.cpp`, `X86ExpandPseudo.cpp` or `X86ISelLowering.cpp`
bears on either; the probe's size is the function attribute
`stack-probe-size` (`X86ISelLowering.cpp:64746`), 4,096 by default.
LLVM 23.1.8's `llvm/test/CodeGen/X86` holds no test that combines
`probe-stack` with `va_start`.

**The reader**, `atomos_elf::variadic`, on the oracle's program
(`crates/atomos-elf/tests/variadic.rs`), by Clang 19.1.7 and GCC 14.2.0
at `-O0` and `-O2`, with and without a frame pointer (atomos-build11,
2026-12-31): in each of the eight builds the reader names exposed
exactly the functions whose double the program says did not come
through -- by Clang, `from_past_eight_probes`, `from_64_kib`, `from_1_mib`
and `from_an_aligned_page`, 16 of 32; by GCC, none. The same program by
the line's Clang 23.1.8 with the profile loses the same four in each of
the four builds, and the reader names the same four exposed (of 7
variadic functions at `-O0`, of 9 at `-O2`: two of glibc's fortified
wrappers, `printf` and `fprintf`, kept out of line).

**Objects and functions without a prototype** (atomos-build5,
2026-12-31): the same eight builds by Clang 19.1.7 and GCC 14.2.0, each
compiled once more into an object file (`-c`), are read alike from the
object -- its sections laid out and its `.rela.debug_*` applied -- as
from the program. A function of a 40 KiB frame defined without a
prototype (`int without_a_prototype()`) has no
`DW_TAG_unspecified_parameters` by either compiler (`readelf
--debug-dump=info`: its children are its variable and its call sites)
and is named by the reader as no variadic function.

**The survey**, what the line builds read by the reader -- GMP 6.3.0,
MPFR 4.2.2 and OpenSSL 3.5.10, each by Clang 23.1.8 with the profile,
natively, with its recipe's switches, and the proof of the line's Clang
(atomos-build11, 2026-12-31):

| File | Variadic functions | Probed in a loop | Exposed |
| --- | --- | --- | --- |
| `libgmp.so.10.5.0` | 24 | 0 | 0 |
| `libmpfr.so.6.2.2` | 14 | 0 | 0 |
| `libcrypto.so.3` | 11 | 0 | 0 |
| `libssl.so.3` | 3 | 0 | 0 |
| `engines-3/afalg.so` | 1 | 0 | 0 |
| `ossl-modules/legacy.so` | 1 | 0 | 0 |
| `openssl` | 13 | 0 | 0 |
| `handed` (the proof, as now) | 6 | 0 | 0 |

The other files installed hold no variadic function. Counted apart, from
`llvm-dwarfdump --debug-info`'s text by a script of the measurement's own
(each `DW_TAG_subprogram` with a `DW_AT_low_pc` whose entry, or the entry
its `DW_AT_specification` or `DW_AT_abstract_origin` names, has a
`DW_TAG_unspecified_parameters` child), the same entries, address for
address, in every file -- but one of `libcrypto.so.3`'s, at address 0: a
function the link discarded (`--gc-sections`), which the reader passes by
as in no code. The many more `DW_TAG_unspecified_parameters` a plain count
finds (146 in `libcrypto.so.3`) belong to no entry with an address of
its own: declarations, function types and functions inlined whole. And
by `llvm-objdump`: no function of the three that Clang compiled begins with
the loop's `mov %rsp, %r11` at all; the four that do are OpenSSL's
assembly (`rsaz_1024_gather5_avx2` and three of `sha1_block_data_order`),
no variadic function and none of LLVM's code generation. `handed.c`,
compiled by Clang 23.1.8 with the profile, holds its 12 cases and its
assembly has no probing loop. So none of the three libraries the
fault was first seen beside has an exposed function: MPFR's library
included, only its test `tsprintf`'s `check_vsprintf` was.

**The line's C recipes** (2027-01-01, the review's decision 1): each of
the 55 recipes of the line whose plan holds the check -- every C and C++
recipe but Chromium's GN build, whose plan holds none (roadmap M24.115),
and the toolchain's passes, surveyed below -- built by its plan as printed (`crates/atomos-base-line/tests/fixtures/plans/plans.txt`):
its release, its environment and its commands in their order, the
official Clang 23.1.8 as `clang`, each input's destination where the plan
names `/inputs/<name>`; then each destination held by the recipe runner's
own check (`atomos_recipe_runner::variadic::held`) and read file by file,
every static library's members among them, by the reader as this change
leaves it. What stood in for the line's root: the build VM's Debian 13 --
its C library and headers, and libstdc++ where the root lays libc++; its
zlib and bzip2 for the two inputs cargo builds (zlib-rs, libbz2-rs);
Debian's GCC 14.2 for the three plans that name `gcc` (GMP, MPFR,
libxcrypt); libgpg-error 1.62, gperf 3.1 and glslang 16.0.0 built from
their releases; and for systemd the system's libraries its plan takes
from the root, with the features whose libraries the VM has none of
switched off -- ACL, AppArmor, kmod, the BPF framework and the boot
loader (pyelftools). Every recipe was built and every destination held:

| Recipe | Build VM | ELF files and members | Variadic functions | by LLVM | Probed in a loop | Exposed |
| --- | --- | --- | --- | --- | --- | --- |
| brotli | atomos-build13 | 3 | 0 | 0 | 0 | 0 |
| curl | atomos-build13 | 2 | 31 | 31 | 0 | 0 |
| dav1d | atomos-build13 | 1 | 1 | 1 | 0 | 0 |
| elfutils | atomos-build13 | 578 | 190 | 190 | 0 | 0 |
| expat | atomos-build13 | 1 | 1 | 1 | 0 | 0 |
| ffmpeg | atomos-build13 | 5 | 43 | 43 | 0 | 0 |
| ffmpeg-corpus | atomos-build13 | 7 | 75 | 75 | 0 | 0 |
| ffmpeg-pool | atomos-build13 | 5 | 44 | 44 | 0 | 0 |
| giac | atomos-build2 | 7 | 26 | 26 | 0 | 0 |
| gmp | atomos-build2 | 1 | 17 | 0 | 0 | 0 |
| gsl | atomos-build13 | 4 | 29 | 29 | 0 | 0 |
| jemalloc | atomos-build13 | 1 | 5 | 5 | 0 | 0 |
| kbd | atomos-build13 | 21 | 207 | 207 | 0 | 0 |
| kvazaar | atomos-build13 | 2 | 20 | 20 | 0 | 0 |
| kvazaar-main10 | atomos-build13 | 63 | 38 | 38 | 0 | 0 |
| lame | atomos-build13 | 1 | 3 | 3 | 0 | 0 |
| libcap | atomos-build13 | 1 | 4 | 4 | 0 | 0 |
| libcap-ng | atomos-build13 | 5 | 26 | 26 | 0 | 0 |
| libdrm | atomos-build13 | 2 | 14 | 14 | 0 | 0 |
| libffi | atomos-build13 | 1 | 1 | 1 | 0 | 0 |
| libgcrypt | atomos-build13 | 4 | 33 | 33 | 0 | 0 |
| libglvnd | atomos-build13 | 4 | 7 | 7 | 0 | 0 |
| libogg | atomos-build13 | 1 | 0 | 0 | 0 | 0 |
| libpsl | atomos-build13 | 2 | 2 | 2 | 0 | 0 |
| libseccomp | atomos-build13 | 2 | 5 | 5 | 0 | 0 |
| libselinux | atomos-build13 | 91 | 168 | 168 | 0 | 0 |
| libsepol | atomos-build13 | 51 | 58 | 58 | 0 | 0 |
| libtheora | atomos-build13 | 3 | 0 | 0 | 0 | 0 |
| libtirpc | atomos-build13 | 1 | 20 | 20 | 0 | 0 |
| libva | atomos-build13 | 2 | 8 | 8 | 0 | 0 |
| libvorbis | atomos-build13 | 3 | 0 | 0 | 0 | 0 |
| libvpx | atomos-build13 | 1 | 5 | 5 | 0 | 0 |
| libxcrypt | atomos-build13 | 1 | 0 | 0 | 0 | 0 |
| lz4 | atomos-build13 | 1 | 0 | 0 | 0 | 0 |
| mesa | atomos-build13 | 7 | 694 | 694 | 0 | 0 |
| mesa-clc | atomos-build13 | 2 | 26 | 26 | 0 | 0 |
| mpfi | atomos-build2 | 1 | 5 | 5 | 0 | 0 |
| mpfr | atomos-build2 | 1 | 8 | 0 | 0 | 0 |
| ncurses | atomos-build13 | 12 | 65 | 65 | 0 | 0 |
| openh264 | atomos-build13 | 1 | 3 | 3 | 0 | 0 |
| openssl | atomos-build13 | 981 | 39 | 39 | 0 | 0 |
| opus | atomos-build13 | 1 | 10 | 10 | 0 | 0 |
| pcre2 | atomos-build13 | 2 | 1 | 1 | 0 | 0 |
| spirv-headers | atomos-build13 | 0 | 0 | 0 | 0 | 0 |
| spirv-llvm-translator | atomos-build13 | 42 | 4 | 4 | 0 | 0 |
| spirv-tools | atomos-build13 | 241 | 3 | 3 | 0 | 0 |
| svt-av1 | atomos-build13 | 1 | 4 | 4 | 0 | 0 |
| systemd | atomos-build13 | 112 | 773 | 773 | 0 | 0 |
| util-linux | atomos-build13 | 116 | 1067 | 1067 | 0 | 0 |
| vulkan-headers | atomos-build13 | 0 | 0 | 0 | 0 | 0 |
| vulkan-loader | atomos-build13 | 1 | 4 | 4 | 0 | 0 |
| wayland | atomos-build13 | 5 | 25 | 25 | 0 | 0 |
| wayland-protocols | atomos-build13 | 0 | 0 | 0 | 0 | 0 |
| xz | atomos-build13 | 1 | 0 | 0 | 0 | 0 |
| zstd | atomos-build13 | 1 | 3 | 3 | 0 | 0 |

In all, 2,406 files and members, 3,815 variadic functions, 3,790 of them
compiled by LLVM (GMP's and MPFR's 25 by GCC): none with a prologue that
probes its stack in a loop, so none exposed. No file or member had code
and no debugging information, none two sections of one read name, and no
variadic function LLVM compiled was given by ranges alone.

**The toolchain's passes that hold the check** (2027-01-01, the review of
fix round 1, finding 1): five passes of `toolchain.txt` hold it, each into
the line's root. Four of them lay code -- glibc, built again by the whole
GCC; compiler-rt's builtins and start files; libgcc_s as llvm-libgcc lays
libunwind; libc++ with libc++abi -- and were built by their plans as
printed (`toolchain.txt`) into one destination, on the kernel's headers
its own pass installs there first, in their order (atomos-build13): glibc
2.44 at its recipe's commit, and LLVM's runtimes from the llvm-project
23.1.8 release by the official Clang 23.1.8. glibc was built by Debian's
GCC 14.2, where the line builds it by its own GCC 16.2 (roadmap M24.113
measures that compiler). The destination, held whole by the recipe
runner's check after the last pass, as each pass holds it:

| Root | Build VM | ELF files and members | Variadic functions | by LLVM | Probed in a loop | Exposed |
| --- | --- | --- | --- | --- | --- | --- |
| glibc, compiler-rt's builtins and start files, libgcc_s, libc++ | atomos-build13 | 4,306 | 232 | 23 | 0 | 0 |

Every file and member -- `libc.a`'s 2,225 members, `libm-2.44.a`'s 843 and
`libclang_rt.builtins-x86_64.a`'s 173 among them -- is described by its
debugging information; none has two sections of one read name. The fifth
pass lays the compiler's own resource headers alone and adds no ELF file,
so the destination held after the fourth is the fifth's too.

So no recipe of the line, and no pass of its toolchain, is moved to GCC;
the check holds each build from here on.

## Conclusion

- The fault is LLVM's x86-64 backend, 19.1.7 and 23.1.8 measured, no
  other release: a variadic function that calls `va_start`, whose
  prologue probes its frame in a loop, never saves the vector registers
  its arguments come in. The arguments passed on the
  stack (a ninth double, 0513's `handed.c`) come through.
- Exposed is a variadic function whose static allocation passes eight
  probes, or which keeps a buffer aligned to the probe size, compiled by
  LLVM -- read from what a build made: the function variadic and its
  compile unit's producer by its debugging information, the loop by the
  first instructions at its entry.
- The line keeps `-fstack-clash-protection` for every compiler and keeps
  Clang every recipe's default (D-20261224-0014); the recipe runner
  refuses a build with an exposed function, naming it (REQ-BUILD-795),
  and that recipe is built by GCC with the whole profile. The proof of
  the line's Clang, `handed.c`, holds over every frame Clang probes one
  probe at a time (REQ-BUILD-766).
- No recipe of the line holds an exposed function: each of the 55 whose
  plan holds the check, built by its plan with Clang 23.1.8, passes it,
  3,790 variadic functions by LLVM among them, and so does the root the
  toolchain's five passes that hold it lay (glibc, compiler-rt, libgcc_s,
  libc++, and the resource headers, which add no ELF file); MPFR's fault
  was its test's, which the line does not build. No recipe is moved to
  GCC.
- What the reader cannot tell is refused, never passed by: a file or a
  static library's member with code and no `.debug_info` (one its own
  build strips, or compiled without `-g`), a variadic function LLVM
  compiled whose debugging information gives its code by ranges alone
  (`-fbasic-block-sections`, `-fsplit-machine-functions`), and two
  sections of one name of what it reads. Not judged by the check: the C a
  Go or cargo build compiles, Chromium's GN build, which takes its own
  flags -- their plans hold no such step -- and units without `-g`
  linked beside described ones in one file (roadmap M24.115). No C or
  C++ recipe's change takes the profile's `-g` away or lowers it, and
  none of its release flags names a mode of it: the recipe is refused
  when it is read.
- LLVM mended the fault on its main branch: `907679a`, "Expand
  VASTART_SAVE_XMM_REGS outside the entry block" (pull request 234871),
  merged 2026-11-24, the day issue 178268 -- stack clash protection with
  loop-based probing omits the variadic XMM saves -- was closed. Neither
  it nor `aa5022f` (pull request 239756, 2026-11-06) is in release/23.x's
  history of `X86ExpandPseudo.cpp` (the coordinator, 2027-01-01, from
  LLVM's titles, dates and branches, not the diffs; this lane's fetches of
  the web are refused). No official release the line can take holds the
  mend, and the line patches no LLVM, so the check and the GCC builds it
  sends recipes to stand until the first official LLVM release that
  contains `907679a`, proven by this measurement's breaker -- the
  reproducer and the reader's oracle program, each case right -- at that
  version (roadmap M24.95).
- Not measured here: the line's own GCC 16.2.0 (GCC 14.2.0 measured),
  which the proof compiled by it measures (roadmap M24.113).
