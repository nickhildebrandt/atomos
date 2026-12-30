# 0528 — glibc's heap step under the recipes' builds

**Date:** 2026-12-29
**Question:** The study compilerhost (2026-12-27, a study report, not in
the repository) found that one setting of the GNU C Library's allocator,
`GLIBC_TUNABLES=glibc.malloc.top_pad=67108864`, saves 5 to 11 % of the
processor time of Clang's builds of Linux, systemd and OpenSSL, the
compiler unchanged. Before the recipes' plans give it to their builds'
programs: does it hold for the line's own loads -- the kernel with
the line's configuration, LLVM's runtime libraries, glibc built by GCC, a
small recipe, a Rust build --, do the outputs stay the same bytes, and
what does it cost in memory with many jobs at once?
**Answer:** **Yes for Linux and for glibc, where the build's processes
take transparent huge pages, as the build machines and Debian's kernel do
by default; the outputs are the same bytes in every build compared.**
Linux with the line's configuration takes **9.1 % less processor time**
(the median of four pairs, -6.8 to -9.8 %), its time in the kernel 43.6 %
less and its page faults 70 % fewer; glibc built by GCC 3.5 % less (-1.4
to -4.0 %). LLVM's runtime libraries spend 6.2 % less time in the kernel
in every one of nine pairs (-5.3 to -14.1 %), but their whole processor
time moved by -20.5 to +5.8 % with the machines' load, and the gain of
the whole is not resolved; nor is the small recipes'. For Rust no gain is
shown, and its page faults rose by a median of 31 % and its time in the
kernel by 12 %, a few seconds of a build of five minutes, also not
resolved against the load: no cargo build is given the setting. Inside
the sandbox where a recipe's plan is carried out (`Sandbox::realise`), at
the line's 8 jobs, the gain holds: Linux **7.8 % less processor time**
(two pairs, -7.5 and -8.1 %), its time in the kernel 37.0 % less, zstd
3.7 and 4.9 % less on two machines, every output the same bytes; it is
smaller where the machine has fewer huge pages to give. With huge pages
refused to the build's processes the runtimes' gain is gone (page faults
1.2 % fewer): a heap grown by 64 MiB beyond each request is one the
kernel can fault in by huge pages, and one grown by 128 KiB beyond it is
not. Setting the pad also holds glibc's
`mmap` threshold at 128 KiB, which nobody had named; raising that
threshold to 32 MiB beside it gained nothing more (Linux: -9.4 % either
way) and held more memory, so the pad alone is set. What the processes
held at once at -j64 rose by up to 18 % for Linux (at most 4.4 GiB
against 4.0) and 27 % for the runtimes, in one pair of four Linux's
fell; far below the 239 GiB a run may take on a build machine.
---

## The setting, read in glibc's code

`glibc.malloc.top_pad` is the pad glibc's `malloc` asks the kernel for
beyond a request each time a heap grows (`sysmalloc`: `nb + mp_.top_pad +
MINSIZE` for the main heap, `new_heap(..., mp_.top_pad)` for a thread's),
and the pad it keeps when it trims (`systrim (mp_.top_pad, av)`,
`heap_trim (heap, mp_.top_pad)`); 128 KiB by default (the GNU C Library
manual, "Memory Allocation Tunables"). Read in `malloc/malloc.c` and
`malloc/arena.c` of glibc 2.44 at the line's pin (21db70be) and of 2.41,
the C library of the build environment (Debian 13), the same in both:

```c
do_set_top_pad (size_t value)
{
  LIBC_PROBE (memory_mallopt_top_pad, 3, value, mp_.top_pad,
	      mp_.no_dyn_threshold);
  mp_.top_pad = value;
  mp_.no_dyn_threshold = 1;
  return 1;
}
```

So setting the pad has a second effect, which neither the manual's entry
for the tunable nor the study names: it turns off glibc's **dynamic
`mmap` threshold** (`no_dyn_threshold`, read where `free` gives back a
mapped block), so that the threshold stays at its start, 128 KiB, for
the life of the process, instead of rising to the size of the largest
mapped block freed, up to 32 MiB (`DEFAULT_MMAP_THRESHOLD_MAX`), and the
threshold for trimming with it (twice the other, else 128 KiB). A block
of 128 KiB or more is then always mapped on its own and unmapped when
freed.

**What it can change in an output.** Both decide where a block lies --
in the heap or in a mapping of its own -- and how often the kernel is
asked. A program sees that in the addresses it is given, which the
kernel's address-space randomisation moves from run to run anyway
(`kernel/randomize_va_space`, which the sandbox reads and cannot fix,
[the sandbox](../build/sandbox.md)): a build whose output followed its
addresses would not be repeatable with or without the setting. But a
program that writes out memory it never initialised -- the padding of a
structure it allocated and writes whole -- writes what the block held: a
mapping of its own is zeroed by the kernel, a block reused from the heap
holds what was there before, and the held threshold decides which of the
two a block of 128 KiB to 32 MiB is. So the two arms can make different
bytes, each of them repeatably. A program also sees the variable itself
in its environment, and in glibc's reports of its heap (`mallinfo2`,
`malloc_info`), which a build would have to write into an output. The
setting is therefore a variable of the plan, keyed in the key's `plan`
part: an output it changed is kept under another key. The measurements
below found no such output: every output of every build was compared,
byte for byte.

**The official Rust compiler brings its own allocator.** Its `rustc`
executable defines `malloc` and `free` itself (`nm -D --defined-only`:
`T malloc`, `T free`; 48 strings naming jemalloc), and LLVM inside
`librustc_driver` resolves `malloc` to it: the setting reaches no
allocation of the compiler. It reaches `cargo` and the linker
(`rust-lld` defines no `malloc`), build scripts and procedural macros'
hosts.

## Input

- **The kernel:** Linux 7.3.10 (`linux-7.3.10.tar.xz`, SHA-256
  `42d0e97a...961030a1`, the recipe's), configured as the line's plan
  writes it: Debian's configuration of 6.12.122 and the line's 200 lines
  after it (`crates/atomos-base-line/tests/fixtures/plans/plans.txt`),
  a throw-away certificate as `certs/atomos-release-modules.pem`, then
  `make ARCH=x86_64 LLVM=1 olddefconfig` and `make ARCH=x86_64 LLVM=1`.
  Compared: `vmlinux`, `System.map`, `arch/x86/boot/bzImage`, `.config`
  and every module, 3,950 files.
- **LLVM's runtime libraries:** `llvm-project-23.1.8.src.tar.xz`
  (`3c29e3e3...33916433`, the recipe's), `runtimes/` configured by CMake as
  the recipe's three passes ask, in one build: compiler-rt's builtins and
  start files, libunwind, libc++ and libc++abi, with the passes' switches
  and the line's flags, against the build machine's own C library rather
  than the line's sysroot (which the toolchain's passes make first), then
  `cmake --build` and `cmake --install`. Compared: every installed file,
  1,703.
- **glibc built by GCC:** glibc 2.44 at the line's commit (the snapshot
  `repo.or.cz/glibc.git/snapshot/21db70be...tar.gz`, its bytes
  `8937eef2...b5aca`), configured with the recipe's switches by Debian's
  GCC 14.2, `make`, `make install DESTDIR=`. Compared: every installed
  file, 1,453.
- **A small recipe:** zstd 1.6.0 (`2ba599ae...d5f9b8`), its plan's two make
  lines; and expat 2.11.0 (`61e7614b...cf5542fa`), its plan's configure,
  make and install, for the many short processes of an autotools build.
  Compared: 5 and 12 installed files.
- **Rust:** `cargo build --release --locked --offline -p atomos-engine` of
  this repository's tree (on develop 921fb0daf43), by the official Rust
  1.101.0. Compared: every `.rlib`, `.rmeta` and `.so` of the release
  directory, 354.

Every program ran with exactly the variables the recipe runner and the
hermetic sandbox give a build (`atomos_recipe_runner::variables`,
`atomos_engine::sandbox::hermetic::ENVIRONMENT`) and the load's plan
variables (`SOURCE_DATE_EPOCH`, `CC`, `CFLAGS` and the rest, as the plan
fixture prints them), the official LLVM 23.1.8
(`LLVM-23.1.8-Linux-X64.tar.zst`, `d14d3b1a...a4c0b`, the toolchain's) in
place of `/opt/llvm`, and `MAKEFLAGS=-j64`: the many jobs of a whole build
machine, where one recipe of the line is given 8 today (the line's static
grant, `atomos_engine::line::GRANT`). The arms differ in
`GLIBC_TUNABLES` alone: none (`off`); `glibc.malloc.top_pad=67108864`
(`pad`); that and `glibc.malloc.mmap_threshold=33554432` (`padmm`, the
third run); and `off` and `pad` with transparent huge pages refused for
the build's processes (`prctl(PR_SET_THP_DISABLE)`, `-nothp`), as on a
host whose setting is `never`.

**In the sandbox (the fourth run).** The line's run
(`atomos_engine::line::run`) is called by no program yet, but what it
carries a plan out by is: `Sandbox::realise` takes any tree as the build
environment, and `atomos_engine::environment::laid` lays one from
Debian's packages (the block's review, finding 1). So the fourth run
carried zstd's plan and the kernel's out by `realise`, each whole as
`atomos_recipe::plan::plan` makes it -- zstd's debug information
separated, the kernel's modules installed and `depmod` run -- on an
environment so laid: the packages of the line's environment list
(`crates/atomos-base-line/data/toolchain.yaml`), beside them what the
kernel's build needs that the list does not name (`bc`, `flex`,
`libelf-dev`, `libssl-dev`, `cpio`, `kmod`, `dwarves`, `zstd`, `rsync`),
and Debian's `binutils` as the linker, which the line takes from the
toolchain's own pass: 131 packages. The official LLVM was laid at
`/opt/llvm` as the line lays it, the line's 8 jobs given (`GRANT`), and
`GLIBC_TUNABLES` taken out of the plan for `off`. `depmod` is in
Debian's `/usr/sbin`, off the runner's `PATH`, so the run laid a link to
it in `/usr/bin`. The two arms of a round ran at once, each in a sandbox
of its own, so that the machine's load fell on both alike.

A plan's sandbox (`Shape::Realise`) is not the hermetic sandbox of a
module's recipe (`Shape::Recipe`, `Sandbox::build`). Its programs are
confined by a filter that answers nothing and by AppArmor. They are not
shown one processor or a machine of 32 GiB: `hermetic::the_machine_laid`
and the answering filter run for `Shape::Recipe` alone
(`crates/atomos-engine/src/sandbox/mod.rs`, `run_the_programs`). Its
places are directories of the build machine's disk bound in
(`sandbox/realise.rs`, `mount`), not a file system in memory. Nothing in
it refuses transparent huge pages. Whether a fault takes one is the
machine's, and the two machines of this run differed in exactly that
(below).

## Hardware

Azure build VMs of 64 virtual processors of an AMD EPYC 9V45, 251 GiB,
Linux 6.12.122+deb13-cloud-amd64, transparent huge pages `always`
(defrag `madvise`), shared with other lanes' work: the first run on
atomos-build18, the second on atomos-build12, the third on atomos-build2,
the fourth, in the sandbox, on atomos-build17 (zstd) and atomos-build14.
**The machines were not quiet**: the share of the processors others used
during a run (from `/proc/stat` less the run's own time) was 0.05 to 0.97,
recorded per run. It moves the user time of a run by up to a third. The
system time and the page faults of the C and C++ builds move far less;
those of the Rust build do not (its page faults alone 1.74 to 3.33
million without the setting) -- likely because its compiler's own
allocator gives memory back by elapsed time (jemalloc's decay), which the
machine's load stretches; not measured.

## Method

Each run lays its tree afresh (outside the measured part), then runs the
plan's commands inside a systemd scope of its own
(`systemd-run --user --scope --slice-inherit`), which `measure.py one`
reads: the processor time is the user and system time of every
waited-for descendant (`getrusage(RUSAGE_CHILDREN)`), the largest single
process is `ru_maxrss`, and the memory is the scope's control group:
`memory.peak` (page cache of the build's files included) and, sampled
every 0.2 s, the largest `anon` of `memory.stat`, what the processes
themselves held. Every round runs every arm of a load once, the order
reversed every second round; each arm is compared with `off` of the same
round. The outputs of every run are hashed (SHA-256) and compared with
`off` of the round, and `off` with `off` of the first round. The harness
is [`method.md`](0528-glibc-s-heap-step-under-the-recipes-builds/method.md);
every run's row is
[`runs.tsv`](0528-glibc-s-heap-step-under-the-recipes-builds/runs.tsv).
The fourth run, in the sandbox, reads the processor time and minor
faults of the sandbox's processes from its own `/proc/self/stat` (the
waited-for descendants' times, `cutime`, `cstime` and `cminflt`) around
each `realise`, and hashes every entry of what `realise` hands back;
its rows are
[`sandbox.tsv`](0528-glibc-s-heap-step-under-the-recipes-builds/sandbox.tsv).

## Results

Each line is the arm against `off` of the same round: the median of
the rounds' differences, and each round's in brackets. Processor time is
user and system together; "kernel" is the system time; faults are minor
page faults. Every row of every run, with its machine and the share
others used, is in `runs.tsv`.

**Linux 7.3.10, the line's configuration** (first run 3 rounds, third run
1): `off` 14,826 to 16,597 s of the processor (user 12,521 to 14,352,
kernel 2,110 to 2,593), 362 to 570 s of wall time.

| arm against `off` | processor | user | kernel | faults | wall |
| --- | ---: | ---: | ---: | ---: | ---: |
| `pad` (4 pairs) | **-9.1 %** [-6.8, -9.8, -8.9, -9.4] | -3.1 % | **-43.6 %** [-43.5, -45.2, -43.7, -43.1] | -70.1 % | -11.9 % |
| `padmm` (1 pair) | -9.4 % | -4.1 % | -43.3 % | -74.8 % | -15.6 % |

**glibc 2.44 by GCC 14.2** (first run, 3 rounds): `off` 762 to 879 s.
`pad`: **-3.5 %** [-1.4, -4.0, -3.5], user -1.6 %, kernel -9.6 % [-0.9,
-9.6, -13.2], faults -24.8 %, wall -7.6 %.

**LLVM 23.1.8's runtime libraries** (first run 3 rounds, second 5, third
1): `off` 110.7 to 156.3 s. The first run's three rounds failed at the
install, after the build, for want of `DESTDIR` in the harness (status 1
in `runs.tsv`, mended for the later runs): their build times stand among
the pairs, and their outputs were not compared. The kernel's time fell in
every pair; the whole processor time did not, and is not resolved.

| arm against | processor | user | kernel | faults |
| --- | ---: | ---: | ---: | ---: |
| `pad` against `off` (9 pairs) | -3.8 % [-4.2, 2.0, -8.5, 5.7, 5.8, 2.9, -20.5, -3.8, -6.0] | -1.7 % | **-6.2 %** [-6.9, -6.1, -10.6, -5.3, -6.2, -5.7, -14.1, -5.3, -12.6] | -19.3 % |
| `off-nothp` against `off` (8) | +1.8 % | +0.6 % | +0.6 % | +0.2 % |
| `pad-nothp` against `off-nothp` (8) | -1.0 % | -0.1 % | -2.6 % | -1.2 % |
| `padmm` against `off` (1) | +3.6 % | +5.3 % | +0.9 % | -10.8 % |

**zstd 1.6.0** (21 pairs): `off` 11.9 to 19.6 s; `pad` -1.5 %, user
+0.4 %, kernel -21.2 %, faults -45 %; the rounds' processor time spreads
from -36.5 to +36.4 %. **expat 2.11.0** (20 pairs): `off` 5.6 to 12.9 s;
`pad` -1.6 %, kernel -4.6 %, faults -10 %; the rounds spread from -39.3
to +34.1 %.

**Rust, `cargo build --release -p atomos-engine`** (9 pairs): `off` 270 to
398 s, of it 10.3 to 25.0 s in the kernel; `pad` +6.6 % [-5.3, -0.1,
+38.7, +6.6, -4.1, +10.6, +17.1, +51.1, -11.1], the kernel's time +11.9 %
and the page faults +31.0 % (up in six pairs of nine). The rounds move
with the machine's load (others' share 0.17 to 0.89 in these runs) more
than with the arm: `rustc`'s own allocations do not go through glibc's
`malloc` (above), and what does -- cargo, the linker, the build scripts --
spends a few percent of the build. No gain is shown, and none is
claimed; whether the setting costs a cargo build the few seconds of
kernel time its medians say -- a possible cause, not measured, is the
linker's blocks of 128 KiB and more, which the held `mmap` threshold maps
and unmaps each time -- is not resolved by these runs.

**In the sandbox** (the fourth run: `realise` at 8 jobs, the two arms of
a round at once; every row in
[`sandbox.tsv`](0528-glibc-s-heap-step-under-the-recipes-builds/sandbox.tsv)):

| load | machine | pairs | processor | user | kernel | faults | wall |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Linux 7.3.10 | atomos-build14 | 2 | **-7.8 %** [-7.5, -8.1] | -2.8 % | **-37.0 %** [-36.7, -37.4] | -63.1 % | -6.2 % |
| zstd 1.6.0 | atomos-build17 | 5 | -4.9 % [-7.4, -6.4, -3.1, -1.2, -4.9] | -4.3 % | -28.2 % | -50.2 % | +0.1 % |
| zstd 1.6.0 | atomos-build14 | 5 | -3.7 % [-3.7, -0.5, -1.0, -3.7, -4.5] | -1.7 % | -20.6 % | -21.7 % | +0.2 % |

`off`: Linux 14,403 and 14,803 s of the processor (2,087 and 2,143 in
the kernel), 2,283 and 2,435 s of wall time; zstd 11.3 to 16.2 s on
atomos-build17 and 19.9 to 21.3 s on atomos-build14, which was the
busier. The gain holds inside the sandbox, at the line's grant: Linux's
near the first runs' at -j64 (-9.1 %, the kernel's time -43.6 %), and a
little below it. What the review feared -- huge pages falling back to
small ones -- is the machine's, and moves the gain with it: of the
machine's faults that asked for a huge page (`/proc/vmstat`,
`thp_fault_alloc` and `thp_fault_fallback`, the pair's together), 0.35
to 0.40 as many fell back as were taken during Linux's builds; for zstd
0.08 to 0.84 on atomos-build17, where its faults fell by half, and 1.5 to
2.6 times as many on atomos-build14, where they fell by a fifth.

**Memory at `-j64`** (the largest `anon` sampled, what the processes held;
`memory.peak`, the build's files' page cache in it; the largest single
process):

| load | `off` held | `pad` held | `memory.peak` | largest process |
| --- | --- | --- | --- | --- |
| Linux | 3,800 to 4,124 MiB | 3,958 to 4,497 MiB (-4.0 to +18.3 %) | 17.0 to 18.2 GiB, `pad` +1.9 to +14.5 % | 1,802 MiB, `pad` +0.2 to +3.9 % |
| glibc by GCC | 968 to 1,130 MiB | 1,068 to 1,225 MiB (-3.3 to +18.4 %) | 1.5 to 1.8 GiB | 179 MiB, `pad` +7.4 to +11.8 % |
| LLVM's runtimes | 1,585 to 1,875 MiB | 1,615 to 2,131 MiB (-5.9 to +26.7 %) | 1.9 to 2.1 GiB | 365 MiB, `pad` -1.7 to -3.6 % |

A heap keeps up to 64 MiB of what it touched when it shrinks, where the
default keeps 128 KiB -- or, with the dynamic threshold, up to twice the
largest mapped block freed --; a program with threads has a heap per
arena, up to eight arenas a processor, so the bound is per heap, not per
process. What was measured is the bound that counts: the kernel's build,
the largest here, held 214 to 697 MiB more in three pairs of four and
166 MiB less in the fourth. A run on a build machine may take 239 GiB
(its slice's `memory.max`).

**The outputs.** Every arm's outputs against `off` of the same round, and
`off` against `off` of the run's first round: **0 files differ** in every
comparison -- the kernel's 3,950 (four rounds, `pad` and `padmm`), glibc's
1,453 (three), the runtimes' 1,703 (six, every arm, huge pages refused or
not), zstd's 5 and expat's 12 (every round), Rust's 354 (the second run's
five rounds). The builds are repeatable in this harness without the
setting, so the comparison could have found a difference. In the sandbox
(the fourth run, atomos-build14), every build's outputs against the
first `off`'s: **0 differ** -- the kernel's 4,819 entries of the
destination (its image, every module, the modules' indexes) and its
effective switches, two rounds, both arms; zstd's 11 entries, its 3 of
debug information and its effective switches, five rounds, both arms.

## Conclusion

- Every recipe's plan but a cargo build's gives its programs
  `GLIBC_TUNABLES=glibc.malloc.top_pad=67108864`
  (`atomos_recipe::plan::HEAP_STEP`): set once, where a plan's variables
  are made, by the plan's kind and never by a recipe, by the C library's
  own facility. It is a variable of the plan and keyed with it, since it
  could make other bytes (above), though no build here did.
- It holds where the line carries a plan out: in `realise`'s sandbox at
  the line's 8 jobs, Linux -7.8 % of the processor and zstd -3.7 to
  -4.9 %, every output the same bytes. How much it gains follows how
  many huge pages the machine can give.
- The pad alone, as the study found: the `mmap` threshold raised beside
  it gained nothing on the kernel and held more memory.
- **The gain rides on transparent huge pages.** The build machines and
  Debian's kernel take them `always`; on a host that took them only where
  asked (`madvise`), glibc would have to ask for them
  (`glibc.malloc.hugetlb=1`, which the study found to change nothing
  where they are `always`). No build host of atomos is such a host today,
  and none was measured: the VMs give no root to change the setting.
- No cargo build is given it (the coordinator's ruling of 2026-12-29 on
  the block's review): Rust's compiler is untouched by construction, and
  the Rust load showed no gain -- processor time +6.6 %, kernel time
  +11.9 %, page faults +31 %, under load that moves all three, not
  resolved. A quiet A/B of the cargo arm, judged by instructions and
  kernel time, is a follow-up of roadmap M24.96, not a condition of it.
- Not measured: the GCC passes of the toolchain apart from glibc's
  (GCC's own build), and meson builds; in the sandbox, the loads but the
  kernel and zstd.
