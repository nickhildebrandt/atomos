# 0449 -- Build tuning: the projects' release configurations, expat at -O3, PCRE2's zeroed stack, Rust's frame pointers

**Date:** 2026-12-27
**Question:** Atomos builds each recipe as its project releases it, with
its own common part on top (decision 0300, point 10; roadmap M24.55), and
a recipe departs from that only on a measurement whose rule was fixed
before measuring: a speed departure when the recipe's benchmark or
atomos's everyday scenario falls in processor time by 3 % or more; a
hardening flag of the common part dropped for a recipe only when it costs
more than 1 % of processor time on that recipe's scenario (Q-340). Three
first questions of the study basebuildplan's table (section 5.2): does
expat gain from `-O3` over its release's `-O2` (row 15)? What does the
common part's `-ftrivial-auto-var-init=zero` cost PCRE2 (row 11)? And
what does `-C force-frame-pointers=yes` cost atomos's own Rust (row 30)?
And before them: which flags does each project's release take?
**Answer:** **No departure is taken.** expat's `-O3` gains nothing. The
zeroed stack costs PCRE2 16 instructions a match -- 1.3 % of a grep of
short lines' instructions -- and its processor time is **not settled**:
the quietest run resolves a cost of 2.3 % on short matches, the loaded
runs disagree, so the hardening stays until a run on an idle machine
decides -- the rerun on the test laptop that the brief 05-benchcommand
carries (the coordinator's ruling of 2026-12-27) -- and upstream's own
attribute on one variable would take the cost
away without a departure (a question for the coordinator, below). Frame
pointers cost atomos 0.3 % of its instructions on `atomos validate`, their
processor time unresolved, and the profile is left as it is (a question
for the coordinator, below). On the way: an autotools project's release
flags and OpenSSL's are replaced by any `CFLAGS` the environment gives, so
the line now names them.

## The projects' release configurations

Read at each release on a build VM (sources held to the recipes' SHA-256):

- **Autotools.** Every autotools recipe's generated `configure` sets
  `CFLAGS="-g -O2"` only where `CFLAGS` is unset (Autoconf's `AC_PROG_CC`):
  binutils `configure:5013,5019`, expat `:5294,5300`, GCC `:5036,5042`
  (and its C runtime libraries' `-O2`, `:3004-3013`), glibc `:3653,3659`,
  libgcrypt `:4952,4958,6136,6142`, libseccomp `:4148,4154`, libtirpc
  `:4420,4426`, MPFR `:5518,5524` (MPFR takes GMP's flags first where
  `CFLAGS` is unset, `configure.ac:368-421`; they choose a processor,
  which the line's baseline alone does), util-linux
  `:5101,5107,7497,7503`, xz `:6880,6886`. The line sets `CFLAGS`, so each
  recipe names its `-O2` as its release flag and the plan passes it before
  the common part: their compile lines are what they were under the
  former one `-O2` for every recipe.
- **OpenSSL 3.5.10.** Its `linux-x86_64` target inherits
  `linux-generic32`'s `CFLAGS` `-Wall -O3` for a release
  (`Configurations/10-main.conf:679-685,705-706,888-889`), and its
  `Configure` takes the environment's `CFLAGS` in their place where they
  are given (`Configure:1463-1496`, "Fill %config with values from %user,
  and in case those are undefined or empty, use values from %target"). The
  former line's `CFLAGS` therefore built OpenSSL at `-O2`, which its
  release does not; now it names `-O3`.
- **Meson and CMake.** brotli's `CMakeLists.txt:13-15` makes `Release` its
  own default; PCRE2's names none. The line asks meson for
  `--buildtype=release` (libpsl, systemd) and CMake for
  `CMAKE_BUILD_TYPE=Release` (brotli, PCRE2): `-O3` for both, and CMake's
  `-DNDEBUG`.

## expat: -O3 against its release's -O2

`xmlwf` over a 112 MB document (400,000 entries), Clang 19, the line's
common part, a = `-O2`, b = `-O3`; `make check` passes with `-O3`.

| Run | Machine, load a core | A/A | b/a | 99 % interval |
| --- | --- | --- | --- | --- |
| 1 | build3, 0.37-0.90 | x1.002 [0.991, 1.014] | x1.008 | [0.969, 1.050] |
| 3 | build11, 1.83-3.69 | x1.003 [0.977, 1.023] | x1.025 | [1.002, 1.048] |

Instructions retired (an 11 MB document): 640,086,246 at `-O2`,
639,488,054 at `-O3`, 0.09 % fewer. **-O3 gains nothing**: the rule's 3 %
is out of reach, and run 3 puts `-O3` slower. expat keeps its release.

## PCRE2 10.50: the common part's zeroed stack

`pcre2grep -c` over a 152 MB log of 2,000,000 lines with two patterns -- a
capturing one (`key[0-9]=([0-9]+) status=(ok|fail) took=[0-9]{3,}ms`) and a
literal (`fail`) -- a = the common part, b = the same without
`-ftrivial-auto-var-init=zero`, JIT off as the recipe builds it; both
`ctest` suites pass. "whole" builds program and library each way; "library"
runs a's `pcre2grep` against either library (`LD_LIBRARY_PATH`), since only
the library is shipped.

| Run | Machine, load a core | Case | A/A | b/a | 99 % interval |
| --- | --- | --- | --- | --- | --- |
| 1 | build3, 0.37-0.90 | whole, capturing | x0.998 | x0.961 | [0.940, 0.983] |
| 1 | build3, 0.37-0.90 | whole, literal | x1.001 | x0.977 | [0.966, 0.989] |
| 2 | build3, 1.88-2.46 | library, capturing | x1.004 | x1.047 | [1.001, 1.094] |
| 2 | build3, 1.88-2.46 | library, literal | -- | x0.956 | [0.915, 0.997] |
| 3 | build11, 1.83-3.69 | whole, capturing | x0.995 | x1.034 | [1.014, 1.054] |
| 3 | build11, 1.83-3.69 | whole, literal | x1.001 | x0.975 | [0.955, 0.997] |
| 3 | build11, 1.83-3.69 | library, capturing | x1.005 | x1.056 | [1.009, 1.099] |
| 3 | build11, 1.83-3.69 | library, literal | -- | x1.005 | [0.968, 1.044] |

The capturing case's intervals exclude each other from run to run --
faster without the flag in run 1, slower in runs 2 and 3 -- so what they
resolve there is the machines, not the flag (the builds are bit for bit
the same from run to run: expat's two libraries hash alike on build3,
build11 and build19, `builds.txt`). The literal case leans one way: three
of its four comparisons estimate the flag's cost above 1 % (2.3, 4.6 and
2.6 %), the fourth none, and only the quietest run's interval lies above
1 %: 2.3 % [1.1, 3.5]. The
instructions retired settle what the flag does (200,000 lines; the same run
twice gives the same count to the instruction):

| Case | With the zeroing | Without | Difference |
| --- | --- | --- | --- |
| library, capturing | 588,379,674 | 584,963,137 | 0.58 % |
| library, literal | 249,163,679 | 245,897,615 | 1.33 % |
| whole, capturing | 588,378,060 | 584,762,455 | 0.62 % |

Per function (`pcre2-zeroing-by-function.txt`), the literal case's
3,266,064 instructions are `pcre2_match` itself (3,200,001, of them 200,000
in glibc's fortified `memset` header), `match` (50,055) and `memset`
(16,258): **16 instructions a call of `pcre2_match`**, the zeroing of its
match block, a local of every call (`src/pcre2_match.c:7853`, the
`match_block` of `src/pcre2_intmodedep.h:1083-1127`). PCRE2 10.50 keeps its
backtracking frames on the heap (`src/pcre2_internal.h:232-240`,
`src/pcre2_match.c:8331-8338`), so the frame vector the study feared on
the stack is not there; and its own `PCRE2_KEEP_UNINITIALIZED`
(`src/pcre2_internal.h:111-113`), meant for exactly this, is applied to no
variable of the release.

**Not settled; the hardening stays meanwhile.** A fixed 16 instructions a
match is 1.3 % of the instructions of a grep over short lines, where the
match is nearly all the work, and less wherever the matching is a part of
it (journalctl's `--grep` reads each entry before it matches it). On
processor time the quietest run resolves the short matches' cost above the
rule's 1 %, the loaded runs do not agree, and the capturing case flips its
sign: a drop of the hardening (a named security departure) waits for an
interleaved run on an idle machine, since the rule takes processor time,
not instructions: the rerun on the test laptop, by the bench's own
statistic, which the brief 05-benchcommand carries. The better remedy is
upstream's: its attribute on the match block would take the 16
instructions away with no departure at all -- a request to the project,
not a patch of ours.

## atomos's Rust: -C force-frame-pointers=yes

`atomos validate <example> --plan` for each of the five examples, the
release profile (fat LTO, one codegen unit), a = as it is, b = with
`-C force-frame-pointers=yes` beside the baseline; Rust's standard library
is the toolchain's, built without frame pointers, in both. build20, load
2.52-2.66 a core.

| Case | A/A | b/a | 99 % interval |
| --- | --- | --- | --- |
| the five examples, processor time | x1.006 [0.974, 1.040] | x1.018 | [0.987, 1.055] |

Instructions retired (`examples/office`): 182,954,317 without, 183,530,397
with frame pointers, 0.31 % more. The program is 20,068,112 bytes without
and 19,724,496 bytes with them, 1.7 % smaller (`builds.txt`). **The cost
is at most a third of a percent of instructions, and no processor time the
machines resolve**;
what frame pointers buy is a profiler's stacks without DWARF unwinding
(`perf record --call-graph fp`), which this measurement does not value.
The release profile is left as it is: no rule fixed before measuring covers
a departure for observability, so the choice is the coordinator's.

## The machines, and what they can resolve

The build VMs (AMD EPYC 9V45, Zen 5, 64 vCPUs) are shared: loads of 0.37
to 3.69 a core during these runs (the `load1` column over 64), spreads of
8 to 60 % within an arm. The
A/A comparisons stay within 1 % and their intervals within about 3 %, but
an A/B of two builds that differ in code layout moves by up to 5 % either
way from machine to machine, as run 1 and run 3 show for the same bytes.
A speed or hardening question of one to three percent is therefore
answered here by instructions retired, which the load does not move, beside
the processor time, which the rule judges; a departure taken on processor
time needs an idle machine or the test laptop. Performance counters are
not exposed in these VMs (`perf stat -e instructions:u` says "not
supported"), hence valgrind. The compiler and the C library's headers are
the build VMs' (Debian's Clang 19.1.7 and glibc headers: the fortified
`memset` above is Debian's `string_fortified.h`), standing in for the
line's toolchain; the statistic is a script's (`method.md`), the same
definitions as the bench's (`atomos-ci`'s `bench::statistics`), whose
scenarios are `atomos build` and `atomos test` and have no kind for a
program's command. That script is a second implementation of the one
statistic, and goes: the brief 05-benchcommand (queued by the
coordinator, 2026-12-27) gives the bench a scenario that times a
program's command, so `cargo xtask bench` judges such an A/B with
`bench::statistics` itself. It carries PCRE2's rerun on the test laptop
and the open Rust PGO and allocator rows; no measurement after this one
uses the script.

## Raw data

In [`0449-build-tuning-the-projects-release-configurations/`](0449-build-tuning-the-projects-release-configurations/):
every timed run's rows (`run1-build3.tsv`, `run2-build3.tsv`,
`run3-build11.tsv`, `rust-frame-pointers.tsv`), the instruction counts
(`instructions.txt`), the builds' hashes and the programs' sizes
(`builds.txt`), PCRE2's per function (`pcre2-zeroing-by-function.txt`),
and every script as it ran ([`method.md`](0449-build-tuning-the-projects-release-configurations/method.md)).
