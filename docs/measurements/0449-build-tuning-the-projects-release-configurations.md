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
short lines' instructions -- and its processor time, which the loaded build
VMs did not settle, the rerun on the idle test laptop settled (amended
2026-12-28, below): the library **without** the flag took 1.5 % more
processor time on short matches and 5.4 % more on capturing ones, beyond
A/As within half a per cent, the cause not established: dropping the
hardening measured no saving, and it **stays**; upstream's own attribute on one variable would take its 16
instructions away without a departure (a question for the coordinator,
below). Frame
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

**Not settled on the build VMs; settled on the test laptop (below).** A fixed 16 instructions a
match is 1.3 % of the instructions of a grep over short lines, where the
match is nearly all the work, and less wherever the matching is a part of
it (journalctl's `--grep` reads each entry before it matches it). On
processor time the quietest run resolves the short matches' cost above the
rule's 1 %, the loaded runs do not agree, and the capturing case flips its
sign: a drop of the hardening (a named security departure) waited for an
interleaved run on an idle machine, since the rule takes processor time,
not instructions: the rerun on the test laptop, by the bench's own
statistic (below). The better remedy is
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
scenarios were `atomos build` and `atomos test` and had no kind for a
program's command. That script was a second implementation of the one
statistic, and is deleted (roadmap M15.147, the coordinator's ruling of
2026-12-27): `cargo xtask bench command` judges such an A/B by the bench's
own statistic, as the rerun below was judged, and the open Rust PGO and
allocator rows of M24.55 are measured by it.

## The rerun on the test laptop (amended 2026-12-28)

**Question:** does the common part's `-ftrivial-auto-var-init=zero` cost
PCRE2's library more than the hardening rule's 1 % of processor time, on
a machine idle enough to resolve one per cent?

**The machine:** the test laptop, an HP EliteBook 650 G10, 13th Gen Intel
Core i5-1345U, 12 processors, 31 GiB (33.3 GB), kernel 6.12.122, on the
image r21 (20261228T2118Z, develop fffd258f9a4); stated by hand, as the
bench records no power facts until roadmap M3.262: governor `powersave`
with the energy-performance preference `balance_performance` on all 12
processors, no platform profile, the charger in (mains online, battery
92 %), the lid open. Its desktop was stopped by its unit
(`atomos-desktop.service`) for the runs and started again after, no input
on the seat; run by QA, the laptop's one writer, 2026-12-28 23:44 to
23:51 CET. The others' load stayed at 0.0 threads busy (median; at most
0.15), the load average 0.96 to 1.08 at the runs' starts (`runs.tsv`).

**The builds:** arm a is the line's common part, the profile every recipe
takes (with `-ftrivial-auto-var-init=zero`); arm b is the same without
`-ftrivial-auto-var-init=zero`, nothing else changed in its flags. Both
were built on atomos-build19 as run 2 built them (Clang 19.1.7, x86-64-v3,
JIT off), with no run path and no host library found; both `ctest`
suites pass (3 of 3). One `pcre2grep`, arm a's, runs against either
library, chosen by `env LD_LIBRARY_PATH=...`: only the library ships.
Libraries' SHA-256: a `4feceb6b...`, b `3ad71d37...`
([method.md](0449-build-tuning-the-projects-release-configurations/method.md),
"The rerun on the test laptop").

**The input:** the 152 MB log of `gen.py`, four times over (608,545,416
bytes), so that a run takes half a second and more.

**The command:** `cargo xtask bench command` as the bench is now
(`atomos-xtask` SHA-256 `25575692...`), 50 rounds of each command in turn
after one unmeasured run of each, the least change 1 % (the hardening
rule), each case's A/A first: A and B the same library.

| Case | A/A, processor time | a | b | b/a | 99 % interval | Verdict |
| --- | --- | --- | --- | --- | --- | --- |
| short matches (`-c fail`, 2,001,496 lines counted) | x0.999 [0.995, 1.003] same | 0.624 s | 0.634 s | x1.015 | [1.010, 1.019] | b slower |
| capturing (`-c 'key[0-9]=([0-9]+) status=(ok\|fail) took=[0-9]{3,}ms'`, 7,920,388) | x0.999 [0.997, 1.002] same | 1.437 s | 1.514 s | x1.054 | [1.052, 1.057] | b slower |

Each interval attains 99.02 %; the wall times say the same within a
thousandth. Both A/As are judged "same", so the comparison resolves well
under the rule's 1 % on this machine.

**What it means for the decision that asked for it** (the hardening rule
of M24.55 and basebuildplan section 5.2, row 11: a hardening of the common
part is dropped for a recipe only where it costs more than 1 % of
processor time): b, the library without the zeroing, took 1.5 % more
processor time on short matches and 5.4 % more on capturing ones, each
well beyond its A/A. So the zeroing's cost is measured not above the
rule's 1 % -- no saving is measured that the rule would weigh against the
hardening -- and the hardening stays: the form that won, which the
recipe keeps (`kept`). No pin and no build changes by it. Why the
library without the zeroing is slower although it runs 0.6 to 1.3 % fewer
instructions (above) is not established: the two builds differ in code
layout beyond the zeroing, and run 3's capturing case on build11 leaned
the same way (x1.034, x1.056); the verdict the rule takes is the
processor time's, whatever its cause, and no decision waits on the cause,
so nothing carries it. The A/Bs still owed (Rust's PGO, the allocator,
the hot libraries' profiles) stay with M24.55.

A first run of the same four comparisons (2026-12-28 16:23 to 16:30, image
20261228T1132Z) with a build of the bench from before its review gave the
same verdicts (x1.015 and x1.055 slower, both A/As same); its record wrote
processor times in hundredths and could not be recomputed, and is
replaced by this one.

The runs' rows as the bench wrote them are in
[`laptop/`](0449-build-tuning-the-projects-release-configurations/laptop/),
a directory a case: `verdicts.tsv`, `runs.tsv` (wall and processor time in
microseconds), `host.tsv`, `commands.tsv` and `input.tsv`.

## Raw data

In [`0449-build-tuning-the-projects-release-configurations/`](0449-build-tuning-the-projects-release-configurations/):
every timed run's rows (`run1-build3.tsv`, `run2-build3.tsv`,
`run3-build11.tsv`, `rust-frame-pointers.tsv`, and the test laptop's
rerun in `laptop/`), the instruction counts
(`instructions.txt`), the builds' hashes and the programs' sizes
(`builds.txt`), PCRE2's per function (`pcre2-zeroing-by-function.txt`),
and every script as it ran ([`method.md`](0449-build-tuning-the-projects-release-configurations/method.md)).
