# 0119 — The Calculator on its adopted multiprecision crate

**Date:** 2026-12-20
**Question:** When `rug` and `gmp-mpfr-sys` give way to atomos's own
`atomos-multiprecision` (decision 0131), does the Calculator still count
the same, to the bit, and what does the change do to its build time, its
binary and its speed?
**Answer:** **The same numbers, to the bit, in all 21,481 expressions
asked; the model builds in two thirds of the time; the program's binary is
2.4 KB smaller; an evaluation takes 3 % longer; and the memory MPFR's
per-thread caches leaked under `rug` is freed.** The engine's numbers are
MPFR's and MPC's as before: 18,021 values and 3,460 errors, each the same
exact value, sign of zero, precision and error. A clean release build of
the model alone takes 4.1 s instead of 6.5 s; the program's build, whose
longest path is GTK's, is as long as before. The 21,481 evaluations take
0.389 s instead of 0.378 s (median of 15, interleaved): 0.9 % more
instructions, and allocations a lazily evaluated `rug` value did not make.

---

## Input and hardware

The Azure build VM `atomos-build5` (64 virtual cores of an AMD EPYC 9V45,
251 GiB, Debian 13, Linux 6.12, Rust 1.100.1), with libgmp 6.3.0, libmpfr
4.2.2 and libmpc 1.3.1 from Debian's archive. Before: `develop` at
`7a9593374`, the Calculator on `rug` 1.28.1 and `gmp-mpfr-sys` 1.6.8.
After: the same tree with the change of decision 0131. Both built with 16
jobs from a clean target, by the same scripts. Other builds ran on the host
during the after runs (load 4 to 9, against 0.4 for the first before run),
so the timings that compare are the interleaved ones: each round built or
ran before and after back to back.

## The numbers, bit for bit

A test of the model's evaluated 21,481 expressions
with `Limits::interactive()`, the program's limits, and wrote each result
as its exact value: both parts of the complex number, its precision, its
exact rational where it has one and whether it is finite -- or the kind of
its error. The expressions:

- the expressions of the equation tests and GNOME Calculator's own test
  rows (`test-equation`, `gcalc`) and of the language's tests;
- every function of one argument over 20 arguments -- zero, both signs,
  halves, π's multiples, large and tiny ones -- in radians, degrees and
  gradians, at 2, 7, 53, 1,000 and 2,000 bits;
- the binary operations, the combinatorial and number-theoretic functions,
  unit conversions, and bitwise operations in bases 2, 8 and 16;
- 1,500 random expressions.

`rug` writes a float's text otherwise than `Float::to_hexadecimal`, so each
text was read back to the exact fraction it stands for before the two
outputs were compared, with the sign of a zero kept.

| | Rows | Values | Errors | Differences |
|---|---:|---:|---:|---:|
| Before and after | 21,481 | 18,021 | 3,460 | **0** |

The 804 rows of the equation test and every other test of the model pass
unchanged, as they did before.

The set and the harness are in the tree, for QA to run again:
`tests/fixtures/multiprecision/make-fixtures.py` makes the 21,481
expressions from one seed and keeps one in twelve (1,790) in
`expressions.tsv`; `tests/golden/multiprecision/results.tsv` holds their
results as `rug` 1.28.1 wrote them at commit 7a9593374; and
`tests/multiprecision.rs` evaluates each with the adopted crate and reads
every golden part back at its precision, so that a part differing in one
bit or in the sign of a zero fails the test. It runs in every tier, in
about a second.

## Build time and size

| | Before | After |
|---|---:|---:|
| Clean release build of the model alone, 3 interleaved rounds | 6.87, 6.50, 6.38 s | 4.18, 4.12, 4.08 s |
| Clean release build of `atomos-calculator` | 41.74 s (load 0.4) | 42.59 s (load 4.3 to 6.6) |
| The units the numbers take in that build | `rug` 3.15 s, `az` 0.56 s, `gmp-mpfr-sys` 0.39 s with its build script, compiled and run, `rug`'s build script 0.07 s | `atomos-multiprecision` 0.17 s |
| `atomos-calculator`, stripped | 1,994,688 bytes | 1,992,288 bytes |
| Its `.text` | 1,933,647 bytes | 1,932,910 bytes |
| Its `DT_NEEDED` | libmpc.so.3, libmpfr.so.6, libgmp.so.10, then GTK's | libgmp.so.10, libmpfr.so.6, libmpc.so.3, then GTK's |

The program's longest path runs through GTK's crates and its own, so the
four seconds the numbers' crates took run beside it: the program's clean
build is as long as before within the noise of a loaded host, and the
model's, which tests and the fuzz targets build, is 36 % shorter. No C
compiler runs in either build now.

## Speed

The 21,481 evaluations, the release binary of the test above, run 15
times each, before and after alternating:

| | Median | Fastest | Slowest |
|---|---:|---:|---:|
| Before | 0.3783 s | 0.3714 s | 0.3829 s |
| After | 0.3890 s | 0.3829 s | 0.3946 s |

Callgrind counted the instructions of one run of each:

| | All | GMP | MPFR | MPC | the C library | the program |
|---|---:|---:|---:|---:|---:|---:|
| Before | 5,514.8 M | 3,995.5 M | 405.7 M | 7.4 M | 424.8 M | 612.6 M |
| After | 5,564.1 M | 4,015.5 M | 400.4 M | 3.9 M | 455.0 M | 621.8 M |

The first version of the crate took 4.0 % more instructions; callgrind
showed where, and two changes took it to 0.9 %: a library's text was read
through `String::from_utf8_lossy`, which checks byte by byte (now
`String::from_utf8`, whose ASCII path is quick), and a real number became a
complex one through four allocations of MPFR's (now the real part is moved
in and only the zero is made, `Complex::from_real`). What is left is
allocation: an operation makes its result as a new value, where `rug`'s
lazy values and in-place operations reused one, so GMP allocates 985,389
times instead of 945,446. The libraries' own work is the same: the
calls into them are the same functions with the same operands, which is
why the numbers are the same.

## Memory

Valgrind's memcheck ran every test binary of `atomos-multiprecision` and
the 21,481 evaluations of each side. Before, `rug`'s Calculator lost
94,432 bytes in the evaluations (7,904 definitely, 86,528 indirectly, 12
records): MPFR's caches of each thread -- π, the Bernoulli numbers of the
gamma function -- which a thread leaves behind when it ends without
`mpfr_free_cache`, and which nothing called. The first version of the
adopted crate lost them too, up to 12,656 bytes in a test binary. Since a
thread's first float marks it and the mark frees its caches as it ends
(MP-8), every test binary runs with no error and nothing lost, and the
evaluations with nothing definitely or indirectly lost; the 29,236 bytes
still reachable and the 64 possibly lost at exit are the test harness's
and the C library's, the same before and after.

## Method

In a scratch directory on `atomos-build5`, removed afterwards: a copy of
each tree; a script for the clean program build, its unit timings
(`cargo build --timings`), size and `DT_NEEDED`; one for the model's
interleaved clean builds; the evaluations as a test of the model's added
to each copy alone, built in release and run five times, then 15 times
interleaved; Callgrind and memcheck of Valgrind 3.24 for the instructions
and the memory. The comparison of the two outputs read every hexadecimal
text to an exact `Fraction` in Python, both `rug`'s form and
`Float::to_hexadecimal`'s.
