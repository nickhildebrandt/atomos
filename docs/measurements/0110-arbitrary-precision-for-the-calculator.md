# 0110 — Arbitrary precision for the Calculator

**Date:** 2026-12-18
**Question:** GNOME Calculator counts with GNU MPFR and MPC at 2,000 bits
(its `precision` setting; 1,000 bits before the window sets it). Does a
library written in Rust alone give the same numbers at that precision, as
fast, with everything the Calculator's language needs -- the elementary
functions, the gamma function behind the factorial of a real number, and
complex numbers -- or is the binding of the GNU libraries Debian ships,
`rug`, the better choice?
**Answer:** **`rug`.** Of the four Rust libraries measured, only
`malachite-float` is as exact as MPFR: bit for bit on every one of 100,000
inputs of every function. It is slower than MPFR by 1.3 to 3.4 times, has
no complex numbers, and is 8 times the binary's size. `dashu` rounds
sums and differences half an ulp away from MPFR in a quarter of the cases and
is slower by up to two orders of magnitude for logarithms. `astro-float` has
no gamma function, no complex numbers and no root of degree five. `fastnum`'s
decimal type gives wrong results for every function but the four
operations. MPC is faster than `dashu-cmplx` for the exponential, the
logarithm, the sine, the power and the arctangent, by 6 to 27 times.
Decision 0113 records the choice.

---

## Input and hardware

The Azure build VM `atomos-build` (Standard D64alds v7, Debian 13, Linux
6.12): libmpfr 4.2.2, libmpc 1.3.1 and libgmp 6.3.0 from Debian's archive.
The contenders at the versions crates.io had on 2026-12-18:

| Library | Version | Kind |
|---|---|---|
| `rug` + `gmp-mpfr-sys` (`use-system-libs`) | 1.28.1 + 1.6.8 | binding of Debian's MPFR, MPC and GMP |
| `malachite-float` | 0.15 | Rust, binary floating point |
| `dashu-float`, `dashu-cmplx` | 0.6.3, 0.6.2 | Rust, binary floating point, complex |
| `astro-float` | 0.9.6 | Rust, binary floating point |
| `fastnum` | 0.7.5 | Rust, fixed-width decimal |

`rug` 1.29 and later need `gmp-mpfr-sys` 1.7, which requires MPC 1.4 or
later; Debian 13 has 1.3.1. So `rug` is pinned at 1.28.1 and
`gmp-mpfr-sys` at 1.6.8, the newest pair that builds against Debian's
libraries.

## Method

A benchmark program of its own, outside the workspace -- its contenders
are no dependency of atomos's, and are not added for a measurement -- made
100,000 random inputs per function at 2,048 bits (`astro-float` rounds a
precision up to whole 64-bit words, so 2,048 rather than 2,000), with 16
threads: operands spread over 60 orders of magnitude for the operations,
over each function's domain for the rest. For every input it computed
the result with MPFR as the reference and with each contender. It then
counted:

- the results that are the same bits as MPFR's;
- the largest difference in units in the last place;
- the results that differ in the first 30 significant decimal digits, the
  most the Calculator shows;
- whether the decimal string of each result reads back to the same bits.

The mean time per call was taken over the same run. `fastnum` was measured
on 2,000 inputs, as `D2048` does not compile (a constant evaluation fails)
and `D1024` is the largest of its types that does. Complex numbers ran
100,000 inputs per function, MPC against `dashu-cmplx`. A pilot of 320
inputs ran first and agreed with the full run in every count.

## Results

Exactness against MPFR, 100,000 inputs per function (`fastnum`: 2,000):

| Function | malachite | dashu | astro-float | fastnum D1024 |
|---|---|---|---|---|
| add, sub | exact | half an ulp off in 23.7 % and 23.4 % (rounded the other way), 45 and 52 differ within 30 digits | exact | over half an ulp in 17 % and 16 %, up to 34 and 58 ulps |
| mul, div, sqrt | exact | exact | exact | mul up to 1.8 ulps in 29 %; div and sqrt wrong |
| root of degree 5 | exact | exact | not offered | wrong |
| exp, ln, log10, log2, pow | exact | exact | exact | wrong |
| sin, cos, tan, asin, acos, atan | exact | exact | exact | wrong |
| sinh, cosh, tanh, asinh, acosh, atanh | exact | exact | exact | wrong |
| gamma | exact | not offered | not offered | not offered |

"Wrong" is `fastnum` returning results whose distance from MPFR's is the
size of the number itself (up to 1.8e308 ulps). No contender panicked or gave
a non-finite result for a finite input.

Mean time per call in microseconds (MPFR through `rug` first):

| Function | rug | malachite | dashu | astro-float |
|---|---|---|---|---|
| add | 0.50 | 0.15 | 0.40 | 0.14 |
| mul | 0.34 | 0.47 | 0.61 | 0.70 |
| div | 0.64 | 1.57 | 1.40 | 1.88 |
| sqrt | 0.72 | 1.15 | 1.22 | 7.78 |
| root 5 | 2.78 | 9.28 | 26.15 | -- |
| exp | 19.32 | 35.27 | 152.10 | 135.72 |
| ln | 20.43 | 37.43 | 1524.45 | 222.91 |
| log10 | 37.72 | 63.97 | 1995.20 | 247.34 |
| sin | 16.19 | 28.35 | 183.46 | 149.41 |
| tan | 17.71 | 30.98 | 375.36 | 413.09 |
| asin | 64.79 | 124.92 | 1937.51 | 432.25 |
| atan | 25.77 | 50.15 | 215.97 | 88.53 |
| pow | 39.09 | 74.46 | 1730.86 | 422.55 |
| gamma | 448.58 | 1092.32 | -- | -- |

Complex numbers, MPC against `dashu-cmplx` (exactness of `dashu-cmplx`;
mean time in microseconds, MPC first):

| Function | Bit-exact | MPC | dashu-cmplx |
|---|---|---|---|
| mul | 99.90 % (7 ulps at most) | 3.52 | 3.82 |
| div | 99.99 % (1 ulp) | 36.08 | 8.14 |
| exp | exact | 81.58 | 544.22 |
| ln | exact | 66.55 | 1770.43 |
| sin | exact | 49.73 | 1194.33 |
| sqrt | exact | 9.84 | 9.42 |
| pow | exact | 241.16 | 2686.69 |
| atan | exact | 169.00 | 4085.25 |

Size of a release program that adds, divides and takes a sine (stripped):
`rug` 468 KB (the libraries themselves shared: `libmpfr.so.6`, `libmpc.so.3`
and `libgmp.so.10`, which Debian's `gnome-calculator` links as well),
`astro-float` 661 KB, `dashu` 1.1 MB, `malachite` 3.8 MB.

`gmp-mpfr-sys` 1.6.8's build script, with `use-system-libs`, compiles and
runs three small C programs with the system's compiler, to read the
libraries' versions and type sizes: a build-time probe of the kind
`openssl-sys` runs, and no program atomos runs.

## Reading

Exactness ranks MPFR and `malachite` together, and only they compute the
gamma function. Speed ranks MPFR first for everything but addition, which
costs half a microsecond either way. Complex numbers rank MPC first except
for division and square roots. And a Rust library would mean a complex type
of our own on top of `malachite`. `rug` links three libraries that
Debian ships, maintains and patches anyway, and the GNOME Calculator this
port replaces links them already. The numbers it gives are MPFR's, the ones
upstream's 804 test rows were written against.
