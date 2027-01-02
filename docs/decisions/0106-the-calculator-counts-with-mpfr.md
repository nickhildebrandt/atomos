# 0106 -- The Calculator counts with GNU MPFR and MPC through `rug`, linked against Debian's

**Date:** 2026-12-18 · **Status:** amended; accepted (the coordinator's,
within the owner's decision of 2026-12-18 that the GNOME Calculator is
ported to Rust with the same behaviour, and the brief's "MPFR binding or
pure Rust, measured and decided") · **Paragraphs:** §3, §4, §11 ·
[measurement
0102](../measurements/0102-arbitrary-precision-for-the-calculator.md) ·
**Amended by:** [0131](0131-multiprecision-adopted-from-rug.md)
(2026-12-20): `rug` and `gmp-mpfr-sys` are adopted as atomos's own crate,
`atomos-multiprecision`; the engine, MPFR and MPC over GMP from Debian,
stays, and the pin below, the build script's probes and the LGPL grants go.

## Context

GNOME Calculator 51.1 computes with complex numbers of GNU MPC over
floating-point numbers of GNU MPFR, 2,000 bits wide, with an exact rational
of GNU GMP beside each where a result is one. Its 804 equation test rows and
its number tests were written against those libraries' results. The
port's engine, `atomos-calculator-model`, needs the same numbers: the four
operations, roots, the elementary and hyperbolic functions, the gamma
function (the factorial of a real number), complex numbers, and exact
integers and rationals for factorials, binomial coefficients, modular
powers and factorisation.

The brief left the choice open: a binding of the C libraries, or a library
written in Rust, measured and decided.

## Decision

**`rug` 1.28.1, with `gmp-mpfr-sys` 1.6.8 and its `use-system-libs`
feature, linked dynamically against Debian 13's `libmpfr6`, `libmpc3` and
`libgmp10`** -- in `atomos-calculator-model` alone, which the Calculator's
program and its fuzz target depend on. Both are pinned with `=`: `rug`
1.29 and later need `gmp-mpfr-sys` 1.7, which requires MPC 1.4, and Debian
13 has 1.3.1. The pin moves when Debian's MPC does. *Amended by 0131: the
two crates are adopted as `atomos-multiprecision`, and nothing is pinned.*

1. **Measured, not assumed** (measurement 0102): of the Rust libraries, only
   `malachite-float` is bit-exact to MPFR across all functions. It is slower
   by 1.3 to 3.4 times, has no complex numbers, and is 8 times the size.
   `dashu` rounds differently in a quarter of the sums. `astro-float` lacks
   the gamma function and complex numbers. `fastnum` is wrong. MPC is 6 to
   27 times faster than `dashu-cmplx` for the transcendental functions.
2. **Linked as §3 allows**: an established C library, through a `*-sys`
   crate, against Debian's own (decision 0039). The build script compiles
   and runs three probes with the system's C compiler to read the
   libraries' versions and type sizes. That is a build-time probe of the
   kind `openssl-sys` runs, not a command a build of atomos runs.
3. **Licence**: both crates are LGPL-3.0-or-later, as the libraries are.
   They sit only under GPL-3.0-or-later crates (decision 0103), and
   `deny.toml` grants them there. `ci/licence-boundary.py` holds that no
   crate licensed Apache-2.0 alone reaches them.
4. **The engine's own bounds stay its own.** MPFR computes what it is asked.
   The model bounds what it asks, since one call of MPFR, MPC or GMP cannot
   be interrupted: the program's budget (`Limits::interactive`) refuses an
   input beyond 65,536 characters or tokens, a result beyond 1,000,000
   digits, a factorial beyond 10^8, a power or root beyond 10^9, and an
   integer operand -- of a modular power, a greatest common divisor, a
   bitwise operation, a factorisation -- beyond 8,192 bits, where a prime
   test takes 0.7 s; an exact rational is bounded by a constant of its own;
   and every evaluation polls a cancel flag and a deadline between the
   steps it charges. It never reads MPFR's exception flags, which upstream read as
   global state and never cleared, so that after one overflow every result
   was an overflow: an overflow is told from the value itself, so one
   result cannot poison the next.

## Consequences

- Every machine that builds the Calculator has `libmpfr-dev`, `libmpc-dev`
  and `libgmp-dev` (`ci/host-setup.sh`), and the desktop image carries the
  three runtime libraries.
- The Calculator's results are MPFR's, the numbers the upstream test rows
  were written against, so the rows port as they are.

## Alternatives

- **`malachite-float`**: exact, but no complex numbers. A complex type of
  our own over it would be a second numerical library to prove, for a speed
  that is lower everywhere but addition.
- **`dashu` with `dashu-cmplx`**: complete but for gamma, slower by up to
  two orders of magnitude for logarithms, and rounds sums differently.
- **Building MPFR and MPC from `gmp-mpfr-sys`'s bundled sources**: a second
  copy of libraries Debian ships, compiled by the build. Decision 0039 links
  Debian's.

## Amendment of 2026-12-22: the boundary's check

The licence boundary named in point 3 is checked by the `deps` stage's
graph job since roadmap M0.83 (decision 0103's amendment of the day).

## Amendment of 2026-12-23: the logarithm rounded once, and two calls bounded

Upstream's logarithm to a base, a quotient of two natural logarithms,
rounded three times and missed exact powers (`floor(log(3^27;3))` is 26 on
51.1); the port answers the exact rational where the logarithm is one and
otherwise rounds once (`number::logarithm`; the porting specification,
13.1 #44). Item 4's bounds gain one, measured (measurement 0233): the part
of a complex number in which MPC 1.3.1's `tan` and `tanh` cancel is
bounded at 2^16 (`budget::TANGENT_PART`), beyond which one call took
seconds to minutes; an interim bound, measured again when the Calculator
links MPC 1.4.1 or later (1.4.0 leaks, archreview-r32).

The same measurement found MPFR's `lgamma` and `gamma` taking seconds for
a small argument at a high precision -- 26 s at 2^15 bits -- while MPFR
builds its Bernoulli numbers afresh on each evaluation's thread. `ncr` and
`npr` take `ln(k!)` on their float path as the logarithm of the exact
factorial up to `k = 2^20` (`budget::EXACT_LOG_FACTORIAL`), at most 0.16 s
at every precision, and `lgamma` only beyond, at most 9.6 s a call at 2^16
bits, a cancel request acting between the calls: the ceiling `budget.rs`
states, beyond the moment item 4 aims at.

**Open:** the factorial of a real number that is no integer, `gamma`, has
no such way round: 3 s at 2^14 bits and more than ten seconds from 2^15
bits on, in one call no cancel reaches, as `lgamma` beyond `k = 2^20`
takes up to 9.6 s at 2^16 bits. Whether to bound the precision of these
inexact paths -- at 2^13 bits, where `gamma` took at most 0.25 s, as
proposed to the owner on 2026-12-23 -- is the owner's to decide; until
then both break item 4's moment, and `budget.rs` says so.

## Note of 2026-12-24: no boundary to keep the LGPL crates apart

Point 3 and the amendment above describe a boundary that is gone: since
the owner's decision D-20261224-1329-2, copyleft may be linked into any
program of atomos's, and decision 0103's amendment of 2026-12-24 took the
boundary's check out. The LGPL crates left the workspace with decision
0131 (`atomos-multiprecision`, GPL-3.0-or-later, took their place); MPFR,
MPC and GMP, Debian's, are LGPL-3.0-or-later -- weak copyleft, which a
program that links them keeps its licence beside, carrying the
libraries' source (CONTRIBUTING §11).

## Amendment of 2026-12-25: the complex quotient bounded

A third call broke item 4's moment and stood in neither this decision nor
measurement 0233 (archreview-r43 R43-10, archreview-r53 R53-11): MPC's
complex quotient. Where both parts of the divisor are numbers other than
zero, `mpc_div` widens its working precision until `mpfr_can_round`
decides each part's rounding, and the exact quotient of parts that lie far
apart lies about as close to a float as they lie apart; so one call works
with about as many bits as the spread of the parts, and
`(1 + i) / (2^(10^9) + i)` -- whose power `Limits::interactive` admits --
took 111 s at 2,000 bits on MPC 1.3.1 (archreview-r53). Item 4's bounds
gain one, measured (measurement 0233, its amendment of the day): the
binades between the dividend's parts plus twice those between the
divisor's (`number::quotient_spread`) are bounded at 2^23
(`budget::QUOTIENT_SPREAD`), where one call took at most 0.71 s at every
precision from 2 to 2^16 bits; beyond it `/`, a reciprocal, a root of a
negative degree, a negative power and a complex logarithm to a base are
refused as an operand too large before MPC is asked. A divisor with a
part of zero, which MPC divides part by part at once, and a dividend of
zero are never refused. The bound is measured on MPC 1.3.1. MPC 1.4.1 is
slow at the far end too -- archreview-r43 timed a spread of about
2 * 10^9 binades past a minute -- but was not timed near 2^23, so the
bound is measured again whenever the MPC the Calculator links changes, as
the tangent's is. A quotient of our own, rounded by Ziv's test without
MPC's ternary value, would answer such quotients in milliseconds, but
would be a second complex division beside MPC's, which item 1 chose; it
is not built.

The quotient is not the only such call. MPC's other complex functions of
an argument whose parts lie far apart -- the square root, the logarithm,
a complex power, the inverse circular and hyperbolic functions, and the
exponential, sine and cosine of a number with a tiny imaginary part --
took a second and more in one call from spreads of 2^14 to 2^23 binades
on (measurement 0233, its amendment of the day). They are bounded by
nothing yet, and REQ-NUM-8 is not met for them. Roadmap M12.108 carries
one bound for them all: the spread of an argument's parts, set at the
smallest threshold measured, about 2^13 binades, and checked once before
MPC is asked, as `check_angle` is.

## Amendment of 2027-01-01: the spread of a complex argument bounded

Roadmap M12.108's bound is built (measurement 0233, its amendment of the
day). Measured again on the thread's own processor time -- the time the
budget's own deadline counts -- every complex call of one argument the
Calculator makes, of sixteen shapes (the spread part large or small, real
or imaginary, in each quadrant, for MPC's loops are not symmetric where the
functions are) and of a part alone, at every precision from 2 to 2^16
bits: the spread slows every root, a power of the argument and by it,
`e^z`, a power by an integer but -1, 0, 1 and 2, and the circular and
hyperbolic functions and their inverses. Item 4's bounds gain one: the
binades between a complex argument's parts (`number::argument_spread`) are
bounded at 2^13 (`budget::ARGUMENT_SPREAD`), where one call took at most
0.92 s, and 1.9 s a factor of `sqrt 2` beyond -- MPC's general power by the
float two, which the Calculator asks now only of an exponent that is
inexact and rounds to two; of every other call it makes the slowest at the
bound, `acosh`, took 0.46 s; beyond it those functions
are refused as an operand too large before MPC is asked. The logarithm is
not: since the crate takes its real part by a loop of its own (0131's
amendment of 2026-12-29) it is quick at every spread measured, to 2^29.
Nor are a product, the modulus, the argument and the powers by -1, 0, 1
and 2, which MPC's power by an integer takes at once (the reciprocal
bounded as a quotient), however they are typed: `z^2` of a real integer
exponent is a power by an integer as `z²` is, where MPC's general power
by a real exponent is slow and bounded. A
part of zero spreads nothing, but MPC's inverse tangent of an imaginary
number `2^s i` takes as long as of parts `s` binades apart -- 7.5 s at
`s = 131,072` -- so it is refused beyond the same 2^13 binades above one.

The same measurement found a call no spread bounds: MPC's power of a
positive real base by an exponent with a large imaginary part -- `e^z` as
upstream takes it, the power of `e` rounded, `2^z`, `10^z` -- whose time
grows with that part and the precision: `e^(1 + 2^8192 i)` 5.5 s at 2^16
bits, where `number::check_angle` admits a part up to `2^precision`, and
archreview-r186 timed `e^(1 + 2^65535 i)` there at 75 s. Item 4's bounds
gain a second (the coordinator's ruling of 2027-01-01 17:56 on the
mpcspread review, decision 1): the turn of `w ln z = A + Bi`, the integer
bits of `B`, times the precision is bounded at 2^23 (`budget::TURN_BITS`,
`number::check_turn`) wherever the modulus `e^A` lies within the exponent
range MPC's power computes in, MPFR's greatest, `|A|` below `2^62`. Not the
exponent's imaginary part alone: of any base but a positive real one the
exponent's real part may cancel `b arg z` and keep the modulus near one,
`(2i)^(2^2000 pi / (2 ln 2) + 2^2000 i)` turning by `2^2002`, and such
powers of bases on an axis first took a second where the product is
`0.67 2^25`, the real bases' from twice `2^25` (measurement 0233's runs 4
to 6; the reviews of mpcspread's fixes, finding 1 each). The bound lies a
binade below the first second, every call within it at most 0.49 s at
every precision from 2 to 2^16 bits. Beyond the widened range the power is
an infinity or a zero at once and is not refused. The ruling of
14:55 on archreview-r186 R186-6 takes `e^z` by MPC's own exponential and
checks the deadline inside the model's own loops (roadmap M12.127, block
05-evaluationdeadline); the bound is measured again after it.
