# 0233 -- The Calculator's uncancellable calls: complex tangents and log-gamma

**Date:** 2026-12-23
**Question:** How long does one call into MPC 1.3.1's complex `tan` and
`tanh` take as the part they cancel in grows, and one call of MPFR
4.2.2's `lgamma` and `gamma` -- which `ncr`, `npr` and the factorial of a
real number take -- as their argument and the precision grow? A call into
the libraries is not reached by the Calculator's cancel flag, so where it
takes longer than a moment the evaluation must be bounded before it, or
computed another way (decision 0106, item 4; archreview R23-2 and R32-15).
**Answer:** **The tangents' time grows with the part, not with the
precision**: at most 0.56 s at a part of 6 * 10^4, 1.1 s at 10^5, 1.7 s
at 2 * 10^5, 11 s at 10^6 and 34 to 63 s at 10^7, at every precision from
2 to 2^16 bits. The Calculator refuses a complex tangent whose part is
beyond **2^16** (`budget::TANGENT_PART`), an interim bound of MPC 1.3.1.
**`lgamma` is slowest for a small argument at a high precision**, where
MPFR builds its Bernoulli numbers afresh on each thread: 2 s at 2^14 bits,
26 s at 2^15 bits and `k = 2^12`, 23 s at 2^16 bits and `k = 2^18`. **The
logarithm of the exact factorial takes at most 0.16 s up to `k = 2^20` at
every precision**, so `ncr` and `npr` take it there
(`budget::EXACT_LOG_FACTORIAL`) and `lgamma` only beyond, at most 9.6 s
at 2^16 bits -- the stated ceiling. **`gamma` of a non-integer** has the
same cause and no such way round: 0.25 s at 2^13 bits, 3 s at 2^14 and
beyond ten seconds from 2^15 bits on for a small argument.

---

## Input and hardware

- **Hardware:** Azure build VMs `atomos-build10` (the tangents) and
  `atomos-build14` (log-gamma), AMD EPYC 9V45, 64 vCPUs, Debian 13,
  shared with other lanes' gates: the load average stood at 154 and at 59
  to 112 when the runs began, so a quiet machine is faster; the bounds are
  taken from these figures, which errs on the slow side.
- **Libraries:** Debian 13's `libgmp10`, `libmpfr6` 4.2.2-1 and `libmpc3`
  1.3.1-1+b3, as the Calculator links them.
- **Build:** the workspace's test profile (debug), `cargo test -p
  atomos-calculator-model --test budget -- --ignored --nocapture
  --test-threads 1`. The time is spent inside the C libraries, which are
  Debian's optimised builds either way.

## Method

Two ignored tests in `crates/atomos-calculator-model/tests/budget.rs`
print one `MEASURED` line a call:

- `the_complex_tangent_s_time_grows_with_the_part_it_cancels_in`: `tan(x +
  y i)` and `tanh(y + x i)` for `y` from 100 to 10^7 and `x` of 1 and
  2^-20, at precisions 2, 53, 200, 2000, 8192, 2^15 and 2^16. A row ends
  after its first call beyond four seconds.
- `the_logarithm_of_a_factorial_s_time_grows_with_its_argument_and_precision`:
  `lgamma(k + 1)`, the logarithm of the exact `k!` and `gamma(k + 3/2)` for
  `k = 2^e` at precisions 2000 to 2^16, each call cold on a thread of its
  own, as the Calculator evaluates each expression on one. A row goes from
  the largest `k` down and ends after its first call beyond ten seconds
  (the dashes below).

## Results

### Complex tangents: the slowest call over all precisions and both `x`

| Part `y` | `tan` | `tanh` |
| --- | --- | --- |
| 10^4 | 0.06 s | 0.04 s |
| 3 * 10^4 | 0.21 s | 0.13 s |
| 6 * 10^4 | 0.56 s | 0.39 s |
| 10^5 | 1.09 s | 0.70 s |
| 2 * 10^5 | 1.71 s | 1.08 s |
| 5 * 10^5 | 5.58 s | 3.63 s |
| 10^6 | 10.9 s | 9.05 s |
| 10^7 | 61.5 s | 63.0 s |

Below 10^4 every call took at most 0.06 s. The time barely depends on the
precision: MPC's loop adds `log2(p) + 7` bits a round while the part
cancels (mpc-1.3.1 `src/tan.c`), and the rounds the part asks dominate.

### `lgamma(k + 1)`, seconds

| `k` | 2000 bits | 8192 | 16384 | 32768 | 65536 |
| --- | --- | --- | --- | --- | --- |
| 2^8192 | 0.0002 | 0.0006 | 0.0019 | 0.0055 | 0.0163 |
| 2^64 | 0.0001 | 0.0010 | 0.0039 | 0.0171 | 0.0903 |
| 2^27 | 0.0002 | 0.0025 | 0.0140 | 0.1136 | 1.3395 |
| 2^20 | 0.0003 | 0.0048 | 0.0369 | 0.4593 | 9.6254 |
| 2^18 | 0.0003 | 0.0066 | 0.0604 | 0.9070 | 23.1183 |
| 2^16 | 0.0003 | 0.0104 | 0.1192 | 2.2071 | -- |
| 2^14 | 0.0004 | 0.0199 | 0.3274 | 8.6607 | -- |
| 2^12 | 0.0006 | 0.0608 | 2.1033 | 25.9264 | -- |
| 2^4 | 0.0025 | 0.1648 | 2.0021 | -- | -- |

### `ln(k!)` of the exact factorial, seconds

| `k` | 2000 bits | 8192 | 16384 | 32768 | 65536 |
| --- | --- | --- | --- | --- | --- |
| 2^20 | 0.1436 | 0.1368 | 0.1404 | 0.1397 | 0.1595 |
| 2^18 | 0.0250 | 0.0239 | 0.0240 | 0.0277 | 0.0377 |
| 2^16 | 0.0039 | 0.0052 | 0.0053 | 0.0092 | 0.0193 |
| 2^12 | 0.0002 | 0.0008 | 0.0019 | 0.0057 | 0.0152 |
| 2^4 | 0.0001 | 0.0008 | 0.0019 | 0.0056 | 0.0155 |

### `gamma(k + 3/2)`, seconds

| `k` | 2000 bits | 8192 | 16384 | 32768 | 65536 |
| --- | --- | --- | --- | --- | --- |
| 2^20 | 0.0008 | 0.0076 | 0.0575 | 0.6843 | 9.8443 |
| 2^18 | 0.0006 | 0.0104 | 0.0939 | 1.3129 | 18.6747 |
| 2^16 | 0.0007 | 0.0157 | 0.1831 | 3.2621 | -- |
| 2^14 | 0.0008 | 0.0289 | 0.4616 | 12.4321 | -- |
| 2^12 | 0.0011 | 0.0872 | 3.0061 | -- | -- |
| 2^4 | 0.0044 | 0.2527 | 2.8800 | -- | -- |

## What follows

1. **`TANGENT_PART = 2^16`.** A complex `tan` with an imaginary part, or
   `tanh` with a real part, beyond 2^16 is refused as a resource limit;
   at the bound, which lies between the points measured, a call takes
   between 0.56 s (6 * 10^4) and 1.1 s (10^5). Beyond it the result is
   within a unit of the last place of `+-i` or `+-1`, so nothing a person
   needs is lost. The bound is MPC 1.3.1's: MPC 1.4.1 is fast there (1.4.0
   leaks, archreview-r32), and when the Calculator links 1.4.1 or later
   this measurement is taken again and the bound goes if every precision
   ends within the moment.
2. **`EXACT_LOG_FACTORIAL = 2^20`.** On their float path `ncr` and `npr`
   take `ln(k!)` as the logarithm of the exact factorial up to 2^20 (at
   most 0.16 s) and `lgamma` beyond (at most 9.6 s at 2^16 bits, 0.46 s at
   2^15, 0.04 s at 2^14 and below). The 9.6 s at the highest precision is
   the ceiling of one call `budget.rs` states; `ncr` makes three calls and
   `npr` two, each a step of the budget, so a cancel request acts between
   them.
3. **`gamma` is open.** The factorial of a real number that is no
   integer takes seconds from 2^14 bits on for a small argument; no exact
   way exists. Bounding the precision of its inexact path at 2^13 bits
   (0.25 s) is proposed to the owner; until the owner decides, it and
   `lgamma` beyond 2^20 break the moment, as `budget.rs` and decision
   0106's amendment say.

The raw lines are not kept in the repository; the tests print them again.

## Amendment of 2026-12-25: the complex quotient, and the spread of a complex argument

**Question:** How long does one call of MPC 1.3.1's complex quotient take
as the parts of its operands lie farther apart -- `(1 + i) / (2^(10^9) +
i)` ran past a minute at 2,000 bits in archreview-r43, and took 111.4 s to
its end in archreview-r53, on MPC 1.3.1 and 1.4.1 alike -- and do MPC's
other complex functions take long on an argument whose parts lie far
apart?
**Answer:** **The quotient's time grows with one measure, the binades
between the dividend's parts plus twice those between the divisor's**
(`number::quotient_spread`), whichever operand spreads and at every
precision from 2 to 2^16 bits: at most 0.71 s at 2^23 on a quiet machine
(0.94 s at a load of two per core), 1.8 s at 2^24, 3.7 s at 2^25. The
Calculator refuses a complex quotient beyond **2^23**
(`budget::QUOTIENT_SPREAD`). Operands spread apart from each other but
each within itself -- `2^(10^9) / (1 + i)` -- and a divisor with a part of
zero are answered at once. **Most of MPC's other complex functions have
the same cause, at smaller spreads, and are not bounded**: the square
root of `1 + 2^-e i` takes 0.48 s at `e = 2^14` and 9.6 s at 2^16, its
logarithm 1 s at 2^16 and 5 s at 2^17, `acos` and `acosh` 1 s at 2^15
(table below).

### Input and hardware

- **Hardware:** Azure build VM `atomos-build21`, AMD EPYC 9V45, 64 vCPUs,
  Debian 13. Run 1 began at a load of 0.16 per core; run 2 at a load
  average of 121.6 (1.9 per core), falling to 0.37 per core at its end.
- **Libraries:** Debian 13's `libgmp10` 2:6.3.0+dfsg-3, `libmpfr6`
  4.2.2-1 and `libmpc3` 1.3.1-1+b3, as the Calculator links them.
- **Build:** the test profile, `cargo test -p atomos-calculator-model
  --test budget -- --ignored --nocapture --test-threads 1` with the
  names below; the time is spent in the libraries.

### Method

- `the_complex_quotient_s_time_grows_with_the_spread_of_its_parts`: `z /
  w` for eight shapes of operands whose parts are powers of two, laid out
  so that `quotient_spread` is `s` for `s` from 2^4 to 2^31 binades, at 2,
  53, 2,000, 8,192 and 65,536 bits: the divisor spread (`(1 + i) / (2^(s/2)
  + i)`, `(1 + i) / (1 + 2^-(s/2) i)`, `1 / (2^(s/2) + i)`), the dividend
  spread (`(1 + 2^-s i) / (1 + i)`, `(2^s + i) / (1 + i)`), both, the
  divisor beside a dividend spread by 3,000 binades (archreview-r43's
  shape), and operands apart but each within itself (`2^s / (1 + i)`). A
  row ends after its first call beyond four seconds. Run 1 laid the shapes
  out by the binades of their spread operand, run 2 by `s`; both print
  each call.
- `the_other_complex_functions_time_over_the_spread_of_their_argument`
  (replaced by `the_complex_functions_time_over_the_spread_of_their_argument`,
  amendment of 2027-01-01): each other complex function the Calculator
  calls, of `2^e + i` and of `1 + 2^-e i` for `e` from 2^4 to 2^29, at
  2,000 bits, the row ending as above (run 2).

### Results: the quotient, the slowest call over the five precisions

| `s` | divisor spread (three shapes) | dividend spread (two shapes) | both | archreview-r43 | apart |
| --- | --- | --- | --- | --- | --- |
| 2^21 | 0.135 s | 0.143 s | 0.098 s | 0.044 s | 0.001 s |
| 2^22 | 0.349 s | 0.357 s | 0.208 s | 0.110 s | 0.001 s |
| 2^23 | 0.614 s | 0.705 s | 0.457 s | 0.251 s | 0.001 s |
| 2^24 | 1.364 s | 1.758 s | 0.965 s | 0.507 s | 0.001 s |
| 2^25 | 3.688 s | 3.212 s | 2.256 s | 1.103 s | 0.001 s |

Run 1, quiet; the slowest of the divisor's three shapes is the
reciprocal's, whose dividend has a zero part. Run 2, at about two per core
at its start, took at most 0.94 s at 2^23 (`(2^s + i) / (1 + i)`), 2.1 s
at 2^24 and 4.8 s at 2^25. At each `s` the precision changes the time by
less than a factor of two: MPC's loop works with as many bits as the
spread, whatever the precision asked.

### Results: the other complex functions at 2,000 bits, run 2

The spread `e` at which one call first took about a second or more, and
the first past four seconds, where the row ended:

| Function | `2^e + i` | `1 + 2^-e i` |
| --- | --- | --- |
| `sqrt` (`power_by_real` of one half) | 0.95 s at 2^17, 4.9 s at 2^19 | 0.48 s at 2^14, 9.6 s at 2^16 |
| `ln` | none past 0.05 s to 2^29 | 1.0 s at 2^16, 5.1 s at 2^17 |
| `z^i` (`power`) | 0.98 s at 2^19, 4.9 s at 2^21 | 1.3 s at 2^15, 6.0 s at 2^16 |
| `acos` | 1.05 s at 2^15, 5.8 s at 2^17 | 0.67 s at 2^15, 5.1 s at 2^17 |
| `acosh` | 0.77 s at 2^15, 5.9 s at 2^17 | 0.71 s at 2^15, 5.2 s at 2^17 |
| `atan` | 1.96 s at 2^17, 7.6 s at 2^18 | 1.27 s at 2^18, 9.0 s at 2^20 |
| `asin` | 1.76 s at 2^18, 7.5 s at 2^20 | none past 0.05 s to 2^29 |
| `asinh` | 1.26 s at 2^18, 10.2 s at 2^20 | 0.77 s at 2^20, 7.3 s at 2^22 |
| `atanh` | 1.72 s at 2^18, 7.0 s at 2^20 | none past 0.05 s to 2^29 |
| `exp` | none past 0.05 s to 2^29 | 1.13 s at 2^23, 9.0 s at 2^25 |
| `sin` | 0.83 s at 2^22, 5.1 s at 2^24 | 1.71 s at 2^20, 3.6 s at 2^21 |
| `cos` | 0.16 s at 2^24, 9.6 s at 2^25 | 1.18 s at 2^20, 2.9 s at 2^21 |
| `sinh`, `cosh` | none past 0.05 s to 2^29 | none past 0.05 s to 2^29 |

The Calculator refuses the sine and cosine of a complex angle whose real
part is beyond the precision (`number::check_angle`), so of their rows
only `1 + 2^-e i` reaches MPC; every other row here does.

### What follows

4. **`QUOTIENT_SPREAD = 2^23`.** A complex quotient -- `/`, a reciprocal,
   a root of a negative degree, a negative power, a complex logarithm to
   a base -- whose operands' spread is beyond 2^23 binades is refused as
   an operand too large before MPC is asked; at the bound one call took at
   most 0.71 s quiet and 0.94 s loaded, within the moment `TANGENT_PART`
   was set to (0.56 to 1.1 s). Nothing a person needs is lost: a spread of
   2^23 binades is a part 10^2,525,222 times another's. The bound is
   measured on MPC 1.3.1; 1.4.1 is slow at the far end too (archreview-r43
   timed a spread of about 2 * 10^9 binades past a minute) but was not
   timed near 2^23, so the bound is measured again when the MPC linked
   changes.
5. **The other complex functions break the moment, and no bound holds
   them yet.** Of an argument whose parts lie 2^14 to 2^23 binades apart,
   the square root, the logarithm, a complex power, the inverse circular
   and hyperbolic functions, and the exponential, sine and cosine of a
   number with a tiny imaginary part each take a second and more in one
   call, ten seconds at the end of the longest rows: REQ-NUM-8 is not met
   for them. Roadmap M12.108 carries one bound for them all, on the spread
   of an argument's parts, set at the smallest threshold measured here:
   the square root of `1 + 2^-e i`, 0.48 s at 2^14, so about 2^13.

## Amendment of 2027-01-01: the spread of a complex argument bounded

**Question:** Of every function of one complex argument the Calculator
asks MPC 1.3.1, at what spread of the argument's parts does one call first
take the moment, about a second of its own time, in any shape of the
argument and at any precision from 2 to 2^16 bits -- and at what spread do
all of them stay within it?
**Answer:** **At 2^13 binades every call took at most 0.92 s**, the
square of `1 - 2^-8192 i` by MPC's general power by the float two at two
bits -- which set the bound, but which the Calculator asks now only of an
exponent that is inexact and rounds to two, `z^2` as typed being a power
by an integer (item 6) -- and the slowest of every other call, `acosh`,
took 0.46 s. A factor of `√2` beyond, at 11,584
binades, that square took 1.90 s, and the first call of any other function
past a second came at 16,384 (`∛z` 1.01 s, `z^-2` 1.52 s). The
Calculator refuses each of these functions of an argument spread beyond
**2^13** (`budget::ARGUMENT_SPREAD`, `number::argument_spread`). A part
alone spreads nothing, but MPC's inverse tangent of an imaginary number
`2^s i` is as slow as parts `s` binades apart -- past a second from 46,336
-- and is refused beyond 2^13 binades above one
(`number::check_imaginary_spread`). The logarithm, the product, the
modulus, the argument and the square as a power by the integer two took no
call past 0.01 s at any spread to 2^29 and are not refused. One slow call
is not a spread's: **a power that turns far** -- `e^z` as the power of `e`
rounded, `2^z`, `10^z` by an exponent with a large imaginary part --
takes longer the larger the turn of `w ln z`, its imaginary part, and the
precision: `e^(1 + 2^8192 i)` 5.54 s at 2^16 bits. Of a positive real base
one call first took a second where the turn's integer bits times the
precision are twice `2^25` (runs 4 and 5); of a base on another axis by an
exponent whose real part keeps the modulus near one, `(2i)^(2^s pi / (2 ln
2) + 2^s i)` and its kin, from `0.67 2^25` (run 6). The Calculator refuses
such a power beyond **2^23** (`budget::TURN_BITS`, `number::check_turn`),
where every call took at most 0.49 s, wherever the modulus lies within the
exponent range MPC's power widens to; beyond that range it answers at once.

### Input and hardware

- **Hardware:** Azure build VM `atomos-build12`, AMD EPYC 9V45, 64 vCPUs,
  Debian 13. Run 2 began at a load of 0.64 per core; run 3 at 0.58 per
  core, 1.00 at its end, 41 minutes later. Run 1, on `atomos-build16` at
  0.48 per core, took the rows of the first test without the parts alone
  and set the bound first (`z^-2` 1.36 to 1.49 s at 2^14, 0.42 s at 2^13);
  runs 2 and 3 agree with it, and the tables are theirs. Run 4, on
  `atomos-build21` at 2.89 per core at its start and 1.69 at its end,
  took the powers of a real base in 5 minutes. Run 5, on `atomos-build5`
  at 2.39 per core at its start and 1.92 at its end, took them again beside
  five bases off the real axis (the review of mpcspread's fixes, finding
  1). Run 6, on `atomos-build17` at 0.82 per core at its start and 1.28 at
  its end, took the powers of bases on an axis by exponents that keep the
  modulus (the review of the second fixes, finding 1).
- **Libraries:** Debian 13's `libgmp10` 2:6.3.0+dfsg-3, `libmpfr6`
  4.2.2-1 and `libmpc3` 1.3.1-1+b3, as the Calculator links them.
- **Build:** the test profile, `cargo test -p atomos-calculator-model
  --test budget -- --ignored --nocapture` with the names below; the time is
  spent in the libraries.
- **Time:** each call's own processor time, of the thread that calls it
  (`CLOCK_THREAD_CPUTIME_ID`), the time the budget's deadline counts; the
  rows ran on sixteen threads, each call timed on its own.

### Method

- **The calls:** the 25 calls of one complex argument the Calculator asks
  of the multiprecision crate (`CALCULATOR_COMPLEX_CALLS`): `ln`, `e^z` (the
  power of `e` rounded), the circular and hyperbolic functions and their
  six inverses, the square root and the cube root (powers by the float one
  half and one third rounded), `z^i`, `(1 + i)^z`, `z^2` by MPC's general
  power, the square, cube and inverse square as powers by an integer, the
  product `z * z`, the modulus and the argument.
- **The shapes:** of a spread `s`, a part `2^s` or `2^-s` beside a part
  one, real or imaginary, in each of the four quadrants -- sixteen shapes,
  as `asin(-1 + 2^-s i)` is slow where `asin(1 + 2^-s i)` is not -- and a
  part `2^s` alone, real or imaginary, either sign.
- `the_complex_functions_time_over_the_spread_of_their_argument` (run 3):
  each call in each of the twenty shapes at 2, 53, 200, 2,000, 8,192,
  32,768 and 65,536 bits, at `s = 2^(k/2)` for `k` from 8 to 58, a row
  ending after its first call beyond four seconds: 142,534 calls.
- `the_complex_functions_time_at_the_spread_s_bound_over_every_precision`
  (run 2): each call in the sixteen shapes of a spread, at the 58
  precisions from 2 to 2^16 bits a factor of about `2^(1/4)` apart, at
  4,096, 8,192 and 11,584 binades.
- `the_power_of_a_real_base_times_over_its_exponent_s_imaginary_part`
  (run 4): `e^z` (the power of `e` rounded), `2^z`, `10^z`, `(-2)^z` and
  `(1/2)^z`, of the exponents `+-1 +- 2^s i` and `+-2^s i`, at the 58
  precisions, at every `s = 2^(k/2)` from 16 to 2^20 that `check_angle`
  admits, a row ending after its first call beyond four seconds: 17,567
  calls. Run 5 took the same beside the powers of `e + 2^-64 i` and `e +
  2^-8000 i` just off the positive real axis, `1 + 2i` of an argument
  above one radian, `-2 + 2^-64 i` and `2i` (`OFF_THE_AXIS_POWERS`), each
  call saying whether it was answered: 35,568 calls. The crate leaves a
  power of a base off the axes by an exponent part of `2^18` and more
  unanswered, where MPC misrounds (decision 0131's amendment of
  2027-01-01), unless its own loop answers it beyond the range.
- `the_power_of_an_axis_base_times_over_the_turn_of_an_exponent_that_keeps_its_modulus`
  (run 6): the powers of `2i`, `-2`, `(1 + 2^-40) i` and `-1 - 2^-40` --
  bases MPC takes by its general way -- by `a +- 2^s i` whose real part
  `a = (R + b arg z) / ln |z|` puts `Re(w ln z)` at `R` = 0, the modulus
  near one, and at `R = 2^32`, beyond MPFR's default exponent range but
  within the one MPC's power widens to (`KEPT_MODULUS_POWERS`), at the 58
  precisions, at every `s = 2^(k/2)` from 16 to 2^20 whose `a` the
  precision holds: 8,678 calls.
- **The turn counted:** the integer bits of `Im(w ln z) = a arg z + b ln
  |z|`, times the precision -- of a real base's `+-1 +- 2^s i` those of `2^s
  ln z`, of a kept modulus those of `2^s (arg^2 z + ln^2 |z|) / ln |z|`.
- A call the Calculator refuses anyway is left out: an angle whose part is
  beyond the precision (`check_angle`), a tangent's part beyond
  `TANGENT_PART`, an inverse square whose quotient spread is beyond
  `QUOTIENT_SPREAD`, and the inverse hyperbolic tangent of a real beyond
  one, no real number.

### Results: the slowest call, over every shape of a spread and precision

| Call | First spread past 1 s | At 2^13 | At 11,584 |
| --- | --- | --- | --- |
| `sqrt` | 23,168: 1.74 s (`-1 - 2^-s i`, 200 bits) | 0.24 s | 0.46 s |
| `∛z` | 16,384: 1.01 s (`1 - 2^-s i`, 32,768 bits) | 0.21 s | 0.45 s |
| `z^i` | 23,168: 1.12 s (`2^-s + i`, 2^16 bits) | 0.21 s | 0.39 s |
| `(1 + i)^z` | 23,168: 1.14 s (`-1 - 2^-s i`, 2,000 bits) | 0.08 s | 0.22 s |
| `z^2`, general power | 11,584: 1.90 s (`1 - 2^-s i`, 2 bits) | **0.92 s** | 1.90 s |
| `z^3` | 23,168: 1.98 s (`-1 + 2^-s i`, 200 bits) | 0.33 s | 0.47 s |
| `z^-2` | 16,384: 1.52 s (`-1 + 2^-s i`, 32,768 bits) | 0.42 s | 0.78 s |
| `e^z`, but a large imaginary part | 262,144: 1.16 s (`1 - 2^-s i`, 8,192 bits) | 0.07 s | 0.06 s |
| `sin`, `cos`, `sinh`, `cosh` | 524,288 to 741,376: 1.06 to 1.28 s | 0.03 s | 0.03 s |
| `tan`, `tanh` | 185,344: 1.11 to 1.13 s | 0.08 s | 0.08 s |
| `asin`, `asinh` | 92,672: 1.69 to 1.72 s | 0.13 s | 0.13 s |
| `acos` | 32,768: 1.68 s (`2^s + i`, 2 bits) | 0.36 s | 0.50 s |
| `acosh` | 23,168: 1.00 s (`2^s + i`, 2 bits) | 0.46 s | 0.38 s |
| `atan` | 23,168: 1.13 s (`2^s - i`, 2^16 bits) | 0.39 s | 0.56 s |
| `atanh` | 32,768: 1.28 s (`1 + 2^s i`, 2^16 bits) | 0.38 s | 0.55 s |
| `ln`, `z * z`, `abs`, `arg`, the square by the integer two | none to 2^29 | 0.01 s | 0.01 s |

Each cell is the slowest call over the four quadrants of the shapes and
every precision of both runs; the shape named is the slowest one's. At
2^13 and 11,584 the cells hold run 2's 58 precisions as well as run 3's
seven.

### Results: a part alone

Of the twenty rows of a part `2^s` alone that reach MPC, one is slowed by
`s`: **`atan(2^s i)`**, at most 0.05 s to `s = 8,192`, past a second from
46,336 (1.03 s at 2^15 bits), 3.7 s at 92,672 and 7.5 s at 131,072 at
2,000 bits. Every other took at most 0.12 s to 2^13, and the circular and
hyperbolic functions of a large angle alone are `check_angle`'s.

### Results: `e^z` of a large imaginary part, the slowest call

| Precision | `e^(2^s i)`, `s` = 4,096 | 8,192 | `e^(1 + 2^s i)`, `s` = 4,096 | 8,192 |
| --- | --- | --- | --- | --- |
| 8,192 bits | 0.10 s | -- | 0.18 s | -- |
| 16,384 bits | -- | -- | 0.30 s | 0.75 s |
| 32,768 bits | 0.57 s | 1.67 s | 0.91 s | 2.26 s |
| 65,536 bits | 2.50 s | 5.25 s | 2.73 s | 5.54 s |

The time grows with the part and the precision, not the spread: at 2^16
bits a part beside one takes a second from about `2^1448` on, at 2^15 bits
from `2^5792`, and at 8,192 bits, where `check_angle` admits a part below
`2^8192`, 0.53 s at most. MPC's sine and cosine of `2^8192 + i` at 2^16
bits took 12 to 19 ms, so the reduction `e^z` asks is not the sine's.

### Results: the power of a real base by a large imaginary part, run 4

With `s` the binades of the exponent's imaginary part and `p` the
precision, one call's time follows the product `(s + 1) p` -- the count
the bound was first set by; "the turn, runs 4 to 6" below counts the turn
of `w ln z` instead, as `number::check_turn` now does:

| Base | First past 1 s | Slowest within `2^25` | Slowest within `2^26` |
| --- | --- | --- | --- |
| `e`, rounded | 1.20 s: `s` = 2,048 at 46,333 bits, 2.8 times `2^25` | 0.31 s | 0.58 s |
| 2 | 1.17 s: `s` = 2,048 at 46,333 bits, 2.8 times | 0.39 s | 0.75 s |
| 10 | 1.01 s: `s` = 1,448 at 55,083 bits, 2.4 times | 0.41 s | 0.73 s |
| 1/2 | 1.02 s: `s` = 1,024 at 2^16 bits, 2.0 times | 0.37 s | 0.72 s |
| -2 | none: at most 0.12 s | 0.12 s | 0.12 s |

A negative base's power by `+-2^s i` has the modulus `e^(-+pi 2^s)`,
which overflows or underflows at once. Run 5 found the real bases alike:
`e` first past a second at 1.02 s, `s` = 2,048 at 46,333 bits, 2.8 times
`2^25`, and at most 0.30, 0.39, 0.39 and 0.37 s within `2^25` of `e`, 2, 10
and 1/2. Of the bases off the axis:

| Base | Answered | Slowest answered | Slowest left unanswered |
| --- | --- | --- | --- |
| `e + 2^-64 i` | 2,340 of 3,600 | 0.094 s: `s` = 16 at 2^16 bits | 0.003 s |
| `e + 2^-8000 i` | 540 of 3,600 | 0.081 s: `s` = 16 at 2^16 bits | 0.005 s |
| `1 + 2i` | 2,808 of 3,600 | 0.098 s: `s` = 16 at 55,083 bits | 0.000 s |
| `-2 + 2^-64 i` | 2,808 of 3,600 | 0.077 s: `s` = 16 at 2^16 bits | 0.000 s |
| `2i` | 3,600 of 3,600 | 0.099 s: `s` = 45 at 2^16 bits | -- |

A base just off the positive axis keeps a real base's modulus and its
turn; the crate now answers its power by a part of `2^16`, and by one
beyond `2^18` only where the modulus lies beyond the range, at once.

### Results: the turn, runs 4 to 6

With the turn's integer bits times the precision as the count, one call's
time follows it, but not alike for every base:

| Powers | First past 1 s | Slowest within `2^23` | Within `2^24` | Within `2^25` |
| --- | --- | --- | --- | --- |
| `e^z`, run 4 / run 5 | 2.8 times `2^25` | 0.13 s | 0.17 s | 0.31 s |
| `2^z` | 2.8 times | 0.18 s | 0.30 s | 0.52 s |
| `10^z` | 2.4 times | 0.17 s | 0.23 s | 0.41 s |
| `(1/2)^z` | 2.0 times | 0.17 s | 0.27 s | 0.49 s |
| `(2i)^z`, modulus kept | 0.71 times | 0.40 s | 0.54 s | 1.04 s |
| `(-2)^z`, modulus kept | 0.71 times | 0.40 s | 0.53 s | 1.04 s |
| `((1 + 2^-40) i)^z`, modulus kept | 0.79 times | 0.47 s | 0.77 s | 1.14 s |
| `(-1 - 2^-40)^z`, modulus kept | 0.67 times | 0.49 s | 0.76 s | 1.12 s |
| the four, modulus `e^(2^32)` | 2.1 to 2.9 times | 0.22 s | 0.35 s | 0.51 s |
| `(-2)^z` and `(2i)^z` by `+-2^s i`, runs 4 and 5 | none | 0.13 s | 0.13 s | 0.13 s |

A modulus beyond MPFR's default range is no escape: MPC's power widens the
range to its greatest, about `2^(+-2^62)` (mpc-1.3.1 `src/pow.c`), and of
`R = 2^32` the calls took up to 7.5 s at larger turns. By `+-2^s i` alone
the modulus `e^(-+2^s arg z)` lies beyond even that range, and MPC answers
at once.

### Results: the bounds' breaker

The calls `without_the_bound_a_call_beyond_it_outlasts_the_moment` holds
past the moment, run 3: `sqrt(1 - 2^-32768 i)` at 2,000 bits 2.4 s,
`(-1 - 2^-32768 i)^-2` at 2,000 bits 3.3 s, `acos(2^46336 + i)` at two
bits 2.8 s, `sin(1 - 2^-2097152 i)` at 200 bits 2.7 s, and
`atan(2^92672 i)` at 2,000 bits 3.7 s; and archreview-r186's, at 2,000
bits but the last: `sqrt(1 + 2^-1000000 i)` no answer in 200 s,
`(1 + 2^-1000000 i)^-2` past 120 s, `asin(-1 + 2^-1000000 i)` 10.45 s,
`e^(1 + 2^65535 i)` at 2^16 bits 75 s; and of run 6, a power that keeps
its modulus, `(2i)^(a + 2^2048 i)` at 2^16 bits 4.1 s. The powers that
keep their modulus have a property of their own beside the spread's,
`every_power_that_keeps_its_modulus_the_turn_admits_answers_within_two_moments`,
which draws `(2i)^z` and `(-2)^z` of `b = +-2^s`, `s` from a sixteenth
of the turn's bound at the precision to about 54 times it, below the
precision less 48 bits: a quarter beyond the bound run 6 measured 0.4 to
0.5 s, within twice the moment, and from eight times it about 2 s and
more at 2^16 bits, so that a loosened count of the turn is caught.

### What follows

6. **`ARGUMENT_SPREAD = 2^13`.** The square and cube roots, the powers of
   a complex argument and by it, the exponential, a power by an integer but
   -1, 0, 1 and 2, the circular and hyperbolic functions and their
   inverses, of an argument whose parts lie beyond 2^13 binades apart, are
   refused as an operand too large before MPC is asked; at the bound one
   call took at most 0.92 s, within the moment. That call, MPC's general
   power by the float two, set the bound; the Calculator asks it now only
   of an exponent that is inexact and rounds to two, and of every call it
   makes of a typed function or power the slowest at the bound, `acosh`,
   took 0.46 s. Nothing a person needs is
   lost: parts 2^13 binades apart are one 10^2,466 times the other. A power
   by -1, 0, 1 or 2 as a superscript writes it is not refused: MPC takes
   it at once (mpc-1.3.1 `src/pow_ui.c`), the reciprocal bounded as a
   quotient; `z^2` with a real integer exponent is such a power too, and
   MPC's general power by a real exponent is bounded. The bound is
   measured on MPC 1.3.1 and again when the linked MPC changes, as
   `QUOTIENT_SPREAD` is.
7. **The logarithm needs no bound.** Its real part is now the crate's own
   (roadmap M12.113), so the 1.0 s at 2^16 of the amendment of 2026-12-25
   is gone: no call past 0.01 s to 2^29.
8. **The inverse tangent of an imaginary number is bounded alike**: `2^s
   i` refused for `s` beyond 2^13 (`number::check_imaginary_spread`).
9. **`TURN_BITS = 2^23`.** A power `z^w` whose turn, the integer bits of
   `Im(w ln z)`, times the precision pass 2^23, of a modulus `e^Re(w ln
   z)` within the range MPC's power works in, `|Re(w ln z)|` below `2^62`,
   is refused as an operand too large (`number::check_turn`): a binade
   below the first second of the slowest bases, at most 0.49 s within it.
   It was 2^25, set on the real bases alone (run 4), until the review of
   the second fixes found the exponents that keep the modulus of a base on
   another axis (run 6). At 2^16 bits a turn of at most 128 integer bits
   is admitted, at 2^13 bits of 1,024; beyond the widened range the power
   is an infinity or a zero at once and is not refused. `e^z` by MPC's own
   exponential, the coordinator's ruling on archreview-r186 R186-6
   (roadmap M12.127, block 05-evaluationdeadline), is measured again after
   it.
