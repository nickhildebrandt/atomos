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
- `the_other_complex_functions_time_over_the_spread_of_their_argument`:
  each other complex function the Calculator calls, of `2^e + i` and of `1
  + 2^-e i` for `e` from 2^4 to 2^29, at 2,000 bits, the row ending as
  above (run 2).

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
