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
