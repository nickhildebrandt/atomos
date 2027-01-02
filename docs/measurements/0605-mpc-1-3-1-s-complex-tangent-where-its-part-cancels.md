# 0605 -- MPC 1.3.1's complex tangent where its part cancels

**Date:** 2027-01-01
**Question:** Does MPC 1.3.1, the MPC Debian 13 ships and the Calculator
links, give a wrong value of `tan(x + yi)` or `tanh(y + xi)` where `|y|`,
the part the function cancels in, lies between 2 and the Calculator's
bound `budget::TANGENT_PART` = 2^16, which it admits, at 2 to 8,192 bits?
MPC 1.4.0 changed `src/tan.c` for a large imaginary part, and the
Calculator is to ship on 1.3.1 until roadmap M24.73 builds MPC from its
release (D-20261230-0806-9, archreview-r140 R140-7 (c)). Where an input is
wrong, MPC 1.4.1 is to come back before the Calculator ships.
**Answer:** **No wrong value in the region.** 38,208 calls -- 19,104 of
each function, at 2,137 precisions from 2 to 8,192 bits, `|y|` in every
binade from 2^1 to 2^15 and at 2^16 itself -- each part equal to its
correctly rounded value, as an oracle outside GMP's lineage (mpmath on its
pure-Python backend) settles it at two working precisions. The sources
say why: between 1.3.1 and 1.4.1 the computation `mpc_tan` makes --
`mpc_sin_cos`, `mpc_div`, the error bounds of its loop -- is the same.
Of what changed, one test is reached in the region, the one that takes
the imaginary part as `+-1`, and both releases' forms of it lie within
the bound the source proves; the rest is reached only where the real part
rounds to zero in the loop (1.4.1 rounds it there at once, 1.3.1 widens
the loop: the slowness of
[measurement 0233](0233-the-calculator-s-uncancellable-calls.md); four of
the rows MPC's tests gained after 1.3.1, `|y|` 2^21 to 2^23, come out
right on 1.3.1 in 18 to 62 s) and where `mpc_div`'s quotient overflows
MPFR's widest exponent range. **The class is met beyond the region:** for
`|y|` from about 2^60.47 to 2^61.47, 1.3.1 returns an infinite imaginary
part where `+-1` is the value (`tan(0x1.870846p-1 + 0x1.386458p+61 i)`
at 24 bits is `0 + inf i`, a row MPC's `tests/tan.dat` gained after
1.3.1); `tanh` likewise with its real part. The Calculator refuses every
part beyond 2^16, so no person meets it there; a caller of the crate that
does not bound the part does.

---

## Input and hardware

- **Libraries:** `libmpc3` 1.3.1-1+b3, `libmpfr6` 4.2.2-1, `libgmp10`
  6.3.0+dfsg-3, as Debian 13 ships them; `ldd` of the driver names
  `/lib/x86_64-linux-gnu/libmpc.so.3`.
- **The calls:** through `atomos-multiprecision`'s own
  `Complex::tangent` and `Complex::hyperbolic_tangent`, as the Calculator
  asks them: a driver built as an example of the crate, tree develop
  0c22042ea20 with the driver added, Rust 1.101.0, the workspace's
  release profile. It reads each operand's parts with `Float::read` at
  the row's precision, builds the operand with
  `Complex::with_rounded_parts`, calls the function at the same precision
  and writes both parts with `Float::to_hexadecimal` and the call's time.
- **The oracle:** Python 3.13.5, mpmath 1.3.0, `MPMATH_NOGMPY=1` (its
  backend `python`: no GMP below it). Each part by the formula in which no
  subtraction loses digits where `|y| >= 2`:
  `tan(x + yi) = [sin 2x + i sinh 2y] / [cos 2x + cosh 2y]`, and
  `tanh(y + xi) = [sinh 2y + i sin 2x] / [cosh 2y + cos 2x]`, the operand's
  parts exact, at `2p + 256` bits and then at `3p + 1024`, `6p + 4096` and
  `12p + 16384` as needed: a part's value rounded to `p` bits, nearest,
  ties to even, is settled where the working value moved by `2^-(w-16)`
  of itself either way rounds alike, at two working precisions in a row
  alike. Beside it, mpmath's own `tan` and `tanh` at `2p + 80` bits
  (archreview-r161's oracle) had to agree wherever both settle; they did
  in every row.
- **Hardware:** the Azure build VM `atomos-build12`, AMD EPYC 9V45, 64
  processors, 251 GiB, Debian 13, Linux 6.12.123+deb13-amd64, its work
  disk a RAID of local NVMe disks (no call reads it), shared with other
  lanes' work: a load of 94 on 64 processors when the main run began, and
  the run's own 64 shards beside it.

## The grid

Five sets, each drawn by Python's `random.Random` from a seed that names
the set and its shard, sixteen shards a set; `x` is drawn at the row's
precision, 60 % with its exponent in [-20, 8], 20 % in [9, 40], 20 % in
[-200, -21], random sign; the sign of `y` is random.

| Set | Rows | What it aims at |
| --- | --- | --- |
| band | 7,080 | 59 precisions (every one from 2 to 17, and 23, 24, 31 to 33, 47, 52 to 54, 63 to 65, 100, 112, 113, 127 to 129, 200, 255 to 257, 500, 511 to 513, 777, 1000, 1023 to 1025, 1500, 2000, 2047 to 2049, 3000, 4095 to 4097, 6000, 8191, 8192); at each, 60 rows a function with `|y|` uniform in [p/4, 2p + 16]: where the imaginary part's distance from `+-1`, about `4 e^(-2|y|)`, is near the half unit of the last place (`2.885 |y|` about `p`) |
| edge | 13,136 | the same precisions; `|y|` at each power of two from 2 to 2^15 and each neighbour float, at 1.3.1's test for taking the imaginary part as `+-1` (`2^EXP(y) >= p + 2`) and 1.4.1's (`|y| >= p/2 + 2`) and their neighbours, either sign |
| quarter | 2,832 | the same precisions; `x` at or within two units of the float nearest `k pi / 2`, `k` in {1, 2, 3, 4, 5, 7, 11, 31, 100, 163, 1000, 65537}, where `sin 2x` nearly vanishes, the real part is smallest and `cos 2x` is near `+-1`; `|y|` log-uniform in [2, 2^16) or in the band |
| random | 12,800 | precision log-uniform in [2, 8192] (2,137 distinct precisions over the sets), `|y|` log-uniform in [2, 2^16) |
| top | 2,360 | the same 59 precisions; `|y|` 2^16, the largest part the Calculator admits (seven rows in ten), or the float below it |

Rows by precision and `|y|`, the first four sets (the fifth, `top`, adds
2,360 rows at `|y|` of 2^16 or just below):

| Precision | `|y|` in [2, 2^4) | [2^4, 2^8) | [2^8, 2^12) | [2^12, 2^16) | All |
| --- | --- | --- | --- | --- | --- |
| 2-16 | 2,722 | 2,877 | 1,720 | 1,679 | 8,998 |
| 17-128 | 1,656 | 4,885 | 1,912 | 1,813 | 10,266 |
| 129-1024 | 1,163 | 2,393 | 3,278 | 1,578 | 8,412 |
| 1025-4096 | 799 | 1,029 | 2,478 | 1,298 | 5,604 |
| 4097-8192 | 346 | 490 | 769 | 963 | 2,568 |

Every precision of archreview-r161's run (strand Q3, `atomos-build8`,
develop 3bf724a9e80, the same libraries and oracle backend: 16,234
tangents and 16,550 hyperbolic tangents at 20 precisions, 2 to 11, 24, 53,
64, 113, 200, 500, 1000, 2000, 4096 and 8192 bits, `|y|` log-uniform in
[1, 2^16] and 2 % exactly 2^16, all correctly rounded) is among the
sets' 59. Q3 settled each part at one working precision, `2p + 80`; its
verdict agrees, and this grid's stands without it.

## Results

| Set | Rows | Correctly rounded | Wrong | Unsettled | The two oracles apart |
| --- | --- | --- | --- | --- | --- |
| band | 7,080 | 7,080 | 0 | 0 | 0 |
| edge | 13,136 | 13,136 | 0 | 0 | 0 |
| quarter | 2,832 | 2,832 | 0 | 0 | 0 |
| random | 12,800 | 12,800 | 0 | 0 | 0 |
| top | 2,360 | 2,360 | 0 | 0 | 0 |

The slowest call by `|y|`: 0.07 s below 2^4, 0.05 s in [2^4, 2^8), 0.31 s
in [2^8, 2^12), 2.9 s in [2^12, 2^16) (`tanh` at 13 bits, `|y|` in
[2^15, 2^16)), 0.89 s at 2^16 or the float below it (a run of its own
at a load of 0.9 a processor). These times are the loaded machine's with 64 shards of the
run beside each call, no measure of the moment: measurement 0233 states
the time, and M24.73 measures it again on MPC 1.4.1.

**The first run of the same grid (the same day) is no verdict.** It
settled a part by one working precision, `p + 64`, and named 8 rows
wrong, all at 6,000 bits, `|y|` 1024 and its neighbours: there mpmath
1.3.0's `cosh` and `sinh` of 2048 at 6,064 bits are off by `2^-5909` of
themselves (a relative error; each is about 2^2954), 155 bits short of
6,064, where the formula at 12,200, 30,000 and 60,000 bits gives MPC's
value to the bit. Its 8 unsettled rows had `x` of 0 at 2 bits, MPC's
exact case, which the grid now draws again. Two precisions in a row must
now agree.

## The sources

`mpc-1.3.1.tar.gz` (SHA-256 `ab642492...c759b8`) and `mpc-1.4.1.tar.xz`
(`91204cd3...73e931`, the pin of the recipe of commit 2d2b97505a7), read
on `atomos-build12`:

- `src/sin_cos.c` differs by a debugging macro alone, `src/div.c` by the
  division-by-zero flag of a zero divisor and a comment:
  `mpc_tan`'s sine, cosine and quotient are computed alike.
  `src/tanh.c` is the same: `tanh z = -i tan(iz)`.
- `src/tan.c`: `tan_re_cmp_zero`, reached only where the quotient's real
  part is zero at the loop's precision, now rounds the real part at once
  where 1.3.1 returned "undecided" and widened the loop -- the
  slowness; a quotient whose imaginary part is infinite now goes to the
  branch that answers `+-i`; the test that takes the imaginary part as
  `+-1` is `|y| >= p/2 + 2` where it was `2^EXP(y) >= p + 2`, both within
  the error bound the comment proves (`|Im - 1| < 4 e^(-2|y|)`).
- `tests/tan.dat` and `tests/tanh.dat` gain nine and six rows, "slow in
  MPC 1.3.1", `|y|` from 2^21 to 2^61. 1.4.1's `NEWS` has no entry for
  1.4.0. Four of them, at `|y|` 2^21 to 2^23, run on 1.3.1 through the
  driver, give the values the file states, in 18.1, 51.2, 53.4 and 61.9 s.

`mpc_div` divides by the divisor's norm, about `e^(2|y|)/4`, which
overflows MPFR's widest exponent range (`2^62 - 1`) where `|y| >
2^61 / log2(e)`, about 2^60.47, and so does the dividend's product with
the divisor's conjugate (`src/div.c:302-329`, whose own FIXME says the
code "is wrong" where both overflow, "since after division by the norm,
we might end up with finite real and/or imaginary parts");
`mpc_sin_cos` itself overflows, which 1.3.1 answers rightly, where `|y| >
2^62 ln 2`, about 2^61.47. Between, 1.3.1 gives the infinite imaginary
part. Run through the same driver at 24 bits, `x` = `0x1.870846p-1`:

| `|y|` | `tan(x + yi)` | `tanh(-y + xi)` |
| --- | --- | --- |
| 2^60 | `0 + 1 i` | `-1 + 0 i` |
| `0x1.6p+60` (2^60.46) | `0 + 1 i` | `-1 + 0 i` |
| `0x1.7p+60` (2^60.52) | `0 + inf i` | `-inf + 0 i` |
| `0x1.8p+60` | `0 + inf i` | `-inf + 0 i` |
| `0x1.386458p+61` (the row of `tests/tan.dat`) | `0 + inf i` | `inf + 0 i` (`+y`) |
| 2^61 | `0 + inf i` | `-inf + 0 i` |
| `0x1.6p+61` (2^61.46) | `0 + inf i` | `-inf + 0 i` |
| `0x1.7p+61` (2^61.52) | `0 + 1 i` | `-1 + 0 i` |
| 2^62 | `0 + 1 i` | `-1 + 0 i` |

Each call took under a millisecond.

## What follows

1. **The Calculator may ship on MPC 1.3.1 as far as its tangents'
   values go:** within `TANGENT_PART` no wrong value was found, and the
   sources give none to find there. M24.73 builds MPC 1.4.1 from its
   release with the other core libraries.
2. **`atomos-multiprecision` says the class** on `Complex::tangent` and
   `Complex::hyperbolic_tangent`: on MPC 1.3.1, an infinite part where
   `+-1` is right for a part from about 2^60.47 to 2^61.47 -- which the
   accuracy line above it, correctly rounded, does not hold for.
3. **When the crate links MPC 1.4.1**, the rows of the last table are
   the named cases to hold, and `TANGENT_PART` is measured again, as
   `budget.rs` says.
4. **An oracle's one working precision is no proof:** mpmath 1.3.0
   loses bits in `cosh` and `sinh` of a large argument, so a value is
   settled only where two precisions agree -- the rule
   `crates/atomos-multiprecision/tests/fixtures/rounding/make-fixtures.py`
   already keeps. Its table holds tangents of parts below 2^3 only.

## Reproducing it

On a build VM with the libraries above and `python3-mpmath`, from the
tree's root, with `crates/atomos-multiprecision/examples/mpcprobe.rs`,
`mpcprobe/probe.py` and `mpcprobe/run.sh` as below and `CARGO_TARGET_DIR`
set: `bash mpcprobe/run.sh` runs the first four sets (about 3 minutes on
64 processors), `PROBE_SETS=top PROBE_TAG=-top bash mpcprobe/run.sh` the
fifth. Each shard writes its cases, the driver's answers and the check's
`ROW`, `WRONG` and `ORACLE-DIFF` lines under `$CARGO_TARGET_DIR`; the
summary goes to the standard output. The calls beyond the region are
rows of the same form (`id`, `ctan` or `ctanh`, `24`, the parts in
`Float::read`'s text) given to the driver alone.

The driver:

```rust
//! Measurement 0605's driver (mpcrecipe, step 1): tan and tanh through
//! the crate's own calls, as the Calculator asks them.
//! stdin `id\top\tp\ta\tb` (op = ctan | ctanh, a and b exact hexadecimal
//! texts of p-bit floats) -> stdout `id\tre\tim\tns`.
use std::io::{BufRead, Write};
use std::time::Instant;

use atomos_multiprecision::{Complex, Float};

fn one(line: &str) -> Option<String> {
    let f: Vec<&str> = line.split('\t').collect();
    let (id, op, p, a, b) = (f.first()?, f.get(1)?, f.get(2)?, f.get(3)?, f.get(4)?);
    let p: u32 = p.parse().ok()?;
    let z = Complex::with_rounded_parts(p, &Float::read(a, p).ok()?, &Float::read(b, p).ok()?);
    let start = Instant::now();
    let w = match *op {
        "ctan" => z.tangent(p),
        "ctanh" => z.hyperbolic_tangent(p),
        _ => return None,
    };
    let ns = start.elapsed().as_nanos();
    Some(format!(
        "{id}\t{}\t{}\t{ns}",
        w.real().to_hexadecimal(),
        w.imaginary().to_hexadecimal()
    ))
}

fn main() {
    let stdin = std::io::stdin();
    let mut out = std::io::stdout().lock();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        let text = one(&line).unwrap_or_else(|| format!("{}\tSKIP", line.split('\t').next().unwrap_or("")));
        if writeln!(out, "{text}").is_err() || out.flush().is_err() {
            break;
        }
    }
}
```

The probe and its oracle:

```python
#!/usr/bin/python3 -I
# Measurement 0605 (mpcrecipe, step 1): the differential of tan(x+yi) and
# tanh(y+xi), |y| in [2, 2^16], 2..8192 bits, where archreview-r161 Q3's grid is thin,
# through atomos-multiprecision's own calls (examples/mpcprobe.rs) against mpmath on its
# pure-Python backend.
#   env
#   gen <set> <seed> <shard> <shards>   set = band | edge | quarter | random | top
#   check <cases> <outs>                CLASS lines per row class, TOTAL
#   times <check files...>
# Oracle: each part by the per-part formula (no cancellation for |y| >= 2)
#   tan(x+iy)  = [sin 2x + i sinh 2y] / [cos 2x + cosh 2y]
#   tanh(y+ix) = [sinh 2y + i sin 2x] / [cosh 2y + cos 2x]
# at 2p + 256 bits and up to 12p + 16384, a part settled where two precisions in a row
# decide its p-bit rounding alike; beside it mpmath.tan / mpmath.tanh at 2p + 80 (Q3's
# oracle), whose disagreement is reported as ORACLE-DIFF.
import math
import os
import random
import sys
from fractions import Fraction as F

import mpmath

sys.set_int_max_str_digits(0)

BAND_PRECS = list(range(2, 17)) + [17, 23, 24, 31, 32, 33, 47, 52, 53, 54, 63, 64, 65, 100, 112, 113,
                                   127, 128, 129, 200, 255, 256, 257, 500, 511, 512, 513, 777, 1000,
                                   1023, 1024, 1025, 1500, 2000, 2047, 2048, 2049, 3000, 4095, 4096,
                                   4097, 6000, 8191, 8192]
YMAX = F(2) ** 16


def rnd(x, p):
    """x (Fraction, nonzero) to the nearest p-bit binary float, ties to even."""
    s = -1 if x < 0 else 1
    x = abs(x)
    e = x.numerator.bit_length() - x.denominator.bit_length()
    if F(2) ** e > x:
        e -= 1
    if F(2) ** (e + 1) <= x:
        e += 1
    sh = p - 1 - e
    m = x * (F(2) ** sh)
    q = m.numerator // m.denominator
    r = m - q
    if r > F(1, 2) or (r == F(1, 2) and q % 2 == 1):
        q += 1
    return s * F(q) / (F(2) ** sh)


def ulp(x, p):
    """The p-bit ulp of the p-bit float x (nonzero)."""
    x = abs(x)
    e = x.numerator.bit_length() - x.denominator.bit_length()
    if F(2) ** e > x:
        e -= 1
    return F(2) ** (e + 1 - p)


def hexfloat(v):
    """An exact text of a binary float value for Float::read."""
    if v == 0:
        return "0"
    s = "-" if v < 0 else ""
    v = abs(v)
    k = 0
    while (v * (F(2) ** k)).denominator != 1:
        k += 1
    n = int(v * (F(2) ** k))
    E = -((-k) // 4)
    M = n << (4 * E - k)
    return f"{s}{M:x}@{-E}"


def parse_out(t):
    """to_hexadecimal's text -> (kind, Fraction or None)."""
    if t.lower() == "@nan@":
        return ("nan", None)
    neg = t.startswith("-")
    u = t[1:] if neg else t
    if u == "0":
        return ("zero", F(0))
    if u.lower() == "@inf@":
        return ("inf", None)
    digits, e = u.split("@")
    first, _, rest = digits.partition(".")
    mant = int(first + rest, 16)
    v = F(mant) * (F(16) ** (int(e) - len(rest)))
    return ("num", -v if neg else v)


def mpf_exact(x):
    with mpmath.workprec(max(64, x.numerator.bit_length() + x.denominator.bit_length() + 8)):
        return mpmath.mpf(x.numerator) / x.denominator


def frac_of(v):
    sign, man, exp, _bc = v._mpf_
    x = F(int(man)) * (F(2) ** int(exp)) if exp >= 0 else F(int(man), 2 ** int(-exp))
    return -x if sign else x


def decided(v, p, wp, slack):
    """The p-bit rounding of v (an mpf within 2^-(wp-slack) relative), or None."""
    x = frac_of(v)
    if x == 0:
        return None
    eps = F(1, 2 ** (wp - slack))
    lo, hi = rnd(x * (1 - eps), p), rnd(x * (1 + eps), p)
    return lo if lo == hi else None


def rf(r, p, lo, hi):
    """A random p-bit float of binary exponent in [lo, hi], random sign."""
    m = r.randrange(1 << (p - 1), 1 << p)
    return F(r.choice([1, -1])) * F(m) * F(2) ** (r.randint(lo, hi) - p)


def in_region(y):
    return 2 <= abs(y) < YMAX


def small_x(r, p):
    c = r.random()
    if c < 0.6:
        return rf(r, p, -20, 8)
    if c < 0.8:
        return rf(r, p, 9, 40)
    return rf(r, p, -200, -21)


def quarter_x(r, p):
    """A p-bit float at or a few ulps from the nearest to k*pi/2, where sin 2x nearly vanishes."""
    k = r.choice([1, 2, 3, 4, 5, 7, 11, 31, 100, 163, 1000, 65537])
    with mpmath.workprec(p + 200):
        t = frac_of(k * mpmath.pi / 2)
    x = rnd(t, p)
    x += r.randint(-2, 2) * ulp(x, p)
    if x == 0:
        # a pure imaginary operand: MPC's own exact case, no cancellation (run 1, 2 bits)
        return quarter_x(r, p)
    return rnd(x, p) * r.choice([1, -1])


def y_in(r, p, lo, hi):
    """A p-bit float with |y| in [lo, hi] (Fractions), uniform, random sign; None if none."""
    lo, hi = max(lo, F(2)), min(hi, YMAX)
    for _ in range(50):
        t = lo + (hi - lo) * F(r.randrange(1 << 40), 1 << 40)
        y = rnd(t, p)
        if in_region(y):
            return y * r.choice([1, -1])
    return None


def y_log(r, p):
    """A p-bit float with |y| in [2, 2^16), log-uniform, random sign."""
    while True:
        t = F(2) ** r.randint(1, 15) * (1 + F(r.randrange(1 << 40), 1 << 40))
        y = rnd(t, p)
        if in_region(y):
            return y * r.choice([1, -1])


def edge_ys(p):
    """The |y| edges: powers of two and their neighbours, 2^16's lower neighbour, and
    MPC 1.3.1's (2^EXP(y) >= p + 2) and 1.4.1's (|y| >= p/2 + 2) shortcut thresholds."""
    out = []
    for e in range(1, 17):
        v = F(2) ** e
        out += [v, v - ulp(v, p) / 2, v + ulp(v, p)]
    for t in (F(p + 2, 2), F(p, 2) + 2, F(p + 3, 2), F(p, 2)):
        v = rnd(t, p)
        out += [v, v - ulp(v, p), v + ulp(v, p)]
    return sorted({v for v in out if in_region(v) and rnd(v, p) == v})


def emit(out, cid, op, p, x, y):
    a, b = (x, y) if op == "ctan" else (y, x)
    out.write(f"{cid}\t{op}\t{p}\t{hexfloat(a)}\t{hexfloat(b)}\n")


def gen(kind, seed, shard, shards):
    r = random.Random(f"{kind}-{seed}-{shard}")
    out = sys.stdout
    i = 0
    if kind == "random":
        for _ in range(int(os.environ.get("PROBE_RANDOM_ROWS", "400"))):
            p = max(2, min(8192, int(round(2 ** r.uniform(1, 13)))))
            for op in ("ctan", "ctanh"):
                emit(out, f"{kind}{seed}.{shard}-{i}", op, p, small_x(r, p), y_log(r, p))
                i += 1
        return
    for pi_, p in enumerate(BAND_PRECS):
        if pi_ % shards != shard:
            continue
        for op in ("ctan", "ctanh"):
            if kind == "band":
                # |y| where Im's distance from +-1 is about the p-bit half ulp: 2.885|y| ~ p
                for _ in range(int(os.environ.get("PROBE_BAND_ROWS", "60"))):
                    y = y_in(r, p, F(p, 4), F(2 * p + 16))
                    if y is not None:
                        emit(out, f"{kind}{seed}.{p}-{i}", op, p, small_x(r, p), y)
                        i += 1
            elif kind == "edge":
                for y in edge_ys(p):
                    for s in (1, -1):
                        emit(out, f"{kind}{seed}.{p}-{i}", op, p, small_x(r, p), s * y)
                        i += 1
            elif kind == "top":
                # the Calculator's own bound: TANGENT_PART = 2^16 is admitted, beyond it refused
                for _ in range(int(os.environ.get("PROBE_TOP_ROWS", "20"))):
                    y = YMAX if r.random() < 0.7 else YMAX - ulp(YMAX, p) / 2
                    emit(out, f"{kind}{seed}.{p}-{i}", op, p, small_x(r, p), y * r.choice([1, -1]))
                    i += 1
            elif kind == "quarter":
                for _ in range(int(os.environ.get("PROBE_QUARTER_ROWS", "24"))):
                    y = y_log(r, p) if r.random() < 0.5 else y_in(r, p, F(p, 4), F(2 * p + 16))
                    if y is not None:
                        emit(out, f"{kind}{seed}.{p}-{i}", op, p, quarter_x(r, p), y)
                        i += 1


def formula(op, x, y, wp):
    """(Re, Im) of tan(x+iy) or tanh(y+ix), x and y exact, at wp bits."""
    with mpmath.workprec(wp):
        tx, ty = mpf_exact(2 * x), mpf_exact(2 * y)
        s, c = mpmath.sin(tx), mpmath.cos(tx)
        sh, ch = mpmath.sinh(ty), mpmath.cosh(ty)
        d = c + ch
        return (s / d, sh / d) if op == "ctan" else (sh / d, s / d)


def expect(op, p, x, y):
    """Each part's p-bit rounding by the formula: settled where two working precisions
    in a row decide it alike (run 1: mpmath's cosh and sinh of 2048 at 6064 bits were
    off by 2^-5909 of themselves, relative, so one precision's own decision is no proof);
    None where unsettled."""
    parts = [None, None]
    last = [None, None]
    for wp in (2 * p + 256, 3 * p + 1024, 6 * p + 4096, 12 * p + 16384):
        vals = formula(op, x, y, wp)
        for j in range(2):
            if parts[j] is None:
                now = decided(vals[j], p, wp, 16)
                if now is not None and now == last[j]:
                    parts[j] = now
                last[j] = now
        if None not in parts:
            break
    return parts


def second(op, p, x, y):
    """Q3's oracle: mpmath's own complex tan / tanh at 2p + 80 bits."""
    wp = 2 * p + 80
    with mpmath.workprec(wp):
        if op == "ctan":
            v = mpmath.tan(mpmath.mpc(mpf_exact(x), mpf_exact(y)))
        else:
            v = mpmath.tanh(mpmath.mpc(mpf_exact(y), mpf_exact(x)))
    return [decided(v.real, p, wp, 20), decided(v.imag, p, wp, 20)]


def check(cases, outs):
    got = {}
    with open(outs) as fh:
        for line in fh:
            f = line.rstrip("\n").split("\t")
            got[f[0]] = f[1:]
    total = {}
    for line in open(cases):
        cid, op, ps, a, b = line.rstrip("\n").split("\t")
        p = int(ps)
        A, B = parse_out(a)[1], parse_out(b)[1]
        x, y = (A, B) if op == "ctan" else (B, A)
        g = got.get(cid)
        cls = "PASS"
        ns = -1
        if g is None or g[0] == "SKIP" or len(g) < 3:
            cls = "MISSING"
        else:
            ns = int(g[2])
            exp = expect(op, p, x, y)
            q3 = second(op, p, x, y)
            gv = [parse_out(g[0]), parse_out(g[1])]
            for j in range(2):
                if exp[j] is None:
                    cls = "UNDECIDED" if cls == "PASS" else cls
                    continue
                if q3[j] is not None and q3[j] != exp[j]:
                    print("ORACLE-DIFF", cid, op, p, a, b, "part", j, hexfloat(exp[j]), hexfloat(q3[j]))
                    cls = "ORACLE-DIFF" if cls == "PASS" else cls
                if gv[j][0] != "num" or gv[j][1] != exp[j]:
                    cls = "WRONG"
            if cls == "WRONG":
                print("WRONG", cid, op, p, a, b, "got", g[0], g[1], "exp",
                      [hexfloat(e) if e is not None else None for e in exp], "ns", ns)
        ybits = abs(y).numerator.bit_length() - abs(y).denominator.bit_length()
        print("ROW", cid, op, p, ybits, cls, ns)
        total[cls] = total.get(cls, 0) + 1
    print("TOTAL", " ".join(f"{c}={n}" for c, n in sorted(total.items())))


def times(files):
    t = {}
    for fn in files:
        for line in open(fn):
            f = line.split()
            if f and f[0] == "ROW" and int(f[6]) >= 0:
                key = (f[2], int(f[4]), int(f[3]))
                t.setdefault(key, []).append(int(f[6]))
    worst = sorted(((max(v), k) for k, v in t.items()), reverse=True)[:12]
    for m, k in worst:
        print("SLOWEST", k[0], "y_exp", k[1], "prec", k[2], "max_s", round(m / 1e9, 3), "n", len(t[k]))
    print("ROWS", sum(len(v) for v in t.values()), "max_s", round(max(m for m, _ in worst) / 1e9, 3) if worst else None)


def env():
    print("PY", sys.version.split()[0], "MPMATH", mpmath.__version__, "BACKEND", mpmath.libmp.BACKEND,
          "MPMATH_NOGMPY", os.environ.get("MPMATH_NOGMPY", "unset"))


if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "env":
        env()
    elif cmd == "gen":
        gen(sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5]))
    elif cmd == "check":
        check(sys.argv[2], sys.argv[3])
    elif cmd == "times":
        times(sys.argv[2:])
    else:
        sys.exit(2)
```

The run:

```sh
#!/bin/bash
# Measurement 0605 (mpcrecipe, step 1), from the tree's root: the differential
# of probe.py against examples/mpcprobe.rs (atomos-multiprecision, Debian's MPC 1.3.1).
set -u
B=$PWD
O=$CARGO_TARGET_DIR/mpcprobe-out${PROBE_TAG:-}
rm -rf "$O"
mkdir -p "$O"
CAP="prlimit --as=8589934592:unlimited --"
SHARDS=${PROBE_SHARDS:-16}
export MPMATH_NOGMPY=1
START=$(date +%s)
echo "== E0 host $(hostname) nproc $(nproc) head $(git rev-parse HEAD) $(date +%T) load $(cat /proc/loadavg)"
for p in python3-mpmath python3-gmpy2 python3 libgmp10 libmpfr6 libmpc3; do
  echo "DPKG $p :: $(dpkg-query -W -f='${Package} ${Version} ${Status}' "$p" 2>&1)"
done
python3 -I mpcprobe/probe.py env
python3 -I -c 'import inspect, mpmath.libmp.libmpc as m; print(inspect.getsource(m.mpc_tan))'
echo "== B0 build $(date +%T)"
s=$(date +%s)
timeout 2400 cargo build --release --locked --offline -p atomos-multiprecision --example mpcprobe > "$O/b0.log" 2>&1
rc=$?
echo "B0 exit $rc wall $(( $(date +%s) - s )) s"
tail -3 "$O/b0.log"
D=$CARGO_TARGET_DIR/release/examples/mpcprobe
if [ "$rc" -ne 0 ]; then grep -E '^(error|warning)' -A8 "$O/b0.log" | head -60; exit 3; fi
ldd "$D" | grep -E 'gmp|mpfr|mpc'
echo "== S0 smoke $(date +%T)"
printf 's0\tctan\t53\t1\tE@0\ns1\tctanh\t11\t1.2@1\t3\n' | timeout 60 "$D"
echo "S0 exit $?"
echo "== runs $(date +%T) load $(cut -d' ' -f1-3 /proc/loadavg)"
for set in ${PROBE_SETS:-band edge quarter random}; do
  for sh in $(seq 0 $((SHARDS - 1))); do
    (
      python3 -I mpcprobe/probe.py gen "$set" 1 "$sh" "$SHARDS" > "$O/cases-$set-$sh.tsv"
      s=$(date +%s)
      $CAP timeout 3000 "$D" < "$O/cases-$set-$sh.tsv" > "$O/out-$set-$sh.tsv" 2> "$O/out-$set-$sh.err"
      dr=$?
      w=$(( $(date +%s) - s ))
      $CAP timeout 5000 python3 -I mpcprobe/probe.py check "$O/cases-$set-$sh.tsv" "$O/out-$set-$sh.tsv" > "$O/check-$set-$sh.txt" 2> "$O/check-$set-$sh.err"
      echo "$set shard $sh drive $dr check $? rows $(wc -l < "$O/cases-$set-$sh.tsv") out $(wc -l < "$O/out-$set-$sh.tsv") drive_wall $w s" > "$O/done-$set-$sh.txt"
    ) &
  done
done
wait
echo "== results $(date +%T) load $(cut -d' ' -f1-3 /proc/loadavg)"
cat "$O"/done-*.txt
for f in "$O"/*.err; do if [ -s "$f" ]; then echo "STDERR $f"; tail -4 "$f"; fi; done
for set in ${PROBE_SETS:-band edge quarter random}; do
  echo "-- $set"
  grep -h '^TOTAL' "$O"/check-$set-*.txt | tr ' ' '\n' | grep = | awk -F= '{n[$1]+=$2} END {for (k in n) print "SET '"$set"'", k, n[k]}'
  echo "precisions: $(grep -h '^ROW' "$O"/check-$set-*.txt | awk '{print $4}' | sort -un | tr '\n' ' ')"
  echo "rows by op: $(grep -h '^ROW' "$O"/check-$set-*.txt | awk '{print $3}' | sort | uniq -c | tr '\n' ' ')"
  echo "rows by |y| binade: $(grep -h '^ROW' "$O"/check-$set-*.txt | awk '{print $5}' | sort -n | uniq -c | tr '\n' ' ')"
done
grep -h -E '^(WRONG|ORACLE-DIFF)' "$O"/check-*.txt | head -60
echo "WRONG lines $(cat "$O"/check-*.txt | grep -c '^WRONG') ORACLE-DIFF lines $(cat "$O"/check-*.txt | grep -c '^ORACLE-DIFF')"
python3 -I mpcprobe/probe.py times "$O"/check-*.txt
tar -C "$O" -czf "$O.tar.gz" . && echo "KEPT $O.tar.gz $(stat -c %s "$O.tar.gz")"
echo "== end $(date +%T) wall $(( $(date +%s) - START )) s load $(cat /proc/loadavg)"
```
