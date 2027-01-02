# 0465 -- MPC's inverse tangent beyond the unit strip: its error, its hunt and the crate's way's cost

**Date:** 2026-12-27
**Question:** Why does `Complex::inverse_hyperbolic_tangent` of the
property's found case round its imaginary part to `0x1.9p+0` at 7 bits
where its value rounds to `0x1.94p+0` -- MPC's function, the crate's
wrapper or the test's oracle? Does MPC misround other operands of the
property, of this function or of any other? And what does the crate's own
way of taking the angle part (decision 0131's amendment of 2026-12-27)
cost against MPC's call alone?
**Answer:** **MPC's function.** A replica of `src/atan.c`'s real-part loop
shows the working value at 12 bits off by **2.0022** units where the loop's
bound claims less than **2**, and `mpfr_can_round` accepting it:
`-0x1.9p+0` where the value is `-0x1.94p+0`. A hunt of MPC alone over 19,964,996
of the property's operands found **2** inverse hyperbolic tangents and **1**
inverse tangent of the class, each beyond the unit strip, **59**
logarithms (block mprunaway's finding) and nothing else. After the
change, the crate's property held for every inverse tangent and inverse
hyperbolic tangent of about **10.0 million** cases. The crate's way costs
**1.24 to 1.42 times** the instructions of MPC's call alone, from 7 to
16,000 bits (1.40 to 1.42 at 7 and 24 bits, 1.24 to 1.28 from 53 bits
on), counted under callgrind, which the machine's load does not move;
two timings on loaded machines agree (medians per function and precision
1.17 to 1.42). It is taken only beyond the unit strip.

---

## Input and hardware

- **The found case:** the operand `49663/256 + 37541/2048 i`, both parts
  exact at 17 bits (`0xc.1ffp+4 + 0x1.254ap+4 i`), at 7 bits; the
  property `every_function_rounds_as_its_value_at_twenty_more_bits_rounds`
  of `crates/atomos-multiprecision/tests/rounding.rs` met it on
  2026-12-27. Its independent value, mpmath 1.3.0 at 2,000 bits:
  `Im atanh z = 1.5703135560557518...`, above the midpoint `1.5703125`
  of `0x1.9p+0` and `0x1.94p+0`.
- **Libraries:** MPC 1.3.1, MPFR 4.2.2, GMP 6.3.0, as Debian 13 ships
  them and the crate links them.
- **Hardware:** the Azure build VMs `atomos-build14` (the hunt of MPC
  alone), `atomos-build16` (the crate's hunt and both timings),
  `atomos-build5` (the instruction counts, valgrind 3.24.0): AMD EPYC
  9V45, 64 processors, 251 GiB, Debian 13, Linux 6.12.122+deb13-cloud-amd64,
  Rust 1.101. Neither quiet: the timing ran beside the crate's hunt, at
  a load of about 80 on 64 processors (its `uptime` line: `load average:
  79.69, 85.98, 87.31`), pinned to one processor by `taskset -c 5`. The
  ratios are paired by round, so that a drift of the load falls on both
  sides alike; the microseconds are a loaded machine's and no reference.
  No build VM was quiet that evening (the second timing waited 20
  minutes for a load below 1 and ran at 55 to 95), and the lane has no
  machine reserved for it; so the cost is stated by the instructions
  retired (section 6), which the load does not move, as measurement 0449
  states a cost the load would hide.

## 1. The cause: a replica of MPC's loop

`mpc_atanh(z)` is `-i mpc_atan(iz)`: the imaginary part asked is the real
part of `mpc_atan` of `-y + xi`. `src/atan.c` takes that real part as `e /
2`, `e = atan2(x', 1 - y') - atan2(-x', 1 + y')` for the operand `x' +
y'i`, each `atan2` rounded directed at `p` bits, and bounds `e`'s error
by `2^(5 + Exp(x') - min(Exp(1 - y'), Exp(1 + y')) - Exp(e))` units. The
program below follows the loop step by step for the found operand and
measures each round's true error against `e` at 4,096 bits.

```c
/* MPC 1.3.1 src/atan.c's real-part loop, step by step, for atanh's operand
   turned: op = -y + ix, prec 7, MPC_RNDNN; each round's approximation, its
   claimed error and the true error measured at 4096 bits. */
#include <stdio.h>
#include <mpc.h>
static int ceil_log2(mpfr_prec_t p) { int k = 0; mpfr_prec_t v = 1; while (v < p) { v <<= 1; k++; } return k; }
int main(void) {
  mpfr_t x0, y0; mpfr_init2(x0, 17); mpfr_init2(y0, 17);
  mpfr_set_ui(x0, 5635, MPFR_RNDN); mpfr_div_ui(x0, x0, 3718, MPFR_RNDN); mpfr_mul_2ui(x0, x0, 7, MPFR_RNDN);
  mpfr_set_ui(y0, 2045, MPFR_RNDN); mpfr_div_ui(y0, y0, 1785, MPFR_RNDN); mpfr_mul_2ui(y0, y0, 4, MPFR_RNDN);
  mpfr_t re, im; mpfr_init2(re, 17); mpfr_init2(im, 17); mpfr_neg(re, y0, MPFR_RNDN); mpfr_set(im, x0, MPFR_RNDN);
  mpfr_t minus_re; mpfr_init2(minus_re, 17); mpfr_neg(minus_re, re, MPFR_RNDN);
  /* the exact value of e = atan2(re, 1-im) - atan2(-re, 1+im) */
  mpfr_t t1, t2, exact; mpfr_inits2(4096, t1, t2, exact, (mpfr_ptr) 0);
  mpfr_ui_sub(t1, 1, im, MPFR_RNDN); mpfr_atan2(t1, re, t1, MPFR_RNDN);
  mpfr_add_ui(t2, im, 1, MPFR_RNDN); mpfr_atan2(t2, minus_re, t2, MPFR_RNDN);
  mpfr_sub(exact, t1, t2, MPFR_RNDN);
  mpfr_printf("exact e = %.30Rf\n", exact);
  long op_re_exp = mpfr_get_exp(re), op_im_exp = mpfr_get_exp(im);
  mpfr_prec_t prec = 7, p = (op_im_exp > 0 || prec > -op_im_exp) ? prec : prec - op_im_exp;
  mpfr_rnd_t rnd1 = mpfr_sgn(re) > 0 ? MPFR_RNDD : MPFR_RNDU, rnd2 = mpfr_sgn(re) < 0 ? MPFR_RNDU : MPFR_RNDD;
  mpfr_t a, b, xx, d; mpfr_inits2(2, a, b, xx, (mpfr_ptr) 0); mpfr_init2(d, 4096);
  int ok = 0;
  do {
    p += ceil_log2(p) + 2;
    mpfr_set_prec(a, p); mpfr_set_prec(b, p); mpfr_set_prec(xx, p);
    long err, expo;
    mpfr_ui_sub(a, 1, im, rnd1); err = mpfr_get_exp(a);
    mpfr_atan2(xx, re, a, MPFR_RNDU);
    mpfr_printf("p=%ld  a=%Ra  atan2(x,a)=%Ra (exp %ld)", (long) p, a, xx, (long) mpfr_get_exp(xx));
    mpfr_add_ui(a, im, 1, rnd2); expo = mpfr_get_exp(a);
    mpfr_atan2(b, minus_re, a, MPFR_RNDD);
    mpfr_printf("  c=%Ra  atan2(-x,c)=%Ra (exp %ld)\n", a, b, (long) mpfr_get_exp(b));
    err = err < expo ? err : expo;
    mpfr_sub(xx, xx, b, MPFR_RNDU);
    long e_exp = mpfr_get_exp(xx);
    err = 5 + op_re_exp - err - e_exp;
    err = err < 0 ? 1 : err + 1;
    mpfr_sub(d, xx, exact, MPFR_RNDN);
    mpfr_div_2si(d, d, e_exp - (long) p, MPFR_RNDN); /* in ulps of e */
    mpfr_printf("   e=%Ra (exp %ld)  claimed error < 2^%ld ulp  true error %.4Rf ulp (e - exact)\n", xx, e_exp, err, d);
    mpfr_div_2ui(xx, xx, 1, MPFR_RNDU);
    ok = mpfr_can_round(xx, p - err, MPFR_RNDU, MPFR_RNDD, prec + 1);
    mpfr_t r; mpfr_init2(r, prec); mpfr_set(r, xx, MPFR_RNDN);
    mpfr_printf("   f=e/2=%Ra can_round=%d -> %Ra\n", xx, ok, r); mpfr_clear(r);
  } while (!ok && p < 200);
  return 0;
}
```

Built and run on a build VM against the system's MPC
(`cc -O2 loop.c -lmpc -lmpfr -lgmp`); the program and its output are
kept beside the block's logs (`loop.c`, `loop.out`). Its output, but for
the toolchain's line before it:

```text
exact e = -3.140627112111503660849974688908
p=12  a=-0xc.0fp+4  atan2(x,a)=-0x3.0bcp+0 (exp 2)  c=0xc.3p+4  atan2(-x,c)=0x1.7fep-4 (exp -3)
   e=-0x3.238p+0 (exp 2)  claimed error < 2^1 ulp  true error 2.0022 ulp (e - exact)
   f=e/2=-0x1.91cp+0 can_round=1 -> -0x1.9p+0
```

The first round decides, on a bound the error exceeds. `1 - y' = -0xc.0fp+4`
is below zero, so `atan2(x', 1 - y')` lies near `-pi`: its own rounding,
up to one unit of an exponent-2 number, is the same size as `e`'s unit,
while the bound's term for it, `|x' / (1 - y')|`, is that of an exponent
`-3` number -- the step `|atan u| <= |u|` the bound rests on holds only
for a positive abscissa. MPC 1.4.1 and its master of 2026 (the GitHub
mirror's `src/atan.c`, read on 2026-12-27, the same as 1.4.1's) carry the
same error analysis.

## 2. A hunt of MPC alone

A C program draws operands as the property draws them (a fraction of
random 64-bit numerators and denominators at 1 to 300 bits, scaled to an
exponent of -8 to 8, a sign drawn; the result's precision 1 to 300
bits), calls each of MPC's 22 functions the crate wraps at `p + 20` and
at `p` bits, and where the wide value decides the rounding to `p` bits
(`mpfr_can_round`, error `2^(EXP - (p + 19))`) asks the narrow value to
be it rounded, part by part. It skips the operands on the unit hyperbola
for `asin`, `acos`, `acosh` and `asinh`, as the property does, and stops
a case after 20 s. The program,
[mpchunt.c](0465-mpc-s-inverse-tangent-beyond-the-unit-strip/mpchunt.c)
(121 lines), is in the record's lab as it ran, a licence line added, and
quoted whole in the run's log (`mpc-hunt-1.log`). It ran on the build
VM, from the root of a checkout of the block:

```text
bash -c "$(cat $TMPDIR/hunt/run.sh)" hunt "$(cat docs/measurements/0465-mpc-s-inverse-tangent-beyond-the-unit-strip/mpchunt.c)" 48 100000000 400
```

`hunt/run.sh`, whole, laid at `$TMPDIR/hunt/run.sh` before the command:

```sh
d=$(mktemp -d); printf "%s" "$1" > "$d/h.c" && cc -O2 -o "$d/h" "$d/h.c" -lmpc -lmpfr -lgmp || exit 1
workers=$2; cases=$3; seconds=$4
for w in $(seq 1 "$workers"); do prlimit --as=4294967296:unlimited timeout $((seconds + 300)) "$d/h" "$w" "$cases" "$seconds" > "$d/out.$w" 2>&1 & done
wait
for f in "$d"/out.*; do echo "== $f"; cat "$f"; done; ls -la "$d"; rm -r "$d"
```

Result: 48 workers, 400 s each, **19,964,996 cases**, every function in
each. Misrounded parts:

| Function | Count | Cases |
| --- | --- | --- |
| `atanh` | 2 | seed 1 case 361146 (4 bits, 25-bit operand); seed 11 case 229649 (18 bits, 278-bit operand) |
| `atan` | 1 | seed 47 case 329946 (108 bits, 249-bit operand) |
| `log` | 59 | the real part, block mprunaway's finding, not this one's |
| any other | 0 | |

Each of the three is beyond the unit strip (`|Re z| > 1` for `atanh`,
`|Im z| > 1` for `atan`), and mpmath at 2,000 bits confirms MPC wrong in
each. They are rows of `tests/fixtures/rounding/values.tsv` (the generator's
`FOUND`), beside the found case and its mirrors.

## 3. The crate's property after the change

The property's test binary, built `--release` from the changed tree, run
at many seeds: 56 workers, seeds `w * 1000003 + n`, 1,000 cases each, each
seed's process capped at 8 GiB of address space and 1,800 s.

```text
bash -c "$(cat $TMPDIR/phunt/run.sh)" phunt 56 1000 10000000 7000
```

Run as the user unit `roundingatanh-phunt`; the arguments as the run's log
quotes its command: 56 workers, 1,000
cases a seed, 10 million cases or 7,000 s, whichever comes first.

`phunt/run.sh`, whole, laid at `$TMPDIR/phunt/run.sh` before the command:

```sh
# The crate's rounding property at many seeds: workers x seeds of CASES cases
# each, until TOTAL cases or SECONDS pass; every seed and its exit kept.
set -u
workers=$1; cases=$2; total=$3; seconds=$4
out=$(nice -n 19 timeout 2400 cargo test --locked --release -p atomos-multiprecision --test rounding --no-run 2>&1)
bin=$(printf "%s\n" "$out" | sed -n 's/.*Executable tests\/rounding.rs (\(.*\))$/\1/p' | tail -1)
[ -x "$bin" ] || { printf "%s\n" "$out" | tail -20; echo "no binary"; exit 1; }
echo "binary $bin"
dir=$(mktemp -d); start=$(date +%s)
per=$(( total / cases / workers + 1 ))
for w in $(seq 1 "$workers"); do
  (
    for n in $(seq 0 $((per - 1))); do
      [ $(( $(date +%s) - start )) -ge "$seconds" ] && break
      seed=$(( w * 1000003 + n ))
      PROPTEST_CASES=$cases PROPTEST_RNG_SEED=$seed prlimit --as=8589934592:unlimited timeout 1800 nice -n 19 \
        "$bin" --exact every_function_rounds_as_its_value_at_twenty_more_bits_rounds > "$dir/run.$seed" 2>&1
      rc=$?
      echo "seed $seed rc $rc" >> "$dir/seeds.$w"
      if [ $rc -eq 0 ]; then rm "$dir/run.$seed"; fi
    done
  ) &
done
wait
cat "$dir"/seeds.* | sort -n -k2 > "$dir/seeds"
echo "seeds run $(wc -l < "$dir/seeds"), passed $(grep -c ' rc 0$' "$dir/seeds"), cases each $cases, seconds $(( $(date +%s) - start ))"
grep -v ' rc 0$' "$dir/seeds" || true
for f in "$dir"/run.*; do [ -e "$f" ] || continue; echo "== $f"; grep -E "panicked|left|right|minimal failing input|Test failed|^ +[0-9(),]" "$f" | head -40; done
echo "=====SEEDS"; cat "$dir/seeds"; echo "=====END"
rm -r "$dir"
```

Result: **10,024 seeds of 1,000 cases, about 10.0 million cases, in 261
s** (the cases bound reached first). 9,976 seeds passed. **No inverse tangent
or inverse hyperbolic tangent failed.** The rest are two other blocks':

- **30 failed** (exit 101), every one `Complex::natural_logarithm part
  0` -- the logarithm's real part, block mprunaway's and mplogarithm's:
  seeds 2000051 3000106 3000163 6000053 11000164 17000057 18000152
  21000239 23000173 23000225 25000208 26000099 28000175 32000106 32000225
  34000109 36000196 36000250 41000207 44000269 44000304 48000173 49000191
  51000320 53000235 53000268 54000260 55000169 55000232 55000269.
- **18 aborted** (exit 134, `GNU MP: Cannot allocate memory`): seeds
  8000047 18000219 20000228 21000217 22000151 23000102 25000085 25000171
  26000083 33000156 34000110 37000139 42000244 44000230 48000240 50000296
  53000174 55000298. Section 4 runs them again on the tree before the change.

Every seed and its exit is kept in `property-hunt-1.log` (see Files, below).

## 4. The aborted seeds before the change

The 18 aborted seeds were run again, one process each as in section 3, on the tree
before the change (`git archive HEAD`, develop `4d6b2d724d2`), on block
mprunaway's handed tree (`85a14b90b2`) and on the changed tree.

| Tree | Exit | What |
| --- | --- | --- |
| before the change | 134, all 18 | `GNU MP: Cannot allocate memory`, 3,019,384,336 to 4,230,873,440 bytes asked |
| mprunaway's | 0, all 18 | `test result: ok` |
| after the change | 134, all 18 | the same, each seed asking the very bytes it asked before the change |

The aborts are no part of this change: each seed aborts alike before and
after it, and passes on mprunaway's tree, whose block mends the runaway
on the unit hyperbola (seed 25000085 is its own carrier). Run on
`atomos-build11`, by
[aborted-seeds.sh](0465-mpc-s-inverse-tangent-beyond-the-unit-strip/aborted-seeds.sh),
the lab's as it ran; the log, with its command whole, is
`aborted-seeds-1.log` (see Files, below).

## 5. The cost in time, on loaded machines

The program below, laid as an example of the crate in both trees (the
tree before the change by `git archive HEAD`), times each function over
2,000 operands beyond the unit strip (200 at 4,000 bits and more) at
each precision: the part across from the angle of exponent 1 to 8, the
other of -8 to 8, either sign, the operands' precision the result's.
Each line: the least of five passes' mean time per call. Five rounds,
the two trees in turn within each.

```rust
//! Time per call of `Complex::inverse_hyperbolic_tangent` and
//! `Complex::inverse_tangent`, over operands beyond the unit strip (the part
//! across from the angle n/d scaled to exponents 1..8, the other -8..8,
//! either sign), at each precision; the operands' precision the result's. Prints one line per
//! function and precision: the least of five rounds' mean time per call.
use std::time::Instant;

use atomos_multiprecision::{Complex, Float, Rational};

fn main() {
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for precision in [7u32, 24, 53, 113, 300, 1000, 4000, 16000] {
        let count = if precision >= 4000 { 200 } else { 2000 };
        // A part of exponent least..=greatest: |x| in [2^(e-1), 2^e).
        let mut part = |least: i64, greatest: i64| {
            let fraction = Rational::fraction(1 + next() % 1_000_000, 1 + next() % 1_000_000);
            let x = Float::with_rational(precision, &fraction);
            let span = (greatest - least + 1) as u64;
            let shift = least + (next() % span) as i64 - x.exponent().unwrap_or_default();
            let x = x.scaled_by_power_of_two(shift, precision);
            if next() % 2 == 0 { -x } else { x }
        };
        // Beyond the unit strip: the part across from the angle of
        // exponent 1 to 8, at least one; the other of -8 to 8.
        let beyond_real: Vec<Complex> =
            (0..count).map(|_| { let across = part(1, 8); Complex::from_parts(across, part(-8, 8)) }).collect();
        let beyond_imaginary: Vec<Complex> =
            (0..count).map(|_| { let other = part(-8, 8); Complex::from_parts(other, part(1, 8)) }).collect();
        for (name, function, operands) in [
            ("atanh", Complex::inverse_hyperbolic_tangent as fn(&Complex, u32) -> Complex, &beyond_real),
            ("atan", Complex::inverse_tangent, &beyond_imaginary),
        ] {
            let mut best = f64::MAX;
            for _ in 0..5 {
                let start = Instant::now();
                for z in operands {
                    std::hint::black_box(function(std::hint::black_box(z), precision));
                }
                best = best.min(start.elapsed().as_secs_f64() / f64::from(count));
            }
            println!("RESULT {name} {precision} {:.2} us", best * 1e6);
        }
    }
}
```

It ran on a build VM, from a checkout of the block, after the block's
checks in the same run (`check-and-measure-3-beyond-strip.log` quotes
the whole command); its timing part, whole, takes the program as its one
argument:

```sh
set -u
lscpu | grep -E "Model name|^CPU\(s\)|Thread|MHz" ; uname -r; free -g | head -2; uptime
src=$1; base=$(mktemp -d)
git archive HEAD | tar -x -C "$base"
for tree in "$base" "$PWD"; do mkdir -p "$tree/crates/atomos-multiprecision/examples"; printf "%s" "$src" > "$tree/crates/atomos-multiprecision/examples/measure.rs"; done
for tree in "$base" "$PWD"; do (cd "$tree" && CARGO_TARGET_DIR="$tree/target-measure" timeout 1500 cargo build --locked --release -p atomos-multiprecision --example measure 2>&1 | tail -2); done
for round in 1 2 3 4 5; do
  for tree in "$base" "$PWD"; do label=new; [ "$tree" = "$base" ] && label=base; echo "== $label round $round"; taskset -c 5 timeout 900 "$tree/target-measure/release/examples/measure" | sed "s/^RESULT/RESULT $label/"; done
done
rm -r "$base" "$PWD/crates/atomos-multiprecision/examples" "$PWD/target-measure"
```

Raw numbers, microseconds per call, rounds 1 to 5 (`base` before the
change, `new` after):

| Function | Bits | base | new |
| --- | --- | --- | --- |
| `atanh` | 7 | 12.82 11.94 11.91 8.14 11.98 | 10.76 17.37 14.56 16.37 16.99 |
| `atan` | 7 | 12.61 11.75 11.36 7.93 11.66 | 10.77 14.65 15.45 15.85 16.49 |
| `atanh` | 24 | 12.71 12.02 11.73 10.38 11.89 | 10.62 16.39 16.38 15.74 16.39 |
| `atan` | 24 | 7.99 11.86 11.36 11.71 11.73 | 10.46 15.74 15.99 12.80 16.68 |
| `atanh` | 53 | 9.12 13.08 14.12 13.35 13.29 | 11.40 17.22 18.07 15.90 17.48 |
| `atan` | 53 | 9.09 13.63 14.02 13.38 13.61 | 11.45 16.42 14.75 14.63 17.05 |
| `atanh` | 113 | 13.82 19.90 21.63 22.13 22.63 | 17.71 26.50 26.25 27.50 25.35 |
| `atan` | 113 | 13.74 22.07 21.98 22.33 21.56 | 17.75 26.90 27.78 27.46 25.86 |
| `atanh` | 300 | 23.19 34.96 37.80 35.52 37.50 | 30.21 45.74 44.93 47.71 45.33 |
| `atan` | 300 | 23.34 35.89 37.77 36.31 36.70 | 29.74 41.94 42.03 44.45 45.09 |
| `atanh` | 1000 | 59.79 92.11 91.26 76.39 92.46 | 78.57 117.53 116.57 109.57 115.64 |
| `atan` | 1000 | 58.74 92.55 90.74 80.93 89.47 | 77.89 116.77 117.09 112.02 115.68 |
| `atanh` | 4000 | 277.20 378.84 403.91 328.65 360.00 | 357.15 505.76 506.14 497.93 512.24 |
| `atan` | 4000 | 278.43 386.51 390.47 385.15 351.53 | 356.80 522.81 504.08 505.19 508.00 |
| `atanh` | 16000 | 2525.67 3552.11 3323.70 3429.72 3417.31 | 3356.27 4601.70 4569.69 4261.89 4532.17 |
| `atan` | 16000 | 2537.53 3573.67 3484.01 3488.66 3423.28 | 4099.43 4626.06 4521.47 4362.05 4603.94 |

new / base per round, and the median of the five:

| Function | Bits | Rounds 1 to 5 | Median |
| --- | --- | --- | --- |
| `atanh` | 7 | 0.84 1.45 1.22 2.01 1.42 | 1.42 |
| `atan` | 7 | 0.85 1.25 1.36 2.00 1.41 | 1.36 |
| `atanh` | 24 | 0.84 1.36 1.40 1.52 1.38 | 1.38 |
| `atan` | 24 | 1.31 1.33 1.41 1.09 1.42 | 1.33 |
| `atanh` | 53 | 1.25 1.32 1.28 1.19 1.32 | 1.28 |
| `atan` | 53 | 1.26 1.20 1.05 1.09 1.25 | 1.20 |
| `atanh` | 113 | 1.28 1.33 1.21 1.24 1.12 | 1.24 |
| `atan` | 113 | 1.29 1.22 1.26 1.23 1.20 | 1.23 |
| `atanh` | 300 | 1.30 1.31 1.19 1.34 1.21 | 1.30 |
| `atan` | 300 | 1.27 1.17 1.11 1.22 1.23 | 1.22 |
| `atanh` | 1000 | 1.31 1.28 1.28 1.43 1.25 | 1.28 |
| `atan` | 1000 | 1.33 1.26 1.29 1.38 1.29 | 1.29 |
| `atanh` | 4000 | 1.29 1.34 1.25 1.52 1.42 | 1.34 |
| `atan` | 4000 | 1.28 1.35 1.29 1.31 1.45 | 1.31 |
| `atanh` | 16000 | 1.33 1.30 1.37 1.24 1.33 | 1.33 |
| `atan` | 16000 | 1.62 1.29 1.30 1.25 1.34 | 1.30 |

All 80 pairs: median **1.29**, least 0.84, greatest 2.01; the outliers
are the small precisions', where a call is about 10 microseconds and the
load's drift weighs most. An earlier run that took the crate's way for
every finite operand, within the strip too, cost 1.22 to 1.42 times
(best of three, `measure-1-allfinite.log`); within the strip MPC's bound
holds, so the change takes its way beyond the strip alone, and operands
within it cost what they did.

A second run, after the review of 2026-12-27 and on the final code, timed
each pass also as the thread's own time (`atomos_testkit::own_time`: the
clock less the thread's waits for a processor), the program otherwise
this one, the driver waiting up to 20 minutes for a one-minute load below
1 first (it never came: 58.9 at the start, 54.6 to 95.6 through the
rounds). Own time and clock agree within 1 %: pinned to its processor
the program was not kept waiting, and the swing between rounds is the
shared machine's -- its caches, memory and clock -- which neither counts
apart. Medians of the five paired rounds per function and precision:
own time 1.17 to 1.36, clock 1.17 to 1.36; all 80 pairs 1.24 (own time)
and 1.25 (clock), least 0.83, greatest 1.85. Every round's figures, both
ways, are in `measure-4-own-time.log`.

## 6. The cost in instructions, which the load does not move

Instructions retired depend on the code and its input alone. The program
below makes the same operands as section 5's (the same generator and
seed), 500 of them (50 at 4,000 bits and more), and with `calls` calls
the function once on each; callgrind counts the whole run, and the
calls' instructions are the run with them less the run without. Both
trees are built as section 5 builds them.

```rust
//! Instructions per call of `Complex::inverse_hyperbolic_tangent` and
//! `Complex::inverse_tangent`, counted under callgrind: the operands of
//! measurement 0465 section 5 (beyond the unit strip, the same generator),
//! made, and with `calls` also each function called once on each.
//! Arguments: `atanh|atan`, the precision, `operands|calls`, the count.
//! The instructions of the calls are those of `calls` less `operands`.
use atomos_multiprecision::{Complex, Float, Rational};

fn main() {
    let arguments: Vec<String> = std::env::args().collect();
    let (name, precision, mode, count) = (
        arguments[1].as_str(),
        arguments[2].parse::<u32>().unwrap(),
        arguments[3].as_str(),
        arguments[4].parse::<usize>().unwrap(),
    );
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let mut part = |least: i64, greatest: i64| {
        let fraction = Rational::fraction(1 + next() % 1_000_000, 1 + next() % 1_000_000);
        let x = Float::with_rational(precision, &fraction);
        let span = (greatest - least + 1) as u64;
        let shift = least + (next() % span) as i64 - x.exponent().unwrap_or_default();
        let x = x.scaled_by_power_of_two(shift, precision);
        if next() % 2 == 0 { -x } else { x }
    };
    let operands: Vec<Complex> = (0..count)
        .map(|_| {
            if name == "atanh" {
                let across = part(1, 8);
                Complex::from_parts(across, part(-8, 8))
            } else {
                let other = part(-8, 8);
                Complex::from_parts(other, part(1, 8))
            }
        })
        .collect();
    if mode == "calls" {
        let function = if name == "atanh" {
            Complex::inverse_hyperbolic_tangent as fn(&Complex, u32) -> Complex
        } else {
            Complex::inverse_tangent
        };
        for z in &operands {
            std::hint::black_box(function(std::hint::black_box(z), precision));
        }
    }
    std::hint::black_box(&operands);
}
```

```text
bash -c "$(cat $TMPDIR/measure3/run.sh)" count "$(cat $TMPDIR/measure3/measure.rs)"
```

The driver, whole, laid at `$TMPDIR/measure3/run.sh` before the command,
the program above at `$TMPDIR/measure3/measure.rs`:

```sh
# Instructions per call before (git archive HEAD) and after (the worktree):
# each function, precision and tree counted under callgrind with and without
# the calls; one line per count. Instruction counts do not move with load.
set -u
valgrind --version; lscpu | grep -E "Model name|^CPU\(s\)"; uname -r
src=$1; base=$(mktemp -d)
git archive HEAD | tar -x -C "$base"
for tree in "$base" "$PWD"; do mkdir -p "$tree/crates/atomos-multiprecision/examples"; printf "%s" "$src" > "$tree/crates/atomos-multiprecision/examples/count.rs"; done
for tree in "$base" "$PWD"; do (cd "$tree" && CARGO_TARGET_DIR="$tree/target-count" timeout 1500 cargo build --locked --release -p atomos-multiprecision --example count 2>&1 | tail -1); done
jobs=$(mktemp)
for tree in "$base" "$PWD"; do label=new; [ "$tree" = "$base" ] && label=base
  for name in atanh atan; do for precision in 7 24 53 113 300 1000 4000 16000; do
    count=500; [ "$precision" -ge 4000 ] && count=50
    for mode in operands calls; do echo "$label $tree $name $precision $mode $count"; done
  done; done
done > "$jobs"
xargs -P 16 -L 1 sh -c 'out=$(timeout 3000 valgrind --tool=callgrind --callgrind-out-file=/dev/null "$1/target-count/release/examples/count" "$2" "$3" "$4" "$5" 2>&1 | sed -n "s/.*Collected : \([0-9]*\).*/\1/p"); echo "COUNT $0 $2 $3 $4 $5 $out"' < "$jobs" | sort
rm -r "$base" "$jobs" "$PWD/crates/atomos-multiprecision/examples" "$PWD/target-count"
```

Instructions per call (the run with the calls less the run without,
divided by the count; every count in `measure-5-instructions.log`):

| Function | Bits | Before | After | After / before |
| --- | --- | --- | --- | --- |
| `atanh` | 7 | 99,313 | 140,971 | 1.42 |
| `atan` | 7 | 97,493 | 136,830 | 1.40 |
| `atanh` | 24 | 95,483 | 133,524 | 1.40 |
| `atan` | 24 | 93,157 | 131,466 | 1.41 |
| `atanh` | 53 | 116,989 | 145,671 | 1.25 |
| `atan` | 53 | 114,209 | 142,827 | 1.25 |
| `atanh` | 113 | 192,268 | 238,351 | 1.24 |
| `atan` | 113 | 185,576 | 231,115 | 1.25 |
| `atanh` | 300 | 355,098 | 440,547 | 1.24 |
| `atan` | 300 | 351,616 | 439,155 | 1.25 |
| `atanh` | 1000 | 959,682 | 1,201,754 | 1.25 |
| `atan` | 1000 | 943,398 | 1,192,409 | 1.26 |
| `atanh` | 4000 | 4,607,536 | 5,744,965 | 1.25 |
| `atan` | 4000 | 4,543,752 | 5,705,971 | 1.26 |
| `atanh` | 16000 | 38,681,318 | 49,386,691 | 1.28 |
| `atan` | 16000 | 39,268,134 | 50,103,039 | 1.28 |

The added part is MPFR's `atan2` at the working precision and the exact
squares and sum before it, beside MPC's whole call, which stays: about a
quarter more from 53 bits on, two fifths at the smallest precisions,
where a call's fixed work weighs most. Under valgrind GMP picks its code
for the processor valgrind reports, the same for both trees, so the
ratios hold though the counts are not those of the native code paths.

## Conclusion

- MPC's `mpc_atan`, and `mpc_atanh` through it, misrounds its angle part
  beyond the unit strip; the crate's wrapper and the property's oracle
  are right. The cause is the error bound of `src/atan.c`, in 1.3.1 and
  in 1.4.1 alike; a report for upstream is drafted in decision 0131's
  amendment of 2026-12-27, the owner's to send.
- No other function of MPC's misrounds over the property's operands but
  the logarithm, another block's.
- The crate's way -- half the argument of `(1 - |z|^2) / 2 + u i` by
  MPFR in a loop of Ziv's on a proven bound -- holds the property over
  about 10 million cases and costs about a quarter to two fifths more
  instructions per call where it is taken (1.24 to 1.42 times). Measure again when MPC fixes its bound
  (then the crate's way goes), or when the loop's guard of 32 bits
  changes.
- Files: [the record's
  lab](0465-mpc-s-inverse-tangent-beyond-the-unit-strip/) holds the
  hunt's program and the aborted seeds' script. Every run's log named
  here was kept with the block's logs and is not in the repository
  (bytes, SHA-256): `mpc-hunt-1.log` 44074
  `cecd3d90af149cf311ec0f77c0c3f9b1d358c197e4c8978392ad59e6116cdb66`;
  `property-hunt-1.log` 221178
  `7d204b96f0ceeb0749f1180d2b91c4f561ae29d07ec6b6173f5b7ff08f0ce06b`;
  `aborted-seeds-1.log` 7953
  `6b257ab784a3ccd339ae176091abbb17c07354b00e4f7acd3e444a31e23bf062`;
  `check-and-measure-3-beyond-strip.log` 19441
  `5d11b5ada28a63741a4dada39357c60f18efc1020ee968a956f0650f7a0834d9`;
  `measure-1-allfinite.log` 9825
  `cb3ffe314b49db731dade8c78eb0cdf7084751b76db38f826943cfdb604dc5d7`;
  `measure-4-own-time.log` 18791
  `00c09689f87ff95aab080b0adb58fc1b6c0ad3c36765f5a7630d55f21046334e`;
  `measure-5-instructions.log` 11377
  `f6683ef76a5b8d41ca53585a32a4ac41bd478285e9545ce2003a335c60102b9c`.
