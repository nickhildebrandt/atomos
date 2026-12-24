# 0361 -- proptest's sampler of a float range, and the ranges that fail it

**Date:** 2026-12-24
**Question:** A property test of the Image Viewer's model,
`auto_answers_a_dimmed_photo_with_as_much_more_exposure`, failed on
2026-12-23, and again in a gate on 2026-12-24 on a tree that still drew
from proptest's ranges, before its body ran, inside proptest 1.12.0:
"assertion failed: self.low - result < initial.step" at
`src/num/float_samplers.rs:499`. Which ranges of floats can meet that
assertion, how often, and can a seed reproduce the failure? Does a release
of proptest mend it? CONTRIBUTING §5d rule 34 and
`atomos_testkit::floats::within` rest on the answer.

**Answer:**

- **The cause is a sign.** proptest draws a float from a range by dividing
  the range into steps of one unit in the last place (the distance to the
  next float below) of the bound greater in magnitude, the lower bound on
  a tie, counted from that bound. Where that bound is the upper one --
  every range whose lower bound is the lesser in magnitude, `0.2..0.5`
  among them -- the step is negative, and the last step reaches below the
  lower bound whenever the lower bound is no multiple of the step. A draw
  that lands there is clamped to the lower bound, but first a debug
  assertion compares the overshoot, which is positive, with the signed
  step: `self.low - result < initial.step` is false at every such draw.
  Line 499 is the macro's expansion for `f32` (500 for `f64`); the
  assertion itself is line 139.
- **The other side, far more rarely.** The assertion of the upper side,
  `result - self.high < initial.step` (line 142), is reached with a
  positive step, and fails only where the subtraction rounds an overshoot
  to a whole step. `..1.0_f32` (from `f32::MIN`, step 2^104) reaches it:
  its last step is `[0, 2^104]`, whose first step of 2^80 down from 2^104
  is a single interval, and its end 2^104 minus 1.0 rounds to 2^104 again,
  at 2^-49, 1.8 in 10^15 draws (derived by hand from the same
  arithmetic). This is the rounding for which the upstream fix allows
  equality.
- **Which ranges:** all five forms of a range of `f32` or `f64` --
  `a..b`, `a..=b`, `a..`, `..b`, `..=b` -- reach this sampler. A range
  meets the defect of line 139 when its lower bound is the lesser in
  magnitude and no multiple of the upper bound's unit in the last place:
  `0.2..0.5`, `0.1..0.9`, `0.2..3.0`, `0.5..` do; `-3.0..3.0` and
  `0.0..2.0` do not. Whether a bound is such a multiple depends on its
  type: `-0.3_f32..1.0` does not meet it, as `0.3_f32` happens to be a
  multiple of 2^-24, while `-0.3_f64..1.0` does. Only builds with debug
  assertions -- every test build of atomos -- fail; a release build clamps
  silently.
- **How often**, per draw of an `f32`, computed exactly from the
  sampler's arithmetic (below, "How the rates were computed"):

  | range (`f32`) | first step | steps | draws that fail |
  | --- | --- | --- | --- |
  | `0.2..0.5` | -2^-25 | 10,066,330 | 2.48 in 10^8 |
  | `0.1..0.9` | -2^-24 | 13,421,773 | 4.19 in 10^8 |
  | `0.2..3.0` | -2^-22 | 11,744,052 | 6.65 in 10^8 |
  | `0.5..` | -2^104 | 16,777,215 | 1.5 in 10^39 |
  | `-3.0..3.0`, `0.0..2.0`, `-0.3..1.0` | | | none at line 139 |
  | `1.0 - 2^-24 ..= 1.0 + 2^-23` | -2^-23 | 2 | one in eight |

  The computation agrees with the reporter's count upstream for
  `0.2..3.0`: 71 failures in 10^9 draws, where 66.5 are expected; and with
  a run of the last range here: 10,014 of 80,000 draws of
  `TestRunner::deterministic()` failed (10,000 expected), the first at the
  fourth draw, and no draw that passed left the range.
- **The failed test:** its strategy drew three floats of `0.2_f32..0.5`
  for each of 16 to 63 pixels, 118.5 draws a case on average, 30,336 in a
  run of 256 cases: one run in about 1,330 fails (7.5 in 10^4). Measured:
  18 of 20,000 seeds failed (15.1 expected), every one at line 139.
- **A seed reproduces it:** `PROPTEST_RNG_SEED=891` fails the test as
  written before the conversion (ed6258f600's strategy: `0.2_f32..0.5`,
  `0.0_f32..2.0`) with exactly the gate's message, exit 101; the same seed
  passes the test as it stands, drawing by `floats::within`, exit 0.
- **No release mends it.** 1.12.0 is the newest release on crates.io
  (its index read 2026-12-24). The defect is reported upstream as proptest
  issue 683 (2026-11-26, open), and pull request 684, open and unreviewed,
  compares with the step's magnitude and allows equality. CONTRIBUTING §4
  takes only an official release, so atomos keeps `floats::within` until a
  release holds the fix.

**Conclusion:** every range of floats proptest draws from is a possible
red that no rerun proves; the bounded ranges of the table fail at rates
from one in 4 * 10^7 draws to one in eight, and a range whose bounds hide
in variables can meet it unseen. §5d rule 34 refuses all of them as
strategies, and `floats::within` draws an integer of steps instead,
reaching no float sampler of proptest's. A proptest release holding pull
request 684's fix ends the rule's reason, and the tree says so itself:
`atomos-testkit`'s test target `proptest_float_sampler`, the one file the
rule exempts, draws the range of three floats from proptest's own sampler
under `TestRunner::deterministic()` and expects the line-139 panic; with
the fix in the lock no draw panics, and it fails with a message that names
what to remove.

## The input

proptest 1.12.0 as both Cargo.lock files pin it (the registry's source,
`src/num/float_samplers.rs` and `src/num.rs`), and the Image Viewer
model's `tests/properties.rs` at `c533a1e053` and at `ed6258f600`.

## The hardware

The seed search and the runs on three build VMs (atomos-build11, -build12
and -build14), each an Azure Standard_D64ads_v7: AMD EPYC 9V45, 64
processors, 251 GiB of memory, the work on a local 3.5 TB NVMe disk;
Debian 13, kernel 6.12.122+deb13-cloud-amd64, Rust 1.101.0, the dev
profile (debug assertions on, as in every test build). The rates are
arithmetic and hold on any machine; the model ran on the workstation,
Python 3.13.5 with NumPy 2.2.4.

## How the rates were computed

The sampler is deterministic given its draws: `split_interval` yields
`count` intervals of one step from the start bound, a draw picks one
uniformly and splits it again with the unit in the last place of its own
greater end, until an interval holds only its two ends, of which one is
picked. The probability of a result below the lower bound is the sum,
over the intervals of each level that begin below it, of `1/count` times
that interval's own probability -- one for an interval wholly below the
bound, the next level's sum for the interval that straddles it. This
model of `float_samplers.rs` evaluates that recursion in single precision,
the interval's fused multiply-add computed in double precision, exact for
these magnitudes, and rounded once:

```python
"""Exact probability that proptest 1.12.0's float sampler (f32) returns a
value below `low`, which trips its debug assertion at line 139 when the
first split's step is negative. A model of src/num/float_samplers.rs."""
import numpy as np

f32 = np.float32


def next_down(a):
    a = f32(a)
    if a == 0:
        return -np.frombuffer(np.uint32(1).tobytes(), dtype=np.float32)[0]
    bits = np.frombuffer(a.tobytes(), dtype=np.uint32)[0]
    bits = np.uint32(bits + 1) if a < 0 else np.uint32(bits - 1)
    return np.frombuffer(bits.tobytes(), dtype=np.float32)[0]


def ulp(a):
    a = abs(f32(a))
    return f32(a - next_down(a))


def split(low, high):
    low, high = f32(low), f32(high)
    min_abs, max_abs = min(abs(low), abs(high)), max(abs(low), abs(high))
    gap = ulp(max_abs)
    start, step = (high, -gap) if abs(low) < abs(high) else (low, gap)
    min_gaps, max_gaps = f32(min_abs / gap), f32(max_abs / gap)
    if np.sign(low) == np.sign(high):
        count = int(max_gaps) - int(np.floor(min_gaps))
    elif min_gaps == 0 and min_abs > 0:
        count = int(max_gaps) + 1
    else:
        count = int(max_gaps) + int(np.ceil(min_gaps))
    return start, step, count


def get(start, step, count, index):
    # fma in f64 (exact for these magnitudes), rounded once to f32
    x = f32((index // 2) * (2.0 * float(step)) + float(f32((index % 2) * float(step) + float(start))))
    y = f32(x + step)
    return (x, y) if step > 0 else (y, x)


def below(interval, low):
    """P(result < low) when the loop splits `interval`."""
    start, step, count = split(*interval)
    if count == 1:
        a, b = get(start, step, count, 0)
        return ((a < low) + (b < low)) / 2.0
    # only intervals whose lower end is below `low` matter: the lowest ones
    total = 0.0
    order = range(count - 1, -1, -1) if step < 0 else range(count)
    for index in order:
        a, b = get(start, step, count, index)
        if not a < low:
            break
        # an interval wholly below `low` gives a value below it, whatever is drawn
        total += (1.0 if b < low else below((a, b), low)) / count
    return total


def probability(low, high):
    low, high = f32(low), f32(high)
    start, step, count = split(low, high)
    lowest = count - 1 if step < 0 else 0
    a, b = get(start, step, count, lowest)
    if not a < low:
        return 0.0, float(step), count
    return below((a, b), low) / count, float(step), count


for low, high in [(0.2, 0.5), (0.2, 3.0), (-3.0, 3.0), (0.0, 2.0),
                  (next_down(f32(1.0)), f32(1.0) + f32(2.0 ** -23)),
                  (0.5, np.finfo(np.float32).max), (0.1, 0.9), (-0.3, 1.0)]:
    p, step, count = probability(low, high)
    print(f"[{f32(low)!r}, {f32(high)!r}] step={step:.3g} count={count} p={p:.4g}")
```

It printed, verbatim (`python3 -I model.py`):

```text
[np.float32(0.2), np.float32(0.5)] step=-2.98e-08 count=10066330 p=2.484e-08
[np.float32(0.2), np.float32(3.0)] step=-2.38e-07 count=11744052 p=6.652e-08
[np.float32(-3.0), np.float32(3.0)] step=2.38e-07 count=25165824 p=0
[np.float32(0.0), np.float32(2.0)] step=-1.19e-07 count=16777216 p=0
[np.float32(0.99999994), np.float32(1.0000001)] step=-1.19e-07 count=2 p=0.125
[np.float32(0.5), np.float32(3.4028235e+38)] step=-2.03e+31 count=16777215 p=1.469e-39
[np.float32(0.1), np.float32(0.9)] step=-5.96e-08 count=13421773 p=4.191e-08
[np.float32(-0.3), np.float32(1.0)] step=-5.96e-08 count=21810381 p=0
```

## The command lines

The seed search, a test file staged for the run alone and removed after
it, ran by `vm-run.sh <worktree> -- env SEARCH_COUNT=20000 cargo test
--locked -p atomos-image-viewer-model --test seedsearch -- --nocapture`
(278 s). For each seed from 0 to 19,999 it ran the old strategy,

```rust
(
    proptest::collection::vec([0.2_f32..0.5, 0.2_f32..0.5, 0.2_f32..0.5], 16..64),
    0.0_f32..2.0,
)
```

through `TestRunner::new(Config { cases: 256, rng_seed:
RngSeed::Fixed(seed), failure_persistence: None, ..Config::default() })`
with a body that passes, inside `std::panic::catch_unwind`. The seeds that
failed: 891, 1703, 1774, 2542, 5516, 5702, 5897, 6316, 6953, 8358, 9812,
10224, 10295, 10945, 13334, 15169, 16744, 17709.

The reproduction, with the test's two strategies put back as at
`ed6258f600`, then as they stand:

```text
vm-run.sh <worktree> -- env PROPTEST_RNG_SEED=891 cargo test --locked \
    -p atomos-image-viewer-model --test properties \
    auto_answers_a_dimmed_photo_with_as_much_more_exposure
```

The first ended 101: "panicked at .../proptest-1.12.0/src/num/
float_samplers.rs:499:1: assertion failed: self.low - result <
initial.step", after 0.03 s; the second ended 0, 256 cases in 0.03 s.

The range of three floats, by a test file staged for the run alone, run
by `vm-run.sh <worktree> -- cargo test --locked -p
atomos-image-viewer-model --test seedsearch -- --nocapture`:

```rust
let (low, high) = (1.0_f32 - f32::EPSILON / 2.0, 1.0 + f32::EPSILON);
let mut runner = TestRunner::deterministic();
for draw in 0..80_000_u32 {
    match catch_unwind(AssertUnwindSafe(|| {
        (low..=high).new_tree(&mut runner).map(|tree| tree.current())
    })) {
        Err(_) => failed += 1,
        Ok(Ok(value)) if !(low..=high).contains(&value) => outside += 1,
        Ok(_) => {}
    }
}
```

It printed "draws 80000 failed 10014 first Some(3) outside 0".

## Every strategy over a range of floats

The property tests that drew from a range of floats draw by
`floats::within` since `cc5a013589` (M0.233). Each conversion was read
again against that commit's diff: with the call taken away, every changed
hunk's range is the one it replaced, character for character but for
rustfmt's commas and the parentheses the call made redundant -- the same
bounds, inclusive or half-open as before. `within` gives the lower bound
itself at its first step and an inclusive range's upper bound at its last
(`the_first_step_of_any_finite_range_is_its_lower_bound_and_the_last_its_upper`,
over every pair of finite floats), so every strategy still reaches its
bounds. The calls at `cdf07dda3a`, 133 in 33 files, by file:

| File | Calls |
| --- | --- |
| `crates/atomos-ci/src/bench/statistics.rs` | 3 |
| `crates/atomos-ci/src/judge.rs` | 2 |
| `crates/atomos-ci/src/sweep/verdicts.rs` | 3 |
| `crates/atomos-compositor/src/paint.rs` | 4 |
| `crates/atomos-compositor/tests/windows.rs` | 2 |
| `crates/atomos-desktop-kit/src/operations/launcher.rs` | 2 |
| `crates/atomos-desktop-kit/src/operations/mod.rs` | 2 |
| `crates/atomos-desktop-kit/src/operations/pie/imp.rs` | 1 |
| `crates/atomos-forecasts/src/cell.rs` | 8 |
| `crates/atomos-forecasts/src/forecast.rs` | 4 |
| `crates/atomos-forecasts/src/state.rs` | 4 |
| `crates/atomos-image-viewer-model/tests/properties.rs` | 35 |
| `crates/atomos-jsonpath/tests/properties.rs` | 1 |
| `crates/atomos-location/src/position.rs` | 4 |
| `crates/atomos-location/tests/coarsening.rs` | 12 |
| `crates/atomos-location/tests/ranking.rs` | 1 |
| `crates/atomos-manual-build/src/manual/contrast.rs` | 3 |
| `crates/atomos-multiprecision/src/raw.rs` | 1 |
| `crates/atomos-multiprecision/tests/complex.rs` | 6 |
| `crates/atomos-multiprecision/tests/float.rs` | 3 |
| `crates/atomos-ntp/src/algorithm/kalman/select.rs` | 2 |
| `crates/atomos-ntp/src/algorithm/kalman/source.rs` | 5 |
| `crates/atomos-ntp/src/time.rs` | 1 |
| `crates/atomos-openraster/tests/properties.rs` | 4 |
| `crates/atomos-places/tests/lookup.rs` | 2 |
| `crates/atomos-places/tests/sun.rs` | 2 |
| `crates/atomos-sound-recorder-model/tests/peaks.rs` | 1 |
| `crates/atomos-sound-recorder-model/tests/waveform.rs` | 5 |
| `crates/atomos-system-monitor-model/src/smooth.rs` | 1 |
| `crates/atomos-weather-model/tests/forecast.rs` | 5 |
| `crates/atomos-weather-model/tests/hours.rs` | 1 |
| `crates/atomos-weather-model/tests/trends.rs` | 2 |
| `crates/atomos-weather-model/tests/units.rs` | 1 |
