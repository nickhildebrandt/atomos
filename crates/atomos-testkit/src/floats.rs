// SPDX-License-Identifier: Apache-2.0

//! A float drawn from a range in a property test, the one way (§5d rule
//! 34): [`within`], which draws an integer and scales it onto the range.
//!
//! proptest 1.12.0's own strategy for a range of floats -- `0.2..0.5_f32`,
//! `-5.0_f64..=5.0`, `x..` and the other two forms alike -- fails now and
//! then before the test's body runs ([measurement 0361]). Its sampler
//! (`src/num/float_samplers.rs`) divides the range into steps of one unit
//! in the last place of the bound greater in magnitude (the lower on a
//! tie), counted from that bound. Where that is the upper bound the step
//! is negative, and the last step reaches below the lower bound when the
//! lower bound is no multiple of it. A draw there is clamped to the lower
//! bound, but a debug assertion first compares the overshoot, which is
//! positive, with the signed step (line 139, `self.low - result <
//! initial.step`; a panic places it at line 499 for an `f32`, 500 for an
//! `f64`, in the macro's expansion), and fails at every such draw: about
//! 2.5 in 10^8 draws of `0.2..0.5_f32`, 6.7 in 10^8 of `0.2..3.0_f32`, one
//! in eight of the three floats from `1.0 - 2^-24` to `1.0 + 2^-23`. The
//! assertion of the upper side fails too where a subtraction rounds an
//! overshoot to a whole step, far more rarely (1.8 in 10^15 draws of
//! `..1.0_f32`). A test of the Image Viewer's model failed so on
//! 2026-12-23, and on a tree without this module again on 2026-12-24
//! (`auto_answers_a_dimmed_photo_with_as_much_more_exposure`, about once in
//! 1,330 runs; `PROPTEST_RNG_SEED=891` reproduces it). The defect is
//! reported upstream (proptest issue 683), and its fix, comparing with the
//! step's magnitude (pull request 684), is in no release: 1.12.0 is the
//! latest. A release holding it ends the reason for this module and §5d
//! rule 34: the test target `proptest_float_sampler`, which draws from
//! proptest's own sampler until the defect shows, fails the day the lock
//! takes such a release, and says to remove both. [`within`] reaches no float sampler of proptest's: it draws an
//! integer of the float's resolution -- 2^53 steps for an `f64`, 2^24 for
//! an `f32`, one for each value of the significand -- and maps it onto the
//! range, exactly onto both ends of an inclusive one and never onto the
//! upper end of a half-open one. The integer shrinks towards nought, so a
//! failing case shrinks towards the lower bound.
//!
//! [measurement 0361]: ../../../docs/measurements/0361-proptest-s-sampler-of-a-float-range.md

use std::fmt;
use std::ops::{Range, RangeInclusive};

use proptest::strategy::Strategy;

/// A float a range of [`within`] holds: `f32` or `f64`.
pub trait Float: Copy + PartialOrd + fmt::Debug + 'static {
    /// The steps a range is divided into: one for each value of the
    /// significand.
    const STEPS: u64;

    /// The float `step` of [`Float::STEPS`] steps from `low` towards
    /// `high`, for a step between the first and the last, and never outside
    /// the two bounds. The first and the last steps are the bounds
    /// themselves, which [`within`] takes as they are, without this.
    fn at(low: Self, high: Self, step: u64) -> Self;

    /// The greatest float below this one.
    #[must_use]
    fn below(self) -> Self;

    /// Whether the float is neither infinite nor NaN.
    fn is_finite(self) -> bool;
}

impl Float for f64 {
    const STEPS: u64 = 1 << 53;

    fn at(low: Self, high: Self, step: u64) -> Self {
        #[expect(
            clippy::cast_precision_loss,
            reason = "a step is at most 2^53, exact in a double"
        )]
        let share = step as Self / Self::STEPS as Self;
        // Weighted, never `low + (high - low) * share`: the difference of
        // f64::MIN and f64::MAX is infinite, and so would be the float.
        (low * (1.0 - share) + high * share).clamp(low, high)
    }

    fn below(self) -> Self {
        self.next_down()
    }

    fn is_finite(self) -> bool {
        self.is_finite()
    }
}

impl Float for f32 {
    const STEPS: u64 = 1 << 24;

    fn at(low: Self, high: Self, step: u64) -> Self {
        #[expect(
            clippy::cast_precision_loss,
            reason = "a step is at most 2^24, exact in a single"
        )]
        let share = step as Self / Self::STEPS as Self;
        (low * (1.0 - share) + high * share).clamp(low, high)
    }

    fn below(self) -> Self {
        self.next_down()
    }

    fn is_finite(self) -> bool {
        self.is_finite()
    }
}

/// A range [`within`] draws from: `low..high` or `low..=high`, of `f32` or
/// `f64`.
pub trait Bounds {
    /// The float the range holds.
    type Value: Float;

    /// Whether the upper bound is in the range.
    const INCLUSIVE: bool;

    /// The lower bound and the upper.
    fn bounds(self) -> (Self::Value, Self::Value);
}

impl<F: Float> Bounds for Range<F> {
    type Value = F;
    const INCLUSIVE: bool = false;

    fn bounds(self) -> (F, F) {
        (self.start, self.end)
    }
}

impl<F: Float> Bounds for RangeInclusive<F> {
    type Value = F;
    const INCLUSIVE: bool = true;

    fn bounds(self) -> (F, F) {
        self.into_inner()
    }
}

/// A float drawn evenly from `range` -- in place of the range itself as a
/// strategy, whose sampler fails now and then (the module's documentation):
/// `x in floats::within(0.0..1.0_f32)`. An inclusive range gives both of
/// its ends, a half-open one its lower end and never its upper; a case
/// shrinks towards the lower end.
///
/// # Panics
///
/// Where a bound is infinite or NaN, or the range is empty -- its lower
/// bound above its upper, or a half-open range's bounds equal -- as
/// proptest's own range would.
pub fn within<R: Bounds>(range: R) -> impl Strategy<Value = R::Value> {
    let (low, high) = range.bounds();
    assert!(
        low.is_finite() && high.is_finite(),
        "the bounds of a float range are finite, and {low:?} and {high:?} are not both"
    );
    assert!(
        if R::INCLUSIVE {
            low <= high
        } else {
            low < high
        },
        "a float range holds a float, and {low:?} to {high:?} (inclusive: {}) holds none",
        R::INCLUSIVE
    );
    let last = if R::INCLUSIVE {
        R::Value::STEPS
    } else {
        R::Value::STEPS - 1
    };
    (0..=last).prop_map(move |step| drawn_at(low, high, R::INCLUSIVE, step))
}

/// The float of `step` in the range of `low` and `high`, `inclusive` of
/// `high` or not: the bounds themselves at the first and the last step, a
/// signed zero kept, and a half-open range's last step, which may round
/// onto its upper bound, the float below it then.
fn drawn_at<F: Float>(low: F, high: F, inclusive: bool, step: u64) -> F {
    let value = if step == 0 {
        low
    } else if step == F::STEPS {
        high
    } else {
        F::at(low, high, step)
    };
    if !inclusive && value >= high {
        high.below()
    } else {
        value
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{Just, prop, prop_assert, prop_assert_eq, prop_oneof, proptest};
    use proptest::strategy::{Strategy, ValueTree};
    use proptest::test_runner::TestRunner;

    use super::{Float, drawn_at, within};

    /// The value `strategy` gives first to a deterministic runner, and the
    /// tree that shrinks it.
    fn drawn<S: Strategy>(strategy: &S) -> S::Tree {
        strategy
            .new_tree(&mut TestRunner::deterministic())
            .unwrap_or_else(|why| panic!("no value: {why}"))
    }

    /// A step near nought, near the last of `steps`, or anywhere: the ends
    /// are where a float leaves its bounds.
    fn step(steps: u64) -> impl Strategy<Value = u64> {
        prop_oneof![0..16_u64, steps - 16..=steps, 0..=steps]
    }

    #[test]
    fn a_half_open_range_gives_the_float_below_its_upper_bound_for_it() {
        // The last step of [1, 2) is 2 - 2^-24 for an f32, half-way between
        // the greatest float below 2 and 2, which rounds to 2: the step
        // reaches the upper bound, and the strategy gives the float below.
        assert_eq!(
            f32::at(1.0, 2.0, f32::STEPS - 1).to_bits(),
            2.0_f32.to_bits()
        );
        assert_eq!(
            drawn_at(1.0_f32, 2.0, false, f32::STEPS - 1).to_bits(),
            (2.0 - f32::EPSILON).to_bits()
        );
        // So for a double: 2 - 2^-53 rounds to 2.
        assert_eq!(
            f64::at(1.0, 2.0, f64::STEPS - 1).to_bits(),
            2.0_f64.to_bits()
        );
        assert_eq!(
            drawn_at(1.0_f64, 2.0, false, f64::STEPS - 1).to_bits(),
            (2.0 - f64::EPSILON).to_bits()
        );
        // An inclusive range keeps its upper bound.
        assert_eq!(
            drawn_at(1.0_f64, 2.0, true, f64::STEPS).to_bits(),
            2.0_f64.to_bits()
        );
        let mut runner = TestRunner::deterministic();
        let strategy = within(1.0_f32 + f32::EPSILON..2.0);
        for _ in 0..1000 {
            let value = strategy
                .new_tree(&mut runner)
                .unwrap_or_else(|why| panic!("no value: {why}"))
                .current();
            assert!((1.0 + f32::EPSILON..2.0).contains(&value), "{value}");
        }
    }

    #[test]
    fn a_case_shrinks_to_the_lower_bound() {
        let mut tree = drawn(&within(-3.0_f64..=7.0));
        while tree.simplify() {}
        assert_eq!(tree.current().to_bits(), (-3.0_f64).to_bits());
        let mut tree = drawn(&within(0.25_f32..0.75));
        while tree.simplify() {}
        assert_eq!(tree.current().to_bits(), 0.25_f32.to_bits());
    }

    #[test]
    fn a_range_of_one_float_gives_it() {
        assert_eq!(
            drawn(&within(0.5_f64..=0.5)).current().to_bits(),
            0.5_f64.to_bits()
        );
    }

    #[test]
    #[should_panic(
        expected = "a float range holds a float, and 1.0 to 1.0 (inclusive: false) holds none"
    )]
    fn an_empty_range_is_refused() {
        let _ = within(1.0_f64..1.0);
    }

    #[test]
    #[should_panic(
        expected = "the bounds of a float range are finite, and 0.0 and inf are not both"
    )]
    fn an_infinite_bound_is_refused() {
        let _ = within(0.0..=f64::INFINITY);
    }

    #[test]
    fn both_ends_of_an_inclusive_range_are_reached() {
        // A range of few floats: the 2^24 steps over the 2^8 floats past 1
        // of [1, 1 + 2^-15] give each end steps of its own to land on.
        let high = 1.0 + 2.0_f32.powi(-15);
        let strategy = within(1.0..=high);
        let mut runner = TestRunner::deterministic();
        let (mut low_seen, mut high_seen) = (false, false);
        for _ in 0..10_000 {
            let value = strategy
                .new_tree(&mut runner)
                .unwrap_or_else(|why| panic!("no value: {why}"))
                .current();
            low_seen |= value.to_bits() == 1.0_f32.to_bits();
            high_seen |= value.to_bits() == high.to_bits();
        }
        assert!(low_seen && high_seen, "low: {low_seen}, high: {high_seen}");
    }

    #[test]
    fn the_range_proptest_s_sampler_fails_once_in_eight_draws_gives_each_of_its_floats() {
        // [1 - 2^-24, 1 + 2^-23] holds three floats of a single. proptest's
        // sampler counts its two steps of 2^-23 down from the upper bound,
        // the last reaching 2^-24 below the lower, and fails its assertion
        // at one draw in eight (measurement 0361): within gives the three
        // floats, the bounds among them, and nothing beyond them.
        let (low, high) = (1.0_f32.next_down(), 1.0 + f32::EPSILON);
        let floats = [low, 1.0, high].map(f32::to_bits);
        let strategy = within(low..=high);
        let mut runner = TestRunner::deterministic();
        let mut seen = [false; 3];
        for _ in 0..1000 {
            let value = strategy
                .new_tree(&mut runner)
                .unwrap_or_else(|why| panic!("no value: {why}"))
                .current();
            let at = floats.iter().position(|bits| *bits == value.to_bits());
            let Some(at) = at else {
                panic!("{value} is none of {low}, 1 and {high}");
            };
            seen[at] = true;
        }
        assert_eq!(seen, [true; 3]);
    }

    /// Two floats of `classes`, the lesser first: drawn by proptest's classes
    /// of floats, which reach no sampler of a range, and given here without
    /// the infinities and NaN its `ANY` holds, so finite of any sign and size.
    fn finite<F>(classes: F) -> impl Strategy<Value = (F::Value, F::Value)>
    where
        F: Strategy + Clone,
        F::Value: PartialOrd + Copy,
    {
        (classes.clone(), classes).prop_map(|(a, b)| if a <= b { (a, b) } else { (b, a) })
    }

    proptest! {
        #![proptest_config(crate::properties::configuration())]
        #[test]
        fn the_first_step_of_any_finite_range_is_its_lower_bound_and_the_last_its_upper(
            (low, high) in finite(
                prop::num::f64::POSITIVE
                    | prop::num::f64::NEGATIVE
                    | prop::num::f64::NORMAL
                    | prop::num::f64::SUBNORMAL
                    | prop::num::f64::ZERO,
            ),
            (small, large) in finite(
                prop::num::f32::POSITIVE
                    | prop::num::f32::NEGATIVE
                    | prop::num::f32::NORMAL
                    | prop::num::f32::SUBNORMAL
                    | prop::num::f32::ZERO,
            ),
        ) {
            // The bounds themselves, bit for bit: a signed zero too.
            prop_assert_eq!(drawn_at(low, high, true, 0).to_bits(), low.to_bits());
            prop_assert_eq!(drawn_at(low, high, true, f64::STEPS).to_bits(), high.to_bits());
            prop_assert_eq!(drawn_at(small, large, true, 0).to_bits(), small.to_bits());
            prop_assert_eq!(
                drawn_at(small, large, true, f32::STEPS).to_bits(),
                large.to_bits()
            );
            if low < high {
                let last = drawn_at(low, high, false, f64::STEPS - 1);
                prop_assert!(low <= last && last < high, "{last} of {low}..{high}");
            }
            if small < large {
                let last = drawn_at(small, large, false, f32::STEPS - 1);
                prop_assert!(small <= last && last < large, "{last} of {small}..{large}");
            }
        }

        #[test]
        fn every_double_drawn_is_within_its_bounds(
            (low, high, value, below) in (within(-1.0e300_f64..=1.0e300), within(0.0_f64..=1.0))
                .prop_flat_map(|(low, share)| {
                    let high = low + share * (1.0e300 - low);
                    (Just(low), Just(high), within(low..=high), within(low..high.max(low.next_up())))
                }),
            step in step(f64::STEPS),
        ) {
            prop_assert!((low..=high).contains(&value), "{value} of {low}..={high}");
            prop_assert!(low <= below && below < high.max(low.next_up()), "{below} of {low}..{high}");
            let at = drawn_at(low, high, true, step);
            prop_assert!((low..=high).contains(&at), "step {step}: {at} of {low}..={high}");
        }

        #[test]
        fn every_single_drawn_is_within_its_bounds(
            value in within(-5.0_f32..5.0),
            share in within(0.0_f32..=1.0),
            step in step(f32::STEPS),
        ) {
            prop_assert!((-5.0..5.0).contains(&value));
            prop_assert!((0.0..=1.0).contains(&share));
            let at = drawn_at(-5.0_f32, 5.0, true, step);
            prop_assert!((-5.0..=5.0).contains(&at), "step {step}: {at}");
            prop_assert_eq!(at.to_bits() == 5.0_f32.to_bits(), step == f32::STEPS);
        }
    }
}
