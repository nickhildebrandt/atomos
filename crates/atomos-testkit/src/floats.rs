// SPDX-License-Identifier: Apache-2.0

//! A float drawn from a range in a property test, the one way (§5d rule
//! 34): [`within`], which draws an integer and scales it onto the range.
//!
//! proptest 1.12.0's own strategy for a range of floats -- `0.0..1.0_f32`,
//! `-5.0_f64..=5.0` -- fails now and then before the test's body runs: its
//! sampler (`src/num/float_samplers.rs`, line 139, which a panic places
//! at line 499, in the macro's expansion) splits the range into
//! intervals whose first may reach past a bound, and the debug assertion
//! that the overshoot is less than a step, `self.low - result <
//! initial.step`, does not always hold. A test of the Image Viewer's model
//! failed so on 2026-12-23 (`auto_answers_a_dimmed_photo_with_as_much_more_
//! exposure`, "assertion failed: self.low - result < initial.step"), and
//! any property test of a float range could have. 1.12.0 is the latest
//! release. [`within`] reaches no float sampler of proptest's: it draws an
//! integer of the float's resolution -- 2^53 steps for an `f64`, 2^24 for
//! an `f32`, one for each value of the significand -- and maps it onto the
//! range, exactly onto both ends of an inclusive one and never onto the
//! upper end of a half-open one. The integer shrinks towards nought, so a
//! failing case shrinks towards the lower bound.

use std::fmt;
use std::ops::{Range, RangeInclusive};

use proptest::strategy::Strategy;

/// A float a range of [`within`] holds: `f32` or `f64`.
pub trait Float: Copy + PartialOrd + fmt::Debug + 'static {
    /// The steps a range is divided into: one for each value of the
    /// significand.
    const STEPS: u64;

    /// The float `step` of [`Float::STEPS`] steps from `low` towards
    /// `high`: `low` at nought, `high` at the last, and never outside the
    /// two.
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
/// `high` or not: a half-open range's last step may round onto its upper
/// bound, and gives the float below it then.
fn drawn_at<F: Float>(low: F, high: F, inclusive: bool, step: u64) -> F {
    let value = F::at(low, high, step);
    if !inclusive && value >= high {
        high.below()
    } else {
        value
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{Just, prop_assert, prop_assert_eq, prop_oneof, proptest};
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
    fn the_first_and_last_steps_are_the_bounds_exactly() {
        for (low, high) in [(0.0, 1.0), (-5.0, 5.0), (0.4, 1.0), (f64::MIN, f64::MAX)] {
            assert_eq!(f64::at(low, high, 0).to_bits(), low.to_bits());
            assert_eq!(f64::at(low, high, f64::STEPS).to_bits(), high.to_bits());
        }
        for (low, high) in [
            (0.0_f32, 1.0),
            (-1.0, 1.0),
            (0.1, 0.9),
            (f32::MIN, f32::MAX),
        ] {
            assert_eq!(f32::at(low, high, 0).to_bits(), low.to_bits());
            assert_eq!(f32::at(low, high, f32::STEPS).to_bits(), high.to_bits());
        }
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

    proptest! {
        #![proptest_config(crate::properties::configuration())]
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
            let at = f64::at(low, high, step);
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
            let at = f32::at(-5.0, 5.0, step);
            prop_assert!((-5.0..=5.0).contains(&at), "step {step}: {at}");
            prop_assert_eq!(at.to_bits() == 5.0_f32.to_bits(), step == f32::STEPS);
        }
    }
}
