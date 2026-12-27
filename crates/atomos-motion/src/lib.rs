// SPDX-License-Identifier: Apache-2.0

//! The desktop's one motion
//! ([decision 0257](../../../docs/decisions/0257-the-desktop-s-one-motion.md),
//! the desktop's rulebook R20.6 to R20.12): the one duration every
//! transition of atomos's own takes, the pulse of a state that asks to be
//! seen, and the two curves -- one for what fades, one for what moves.
//!
//! The apps move through `atomos-desktop-kit`'s `motion`, which gives
//! libadwaita's animations these values and curves; the compositor, which
//! draws without GTK, computes its frames by the same ones here. That is
//! what makes the desktop's motion one by construction: no program of it
//! names a duration or a curve of its own. It depends on nothing, so that
//! both may.

#![forbid(unsafe_code)]

/// How long a transition takes, in milliseconds: a crossfade, a step's
/// slide, a fade, a move. The default of GTK's stack and of libadwaita's
/// view stack, and Material 3's `short4`, the duration of a change within
/// a view.
pub const MILLISECONDS: u32 = 200;

/// [`MILLISECONDS`] in microseconds, the compositor's clock.
pub const MICROSECONDS: i64 = 200_000;

/// How long a pulse takes each way, from full to dim and back, in
/// milliseconds: a second, as GNOME's apps blink a paused time.
pub const PULSE_MILLISECONDS: u32 = 1000;

/// The opacity a pulse dims to: libadwaita's `.dimmed`, 55 %.
pub const DIM: f64 = 0.55;

/// The two curves of the desktop's motion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Curve {
    /// What fades -- a crossfade, a fade in or out, a flash, a pulse:
    /// libadwaita's `ease`, CSS's `ease`, `cubic-bezier(0.25, 0.1, 0.25,
    /// 1)`.
    Fade,
    /// What moves to another place -- a step's slide, a view paged, the
    /// overview's windows: GTK's and libadwaita's ease-out cubic,
    /// `1 - (1 - t)^3`.
    Move,
}

impl Curve {
    /// The share of its way the motion has gone at the share `time` of its
    /// duration, both from 0 to 1. A time before the start is the start, one
    /// after the end the end, and one that is no number the start.
    #[must_use]
    pub fn at(self, time: f64) -> f64 {
        let time = if time >= 1.0 {
            1.0
        } else if time > 0.0 {
            time
        } else {
            0.0
        };
        match self {
            Self::Fade => bezier((0.25, 0.1), (0.25, 1.0), time),
            Self::Move => {
                let left = 1.0 - time;
                1.0 - left * left * left
            }
        }
    }
}

/// The cubic Bezier curve from (0, 0) to (1, 1) through the control points
/// `first` and `second`, as CSS's `cubic-bezier` is: its height where it is
/// `x` across. Its `x` rises monotonically with the parameter wherever both
/// control points lie between 0 and 1 across, so the parameter is found by
/// halving, to below a millionth of the way.
fn bezier(first: (f64, f64), second: (f64, f64), x: f64) -> f64 {
    let point = |one: f64, two: f64, parameter: f64| {
        let rest = 1.0 - parameter;
        3.0 * rest * rest * parameter * one
            + 3.0 * rest * parameter * parameter * two
            + parameter * parameter * parameter
    };
    let (mut low, mut high) = (0.0_f64, 1.0_f64);
    for _ in 0..30 {
        let middle = f64::midpoint(low, high);
        if point(first.0, second.0, middle) < x {
            low = middle;
        } else {
            high = middle;
        }
    }
    point(first.1, second.1, f64::midpoint(low, high))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Curve, MICROSECONDS, MILLISECONDS};

    /// Within a millionth.
    fn near(left: f64, right: f64) -> bool {
        (left - right).abs() < 1e-6
    }

    #[test]
    fn the_duration_is_one_in_both_clocks() {
        assert_eq!(MICROSECONDS, i64::from(MILLISECONDS) * 1000);
    }

    #[test]
    fn both_curves_go_from_the_start_to_the_end() {
        for curve in [Curve::Fade, Curve::Move] {
            assert!(near(curve.at(0.0), 0.0), "{curve:?}");
            assert!(near(curve.at(1.0), 1.0), "{curve:?}");
            assert!(near(curve.at(-3.0), 0.0), "{curve:?} before the start");
            assert!(near(curve.at(7.0), 1.0), "{curve:?} after the end");
            assert!(near(curve.at(f64::NAN), 0.0), "{curve:?} of no number");
        }
    }

    #[test]
    fn both_curves_only_rise() {
        for curve in [Curve::Fade, Curve::Move] {
            let mut before = 0.0;
            for step in 1..=1000 {
                let now = curve.at(f64::from(step) / 1000.0);
                assert!(now >= before, "{curve:?} falls at {step}");
                before = now;
            }
        }
    }

    // Oracles: ease-out cubic's closed form, and CSS's `ease` solved to
    // double precision apart from this crate. The kit's motion test holds
    // both to libadwaita's own easings.
    /// Verifies: R20.7.
    #[test]
    fn the_curves_are_ease_and_ease_out_cubic() {
        assert!(near(Curve::Move.at(0.5), 0.875));
        assert!(near(Curve::Move.at(0.25), 0.578_125));
        assert!((Curve::Fade.at(0.5) - 0.802_403).abs() < 1e-5);
        assert!((Curve::Fade.at(0.25) - 0.408_511).abs() < 1e-5);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_time_is_a_share_of_the_way_that_rises_with_it(
            earlier in proptest::num::f64::ANY,
            later in proptest::num::f64::ANY,
        ) {
            for curve in [Curve::Fade, Curve::Move] {
                let (first, second) = (curve.at(earlier), curve.at(later));
                prop_assert!((0.0..=1.0).contains(&first), "{curve:?} at {earlier}: {first}");
                if earlier <= later {
                    prop_assert!(first <= second + 1e-9, "{curve:?} falls from {earlier} to {later}");
                }
            }
        }
    }
}
