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
//!
//! The motions an app hands the compositor to run on a layer of its window
//! while it sleeps -- a caret's blink, a fade, a move, a pulse
//! (`atomos_motion_v1`, the user interface library's design; decision
//! 0393) -- are this crate's table too, [`Motion`]: each a pure function
//! of the time since its start ([`Motion::value`]) and of the person's
//! reduced motion, with the spans in which its value changes
//! ([`Motion::span`]), so that the compositor draws a frame only where it
//! does. The caret's blink is [`CARET`].

#![forbid(unsafe_code)]

/// How long a transition takes, in milliseconds: a crossfade, a step's
/// slide, a fade, a move. The default of GTK's stack and of libadwaita's
/// view stack, and Material 3's `short4`, the duration of a change within
/// a view.
pub const MILLISECONDS: u32 = 200;

/// [`MILLISECONDS`] in microseconds, the compositor's clock.
pub const MICROSECONDS: i64 = 200_000;

/// How long a move handed on by a speed takes, in microseconds: what a
/// thing let go of in motion -- a workspace or the overview under the
/// fingers -- takes to go `distance` on to its goal at `speed` towards it,
/// both in one unit, the speed per microsecond.
///
/// It goes on [`Curve::Move`], which starts three times as fast as its
/// average: over the one duration its start is `3 * distance /
/// MICROSECONDS`. Where the speed handed on is faster, the move takes the
/// span whose start is that speed, `3 * distance / speed`, shorter than
/// the one duration -- the last part of the one curve, which is the curve
/// itself over a shorter span (`1 - (1 - t)^3`'s tail from any point,
/// scaled, is `1 - (1 - t)^3` again) -- so that the thing goes on at the
/// speed it was let go at, never jumping in speed, and never takes longer
/// than the one duration. Where the speed is slower, none, or away from
/// the goal, the move takes the one duration, which starts faster than
/// the thing came. No way to go takes no time.
///
/// gnome-shell's `SwipeTracker` hands its speed on by the same rule
/// (`duration = |distance / velocity| * DURATION_MULTIPLIER`, 3, on
/// `EASE_OUT_CUBIC`; `js/ui/swipeTracker.js:652`, gnome-shell 51.0) and
/// holds it between 100 ms and 400 ms; here the bound is the one duration
/// alone (decision 0257), and a faster speed is kept, not slowed.
#[must_use]
pub fn handed_us(distance: f64, speed: f64) -> i64 {
    let distance = distance.abs();
    if distance.is_nan() || distance <= 0.0 {
        return 0;
    }
    // The span whose start is the speed handed on, where it is shorter
    // than the one duration's: none for a speed without end.
    #[expect(
        clippy::cast_precision_loss,
        reason = "the one duration in microseconds, far below 2^52"
    )]
    let whole = MICROSECONDS as f64;
    let span = 3.0 * distance / speed;
    if (0.0..whole).contains(&span) {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "a span between nought and the one duration"
        )]
        let span_us = span.round() as i64;
        span_us
    } else {
        MICROSECONDS
    }
}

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
        let time = share_within(time);
        match self {
            Self::Fade => {
                let (first, second) = FADE;
                point(first.1, second.1, parameter(first.0, second.0, time))
            }
            Self::Move => {
                let left = 1.0 - time;
                1.0 - left * left * left
            }
        }
    }

    /// The way back of [`Self::at`]: the share of its duration at which the
    /// motion has gone the share `way` of its way, both from 0 to 1 -- what
    /// a length laid along the curve, as libadwaita's clamp lays its child,
    /// is measured back by. A way before the start is the start, one after
    /// the end the end, and one that is no number the start.
    #[must_use]
    pub fn time_of(self, way: f64) -> f64 {
        let way = share_within(way);
        match self {
            Self::Fade => {
                let (first, second) = FADE;
                point(first.0, second.0, parameter(first.1, second.1, way))
            }
            Self::Move => 1.0 - (1.0 - way).cbrt(),
        }
    }
}

/// A blink: a cycle of four phases -- shown, fading out, hidden, fading in
/// -- each a number of milliseconds, a fade on [`Curve::Fade`], that
/// starts half a cycle after its start, shown until then, and ends
/// [`Blink::timeout`] milliseconds after its start, shown from then on.
/// GTK 4.18's caret is one (`gtktext.c`'s `blink_alpha`, `blink_cb` and
/// `add_blink_timeout`): a cycle of `gtk-cursor-blink-time` (1,200 ms) in
/// four equal quarters, begun half a cycle after the last input, for
/// `gtk-cursor-blink-timeout` (10 s) after it. GTK fades linearly; here a
/// fade is the desktop's fade, as decision 0257 asks of the caret since
/// decision 0393. A hard blink is a blink whose fades take no time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Blink {
    /// How long it is shown whole, in milliseconds.
    pub shown: u32,
    /// How long it fades out.
    pub fading_out: u32,
    /// How long it is hidden.
    pub hidden: u32,
    /// How long it fades in.
    pub fading_in: u32,
    /// How long after its start it blinks, then shown whole for good: GTK's
    /// blink timeout, counted from the last input as GTK counts it.
    pub timeout: u32,
}

/// The caret's blink (decision 0393, the owner's question F3 (b): the fade
/// (recommended) or the hard blink): GTK 4.18's fade, shown, fading out,
/// hidden and fading in for 300 ms each, from 600 ms after the last input
/// until 10 s after it -- the recommended answer, which keeps the look of
/// today. The hard blink, as GTK 3 and the drawing study's prototypes
/// blinked, is shown 800 ms and hidden 400 ms, its fades of no time; the
/// owner's answer sets this value, and no setting chooses between them.
pub const CARET: Blink = Blink {
    shown: 300,
    fading_out: 300,
    hidden: 300,
    fading_in: 300,
    timeout: 10_000,
};

/// One phase of a blink: how long, in microseconds, and the opacity it
/// goes from and to -- one number where it stays.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Phase {
    length_us: i64,
    from: f64,
    to: f64,
}

impl Blink {
    /// Its cycle, in microseconds: its four phases together.
    #[must_use]
    pub const fn cycle_us(self) -> i64 {
        (self.shown as i64 + self.fading_out as i64 + self.hidden as i64 + self.fading_in as i64)
            * 1000
    }

    /// When its cycle begins, in microseconds after its start: half a
    /// cycle, as GTK delays the blink after an input.
    #[must_use]
    pub const fn begins_us(self) -> i64 {
        self.cycle_us() / 2
    }

    /// When it ends, in microseconds after its start, shown whole from then
    /// on.
    #[must_use]
    pub const fn ends_us(self) -> i64 {
        self.timeout as i64 * 1000
    }

    /// Its phases in their order; a fade at once where `reduced`, lying at
    /// its end throughout, as every transition does under reduced motion.
    fn phases(self, reduced: bool) -> [Phase; 4] {
        let (out, back) = if reduced { (0.0, 1.0) } else { (1.0, 0.0) };
        let length = |milliseconds: u32| i64::from(milliseconds) * 1000;
        [
            Phase {
                length_us: length(self.shown),
                from: 1.0,
                to: 1.0,
            },
            Phase {
                length_us: length(self.fading_out),
                from: out,
                to: 0.0,
            },
            Phase {
                length_us: length(self.hidden),
                from: 0.0,
                to: 0.0,
            },
            Phase {
                length_us: length(self.fading_in),
                from: back,
                to: 1.0,
            },
        ]
    }

    /// Where `elapsed_us` lies in its cycle: the phase, how far into it,
    /// and when it began, in microseconds after the blink's start. `None`
    /// outside the cycle's run: before it begins and from its end.
    fn locate(self, elapsed_us: i64, reduced: bool) -> Option<(usize, i64, i64)> {
        let cycle = self.cycle_us();
        if cycle <= 0 || elapsed_us < self.begins_us() || elapsed_us >= self.ends_us() {
            return None;
        }
        let into_cycle = (elapsed_us - self.begins_us()) % cycle;
        let cycle_began = elapsed_us - into_cycle;
        // The phases add up to the cycle, so the offset into it lies in
        // one: the first that ends after it, the last where no earlier one
        // does. A phase of no length ends where it begins, and is passed.
        let phases = self.phases(reduced);
        let (mut index, mut began) = (0, 0);
        while index + 1 < phases.len() && into_cycle >= began + phases[index].length_us {
            began += phases[index].length_us;
            index += 1;
        }
        Some((index, into_cycle - began, cycle_began + began))
    }

    /// Its opacity `elapsed_us` after its start, from 0 to 1.
    fn value(self, elapsed_us: i64, reduced: bool) -> f64 {
        let Some((index, into_us, _)) = self.locate(elapsed_us, reduced) else {
            return 1.0;
        };
        let phase = self.phases(reduced)[index];
        phase.from + (phase.to - phase.from) * Curve::Fade.at(share(into_us, phase.length_us))
    }

    /// The span `elapsed_us` lies in.
    fn span(self, elapsed_us: i64, reduced: bool) -> Span {
        let begins = self.begins_us();
        let Some((index, _, began_us)) = self.locate(elapsed_us, reduced) else {
            // Shown whole before the cycle and from its end: still until
            // the cycle's first change, or for good.
            if elapsed_us < begins && begins < self.ends_us() && self.cycle_us() > 0 {
                return self.still_from(1.0, 0, begins, reduced);
            }
            return Span::Still { until_us: None };
        };
        let phases = self.phases(reduced);
        #[expect(
            clippy::float_cmp,
            reason = "a phase that stays goes from and to the very same number"
        )]
        let changing = phases[index].from != phases[index].to;
        if changing {
            return Span::Changing;
        }
        self.still_from(
            phases[index].to,
            (index + 1) % phases.len(),
            began_us + phases[index].length_us,
            reduced,
        )
    }

    /// The span of the blink still at `value` until `at_us`, where the
    /// phase of `index` begins: until the first phase from there whose
    /// value is another, or the end of the blink where it is not shown
    /// whole until then.
    fn still_from(self, value: f64, index: usize, at_us: i64, reduced: bool) -> Span {
        let phases = self.phases(reduced);
        let ends = self.ends_us();
        let mut at = at_us;
        // A cycle has four phases: one of another value is among the next
        // four, where any is.
        for step in 0..phases.len() {
            if at >= ends {
                #[expect(
                    clippy::float_cmp,
                    reason = "shown whole is the number 1 exactly, which it ends at"
                )]
                let shown = value == 1.0;
                return Span::Still {
                    until_us: (!shown).then_some(ends),
                };
            }
            let phase = phases[(index + step) % phases.len()];
            #[expect(
                clippy::float_cmp,
                reason = "a phase that stays goes from and to the very same number"
            )]
            let other = phase.length_us > 0 && (phase.from != value || phase.to != value);
            if other {
                return Span::Still { until_us: Some(at) };
            }
            at += phase.length_us;
        }
        Span::Still { until_us: None }
    }
}

/// What a motion moves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Property {
    /// How opaque a layer is drawn: [`Motion::value`] is a factor from 0
    /// to 1 of its own opacity.
    Opacity,
    /// Where a layer is drawn: [`Motion::value`] is the share of the
    /// offset it starts from that is still to go, from 1 at its start to 0
    /// at its place.
    Offset,
}

/// Whether a motion's value changes at a time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Span {
    /// It changes from one moment to the next: each frame shows it anew.
    Changing,
    /// It stays as it is until `until_us`, in microseconds after the
    /// motion's start, where it changes at once or starts to change; for
    /// good where `None`.
    Still {
        /// When it changes next.
        until_us: Option<i64>,
    },
}

/// A motion of the desktop's table that a layer runs: one of decision
/// 0257's kinds, its duration and curve its own, so that no program
/// chooses another. Each is a pure function of the time since its start:
/// before its start it is where it starts, and after its end, where it
/// ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Motion {
    /// A layer fades in from nothing to its own opacity (0257's "a popover
    /// opened" and "reload"): [`MICROSECONDS`] on [`Curve::Fade`].
    FadeIn,
    /// A layer fades out from its own opacity to nothing, and stays so
    /// (0257's "what goes" -- an overlay scroll bar at rest).
    FadeOut,
    /// A layer moves from an offset to its place (0257's "a thing to
    /// another place"): [`MICROSECONDS`] on [`Curve::Move`].
    Move,
    /// A layer dims to [`DIM`] and comes back by turns, [`PULSE_MILLISECONDS`]
    /// each way on [`Curve::Fade`], until it is stopped (0257's "a state
    /// that asks to be seen").
    Pulse,
    /// A caret blinks: [`CARET`].
    Caret,
}

impl Motion {
    /// Every motion, in the order the protocol numbers them.
    pub const ALL: [Self; 5] = [
        Self::FadeIn,
        Self::FadeOut,
        Self::Move,
        Self::Pulse,
        Self::Caret,
    ];

    /// What it moves.
    #[must_use]
    pub const fn property(self) -> Property {
        match self {
            Self::FadeIn | Self::FadeOut | Self::Pulse | Self::Caret => Property::Opacity,
            Self::Move => Property::Offset,
        }
    }

    /// When it ends, in microseconds after its start; `None` for one that
    /// goes on until it is stopped.
    #[must_use]
    pub const fn ends_us(self) -> Option<i64> {
        match self {
            Self::FadeIn | Self::FadeOut | Self::Move => Some(MICROSECONDS),
            Self::Pulse => None,
            Self::Caret => Some(CARET.ends_us()),
        }
    }

    /// Its value `elapsed_us` after its start ([`Property`] says what of),
    /// as it is where `reduced`, the person's reduced motion, is asked or
    /// not: a transition at once, at its end from its start (decision
    /// 0257, R20.10), and a pulse not played.
    #[must_use]
    pub fn value(self, elapsed_us: i64, reduced: bool) -> f64 {
        let once = |curve: Curve| {
            if elapsed_us < 0 {
                0.0
            } else if reduced {
                1.0
            } else {
                curve.at(share(elapsed_us, MICROSECONDS))
            }
        };
        match self {
            Self::FadeIn => once(Curve::Fade),
            Self::FadeOut => 1.0 - once(Curve::Fade),
            Self::Move => 1.0 - once(Curve::Move),
            Self::Pulse => {
                if reduced || elapsed_us < 0 {
                    return 1.0;
                }
                let way = i64::from(PULSE_MILLISECONDS) * 1000;
                let into = elapsed_us % (2 * way);
                // Back on the same curve played backwards, as libadwaita
                // plays an alternating animation's return.
                let dimmed = if into < way {
                    Curve::Fade.at(share(into, way))
                } else {
                    Curve::Fade.at(share(2 * way - into, way))
                };
                1.0 - (1.0 - DIM) * dimmed
            }
            Self::Caret => CARET.value(elapsed_us, reduced),
        }
    }

    /// The span `elapsed_us` after its start lies in, where `reduced` is
    /// asked or not: whether its value changes there, or until when it
    /// stays -- what a frame is drawn for.
    #[must_use]
    pub fn span(self, elapsed_us: i64, reduced: bool) -> Span {
        match self {
            Self::FadeIn | Self::FadeOut | Self::Move => {
                if elapsed_us < 0 {
                    Span::Still { until_us: Some(0) }
                } else if !reduced && elapsed_us < MICROSECONDS {
                    Span::Changing
                } else {
                    Span::Still { until_us: None }
                }
            }
            Self::Pulse => {
                if reduced {
                    Span::Still { until_us: None }
                } else if elapsed_us < 0 {
                    Span::Still { until_us: Some(0) }
                } else {
                    Span::Changing
                }
            }
            Self::Caret => CARET.span(elapsed_us, reduced),
        }
    }
}

/// `elapsed_us` as a share of `length_us`, a length of something: every
/// caller's is -- the one duration, or a phase of a blink, which is never
/// found where it has no length.
fn share(elapsed_us: i64, length_us: i64) -> f64 {
    #[expect(
        clippy::cast_precision_loss,
        reason = "spans of microseconds of a motion, far below 2^52"
    )]
    let share = elapsed_us as f64 / length_us as f64;
    share
}

/// [`Curve::Fade`]'s two control points, CSS's `ease`.
const FADE: ((f64, f64), (f64, f64)) = ((0.25, 0.1), (0.25, 1.0));

/// `share` within 0 and 1: below, or no number, 0; above, 1.
fn share_within(share: f64) -> f64 {
    if share >= 1.0 {
        1.0
    } else if share > 0.0 {
        share
    } else {
        0.0
    }
}

/// One coordinate of the cubic Bezier curve from (0, 0) to (1, 1), as CSS's
/// `cubic-bezier` is, at `parameter`: across where `one` and `two` are its
/// control points' coordinates across, up where they are theirs up.
fn point(one: f64, two: f64, parameter: f64) -> f64 {
    let rest = 1.0 - parameter;
    3.0 * rest * rest * parameter * one
        + 3.0 * rest * parameter * parameter * two
        + parameter * parameter * parameter
}

/// The parameter at which the coordinate of control points `one` and `two`
/// is `value`. It rises monotonically with the parameter wherever both lie
/// between 0 and 1, as both of [`FADE`]'s do across and up, so it is found
/// by halving, to below a millionth of the way.
fn parameter(one: f64, two: f64, value: f64) -> f64 {
    let (mut low, mut high) = (0.0_f64, 1.0_f64);
    for _ in 0..30 {
        let middle = f64::midpoint(low, high);
        if point(one, two, middle) < value {
            low = middle;
        } else {
            high = middle;
        }
    }
    f64::midpoint(low, high)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{
        Blink, CARET, Curve, DIM, MICROSECONDS, MILLISECONDS, Motion, Property, Span, handed_us,
    };

    /// Within a millionth.
    fn near(left: f64, right: f64) -> bool {
        (left - right).abs() < 1e-6
    }

    /// A millisecond, in microseconds.
    const MS: i64 = 1000;

    /// The caret's opacity at `elapsed_us`, its fades as they are.
    fn caret(elapsed_us: i64) -> f64 {
        Motion::Caret.value(elapsed_us, false)
    }

    /// Still until `until_us`.
    const fn still(until_us: Option<i64>) -> Span {
        Span::Still { until_us }
    }

    #[test]
    fn the_caret_blinks_in_gtk_4_18_s_four_quarters_from_half_a_cycle_after_the_input() {
        // Oracle: gtktext.c of GTK 4.18 -- blink_alpha's four quarters of
        // gtk-cursor-blink-time (1,200 ms), begun half a cycle after the
        // input (add_blink_timeout's delay), ended at the 10 s timeout --
        // with 0257's fade where GTK fades linearly.
        assert_eq!(CARET.cycle_us(), 1200 * MS);
        assert_eq!(CARET.begins_us(), 600 * MS);
        for shown in [
            -5 * MS,
            0,
            599 * MS,
            600 * MS,
            899 * MS,
            1800 * MS,
            2099 * MS,
        ] {
            assert!(near(caret(shown), 1.0), "shown at {shown}");
        }
        assert!(near(caret(900 * MS), 1.0), "a fade starts where it was");
        assert!(near(caret(1050 * MS), 1.0 - Curve::Fade.at(0.5)));
        for hidden in [1200 * MS, 1350 * MS, 1499 * MS] {
            assert!(near(caret(hidden), 0.0), "hidden at {hidden}");
        }
        assert!(near(caret(1500 * MS), 0.0), "a fade in starts where it was");
        assert!(near(caret(1650 * MS), Curve::Fade.at(0.5)));
        // The last cycle is cut by the timeout in its fade in, and the
        // caret is shown whole from then on.
        assert!(near(caret(9999 * MS), Curve::Fade.at(99.0 / 300.0)));
        for after in [10_000 * MS, 10_001 * MS, i64::MAX] {
            assert!(near(caret(after), 1.0), "shown for good at {after}");
        }
        assert_eq!(Motion::Caret.ends_us(), Some(10_000 * MS));
    }

    #[test]
    fn the_caret_asks_for_frames_only_while_it_fades() {
        let span = |elapsed_us| Motion::Caret.span(elapsed_us, false);
        assert_eq!(span(-MS), still(Some(900 * MS)));
        assert_eq!(span(0), still(Some(900 * MS)));
        assert_eq!(span(900 * MS), Span::Changing);
        assert_eq!(span(1199 * MS), Span::Changing);
        assert_eq!(span(1200 * MS), still(Some(1500 * MS)));
        assert_eq!(span(1500 * MS), Span::Changing);
        assert_eq!(span(1800 * MS), still(Some(2100 * MS)));
        // The last cycle's hidden quarter, and its fade in to the end.
        assert_eq!(span(9600 * MS), still(Some(9900 * MS)));
        assert_eq!(span(9999 * MS), Span::Changing);
        assert_eq!(span(10_000 * MS), still(None));
        assert_eq!(span(i64::MAX), still(None));
    }

    #[test]
    fn under_reduced_motion_the_caret_s_fades_are_at_once_and_it_blinks_hard() {
        let value = |elapsed_us| Motion::Caret.value(elapsed_us, true);
        let span = |elapsed_us| Motion::Caret.span(elapsed_us, true);
        assert!(near(value(899 * MS), 1.0));
        assert!(near(value(900 * MS), 0.0), "the fade out lies at its end");
        assert!(near(value(1499 * MS), 0.0));
        assert!(near(value(1500 * MS), 1.0), "the fade in lies at its end");
        assert_eq!(span(0), still(Some(900 * MS)));
        assert_eq!(span(900 * MS), still(Some(1500 * MS)));
        assert_eq!(span(1500 * MS), still(Some(2100 * MS)));
        // The last change: hidden in the last cycle's last half, shown for
        // good at the timeout.
        assert_eq!(span(9300 * MS), still(Some(9900 * MS)));
        assert_eq!(span(9900 * MS), still(None));
    }

    #[test]
    fn a_hard_blink_is_a_blink_whose_fades_take_no_time() {
        // F3 (b)'s other answer, the hard blink: 800 ms shown, 400 ms hidden.
        let hard = Blink {
            shown: 800,
            fading_out: 0,
            hidden: 400,
            fading_in: 0,
            timeout: 10_000,
        };
        assert_eq!(hard.begins_us(), 600 * MS);
        assert!(near(hard.value(1399 * MS, false), 1.0));
        assert!(near(hard.value(1400 * MS, false), 0.0));
        assert!(near(hard.value(1799 * MS, false), 0.0));
        assert!(near(hard.value(1800 * MS, false), 1.0));
        assert_eq!(hard.span(0, false), still(Some(1400 * MS)));
        assert_eq!(hard.span(1400 * MS, false), still(Some(1800 * MS)));
        assert_eq!(hard.span(1800 * MS, false), still(Some(2600 * MS)));
        // Reduced motion changes nothing of it: it has no fade.
        for at in [0, 1400 * MS, 1800 * MS, 9999 * MS] {
            assert_eq!(hard.span(at, true), hard.span(at, false), "at {at}");
            assert!(near(hard.value(at, true), hard.value(at, false)));
        }
        // A blink of no cycle, or one whose cycle begins after its end,
        // never blinks.
        let never = Blink {
            shown: 0,
            fading_out: 0,
            hidden: 0,
            fading_in: 0,
            timeout: 10_000,
        };
        assert_eq!(never.span(0, false), still(None));
        assert!(near(never.value(5000 * MS, false), 1.0));
        let late = Blink {
            timeout: 500,
            ..CARET
        };
        assert_eq!(late.span(0, false), still(None));
        // A blink hidden past its end is shown at its end.
        let last = Blink {
            shown: 100,
            fading_out: 0,
            hidden: 2000,
            fading_in: 0,
            timeout: 2000,
        };
        assert_eq!(last.span(1500 * MS, false), still(Some(2000 * MS)));
        assert!(near(last.value(1999 * MS, false), 0.0));
        assert_eq!(last.span(2000 * MS, false), still(None));
        // A blink that is never hidden stays shown for good, its cycle
        // run or not.
        let shown = Blink {
            shown: 100,
            fading_out: 0,
            hidden: 0,
            fading_in: 0,
            timeout: 2000,
        };
        assert_eq!(shown.span(0, false), still(None));
        assert_eq!(shown.span(500 * MS, false), still(None));
        assert!(near(shown.value(500 * MS, false), 1.0));
    }

    #[test]
    fn a_transition_of_the_table_takes_the_one_duration_on_its_curve() {
        let half = MICROSECONDS / 2;
        assert!(near(Motion::FadeIn.value(half, false), Curve::Fade.at(0.5)));
        assert!(near(
            Motion::FadeOut.value(half, false),
            1.0 - Curve::Fade.at(0.5)
        ));
        assert!(near(
            Motion::Move.value(half, false),
            1.0 - Curve::Move.at(0.5)
        ));
        for motion in [Motion::FadeIn, Motion::FadeOut, Motion::Move] {
            assert_eq!(motion.ends_us(), Some(MICROSECONDS));
            assert_eq!(motion.span(-1, false), still(Some(0)), "{motion:?}");
            assert_eq!(motion.span(0, false), Span::Changing, "{motion:?}");
            assert_eq!(motion.span(MICROSECONDS - 1, false), Span::Changing);
            assert_eq!(motion.span(MICROSECONDS, false), still(None));
            // At once where motion is reduced: at its end from its start.
            assert_eq!(motion.span(0, true), still(None), "{motion:?}");
            assert!(near(
                motion.value(0, true),
                motion.value(MICROSECONDS, false)
            ));
            assert!(near(motion.value(-1, true), motion.value(-1, false)));
        }
        assert!(near(Motion::FadeIn.value(-1, false), 0.0));
        assert!(near(Motion::FadeOut.value(i64::MAX, false), 0.0));
        assert!(near(Motion::Move.value(-1, false), 1.0));
        assert!(near(Motion::Move.value(MICROSECONDS, false), 0.0));
        assert_eq!(Motion::Move.property(), Property::Offset);
        for motion in [
            Motion::FadeIn,
            Motion::FadeOut,
            Motion::Pulse,
            Motion::Caret,
        ] {
            assert_eq!(motion.property(), Property::Opacity, "{motion:?}");
        }
    }

    #[test]
    fn a_pulse_dims_and_comes_back_by_turns_until_it_is_stopped() {
        let way = 1000 * MS;
        let value = |elapsed_us| Motion::Pulse.value(elapsed_us, false);
        assert!(near(value(-1), 1.0));
        assert!(near(value(0), 1.0));
        assert!(near(value(way), DIM));
        assert!(near(value(2 * way), 1.0));
        // Back on the curve played backwards: the way back mirrors the way
        // there.
        assert!(near(value(way / 4), value(2 * way - way / 4)));
        assert!(near(
            value(way / 4),
            1.0 - (1.0 - DIM) * Curve::Fade.at(0.25)
        ));
        // A third of the way back in the fourth turn is where two thirds of
        // the way there are.
        assert!(near(value(7 * way + way / 3), value(2 * way / 3)));
        assert_eq!(Motion::Pulse.ends_us(), None);
        assert_eq!(Motion::Pulse.span(-1, false), still(Some(0)));
        assert_eq!(Motion::Pulse.span(i64::MAX, false), Span::Changing);
        // Not played where motion is reduced.
        assert_eq!(Motion::Pulse.span(way / 2, true), still(None));
        assert!(near(Motion::Pulse.value(way / 2, true), 1.0));
    }

    #[test]
    fn a_move_handed_a_speed_faster_than_its_start_takes_the_span_that_starts_at_it() {
        // A workspace and a half's width a second, half a workspace to go:
        // the one duration would start at 7.5 a second, so the move takes
        // the one duration; at 15 a second, a tenth of a second.
        let per_us = |per_second: f64| per_second / 1_000_000.0;
        assert_eq!(handed_us(0.5, per_us(1.5)), MICROSECONDS);
        assert_eq!(handed_us(0.5, per_us(15.0)), 100_000);
        // Its start is the speed handed on: the curve's slope at its start
        // is three, over the span.
        let span = handed_us(0.25, per_us(20.0));
        assert!(span < MICROSECONDS);
        #[expect(
            clippy::cast_precision_loss,
            reason = "a span of microseconds, far below 2^52"
        )]
        let start = 0.25 * 3.0 / span as f64;
        assert!((start - per_us(20.0)).abs() < 1e-9, "{start}");
        // A speed away from the goal, none, or no number: the one duration;
        // the distance's sign is the goal's side alone.
        for speed in [-per_us(30.0), 0.0, f64::NAN] {
            assert_eq!(handed_us(0.5, speed), MICROSECONDS, "{speed}");
        }
        assert_eq!(handed_us(-0.5, per_us(15.0)), 100_000);
        // No way to go takes no time; a speed without end none either.
        assert_eq!(handed_us(0.0, per_us(15.0)), 0);
        assert_eq!(handed_us(f64::NAN, per_us(15.0)), 0);
        assert_eq!(handed_us(0.5, f64::INFINITY), 0);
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

        /// Verifies: decision 0257's two curves read both ways. Technique:
        /// a round-trip property over any share. Oracle: each curve's way
        /// back gives the way it was given, and gives back a time away from
        /// the end, where the curve still rises.
        #[test]
        fn a_curve_s_way_back_gives_the_way_and_the_time(
            way in proptest::num::f64::ANY,
            time in atomos_testkit::floats::within(0.0_f64..0.9),
        ) {
            for curve in [Curve::Fade, Curve::Move] {
                let back = curve.time_of(way);
                prop_assert!((0.0..=1.0).contains(&back), "{curve:?} back from {way}: {back}");
                let within = if way >= 1.0 { 1.0 } else if way > 0.0 { way } else { 0.0 };
                prop_assert!(
                    near(curve.at(back), within),
                    "{curve:?}: {way} back to {back}, on to {}",
                    curve.at(back)
                );
                prop_assert!(
                    near(curve.time_of(curve.at(time)), time),
                    "{curve:?}: {time} on and back to {}",
                    curve.time_of(curve.at(time))
                );
            }
        }

        #[test]
        fn every_motion_is_a_value_from_nought_to_one_at_any_time(
            elapsed in any::<i64>(),
            reduced in any::<bool>(),
        ) {
            for motion in Motion::ALL {
                let value = motion.value(elapsed, reduced);
                prop_assert!((0.0..=1.0).contains(&value), "{motion:?} at {elapsed}: {value}");
                if reduced {
                    prop_assert!(motion.span(elapsed, true) != Span::Changing, "{motion:?} moves");
                }
                if let Some(end) = motion.ends_us().filter(|end| elapsed >= *end) {
                    prop_assert_eq!(motion.span(elapsed, reduced), Span::Still { until_us: None });
                    prop_assert!(near(value, motion.value(end, false)), "{motion:?} after its end");
                }
            }
        }

        #[test]
        fn a_motion_still_until_a_time_keeps_its_value_until_then_and_changes_there(
            elapsed in -2_000_000_i64..12_000_000,
            ahead in 0_u32..=1_000_000,
            reduced in any::<bool>(),
        ) {
            for motion in Motion::ALL {
                let Span::Still { until_us } = motion.span(elapsed, reduced) else {
                    continue;
                };
                let value = motion.value(elapsed, reduced);
                let until = until_us.unwrap_or(elapsed.saturating_add(20_000_000));
                prop_assert!(until > elapsed, "{motion:?} at {elapsed} still until {until}");
                // Anywhere before it changes, the value is the same.
                let within = elapsed + (i64::from(ahead) * (until - 1 - elapsed)) / 1_000_000;
                prop_assert!(near(motion.value(within, reduced), value), "{motion:?} at {within}");
                prop_assert!(near(motion.value(until - 1, reduced), value), "{motion:?} before {until}");
                if let Some(until) = until_us {
                    // There it changes at once, or starts to.
                    let changes = motion.span(until, reduced) == Span::Changing
                        || !near(motion.value(until, reduced), value);
                    prop_assert!(changes, "{motion:?} still at {elapsed} until {until}, unchanged there");
                }
            }
        }
    }
}
