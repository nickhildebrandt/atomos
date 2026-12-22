// SPDX-License-Identifier: GPL-3.0-or-later

//! A value carried over time from where it is shown to where it is asked
//! to go, by the desktop's one motion (`atomos_motion`, decision 0257):
//! what Clutter's `clutter_actor_ease` does for gnome-shell's animations,
//! the overview's passage, a window's lift under the pointer and the
//! switcher's fade among them. Each transition goes on one of the motion's
//! two curves -- [`Curve::Move`] for what moves or grows, [`Curve::Fade`]
//! for what fades -- over its one duration, or at once where reduced
//! motion asks; it has no curve or duration of its own.
//!
//! A transition is a function of the frame's predicted presentation time
//! alone, never of the time a frame happens to be drawn, so that a frame
//! drawn late shows where the value is when it is seen. Asked to go
//! elsewhere mid-way, it starts from the value the last frame showed, so
//! that nothing jumps when the overview is left before it was wholly open
//! or the pointer leaves a window still lifting. It starts with the next
//! frame drawn, one refresh before that frame's presentation, so that the
//! first frame after the input already moves -- Clutter's timelines show
//! their first frame at their start, a frame of nothing new.

use atomos_motion::Curve;

/// A value on its way from one number to another.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct Transition {
    /// Where it started.
    from: f64,
    /// Where it goes.
    to: f64,
    /// When it started, in microseconds of `CLOCK_MONOTONIC`; `None` while
    /// it waits for the next frame to start at.
    since_us: Option<i64>,
    /// How long it takes, in microseconds: the one duration, or none.
    duration_us: i64,
    /// The curve it goes on.
    curve: Curve,
}

impl Transition {
    /// A value at rest at `value`, which goes on `curve` once asked to.
    #[must_use]
    pub(crate) const fn resting(value: f64, curve: Curve) -> Self {
        Self {
            from: value,
            to: value,
            since_us: Some(0),
            duration_us: 0,
            curve,
        }
    }

    /// Where it goes, or rests.
    #[must_use]
    pub(crate) const fn target(&self) -> f64 {
        self.to
    }

    /// Its value at `at_us`.
    #[must_use]
    pub(crate) fn value(&self, at_us: i64) -> f64 {
        let Some(since) = self.since_us else {
            return self.from;
        };
        if self.duration_us <= 0 {
            return self.to;
        }
        #[expect(
            clippy::cast_precision_loss,
            reason = "spans of microseconds of an animation, far below 2^52"
        )]
        let elapsed = at_us.saturating_sub(since) as f64 / self.duration_us as f64;
        self.from + (self.to - self.from) * self.curve.at(elapsed)
    }

    /// Whether it still moves at `at_us`, or waits to start.
    #[must_use]
    pub(crate) fn is_moving(&self, at_us: i64) -> bool {
        #[expect(
            clippy::float_cmp,
            reason = "a value at rest is exactly where it was asked to go"
        )]
        let resting = self.from == self.to;
        !resting
            && self
                .since_us
                .is_none_or(|since| at_us.saturating_sub(since) < self.duration_us)
    }

    /// Asks it to go to `to` in `duration_us` -- the one duration, or 0,
    /// at once, where reduced motion asks -- from the value `shown_us`'s
    /// frame showed, starting with the next frame drawn. Asked where it goes
    /// already, it goes on as it was.
    pub(crate) fn go(&mut self, to: f64, shown_us: i64, duration_us: i64) {
        #[expect(
            clippy::float_cmp,
            reason = "asked for exactly the value it goes to already"
        )]
        if self.to == to {
            return;
        }
        self.from = self.value(shown_us);
        self.to = to;
        self.since_us = None;
        self.duration_us = duration_us;
    }

    /// Starts it, where it waits for a frame, one refresh of
    /// `interval_us` before `frame_us`, the presentation of the frame
    /// being drawn: that frame shows a refresh of its motion.
    pub(crate) fn start(&mut self, frame_us: i64, interval_us: i64) {
        if self.since_us.is_none() {
            self.since_us = Some(frame_us.saturating_sub(interval_us.max(0)));
        }
    }
}

#[cfg(test)]
mod tests {
    use atomos_motion::{Curve, MICROSECONDS};

    use super::Transition;

    const MS: i64 = 1000;

    fn near(a: f64, b: f64) -> bool {
        (a - b).abs() < 1e-9
    }

    /// The share `elapsed` of the one duration, as the curves take it.
    #[expect(
        clippy::cast_precision_loss,
        reason = "spans of microseconds of an animation, far below 2^52"
    )]
    fn share(elapsed_us: i64) -> f64 {
        elapsed_us as f64 / MICROSECONDS as f64
    }

    #[test]
    fn a_transition_waits_for_its_frame_then_moves_from_a_refresh_before_it() {
        let mut value = Transition::resting(0.0, Curve::Move);
        assert!(!value.is_moving(0));
        value.go(1.0, 0, MICROSECONDS);
        // Asked, it moves from the next frame on, and shows its start until.
        assert!(value.is_moving(10 * MS));
        assert!(near(value.value(10 * MS), 0.0));
        value.start(1000 * MS, 16 * MS);
        // Started a refresh before the frame: the frame already moves, on
        // the move's curve.
        assert!(near(value.value(1000 * MS), Curve::Move.at(share(16 * MS))));
        // A second start changes nothing.
        value.start(2000 * MS, 16 * MS);
        assert!(near(value.value(1000 * MS), Curve::Move.at(share(16 * MS))));
        let end_us = 984 * MS + MICROSECONDS;
        assert!(value.is_moving(end_us - 1));
        assert!(!value.is_moving(end_us));
        assert!(near(value.value(end_us), 1.0));
        assert!(near(value.target(), 1.0));
    }

    #[test]
    fn each_transition_goes_on_its_own_curve() {
        let (mut moving, mut fading) = (
            Transition::resting(0.0, Curve::Move),
            Transition::resting(1.0, Curve::Fade),
        );
        moving.go(1.0, 0, MICROSECONDS);
        fading.go(0.0, 0, MICROSECONDS);
        moving.start(0, 0);
        fading.start(0, 0);
        let half = MICROSECONDS / 2;
        assert!(near(moving.value(half), Curve::Move.at(0.5)));
        assert!(near(fading.value(half), 1.0 - Curve::Fade.at(0.5)));
    }

    #[test]
    fn asked_back_mid_way_it_turns_from_the_value_shown() {
        let mut value = Transition::resting(0.0, Curve::Move);
        value.go(1.0, 0, MICROSECONDS);
        value.start(100 * MS, 0);
        let shown = value.value(200 * MS);
        assert!(shown > 0.0 && shown < 1.0);
        value.go(0.0, 200 * MS, MICROSECONDS);
        assert!(near(value.value(210 * MS), shown));
        value.start(216 * MS, 16 * MS);
        assert!(value.value(216 * MS) < shown);
        assert!(near(value.value(200 * MS + MICROSECONDS), 0.0));
        // Asked where it goes already, it goes on undisturbed.
        let before = value;
        value.go(0.0, 300 * MS, MICROSECONDS);
        assert_eq!(value, before);
    }

    #[test]
    fn no_duration_is_no_motion() {
        let mut instant = Transition::resting(0.0, Curve::Fade);
        instant.go(1.0, 0, 0);
        instant.start(5, 16);
        assert!(near(instant.value(5), 1.0));
        assert!(!instant.is_moving(5));
    }
}
