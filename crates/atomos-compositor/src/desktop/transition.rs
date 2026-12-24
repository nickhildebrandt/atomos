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
//! or the pointer leaves a window still lifting. It starts at the
//! presentation of the first frame that shows it, as Clutter's timelines
//! start with their first frame: that frame shows its start, and every
//! frame after it moves on by the time since, so that its whole duration
//! is seen on the screen however late its first frame came.
//!
//! Its first frame shows where it starts, which is what the screen shows
//! already: that frame changes nothing on the screen, and the first frame
//! that does is the next, which draws the passage anew -- the costliest
//! of its frames, and the one most likely to take longer than its refresh
//! and miss the vertical blank its frame clock predicted for it. Where the
//! display says it was presented late before the frame after it is
//! drawn, the transition counts that lateness out, so that the frame after
//! it moves on by one refresh, never by the refreshes the first frame
//! drawn missed, and the whole duration is seen. A first frame drawn and
//! still on its way when the next is drawn leaves the count as it was,
//! since the frame drawn meanwhile showed it so. Clutter's timelines count
//! from their first frame's tick however late the first frame drawn is
//! shown, and the frame after it jumps by what it missed: here no frame's
//! time does. The screen still can: after so costly a frame the frame
//! clock aims the next ones past the blank they are shown at, until a
//! commit is held to the blank it was aimed at (roadmap M22.358).
//! Every later frame missed is a frame dropped: the transition shows where
//! it is when its frame is seen, as it must.

use atomos_motion::Curve;

/// The frame being drawn on a monitor, as a transition starts at it: when
/// it is to be presented, and what became of the frame before it there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameTime {
    /// Its predicted presentation, in microseconds of the screen's clock
    /// (`CLOCK_MONOTONIC` on a display).
    pub at_us: i64,
    /// The frame before it on the same monitor.
    pub before: Before,
}

/// What became of the frame drawn before the one being drawn on the same
/// monitor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Before {
    /// It changed nothing on the screen, or there was none: the screen
    /// shows what it showed.
    Unchanged,
    /// It was drawn for the presentation predicted at `predicted_us`, and
    /// is on its way to the screen.
    Pending {
        /// Its predicted presentation.
        predicted_us: i64,
    },
    /// It was drawn and presented.
    Presented(PresentationTime),
}

/// A frame drawn and presented: when its frame clock predicted it, and
/// when the display presented it, in microseconds of the screen's clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PresentationTime {
    /// Its predicted presentation, the time its animations were drawn at.
    pub predicted_us: i64,
    /// Its presentation.
    pub at_us: i64,
}

impl PresentationTime {
    /// How much later than predicted it was presented; nothing where it
    /// was presented as predicted or before.
    const fn lateness_us(self) -> i64 {
        let late_us = self.at_us.saturating_sub(self.predicted_us);
        if late_us > 0 { late_us } else { 0 }
    }
}

/// When a transition counts from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Origin {
    /// No frame showed it yet: it shows where it starts.
    Awaiting,
    /// Its first frame was predicted for this time, which it counts from
    /// until the first frame that changed the screen for it was presented
    /// or another was drawn after it.
    Provisional(i64),
    /// The time it counts from, fixed.
    Fixed(i64),
}

impl Origin {
    /// The time it counts from, where a frame showed it.
    const fn since_us(self) -> Option<i64> {
        match self {
            Self::Awaiting => None,
            Self::Provisional(at_us) | Self::Fixed(at_us) => Some(at_us),
        }
    }
}

/// A value on its way from one number to another.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct Transition {
    /// Where it started.
    from: f64,
    /// Where it goes.
    to: f64,
    /// When it started.
    origin: Origin,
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
            origin: Origin::Fixed(0),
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
        let Some(since) = self.origin.since_us() else {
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
                .origin
                .since_us()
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
        self.origin = Origin::Awaiting;
        self.duration_us = duration_us;
    }

    /// Starts it at `frame`, where it waits for a frame: it counts from
    /// the frame's predicted presentation, and, once the first frame that
    /// changed the screen for it was presented, from that time and the
    /// lateness of that frame's presentation.
    pub(crate) fn start(&mut self, frame: FrameTime) {
        self.origin = match (self.origin, frame.before) {
            (Origin::Awaiting, _) => Origin::Provisional(frame.at_us),
            (Origin::Provisional(since_us), Before::Unchanged) => Origin::Provisional(since_us),
            (Origin::Provisional(since_us), Before::Pending { .. }) => Origin::Fixed(since_us),
            (Origin::Provisional(since_us), Before::Presented(shown)) => {
                Origin::Fixed(since_us.saturating_add(shown.lateness_us()))
            }
            (fixed @ Origin::Fixed(_), _) => fixed,
        };
    }
}

#[cfg(test)]
mod tests {
    use atomos_motion::{Curve, MICROSECONDS};

    use super::{Before, FrameTime, PresentationTime, Transition};

    const MS: i64 = 1000;

    /// A frame to be presented at `at_us`, after one that changed nothing.
    const fn frame(at_us: i64) -> FrameTime {
        FrameTime {
            at_us,
            before: Before::Unchanged,
        }
    }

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
    fn a_transition_waits_for_its_frame_then_moves_from_its_presentation() {
        let mut value = Transition::resting(0.0, Curve::Move);
        assert!(!value.is_moving(0));
        value.go(1.0, 0, MICROSECONDS);
        // Asked, it moves from the next frame on, and shows its start until.
        assert!(value.is_moving(10 * MS));
        assert!(near(value.value(10 * MS), 0.0));
        value.start(frame(1000 * MS));
        // Started at the frame's presentation: the frame shows its start,
        // the one a refresh later a refresh of it, on the move's curve.
        assert!(near(value.value(1000 * MS), 0.0));
        assert!(near(value.value(1016 * MS), Curve::Move.at(share(16 * MS))));
        // A second start changes nothing.
        value.start(frame(2000 * MS));
        assert!(near(value.value(1016 * MS), Curve::Move.at(share(16 * MS))));
        let end_us = 1000 * MS + MICROSECONDS;
        assert!(value.is_moving(end_us - 1));
        assert!(!value.is_moving(end_us));
        assert!(near(value.value(end_us), 1.0));
        assert!(near(value.target(), 1.0));
    }

    /// A transition asked to go from 0 to 1 and started at a frame
    /// predicted at 1000 ms that changed nothing on the screen, and the
    /// next frame, at 1016 ms, which drew it.
    fn drawn_once() -> Transition {
        let mut value = Transition::resting(0.0, Curve::Move);
        value.go(1.0, 0, MICROSECONDS);
        value.start(frame(1000 * MS));
        value.start(FrameTime {
            at_us: 1016 * MS,
            before: Before::Unchanged,
        });
        value
    }

    #[test]
    fn the_first_frame_drawn_presented_late_has_its_lateness_counted_out() {
        let mut value = drawn_once();
        // Until that frame is presented, it counts from the first frame.
        assert!(near(value.value(1016 * MS), Curve::Move.at(share(16 * MS))));
        // Presented 34 ms late: the next frame, a refresh after it, shows a
        // refresh more, not three.
        value.start(FrameTime {
            at_us: 1066 * MS,
            before: Before::Presented(PresentationTime {
                predicted_us: 1016 * MS,
                at_us: 1050 * MS,
            }),
        });
        assert!(near(value.value(1066 * MS), Curve::Move.at(share(32 * MS))));
        let end_us = 1034 * MS + MICROSECONDS;
        assert!(value.is_moving(end_us - 1));
        assert!(!value.is_moving(end_us));
        // Fixed: a later frame presented late moves it no more.
        value.start(FrameTime {
            at_us: 1100 * MS,
            before: Before::Presented(PresentationTime {
                predicted_us: 1066 * MS,
                at_us: 1083 * MS,
            }),
        });
        assert!(near(value.value(1066 * MS), Curve::Move.at(share(32 * MS))));
    }

    #[test]
    fn a_first_frame_drawn_on_time_or_still_on_its_way_leaves_the_count() {
        // Presented as predicted, or before: nothing is counted out.
        for at_us in [1016 * MS, 1010 * MS] {
            let mut value = drawn_once();
            value.start(FrameTime {
                at_us: 1033 * MS,
                before: Before::Presented(PresentationTime {
                    predicted_us: 1016 * MS,
                    at_us,
                }),
            });
            assert!(near(value.value(1033 * MS), Curve::Move.at(share(33 * MS))));
        }
        // Still on its way as the next is drawn, which shows the count as
        // it is: it stays, whatever the first is presented at.
        let mut value = drawn_once();
        value.start(FrameTime {
            at_us: 1033 * MS,
            before: Before::Pending {
                predicted_us: 1016 * MS,
            },
        });
        value.start(FrameTime {
            at_us: 1050 * MS,
            before: Before::Presented(PresentationTime {
                predicted_us: 1016 * MS,
                at_us: 1050 * MS,
            }),
        });
        assert!(near(value.value(1050 * MS), Curve::Move.at(share(50 * MS))));
    }

    #[test]
    fn each_transition_goes_on_its_own_curve() {
        let (mut moving, mut fading) = (
            Transition::resting(0.0, Curve::Move),
            Transition::resting(1.0, Curve::Fade),
        );
        moving.go(1.0, 0, MICROSECONDS);
        fading.go(0.0, 0, MICROSECONDS);
        moving.start(frame(0));
        fading.start(frame(0));
        let half = MICROSECONDS / 2;
        assert!(near(moving.value(half), Curve::Move.at(0.5)));
        assert!(near(fading.value(half), 1.0 - Curve::Fade.at(0.5)));
    }

    #[test]
    fn asked_back_mid_way_it_turns_from_the_value_shown() {
        let mut value = Transition::resting(0.0, Curve::Move);
        value.go(1.0, 0, MICROSECONDS);
        value.start(frame(100 * MS));
        let shown = value.value(200 * MS);
        assert!(shown > 0.0 && shown < 1.0);
        value.go(0.0, 200 * MS, MICROSECONDS);
        assert!(near(value.value(210 * MS), shown));
        value.start(frame(216 * MS));
        assert!(near(value.value(216 * MS), shown));
        assert!(value.value(232 * MS) < shown);
        assert!(near(value.value(216 * MS + MICROSECONDS), 0.0));
        // Asked where it goes already, it goes on undisturbed.
        let before = value;
        value.go(0.0, 300 * MS, MICROSECONDS);
        assert_eq!(value, before);
    }

    #[test]
    fn no_duration_is_no_motion() {
        let mut instant = Transition::resting(0.0, Curve::Fade);
        instant.go(1.0, 0, 0);
        instant.start(frame(5));
        assert!(near(instant.value(5), 1.0));
        assert!(!instant.is_moving(5));
    }
}
