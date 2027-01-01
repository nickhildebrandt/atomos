// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-shell`: `js/ui/swipeTracker.js`; read for its facts and written anew, no code of
//! gnome-shell's.
//!
//! A touchpad's swipe of three fingers or more, as the desktop reads it
//! (roadmap M22.7): across, from one workspace to another; along, between
//! the desktop and the overview -- gnome-shell's `SwipeTracker` and its
//! `TouchpadSwipeGesture`, read for their facts (`js/ui/swipeTracker.js`,
//! gnome-shell 51.0).
//!
//! **Which way.** A swipe takes its way once its fingers have gone
//! [`DECIDING_DISTANCE`] together, across where they went further across
//! than along, along otherwise (`DRAG_THRESHOLD_DISTANCE`, :28 and
//! :155-177); what they went before is the deciding's, and moves nothing.
//!
//! **Under the fingers.** From then on what is moved goes with the
//! fingers, one to one: a page -- a workspace, the whole way between the
//! desktop and the overview -- for every [`ACROSS_PAGE`] of the fingers'
//! own motion across or [`ALONG_PAGE`] along (`TOUCHPAD_BASE_WIDTH`,
//! `TOUCHPAD_BASE_HEIGHT`, :13-14), in libinput's unaccelerated units, so
//! that the speed of the fingers alone says how far, never the pointer's
//! acceleration (`get_gesture_motion_delta_unaccelerated`, :142). Where
//! the touchpad's content moves with the fingers -- its natural scrolling,
//! the atomos Desktop's default for a touchpad -- the page moves with them
//! too: fingers to the left bring the workspace on the right, fingers up
//! the overview (:188-189).
//!
//! **Let go.** The speed the fingers had is their motion over the last
//! [`HISTORY_US`] before they were lifted (`EVENT_HISTORY_THRESHOLD_MS`,
//! :16, `EventHistory`, :50-87). Slower than 0.6 of the fingers' units a
//! millisecond (`VELOCITY_THRESHOLD_TOUCHPAD`, :23) -- [`FLING_SPEED`], a
//! workspace and a half a second across, two of the overview's ways a
//! second along -- what was moved goes to the nearest page, back where it
//! was when let go before half way; faster, to the next page the way the
//! fingers went. gnome-shell projects a fast swipe in the overview on past
//! the next page by the speed's slowing down (`_getEndProgress`,
//! :601-631); here a swipe goes one page past where it was let go at the
//! most, so that a flick never takes the person further than they could
//! see. It goes on there at the speed it was let go at
//! (`atomos_motion::handed_us`). A cancelled swipe goes back to where it
//! began.

/// How far, in libinput's unaccelerated units, a swipe's fingers go
/// before it takes its way: `DRAG_THRESHOLD_DISTANCE`.
pub(super) const DECIDING_DISTANCE: f64 = 16.0;

/// How far the fingers go across for a workspace: `TOUCHPAD_BASE_WIDTH`.
pub(super) const ACROSS_PAGE: f64 = 400.0;

/// How far the fingers go along for the way between the desktop and the
/// overview: `TOUCHPAD_BASE_HEIGHT`.
pub(super) const ALONG_PAGE: f64 = 300.0;

/// How far back the fingers' motion counts for their speed when they are
/// lifted, in microseconds: `EVENT_HISTORY_THRESHOLD_MS`, 150 ms.
pub(super) const HISTORY_US: i64 = 150_000;

/// The least speed of the fingers, in their units a microsecond, at which
/// what they let go of goes on to the next page rather than to the
/// nearest: `VELOCITY_THRESHOLD_TOUCHPAD`, 0.6 units a millisecond.
pub(super) const FLING_SPEED: f64 = 0.6 / 1000.0;

/// The way a swipe took.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Axis {
    /// Across: from one workspace to another.
    Across,
    /// Along: between the desktop and the overview.
    Along,
}

impl Axis {
    /// The fingers' motion for one page this way.
    const fn page(self) -> f64 {
        match self {
            Self::Across => ACROSS_PAGE,
            Self::Along => ALONG_PAGE,
        }
    }

    /// [`FLING_SPEED`] in pages a microsecond this way.
    pub(super) fn fling(self) -> f64 {
        FLING_SPEED / self.page()
    }
}

/// A step of a swipe's fingers, as libinput reads it: in single
/// precision, which holds a step's fraction of a unit many times over and
/// keeps an input event within the queue's 64 bytes
/// (`crate::input::queue::QUEUED_MOST`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Fingers {
    /// Rightwards, unaccelerated.
    pub dx: f32,
    /// Downwards, unaccelerated.
    pub dy: f32,
    /// Whether the touchpad's content moves with the fingers.
    pub natural: bool,
}

/// Where a swipe's fingers are in deciding its way.
#[derive(Debug, Clone, Copy, PartialEq)]
enum State {
    /// Not far enough yet: how far they went, across and along.
    Deciding(f64, f64),
    /// The way taken.
    Taken(Axis),
}

/// A swipe's fingers from their begin: the way they took, and their last
/// steps, for their speed.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Tracker {
    state: State,
    /// The steps of the last [`HISTORY_US`], each its time and how far it
    /// moved, in pages.
    history: Vec<(i64, f64)>,
}

impl Default for Tracker {
    fn default() -> Self {
        Self {
            state: State::Deciding(0.0, 0.0),
            history: Vec::new(),
        }
    }
}

impl Tracker {
    /// The fingers moved by `fingers` at `at_us`: the way taken, with how
    /// far the page moves along it, in pages, forwards -- to the next
    /// workspace, towards the overview -- where it is positive; none while
    /// the way is still being decided.
    pub(super) fn step(&mut self, at_us: i64, fingers: Fingers) -> Option<(Axis, f64)> {
        let axis = match self.state {
            State::Taken(axis) => axis,
            State::Deciding(across, along) => {
                let (across, along) = (
                    across + f64::from(fingers.dx),
                    along + f64::from(fingers.dy),
                );
                // Squared, so that no `hypot` links `libm`
                // (`tests/linked.rs`).
                if across * across + along * along < DECIDING_DISTANCE * DECIDING_DISTANCE {
                    self.state = State::Deciding(across, along);
                    return None;
                }
                let axis = if across.abs() > along.abs() {
                    Axis::Across
                } else {
                    Axis::Along
                };
                self.state = State::Taken(axis);
                axis
            }
        };
        let moved = match axis {
            Axis::Across => f64::from(fingers.dx),
            Axis::Along => f64::from(fingers.dy),
        };
        // The content with the fingers: the page comes from the side the
        // fingers go away from.
        let pages = if fingers.natural { -moved } else { moved } / axis.page();
        self.history.retain(|(time, _)| *time >= at_us - HISTORY_US);
        self.history.push((at_us, pages));
        Some((axis, pages))
    }

    /// The fingers' speed as they were lifted at `at_us`, in pages a
    /// microsecond, forwards where positive: their motion since the first
    /// of their steps within [`HISTORY_US`] before, over the time since it
    /// -- none where there were fewer than two, or no time between.
    #[must_use]
    pub(super) fn speed(&self, at_us: i64) -> f64 {
        let recent: Vec<&(i64, f64)> = self
            .history
            .iter()
            .filter(|(time, _)| *time >= at_us - HISTORY_US)
            .collect();
        let (Some(first), Some(last)) = (recent.first(), recent.last()) else {
            return 0.0;
        };
        let span = last.0 - first.0;
        if span <= 0 {
            return 0.0;
        }
        let moved: f64 = recent.iter().skip(1).map(|(_, pages)| pages).sum();
        #[expect(
            clippy::cast_precision_loss,
            reason = "a span of microseconds within the history's, far below 2^52"
        )]
        let speed = moved / span as f64;
        speed
    }
}

/// Where what the fingers let go of at `position` goes, `speed` their
/// speed in pages a microsecond: the nearest page where they were slower
/// than `fling` ([`Axis::fling`]), else the next page their way -- the
/// page past the position, or the one it is on where it is on one -- each
/// held within `low` and `high`, the pages it may reach.
#[must_use]
pub(super) fn goal(position: f64, speed: f64, fling: f64, low: f64, high: f64) -> f64 {
    let goal = if speed.abs() < fling {
        position.round()
    } else if speed > 0.0 {
        position.floor() + 1.0
    } else {
        position.ceil() - 1.0
    };
    goal.clamp(low, high)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{
        ACROSS_PAGE, ALONG_PAGE, Axis, DECIDING_DISTANCE, FLING_SPEED, Fingers, HISTORY_US,
        Tracker, goal,
    };

    const MS: i64 = 1000;

    /// The speed a swipe across is flung at, in pages a microsecond.
    const FLING: f64 = FLING_SPEED / ACROSS_PAGE;

    const fn fingers(dx: f32, dy: f32) -> Fingers {
        Fingers {
            dx,
            dy,
            natural: true,
        }
    }

    fn near(a: f64, b: f64) -> bool {
        (a - b).abs() < 1e-12
    }

    #[test]
    fn the_way_is_taken_once_the_fingers_went_far_enough_and_where_they_went_further() {
        let mut tracker = Tracker::default();
        // Ten across and nine down: not far enough, nothing moves.
        assert_eq!(tracker.step(0, fingers(-10.0, 9.0)), None);
        // Two more across: past the distance, further across than along.
        let (axis, moved) = tracker
            .step(8 * MS, fingers(-4.0, 0.0))
            .unwrap_or((Axis::Along, 0.0));
        assert_eq!(axis, Axis::Across);
        // Only the step that decided moves; content with the fingers, so
        // fingers to the left move forwards.
        assert!(near(moved, 4.0 / ACROSS_PAGE));
        // Along, once taken, moves nothing across.
        let mut tracker = Tracker::default();
        let (axis, moved) = tracker
            .step(0, fingers(3.0, -16.0))
            .unwrap_or((Axis::Across, 0.0));
        assert_eq!(axis, Axis::Along);
        assert!(near(moved, DECIDING_DISTANCE / ALONG_PAGE));
        assert_eq!(
            tracker
                .step(MS, fingers(200.0, -30.0))
                .map(|(axis, _)| axis),
            Some(Axis::Along)
        );
        assert!(near(
            tracker
                .step(2 * MS, fingers(200.0, -30.0))
                .map_or(0.0, |(_, moved)| moved),
            30.0 / ALONG_PAGE
        ));
    }

    #[test]
    fn where_the_content_does_not_move_with_the_fingers_the_page_goes_their_way() {
        let mut tracker = Tracker::default();
        let moved = tracker.step(
            0,
            Fingers {
                dx: -40.0,
                dy: 0.0,
                natural: false,
            },
        );
        assert!(near(
            moved.map_or(0.0, |(_, moved)| moved),
            -40.0 / ACROSS_PAGE
        ));
    }

    #[test]
    fn the_speed_is_the_motion_of_the_last_150_ms_over_their_time() {
        let mut tracker = Tracker::default();
        assert!(near(tracker.speed(0), 0.0));
        // Steps of 40 units to the left every 10 ms, the first long ago.
        for step in 0..30 {
            tracker.step(step * 10 * MS, fingers(-40.0, 0.0));
        }
        let last = 29 * 10 * MS;
        // 40 units a 10 ms, a tenth of a page: ten pages a second.
        #[expect(clippy::cast_precision_loss, reason = "a few steps' microseconds")]
        let expected = 0.1 / (10 * MS) as f64;
        assert!(
            near(tracker.speed(last), expected),
            "{}",
            tracker.speed(last)
        );
        // Lifted long after the last step: no speed.
        assert!(near(tracker.speed(last + HISTORY_US + MS), 0.0));
        // One step alone, or two at one time: no speed.
        let mut tracker = Tracker::default();
        tracker.step(0, fingers(-40.0, 0.0));
        assert!(near(tracker.speed(0), 0.0));
        tracker.step(0, fingers(-40.0, 0.0));
        assert!(near(tracker.speed(0), 0.0));
    }

    #[test]
    fn let_go_slowly_it_goes_to_the_nearest_page_and_fast_to_the_next_its_way() {
        let slow = FLING / 2.0;
        assert!(near(goal(0.4, slow, FLING, -1.0, 1.0), 0.0));
        assert!(near(goal(0.6, -slow, FLING, -1.0, 1.0), 1.0));
        // Fast: the next page the fingers' way, however little it went.
        let fast = FLING * 2.0;
        assert!(near(goal(0.1, fast, FLING, -1.0, 1.0), 1.0));
        assert!(near(goal(0.9, -fast, FLING, -1.0, 1.0), 0.0));
        assert!(near(goal(1.0, fast, FLING, 0.0, 3.0), 2.0));
        assert!(near(goal(1.0, -fast, FLING, 0.0, 3.0), 0.0));
        // Held to the pages it may reach.
        assert!(near(goal(0.0, -fast, FLING, 0.0, 3.0), 0.0));
        assert!(near(goal(2.8, fast, FLING, 0.0, 3.0), 3.0));
        assert!(near(ALONG_PAGE, 300.0));
        // Along, two of the overview's ways a second; across, one and a
        // half workspaces.
        assert!(near(Axis::Along.fling() * 1e6, 2.0));
        assert!(near(Axis::Across.fling() * 1e6, 1.5));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Whatever the fingers do, the page the swipe ends on is one of
        /// those it may reach, a whole page, at most one past the position
        /// it was let go at, and on the fingers' side of it when they were
        /// fast.
        #[test]
        fn a_swipe_ends_on_a_whole_page_within_its_reach_next_to_where_it_was_let_go(
            position in atomos_testkit::floats::within(-2.0_f64..6.0),
            speed in atomos_testkit::floats::within(-0.00002_f64..0.00002),
            low in -2_i32..2,
            width in 0_i32..5,
        ) {
            let (low, high) = (f64::from(low), f64::from(low + width));
            let position = position.clamp(low, high);
            let ended = goal(position, speed, FLING, low, high);
            prop_assert!(near(ended, ended.round()));
            prop_assert!((low..=high).contains(&ended));
            prop_assert!((ended - position).abs() <= 1.0 + 1e-12);
            if speed >= FLING && position < high {
                prop_assert!(ended > position);
            }
            if speed <= -FLING && position > low {
                prop_assert!(ended < position);
            }
        }
    }
}
