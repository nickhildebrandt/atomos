// SPDX-License-Identifier: Apache-2.0

//! The frame clock (drawing §3.6; the desktop's rulebook R22.11): a frame
//! is asked for only after a change, and drawn on the platform's answer.
//!
//! A flush whose changes reach the window marks it changed, and hands them
//! to its surface. Every commit asks the platform for a frame callback with
//! it, and nothing is drawn while one is outstanding: a window the
//! compositor does not show -- minimised, covered --, whose callbacks it
//! withholds, commits nothing more until it is shown and the callback
//! answered (the coordinator's ruling on uitime's review, 2026-12-31). A
//! window at rest -- the last callback answered, its last frame a refresh
//! ago or more, or none drawn -- draws a change in the same turn, without
//! waiting for a callback first. A change within a refresh of the last
//! frame, the callback answered, asks for one (`wl_surface.frame` on a
//! commit of nothing). Changes that come while a callback is outstanding
//! wait for its answer, however many, and are drawn at it -- layout, paint,
//! commit --, so that motion is coalesced to frames (U28) and paced by the
//! output. An answer with nothing changed since asks for nothing, and the
//! window falls silent -- GTK asks again after every frame, answered at the
//! flip though no frame follows (the library's design §2.4). Only a paced
//! frame asks for its presentation's feedback: a frame drawn at rest has no
//! grid to keep.
//!
//! Each frame is drawn for its predicted presentation: the first vertical
//! blank after the answer, on the grid of the last presentation the
//! platform reported (`wp_presentation`) and its refresh, or a refresh
//! after the answer where none was reported yet; the first frame, a
//! refresh after now. The platform commits it aimed at that time where the
//! compositor serves `wp_commit_timing_v1` and holds it to the blank by
//! `wp_fifo_v1`, once presentpacing serves both.

use std::fmt;

use crate::change::Change;

/// What the platform draws a window's frames on: the session's display,
/// or the test world's. The loop calls it in a turn's order: the changes
/// at the flush, a frame asked for, then at a frame the layout, the paint
/// and the commit.
pub trait Surface {
    /// `changes`, a flush's, reach the window: kept for its next layout.
    fn changed(&mut self, changes: &[Change]);

    /// Asks for a frame callback: `wl_surface.frame` on a commit of
    /// nothing, answered by [`Inbox::frame`](super::Inbox::frame) at the
    /// moment the compositor would show the next frame.
    fn request_frame(&mut self);

    /// Lays the window out again where the changes since its last frame
    /// reach it.
    fn layout(&mut self);

    /// Paints what the changes damaged, for `frame`.
    fn paint(&mut self, frame: &Frame);

    /// Commits `frame` painted, aimed at its predicted presentation, and
    /// asks for a frame callback with it, answered by
    /// [`Inbox::frame`](super::Inbox::frame); a paced frame asks for its
    /// presentation's feedback too, answered by
    /// [`Inbox::presented`](super::Inbox::presented).
    fn commit(&mut self, frame: &Frame);
}

/// A frame being drawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Frame {
    /// Its number, the first 1: its feedback names it.
    pub number: u64,
    /// When it is predicted to be presented, in microseconds of the
    /// monotonic clock: the time every animation of it is computed at.
    pub predicted_us: i64,
    /// Whether it was drawn at a frame callback's answer -- paced by the
    /// output, and asking for its presentation's feedback -- rather than at
    /// once, after rest.
    pub paced: bool,
}

/// What became of a committed frame, as `wp_presentation`'s feedback says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Feedback {
    /// It was shown.
    Presented {
        /// When, in microseconds of the monotonic clock.
        at_us: i64,
        /// The output's refresh, in microseconds; nought where it has
        /// none fixed.
        refresh_us: i64,
    },
    /// It was never shown: a later commit replaced it first.
    Discarded,
}

/// A refresh of 60 Hz, in microseconds: what a frame is predicted by before
/// any presentation said the output's own.
pub const SIXTY_HERTZ_US: i64 = 16_667;

/// The frame clock of one window.
pub(crate) struct FrameClock {
    /// Whether a frame callback is asked for -- by a commit of a frame or
    /// of nothing -- and not yet answered.
    requested: bool,
    /// Whether a change waits to be drawn.
    changed: bool,
    /// Frames drawn.
    drawn: u64,
    /// When the last frame was drawn, where one was.
    drawn_us: Option<i64>,
    /// The output's refresh, as last said.
    refresh_us: i64,
    /// The last presentation reported.
    presented_us: Option<i64>,
    /// The number of the frame whose feedback was taken last.
    fed: u64,
}

impl fmt::Debug for FrameClock {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("FrameClock")
            .field("requested", &self.requested)
            .field("changed", &self.changed)
            .field("drawn", &self.drawn)
            .finish_non_exhaustive()
    }
}

/// What the frame clock asks of a turn, after its flush.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Next {
    /// Nothing.
    Nothing,
    /// A frame callback, asked for now.
    Request,
    /// A frame, drawn now.
    Draw(Frame),
}

impl FrameClock {
    /// A clock of a window not yet drawn.
    pub(crate) fn new() -> Self {
        Self {
            requested: false,
            changed: false,
            drawn: 0,
            drawn_us: None,
            refresh_us: SIXTY_HERTZ_US,
            presented_us: None,
            fed: 0,
        }
    }

    /// A change reached the window, for its next frame.
    pub(crate) fn change(&mut self) {
        self.changed = true;
    }

    /// The feedback of frame `number`: its presentation, the grid the next
    /// frames are predicted on; that of a frame older than one whose
    /// feedback came already says nothing new.
    pub(crate) fn feedback(&mut self, number: u64, feedback: Feedback) {
        if number < self.fed {
            return;
        }
        self.fed = number;
        if let Feedback::Presented { at_us, refresh_us } = feedback {
            self.presented_us = Some(at_us);
            if refresh_us > 0 {
                self.refresh_us = refresh_us;
            }
        }
    }

    /// What the turn does about frames, at `now_us`, `answered_us` where the
    /// platform answered a frame callback in it: a frame drawn at the
    /// answer where a change waits; else, where a change waits and no
    /// callback is outstanding, a frame drawn at once after rest, or a
    /// frame callback asked for within a refresh of the last frame; nothing
    /// while a callback is outstanding.
    pub(crate) fn next(&mut self, now_us: i64, answered_us: Option<i64>) -> Next {
        if let Some(answered) = answered_us {
            self.requested = false;
            if self.changed {
                return Next::Draw(self.frame(now_us, self.predicted(answered), true));
            }
            return Next::Nothing;
        }
        if !self.changed || self.requested {
            return Next::Nothing;
        }
        if self.is_rested(now_us) {
            return Next::Draw(self.frame(now_us, self.predicted(now_us), false));
        }
        self.requested = true;
        Next::Request
    }

    /// Whether the window rested at `now_us`: no frame drawn, or the last
    /// a refresh ago or more.
    fn is_rested(&self, now_us: i64) -> bool {
        self.drawn_us
            .is_none_or(|drawn| now_us.saturating_sub(drawn) >= self.refresh_us)
    }

    /// The next frame, drawn at `now_us` for `predicted_us`, `paced` or
    /// not: its changes drawn with it, and its commit asking for a frame
    /// callback.
    fn frame(&mut self, now_us: i64, predicted_us: i64, paced: bool) -> Frame {
        self.changed = false;
        self.requested = true;
        self.drawn += 1;
        self.drawn_us = Some(now_us);
        Frame {
            number: self.drawn,
            predicted_us,
            paced,
        }
    }

    /// The presentation predicted for a frame drawn at `at_us`: the first
    /// blank after it on the last presentation's grid, or a refresh after
    /// it.
    fn predicted(&self, at_us: i64) -> i64 {
        let refresh = self.refresh_us;
        match self.presented_us {
            Some(presented) if presented <= at_us => {
                let blanks = (at_us - presented) / refresh + 1;
                presented.saturating_add(blanks.saturating_mul(refresh))
            }
            _ => at_us.saturating_add(refresh),
        }
    }

    /// Whether the turn draws or asks for a frame without waiting: a
    /// change waits, and no callback is outstanding.
    pub(crate) fn is_due(&self) -> bool {
        self.changed && !self.requested
    }

    /// Whether a change waits to be drawn.
    pub(crate) fn is_changed(&self) -> bool {
        self.changed
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Feedback, Frame, FrameClock, Next, SIXTY_HERTZ_US};

    /// Verifies: R22.11. Technique: state-transition. Oracle: specification.
    ///
    /// A change after rest is drawn at once, unpaced, its commit asking for
    /// a callback; changes while it is outstanding wait for its answer and
    /// are drawn at it, paced; an answer with nothing changed draws nothing
    /// and asks for nothing more; a change within a refresh of the last
    /// frame, the callback answered, asks for one; and a change after rest
    /// is drawn at once again.
    #[test]
    fn a_change_after_rest_is_drawn_at_once_and_others_at_the_answer() {
        let mut clock = FrameClock::new();
        assert_eq!(clock.next(1_000, None), Next::Nothing);
        clock.change();
        assert!(clock.is_due() && clock.is_changed());
        assert_eq!(
            clock.next(1_000, None),
            Next::Draw(Frame {
                number: 1,
                predicted_us: 1_000 + SIXTY_HERTZ_US,
                paced: false,
            })
        );
        assert!(clock.requested && !clock.is_due() && !clock.is_changed());
        clock.change();
        assert_eq!(clock.next(2_000, None), Next::Nothing);
        clock.change();
        assert_eq!(clock.next(3_000, None), Next::Nothing);
        assert_eq!(
            clock.next(17_000, Some(17_000)),
            Next::Draw(Frame {
                number: 2,
                predicted_us: 17_000 + SIXTY_HERTZ_US,
                paced: true,
            })
        );
        assert!(clock.requested);
        assert_eq!(clock.next(20_000, Some(20_000)), Next::Nothing);
        assert!(!clock.requested);
        assert_eq!(clock.next(21_000, None), Next::Nothing);
        // Within a refresh of the last frame, the callback answered: one is
        // asked for.
        clock.change();
        assert_eq!(clock.next(25_000, None), Next::Request);
        assert!(clock.requested);
        assert_eq!(clock.next(26_000, None), Next::Nothing);
        assert_eq!(
            clock.next(50_000, Some(50_000)),
            Next::Draw(Frame {
                number: 3,
                predicted_us: 50_000 + SIXTY_HERTZ_US,
                paced: true,
            })
        );
        assert_eq!(clock.next(67_000, Some(67_000)), Next::Nothing);
        // A refresh after the last frame, the window rested.
        clock.change();
        assert_eq!(
            clock.next(50_000 + SIXTY_HERTZ_US, None),
            Next::Draw(Frame {
                number: 4,
                predicted_us: 50_000 + 2 * SIXTY_HERTZ_US,
                paced: false,
            })
        );
        assert!(format!("{clock:?}").contains("drawn: 4"));
    }

    /// Verifies: R22.11. Technique: state-transition. Oracle: specification.
    ///
    /// A window whose frame callback is withheld -- minimised, covered --
    /// draws nothing more, however many changes come over however long,
    /// until the callback is answered.
    #[test]
    fn a_withheld_callback_holds_every_frame() {
        let mut clock = FrameClock::new();
        clock.change();
        assert!(matches!(clock.next(0, None), Next::Draw(_)));
        for minute in 1..=60_i64 {
            clock.change();
            assert_eq!(clock.next(minute * 60_000_000, None), Next::Nothing);
        }
        assert!(matches!(
            clock.next(3_601_000_000, Some(3_601_000_000)),
            Next::Draw(Frame { number: 2, .. })
        ));
    }

    /// Verifies: R22.11. Technique: boundary. Oracle: specification.
    ///
    /// A frame is predicted on the last presentation's grid at the output's
    /// refresh: the first blank after the answer; a discarded frame, a
    /// refresh of nought and a stale feedback change none of it; a
    /// presentation after the answer is no grid for it.
    #[test]
    fn a_frame_is_predicted_on_the_last_presentation_s_grid() {
        let mut clock = FrameClock::new();
        clock.feedback(
            2,
            Feedback::Presented {
                at_us: 100_000,
                refresh_us: 8_000,
            },
        );
        clock.feedback(2, Feedback::Discarded);
        clock.feedback(
            3,
            Feedback::Presented {
                at_us: 100_000,
                refresh_us: 0,
            },
        );
        clock.feedback(
            1,
            Feedback::Presented {
                at_us: 50_000,
                refresh_us: 5_000,
            },
        );
        assert_eq!(clock.predicted(100_000), 108_000);
        assert_eq!(clock.predicted(107_999), 108_000);
        assert_eq!(clock.predicted(108_000), 116_000);
        assert_eq!(clock.predicted(99_000), 107_000);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: R22.11. Technique: property. Oracle: specification.
        ///
        /// A frame is never predicted at or before its answer, nor more than
        /// a refresh after it.
        #[test]
        fn a_frame_is_predicted_within_a_refresh_after_its_answer(
            presented in 0_i64..1_000_000_000,
            refresh in 1_i64..100_000,
            after in 0_i64..1_000_000,
        ) {
            let mut clock = FrameClock::new();
            clock.feedback(1, Feedback::Presented { at_us: presented, refresh_us: refresh });
            let answered = presented + after;
            let predicted = clock.predicted(answered);
            prop_assert!(predicted > answered);
            prop_assert!(predicted <= answered + refresh);
            prop_assert_eq!((predicted - presented) % refresh, 0);
        }
    }
}
