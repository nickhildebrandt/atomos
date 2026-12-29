// SPDX-License-Identifier: GPL-3.0-or-later

//! What a change of who takes the keyboard leaves behind: the events read
//! before it and taken after it are not handed on.
//!
//! The seat's devices are read on a thread of their own
//! ([`super::reader`]), and the session takes what was read at its next
//! turn, which a frame may hold. Where the session changed in between --
//! it locked or unlocked, left the front or came back to it, the machine
//! went to sleep --, what was typed before the change was meant for what
//! had the keyboard then: a key typed for a program must not land in the
//! lock screen's field, nor a key typed into the lock screen in the
//! program unlocked. The session marks each change at the time of its turn
//! that made it ([`Gate::mark`]), on `CLOCK_MONOTONIC`, the clock libinput
//! stamps every event with, and the gate holds back every event stamped
//! before the latest mark: a press, a motion, a scroll. The machine's
//! waking is not marked: `CLOCK_MONOTONIC` stands still while it sleeps,
//! so the mark of its going to sleep already parts what was typed before
//! from what was typed after, and logind says the wake only once its
//! hooks ran, by when the first keys of a password may have been typed. A release is handed on all
//! the same, but the release of a press the gate held back: so no key the
//! new holder heard go down stays down, and none it never heard goes up.
//! What it held back is counted and said, never which key.

use std::collections::HashSet;

use atomos_journal::Priority;
use atomos_journal::entry::Deferred;
use atomos_journal::message::compositor::COMPOSITOR_INPUT_HELD_BACK;

use super::Event;
use super::queue::Held;

/// Why the keyboard changed hands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    /// The session locked.
    Locked,
    /// The session unlocked.
    Unlocked,
    /// The session left the front: another session's, or a console's.
    Left,
    /// The session came back to the front.
    Returned,
    /// The machine went to sleep.
    Slept,
}

impl Change {
    /// The change, as a line's end.
    const fn said(self) -> &'static str {
        match self {
            Self::Locked => "the session locked",
            Self::Unlocked => "the session unlocked",
            Self::Left => "the session left the front",
            Self::Returned => "the session came back to the front",
            Self::Slept => "the machine went to sleep",
        }
    }
}

/// The latest change, and what the gate held back since it.
#[derive(Debug, Default)]
pub struct Gate {
    /// The latest change: when, and why.
    since: Option<(i64, Change)>,
    /// The presses held back whose releases are still to come.
    withheld: HashSet<Held>,
    /// The events held back since they were last said.
    held_back: u64,
}

impl Gate {
    /// The keyboard changed hands at `at_us` for `change`; a mark earlier
    /// than the latest changes nothing, one at the same time replaces it.
    pub fn mark(&mut self, at_us: i64, change: Change) {
        if self.since.is_none_or(|(since_us, _)| at_us >= since_us) {
            self.since = Some((at_us, change));
        }
    }

    /// Whether `event` is handed on.
    pub fn admits(&mut self, event: &Event) -> bool {
        let held = Held::of(event);
        if let Some((held, false)) = held {
            if self.withheld.remove(&held) {
                self.held_back += 1;
                return false;
            }
            return true;
        }
        let before = self
            .since
            .is_some_and(|(since_us, _)| time_us(event) < since_us);
        if before {
            if let Some((held, true)) = held {
                self.withheld.insert(held);
            }
            self.held_back += 1;
        }
        !before
    }

    /// The line said of what was held back since the last, where anything
    /// was.
    pub fn take_said(&mut self) -> Option<Deferred> {
        let held_back = std::mem::take(&mut self.held_back);
        let (_, change) = self.since?;
        if held_back > 0 {
            Some(Deferred::new(
                Priority::Info,
                &COMPOSITOR_INPUT_HELD_BACK,
                format!(
                    "{held_back} input event(s) made before {} were not handed on",
                    change.said()
                ),
            ))
        } else {
            None
        }
    }
}

/// When `event` was made.
const fn time_us(event: &Event) -> i64 {
    match *event {
        Event::Key { time_us, .. }
        | Event::Motion { time_us, .. }
        | Event::Position { time_us, .. }
        | Event::Button { time_us, .. }
        | Event::Scroll { time_us, .. }
        | Event::GestureBegin { time_us, .. }
        | Event::GestureUpdate { time_us, .. }
        | Event::GestureEnd { time_us, .. } => time_us,
    }
}

#[cfg(test)]
mod tests {
    use atomos_journal::Priority;
    use atomos_journal::entry::Deferred;
    use atomos_journal::message::compositor::COMPOSITOR_INPUT_HELD_BACK;
    use atomos_wayland::seat::AxisFrame;

    use super::{Change, Event, Gate};

    fn key(time_us: i64, code: u32, pressed: bool) -> Event {
        Event::Key {
            time_us,
            code,
            pressed,
        }
    }

    #[test]
    fn with_no_change_everything_is_handed_on() {
        let mut gate = Gate::default();
        assert!(gate.admits(&key(5, 30, true)));
        assert!(gate.admits(&key(6, 30, false)));
        assert_eq!(gate.take_said(), None);
    }

    #[test]
    fn what_was_made_before_the_change_is_held_back_and_its_release_with_it() {
        let mut gate = Gate::default();
        gate.mark(100, Change::Locked);
        // Shift went down before the change and was handed on then.
        let before = [
            key(90, 30, true),
            Event::Button {
                time_us: 91,
                button: 0x110,
                pressed: true,
            },
            Event::Motion {
                time_us: 92,
                dx: 1.0,
                dy: 0.0,
            },
            Event::Position {
                time_us: 93,
                x: 1.0,
                y: 1.0,
            },
            Event::Scroll {
                time_us: 94,
                axes: AxisFrame::default(),
            },
        ];
        for event in before {
            assert!(!gate.admits(&event), "{event:?}");
        }
        // Their releases come after the change: held back too.
        assert!(!gate.admits(&key(105, 30, false)));
        assert!(!gate.admits(&Event::Button {
            time_us: 106,
            button: 0x110,
            pressed: false
        }));
        // A release of a key handed on before the change is handed on.
        assert!(gate.admits(&key(107, 42, false)));
        // What comes at or after the change is handed on.
        assert!(gate.admits(&key(100, 31, true)));
        assert!(gate.admits(&key(108, 31, false)));
        assert_eq!(
            gate.take_said().as_ref().map(Deferred::parts),
            Some((
                Priority::Info,
                &COMPOSITOR_INPUT_HELD_BACK,
                "7 input event(s) made before the session locked were not handed on"
            ))
        );
        assert_eq!(gate.take_said(), None);
    }

    #[test]
    fn a_gesture_begun_before_the_change_is_held_back_to_its_end() {
        use atomos_wayland::seat::{Gesture, GestureUpdate};

        let mut gate = Gate::default();
        gate.mark(100, Change::Locked);
        assert!(!gate.admits(&Event::GestureBegin {
            time_us: 90,
            gesture: Gesture::Pinch,
            fingers: 2,
        }));
        assert!(!gate.admits(&Event::GestureUpdate {
            time_us: 95,
            update: GestureUpdate::Pinch {
                dx: 0.0,
                dy: 0.0,
                scale: 1.5,
                rotation: 0.0,
            },
        }));
        // Its end comes after the change: held back with its begin.
        assert!(!gate.admits(&Event::GestureEnd {
            time_us: 105,
            cancelled: false,
        }));
        // One begun after the change is handed on, to its end.
        for event in [
            Event::GestureBegin {
                time_us: 110,
                gesture: Gesture::Swipe,
                fingers: 3,
            },
            Event::GestureEnd {
                time_us: 111,
                cancelled: true,
            },
        ] {
            assert!(gate.admits(&event), "{event:?}");
        }
        assert_eq!(
            gate.take_said().as_ref().map(Deferred::parts),
            Some((
                Priority::Info,
                &COMPOSITOR_INPUT_HELD_BACK,
                "3 input event(s) made before the session locked were not handed on"
            ))
        );
    }

    #[test]
    fn the_latest_change_counts_and_an_earlier_mark_changes_nothing() {
        let mut gate = Gate::default();
        gate.mark(200, Change::Left);
        gate.mark(150, Change::Slept);
        // Two changes in one turn: the newer is the one said.
        gate.mark(200, Change::Returned);
        assert!(!gate.admits(&key(199, 30, true)));
        assert!(gate.admits(&key(200, 31, true)));
        assert_eq!(
            gate.take_said().as_ref().map(Deferred::parts),
            Some((
                Priority::Info,
                &COMPOSITOR_INPUT_HELD_BACK,
                "1 input event(s) made before the session came back to the front were not \
                 handed on"
            ))
        );
        for (at_us, (change, said)) in (300..).zip([
            (Change::Left, "the session left the front"),
            (Change::Returned, "the session came back to the front"),
            (Change::Slept, "the machine went to sleep"),
            (Change::Locked, "the session locked"),
        ]) {
            gate.mark(at_us, change);
            assert!(!gate.admits(&key(250, 32, true)));
            assert_eq!(
                gate.take_said()
                    .map(|line| (line.priority, line.identity, line.text)),
                Some((
                    Priority::Info,
                    &COMPOSITOR_INPUT_HELD_BACK,
                    format!("1 input event(s) made before {said} were not handed on")
                ))
            );
        }
    }
}
