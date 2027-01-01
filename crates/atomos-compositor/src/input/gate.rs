// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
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
//! new holder heard go down stays down, and none it never heard goes up. A
//! touch screen's point is held as a key is, and its cancel as every
//! point's release; so are a tablet's tool's tip and buttons, and its
//! going away as the release of all it held -- handed on, so that a tool
//! whose coming was held back does not stay near. A change of the devices
//! and a pad's switch of its mode are no person's press and are always
//! handed on. What it held back is counted and said, never which
//! key.

use std::collections::BTreeSet;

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
    withheld: BTreeSet<Held>,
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
        match event {
            Event::Touchscreen { .. }
            | Event::TabletGone { .. }
            | Event::ToolSeen { .. }
            | Event::PadMode { .. } => {
                return true;
            }
            Event::TouchCancel { .. } => {
                // Every point's release: those held back go with it.
                self.withheld.retain(|held| !held.is_touch());
                return true;
            }
            _ => {}
        }
        if let Some(tool) = Held::tool_gone(event) {
            // A tool's going away, handed on whenever it was made: the
            // release of all it held, those held back among them -- a
            // tool near before the mark, whose later frames were handed
            // on, does not stay near.
            self.withheld.retain(|held| !held.of_tool(tool));
            return true;
        }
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
    pub fn take_said(&mut self) -> Option<String> {
        let held_back = std::mem::take(&mut self.held_back);
        let (_, change) = self.since?;
        (held_back > 0).then(|| {
            format!(
                "{held_back} input event(s) made before {} were not handed on",
                change.said()
            )
        })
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
        | Event::GestureEnd { time_us, .. }
        | Event::TouchDown { time_us, .. }
        | Event::TouchMotion { time_us, .. }
        | Event::TouchUp { time_us, .. }
        | Event::TouchFrame { time_us, .. }
        | Event::TouchCancel { time_us }
        | Event::Touchscreen { time_us, .. }
        | Event::TabletGone { time_us, .. }
        | Event::ToolSeen { time_us, .. }
        | Event::Tool { time_us, .. }
        | Event::ToolButton { time_us, .. }
        | Event::PadButton { time_us, .. }
        | Event::PadControl { time_us, .. }
        | Event::PadMode { time_us, .. } => time_us,
    }
}

#[cfg(test)]
mod tests {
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
                dx_unaccelerated: 1.0,
                dy_unaccelerated: 0.0,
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
            gate.take_said().as_deref(),
            Some("7 input event(s) made before the session locked were not handed on")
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
            fingers: None,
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
            gate.take_said().as_deref(),
            Some("3 input event(s) made before the session locked were not handed on")
        );
    }

    /// Verifies: M22.155. Technique: state transition of a point across a
    /// change. Oracle: the module's rule, a point held as a key is.
    #[test]
    fn a_touch_down_before_the_change_is_held_back_to_its_up_and_a_cancel_ends_the_holding() {
        let mut gate = Gate::default();
        gate.mark(100, Change::Locked);
        let down = |time_us, point| Event::TouchDown {
            time_us,
            point,
            x: 1.0,
            y: 2.0,
        };
        assert!(!gate.admits(&down(90, 0)));
        assert!(!gate.admits(&Event::TouchMotion {
            time_us: 95,
            point: 0,
            x: 2.0,
            y: 3.0,
        }));
        assert!(!gate.admits(&Event::TouchFrame { time_us: 96 }));
        // Its up comes after the change: held back with its down.
        assert!(!gate.admits(&Event::TouchUp {
            time_us: 105,
            point: 0,
        }));
        // Down before, cancelled after: the cancel goes on and ends the
        // holding, so a point of the same number put down after it is
        // handed on to its up.
        assert!(!gate.admits(&down(97, 1)));
        assert!(gate.admits(&Event::TouchCancel { time_us: 106 }));
        assert!(gate.admits(&down(107, 1)));
        assert!(gate.admits(&Event::TouchUp {
            time_us: 108,
            point: 1,
        }));
        // A change of the devices is always handed on, however old.
        assert!(gate.admits(&Event::Touchscreen {
            time_us: 1,
            present: true,
        }));
        assert_eq!(
            gate.take_said().as_deref(),
            Some("5 input event(s) made before the session locked were not handed on")
        );
    }

    /// Verifies: M22.155. Technique: state transition of a tool across a
    /// change, and equivalence partitioning by kind of event. Oracle: the
    /// module's rule, a tool's tip and buttons held as keys are, its going
    /// away and a pad's mode handed on.
    #[test]
    fn a_tool_s_tip_and_buttons_before_the_change_are_held_back_and_its_going_goes_on() {
        use crate::input::tablet::{ToolAxes, ToolFrame, ToolSeen};
        let mut gate = Gate::default();
        gate.mark(100, Change::Locked);
        let frame = |time_us, proximity, tip| Event::Tool {
            time_us,
            tool: 1,
            frame: ToolFrame {
                proximity,
                tip,
                ..ToolFrame::default()
            },
        };
        assert!(!gate.admits(&frame(90, Some(true), None)));
        assert!(!gate.admits(&frame(91, None, Some(true))));
        assert!(!gate.admits(&Event::ToolButton {
            time_us: 92,
            tool: 1,
            button: 0x14b,
            pressed: true,
        }));
        assert!(!gate.admits(&Event::PadButton {
            time_us: 93,
            pad: 2,
            button: 0,
            pressed: true,
        }));
        assert!(!gate.admits(&Event::PadControl {
            time_us: 94,
            pad: 2,
            control: atomos_wayland::tablet::Control::Strip {
                index: 0,
                position: None,
            },
        }));
        // A pad's mode is its state, no press: handed on however old.
        assert!(gate.admits(&Event::PadMode {
            time_us: 95,
            pad: 2,
            group: 0,
            mode: 1,
        }));
        // Their releases after the change: held back with their presses.
        assert!(!gate.admits(&frame(101, None, Some(false))));
        assert!(!gate.admits(&Event::ToolButton {
            time_us: 102,
            tool: 1,
            button: 0x14b,
            pressed: false,
        }));
        // The tool's going away is handed on, though its coming was held
        // back: its frames between were, and it does not stay near.
        assert!(gate.admits(&frame(103, Some(false), None)));
        assert!(!gate.admits(&Event::PadButton {
            time_us: 104,
            pad: 2,
            button: 0,
            pressed: false,
        }));
        // A frame between, after the change: handed on.
        assert!(gate.admits(&frame(105, None, None)));
        // A device's change goes on, however old.
        assert!(gate.admits(&Event::TabletGone {
            time_us: 1,
            device: 3,
        }));
        assert!(gate.admits(&Event::ToolSeen {
            time_us: 1,
            tool: 4,
            seen: ToolSeen {
                tablet: 3,
                kind: atomos_wayland_protocols::tablet::server::zwp_tablet_tool_v2::Type::Eraser,
                serial: 7,
                wacom_id: 0,
                axes: ToolAxes::default(),
            },
        }));
        assert_eq!(
            gate.take_said().as_deref(),
            Some("8 input event(s) made before the session locked were not handed on")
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
            gate.take_said().as_deref(),
            Some(
                "1 input event(s) made before the session came back to the front were not \
                 handed on"
            )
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
                gate.take_said(),
                Some(format!(
                    "1 input event(s) made before {said} were not handed on"
                ))
            );
        }
    }
}
