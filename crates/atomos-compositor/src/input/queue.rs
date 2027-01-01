// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The queue between the thread that reads the seat's devices and the
//! session's loop ([`super::reader`]): what was read and not yet taken,
//! bounded, so that a loop held for minutes cannot make the compositor
//! grow without end, and nothing past the bound goes unsaid.
//!
//! Up to [`QUEUED_MOST`] events wait as they came. At the bound:
//!
//! - a pointer's motion is merged into the motion queued last, where that
//!   is one: relative motions are summed, which keeps where the pointer
//!   ends; a position replaces the position queued last. Only the path
//!   between is lost, and the motions merged are counted;
//! - any other event is dropped and counted, but a release whose press
//!   was queued: the release is kept beyond the bound, so that no key or
//!   button the session heard go down stays down for want of room -- at
//!   most one more event a key or button held, a few hundred at the very
//!   most. The release of a press dropped is dropped with it, so that no
//!   client hears a key go up it never heard go down, and so is a release
//!   of no press known. A touchpad's gesture is held as a key is: its end
//!   kept where its begin was queued, and dropped with a begin dropped;
//!   its steps between are dropped and counted as any other event. So is a
//!   touch screen's point, from its down to its up; a cancel of the touch
//!   screen is every point's up at once, kept where a point was queued
//!   down, and a frame's end kept where a point's down, motion or up was
//!   queued since the last. So is a tablet's tool's tip, from its down to
//!   its up, and each button of a tool or a pad; a tool's other frames are
//!   dropped and counted, but its going away, which is the release of all
//!   it held, kept where a frame of the tool was queued since it last
//!   went, as a cancel is. A change of the devices -- a touch screen come
//!   or gone, a tablet or a pad gone, a tool seen -- and a pad's switch of
//!   its mode are no person's press and always kept: at most one for each
//!   device plugged or tool brought, and one for each switch.
//!
//! What was dropped and merged is taken with the events
//! ([`Queue::take`]), and the session says it ([`Overflow::said`]): counts
//! alone, never a key.

use std::collections::{BTreeSet, VecDeque};

use super::Event;
use super::tablet::ToolFrame;

/// The most events that wait, past which motions merge and other events
/// are dropped: 16,384. A person typing at the fastest, 120 words a minute
/// -- ten keys a second, twenty changes of a key --, fills it in 13
/// minutes of a loop that takes nothing, a pointer's motions merging
/// between the keys; and it holds 16,384 events of 64 bytes or less, 1
/// MiB at the most (held by a test).
pub const QUEUED_MOST: usize = 16_384;

/// A key or a button, by the kernel's code, a touchpad's gesture, a
/// touch screen's point, or a tablet's tool, tip or button: what goes
/// down and comes up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Held {
    /// A key.
    Key(u32),
    /// A pointer's button.
    Button(u32),
    /// A touchpad's gesture, from its begin to its end: one at a time.
    Gesture,
    /// A point on a touch screen, by its number, from its down to its up.
    Touch(i32),
    /// A tool's tip, by the tool's number, from its down to its up.
    Tip(u32),
    /// A tool's button, by the tool's number and the button's code.
    ToolButton(u32, u32),
    /// A pad's button, by the pad's number and the button's.
    PadButton(u32, u32),
}

impl Held {
    /// What `event` presses or releases, and whether it goes down -- a
    /// gesture's begin and its end, a touch's down and its up, a tool's
    /// tip's down and up, as a press and its release; none for a motion, a
    /// scroll, a gesture's step, a touch screen's frame or cancel, a tool's
    /// other frames -- its going away among them, which releases all it
    /// held ([`Self::of_tool`]) --, a pad's ring, strip, dial or mode, or a
    /// change of the devices.
    pub(crate) const fn of(event: &Event) -> Option<(Self, bool)> {
        match *event {
            Event::Key { code, pressed, .. } => Some((Self::Key(code), pressed)),
            Event::Button {
                button, pressed, ..
            } => Some((Self::Button(button), pressed)),
            Event::GestureBegin { .. } => Some((Self::Gesture, true)),
            Event::GestureEnd { .. } => Some((Self::Gesture, false)),
            Event::TouchDown { point, .. } => Some((Self::Touch(point), true)),
            Event::TouchUp { point, .. } => Some((Self::Touch(point), false)),
            Event::Tool {
                tool,
                frame:
                    ToolFrame {
                        tip: Some(down),
                        proximity: None | Some(true),
                        ..
                    },
                ..
            } => Some((Self::Tip(tool), down)),
            Event::ToolButton {
                tool,
                button,
                pressed,
                ..
            } => Some((Self::ToolButton(tool, button), pressed)),
            Event::PadButton {
                pad,
                button,
                pressed,
                ..
            } => Some((Self::PadButton(pad, button), pressed)),
            Event::Motion { .. }
            | Event::Position { .. }
            | Event::Scroll { .. }
            | Event::GestureUpdate { .. }
            | Event::TouchMotion { .. }
            | Event::TouchFrame { .. }
            | Event::TouchCancel { .. }
            | Event::Touchscreen { .. }
            | Event::TabletGone { .. }
            | Event::ToolSeen { .. }
            | Event::Tool { .. }
            | Event::PadControl { .. }
            | Event::PadMode { .. } => None,
        }
    }

    /// Whether it is a touch screen's point.
    pub(crate) const fn is_touch(self) -> bool {
        matches!(self, Self::Touch(_))
    }

    /// Whether this is the tip or a button of the tool numbered `tool`:
    /// what its going away releases.
    pub(crate) const fn of_tool(self, tool: u32) -> bool {
        matches!(self, Self::Tip(of) | Self::ToolButton(of, _) if of == tool)
    }

    /// The tool `event` takes away from its tablet, if it does: its
    /// going handed on whatever was held back, as a release of all it
    /// held.
    pub(crate) const fn tool_gone(event: &Event) -> Option<u32> {
        match *event {
            Event::Tool {
                tool,
                frame:
                    ToolFrame {
                        proximity: Some(false),
                        ..
                    },
                ..
            } => Some(tool),
            _ => None,
        }
    }
}

/// What was lost at the bound since the queue was last taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Overflow {
    /// Events dropped: presses and their releases, scrolls, and motions
    /// that found no motion to merge into.
    pub dropped: u64,
    /// Motions merged into the one queued before them.
    pub merged: u64,
}

impl Overflow {
    /// The line the session says of it, where anything was lost.
    #[must_use]
    pub fn said(self) -> Option<String> {
        (self != Self::default()).then(|| {
            format!(
                "the session took no input while {QUEUED_MOST} events waited: {} event(s) \
                 dropped and {} pointer motion(s) merged",
                self.dropped, self.merged
            )
        })
    }
}

/// The events read and not yet taken.
#[derive(Debug, Default)]
pub struct Queue {
    events: VecDeque<Event>,
    /// The presses queued, taken or not, whose releases are not.
    down: BTreeSet<Held>,
    /// The presses dropped whose releases are still to come.
    withheld: BTreeSet<Held>,
    /// The tools a frame of was queued, taken or not, since their last
    /// going away: whose going away is kept past the bound.
    near: BTreeSet<u32>,
    /// Whether a touch's down, motion or up was queued since the touch
    /// screen's last frame: whose next frame is kept past the bound.
    unframed: bool,
    overflow: Overflow,
}

impl Queue {
    /// `event` queued, merged or dropped, as the bound says.
    pub fn push(&mut self, event: Event) {
        match event {
            Event::Touchscreen { .. }
            | Event::TabletGone { .. }
            | Event::ToolSeen { .. }
            | Event::PadMode { .. } => {
                self.events.push_back(event);
                return;
            }
            Event::TouchCancel { .. } => {
                self.cancel_touches(event);
                return;
            }
            _ => {}
        }
        if let Some(tool) = Held::tool_gone(&event) {
            // The release of all the tool held: kept past the bound where a
            // frame of it was queued, dropped with its frames otherwise --
            // one at the most for each time it came near.
            self.down.retain(|held| !held.of_tool(tool));
            self.withheld.retain(|held| !held.of_tool(tool));
            let near = self.near.remove(&tool);
            self.kept(near, event);
            return;
        }
        if let Event::TouchFrame { .. } = event {
            // The end of a frame whose points were queued is kept past the
            // bound, so that what they did reaches the client.
            let unframed = std::mem::take(&mut self.unframed);
            self.kept(unframed, event);
            return;
        }
        let held = Held::of(&event);
        if let Some((held, false)) = held {
            // A release follows its press: dropped with it, or queued
            // whatever the bound where its press was.
            if self.withheld.remove(&held) {
                self.overflow.dropped += 1;
            } else {
                let down = self.down.remove(&held);
                self.kept(down, event);
            }
            return;
        }
        if self.events.len() < QUEUED_MOST {
            if let Some((held, true)) = held {
                self.down.insert(held);
            }
            self.queued(event);
            return;
        }
        match (self.events.back_mut(), event) {
            (
                Some(Event::Motion {
                    time_us,
                    dx,
                    dy,
                    dx_unaccelerated,
                    dy_unaccelerated,
                }),
                Event::Motion {
                    time_us: now,
                    dx: more_x,
                    dy: more_y,
                    dx_unaccelerated: more_raw_x,
                    dy_unaccelerated: more_raw_y,
                },
            ) => {
                *time_us = now;
                *dx += more_x;
                *dy += more_y;
                *dx_unaccelerated += more_raw_x;
                *dy_unaccelerated += more_raw_y;
                self.overflow.merged += 1;
            }
            (Some(last @ Event::Position { .. }), Event::Position { .. }) => {
                *last = event;
                self.overflow.merged += 1;
            }
            _ => {
                if let Some((held, true)) = held {
                    self.withheld.insert(held);
                }
                self.overflow.dropped += 1;
            }
        }
    }

    /// `event` queued below the bound, or past it where `past` says so;
    /// dropped and counted otherwise.
    fn kept(&mut self, past: bool, event: Event) {
        if past || self.events.len() < QUEUED_MOST {
            self.queued(event);
        } else {
            self.overflow.dropped += 1;
        }
    }

    /// `event` queued: a tool's frame marks the tool near, a touch's point
    /// its frame still to end.
    fn queued(&mut self, event: Event) {
        match event {
            Event::Tool { tool, .. } if Held::tool_gone(&event).is_none() => {
                self.near.insert(tool);
            }
            Event::TouchDown { .. } | Event::TouchMotion { .. } | Event::TouchUp { .. } => {
                self.unframed = true;
            }
            _ => {}
        }
        self.events.push_back(event);
    }

    /// A touch screen's cancel: every point's up. Queued whatever the
    /// bound where a point was queued down, dropped with the points
    /// dropped; the points forgotten either way.
    fn cancel_touches(&mut self, cancel: Event) {
        let queued = self.down.iter().any(|held| held.is_touch());
        self.down.retain(|held| !held.is_touch());
        self.withheld.retain(|held| !held.is_touch());
        if queued || self.events.len() < QUEUED_MOST {
            self.events.push_back(cancel);
        } else {
            self.overflow.dropped += 1;
        }
    }

    /// Every event that waits, in order, and what was lost since the last
    /// take; the queue empty after it.
    pub fn take(&mut self) -> (Vec<Event>, Overflow) {
        (
            self.events.drain(..).collect(),
            std::mem::take(&mut self.overflow),
        )
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Event, Overflow, QUEUED_MOST, Queue, ToolFrame};

    fn key(time_us: i64, code: u32, pressed: bool) -> Event {
        Event::Key {
            time_us,
            code,
            pressed,
        }
    }

    /// A motion whose device's own counts are half the accelerated.
    fn motion(time_us: i64, dx: f64, dy: f64) -> Event {
        Event::Motion {
            time_us,
            dx,
            dy,
            dx_unaccelerated: dx / 2.0,
            dy_unaccelerated: dy / 2.0,
        }
    }

    /// The point `point` put down where `down`, else lifted.
    fn touch(time_us: i64, point: i32, down: bool) -> Event {
        if down {
            Event::TouchDown {
                time_us,
                point,
                x: 0.0,
                y: 0.0,
            }
        } else {
            Event::TouchUp { time_us, point }
        }
    }

    /// A queue filled to its bound with presses and releases of a key, the
    /// last a release: no key held.
    fn full() -> Queue {
        let mut queue = Queue::default();
        for index in 0..QUEUED_MOST {
            queue.push(key(
                i64::try_from(index).expect("small"),
                30,
                index % 2 == 0,
            ));
        }
        queue
    }

    #[test]
    fn the_bound_holds_a_megabyte_at_the_most() {
        assert!(QUEUED_MOST * std::mem::size_of::<Event>() <= 1 << 20);
    }

    #[test]
    fn below_the_bound_every_event_waits_in_order() {
        let mut queue = Queue::default();
        let events = [key(1, 30, true), motion(2, 1.0, 2.0), key(3, 30, false)];
        for event in events {
            queue.push(event);
        }
        assert_eq!(queue.take(), (events.to_vec(), Overflow::default()));
        // Taken, nothing waits.
        assert_eq!(queue.take(), (Vec::new(), Overflow::default()));
        assert_eq!(Overflow::default().said(), None);
    }

    #[test]
    fn at_the_bound_motions_merge_where_the_pointer_ends() {
        let mut queue = full();
        queue.push(motion(1_000_000, 1.5, -2.0));
        // The last queued was a key: the motion has nothing to merge into.
        queue.push(motion(1_000_001, 1.0, 1.0));
        let (events, overflow) = queue.take();
        assert_eq!(events.len(), QUEUED_MOST);
        assert_eq!(
            overflow,
            Overflow {
                dropped: 2,
                merged: 0
            }
        );

        let mut queue = Queue::default();
        for index in 0..QUEUED_MOST {
            queue.push(motion(i64::try_from(index).expect("small"), 1.0, 0.0));
        }
        queue.push(motion(2_000_000, 2.5, 3.0));
        queue.push(motion(2_000_001, 0.5, 1.0));
        queue.push(Event::Position {
            time_us: 2_000_002,
            x: 9.0,
            y: 9.0,
        });
        let (events, overflow) = queue.take();
        assert_eq!(events.len(), QUEUED_MOST);
        assert_eq!(events[QUEUED_MOST - 1], motion(2_000_001, 4.0, 4.0));
        assert_eq!(
            overflow,
            Overflow {
                dropped: 1,
                merged: 2
            }
        );
        assert_eq!(
            overflow.said().as_deref(),
            Some(
                "the session took no input while 16384 events waited: 1 event(s) dropped and 2 \
                 pointer motion(s) merged"
            )
        );
    }

    #[test]
    fn at_the_bound_a_position_replaces_the_last() {
        let mut queue = Queue::default();
        for index in 0..QUEUED_MOST {
            queue.push(Event::Position {
                time_us: i64::try_from(index).expect("small"),
                x: 0.0,
                y: 0.0,
            });
        }
        let last = Event::Position {
            time_us: 3_000_000,
            x: 4.0,
            y: 5.0,
        };
        queue.push(last);
        let (events, overflow) = queue.take();
        assert_eq!(events[QUEUED_MOST - 1], last);
        assert_eq!(overflow.merged, 1);
    }

    #[test]
    fn a_press_dropped_drops_its_release_and_a_release_of_a_press_queued_is_kept() {
        let mut queue = Queue::default();
        // Shift held before the bound, A pressed past it.
        queue.push(key(0, 42, true));
        for index in 1..QUEUED_MOST {
            queue.push(motion(i64::try_from(index).expect("small"), 0.0, 0.0));
        }
        queue.push(key(10, 30, true));
        queue.push(Event::Button {
            time_us: 11,
            button: 0x110,
            pressed: true,
        });
        queue.push(Event::Button {
            time_us: 12,
            button: 0x110,
            pressed: false,
        });
        queue.push(key(13, 30, false));
        queue.push(key(14, 42, false));
        let (events, overflow) = queue.take();
        assert_eq!(events.len(), QUEUED_MOST + 1);
        assert_eq!(events[QUEUED_MOST], key(14, 42, false));
        assert_eq!(
            overflow,
            Overflow {
                dropped: 4,
                merged: 0
            }
        );
    }

    #[test]
    fn a_gesture_is_held_as_a_key_is_its_end_kept_where_its_begin_was_queued() {
        use atomos_wayland::seat::{Gesture, GestureUpdate};

        let begin = |time_us| Event::GestureBegin {
            time_us,
            gesture: Gesture::Swipe,
            fingers: 3,
        };
        let end = |time_us| Event::GestureEnd {
            time_us,
            cancelled: false,
        };
        let mut queue = Queue::default();
        // A swipe begun before the bound and ended past it, its step past
        // it dropped; another begun and ended past it, dropped whole.
        queue.push(begin(0));
        for index in 1..QUEUED_MOST {
            queue.push(motion(i64::try_from(index).expect("small"), 0.0, 0.0));
        }
        queue.push(Event::GestureUpdate {
            time_us: 10,
            update: GestureUpdate::Swipe { dx: 1.0, dy: 0.0 },
            fingers: None,
        });
        queue.push(end(11));
        queue.push(begin(12));
        queue.push(end(13));
        let (events, overflow) = queue.take();
        assert_eq!(events.len(), QUEUED_MOST + 1);
        assert_eq!(events[QUEUED_MOST], end(11));
        assert_eq!(
            overflow,
            Overflow {
                dropped: 3,
                merged: 0
            }
        );
    }

    /// Verifies: M22.155. Technique: boundary values at the bound. Oracle:
    /// the module's rule, a point held as a key is and a cancel as every
    /// point's release.
    #[test]
    fn a_touch_is_held_as_a_key_is_and_a_device_change_is_always_kept() {
        let mut queue = full();
        let plugged = Event::Touchscreen {
            time_us: 1,
            present: true,
        };
        queue.push(plugged);
        // Down past the bound: dropped, and its up and frame with it.
        queue.push(touch(2, 0, true));
        queue.push(Event::TouchFrame { time_us: 3 });
        queue.push(touch(4, 0, false));
        // No point queued down: a cancel at the bound is dropped too.
        queue.push(Event::TouchCancel { time_us: 5 });
        let (events, overflow) = queue.take();
        assert_eq!(events.len(), QUEUED_MOST + 1);
        assert_eq!(events[QUEUED_MOST], plugged);
        assert_eq!(overflow.dropped, 4);
        // A point queued down before the bound: its cancel is kept past it,
        // and ends it, so its up after that is no release known.
        let mut queue = Queue::default();
        queue.push(touch(0, 1, true));
        for index in 1..QUEUED_MOST {
            queue.push(key(
                i64::try_from(index).expect("small"),
                30,
                index % 2 == 1,
            ));
        }
        let cancel = Event::TouchCancel { time_us: 20 };
        queue.push(cancel);
        queue.push(touch(21, 1, false));
        let (events, overflow) = queue.take();
        assert_eq!(events.len(), QUEUED_MOST + 1);
        assert_eq!(events[QUEUED_MOST], cancel);
        assert_eq!(overflow.dropped, 1);
        // Below the bound, a cancel waits as any event does.
        let mut queue = Queue::default();
        queue.push(cancel);
        assert_eq!(queue.take().0, [cancel]);
        // A point's up kept past the bound: its frame's end with it.
        let mut queue = Queue::default();
        queue.push(touch(0, 2, true));
        queue.push(Event::TouchFrame { time_us: 0 });
        for index in 2..QUEUED_MOST {
            queue.push(key(
                i64::try_from(index).expect("small"),
                30,
                index % 2 == 0,
            ));
        }
        let frame = Event::TouchFrame { time_us: 31 };
        queue.push(touch(30, 2, false));
        queue.push(frame);
        // A frame of nothing queued past the bound: dropped.
        queue.push(Event::TouchFrame { time_us: 32 });
        let (events, overflow) = queue.take();
        assert_eq!(events[QUEUED_MOST..], [touch(30, 2, false), frame]);
        assert_eq!(overflow.dropped, 1);
    }

    /// Verifies: M22.155. Technique: boundary values (each kind of a
    /// tablet's event at the bound, with its press queued and not).
    /// Oracle: the module's rules: a tool's coming, tip and buttons held
    /// as keys are, its frames between dropped, a device's change kept.
    #[test]
    fn a_tablet_s_tool_and_pad_are_held_as_keys_are_and_their_changes_always_kept() {
        let frame = |time_us, proximity, tip| Event::Tool {
            time_us,
            tool: 1,
            frame: ToolFrame {
                proximity,
                tip,
                ..ToolFrame::default()
            },
        };
        let button = |time_us, pressed| Event::ToolButton {
            time_us,
            tool: 1,
            button: 0x14b,
            pressed,
        };
        let pad = |time_us, pressed| Event::PadButton {
            time_us,
            pad: 2,
            button: 0,
            pressed,
        };
        // Near, tip down and a button each queued before the bound.
        let mut queue = Queue::default();
        let near = frame(0, Some(true), None);
        let down = frame(1, None, Some(true));
        queue.push(near);
        queue.push(down);
        queue.push(button(2, true));
        queue.push(pad(3, true));
        for index in 4..QUEUED_MOST {
            queue.push(frame(i64::try_from(index).expect("small"), None, None));
        }
        let gone = Event::TabletGone {
            time_us: 1,
            device: 3,
        };
        let seen = Event::ToolSeen {
            time_us: 1,
            tool: 4,
            seen: super::super::tablet::ToolSeen {
                tablet: 3,
                kind: atomos_wayland_protocols::tablet::server::zwp_tablet_tool_v2::Type::Pen,
                serial: 0,
                wacom_id: 0,
                axes: super::super::tablet::ToolAxes::default(),
            },
        };
        // Past the bound: a frame between and a ring dropped; the
        // releases, a pad's mode and the changes of the devices kept.
        queue.push(frame(20, None, None));
        queue.push(Event::PadControl {
            time_us: 20,
            pad: 2,
            control: atomos_wayland::tablet::Control::Dial {
                index: 0,
                value120: 120,
            },
        });
        let mode = Event::PadMode {
            time_us: 20,
            pad: 2,
            group: 0,
            mode: 1,
        };
        queue.push(mode);
        queue.push(button(21, false));
        queue.push(pad(21, false));
        queue.push(frame(22, None, Some(false)));
        queue.push(frame(23, Some(false), None));
        // A tool never queued near goes past the bound: dropped.
        queue.push(Event::Tool {
            time_us: 24,
            tool: 9,
            frame: ToolFrame {
                proximity: Some(false),
                ..ToolFrame::default()
            },
        });
        queue.push(gone);
        queue.push(seen);
        let (events, overflow) = queue.take();
        assert_eq!(overflow.dropped, 3);
        assert_eq!(
            events[QUEUED_MOST..],
            [
                mode,
                button(21, false),
                pad(21, false),
                frame(22, None, Some(false)),
                frame(23, Some(false), None),
                gone,
                seen,
            ]
        );
    }

    #[test]
    fn a_release_after_a_take_is_queued_and_at_the_bound_only_for_a_press_known() {
        // Below the bound a release is queued whatever came before.
        let mut queue = full();
        let _taken = queue.take();
        queue.push(key(1, 50, false));
        assert_eq!(queue.take().0, [key(1, 50, false)]);
        // A press taken, the queue filled again: its release is kept past
        // the bound, a release of no press known is not.
        queue.push(key(2, 51, true));
        let _taken = queue.take();
        for index in 0..QUEUED_MOST {
            queue.push(motion(i64::try_from(index).expect("small"), 0.0, 0.0));
        }
        queue.push(key(3, 52, false));
        queue.push(key(4, 51, false));
        let (events, overflow) = queue.take();
        assert_eq!(events[QUEUED_MOST], key(4, 51, false));
        assert_eq!(overflow.dropped, 1);
    }

    proptest! {
        // Each case pushes up to 17,000 events past a queue filled to its
        // bound: 64 reach every rule at the bound within a test's time.
        #![proptest_config(atomos_testkit::properties::with_cases(64))]

        /// Whatever comes, the queue holds no more than its bound and one
        /// release a key or button held, and every event is queued, merged
        /// or counted.
        #[test]
        fn nothing_is_lost_unsaid_and_the_queue_stays_bounded(
            pushes in prop::collection::vec((0_u8..6, 0_u32..4, any::<bool>()), 0..(QUEUED_MOST + 600)),
            fill in 0_usize..=QUEUED_MOST,
        ) {
            let mut queue = Queue::default();
            for index in 0..fill {
                queue.push(motion(i64::try_from(index).expect("small"), 0.0, 0.0));
            }
            let mut pushed = u64::try_from(fill).expect("small");
            for (index, (kind, code, pressed)) in pushes.into_iter().enumerate() {
                let time_us = i64::try_from(fill + index).expect("small");
                let event = match kind {
                    0 => key(time_us, code, pressed),
                    1 => Event::Button { time_us, button: code, pressed },
                    2 => motion(time_us, 1.0, 1.0),
                    3 => Event::Scroll { time_us, axes: atomos_wayland::seat::AxisFrame::default() },
                    4 => touch(time_us, i32::try_from(code).expect("small"), pressed),
                    _ => Event::TouchCancel { time_us },
                };
                queue.push(event);
                pushed += 1;
            }
            let (events, overflow) = queue.take();
            // Four keys, four buttons and four points may each keep one
            // release past it, and a cancel each point down.
            prop_assert!(events.len() <= QUEUED_MOST + 16);
            prop_assert_eq!(
                u64::try_from(events.len()).expect("small") + overflow.dropped + overflow.merged,
                pushed
            );
        }
    }
}
