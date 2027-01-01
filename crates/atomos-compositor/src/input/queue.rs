// SPDX-License-Identifier: GPL-3.0-or-later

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
//!   its steps between are dropped and counted as any other event.
//!
//! What was dropped and merged is taken with the events
//! ([`Queue::take`]), and the session says it ([`Overflow::said`]): counts
//! alone, never a key.

use std::collections::{BTreeSet, VecDeque};

use super::Event;

/// The most events that wait, past which motions merge and other events
/// are dropped: 16,384. A person typing at the fastest, 120 words a minute
/// -- ten keys a second, twenty changes of a key --, fills it in 13
/// minutes of a loop that takes nothing, a pointer's motions merging
/// between the keys; and it holds 16,384 events of 64 bytes or less, 1
/// MiB at the most (held by a test).
pub const QUEUED_MOST: usize = 16_384;

/// A key or a button, by the kernel's code, or a touchpad's gesture: what
/// goes down and comes up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Held {
    /// A key.
    Key(u32),
    /// A pointer's button.
    Button(u32),
    /// A touchpad's gesture, from its begin to its end: one at a time.
    Gesture,
}

impl Held {
    /// What `event` presses or releases, and whether it goes down -- a
    /// gesture's begin and its end as a press and its release; none for a
    /// motion, a scroll or a gesture's step.
    pub(crate) const fn of(event: &Event) -> Option<(Self, bool)> {
        match *event {
            Event::Key { code, pressed, .. } => Some((Self::Key(code), pressed)),
            Event::Button {
                button, pressed, ..
            } => Some((Self::Button(button), pressed)),
            Event::GestureBegin { .. } => Some((Self::Gesture, true)),
            Event::GestureEnd { .. } => Some((Self::Gesture, false)),
            Event::Motion { .. }
            | Event::Position { .. }
            | Event::Scroll { .. }
            | Event::GestureUpdate { .. } => None,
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
    overflow: Overflow,
}

impl Queue {
    /// `event` queued, merged or dropped, as the bound says.
    pub fn push(&mut self, event: Event) {
        let held = Held::of(&event);
        if let Some((held, false)) = held {
            // A release follows its press: dropped with it, or queued
            // whatever the bound where its press was.
            if self.withheld.remove(&held) {
                self.overflow.dropped += 1;
            } else if self.down.remove(&held) || self.events.len() < QUEUED_MOST {
                self.events.push_back(event);
            } else {
                self.overflow.dropped += 1;
            }
            return;
        }
        if self.events.len() < QUEUED_MOST {
            if let Some((held, true)) = held {
                self.down.insert(held);
            }
            self.events.push_back(event);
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

    use super::{Event, Overflow, QUEUED_MOST, Queue};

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
            pushes in prop::collection::vec((0_u8..4, 0_u32..4, any::<bool>()), 0..(QUEUED_MOST + 600)),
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
                    _ => Event::Scroll { time_us, axes: atomos_wayland::seat::AxisFrame::default() },
                };
                queue.push(event);
                pushed += 1;
            }
            let (events, overflow) = queue.take();
            // Four keys and four buttons may each keep one release past it.
            prop_assert!(events.len() <= QUEUED_MOST + 8);
            prop_assert_eq!(
                u64::try_from(events.len()).expect("small") + overflow.dropped + overflow.merged,
                pushed
            );
        }
    }
}
