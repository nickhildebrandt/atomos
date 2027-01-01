// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `mutter`: `src/backends/native/meta-seat-impl.c`; read in behaviour and written anew, no
//! code of Mutter's.
//!
//! A held key's repeats, kept by the compositor (`wl_seat` version 10):
//! the part of Mutter's native seat that repeats a key from a timer of its
//! own (`MetaSeatImpl`'s `repeat_timer`), moved from the clients, so that
//! every client repeats at the seat's one rate and none repeats on after
//! the key went up because it was busy when the release came.
//!
//! The last key pressed that went to the focused client's keyboards, and
//! that the keymap says repeats -- no modifier, no lock --, repeats from
//! [`REPEAT`]'s delay after its press, then every [`REPEAT_INTERVAL_MS`],
//! until it is let go, another key is pressed -- a modifier too, which
//! would change midway what the held key types --, or the client no longer
//! holds it: the keyboard's focus moved, to another window or to the lock
//! screen (a key repeats only for the client it was pressed for), or the
//! keyboards were taken away. Its times are the press's, on
//! `CLOCK_MONOTONIC`, as libinput stamps it: a press read late repeats as
//! soon as it was held long enough. A loop held past several repeats sends
//! one, and the next an interval after it: what was missed is not made up
//! in a burst, as a timer that fires late fires once. A key the compositor
//! takes for itself never reached a client, and is not repeated.

use crate::desktop::{REPEAT, REPEAT_INTERVAL_MS};

/// Microseconds from a press to its first repeat.
pub const DELAY_US: i64 = REPEAT.delay as i64 * 1000;

/// Microseconds between two repeats.
pub const INTERVAL_US: i64 = REPEAT_INTERVAL_MS as i64 * 1000;

/// The key that repeats, and when it next does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Repeating {
    /// The key, as the kernel numbers it.
    pub code: u32,
    /// When it next repeats, in microseconds of `CLOCK_MONOTONIC`.
    pub due_us: i64,
}

impl Repeating {
    /// The key `code`, pressed at `pressed_us`: its first repeat a delay
    /// later.
    #[must_use]
    pub const fn pressed(code: u32, pressed_us: i64) -> Self {
        Self {
            code,
            due_us: pressed_us.saturating_add(DELAY_US),
        }
    }

    /// Whether it repeats at `now_us`.
    #[must_use]
    pub const fn is_due(&self, now_us: i64) -> bool {
        self.due_us <= now_us
    }

    /// The repeat after the one due, sent at `now_us`: an interval after the
    /// one due, or after `now_us` where that time has passed already.
    #[must_use]
    pub const fn next(self, now_us: i64) -> Self {
        let after = self.due_us.saturating_add(INTERVAL_US);
        Self {
            code: self.code,
            due_us: if after > now_us {
                after
            } else {
                now_us.saturating_add(INTERVAL_US)
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{DELAY_US, INTERVAL_US, Repeating};

    /// Verifies: M22.155. Technique: boundary values. Oracle: GNOME's
    /// `org.gnome.desktop.peripherals.keyboard` defaults, `delay` 500 and
    /// `repeat-interval` 30.
    #[test]
    fn a_key_repeats_half_a_second_after_its_press_then_every_thirty_milliseconds() {
        assert_eq!((DELAY_US, INTERVAL_US), (500_000, 30_000));
        let held = Repeating::pressed(30, 1_000);
        assert_eq!(held.due_us, 501_000);
        assert!(!held.is_due(500_999));
        assert!(held.is_due(501_000));
        let second = held.next(501_000);
        assert_eq!(
            second,
            Repeating {
                code: 30,
                due_us: 531_000
            }
        );
        // Sent late, but before the next was due: the interval holds.
        assert_eq!(held.next(520_000).due_us, 531_000);
    }

    /// Verifies: M22.155. Technique: boundary values. Oracle: a timer that
    /// fires late fires once (`timerfd_create(2)`'s expirations, read as
    /// one wake).
    #[test]
    fn a_loop_held_past_several_repeats_sends_one_and_the_next_an_interval_later() {
        let held = Repeating::pressed(30, 0);
        // Due at 500 ms; the loop came at 700 ms, six repeats late.
        assert_eq!(held.next(700_000).due_us, 730_000);
        // At exactly the next's time, the next is an interval on.
        assert_eq!(held.next(530_000).due_us, 560_000);
        // Times at the clock's end saturate rather than wrap.
        let last = Repeating::pressed(30, i64::MAX - 1);
        assert_eq!(last.due_us, i64::MAX);
        assert_eq!(last.next(i64::MAX).due_us, i64::MAX);
    }
}
