// SPDX-License-Identifier: Apache-2.0

//! How often a user may ask (CONTRIBUTING §12, "Everything has a rate
//! limit"): at most [`MOST`] calls in a window of [`WINDOW`] that starts
//! with a user's first call, counted per user -- RealtimeKit's own burst
//! limit (`actions-burst-sec`, `actions-per-burst-max`), which PipeWire
//! and Mutter never come near: each asks once per thread as it starts. A
//! user past the limit is refused until the window ends, and said once in
//! it, so that the journal is not flooded.
//!
//! What the limit does not do is keep one user's calls from delaying
//! another's: the service answers one call at a time, in the order they
//! come, and asks the bus who sent each before it knows whose it is. That
//! question is answered by the bus itself, which no caller can hold up, so
//! a flood delays every other call by little per call, and the bus bounds
//! how much one connection may have waiting.
//!
//! The keys counted are those whose window has not ended: no more than
//! the users that asked within one window. The service counts the calls
//! whose sender could not be told under one key of their own.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

/// The most calls a user is answered within a window.
pub const MOST: u32 = 25;

/// The window, from a user's first call in it.
pub const WINDOW: Duration = Duration::from_secs(20);

/// Whether a call is answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    /// It is.
    Admitted,
    /// It is not, the first of its window that is not: said.
    Refused,
    /// It is not, and was said already in its window.
    RefusedAgain,
}

/// The calls of each key -- a user's -- within their window.
#[derive(Debug, Clone)]
pub struct Rate<K = u32> {
    most: u32,
    window: Duration,
    /// Each key's window's start, and the calls in it.
    windows: BTreeMap<K, (Instant, u32)>,
}

impl<K: Ord> Rate<K> {
    /// At most `most` calls a key in a `window`.
    #[must_use]
    pub const fn new(most: u32, window: Duration) -> Self {
        Self {
            most,
            window,
            windows: BTreeMap::new(),
        }
    }

    /// Whether a call of `key`'s at `now` is answered; every window ended
    /// by `now` let go.
    pub fn admit(&mut self, key: K, now: Instant) -> Admission {
        let window = self.window;
        self.windows
            .retain(|_, (start, _)| now.saturating_duration_since(*start) < window);
        let (_, calls) = self.windows.entry(key).or_insert((now, 0));
        *calls = calls.saturating_add(1);
        if *calls <= self.most {
            Admission::Admitted
        } else if *calls == self.most.saturating_add(1) {
            Admission::Refused
        } else {
            Admission::RefusedAgain
        }
    }

    /// How many users' windows are kept.
    #[must_use]
    pub fn kept(&self) -> usize {
        self.windows.len()
    }
}

impl<K: Ord> Default for Rate<K> {
    fn default() -> Self {
        Self::new(MOST, WINDOW)
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use proptest::prelude::*;

    use super::{Admission, MOST, Rate, WINDOW};

    #[test]
    fn a_user_is_answered_most_times_a_window_and_said_once_past_it() {
        let start = Instant::now();
        let mut rate: Rate = Rate::default();
        for _ in 0..MOST {
            assert_eq!(rate.admit(1000, start), Admission::Admitted);
        }
        assert_eq!(rate.admit(1000, start), Admission::Refused);
        assert_eq!(
            rate.admit(1000, start + Duration::from_secs(1)),
            Admission::RefusedAgain
        );
        // Another user is answered meanwhile.
        assert_eq!(rate.admit(1001, start), Admission::Admitted);
        // Once the window has ended, the user is answered again.
        assert_eq!(rate.admit(1000, start + WINDOW), Admission::Admitted);
    }

    #[test]
    fn calls_of_one_key_of_any_kind_are_counted_alike() {
        let start = Instant::now();
        let mut rate: Rate<()> = Rate::new(1, Duration::from_secs(1));
        assert_eq!(rate.admit((), start), Admission::Admitted);
        assert_eq!(rate.admit((), start), Admission::Refused);
        assert_eq!(rate.admit((), start), Admission::RefusedAgain);
    }

    #[test]
    fn an_ended_window_is_let_go() {
        let start = Instant::now();
        let mut rate: Rate = Rate::new(2, Duration::from_secs(1));
        assert_eq!(rate.admit(1, start), Admission::Admitted);
        assert_eq!(rate.admit(2, start), Admission::Admitted);
        assert_eq!(rate.kept(), 2);
        assert_eq!(
            rate.admit(3, start + Duration::from_secs(1)),
            Admission::Admitted
        );
        assert_eq!(rate.kept(), 1);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn no_user_is_answered_more_than_most_times_within_a_window(
            calls in proptest::collection::vec((0_u32..4, 0_u64..60_000), 0..300),
        ) {
            let start = Instant::now();
            let mut calls = calls;
            calls.sort_by_key(|(_, at)| *at);
            let mut rate: Rate = Rate::new(5, Duration::from_secs(20));
            let mut answered: Vec<(u32, u64)> = Vec::new();
            for (uid, at) in calls {
                if rate.admit(uid, start + Duration::from_millis(at)) == Admission::Admitted {
                    answered.push((uid, at));
                }
            }
            // Within any 20 s from one of a user's answered calls, at most
            // twice the limit: one window ending and the next starting.
            for (uid, at) in &answered {
                let within = answered
                    .iter()
                    .filter(|(other, then)| other == uid && *then >= *at && *then < at + 20_000)
                    .count();
                prop_assert!(within <= 10, "{within} calls of {uid} within 20 s of {at}");
            }
        }

        #[test]
        fn a_user_who_asks_once_a_window_is_always_answered(
            uid in any::<u32>(),
            gaps in proptest::collection::vec(20_000_u64..100_000, 1..50),
        ) {
            let start = Instant::now();
            let mut rate: Rate = Rate::new(1, Duration::from_secs(20));
            let mut at = 0;
            for gap in gaps {
                prop_assert_eq!(
                    rate.admit(uid, start + Duration::from_millis(at)),
                    Admission::Admitted
                );
                at += gap;
            }
        }
    }
}
