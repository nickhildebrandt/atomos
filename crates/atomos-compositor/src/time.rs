// SPDX-License-Identifier: GPL-3.0-or-later

//! `CLOCK_MONOTONIC` in microseconds: the clock a page flip's timestamp,
//! the frame clock and Wayland's frame callbacks count in; and the
//! [`Clock`] a screen presents on, which a session reads every time of its
//! own from.

use std::cell::Cell;
use std::rc::Rc;

use atomos_syscall::time::{ClockId, clock_gettime};
use atomos_syscall_process::Errno;

/// The clock a screen presents on and its session reads its times from
/// ([`crate::session::Screen::clock`]): when a frame is drawn and done,
/// and when a headless screen presents it, in microseconds of
/// `CLOCK_MONOTONIC`'s scale.
#[derive(Debug, Clone)]
pub enum Clock {
    /// `CLOCK_MONOTONIC` itself, which a DRM device's page flips are
    /// stamped on: every screen a person looks at.
    Monotonic,
    /// A clock its holder moves ([`ManualClock`]): a headless screen's whose
    /// session is driven step by step, so that what it draws when follows
    /// from the steps alone and not from how fast the machine runs.
    Manual(ManualClock),
}

impl Clock {
    /// Now, on this clock.
    ///
    /// # Errors
    ///
    /// Where the kernel would not say `CLOCK_MONOTONIC`.
    pub fn now_us(&self) -> Result<i64, Errno> {
        match self {
            Self::Monotonic => now_us(),
            Self::Manual(clock) => Ok(clock.now_us()),
        }
    }
}

/// A clock that stands until its holder moves it, and never goes back;
/// its copies are the same clock.
#[derive(Debug, Clone)]
pub struct ManualClock(Rc<Cell<i64>>);

impl ManualClock {
    /// A clock standing at `at_us`.
    #[must_use]
    pub fn new(at_us: i64) -> Self {
        Self(Rc::new(Cell::new(at_us)))
    }

    /// Where it stands, in microseconds.
    #[must_use]
    pub fn now_us(&self) -> i64 {
        self.0.get()
    }

    /// Moves it on to `at_us`, where that is later than where it stands.
    pub fn advance_to(&self, at_us: i64) {
        self.0.set(self.0.get().max(at_us));
    }

    /// Moves it on by `by_us`, where that is more than nothing.
    pub fn advance_by(&self, by_us: i64) {
        self.advance_to(self.0.get().saturating_add(by_us));
    }
}

/// Now, in microseconds of `CLOCK_MONOTONIC`.
///
/// # Errors
///
/// Where the kernel would not say the clock.
pub fn now_us() -> Result<i64, Errno> {
    let now = clock_gettime(ClockId::Monotonic)?;
    Ok(now
        .tv_sec
        .saturating_mul(1_000_000)
        .saturating_add(now.tv_nsec / 1000))
}

/// `time_us` as `wl_callback.done` counts it: milliseconds, wrapping at
/// 2^32 as the protocol's unsigned 32-bit time does.
#[must_use]
pub fn callback_time(time_us: i64) -> u32 {
    // The remainder of a division by 2^32 always fits.
    u32::try_from((time_us / 1000).rem_euclid(1 << 32)).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::{Clock, ManualClock, callback_time, now_us};

    #[test]
    fn the_monotonic_clock_never_goes_back() {
        let first = now_us().expect("the clock");
        let second = now_us().expect("the clock");
        assert!(first > 0);
        assert!(second >= first);
    }

    #[test]
    fn the_monotonic_clock_is_the_kernel_s() {
        let before = now_us().expect("the clock");
        let read = Clock::Monotonic.now_us().expect("the clock");
        let after = now_us().expect("the clock");
        assert!((before..=after).contains(&read));
    }

    #[test]
    fn a_manual_clock_moves_only_on_and_only_when_moved() {
        let clock = ManualClock::new(1_000);
        let screen_s = Clock::Manual(clock.clone());
        assert_eq!(screen_s.now_us(), Ok(1_000));
        clock.advance_by(16_667);
        assert_eq!(screen_s.now_us(), Ok(17_667));
        // Never back: an earlier time, or a step back, leaves it standing.
        clock.advance_to(5_000);
        clock.advance_by(-1);
        assert_eq!(clock.now_us(), 17_667);
        clock.advance_to(20_000);
        assert_eq!(screen_s.now_us(), Ok(20_000));
    }

    #[test]
    fn callback_times_are_wrapping_milliseconds() {
        assert_eq!(callback_time(1_999), 1);
        assert_eq!(callback_time(0), 0);
        assert_eq!(callback_time((1_i64 << 32) * 1000 + 5_000), 5);
        assert_eq!(callback_time(-1000), u32::MAX);
    }
}
