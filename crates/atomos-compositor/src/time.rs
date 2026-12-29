// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! `CLOCK_MONOTONIC` in microseconds: the unit a page flip's timestamp,
//! the frame clock and Wayland's frame callbacks count in.
//!
//! The time itself is read through the one seam,
//! [`atomos_monotonic::Now`], in the kernel's form: a DRM device and the
//! headless screen of a session read it from
//! [`atomos_monotonic::Monotonic`], the clock the kernel stamps a page flip
//! with; a test hands the headless screen a clock of its own, which moves
//! only as the test moves it, so that what a test counts of frames and
//! vertical blanks is the same however loaded the machine it runs on is.
//! Here that reading becomes the compositor's unit: every time of a frame,
//! a deadline and a callback is a count of microseconds, as the kernel's
//! stamp of a vertical blank is (seconds and microseconds).

use std::time::Duration;

use atomos_monotonic::{Monotonic, Now as _};
use atomos_syscall_process::Errno;

/// Now on the machine's `CLOCK_MONOTONIC`, in microseconds: the clock a
/// DRM device stamps its page flips with, as
/// [`atomos_monotonic::Monotonic`] reads it.
///
/// # Errors
///
/// Where the kernel would not say the clock.
pub fn now_us() -> Result<i64, Errno> {
    Monotonic.monotonic().map(microseconds)
}

/// `time`, a reading of `CLOCK_MONOTONIC` in the kernel's form, in
/// microseconds: what is below one dropped, and the most an `i64` holds
/// where it holds no more, some 292,000 years after the boot.
#[must_use]
pub fn microseconds(time: Duration) -> i64 {
    i64::try_from(time.as_micros()).unwrap_or(i64::MAX)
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
    use std::time::Duration;

    use atomos_monotonic::{Moved, Now as _};
    use atomos_syscall::time::{ClockId, clock_gettime};

    use super::{callback_time, microseconds, now_us};

    /// Verifies: M0.217. Technique: partition. Oracle: specification (`clock_gettime(2)`).
    #[test]
    fn the_machine_s_microseconds_are_the_kernel_s_monotonic_clock() {
        let kernel_us = || {
            let now = clock_gettime(ClockId::Monotonic).expect("the clock");
            now.tv_sec * 1_000_000 + now.tv_nsec / 1000
        };
        let before = kernel_us();
        let read = now_us().expect("the clock");
        let after = kernel_us();
        assert!(before > 0);
        assert!((before..=after).contains(&read));
    }

    /// Verifies: M0.217. Technique: boundary. Oracle: specification.
    #[test]
    fn a_reading_s_microseconds_drop_what_is_below_one() {
        let at = |seconds, nanoseconds| microseconds(Duration::new(seconds, nanoseconds));
        assert_eq!(at(0, 0), 0);
        assert_eq!(at(0, 999), 0);
        assert_eq!(at(0, 1_999), 1);
        assert_eq!(at(2, 999_999_999), 2_999_999);
        assert_eq!(microseconds(Duration::MAX), i64::MAX);
        // A moved clock's readings, from its origin on.
        let clock = Moved::new();
        clock.advance(Duration::from_nanos(1_999));
        let origin_us = i64::try_from(Moved::ORIGIN.as_micros()).expect("a thousand seconds");
        assert_eq!(clock.monotonic().map(microseconds), Ok(origin_us + 1));
    }

    #[test]
    fn callback_times_are_wrapping_milliseconds() {
        assert_eq!(callback_time(1_999), 1);
        assert_eq!(callback_time(0), 0);
        assert_eq!(callback_time((1_i64 << 32) * 1000 + 5_000), 5);
        assert_eq!(callback_time(-1000), u32::MAX);
    }
}
