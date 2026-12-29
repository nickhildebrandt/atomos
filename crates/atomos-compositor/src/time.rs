// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! `CLOCK_MONOTONIC` in microseconds: the clock a page flip's timestamp,
//! the frame clock and Wayland's frame callbacks count in.
//!
//! A screen reads the time it judges its frames by from a [`Clock`]: a
//! DRM device and the headless screen of a session from [`Monotonic`],
//! the clock the kernel stamps a page flip with. A test hands the headless
//! screen a clock of its own, which moves only as the test moves it, so
//! that what a test counts of frames and vertical blanks is the same
//! however loaded the machine it runs on is.

use std::fmt::Debug;

use atomos_syscall::time::{ClockId, clock_gettime};
use atomos_syscall_process::Errno;

/// A clock in microseconds, which a screen reads the time of its frames
/// from: when one was drawn, and at which vertical blank it is shown.
pub trait Clock: Debug {
    /// Now, in microseconds.
    ///
    /// # Errors
    ///
    /// Where the clock cannot be read.
    fn now_us(&self) -> Result<i64, Errno>;
}

/// `CLOCK_MONOTONIC`, the clock a page flip's timestamp counts in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Monotonic;

impl Clock for Monotonic {
    fn now_us(&self) -> Result<i64, Errno> {
        now_us()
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
    use super::{Clock as _, Monotonic, callback_time, now_us};

    #[test]
    fn the_monotonic_clock_never_goes_back() {
        let first = now_us().expect("the clock");
        let second = Monotonic.now_us().expect("the clock");
        let third = now_us().expect("the clock");
        assert!(first > 0);
        assert!(second >= first);
        assert!(third >= second);
    }

    #[test]
    fn the_monotonic_clock_is_the_kernel_s() {
        let before = now_us().expect("the clock");
        let read = Monotonic.now_us().expect("the clock");
        let after = now_us().expect("the clock");
        assert!((before..=after).contains(&read));
    }

    #[test]
    fn callback_times_are_wrapping_milliseconds() {
        assert_eq!(callback_time(1_999), 1);
        assert_eq!(callback_time(0), 0);
        assert_eq!(callback_time((1_i64 << 32) * 1000 + 5_000), 5);
        assert_eq!(callback_time(-1000), u32::MAX);
    }
}
