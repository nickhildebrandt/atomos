// SPDX-License-Identifier: GPL-3.0-or-later

//! `CLOCK_MONOTONIC` in microseconds: the clock a page flip's timestamp,
//! the frame clock and Wayland's frame callbacks count in.

use atomos_syscall::time::{ClockId, clock_gettime};
use atomos_syscall_process::Errno;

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
    use super::{callback_time, now_us};

    #[test]
    fn the_monotonic_clock_never_goes_back() {
        let first = now_us().expect("the clock");
        let second = now_us().expect("the clock");
        assert!(first > 0);
        assert!(second >= first);
    }

    #[test]
    fn callback_times_are_wrapping_milliseconds() {
        assert_eq!(callback_time(1_999), 1);
        assert_eq!(callback_time(0), 0);
        assert_eq!(callback_time((1_i64 << 32) * 1000 + 5_000), 5);
        assert_eq!(callback_time(-1000), u32::MAX);
    }
}
