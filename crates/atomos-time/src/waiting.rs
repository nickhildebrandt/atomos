// SPDX-License-Identifier: Apache-2.0

//! Whether the clock is synchronised, as the kernel says it: what
//! `atomos-time wait` waits for before `time-sync.target` is reached, in
//! place of `chronyc waitsync`.
//!
//! The kernel's word is the standard signal -- `STA_UNSYNC` clear, and a
//! maximum error under a bound -- which `timedatectl` and
//! `systemd-time-wait-sync` read too. In atomos only the steerer sets it
//! ([`crate::steering`]), and only for a clock set from sources that met
//! the quorum, or from the hypervisor's clock.

/// The largest maximum error, in microseconds as the kernel keeps it, at
/// which the clock counts as synchronised: a second, what was left to
/// correct when `chronyc waitsync` was asked before.
pub const MOST_ERROR: i64 = 1_000_000;

/// The exit status of an `atomos-time wait` whose time ran out with the
/// clock not yet synchronised: its own, apart from 1 -- the kernel would
/// not say how the clock stands, a failure -- and 2, the usage, so that the
/// waiter's unit counts this one alone as no failure of its own
/// (`SuccessExitStatus=3`).
pub const NOT_YET: u8 = 3;

/// Whether the kernel's state says the clock is synchronised: not marked
/// unsynchronised, and its maximum error within [`MOST_ERROR`].
#[must_use]
pub const fn synchronised(unsynchronised: bool, maximum_error: i64) -> bool {
    !unsynchronised && maximum_error >= 0 && maximum_error <= MOST_ERROR
}

#[cfg(test)]
mod tests {
    use super::{MOST_ERROR, synchronised};

    #[test]
    fn the_clock_is_synchronised_when_the_kernel_says_so_within_a_second() {
        assert!(synchronised(false, 0));
        assert!(synchronised(false, MOST_ERROR));
        assert!(!synchronised(false, MOST_ERROR + 1));
        assert!(!synchronised(false, -1));
        assert!(!synchronised(true, 0));
    }
}
