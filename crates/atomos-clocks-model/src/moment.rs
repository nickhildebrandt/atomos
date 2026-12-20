// SPDX-License-Identifier: GPL-3.0-or-later

//! A moment as both of the machine's clocks say it, which is what a
//! stopwatch that runs and a timer that counts down are kept by across a
//! restart (decision 0138; the porting record's D22 and D26).
//!
//! The time since boot (`CLOCK_BOOTTIME`) is what both count by: it goes on
//! while the machine sleeps, and no setting of the time moves it. It starts
//! again at every boot, so a moment kept on it is kept with the boot's
//! identity, the kernel's `/proc/sys/kernel/random/boot_id`. Read again in
//! the same boot, a moment is compared by the boot clock alone. Read in
//! another, the boot clock of the first is gone, and the wall clock is all
//! that is left: the two moments are compared by their wall-clock
//! instants, and a span that would come out negative -- the clock set back
//! across the restart -- is none.

use std::time::Duration;

use jiff::Timestamp;

/// The characters of a boot's identity: a UUID in its text form.
pub const BOOT_LENGTH: usize = 36;

/// A moment on both clocks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Moment {
    /// The identity of the boot it was read in, a UUID's 36 characters
    /// ([`is_boot`]).
    pub boot: String,
    /// The time since that boot.
    pub since_boot: Duration,
    /// The wall clock's instant.
    pub wall: Timestamp,
}

impl Moment {
    /// How long ago `then` was, read now (`self`): by the boot clock where
    /// both are of one boot, else by the wall clock; never negative.
    #[must_use]
    pub fn since(&self, then: &Moment) -> Duration {
        if self.boot == then.boot {
            self.since_boot.saturating_sub(then.since_boot)
        } else {
            nonnegative(self.wall.duration_since(then.wall))
        }
    }

    /// How long until `then`, read now (`self`): by the boot clock where
    /// both are of one boot, else by the wall clock; none once it passed.
    #[must_use]
    pub fn until(&self, then: &Moment) -> Duration {
        if self.boot == then.boot {
            then.since_boot.saturating_sub(self.since_boot)
        } else {
            nonnegative(then.wall.duration_since(self.wall))
        }
    }

    /// The moment of this boot that is `since_boot` on its clock, its wall
    /// clock's instant reckoned from this one (`self`, now): earlier or
    /// later by the span between them; the first or last instant jiff
    /// counts at most.
    #[must_use]
    pub fn at(&self, since_boot: Duration) -> Moment {
        let later = jiff::SignedDuration::try_from(since_boot.saturating_sub(self.since_boot))
            .ok()
            .and_then(|span| self.wall.checked_add(span).ok());
        let earlier = jiff::SignedDuration::try_from(self.since_boot.saturating_sub(since_boot))
            .ok()
            .and_then(|span| self.wall.checked_sub(span).ok());
        let wall = if since_boot >= self.since_boot {
            later.unwrap_or(Timestamp::MAX)
        } else {
            earlier.unwrap_or(Timestamp::MIN)
        };
        Moment {
            boot: self.boot.clone(),
            since_boot,
            wall,
        }
    }

    /// `then` on this boot's clock, read now (`self`): its own time since
    /// boot where it is of this boot, else now and how long until it by
    /// the wall clock -- now itself once it passed.
    #[must_use]
    pub fn on_this_boot(&self, then: &Moment) -> Duration {
        if self.boot == then.boot {
            then.since_boot
        } else {
            self.since_boot.saturating_add(self.until(then))
        }
    }

    /// The moment `span` after this one, on both clocks; the last instant
    /// either counts at most.
    #[must_use]
    pub fn later(&self, span: Duration) -> Moment {
        Moment {
            boot: self.boot.clone(),
            since_boot: self.since_boot.saturating_add(span),
            wall: jiff::SignedDuration::try_from(span)
                .ok()
                .and_then(|span| self.wall.checked_add(span).ok())
                .unwrap_or(Timestamp::MAX),
        }
    }
}

/// Whether `text` is a boot's identity as the kernel writes it: 36
/// characters, lowercase hexadecimal digits in groups of 8, 4, 4, 4 and 12
/// joined by hyphens.
#[must_use]
pub fn is_boot(text: &str) -> bool {
    text.len() == BOOT_LENGTH
        && text.bytes().enumerate().all(|(place, byte)| {
            if matches!(place, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
            }
        })
}

/// A signed span as a duration, none where it is negative.
fn nonnegative(span: jiff::SignedDuration) -> Duration {
    Duration::try_from(span).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use jiff::Timestamp;

    use super::{Moment, is_boot};

    /// A second, the unit the tests move their clocks and spans by.
    const SECOND: Duration = Duration::from_secs(1);

    /// A boot's identity.
    const ONE: &str = "6f1a2b3c-4d5e-4f60-8a9b-0c1d2e3f4a5b";

    /// Another.
    const OTHER: &str = "00000000-1111-2222-3333-444444444444";

    /// A moment of a boot, seconds since it and on the wall clock.
    fn at(boot: &str, since_boot: u64, wall: i64) -> Moment {
        Moment {
            boot: boot.to_owned(),
            since_boot: Duration::from_secs(since_boot),
            wall: Timestamp::from_second(wall).unwrap_or(Timestamp::UNIX_EPOCH),
        }
    }

    #[test]
    fn within_one_boot_the_boot_clock_counts_whatever_the_wall_clock_did() {
        // The wall clock set back an hour between the two readings.
        let then = at(ONE, 100, 10_000);
        let now = at(ONE, 160, 6_460);
        assert_eq!(now.since(&then), 60 * SECOND);
        assert_eq!(then.until(&now), 60 * SECOND);
        assert_eq!(
            now.until(&then),
            Duration::ZERO,
            "a moment passed is none away"
        );
        assert_eq!(
            then.since(&now),
            Duration::ZERO,
            "a moment to come is none ago"
        );
    }

    #[test]
    fn across_a_restart_the_wall_clock_counts_and_never_below_zero() {
        let then = at(ONE, 5_000, 10_000);
        let now = at(OTHER, 30, 10_500);
        assert_eq!(now.since(&then), 500 * SECOND);
        assert_eq!(now.until(&at(ONE, 9_000, 10_800)), 300 * SECOND);
        // The clock set back across the restart.
        let earlier = at(OTHER, 30, 9_000);
        assert_eq!(earlier.since(&then), Duration::ZERO);
        assert_eq!(earlier.until(&at(ONE, 0, 8_000)), Duration::ZERO);
    }

    #[test]
    fn a_later_moment_moves_both_clocks_and_stops_at_their_ends() {
        let then = at(ONE, 100, 10_000);
        assert_eq!(then.later(5 * SECOND), at(ONE, 105, 10_005));
        let last = then.later(Duration::MAX);
        assert_eq!(last.since_boot, Duration::MAX);
        assert_eq!(last.wall, Timestamp::MAX);
    }

    #[test]
    fn a_moment_of_this_boot_takes_its_wall_instant_from_now_either_way() {
        let now = at(ONE, 100, 10_000);
        assert_eq!(now.at(160 * SECOND), at(ONE, 160, 10_060));
        assert_eq!(now.at(40 * SECOND), at(ONE, 40, 9_940));
        assert_eq!(now.at(Duration::MAX).wall, Timestamp::MAX);
        let first = Moment {
            wall: Timestamp::MIN,
            ..now.clone()
        };
        assert_eq!(first.at(Duration::ZERO).wall, Timestamp::MIN);
    }

    #[test]
    fn a_moment_on_this_boot_is_its_own_or_reckoned_by_the_wall_clock() {
        let now = at(OTHER, 30, 10_500);
        assert_eq!(
            now.on_this_boot(&at(OTHER, 7, 0)),
            7 * SECOND,
            "of this boot: its own, even passed"
        );
        assert_eq!(now.on_this_boot(&at(ONE, 9_000, 10_800)), 330 * SECOND);
        assert_eq!(
            now.on_this_boot(&at(ONE, 9_000, 10_000)),
            30 * SECOND,
            "passed before this boot: now"
        );
    }

    #[test]
    fn a_boot_s_identity_is_the_kernel_s_uuid_text() {
        assert!(is_boot(ONE));
        assert!(is_boot(OTHER));
        assert!(!is_boot(""));
        assert!(
            !is_boot("6F1A2B3C-4D5E-4F60-8A9B-0C1D2E3F4A5B"),
            "uppercase"
        );
        assert!(!is_boot("6f1a2b3c-4d5e-4f60-8a9b-0c1d2e3f4a5"), "short");
        assert!(
            !is_boot("6f1a2b3c4d5e-4f60-8a9b-0c1d2e3f4a5b-"),
            "hyphens moved"
        );
        assert!(
            !is_boot("6f1a2b3c-4d5e-4f60-8a9b-0c1d2e3f4a5g"),
            "no hex digit"
        );
    }
}
