// SPDX-License-Identifier: Apache-2.0

//! A moment on the wall clock, and the spans the model counts in.
//!
//! The model keeps when a page was visited, a bookmark added, a permission
//! last used and an exception granted. It reads no clock itself: every
//! operation that depends on the time is handed the moment it happens at,
//! so that a test states the time it means and the model's rules on time
//! -- a permission withdrawn after 60 days, an exception that lapses after
//! 15 -- are pure functions of what they are handed.

use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// The microseconds of one day.
const DAY: i64 = 86_400 * 1_000_000;

/// A moment on the wall clock: microseconds since 1970-01-01 00:00:00 UTC,
/// as GNOME Web keeps its visits and bookmarks and Chromium's `base::Time`
/// counts. Earlier moments are negative.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Moment(i64);

impl Moment {
    /// The earliest moment there is.
    pub const EARLIEST: Self = Self(i64::MIN);

    /// The latest moment there is.
    pub const LATEST: Self = Self(i64::MAX);

    /// The moment `microseconds` after 1970-01-01 00:00:00 UTC.
    #[must_use]
    pub const fn from_microseconds(microseconds: i64) -> Self {
        Self(microseconds)
    }

    /// The moment `seconds` after 1970-01-01 00:00:00 UTC, or none where
    /// that is beyond what a moment holds.
    #[must_use]
    pub const fn from_seconds(seconds: i64) -> Option<Self> {
        match seconds.checked_mul(1_000_000) {
            Some(microseconds) => Some(Self(microseconds)),
            None => None,
        }
    }

    /// The moment the system clock says now: the one place the model is
    /// told the time by anything but its caller, for a caller that has no
    /// clock of its own to hand.
    #[must_use]
    pub fn now() -> Self {
        Self::of(SystemTime::now())
    }

    /// The moment `time` is, held to what a moment holds.
    #[must_use]
    pub fn of(time: SystemTime) -> Self {
        match time.duration_since(UNIX_EPOCH) {
            Ok(after) => Self(i64::try_from(after.as_micros()).unwrap_or(i64::MAX)),
            Err(before) => Self(
                i64::try_from(before.duration().as_micros()).map_or(i64::MIN, |micros| -micros),
            ),
        }
    }

    /// Its microseconds since 1970-01-01 00:00:00 UTC.
    #[must_use]
    pub const fn microseconds(self) -> i64 {
        self.0
    }

    /// Its whole seconds since 1970-01-01 00:00:00 UTC, rounded down.
    #[must_use]
    pub const fn seconds(self) -> i64 {
        self.0.div_euclid(1_000_000)
    }

    /// The moment `days` whole days later, held at the latest moment.
    #[must_use]
    pub fn plus_days(self, days: u32) -> Self {
        Self(self.0.saturating_add(DAY.saturating_mul(i64::from(days))))
    }

    /// The moment `days` whole days earlier, held at the earliest moment.
    #[must_use]
    pub fn minus_days(self, days: u32) -> Self {
        Self(self.0.saturating_sub(DAY.saturating_mul(i64::from(days))))
    }

    /// How long after `earlier` this is, or nothing where it is not after.
    #[must_use]
    pub fn since(self, earlier: Self) -> Duration {
        u64::try_from(self.0.saturating_sub(earlier.0))
            .map_or(Duration::ZERO, Duration::from_micros)
    }

    /// The moment `span` later, held at the latest moment.
    #[must_use]
    pub fn plus(self, span: Duration) -> Self {
        Self(
            self.0
                .saturating_add(i64::try_from(span.as_micros()).unwrap_or(i64::MAX)),
        )
    }
}

impl fmt::Display for Moment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} µs after the epoch", self.0)
    }
}

/// A span of moments: from its start, taken, to its end, not taken -- what a
/// person clears history over ("the last hour", "everything").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Span {
    /// The first moment in the span.
    pub start: Moment,
    /// The first moment after the span.
    pub end: Moment,
}

impl Span {
    /// Every moment there is.
    pub const ALL: Self = Self {
        start: Moment::EARLIEST,
        end: Moment::LATEST,
    };

    /// Whether `moment` lies in the span. [`Span::ALL`] holds every moment,
    /// the latest too.
    #[must_use]
    pub fn holds(self, moment: Moment) -> bool {
        moment >= self.start && (moment < self.end || self.end == Moment::LATEST)
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use super::{Moment, Span};

    #[test]
    fn a_moment_counts_microseconds_and_seconds_from_the_epoch() {
        let moment = Moment::from_seconds(1_700_000_000).unwrap();
        assert_eq!(moment.microseconds(), 1_700_000_000_000_000);
        assert_eq!(moment.seconds(), 1_700_000_000);
        assert_eq!(Moment::from_microseconds(-1).seconds(), -1);
        assert_eq!(Moment::from_seconds(i64::MAX), None);
        assert_eq!(moment.to_string(), "1700000000000000 µs after the epoch");
    }

    #[test]
    fn days_are_added_and_taken_within_the_range() {
        let moment = Moment::from_seconds(0).unwrap();
        assert_eq!(moment.plus_days(1).seconds(), 86_400);
        assert_eq!(moment.minus_days(2).seconds(), -172_800);
        assert_eq!(Moment::LATEST.plus_days(1), Moment::LATEST);
        assert_eq!(Moment::EARLIEST.minus_days(1), Moment::EARLIEST);
        assert_eq!(moment.plus(Duration::from_secs(3)).seconds(), 3);
        assert_eq!(Moment::LATEST.plus(Duration::MAX), Moment::LATEST);
    }

    #[test]
    fn since_is_the_span_after_an_earlier_moment_and_none_before_it() {
        let earlier = Moment::from_seconds(10).unwrap();
        let later = Moment::from_seconds(25).unwrap();
        assert_eq!(later.since(earlier), Duration::from_secs(15));
        assert_eq!(earlier.since(later), Duration::ZERO);
    }

    #[test]
    fn a_system_time_on_either_side_of_the_epoch_is_its_moment() {
        assert_eq!(
            Moment::of(UNIX_EPOCH + Duration::from_micros(7)).microseconds(),
            7
        );
        assert_eq!(
            Moment::of(UNIX_EPOCH - Duration::from_micros(7)).microseconds(),
            -7
        );
        assert!(Moment::now() > Moment::from_seconds(1_700_000_000).unwrap());
    }

    #[test]
    fn a_span_holds_its_start_and_not_its_end_but_all_holds_everything() {
        let span = Span {
            start: Moment::from_microseconds(10),
            end: Moment::from_microseconds(20),
        };
        assert!(span.holds(Moment::from_microseconds(10)));
        assert!(span.holds(Moment::from_microseconds(19)));
        assert!(!span.holds(Moment::from_microseconds(20)));
        assert!(!span.holds(Moment::from_microseconds(9)));
        assert!(Span::ALL.holds(Moment::LATEST));
        assert!(Span::ALL.holds(Moment::EARLIEST));
    }
}
