// SPDX-License-Identifier: Apache-2.0

//! Moments on the clock a reconciler is handed: the only time it knows.

use std::fmt;
use std::time::Duration;

use atomos_modulekit::limit::Limit;

/// A moment on the clock the caller hands in, in whole seconds from that
/// clock's start. A reconciler reads no clock of its own: the moment it
/// decides at is [`Context::now`](crate::contract::Context::now), and every
/// moment it compares that with was observed in the world. Its default is
/// the clock's start.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Moment(u64);

impl Moment {
    /// The clock's start.
    pub const START: Self = Self(0);

    /// The moment `seconds` after the clock's start.
    #[must_use]
    pub const fn from_seconds(seconds: u64) -> Self {
        Self(seconds)
    }

    /// The seconds since the clock's start.
    #[must_use]
    pub const fn seconds(self) -> u64 {
        self.0
    }

    /// The moment `limit` after this one: where a wait that began here
    /// ends (decision 0051).
    #[must_use]
    pub fn after(self, limit: Limit) -> Self {
        self.plus(limit.duration())
    }

    /// The moment `duration` after this one, in whole seconds rounded up,
    /// and the clock's last moment where that is past it.
    #[must_use]
    pub fn plus(self, duration: Duration) -> Self {
        let seconds = duration
            .as_secs()
            .saturating_add(u64::from(duration.subsec_nanos() > 0));
        Self(self.0.saturating_add(seconds))
    }

    /// How long after `earlier` this moment is; none where it is not after.
    #[must_use]
    pub fn since(self, earlier: Self) -> Duration {
        Duration::from_secs(self.0.saturating_sub(earlier.0))
    }
}

impl fmt::Display for Moment {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.0)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_modulekit::limit::Limit;

    use super::Moment;

    /// Verifies: REQ-MIGRATIONS-31. Technique: boundary. Oracle: specification.
    #[test]
    fn a_moment_moves_by_whole_seconds_rounded_up_and_never_past_the_clock_s_end() {
        let start = Moment::from_seconds(10);
        assert_eq!(start.after(Limit::seconds(5)), Moment::from_seconds(15));
        // Boundary: a part of a second is a whole one, none is none.
        assert_eq!(
            start.plus(Duration::from_millis(1)),
            Moment::from_seconds(11)
        );
        assert_eq!(start.plus(Duration::ZERO), start);
        // Boundary: the clock's end holds.
        assert_eq!(
            Moment::from_seconds(u64::MAX).plus(Duration::from_secs(1)),
            Moment::from_seconds(u64::MAX)
        );
        // Boundary: the longest duration, a part of a second over the
        // last whole one, saturates too.
        assert_eq!(start.plus(Duration::MAX), Moment::from_seconds(u64::MAX));
        // Boundary: no time since a later moment.
        assert_eq!(start.since(Moment::from_seconds(12)), Duration::ZERO);
        assert_eq!(
            Moment::from_seconds(12).since(start),
            Duration::from_secs(2)
        );
        assert_eq!(Moment::START.seconds(), 0);
        assert_eq!(Moment::default(), Moment::START);
        assert_eq!(start.to_string(), "10");
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-MIGRATIONS-31. Technique: property. Oracle: specification.
        #[test]
        fn a_wait_s_end_is_its_limit_after_its_beginning_and_never_before(
            seconds in 0..u64::MAX / 2,
            limit in 1..3600u64,
        ) {
            let since = Moment::from_seconds(seconds);
            let until = since.after(Limit::seconds(limit));
            proptest::prop_assert_eq!(until.since(since), Duration::from_secs(limit));
            proptest::prop_assert!(until > since);
            proptest::prop_assert_eq!(since.since(until), Duration::ZERO);
        }
    }
}
