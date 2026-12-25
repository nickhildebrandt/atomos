// SPDX-License-Identifier: Apache-2.0

//! The one clock a belief in a Lease rests on: the boot's, `CLOCK_BOOTTIME`.
//!
//! Nothing sets it -- neither NTS, nor root, nor a person at the console --
//! and it counts the time a machine was suspended or its virtual machine
//! paused, so that a holder resumed after a freeze sees at once how long it
//! was gone (replication-review §2.4.2). The wall clock is never read for a
//! belief: in the review's lease laboratory a holder and a successor that
//! judged by it held a volume at once for 1.4 s after a clock stepped an
//! hour (§3.4). What remains is the clock's *rate*, which the timing bounds
//! by its drift ([`crate::timing::Drift`]).
//!
//! The crate reads no clock: the node agent reads `CLOCK_BOOTTIME` and
//! hands each reading in as a [`Moment`].

use std::time::Duration;

/// A reading of the boot's clock: how long the machine has been up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Moment(Duration);

impl Moment {
    /// The moment the boot's clock reads `since_boot`.
    #[must_use]
    pub const fn since_boot(since_boot: Duration) -> Moment {
        Moment(since_boot)
    }

    /// How long the machine had been up at this moment.
    #[must_use]
    pub const fn uptime(self) -> Duration {
        self.0
    }

    /// The moment `span` after this one; the clock's end where it would
    /// count further, which no machine is up for.
    #[must_use]
    pub fn later_by(self, span: Duration) -> Moment {
        Moment(self.0.saturating_add(span))
    }

    /// How long after `earlier` this moment is; nothing where it is not
    /// after it.
    #[must_use]
    pub fn since(self, earlier: Moment) -> Duration {
        self.0.saturating_sub(earlier.0)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::Moment;

    /// Verifies: REQ-REPLICATION-10. Technique: boundary. Oracle: specification.
    #[test]
    fn a_moment_counts_from_the_boot() {
        let moment = Moment::since_boot(Duration::from_secs(90));
        assert_eq!(moment.uptime(), Duration::from_secs(90));
        assert_eq!(Moment::default().uptime(), Duration::ZERO);
    }

    /// Verifies: REQ-REPLICATION-10. Technique: boundary. Oracle: specification.
    #[test]
    fn a_later_moment_is_the_span_after_and_the_span_since() {
        let moment = Moment::since_boot(Duration::from_secs(90));
        let later = moment.later_by(Duration::from_secs(15));
        assert!(later > moment);
        assert_eq!(later.since(moment), Duration::from_secs(15));
        assert_eq!(moment.since(later), Duration::ZERO);
        assert_eq!(
            Moment::since_boot(Duration::MAX)
                .later_by(Duration::from_secs(15))
                .uptime(),
            Duration::MAX
        );
    }
}
