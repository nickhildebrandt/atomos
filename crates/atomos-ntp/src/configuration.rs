// SPDX-License-Identifier: Apache-2.0
//
// Follows statime-ntp 2.0.0's src/config.rs (ntp-proto 1.9.0's, before its
// upstream, ntpd-rs, was renamed Statime), by the ntpd-rs and Statime
// contributors (Trifecta Tech Foundation, Tweede Golf), under Apache-2.0 OR
// MIT (ATTRIBUTION.md).

//! What the caller tells the library: who each source is -- its own
//! identity, and the operator whose server it is, by which agreement is
//! counted (decision 0207) -- how often it is asked, and how many
//! operators must agree before the clock is set. The file the caller reads
//! them from is its own.

use crate::time::{PollInterval, PollIntervalLimits};

/// A source, as the caller names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SourceId(pub u32);

/// An operator of time servers, as the caller tells them apart: servers of
/// one operator share their fate -- one clock room, one mistake, one
/// attacker in their network -- so they agree as one (the owner's quorum
/// rule of 2026-12-20, decision 0207).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Operator(pub u32);

/// Whose clock a source reads, which the selection counts it as.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Origin {
    /// A server of `0`, asked over NTS.
    Server(Operator),
    /// The server of source `0`, whose operator is not known -- an
    /// address, or a name of no registrable domain -- asked over NTS: one
    /// voice with every other such where known operators are written, and
    /// never one of their quorum, as one operator could stand behind every
    /// address; a voice of its own where none is, so that one of several
    /// is outvoted.
    Unattributed(SourceId),
    /// The hypervisor's clock, on a virtual machine: an operator of its
    /// own, and enough alone where no majority of servers outvotes it.
    Hypervisor,
}

/// How a source is asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceConfiguration {
    /// The shortest and the longest poll interval.
    pub poll_interval_limits: PollIntervalLimits,
    /// The poll interval it starts at.
    pub initial_poll_interval: PollInterval,
    /// Whether its first requests are a burst
    /// ([`crate::source::BURST_INTERVAL`]):
    /// the samples its filter averages before its Kalman filter starts
    /// asked for 2 s apart rather than at the shortest poll interval, as ntpd's and
    /// chrony's `iburst` ask, so that a machine knows the time seconds
    /// after its first answers rather than minutes. The caller grants it,
    /// knowing what this library does not: whether the clock is set
    /// already, whether this server had its burst, and whether its
    /// operator allows one.
    pub initial_burst: bool,
}

impl Default for SourceConfiguration {
    /// Upstream's: 16 s to 1024 s, starting at 16 s, with no burst.
    fn default() -> Self {
        let poll_interval_limits = PollIntervalLimits::default();
        Self {
            poll_interval_limits,
            initial_poll_interval: poll_interval_limits.min,
            initial_burst: false,
        }
    }
}

/// When the clock may be set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Synchronisation {
    /// How many known operators must agree before the clock is set: two
    /// where the project writes several, one where it writes one (decision
    /// 0207), and nought where it writes servers of no known operator
    /// alone. The hypervisor's clock is enough alone, where nothing
    /// outvotes it.
    pub agreeing_operators: usize,
    /// How many servers of no known operator must agree besides: where the
    /// project writes no known operator, two wherever it writes several of
    /// none known and one where it writes one -- so that the first to
    /// answer never sets the clock alone; else nought, the known operators
    /// the quorum.
    pub agreeing_unattributed: usize,
}

impl Default for Synchronisation {
    /// Two operators, the owner's rule wherever several are written.
    fn default() -> Self {
        Self {
            agreeing_operators: 2,
            agreeing_unattributed: 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{SourceConfiguration, Synchronisation};
    use crate::time::PollInterval;

    /// Equivalence partitioning, oracle upstream's defaults: two operators,
    /// 16 s to 1024 s from 16 s, and no burst unless the caller grants one.
    /// Verifies: M5.190
    #[test]
    fn the_defaults_ask_two_operators_from_sixteen_seconds_on() {
        assert_eq!(
            Synchronisation::default(),
            Synchronisation {
                agreeing_operators: 2,
                agreeing_unattributed: 0,
            }
        );
        let source = SourceConfiguration::default();
        assert_eq!(source.initial_poll_interval, PollInterval::from_exponent(4));
        assert_eq!(
            source.poll_interval_limits.max,
            PollInterval::from_exponent(10)
        );
        assert!(!source.initial_burst);
    }
}
