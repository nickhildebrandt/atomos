// SPDX-License-Identifier: Apache-2.0

//! How often a replicated volume is copied, and what a loss may cost.
//!
//! The interval is a **central default with a per-service override**, and
//! each service's worst loss is shown -- the owner's decision (F10,
//! 2026-12-20). Each scope has a default of its own ([`Scope::standard`]):
//! five minutes to a machine of the volume's own site, fifteen to one at
//! another site, the numbers open (Q-526). A service overrides each scope
//! apart, by a recovery point (decision 0084) its interval is derived
//! from, the measured time a send takes subtracted, in whole minutes, so
//! that a copy is never older than the point the business can lose
//! ([`interval`]). One scope's override never moves the other's interval:
//! a looser target across sites never stretches the copy in the site,
//! which keeps its default unless overridden itself.
//!
//! A copy that keeps up is never more than an interval and a transfer
//! behind its holder, so a server lost costs at most [`worst_loss`] --
//! where the copies keep up. A copy that lags, its newer siblings silent,
//! may take the volume over further behind; the lag each copy shows
//! (roadmap M5.38) and its alert say when the loss shown no longer holds.
//! Where the old holder still answers, its quiesced final snapshot holds what
//! it wrote since; a successor pulling it before it promotes (replication-
//! review §2.4.6) is to bring the loss to nothing, and is not built yet.

use std::time::Duration;

/// The shortest interval a copy is made at: a send needs a snapshot, and
/// below a minute the snapshots' own cost outgrows what they protect --
/// fifteen one-minute increments of random 4 KiB writes were 1.8 to 15
/// times one fifteen-minute increment in the review's measurement (§3.7).
pub const FLOOR: Duration = Duration::from_secs(60);

/// Where a copy is, against its volume's holder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Scope {
    /// A machine of the holder's own site, over its LAN.
    Site,
    /// A machine of another site, the standby's, over the WAN.
    OtherSite,
}

impl Scope {
    /// atomos's standard interval for a copy here.
    #[must_use]
    pub const fn standard(self) -> Duration {
        match self {
            Scope::Site => Duration::from_mins(5),
            Scope::OtherSite => Duration::from_mins(15),
        }
    }
}

/// A recovery point no interval can meet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "a recovery point of {recovery_point:?} cannot be met: a copy is at best {achievable:?} behind"
)]
pub struct NotMet {
    /// The recovery point asked.
    pub recovery_point: Duration,
    /// The least a copy can be behind: [`FLOOR`] and the transfer.
    pub achievable: Duration,
}

/// The interval a copy in `scope` is made at, for a service that states
/// `recovery_point` for that scope -- none where it states none, and the
/// scope's default holds -- when a send takes `transfer`.
///
/// # Errors
///
/// [`NotMet`] where the recovery point is shorter than [`FLOOR`] and the
/// transfer together.
pub fn interval(
    scope: Scope,
    recovery_point: Option<Duration>,
    transfer: Duration,
) -> Result<Duration, NotMet> {
    let Some(recovery_point) = recovery_point else {
        return Ok(scope.standard());
    };
    let left = recovery_point.saturating_sub(transfer);
    let minutes = Duration::from_secs(left.as_secs() / 60 * 60);
    if minutes < FLOOR {
        return Err(NotMet {
            recovery_point,
            achievable: FLOOR.saturating_add(transfer),
        });
    }
    Ok(minutes)
}

/// The most a server's loss costs a volume copied every `interval` with a
/// send that takes `transfer`, where the lost server does not answer and
/// the copy kept up: its changes since the last copy that arrived.
#[must_use]
pub fn worst_loss(interval: Duration, transfer: Duration) -> Duration {
    interval.saturating_add(transfer)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use proptest::prelude::{prop_assert, proptest};

    use super::{FLOOR, NotMet, Scope, interval, worst_loss};

    /// Verifies: REQ-REPLICATION-13. Technique: partition. Oracle: specification.
    #[test]
    fn without_a_recovery_point_the_standard_interval_applies() {
        let transfer = Duration::from_secs(13);
        assert_eq!(
            interval(Scope::Site, None, transfer),
            Ok(Duration::from_secs(300))
        );
        assert_eq!(
            interval(Scope::OtherSite, None, transfer),
            Ok(Duration::from_mins(15))
        );
    }

    /// Verifies: REQ-REPLICATION-13. Technique: boundary. Oracle: specification.
    #[test]
    fn a_recovery_point_leaves_room_for_the_transfer_in_whole_minutes() {
        // 3.3 GB, the review's fifteen minutes of random writes, at 1 Gbit/s.
        let transfer = Duration::from_secs(27);
        let point = Some(Duration::from_secs(300));
        assert_eq!(
            interval(Scope::Site, point, transfer),
            Ok(Duration::from_secs(240))
        );
        let longer = Some(Duration::from_secs(3_600));
        assert_eq!(
            interval(Scope::OtherSite, longer, transfer),
            Ok(Duration::from_mins(59))
        );
    }

    /// Verifies: REQ-REPLICATION-13. Technique: boundary. Oracle: specification.
    #[test]
    fn a_recovery_point_below_the_floor_and_the_transfer_is_not_met() {
        let transfer = Duration::from_secs(30);
        let refused =
            interval(Scope::Site, Some(Duration::from_secs(80)), transfer).expect_err("not met");
        assert_eq!(
            refused,
            NotMet {
                recovery_point: Duration::from_secs(80),
                achievable: Duration::from_secs(90)
            }
        );
        assert_eq!(
            refused.to_string(),
            "a recovery point of 80s cannot be met: a copy is at best 90s behind"
        );
        assert!(interval(Scope::Site, Some(Duration::ZERO), Duration::ZERO).is_err());
    }

    /// Verifies: REQ-REPLICATION-13. Technique: partition. Oracle: specification.
    #[test]
    fn the_worst_loss_is_an_interval_and_a_transfer() {
        assert_eq!(
            worst_loss(Duration::from_secs(300), Duration::from_secs(27)),
            Duration::from_secs(327)
        );
        assert_eq!(
            worst_loss(Duration::MAX, Duration::from_secs(27)),
            Duration::MAX
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-REPLICATION-13. Technique: property. Oracle: invariant.
        #[test]
        fn a_derived_interval_always_meets_its_recovery_point(
            point in 0u64..100_000,
            transfer in 0u64..10_000,
        ) {
            let point = Duration::from_secs(point);
            let transfer = Duration::from_secs(transfer);
            match interval(Scope::Site, Some(point), transfer) {
                Ok(every) => {
                    prop_assert!(every >= FLOOR);
                    prop_assert!(worst_loss(every, transfer) <= point);
                    prop_assert!(every.as_secs() % 60 == 0);
                }
                Err(refused) => prop_assert!(refused.achievable > point),
            }
        }
    }
}
