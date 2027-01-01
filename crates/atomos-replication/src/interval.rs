// SPDX-License-Identifier: Apache-2.0

//! How often a replicated volume is copied, and what a loss may cost.
//!
//! The interval is a **central default with a per-service override**, and
//! each service's worst loss is shown -- the owner's decision (F10,
//! 2026-12-20). Each scope has a default of its own ([`Scope::standard`]):
//! five minutes to a machine of the volume's own site, fifteen to one at
//! another site, the numbers the owner settled on 2026-12-20 (Q-526: the
//! traffic measured in replication-review §3.7 and, across sites, Proxmox
//! VE's replication default of fifteen minutes). A service overrides each scope
//! apart, by a recovery point (decision 0084) its interval is derived
//! from, the measured time a send takes subtracted, in whole minutes, so
//! that a copy is never older than the point the business can lose
//! ([`interval`]). One scope's override never moves the other's interval:
//! a looser target across sites never stretches the copy in the site,
//! which keeps its default unless overridden itself.
//!
//! A copy that keeps up is never more than an interval and a transfer
//! behind its home, so a server lost costs at most [`worst_loss`] --
//! where the copies keep up. A lost server's volume is started from a copy
//! only by one administrator's declaration, never by itself
//! (D-20261226-1644, D-20261227-2253): the preview shows each copy's age
//! against the recovery point, which informs the person and is no ground to
//! act; the lag each copy shows (roadmap M5.38) and its alert say when the
//! loss shown no longer holds. A planned move loses nothing: the target
//! pulls the source's final snapshot before it takes the volume
//! ([`crate::moves`]).

use std::time::Duration;

/// The shortest interval a copy is made at: a send needs a snapshot, and
/// below a minute the snapshots' own cost outgrows what they protect --
/// fifteen one-minute increments of random 4 KiB writes were 1.8 to 15
/// times one fifteen-minute increment in the review's measurement (§3.7).
pub const FLOOR: Duration = Duration::from_secs(60);

/// Where a copy is, against its volume's home.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Scope {
    /// A machine of the home's own site, over its LAN.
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

atomos_error::error! {
    /// A recovery point no interval can meet.
    #[error(
        "a recovery point of {} cannot be met: a copy is at best {} behind",
        spoken(*recovery_point),
        spoken(*achievable)
    )]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct NotMet {
        /// The recovery point asked.
        pub recovery_point: Duration,
        /// The least a copy can be behind: [`FLOOR`] and the transfer.
        pub achievable: Duration,
    }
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

/// A span as a person reads it: its hours, minutes and seconds, each
/// named, the seconds with their fraction where they have one -- `1 hour 1
/// second`, `1 minute 30.5 seconds` -- and `no time` for nought.
fn spoken(span: Duration) -> String {
    let whole = span.as_secs();
    let (hours, minutes, seconds) = (whole / 3_600, whole / 60 % 60, whole % 60);
    let mut parts = Vec::new();
    for (count, unit) in [(hours, "hour"), (minutes, "minute")] {
        if count > 0 {
            parts.push(format!(
                "{count} {unit}{}",
                if count == 1 { "" } else { "s" }
            ));
        }
    }
    let nanos = span.subsec_nanos();
    if nanos > 0 {
        let fraction = format!("{nanos:09}");
        let fraction = fraction.trim_end_matches('0');
        parts.push(format!("{seconds}.{fraction} seconds"));
    } else if seconds > 0 {
        parts.push(format!(
            "{seconds} second{}",
            if seconds == 1 { "" } else { "s" }
        ));
    }
    if parts.is_empty() {
        "no time".to_owned()
    } else {
        parts.join(" ")
    }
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

    use super::{FLOOR, NotMet, Scope, interval, spoken, worst_loss};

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
            "a recovery point of 1 minute 20 seconds cannot be met: a copy is at best 1 minute \
             30 seconds behind"
        );
        assert!(interval(Scope::Site, Some(Duration::ZERO), Duration::ZERO).is_err());
    }

    /// Verifies: REQ-REPLICATION-13. Technique: partition. Oracle: specification.
    #[test]
    fn a_span_is_said_in_hours_minutes_and_seconds_as_a_person_reads_it() {
        // Technique: partition (each unit alone, together, singular and
        // plural, a fraction, nought); oracle: the archreview-r42 addendum
        // (a duration in an error text is said as a person reads it).
        for (span, said) in [
            (Duration::ZERO, "no time"),
            (Duration::from_secs(1), "1 second"),
            (Duration::from_secs(59), "59 seconds"),
            (Duration::from_secs(60), "1 minute"),
            (Duration::from_secs(3_601), "1 hour 1 second"),
            (Duration::from_secs(7_322), "2 hours 2 minutes 2 seconds"),
            (Duration::from_millis(90_500), "1 minute 30.5 seconds"),
            (Duration::from_nanos(1), "0.000000001 seconds"),
        ] {
            assert_eq!(spoken(span), said, "{span:?}");
        }
    }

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
