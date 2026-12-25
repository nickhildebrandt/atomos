// SPDX-License-Identifier: Apache-2.0

//! Which of a replicated volume's snapshots are kept: the thinning grid.
//!
//! A volume is snapshotted at every replication interval, as each send
//! needs a snapshot of its own; the history kept is thinner
//! (replication-review §3.11, catch 1: "every 15 minutes" is the grid's,
//! not a second cadence). [`grid`] keeps every snapshot of the last hour,
//! one of each quarter of an hour of the last day, and one of each day of
//! the window a machine keeps its own snapshots for -- a fact of the
//! backup's, `atomos_config::schema::backup::LOCAL_KEEP_DAYS`, which the
//! caller passes and this crate never states a second time
//! ([`backup`](../../../../docs/modules/backup.md)); the continuity table
//! offers it as "data damaged".
//!
//! The grid's buckets are fixed to the clock, not to the snapshots -- a
//! quarter of an hour from :00, :15, :30, :45 UTC, a day from midnight UTC
//! -- and the snapshot kept for a bucket is its oldest, so that what is
//! kept of the past does not change as new snapshots arrive, and a holder
//! and its copies, thinning the same snapshots by the same grid, keep the
//! same ones: their common snapshots stay common. The newest snapshot is
//! always kept, and so is one taken after the clock's now -- a clock set
//! back is no reason to destroy anything. And ages are counted from the
//! newest snapshot where the clock is later: a machine that took no
//! snapshot for weeks, or whose clock jumped forward before its next
//! snapshot, thins nothing until it takes one. Once it has, that
//! snapshot's time is the clock's, and the grid follows it: a clock set
//! forward and snapshotted by thins the history as weeks passed would.
//! Telling such a jump from real time is the copy programs' (roadmap
//! M10.40), which can hold a snapshot's time to the boot clock's.
//!
//! What a pull or a send holds, and the newest snapshot common with each
//! copy, the caller keeps besides; bookmarks outlive them all.

use std::collections::BTreeMap;
use std::time::Duration;

/// One tier of a grid: of the snapshots taken within `within` before now,
/// the oldest of each bucket of `every` is kept -- every one where `every`
/// is nought.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Tier {
    /// How far back the tier reaches.
    pub within: Duration,
    /// The width of its buckets; nought keeps every snapshot.
    pub every: Duration,
}

/// The grid a replicated volume's holder and copies thin by, its last tier
/// reaching back `local`: the window a machine keeps its own snapshots for,
/// as the backup states it (`atomos_config::schema::backup::LOCAL_KEEP_DAYS`).
#[must_use]
pub const fn grid(local: Duration) -> [Tier; 3] {
    [
        Tier {
            within: Duration::from_hours(1),
            every: Duration::ZERO,
        },
        Tier {
            within: Duration::from_hours(24),
            every: Duration::from_mins(15),
        },
        Tier {
            within: local,
            every: Duration::from_hours(24),
        },
    ]
}

/// Which of the snapshots taken at `taken` -- seconds since 1970, UTC, in
/// any order -- `grid` keeps at `now`: one answer per snapshot, in the
/// order given. Ages are counted from `now` or the newest snapshot,
/// whichever is earlier.
#[must_use]
pub fn kept(taken: &[i64], now: i64, grid: &[Tier]) -> Vec<bool> {
    let newest = taken.iter().copied().max();
    let mut keep: Vec<bool> = taken
        .iter()
        .map(|&at| Some(at) == newest || at > now)
        .collect();
    let reference = newest.map_or(now, |newest| newest.min(now));
    for tier in grid {
        let within = seconds(tier.within);
        let every = seconds(tier.every);
        let young = |at: i64| reference.saturating_sub(at) < within;
        if every == 0 {
            for (kept, &at) in keep.iter_mut().zip(taken) {
                *kept |= young(at);
            }
            continue;
        }
        // The oldest moment of each bucket, over every snapshot.
        let mut oldest: BTreeMap<i64, i64> = BTreeMap::new();
        for &at in taken {
            let slot = oldest.entry(at.div_euclid(every)).or_insert(at);
            *slot = (*slot).min(at);
        }
        for (kept, &at) in keep.iter_mut().zip(taken) {
            *kept |= young(at) && oldest.get(&at.div_euclid(every)) == Some(&at);
        }
    }
    keep
}

/// A span in whole seconds, as many as an `i64` holds.
fn seconds(span: Duration) -> i64 {
    i64::try_from(span.as_secs()).unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::time::Duration;

    use proptest::prelude::{prop_assert, prop_assert_eq, proptest};
    use proptest::sample::Index;

    use super::{Tier, grid, kept};

    /// The window a machine keeps its own snapshots for, as a test passes
    /// it: two weeks, the backup's today.
    const LOCAL: Duration = Duration::from_hours(14 * 24);

    /// The grid of [`LOCAL`].
    const GRID: [Tier; 3] = grid(LOCAL);

    /// Verifies: REQ-REPLICATION-12. Technique: boundary. Oracle: specification.
    #[test]
    fn the_grid_reaches_back_the_window_it_is_given_and_no_further() {
        // One fact once (archreview-r21 F-4): the daily tier ends where the
        // backup's window does, whatever it is. Technique: boundary value;
        // oracle: the window passed.
        // Past the day the quarter-hour tier covers, so that the daily tier
        // alone keeps the one inside: the oldest of the last day the window
        // reaches whole (its midnight, half a day within it), and one an
        // hour past the window's end, the oldest of a day before.
        let now = MIDNIGHT + 12 * HOUR;
        for days in [2, 14, 30] {
            let window = Duration::from_hours(days * 24);
            assert_eq!(grid(window)[2].within, window);
            let days = i64::try_from(days).expect("a few days");
            let inside = now - days * DAY + 12 * HOUR;
            let outside = now - days * DAY - HOUR;
            assert_eq!(
                kept(&[inside, outside, now], now, &grid(window)),
                vec![true, false, true],
                "{days} days"
            );
        }
    }

    /// Midnight UTC of 2026-12-20, in seconds since 1970.
    const MIDNIGHT: i64 = 1_797_724_800;

    /// A minute, an hour and a day, in seconds.
    const MINUTE: i64 = 60;
    const HOUR: i64 = 60 * MINUTE;
    const DAY: i64 = 24 * HOUR;

    /// Verifies: REQ-REPLICATION-12. Technique: boundary. Oracle: specification.
    #[test]
    fn the_last_hour_keeps_every_snapshot() {
        let now = MIDNIGHT + 12 * HOUR;
        let taken: Vec<i64> = (0..12).map(|step| now - step * 5 * MINUTE).collect();
        assert!(kept(&taken, now, &GRID).iter().all(|&kept| kept));
    }

    /// Verifies: REQ-REPLICATION-12. Technique: boundary. Oracle: specification.
    #[test]
    fn the_last_day_keeps_the_oldest_of_each_quarter_hour() {
        let now = MIDNIGHT + 12 * HOUR;
        // Every five minutes from 06:00 to 08:55: three a quarter hour.
        let taken: Vec<i64> = (0..36)
            .map(|step| MIDNIGHT + 6 * HOUR + step * 5 * MINUTE)
            .chain([now])
            .collect();
        let kept = kept(&taken, now, &GRID);
        for (at, kept) in taken.iter().zip(&kept) {
            assert_eq!(
                *kept,
                (at - MIDNIGHT) % (15 * MINUTE) == 0 || *at == now,
                "{at}"
            );
        }
    }

    /// Verifies: REQ-REPLICATION-12. Technique: boundary. Oracle: specification.
    #[test]
    fn the_fortnight_keeps_the_oldest_of_each_day_and_nothing_older() {
        let now = MIDNIGHT + 12 * HOUR;
        let taken: Vec<i64> = (1..=20)
            .flat_map(|days| {
                [
                    MIDNIGHT - days * DAY + 3 * HOUR,
                    MIDNIGHT - days * DAY + 9 * HOUR,
                ]
            })
            .chain([now])
            .collect();
        let kept = kept(&taken, now, &GRID);
        for (at, kept) in taken.iter().zip(&kept) {
            let age = now - at;
            let expected =
                *at == now || (age < 14 * DAY && (at - MIDNIGHT).rem_euclid(DAY) == 3 * HOUR);
            assert_eq!(*kept, expected, "{at}");
        }
    }

    /// Verifies: REQ-REPLICATION-12. Technique: partition. Oracle: specification.
    #[test]
    fn the_newest_and_a_snapshot_from_after_now_are_always_kept() {
        let now = MIDNIGHT;
        assert_eq!(
            kept(&[now - 400 * DAY, now - 300 * DAY], now, &GRID),
            vec![false, true]
        );
        let taken = [now + HOUR, now + 2 * HOUR, now - 300 * DAY];
        assert_eq!(kept(&taken, now, &GRID), vec![true, true, false]);
        assert_eq!(kept(&[now - 400 * DAY], now, &[]), vec![true]);
        assert_eq!(kept(&[], now, &GRID), Vec::<bool>::new());
    }

    /// Verifies: REQ-REPLICATION-12. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_clock_set_forward_thins_nothing_a_new_snapshot_would_not() {
        let newest = MIDNIGHT + 12 * HOUR;
        let taken: Vec<i64> = (0..12).map(|step| newest - step * 5 * MINUTE).collect();
        let in_time = kept(&taken, newest, &GRID);
        assert!(in_time.iter().all(|&kept| kept));
        assert_eq!(kept(&taken, newest + 400 * DAY, &GRID), in_time);
    }

    /// Verifies: REQ-REPLICATION-12. Technique: boundary. Oracle: specification.
    #[test]
    fn a_tier_reaching_further_than_the_clock_counts_keeps_everything_young() {
        let forever = Tier {
            within: Duration::MAX,
            every: Duration::ZERO,
        };
        assert_eq!(
            kept(&[-1_000_000_000, 0, 5], 10, &[forever]),
            vec![true, true, true]
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-REPLICATION-12. Technique: property, metamorphic. Oracle: relation.
        #[test]
        fn what_is_kept_is_the_same_whatever_order_the_snapshots_come_in(
            offsets in proptest::collection::vec(0i64..20 * DAY, 1..60),
            turn in proptest::prelude::any::<Index>(),
        ) {
            let now = MIDNIGHT + 16 * DAY;
            let taken: Vec<i64> = offsets.iter().map(|offset| MIDNIGHT + offset).collect();
            let kept_in_order = kept(&taken, now, &GRID);
            let mut turned: Vec<(i64, bool)> = taken.iter().copied().zip(kept_in_order).collect();
            let by = turn.index(turned.len());
            turned.rotate_left(by);
            turned.reverse();
            let again = kept(&turned.iter().map(|(at, _)| *at).collect::<Vec<_>>(), now, &GRID);
            prop_assert_eq!(again, turned.iter().map(|(_, kept)| *kept).collect::<Vec<_>>());
        }

        /// Verifies: REQ-REPLICATION-12. Technique: property. Oracle: invariant.
        #[test]
        fn the_grid_keeps_the_newest_and_a_bounded_history(
            offsets in proptest::collection::vec(0i64..20 * DAY, 1..300),
        ) {
            let now = MIDNIGHT + 20 * DAY;
            let taken: Vec<i64> = offsets.iter().map(|offset| MIDNIGHT + offset).collect();
            let kept = kept(&taken, now, &GRID);
            let newest = *taken.iter().max().expect("one at least");
            prop_assert!(taken.iter().zip(&kept).all(|(at, kept)| *at != newest || *kept));
            let within_the_hour = taken.iter().filter(|at| newest - **at < HOUR).count();
            let moments: BTreeSet<i64> = taken.iter().zip(&kept).filter(|(_, kept)| **kept).map(|(at, _)| *at).collect();
            prop_assert!(moments.len() <= within_the_hour + 96 + 14 + 1);
        }

        /// Verifies: REQ-REPLICATION-12. Technique: property, metamorphic. Oracle: relation.
        #[test]
        fn what_is_kept_of_the_past_does_not_change_as_snapshots_arrive(
            ages in proptest::collection::vec(2 * HOUR..20 * HOUR, 1..80),
            later in 1i64..HOUR,
        ) {
            // A bucket keeps its oldest, so a newer snapshot changes nothing
            // of what is kept of the past, but which is the newest.
            let now = MIDNIGHT + 10 * DAY;
            let taken: Vec<i64> = ages.iter().map(|age| now - age).chain([now]).collect();
            let newest = *taken.iter().max().expect("one at least");
            let before = kept(&taken, now, &GRID);
            let mut grown = taken.clone();
            grown.push(now + later);
            let after = kept(&grown, now + later, &GRID);
            for ((at, before), after) in taken.iter().zip(&before).zip(&after) {
                if *at != newest {
                    prop_assert_eq!(before, after, "{}", at);
                }
            }
        }
    }
}
