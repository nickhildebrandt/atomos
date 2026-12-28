// SPDX-License-Identifier: Apache-2.0

//! Which of a replicated volume's snapshots are kept: the thinning grid.
//!
//! A volume is snapshotted at every replication interval, as each send
//! needs a snapshot of its own; the history kept is thinner
//! (replication-review §3.11, catch 1: "every 15 minutes" is the grid's,
//! not a second cadence). [`grid`] keeps every snapshot of the last hour,
//! one of each quarter of an hour of the last day, and one of each day of
//! the window a machine keeps its own snapshots for -- a fact of the
//! backup's, `atomos_backup_moment::keeping::LOCAL_KEEP_DAYS`, which the
//! caller passes and this crate never states a second time
//! ([`backup`](../../../docs/modules/backup.md)); the continuity table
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
//! forward and snapshotted by thins the history as weeks passed would --
//! unless the snapshot's date is held to the boot clock first
//! ([`kept_in_chain`]): a holder records beside each snapshot the boot it
//! was taken in and the boot clock's reading at its taking, which nothing
//! sets ([`crate::clock`]), and the grid judges a snapshot by its date only
//! where the boot clock vouches for it ([`vouched`]) -- no later than an
//! earlier snapshot of the same boot and the time its boot clock read
//! since allow, and no earlier than the chain's newest vouched date. A
//! snapshot whose date the boot clock does not vouch for is held: kept, as
//! a snapshot dated after now is, and never the date ages are counted
//! from, until a vouched snapshot of a later boot follows it -- so a clock
//! that jumped forward thins nothing, and one behind the chain, not yet set
//! at a boot, destroys neither its own boot's snapshots nor the earlier
//! boots'. The records travel with the chain, so the holder and its copies
//! judge it alike and keep alike.
//!
//! What a pull or a send holds, and the newest snapshot common with each
//! copy, the caller keeps besides; bookmarks outlive them all.

use std::collections::BTreeMap;
use std::time::Duration;

use crate::clock::Moment;
use crate::timing::Drift;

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
/// as the backup states it (`atomos_backup_moment::keeping::LOCAL_KEEP_DAYS`).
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

/// A snapshot's taking, as its holder records it beside the snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Taking {
    /// Its date by the wall clock, in seconds since 1970, UTC, as the
    /// snapshot's name says it.
    pub at: i64,
    /// The boot it was taken in: the kernel's boot ID, one per boot.
    pub boot: u128,
    /// The boot clock's reading at its taking.
    pub since_boot: Moment,
}

/// Which snapshots of `chain`, in the order they were taken, its holders'
/// clocks drifting at most `drift`, are dated as the boot clock vouches --
/// the dates the grid may judge them by. A snapshot is vouched for where
/// both hold: its date lies within what an earlier vouched snapshot of the
/// same boot vouches for -- that one's date, the time the boot clock read
/// since at the fastest the clock may run, and a second for the dates'
/// whole seconds -- taken from the earlier snapshot that bounds it least,
/// or no earlier snapshot of its boot is vouched for; and its date is no
/// earlier than the newest date the chain vouched for before it. A boot
/// clock read lower than before within one boot cannot be, and such a
/// record begins the boot anew. What is not vouched for is held: the date
/// of a clock that jumped forward within the boot, or of one behind the
/// chain -- set back, or not yet set at the boot.
#[must_use]
pub fn vouched(chain: &[Taking], drift: Drift) -> Vec<bool> {
    // The vouched snapshot of the boot that bounds the dates after it
    // least: its taking, and its date less the boot clock's reading at its
    // fastest, in nanoseconds, by which such snapshots compare.
    let mut anchor: Option<(Taking, i128)> = None;
    let mut newest: Option<i64> = None;
    let mut vouched = Vec::with_capacity(chain.len());
    for taking in chain {
        if anchor.is_some_and(|(earlier, _)| {
            earlier.boot != taking.boot || taking.since_boot < earlier.since_boot
        }) {
            anchor = None;
        }
        let within = anchor.is_none_or(|(earlier, _)| {
            let passed = drift.hastened(taking.since_boot.since(earlier.since_boot));
            let whole = seconds(passed).saturating_add(i64::from(passed.subsec_nanos() > 0));
            taking.at <= earlier.at.saturating_add(whole).saturating_add(1)
        });
        let ordered = newest.is_none_or(|newest| taking.at >= newest);
        let this = within && ordered;
        if this {
            newest = Some(taking.at);
            let key = (i128::from(taking.at) * 1_000_000_000).saturating_sub(
                i128::try_from(drift.hastened(taking.since_boot.uptime()).as_nanos())
                    .unwrap_or(i128::MAX),
            );
            if anchor.is_none_or(|(_, least)| key < least) {
                anchor = Some((*taking, key));
            }
        }
        vouched.push(this);
    }
    vouched
}

/// Which snapshots of `chain` the grid keeps at `now` (decision 0127 rule
/// 10): the vouched ([`vouched`]) thinned by [`kept`] among themselves, by
/// their dates, ages counted from the newest vouched date or `now`,
/// whichever is earlier; and every snapshot held kept, as the grid keeps a
/// snapshot dated after now, until a vouched snapshot of a later boot
/// follows it in the chain -- the true date the grid then judges it
/// against, by its own. So no clock that jumped, was set back or was not
/// yet set at a boot destroys a snapshot: what such a clock dated is kept
/// until a boot whose clock the chain can trust has followed it.
#[must_use]
pub fn kept_in_chain(chain: &[Taking], drift: Drift, now: i64, grid: &[Tier]) -> Vec<bool> {
    let vouched = vouched(chain, drift);
    // Whether a vouched snapshot of a later boot follows each: from the
    // end, the boot of a vouched snapshot after it, and whether two boots
    // were.
    let mut released = vec![false; chain.len()];
    let (mut later, mut boots) = (None::<u128>, false);
    for (index, taking) in chain.iter().enumerate().rev() {
        released[index] = boots || later.is_some_and(|boot| boot != taking.boot);
        if vouched[index] {
            boots |= later.is_some_and(|boot| boot != taking.boot);
            later = Some(taking.boot);
        }
    }
    let judged: Vec<usize> = (0..chain.len())
        .filter(|&index| vouched[index] || released[index])
        .collect();
    let reference = chain
        .iter()
        .zip(&vouched)
        .filter(|(_, vouched)| **vouched)
        .map(|(taking, _)| taking.at)
        .max()
        .map_or(now, |newest| newest.min(now));
    let dates: Vec<i64> = judged.iter().map(|&index| chain[index].at).collect();
    let mut keep = vec![true; chain.len()];
    for (&index, kept) in judged.iter().zip(kept(&dates, reference, grid)) {
        keep[index] = kept;
    }
    keep
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::time::Duration;

    use proptest::prelude::{prop_assert, prop_assert_eq, proptest};
    use proptest::sample::Index;

    use super::{Taking, Tier, grid, kept, kept_in_chain, vouched};
    use crate::clock::Moment;
    use crate::timing::Drift;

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

        /// A forward jump of the wall clock within one boot holds every
        /// snapshot from the jump on, and the snapshots before it are judged
        /// exactly as the chain without the jump judges them. Technique:
        /// metamorphic (the follow-up input is the source input with a
        /// forward offset from one snapshot on); oracle: decision 0127 rule
        /// 10 (a jump forward thins nothing).
        #[test]
        fn a_forward_jump_within_a_boot_is_held_and_thins_nothing(
            gaps in proptest::collection::vec(1u64..3_600, 1..40),
            jump_at in proptest::prelude::any::<Index>(),
            jump in HOUR..(365 * DAY),
        ) {
            let mut chain = Vec::new();
            let (mut at, mut boot) = (MIDNIGHT, Duration::from_secs(1_000));
            chain.push(taking(at, 1, boot));
            for gap in &gaps {
                at += i64::try_from(*gap).expect("small");
                boot += Duration::from_secs(*gap);
                chain.push(taking(at, 1, boot));
            }
            let from = jump_at.index(chain.len());
            let jumped: Vec<Taking> = chain
                .iter()
                .enumerate()
                .map(|(index, one)| Taking { at: if index >= from { one.at + jump } else { one.at }, ..*one })
                .collect();
            prop_assert!(vouched(&chain, Drift::STANDARD).iter().all(|vouched| *vouched));
            let now = at + jump;
            let kept_jumped = kept_in_chain(&jumped, Drift::STANDARD, now, &GRID);
            if from == 0 {
                // The whole chain moved: no jump within the boot shows.
                let dates: Vec<i64> = jumped.iter().map(|one| one.at).collect();
                prop_assert_eq!(kept_jumped, kept(&dates, now, &GRID));
            } else {
                let expected: Vec<bool> = (0..chain.len()).map(|index| index < from).collect();
                prop_assert_eq!(vouched(&jumped, Drift::STANDARD), expected);
                let before: Vec<i64> = chain[..from].iter().map(|one| one.at).collect();
                prop_assert_eq!(&kept_jumped[..from], &kept(&before, chain[from - 1].at, &GRID)[..]);
                prop_assert!(kept_jumped[from..].iter().all(|kept| *kept));
            }
        }

        /// The vouched dates of a chain never fall, within a boot each lies
        /// no further from the vouched snapshot before it than the boot
        /// clock read between them at the fastest it runs and a second, and
        /// a held snapshot is kept until a vouched snapshot of a later boot
        /// follows it. Technique: property; oracle: rule 10 and the drift's
        /// bound (decision 0127 rule 3, `Drift`).
        #[test]
        fn a_vouched_date_follows_the_boot_clock_and_a_held_one_is_kept(
            takings in proptest::collection::vec((-DAY..DAY, 0u8..2, 0u64..7_200), 1..40),
        ) {
            let mut since = Duration::ZERO;
            let chain: Vec<Taking> = takings
                .iter()
                .map(|&(offset, boot, gap)| {
                    since += Duration::from_secs(gap);
                    taking(MIDNIGHT + offset, u128::from(boot), since)
                })
                .collect();
            let vouched = vouched(&chain, Drift::STANDARD);
            let kept = kept_in_chain(&chain, Drift::STANDARD, MIDNIGHT + DAY, &GRID);
            let mut newest = None;
            for (index, one) in chain.iter().enumerate() {
                if vouched[index] {
                    prop_assert!(newest.is_none_or(|newest| one.at >= newest));
                    newest = Some(one.at);
                    if index > 0 && vouched[index - 1] && chain[index - 1].boot == one.boot {
                        let passed = one.since_boot.since(chain[index - 1].since_boot);
                        let bound = i64::try_from(Drift::STANDARD.hastened(passed).as_secs()).expect("small") + 2;
                        prop_assert!(one.at - chain[index - 1].at <= bound);
                    }
                } else {
                    let later = chain[index + 1..]
                        .iter()
                        .zip(&vouched[index + 1..])
                        .any(|(after, vouched)| *vouched && after.boot != one.boot);
                    prop_assert!(kept[index] || later, "{}", index);
                }
            }
        }
    }

    /// A snapshot taken at `at` by the wall clock, in boot `boot`, the boot
    /// clock reading `since_boot`.
    fn taking(at: i64, boot: u128, since_boot: Duration) -> Taking {
        Taking {
            at,
            boot,
            since_boot: Moment::since_boot(since_boot),
        }
    }

    #[test]
    fn a_date_past_its_boot_clock_or_behind_the_chain_is_held() {
        // Technique: state transition (in step, a jump, after the jump, a
        // new boot, a clock set back, in step again); oracle: decision 0127
        // rule 10 and the module's rule (an earlier vouched snapshot's
        // date, the boot clock's time at its fastest rounded up, and a
        // second; no earlier than the newest vouched date).
        let five = Duration::from_secs(300);
        let chain = [
            taking(MIDNIGHT, 7, five),
            // In step: five minutes on both clocks.
            taking(MIDNIGHT + 300, 7, five * 2),
            // The wall clock jumped a week: five minutes by the boot clock
            // since the second vouch for 300.3 s at the standard drift, 301
            // rounded up, and a second.
            taking(MIDNIGHT + 600 + 7 * DAY, 7, five * 3),
            // After the jump, in step with the jumped clock: still past what
            // the second vouches for.
            taking(MIDNIGHT + 900 + 7 * DAY, 7, five * 4),
            // At the bound exactly: ten minutes since the second, 600.6 s at
            // the standard drift, 601, and a second.
            taking(MIDNIGHT + 902, 7, five * 4),
            // One second past it.
            taking(MIDNIGHT + 903, 7, five * 4),
            // A new boot: no boot clock reaches back across it.
            taking(MIDNIGHT + 1_200 + 7 * DAY, 8, five),
            // A clock set back, behind the chain's newest vouched date.
            taking(MIDNIGHT + 1_500, 8, five * 2),
        ];
        assert_eq!(
            vouched(&chain, Drift::STANDARD),
            [true, true, false, false, true, false, true, false]
        );
        assert_eq!(vouched(&[], Drift::STANDARD), Vec::<bool>::new());
    }

    #[test]
    fn a_boot_clock_that_reads_less_than_before_begins_the_boot_anew() {
        // A boot clock does not run back within a boot; a record that says
        // it did is judged as a new boot's first. Technique: boundary;
        // oracle: the module's rule.
        let chain = [
            taking(MIDNIGHT, 7, Duration::from_secs(600)),
            taking(MIDNIGHT + 7 * DAY, 7, Duration::from_secs(300)),
        ];
        assert_eq!(vouched(&chain, Drift::STANDARD), [true, true]);
        // The same reading twice: no time passed, a second for the whole
        // seconds of the dates, and not one more.
        let again = |later: i64| {
            vouched(
                &[
                    taking(MIDNIGHT, 7, Duration::from_secs(600)),
                    taking(MIDNIGHT + later, 7, Duration::from_secs(600)),
                ],
                Drift::STANDARD,
            )
        };
        assert_eq!(again(1), [true, true]);
        assert_eq!(again(2), [true, false]);
    }

    #[test]
    fn a_jumped_chain_judged_by_its_boot_clock_keeps_what_real_time_keeps() {
        // The grid over the vouched dates thins as the time that truly
        // passed says: a week's jump within a boot keeps every snapshot of
        // the last hour, as it was. Technique: metamorphic against the
        // chain without the jump; oracle: decision 0127 rule 10.
        let chain: Vec<Taking> = (0..12)
            .map(|step| {
                taking(
                    MIDNIGHT + step * 300,
                    3,
                    Duration::from_secs(u64::try_from(step).expect("small") * 300),
                )
            })
            .collect();
        let jumped: Vec<Taking> = chain
            .iter()
            .enumerate()
            .map(|(index, one)| Taking {
                at: if index >= 6 { one.at + 7 * DAY } else { one.at },
                ..*one
            })
            .collect();
        let now = MIDNIGHT + 11 * 300 + 7 * DAY;
        assert!(
            kept_in_chain(&jumped, Drift::STANDARD, now, &GRID)
                .iter()
                .all(|kept| *kept)
        );
        // Thinned by its own dates, the jump destroys the hour before it.
        assert!(
            !kept(
                &jumped.iter().map(|one| one.at).collect::<Vec<_>>(),
                now,
                &GRID
            )
            .iter()
            .all(|kept| *kept)
        );
    }

    #[test]
    fn a_boot_whose_clock_was_not_yet_set_loses_nothing_to_its_dates() {
        // The review's case whole (copypath1, finding 1): a machine's last
        // boot snapshotted every five minutes for an hour; off for three
        // days, it boots with its clock at 2000-01-01, snapshots, the clock
        // is set right, and it snapshots on every five minutes for two
        // days. Technique: scenario; oracle: decision 0127 rule 10 as the
        // coordinator ruled it, 2026-12-25 -- every snapshot of that boot
        // is kept until the grid has true dates to judge it by, and the
        // earlier boot is thinned by its true age alone.
        const Y2K: i64 = 946_684_800;
        let five = Duration::from_secs(300);
        let mut chain: Vec<Taking> = (0..12)
            .map(|step| taking(MIDNIGHT + i64::from(step) * 300, 1, five * (step + 1)))
            .collect();
        let earlier = chain.len();
        let booted = MIDNIGHT + 3 * DAY;
        chain.push(taking(Y2K, 2, five));
        for step in 2..=576 {
            chain.push(taking(booted + i64::from(step) * 300, 2, five * step));
        }
        let now = booted + 576 * 300;
        let kept = kept_in_chain(&chain, Drift::STANDARD, now, &GRID);
        // The snapshot dated 2000 is held, and kept.
        assert_eq!(
            vouched(&chain, Drift::STANDARD)[earlier..=earlier + 1],
            [false, true]
        );
        assert!(kept[earlier]);
        // Every other snapshot is judged by its true date, as the chain
        // without the snapshot dated 2000 is.
        let without: Vec<i64> = chain
            .iter()
            .enumerate()
            .filter(|(index, _)| *index != earlier)
            .map(|(_, one)| one.at)
            .collect();
        let judged: Vec<bool> = kept
            .iter()
            .enumerate()
            .filter(|(index, _)| *index != earlier)
            .map(|(_, kept)| *kept)
            .collect();
        assert_eq!(judged, kept_by_dates(&without, now));
        // The last hour of the boot is kept whole.
        assert!(kept[chain.len() - 12..].iter().all(|kept| *kept));
        // The next boot's first snapshot, its clock right, is the true date
        // the held one is judged against: dated 2000, it is then thinned.
        chain.push(taking(now + DAY, 3, five));
        let kept = kept_in_chain(&chain, Drift::STANDARD, now + DAY, &GRID);
        assert!(!kept[earlier]);
    }

    /// What [`kept`] keeps of `dates` at `now` by the module's grid.
    fn kept_by_dates(dates: &[i64], now: i64) -> Vec<bool> {
        kept(dates, now, &GRID)
    }

    #[test]
    fn snapshots_that_share_a_date_do_not_thin_each_other_away() {
        // The coordinator's condition (2026-12-25): snapshots dated alike
        // are each the oldest of their bucket, and each is kept. Technique:
        // boundary (equal dates); oracle: the module's rule.
        let now = MIDNIGHT + 3 * DAY;
        let alike = MIDNIGHT + DAY + 7;
        assert_eq!(
            kept(&[alike, alike, alike + 1, now], now, &GRID),
            [true, true, false, true]
        );
    }
}
