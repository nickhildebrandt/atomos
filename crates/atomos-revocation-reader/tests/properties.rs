// SPDX-License-Identifier: Apache-2.0

//! Filters built for drawn sets of revoked keys, read by the crate's
//! reader and asked: every key answers as it was built, a key a delta lists
//! answers revoked through the whole list, and the coverage's bounds are
//! exact.

mod common;

use atomos_clubcard::Status;
use atomos_cryptography::tls::revocation::Moment;
use atomos_revocation_reader::crlite::Filter;
use atomos_revocation_reader::list::{self, Contents, List};
use proptest::prelude::*;

use common::{Draws, Item, Set, build, items};

/// The log every certificate of these tests was logged in.
const LOG: [u8; 32] = [0x4c; 32];

/// The coverage of every filter here: [`LOG`] from 1,000 to 2,000.
fn coverage() -> Vec<([u8; 32], u64, u64)> {
    vec![(LOG, 1_000, 2_000), ([0x4d; 32], 0, u64::MAX)]
}

/// An issuer's set drawn: `revoked` keys revoked of `revoked + good`.
fn set(
    issuer: u8,
    revoked: usize,
    good: usize,
    rank: u64,
    inverted: bool,
    draws: &mut Draws,
) -> Set {
    let issuer = [issuer; 32];
    Set {
        issuer,
        revoked: items(issuer, revoked, draws),
        good: items(issuer, good, draws),
        rank,
        inverted,
    }
}

/// The status of `item` logged at 1,500 in `filter`.
fn answer(filter: &Filter<'_>, item: &Item) -> Status {
    filter.status(&item.leaf(&[(LOG, 1_500)])).unwrap()
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-REVOCATION-8, REQ-REVOCATION-9. Technique: property.
    /// Oracle: specification (clubcard-crlite 0.6.2's `test_crlite_clubcard`,
    /// ported: a filter built for a set answers each key of its universe as
    /// built, and a key of no block not enrolled).
    /// Every key a filter was built with answers as it was built: revoked
    /// keys revoked, good ones good, of every rank and either inversion.
    #[test]
    fn every_key_a_filter_was_built_with_answers_as_it_was_built(
        seed in any::<u64>(),
        shapes in proptest::collection::vec((0_usize..30, 0_usize..120, 0_u64..4, any::<bool>()), 1..4),
    ) {
        let mut draws = Draws::new(seed);
        let sets: Vec<Set> = shapes
            .iter()
            .enumerate()
            .map(|(index, (revoked, good, rank, inverted))| {
                set(u8::try_from(index).unwrap() * 16 + 1, *revoked, *good, *rank, *inverted, &mut draws)
            })
            .collect();
        let bytes = build(coverage(), &sets, &mut draws).encoding_3();
        let filter = Filter::read(&bytes).unwrap();
        for set in &sets {
            for item in &set.revoked {
                prop_assert_eq!(answer(&filter, item), Status::Revoked);
            }
            for item in &set.good {
                prop_assert_eq!(answer(&filter, item), Status::Good);
            }
        }
        let stranger = &items([0xff; 32], 1, &mut draws)[0];
        prop_assert_eq!(answer(&filter, stranger), Status::NotEnrolled);
    }

    /// Verifies: REQ-REVOCATION-9. Technique: property. Oracle:
    /// specification (clubcard-crlite 0.6.2's `test_inverted_issuer`,
    /// ported: an issuer whose good keys are fewer than its revoked ones is
    /// encoded by its complement).
    /// An inverted block answers as its set was built: its revoked keys
    /// revoked and its good keys good.
    #[test]
    fn an_inverted_block_answers_as_its_set_was_built(
        seed in any::<u64>(),
        revoked in 1_usize..80,
        good in 0_usize..10,
        rank in 0_u64..3,
    ) {
        let mut draws = Draws::new(seed);
        let sets = [set(7, revoked, good, rank, true, &mut draws)];
        let bytes = build(coverage(), &sets, &mut draws).encoding_3();
        let filter = Filter::read(&bytes).unwrap();
        for item in &sets[0].revoked {
            prop_assert_eq!(answer(&filter, item), Status::Revoked);
        }
        for item in &sets[0].good {
            prop_assert_eq!(answer(&filter, item), Status::Good);
        }
    }

    /// Verifies: REQ-REVOCATION-8, REQ-REVOCATION-11. Technique: property.
    /// Oracle: specification (decision 0415: a key any filter of the list
    /// revokes is revoked; Firefox's certificate storage asks the full
    /// filter and every delta).
    /// Every serial a delta lists revoked answers revoked through the whole
    /// list, the list written and read back first; every key no filter
    /// revokes answers good.
    #[test]
    fn every_serial_a_delta_lists_revoked_answers_revoked(
        seed in any::<u64>(),
        deltas in 1_usize..4,
        universe in 20_usize..80,
    ) {
        let mut draws = Draws::new(seed);
        let issuer = [9; 32];
        let keys = items(issuer, universe, &mut draws);
        // Each filter revokes its own slice of the universe; the rest stays
        // good throughout.
        let slices: Vec<Vec<Item>> = (0..=deltas)
            .map(|filter| keys.iter().skip(filter * 5).take(5).cloned().collect())
            .collect();
        let models: Vec<Vec<u8>> = slices
            .iter()
            .map(|revoked| {
                let good = keys.iter().filter(|key| !revoked.contains(key)).cloned().collect();
                let set = Set { issuer, revoked: revoked.clone(), good, rank: 1, inverted: false };
                build(coverage(), &[set], &mut draws).encoding_3()
            })
            .collect();
        let written = list::write(&Contents {
            crlite_moment: Moment(5),
            onecrl_moment: Moment(6),
            issuer_serial: Vec::new(),
            subject_and_key: Vec::new(),
            filters: models.iter().map(Vec::as_slice).collect(),
        })
        .unwrap();
        let list = List::read(written).unwrap();
        let revoked: Vec<&Item> = slices.iter().flatten().collect();
        for key in &keys {
            let expected = if revoked.contains(&key) { Status::Revoked } else { Status::Good };
            prop_assert_eq!(list.crlite(&key.leaf(&[(LOG, 1_500)])).unwrap(), Some(expected));
        }
    }

    /// Verifies: REQ-REVOCATION-10. Technique: property, boundary. Oracle:
    /// specification (a log's interval covers both its ends).
    /// The coverage's bounds are exact: a certificate logged at a log's
    /// first or last moment is covered, one a millisecond outside is not,
    /// and one of a log the filter has not read is not.
    #[test]
    fn the_coverage_bounds_are_exact(
        seed in any::<u64>(),
        low in 1_u64..u64::MAX / 2,
        span in 0_u64..1_000_000,
    ) {
        let mut draws = Draws::new(seed);
        let high = low + span;
        let sets = [set(3, 4, 4, 1, false, &mut draws)];
        let bytes = build(vec![(LOG, low, high)], &sets, &mut draws).encoding_3();
        let filter = Filter::read(&bytes).unwrap();
        let item = &sets[0].revoked[0];
        for (timestamp, status) in [
            (low - 1, Status::NotCovered),
            (low, Status::Revoked),
            (high, Status::Revoked),
            (high + 1, Status::NotCovered),
        ] {
            prop_assert_eq!(filter.status(&item.leaf(&[(LOG, timestamp)])).unwrap(), status, "{}", timestamp);
        }
        prop_assert_eq!(filter.status(&item.leaf(&[([1; 32], low)])).unwrap(), Status::NotCovered);
        prop_assert_eq!(filter.status(&item.leaf(&[([1; 32], low), (LOG, high)])).unwrap(), Status::Revoked);
    }
}
