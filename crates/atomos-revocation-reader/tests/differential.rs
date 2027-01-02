// SPDX-License-Identifier: Apache-2.0

//! The reader and the adopted query against Mozilla's own: the same filter,
//! written in Mozilla's encoding 3 for this crate and in clubcard-crlite
//! 0.6.2's encoding 4 for clubcard-crlite itself, unchanged, asked the same
//! keys at the same moments, every answer compared (CONTRIBUTING §7a rule
//! 6, `differential`).

mod common;

use atomos_clubcard::Status;
use atomos_revocation_reader::crlite::{Filter, WINDOW};
use clubcard_crlite::{CRLiteClubcard, CRLiteKey, CRLiteStatus, IssuerSpkiHash, LogId, Timestamp};
use proptest::prelude::*;

use common::{Block, Digest, Draws, Item, Model, Set, build, items};

/// clubcard-crlite's answer of `item` at `moments` in the filter `bytes`
/// of encoding 4, as this crate's status.
fn reference(bytes: &[u8], item: &Item, moments: &[(Digest, u64)]) -> Status {
    let filter = CRLiteClubcard::from_bytes(bytes).unwrap();
    let issuer = IssuerSpkiHash(item.issuer);
    let key = CRLiteKey::with_hash(&issuer, &item.serial, item.hash);
    let moments = moments
        .iter()
        .map(|(log, timestamp)| (LogId(*log), Timestamp(*timestamp)));
    match filter.contains(&key, moments) {
        CRLiteStatus::Good => Status::Good,
        CRLiteStatus::NotCovered => Status::NotCovered,
        CRLiteStatus::NotEnrolled => Status::NotEnrolled,
        CRLiteStatus::Revoked => Status::Revoked,
    }
}

/// A model of drawn words: `blocks` issuers, each of drawn widths, ranks,
/// offsets -- a block reaching up to one window past its columns, as
/// clubcard's builder lays them -- inversion and exceptions,
/// over columns of drawn words. Not built for any set: its answers are whatever the words
/// make them, which both readers must agree on.
fn drawn(draws: &mut Draws, blocks: usize, columns: usize) -> Model {
    let words = 24_u64;
    let bits = words * 64;
    let mut issuers: Vec<Digest> = (0..blocks).map(|_| draws.digest()).collect();
    issuers.sort_unstable();
    issuers.dedup();
    let block = |draws: &mut Draws, issuer: Digest| {
        let width = |draws: &mut Draws| draws.word() % (bits / 2);
        let approximate_width = if draws.word() % 5 == 0 {
            0
        } else {
            width(draws)
        };
        let exact_width = width(draws);
        Block {
            issuer,
            approximate_width,
            exact_width,
            rank: draws.word() % (columns as u64 + 1),
            approximate_offset: draws.word() % (bits + WINDOW - approximate_width + 1),
            exact_offset: draws.word() % (bits + WINDOW - exact_width + 1),
            inverted: draws.word() % 3 == 0,
            exceptions: (0..draws.word() % 3)
                .map(|_| draws.digest()[..=((draws.word() % 4) as usize)].to_vec())
                .collect(),
        }
    };
    Model {
        coverage: vec![([1; 32], 10, 20), ([2; 32], 0, 5)],
        blocks: issuers
            .into_iter()
            .map(|issuer| block(draws, issuer))
            .collect(),
        approximate: (0..columns)
            .map(|_| (0..words).map(|_| draws.word() & draws.word()).collect())
            .collect(),
        exact: (0..words).map(|_| draws.word() & draws.word()).collect(),
    }
}

/// Keys asked of `model`: of each issuer of it and of one it lacks, some
/// with a serial its block lists as an exception.
fn keys_of(model: &Model, draws: &mut Draws) -> Vec<Item> {
    let mut asked: Vec<Item> = Vec::new();
    for block in &model.blocks {
        asked.extend(items(block.issuer, 6, draws));
        for serial in &block.exceptions {
            asked.push(Item {
                issuer: block.issuer,
                hash: draws.digest(),
                serial: serial.clone(),
            });
        }
    }
    asked.extend(items([0xee; 32], 2, draws));
    asked
}

/// The moments every key is asked at: none; covered; outside either
/// interval; of a log not read; covered after one not covered.
const MOMENTS: [&[(Digest, u64)]; 5] = [
    &[],
    &[([1; 32], 15)],
    &[([1; 32], 21), ([2; 32], 6)],
    &[([3; 32], 15)],
    &[([3; 32], 15), ([2; 32], 0)],
];

/// Verifies: REQ-REVOCATION-8, REQ-REVOCATION-9. Technique: partition (a
/// serial the block excepts and one it does not, the block inverted or
/// not). Oracle: reference (clubcard-crlite 0.6.2).
/// A key every equation of its block holds -- columns of noughts -- is a
/// member but for a serial the block lists as an exception: revoked, and
/// the excepted serial good, the other way round where the block is
/// inverted, as clubcard-crlite answers each. The properties above draw
/// such keys too; coverage leaves them out, this case runs there.
#[test]
fn a_serial_a_block_excepts_is_answered_as_clubcard_crlite_answers_it() {
    for inverted in [false, true] {
        let model = Model {
            coverage: vec![([1; 32], 10, 20)],
            blocks: vec![Block {
                issuer: [5; 32],
                approximate_width: 64,
                exact_width: 64,
                rank: 1,
                approximate_offset: 0,
                exact_offset: 0,
                inverted,
                exceptions: vec![vec![1, 2], vec![3]],
            }],
            approximate: vec![vec![0, 0]],
            exact: vec![0, 0],
        };
        let (mine, theirs) = (model.encoding_3(), model.encoding_4());
        let filter = Filter::read(&mine).unwrap();
        let (excepted, member) = if inverted {
            (Status::Revoked, Status::Good)
        } else {
            (Status::Good, Status::Revoked)
        };
        for (serial, expected) in [
            (vec![1, 2], excepted),
            (vec![3], excepted),
            (vec![1, 2, 3], member),
            (vec![4], member),
        ] {
            let item = Item {
                issuer: [5; 32],
                hash: [9; 32],
                serial,
            };
            let status = filter.status(&item.leaf(MOMENTS[1])).unwrap();
            assert_eq!(status, expected, "{item:?}, inverted: {inverted}");
            assert_eq!(status, reference(&theirs, &item, MOMENTS[1]), "{item:?}");
        }
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-REVOCATION-8, REQ-REVOCATION-9, REQ-REVOCATION-10.
    /// Technique: differential. Oracle: reference (clubcard-crlite 0.6.2).
    /// A filter of drawn words answers every key at every moment as
    /// clubcard-crlite answers it.
    #[test]
    fn a_filter_of_drawn_words_answers_as_clubcard_crlite_answers(
        seed in any::<u64>(),
        blocks in 0_usize..6,
        columns in 0_usize..4,
    ) {
        let mut draws = Draws::new(seed);
        let model = drawn(&mut draws, blocks, columns);
        let (mine, theirs) = (model.encoding_3(), model.encoding_4());
        let filter = Filter::read(&mine).unwrap();
        for item in keys_of(&model, &mut draws) {
            for moments in MOMENTS {
                prop_assert_eq!(
                    filter.status(&item.leaf(moments)).unwrap(),
                    reference(&theirs, &item, moments),
                    "{:?} at {:?}",
                    item,
                    moments
                );
            }
        }
    }

    /// Verifies: REQ-REVOCATION-8, REQ-REVOCATION-9. Technique:
    /// differential. Oracle: reference (clubcard-crlite 0.6.2).
    /// A filter built for drawn sets answers every key of them as
    /// clubcard-crlite answers it, revoked keys among them.
    #[test]
    fn a_filter_built_for_a_set_answers_as_clubcard_crlite_answers(
        seed in any::<u64>(),
        revoked in 0_usize..20,
        good in 0_usize..60,
        rank in 0_u64..3,
        inverted in any::<bool>(),
    ) {
        let mut draws = Draws::new(seed);
        let issuer = [5; 32];
        let set = Set {
            issuer,
            revoked: items(issuer, revoked, &mut draws),
            good: items(issuer, good, &mut draws),
            rank,
            inverted,
        };
        let model = build(vec![([1; 32], 10, 20)], std::slice::from_ref(&set), &mut draws);
        let (mine, theirs) = (model.encoding_3(), model.encoding_4());
        let filter = Filter::read(&mine).unwrap();
        for item in set.revoked.iter().chain(&set.good) {
            prop_assert_eq!(
                filter.status(&item.leaf(MOMENTS[1])).unwrap(),
                reference(&theirs, item, MOMENTS[1])
            );
        }
    }
}
