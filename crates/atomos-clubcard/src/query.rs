// SPDX-License-Identifier: MPL-2.0
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! Follows `clubcard`: `src/clubcard.rs`, `src/query.rs`; `clubcard-crlite`:
//! `src/query.rs`; the query a trait asked of a filter where it lies, a
//! key's hashes handed in, and one status.
//!
//! A clubcard's query: whether a certificate's key is in the set the
//! clubcard encodes, for CRLite the certificates revoked.
//!
//! A clubcard is partitioned by issuer into blocks. A key is asked of its
//! issuer's block in two stages: the approximate filter's columns, each of
//! which a key outside the set fails with probability one half, then the
//! exact filter's one column, which settles what the first stage let
//! through; a key the builder could not settle is listed among the block's
//! exceptions, and a block may encode its complement (`inverted`). Before
//! any of it, the key's certificate must lie in the filter's coverage: a
//! Certificate Transparency log the filter has read, at a moment within
//! what it read of that log.

use std::io;

use crate::equation::{Column, Equation, WORDS};

/// A SHA-256 digest: an issuer's `SubjectPublicKeyInfo`'s, a key's, a
/// Certificate Transparency log's identifier.
pub type Digest = [u8; 32];

/// A certificate as a clubcard asks it: its issuer's block and the hash
/// that places it there. The hashes are the caller's, computed by
/// atomos-cryptography's digest (decision 0261): this crate computes none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Key<'a> {
    /// SHA-256 of the issuer's DER `SubjectPublicKeyInfo`: the block.
    issuer: Digest,
    /// SHA-256 of `issuer` followed by the serial's octets: the equation.
    hash: Digest,
    /// The serial's octets, as the certificate's INTEGER holds them: what
    /// a block's exceptions list.
    serial: &'a [u8],
}

impl<'a> Key<'a> {
    /// The key of a certificate whose issuer's `SubjectPublicKeyInfo` hashes
    /// to `issuer`, whose serial's octets are `serial`, and where `hash` is
    /// SHA-256 of `issuer` followed by `serial`. The hash is not checked
    /// here: a wrong one asks of another key.
    #[must_use]
    pub fn new(issuer: Digest, hash: Digest, serial: &'a [u8]) -> Self {
        Self {
            issuer,
            hash,
            serial,
        }
    }

    /// The issuer's hash, the block the key is asked of.
    #[must_use]
    pub fn issuer(&self) -> &Digest {
        &self.issuer
    }

    /// The equation of the key in a filter of `width` bits laid at
    /// `offset`: the hash's four little-endian words, the lowest bit set so
    /// that the equation is aligned, beginning at the fourth word modulo
    /// the width.
    #[must_use]
    pub(crate) fn equation(&self, width: u64, offset: u64) -> Equation {
        let (words, _) = self.hash.as_chunks::<8>();
        let mut coefficients = [0_u64; WORDS];
        for (coefficient, word) in coefficients.iter_mut().zip(words) {
            *coefficient = u64::from_le_bytes(*word);
        }
        coefficients[0] |= 1;
        let start = coefficients[3] % width.max(1);
        Equation {
            start: start.saturating_add(offset),
            coefficients,
        }
    }
}

/// The moments of one log a filter has read: every certificate logged in
/// it from `low` to `high`, both included, in milliseconds since the Unix
/// epoch as the log's timestamps count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Interval {
    /// The first moment read.
    pub low: u64,
    /// The last moment read.
    pub high: u64,
}

impl Interval {
    /// Whether a certificate logged at `timestamp` is covered.
    #[must_use]
    pub fn covers(&self, timestamp: u64) -> bool {
        self.low <= timestamp && timestamp <= self.high
    }
}

/// An issuer's block: where its part of each filter lies, and how it is
/// read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Block {
    /// The approximate filter's width in bits; nought for a block that
    /// holds no key.
    pub approximate_width: u64,
    /// How many of the approximate filter's columns the block is asked
    /// in.
    pub approximate_rank: usize,
    /// Where the block's part of each approximate column begins, in bits.
    pub approximate_offset: u64,
    /// The exact filter's width in bits.
    pub exact_width: u64,
    /// Where the block's part of the exact column begins, in bits.
    pub exact_offset: u64,
    /// Whether the block encodes the complement of its set.
    pub inverted: bool,
}

/// What a clubcard answers of a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// Covered, enrolled, and not in the set: not revoked.
    Good,
    /// No moment of the certificate lies in the filter's coverage.
    NotCovered,
    /// Covered, but the filter holds no block for the issuer.
    NotEnrolled,
    /// In the set: revoked.
    Revoked,
}

/// A clubcard as its reader holds it: the coverage, the blocks and the
/// columns, wherever they lie. The reader guarantees each block's rank at
/// most the approximate columns it holds and each offset and width within
/// its column; a column asked past the filter reads as zeros. Where the
/// filter lies in a file, every read of it may fail, and the query says so
/// rather than answer.
pub trait Clubcard {
    /// Where a block's exceptions lie: the reader's own handle, handed back
    /// to [`Clubcard::excepts`].
    type Exceptions: Copy;

    /// The interval the filter has read of the log `log`, none for a log
    /// it has not read.
    fn interval(&self, log: &Digest) -> Option<Interval>;

    /// The block of the issuer whose `SubjectPublicKeyInfo` hashes to
    /// `issuer`, with where its exceptions lie; none for an issuer not
    /// enrolled.
    ///
    /// # Errors
    ///
    /// What the filter's place answered, where a read of it failed.
    fn block(&self, issuer: &Digest) -> Result<Option<(Block, Self::Exceptions)>, io::Error>;

    /// Whether the block's exceptions, `exceptions`, list the serial
    /// `serial`, its octets.
    ///
    /// # Errors
    ///
    /// What the filter's place answered, where a read of it failed.
    fn excepts(&self, exceptions: Self::Exceptions, serial: &[u8]) -> Result<bool, io::Error>;

    /// The approximate filter's column `index`.
    fn approximate(&self, index: usize) -> Column<'_>;

    /// The exact filter's column.
    fn exact(&self) -> Column<'_>;

    /// Whether `key` is in the set `block` encodes, its coverage taken as
    /// given.
    ///
    /// # Errors
    ///
    /// What the filter's place answered, where a read of it failed.
    fn member(
        &self,
        key: &Key<'_>,
        block: &Block,
        exceptions: Self::Exceptions,
    ) -> Result<bool, io::Error> {
        let found = 'found: {
            // Every equation is nought on an empty filter, which holds no
            // key all the same.
            if block.approximate_width == 0 {
                break 'found false;
            }
            let approximate = key.equation(block.approximate_width, block.approximate_offset);
            for index in 0..block.approximate_rank {
                if approximate.evaluate(&self.approximate(index))? {
                    break 'found false;
                }
            }
            let exact = key.equation(block.exact_width, block.exact_offset);
            if exact.evaluate(&self.exact())? {
                break 'found false;
            }
            !self.excepts(exceptions, key.serial)?
        };
        Ok(found != block.inverted)
    }

    /// What the filter answers of `key`, whose certificate was logged at
    /// each of `timestamps`, a log's identifier and the moment it gave:
    /// asked at the first moment the filter covers, and not covered where
    /// it covers none -- the filter's coverage, held in memory, chooses the
    /// filters a certificate is asked of, and nothing is read of one that
    /// covers none of its moments.
    ///
    /// # Errors
    ///
    /// What the filter's place answered, where a read of it failed.
    fn status(&self, key: &Key<'_>, timestamps: &[(Digest, u64)]) -> Result<Status, io::Error> {
        let covered = timestamps.iter().any(|(log, timestamp)| {
            self.interval(log)
                .is_some_and(|interval| interval.covers(*timestamp))
        });
        if !covered {
            return Ok(Status::NotCovered);
        }
        let Some((block, exceptions)) = self.block(&key.issuer)? else {
            return Ok(Status::NotEnrolled);
        };
        Ok(if self.member(key, &block, exceptions)? {
            Status::Revoked
        } else {
            Status::Good
        })
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use super::{Block, Clubcard, Column, Digest, Interval, Key, Status};

    /// A clubcard of vectors, as a test lays one out.
    struct Card {
        /// Each log's interval.
        intervals: Vec<(Digest, Interval)>,
        /// Each issuer's block and its exceptions.
        blocks: Vec<(Digest, Block, Vec<Vec<u8>>)>,
        /// The approximate columns' bytes.
        approximate: Vec<Vec<u8>>,
        /// The exact column's bytes.
        exact: Vec<u8>,
    }

    impl Clubcard for Card {
        type Exceptions = usize;

        fn interval(&self, log: &Digest) -> Option<Interval> {
            self.intervals
                .iter()
                .find(|(each, _)| each == log)
                .map(|(_, interval)| *interval)
        }

        fn block(&self, issuer: &Digest) -> Result<Option<(Block, usize)>, io::Error> {
            Ok(self
                .blocks
                .iter()
                .position(|(each, _, _)| each == issuer)
                .map(|index| (self.blocks[index].1, index)))
        }

        fn excepts(&self, exceptions: usize, serial: &[u8]) -> Result<bool, io::Error> {
            Ok(self.blocks[exceptions]
                .2
                .iter()
                .any(|excepted| excepted == serial))
        }

        fn approximate(&self, index: usize) -> Column<'_> {
            Column::of(self.approximate.get(index).map_or(&[][..], Vec::as_slice))
        }

        fn exact(&self) -> Column<'_> {
            Column::of(&self.exact)
        }
    }

    /// The issuer every test asks of.
    const ISSUER: Digest = [7; 32];

    /// The log every test's certificate was logged in.
    const LOG: Digest = [9; 32];

    /// A hash whose four words are `words`, little-endian.
    fn hash(words: [u64; 4]) -> Digest {
        let mut hash = [0; 32];
        for (place, word) in hash.as_chunks_mut::<8>().0.iter_mut().zip(words) {
            place.copy_from_slice(&word.to_le_bytes());
        }
        hash
    }

    /// A block of one approximate column and the exact column, each 512
    /// bits wide from bit nought.
    fn block(rank: usize, inverted: bool) -> Block {
        Block {
            approximate_width: 512,
            approximate_rank: rank,
            approximate_offset: 0,
            exact_width: 512,
            exact_offset: 0,
            inverted,
        }
    }

    /// A card of `block` for [`ISSUER`], covering [`LOG`] from 100 to 200,
    /// its approximate column all `approximate` and its exact column all
    /// `exact`, eight words each.
    fn card(block: Block, approximate: u8, exact: u8, exceptions: Vec<Vec<u8>>) -> Card {
        Card {
            intervals: vec![(
                LOG,
                Interval {
                    low: 100,
                    high: 200,
                },
            )],
            blocks: vec![(ISSUER, block, exceptions)],
            approximate: vec![vec![approximate; 64]],
            exact: vec![exact; 64],
        }
    }

    /// Verifies: REQ-REVOCATION-9. Technique: partition. Oracle:
    /// specification (clubcard-crlite 0.6.2's `as_query`: the hash's
    /// little-endian words, the lowest bit set, the start the fourth word
    /// modulo the width, at least one, then laid at the offset).
    /// A key's equation is its hash's words aligned, beginning where its
    /// fourth word falls in the block's width.
    #[test]
    fn a_key_s_equation_is_its_hash_aligned_and_placed_by_its_fourth_word() {
        let key = Key::new(ISSUER, hash([2, 3, 4, 1_005]), b"\x01");
        assert_eq!(key.issuer(), &ISSUER);
        let equation = key.equation(1_000, 64);
        assert_eq!(equation.coefficients, [3, 3, 4, 1_005]);
        assert_eq!(equation.start, 5 + 64);
        assert_eq!(
            key.equation(0, 7).start,
            7,
            "a width of nought counts as one"
        );
        assert_eq!(
            key.equation(1, u64::MAX).start,
            u64::MAX,
            "the offset saturates"
        );
    }

    /// Verifies: REQ-REVOCATION-10. Technique: boundary. Oracle:
    /// specification (both ends of an interval included).
    /// An interval covers its two ends and what lies between, nothing
    /// beyond.
    #[test]
    fn an_interval_covers_both_of_its_ends_and_nothing_beyond() {
        let interval = Interval {
            low: 100,
            high: 200,
        };
        for (timestamp, covered) in [
            (99, false),
            (100, true),
            (150, true),
            (200, true),
            (201, false),
        ] {
            assert_eq!(interval.covers(timestamp), covered, "{timestamp}");
        }
    }

    /// Verifies: REQ-REVOCATION-9. Technique: decision-table. Oracle:
    /// specification (clubcard 0.3.4's `unchecked_contains`: an empty
    /// block holds nothing; a key failing any approximate column, or the
    /// exact column, is outside the set; an exception is outside the set;
    /// the block's inversion turns the answer).
    /// Each stage of the query decides membership as the clubcard defines
    /// it, and inversion turns every answer.
    #[test]
    fn each_stage_of_the_query_decides_as_the_clubcard_defines_it() {
        // Rows: (block, approximate column, exact column, exceptions,
        // member).
        type Row = (Block, u8, u8, Vec<Vec<u8>>, bool);
        // The key's window holds its lowest coefficient alone, so a column
        // of ones fails it and a column of noughts passes it.
        let key = Key::new(ISSUER, hash([0, 0, 0, 0]), b"\x2a");
        let excepted = || vec![vec![0x2a]];
        let other = || vec![vec![0x2b], vec![]];
        let rows: Vec<Row> = vec![
            (
                Block {
                    approximate_width: 0,
                    ..block(0, false)
                },
                0,
                0,
                other(),
                false,
            ),
            (block(0, false), 0xff, 0, other(), true),
            (block(1, false), 0, 0, other(), true),
            (block(1, false), 0xff, 0, other(), false),
            (block(1, false), 0, 0xff, other(), false),
            (block(1, false), 0, 0, excepted(), false),
            (
                Block {
                    approximate_width: 0,
                    ..block(0, true)
                },
                0,
                0,
                other(),
                true,
            ),
            (block(1, true), 0, 0, other(), false),
            (block(1, true), 0xff, 0, other(), true),
            (block(1, true), 0, 0, excepted(), true),
        ];
        for (row, (block, approximate, exact, exceptions, member)) in rows.into_iter().enumerate() {
            let card = card(block, approximate, exact, exceptions);
            let (found, listed) = card.block(&ISSUER).unwrap().unwrap();
            assert_eq!(
                card.member(&key, &found, listed).unwrap(),
                member,
                "row {row}"
            );
            let status = card.status(&key, &[(LOG, 150)]).unwrap();
            assert_eq!(
                status,
                if member {
                    Status::Revoked
                } else {
                    Status::Good
                },
                "row {row}"
            );
        }
    }

    /// Verifies: REQ-REVOCATION-10. Technique: partition. Oracle:
    /// specification (clubcard-crlite 0.6.2's `contains`: the first
    /// covered moment decides; no covered moment is not covered; covered
    /// with no block is not enrolled).
    /// A key is asked only where one of its moments is covered, and only of
    /// an enrolled issuer.
    #[test]
    fn a_key_is_asked_only_at_a_covered_moment_and_of_an_enrolled_issuer() {
        let card = card(block(0, false), 0, 0, Vec::new());
        let key = Key::new(ISSUER, hash([0; 4]), b"\x01");
        let stranger = Key::new([8; 32], hash([0; 4]), b"\x01");
        let status =
            |key: &Key<'_>, timestamps: &[(Digest, u64)]| card.status(key, timestamps).unwrap();
        assert_eq!(status(&key, &[]), Status::NotCovered);
        assert_eq!(status(&key, &[([1; 32], 150)]), Status::NotCovered);
        assert_eq!(status(&key, &[(LOG, 99), (LOG, 201)]), Status::NotCovered);
        assert_eq!(status(&key, &[(LOG, 99), (LOG, 100)]), Status::Revoked);
        assert_eq!(status(&stranger, &[(LOG, 150)]), Status::NotEnrolled);
        assert_eq!(status(&stranger, &[(LOG, 250)]), Status::NotCovered);
    }

    /// Verifies: REQ-REVOCATION-9. Technique: boundary. Oracle:
    /// specification (a column is whole 64-bit words, little-endian).
    /// A column reads its whole words, little-endian, and a remainder of
    /// fewer than eight bytes as no word; a column laid in a larger place
    /// reads its own bytes alone, by one read of the words asked.
    #[test]
    fn a_column_reads_its_whole_words_alone() {
        let mut words = [0_u64; 3];
        let column = Column::of(&[1, 0, 0, 0, 0, 0, 0, 2, 9, 9, 9, 9, 9, 9, 9]);
        assert_eq!(column.words(0, &mut words).unwrap(), 1);
        assert_eq!(words[0], 0x0200_0000_0000_0001);
        assert_eq!(column.words(1, &mut words).unwrap(), 0);
        let place: Vec<u8> = (0..32).collect();
        let laid = Column::new(&place, 8, 16);
        assert_eq!(laid.words(0, &mut words).unwrap(), 2);
        assert_eq!(words[..2], [0x0f0e_0d0c_0b0a_0908, 0x1716_1514_1312_1110]);
        assert_eq!(laid.words(1, &mut words).unwrap(), 1);
        assert_eq!(words[0], 0x1716_1514_1312_1110);
        // A place shorter than the column it is said to hold fails its
        // read rather than read as zeros.
        let short = Column::new(&place, 24, 16);
        assert_eq!(
            short.words(0, &mut words).map_err(|error| error.kind()),
            Err(io::ErrorKind::UnexpectedEof)
        );
    }
}
