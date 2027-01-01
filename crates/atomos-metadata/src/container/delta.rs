// SPDX-License-Identifier: Apache-2.0

//! The inverse delta (decision 0315 point 5): the list of copies from a
//! written file and literal bytes that rebuilds the file it was written
//! from, byte for byte. A write keeps most of a file -- every kept region
//! is a copy -- so the delta holds little more than the metadata the write
//! changed, and is the undo of the write: it replaces a second copy of the
//! file (`ExifTool`'s `_original`). Whoever keeps it keeps what a strip
//! removed, so a strip's delta lives in memory only (0315 point 2).

use std::ops::Range;

atomos_error::error! {
    /// Why a delta could not be applied.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// A copy from bytes the written file does not hold: the delta is
        /// applied to another file than the one it was made for.
        #[error("the delta copies bytes {0:?}, which the file does not hold")]
        Copy(Range<usize>),
    }
}

/// A piece of a delta.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Piece {
    /// Bytes copied from the written file.
    Copy(Range<usize>),
    /// Bytes the written file does not hold.
    Literal(Vec<u8>),
}

/// The inverse delta of a write.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Delta {
    /// Its pieces, in the order of the file they rebuild.
    pub pieces: Vec<Piece>,
}

impl Delta {
    /// The delta that rebuilds `input` from a file into which each of
    /// `copies` -- a range of `input` and where it begins in the written
    /// file -- was copied: the copies, and literals for every byte of
    /// `input` no copy covers. Where copies overlap in `input`, the first
    /// that covers a byte gives it.
    #[must_use]
    pub fn of(input: &[u8], copies: &[(Range<usize>, usize)]) -> Self {
        let mut sorted: Vec<&(Range<usize>, usize)> = copies.iter().collect();
        sorted.sort_by_key(|(range, _)| range.start);
        let mut pieces = Vec::new();
        let mut at = 0;
        for (range, written) in sorted {
            if range.end <= at {
                continue;
            }
            if range.start > at {
                pieces.push(Piece::Literal(input[at..range.start].to_vec()));
            }
            let start = range.start.max(at);
            let from = written + (start - range.start);
            pieces.push(Piece::Copy(from..from + (range.end - start)));
            at = range.end;
        }
        if at < input.len() {
            pieces.push(Piece::Literal(input[at..].to_vec()));
        }
        Self { pieces }
    }

    /// The file rebuilt from `written`.
    ///
    /// # Errors
    ///
    /// [`Error::Copy`] for a copy `written` does not hold.
    pub fn applied(&self, written: &[u8]) -> Result<Vec<u8>, Error> {
        let mut rebuilt = Vec::new();
        for piece in &self.pieces {
            match piece {
                Piece::Copy(range) => rebuilt.extend_from_slice(
                    written
                        .get(range.clone())
                        .ok_or_else(|| Error::Copy(range.clone()))?,
                ),
                Piece::Literal(bytes) => rebuilt.extend_from_slice(bytes),
            }
        }
        Ok(rebuilt)
    }

    /// How many literal bytes it holds: what the write took out of the
    /// file or changed.
    #[must_use]
    pub fn literal_length(&self) -> usize {
        self.pieces
            .iter()
            .map(|piece| match piece {
                Piece::Copy(_) => 0,
                Piece::Literal(bytes) => bytes.len(),
            })
            .sum()
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Delta, Error, Piece};

    /// Verifies: REQ-METADATA-2. Technique: partition. Oracle: specification.
    #[test]
    fn copies_and_the_gaps_between_them_rebuild_the_input() {
        let input = b"abcdefghij";
        // "cde" went to 0 of the written file, "ij" to 5; "fgh" was
        // copied twice, overlapping "ghij"'s start; "d", inside "cde",
        // went to 30 as well and adds nothing.
        let delta = Delta::of(
            input,
            &[(8..10, 5), (2..5, 0), (3..4, 30), (5..8, 10), (6..9, 20)],
        );
        assert_eq!(
            delta.pieces,
            vec![
                Piece::Literal(b"ab".to_vec()),
                Piece::Copy(0..3),
                Piece::Copy(10..13),
                Piece::Copy(22..23),
                Piece::Copy(6..7),
            ]
        );
        assert_eq!(delta.literal_length(), 2);
        let written = b"cdeXXijYYYfghZZZZZZZghi";
        assert_eq!(delta.applied(written).expect("applied"), input);
        assert_eq!(delta.applied(b"cde"), Err(Error::Copy(10..13)));
        assert_eq!(
            Delta::of(b"xyz", &[]).pieces,
            vec![Piece::Literal(b"xyz".to_vec())]
        );
        assert_eq!(Delta::of(b"", &[]), Delta::default());
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-METADATA-2. Technique: property. Oracle: relation.
        #[test]
        fn any_choice_of_kept_ranges_is_undone_by_its_delta(
            input in proptest::collection::vec(any::<u8>(), 0..256),
            cuts in proptest::collection::vec((any::<u8>(), any::<u8>(), any::<bool>()), 0..12),
            filler in proptest::collection::vec(any::<u8>(), 0..8),
        ) {
            // Ranges of the input, some kept, laid in an order of their
            // own, with new bytes between them.
            let mut written = Vec::new();
            let mut copies = Vec::new();
            for (first, second, keep) in cuts {
                let length = input.len();
                if length == 0 || !keep {
                    written.extend_from_slice(&filler);
                    continue;
                }
                let (start, end) = {
                    let first = usize::from(first) % length;
                    let second = usize::from(second) % length;
                    (first.min(second), first.max(second) + 1)
                };
                copies.push((start..end, written.len()));
                written.extend_from_slice(&input[start..end]);
            }
            let delta = Delta::of(&input, &copies);
            prop_assert_eq!(delta.applied(&written).expect("applied"), input);
        }
    }
}
