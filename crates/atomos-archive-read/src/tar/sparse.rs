// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! A sparse file's map: where its data lies, the rest of it holes that read
//! as zeros. GNU tar writes the map in four forms (its manual's "Storing
//! Sparse Files"): in GNU's own header and the blocks after it (type `S`),
//! and in pax records -- versions 0.0 and 0.1 -- or at the start of the
//! member's data, version 1.0.

use atomos_archive::tar::layout::BLOCK;

use super::Error;
use super::pax::{self, Record};

/// A part of a sparse file that holds data: where it starts, and how long
/// it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Segment {
    /// Where it starts in the file.
    pub offset: u64,
    /// How many bytes of data it holds.
    pub length: u64,
}

/// A map of a sparse file, checked: its segments in order, none over
/// another, none past the file's end, and their data exactly what the
/// archive stores.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Map {
    /// The segments, in order.
    pub segments: Vec<Segment>,
    /// How large the file is, holes counted.
    pub size: u64,
}

impl Map {
    /// The map of a file of `size` bytes whose data is all stored: one
    /// segment, no hole.
    pub(crate) fn whole(size: u64) -> Self {
        Self {
            segments: vec![Segment {
                offset: 0,
                length: size,
            }],
            size,
        }
    }

    /// The map of `segments` in a file of `size`, holding `stored` bytes.
    pub(crate) fn checked(segments: Vec<Segment>, size: u64, stored: u64) -> Result<Self, Error> {
        let mut end = 0u64;
        let mut data = 0u64;
        for segment in &segments {
            if segment.offset < end {
                return Err(Error::Sparse(
                    "has segments out of order or over each other",
                ));
            }
            end = segment
                .offset
                .checked_add(segment.length)
                .filter(|end| *end <= size)
                .ok_or(Error::Sparse("has a segment past the file's end"))?;
            data += segment.length;
        }
        if data != stored {
            return Err(Error::Sparse("does not hold the data the archive stores"));
        }
        Ok(Self { segments, size })
    }
}

/// Pairs of numbers as segments; a number left over is no segment.
fn paired(numbers: &[u64]) -> Result<Vec<Segment>, Error> {
    if !numbers.len().is_multiple_of(2) {
        return Err(Error::Sparse("has an offset without a length"));
    }
    Ok(numbers
        .as_chunks::<2>()
        .0
        .iter()
        .map(|[offset, length]| Segment {
            offset: *offset,
            length: *length,
        })
        .collect())
}

/// The segments of GNU's old map, `count` entries of 24 bytes in `area` --
/// an offset and a length of twelve bytes each, as header numbers are
/// written -- up to the first whose offset is empty.
pub(crate) fn gnu(area: &[u8], count: usize) -> Result<Vec<Segment>, Error> {
    let mut segments = Vec::new();
    for entry in area.as_chunks::<24>().0.iter().take(count) {
        if entry[0] == 0 {
            break;
        }
        segments.push(Segment {
            offset: super::header::number(&entry[..12], "sparse offset")?,
            length: super::header::number(&entry[12..], "sparse length")?,
        });
    }
    Ok(segments)
}

/// Which of pax's forms a member's records say its map is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Version {
    /// 0.0: the records `GNU.sparse.offset` and `GNU.sparse.numbytes`, in
    /// pairs, in order.
    Records,
    /// 0.1: one record, `GNU.sparse.map`, of numbers parted by commas.
    Listed,
    /// 1.0: the map at the start of the data, in decimal lines.
    Data,
}

/// Which form the records say the map is in, where they describe one.
pub(crate) fn version(records: &[Record]) -> Option<Version> {
    // Only 1.0 says its version; 0.1 may say 0 and 1 the same way.
    if pax::last(records, "GNU.sparse.major") == Some(b"1") {
        Some(Version::Data)
    } else if pax::last(records, "GNU.sparse.map").is_some() {
        Some(Version::Listed)
    } else if records
        .iter()
        .any(|(keyword, _)| keyword == "GNU.sparse.offset" || keyword == "GNU.sparse.numblocks")
    {
        Some(Version::Records)
    } else {
        None
    }
}

/// The segments of pax's 0.0 form: every offset and length in the order
/// written, each offset paired with the length after it.
pub(crate) fn records(records: &[Record]) -> Result<Vec<Segment>, Error> {
    let numbers: Vec<u64> = records
        .iter()
        .filter(|(keyword, _)| keyword == "GNU.sparse.offset" || keyword == "GNU.sparse.numbytes")
        .map(|(keyword, value)| {
            let expected = usize::from(!keyword.ends_with("offset"));
            (expected, value)
        })
        .enumerate()
        .map(|(at, (expected, value))| {
            if at % 2 != expected {
                return Err(Error::Sparse("has an offset without a length"));
            }
            pax::unsigned(value).ok_or(Error::Sparse("has a number that is not one"))
        })
        .collect::<Result<_, _>>()?;
    paired(&numbers)
}

/// The segments of pax's 0.1 form: `GNU.sparse.map`'s numbers, the map
/// and the numbers it holds within `limit` bytes together, as 1.0's are
/// ([`Lines`]).
pub(crate) fn listed(records: &[Record], limit: u64) -> Result<Vec<Segment>, Error> {
    let map = pax::last(records, "GNU.sparse.map").unwrap_or_default();
    let count = map.split(|byte| *byte == b',').count() as u64;
    if (map.len() as u64).saturating_add(count.saturating_mul(NUMBER_HELD)) > limit {
        return Err(Error::Metadata {
            what: "sparse map",
            limit,
        });
    }
    let numbers: Vec<u64> = map
        .split(|byte| *byte == b',')
        .map(|number| pax::unsigned(number).ok_or(Error::Sparse("has a number that is not one")))
        .collect::<Result<_, _>>()?;
    paired(&numbers)
}

/// The most digits a number of a map's line has: `u64::MAX`'s twenty.
const DIGITS: usize = 20;

/// What holding one number of a map costs beside its digits, counted
/// against the metadata bound: the number, and its half of the segment it
/// makes -- eight times what its shortest line, `0` and a newline, takes.
const NUMBER_HELD: u64 = 16;

/// pax's 1.0 form read from the start of the data, a piece at a time: the
/// decimal lines -- their count of segments, then an offset and a length
/// each -- each byte looked at once, however many pieces the map spans; the
/// bytes it takes and the numbers it holds, together, within its bound.
#[derive(Debug)]
pub(crate) struct Lines {
    /// The metadata bound the map's bytes and its numbers are held to.
    limit: u64,
    /// The digits of the line being read.
    line: Vec<u8>,
    /// How many numbers the map has after its count, once the count is read.
    wanted: Option<u64>,
    /// The numbers read after it.
    numbers: Vec<u64>,
    /// How many bytes of the data the map took.
    taken: usize,
}

impl Lines {
    /// A map not yet read, held to `limit` bytes.
    pub(crate) fn new(limit: u64) -> Self {
        Self {
            limit,
            line: Vec::new(),
            wanted: None,
            numbers: Vec::new(),
            taken: 0,
        }
    }

    /// Reads `piece`, the next of the data: the segments of the map and how
    /// many bytes it takes, padded to the block after it, once it is whole.
    pub(crate) fn read(&mut self, piece: &[u8]) -> Result<Option<(Vec<Segment>, usize)>, Error> {
        for byte in piece {
            if self.whole() {
                break;
            }
            self.taken += 1;
            let held = (self.taken as u64)
                .saturating_add((self.numbers.len() as u64).saturating_mul(NUMBER_HELD));
            if held > self.limit {
                return Err(Error::Metadata {
                    what: "sparse map",
                    limit: self.limit,
                });
            }
            if *byte != b'\n' {
                if self.line.len() == DIGITS {
                    return Err(Error::Sparse("has a number that is not one"));
                }
                self.line.push(*byte);
                continue;
            }
            let number =
                pax::unsigned(&self.line).ok_or(Error::Sparse("has a number that is not one"))?;
            self.line.clear();
            match self.wanted {
                None => {
                    self.wanted = Some(
                        number
                            .checked_mul(2)
                            .ok_or(Error::Sparse("counts more segments than there can be"))?,
                    );
                }
                Some(_) => self.numbers.push(number),
            }
        }
        if !self.whole() {
            return Ok(None);
        }
        Ok(Some((
            paired(&self.numbers)?,
            self.taken.next_multiple_of(BLOCK),
        )))
    }

    /// Whether the map is whole: its count read, and every number it counts.
    fn whole(&self) -> bool {
        self.wanted
            .is_some_and(|wanted| self.numbers.len() as u64 == wanted)
    }
}

#[cfg(test)]
mod tests {
    use super::{Lines, Map, Segment, Version, gnu, listed, records, version};
    use crate::tar::Error;

    /// The records of `pairs`.
    fn pairs(pairs: &[(&str, &str)]) -> Vec<(String, Vec<u8>)> {
        pairs
            .iter()
            .map(|(keyword, value)| ((*keyword).to_owned(), value.as_bytes().to_vec()))
            .collect()
    }

    fn segment(offset: u64, length: u64) -> Segment {
        Segment { offset, length }
    }

    #[test]
    fn a_map_holds_its_segments_in_order_within_the_file_and_the_data_stored() {
        let good = vec![segment(0, 2), segment(10, 3), segment(20, 0)];
        assert!(Map::checked(good.clone(), 20, 5).is_ok());
        for (segments, size, stored, why) in [
            (vec![segment(10, 3), segment(0, 2)], 20, 5, "out of order"),
            (vec![segment(0, 4), segment(2, 1)], 20, 5, "out of order"),
            (vec![segment(0, 2), segment(19, 3)], 20, 5, "past the file"),
            (vec![segment(u64::MAX, 3)], u64::MAX, 3, "past the file"),
            (good, 20, 6, "does not hold"),
        ] {
            let answer = Map::checked(segments, size, stored);
            assert!(
                matches!(&answer, Err(Error::Sparse(said)) if said.contains(why)),
                "{why}: {answer:?}"
            );
        }
        assert_eq!(Map::whole(7).segments, [segment(0, 7)]);
    }

    #[test]
    fn gnu_s_old_map_ends_at_its_first_empty_entry() {
        let mut area = vec![0u8; 24 * 4];
        area[..12].copy_from_slice(b"00000000000\0");
        area[12..24].copy_from_slice(b"00000000004\0");
        area[24..36].copy_from_slice(b"00000000020\0");
        area[36..48].copy_from_slice(b"00000000002\0");
        // The first offset is nought, written as digits: not an empty entry.
        assert_eq!(
            gnu(&area, 4).ok(),
            Some(vec![segment(0, 4), segment(16, 2)])
        );
        area[48..60].copy_from_slice(b"zzzzzzzzzzz\0");
        assert!(gnu(&area, 4).is_err());
        assert_eq!(gnu(&area, 2).map(|found| found.len()).ok(), Some(2));
    }

    #[test]
    fn pax_s_forms_are_told_by_their_records() {
        assert_eq!(
            version(&pairs(&[("GNU.sparse.major", "1")])),
            Some(Version::Data)
        );
        assert_eq!(
            version(&pairs(&[("GNU.sparse.map", "0,1")])),
            Some(Version::Listed)
        );
        assert_eq!(
            version(&pairs(&[("GNU.sparse.numblocks", "0")])),
            Some(Version::Records)
        );
        assert_eq!(
            version(&pairs(&[("GNU.sparse.offset", "0")])),
            Some(Version::Records)
        );
        assert_eq!(version(&pairs(&[("path", "x")])), None);
    }

    #[test]
    fn pax_0_0_pairs_each_offset_with_the_length_after_it() {
        let read = records(&pairs(&[
            ("GNU.sparse.size", "30"),
            ("GNU.sparse.offset", "0"),
            ("GNU.sparse.numbytes", "5"),
            ("GNU.sparse.offset", "20"),
            ("GNU.sparse.numbytes", "10"),
        ]));
        assert_eq!(read.ok(), Some(vec![segment(0, 5), segment(20, 10)]));
        for bad in [
            &[("GNU.sparse.numbytes", "5")][..],
            &[("GNU.sparse.offset", "0")],
            &[("GNU.sparse.offset", "x"), ("GNU.sparse.numbytes", "5")],
        ] {
            assert!(records(&pairs(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn pax_0_1_lists_the_map_in_one_record() {
        assert_eq!(
            listed(&pairs(&[("GNU.sparse.map", "0,5,20,10")]), 1024).ok(),
            Some(vec![segment(0, 5), segment(20, 10)])
        );
        assert!(listed(&pairs(&[("GNU.sparse.map", "0,5,20")]), 1024).is_err());
        assert!(listed(&pairs(&[("GNU.sparse.map", "0,,5")]), 1024).is_err());
    }

    #[test]
    fn pax_1_0_reads_its_map_from_lines_padded_to_a_block() {
        let read = |data: &[u8]| Lines::new(u64::MAX).read(data);
        let (segments, taken) = read(b"2\n0\n5\n20\n10\nrest")
            .expect("a map")
            .expect("whole");
        assert_eq!(
            (segments, taken),
            (vec![segment(0, 5), segment(20, 10)], 512)
        );
        assert_eq!(read(b"0\n").ok(), Some(Some((Vec::new(), 512))));
        assert!(
            matches!(read(b"2\n0\n5"), Ok(None)),
            "cut short: more is needed"
        );
        assert!(read(b"x\n").is_err());
        assert!(read(b"1\n0\ny\n").is_err());
        // A count no map can hold, and a line longer than a number is.
        assert!(matches!(
            read(b"18446744073709551615\n"),
            Err(Error::Sparse("counts more segments than there can be"))
        ));
        assert!(read(&[b'1'; 21]).is_err());
        // Read in pieces, a number split between two: the same map.
        let mut lines = Lines::new(u64::MAX);
        assert!(matches!(lines.read(b"2\n0\n5\n2"), Ok(None)));
        let (segments, taken) = lines.read(b"0\n10\n").expect("a map").expect("whole");
        assert_eq!(
            (segments, taken),
            (vec![segment(0, 5), segment(20, 10)], 512)
        );
    }
}
