// SPDX-License-Identifier: Apache-2.0
//
// From rqrr 0.11.0's `decode_payload` and the readers of each mode by
// WanzenBug, under the MIT licence, and quirc's `decode.c` by Daniel Beer,
// under the ISC licence, whose notices are in this crate's
// ATTRIBUTION.md: the modes and their bit lengths are theirs. A value
// beyond its mode's grammar refused, and the ECI designator read whole
// and kept, are atomos's own.

//! A symbol's data codewords read as segments (ISO/IEC 18004:2015 section
//! 7.4): each a four-bit mode indicator, a character count whose length
//! the mode and the version decide, and its characters, until the
//! terminator or the end of the data.

use crate::Error;
use crate::error::Mode;
use crate::payload::{CharacterSet, Part, Payload};

/// The 45 characters of the alphanumeric mode, by their values (table 5).
pub(crate) const ALPHANUMERIC: &[u8; 45] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";

/// What the segments of a symbol's data decode to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Segments {
    /// Their bytes, in runs of one character set.
    pub(crate) payload: Payload,
    /// The structured append header, where the data begins with one.
    pub(crate) part: Option<Part>,
}

/// The bits of the data, read from the most significant bit of the first
/// codeword on.
#[derive(Debug, Clone)]
struct Bits<'a> {
    /// The data codewords.
    data: &'a [u8],
    /// The bits read.
    place: usize,
}

impl Bits<'_> {
    /// The bits not read yet.
    fn remaining(&self) -> usize {
        (self.data.len() * 8).saturating_sub(self.place)
    }

    /// The next `count` bits, at most 32, as a number, most significant
    /// first; `None` where fewer remain.
    fn take(&mut self, count: usize) -> Option<u32> {
        if count > self.remaining() || count > 32 {
            return None;
        }
        let mut value: u32 = 0;
        for _ in 0..count {
            let byte = self.data.get(self.place / 8).copied().unwrap_or(0);
            let bit = (byte >> (7 - self.place % 8)) & 1;
            value = (value << 1) | u32::from(bit);
            self.place += 1;
        }
        Some(value)
    }

    /// The next `count` bits of a segment of `mode`.
    fn of(&mut self, mode: Mode, count: usize) -> Result<u32, Error> {
        self.take(count).ok_or(Error::SegmentTruncated { mode })
    }
}

/// The length of a segment's character count in a symbol of `version`
/// (table 3); nought for an ECI designator and a structured append
/// header, which have none.
pub(crate) fn count_length(mode: Mode, version: u8) -> usize {
    let class = match version {
        1..=9 => 0,
        10..=26 => 1,
        _ => 2,
    };
    let lengths = match mode {
        Mode::Numeric => [10, 12, 14],
        Mode::Alphanumeric => [9, 11, 13],
        Mode::Byte => [8, 16, 16],
        Mode::Kanji => [8, 10, 12],
        Mode::Eci | Mode::StructuredAppend => [0, 0, 0],
    };
    lengths[class]
}

/// The payload of `data`, the data codewords of a symbol of `version`,
/// and its structured append header where the data begins with one.
///
/// # Errors
///
/// [`Error::UnknownMode`] for a mode indicator of no mode read,
/// [`Error::SegmentTruncated`] for a segment cut off by the data's end,
/// [`Error::Malformed`] for a value beyond its mode's grammar or a
/// structured append header after the start, [`Error::UnknownCharacterSet`]
/// for an ECI that names no character set known, and
/// [`Error::SecondCharacterSet`] for a second ECI unlike the first.
pub(crate) fn decoded(data: &[u8], version: u8) -> Result<Segments, Error> {
    let mut bits = Bits { data, place: 0 };
    let mut segments = Segments {
        payload: Payload::default(),
        part: None,
    };
    let mut designated: Option<(u32, CharacterSet)> = None;
    let mut bytes = Vec::new();
    // Fewer than four bits left is the terminator cut short.
    while let Some(indicator) = bits.take(4) {
        if indicator == 0 {
            break;
        }
        let mode = Mode::of_indicator(indicator).ok_or(Error::UnknownMode {
            indicator: u8::try_from(indicator).unwrap_or(u8::MAX),
        })?;
        let read: fn(&mut Bits<'_>, usize, &mut Vec<u8>) -> Result<(), Error> = match mode {
            Mode::StructuredAppend => {
                // Section 8.2: the header is the data's first 20 bits.
                if bits.place != 4 {
                    return Err(Error::Malformed {
                        mode,
                        value: indicator,
                    });
                }
                segments.part = Some(part(&mut bits)?);
                continue;
            }
            Mode::Eci => {
                let designator = eci(&mut bits)?;
                let character_set = CharacterSet::of_designator(designator)
                    .ok_or(Error::UnknownCharacterSet { designator })?;
                match designated {
                    Some((first, before)) if before != character_set => {
                        return Err(Error::SecondCharacterSet {
                            first,
                            second: designator,
                        });
                    }
                    _ => designated = designated.or(Some((designator, character_set))),
                }
                continue;
            }
            Mode::Numeric => numeric,
            Mode::Alphanumeric => alphanumeric,
            Mode::Byte => byte,
            Mode::Kanji => kanji,
        };
        let count =
            usize::try_from(bits.of(mode, count_length(mode, version))?).unwrap_or(usize::MAX);
        bytes.clear();
        read(&mut bits, count, &mut bytes)?;
        // A kanji segment is Shift JIS whatever an ECI designates
        // (section 7.4.6); the others are in the character set designated.
        let character_set = if mode == Mode::Kanji {
            Some(CharacterSet::ShiftJis)
        } else {
            designated.map(|(_, set)| set)
        };
        segments.payload.push(character_set, &bytes);
    }
    Ok(segments)
}

/// The fields of a structured append header after its indicator, in
/// bits: the symbol's place and the parts less one, four bits each, and
/// the message's parity in eight (section 8.2).
pub(crate) const PART_FIELDS: [usize; 3] = [4, 4, 8];

/// A structured append header after its indicator, its fields
/// [`PART_FIELDS`]; a place beyond the parts is refused.
fn part(bits: &mut Bits<'_>) -> Result<Part, Error> {
    let mode = Mode::StructuredAppend;
    let [index_length, last_length, parity_length] = PART_FIELDS;
    let index = bits.of(mode, index_length)?;
    let last = bits.of(mode, last_length)?;
    let parity = bits.of(mode, parity_length)?;
    // The place is one of the parts: the last place is the parts less one.
    if index > last {
        return Err(Error::Malformed { mode, value: index });
    }
    let byte = |value: u32| u8::try_from(value).unwrap_or(u8::MAX);
    Ok(Part {
        index: byte(index),
        total: byte(last + 1),
        parity: byte(parity),
    })
}

/// The largest ECI designator (section 7.4.3.2): six decimal digits.
const MOST_DESIGNATOR: u32 = 999_999;

/// An ECI designator: one, two or three bytes, as the first byte's high
/// bits say -- `0`, `10` or `110` -- and the value the rest, each value in
/// its shortest form (section 7.4.3.2, table 4): 0 to 127 in one byte, 128
/// to 16 383 in two, 16 384 to 999 999 in three.
fn eci(bits: &mut Bits<'_>) -> Result<u32, Error> {
    let first = bits.of(Mode::Eci, 8)?;
    let (value, least) = if first & 0x80 == 0 {
        (first, 0)
    } else if first & 0xC0 == 0x80 {
        (((first & 0x3F) << 8) | bits.of(Mode::Eci, 8)?, 1 << 7)
    } else if first & 0xE0 == 0xC0 {
        (((first & 0x1F) << 16) | bits.of(Mode::Eci, 16)?, 1 << 14)
    } else {
        return Err(Error::Malformed {
            mode: Mode::Eci,
            value: first,
        });
    };
    if value < least || value > MOST_DESIGNATOR {
        return Err(Error::Malformed {
            mode: Mode::Eci,
            value,
        });
    }
    Ok(value)
}

/// The bits a group of `characters` takes in a segment of `mode`:
/// digits three in ten, two in seven, one in four (section 7.4.4); the
/// characters of the alphanumeric set two in eleven, one in six (7.4.5).
/// Only these two modes group their characters.
pub(crate) fn group_length(mode: Mode, characters: usize) -> usize {
    match (mode, characters) {
        (Mode::Numeric, 1) => 4,
        (Mode::Numeric, 2) => 7,
        (Mode::Numeric, _) => 10,
        (_, 1) => 6,
        (_, _) => 11,
    }
}

/// `count` digits: groups of three in ten bits, the last two in seven or
/// one in four, each group no larger than its digits hold.
fn numeric(bits: &mut Bits<'_>, count: usize, bytes: &mut Vec<u8>) -> Result<(), Error> {
    let mut left = count;
    while left > 0 {
        let (digits, most) = match left {
            1 => (1, 9),
            2 => (2, 99),
            _ => (3, 999),
        };
        let value = bits.of(Mode::Numeric, group_length(Mode::Numeric, digits))?;
        if value > most {
            return Err(Error::Malformed {
                mode: Mode::Numeric,
                value,
            });
        }
        let text = format!("{value:0digits$}");
        bytes.extend_from_slice(text.as_bytes());
        left -= digits;
    }
    Ok(())
}

/// `count` characters of the alphanumeric set: pairs in eleven bits as
/// 45 times the first and the second, the last one alone in six.
fn alphanumeric(bits: &mut Bits<'_>, count: usize, bytes: &mut Vec<u8>) -> Result<(), Error> {
    let mut left = count;
    let character = |value: u32| {
        ALPHANUMERIC
            .get(usize::try_from(value).unwrap_or(usize::MAX))
            .copied()
    };
    while left > 0 {
        let characters = left.min(2);
        let value = bits.of(
            Mode::Alphanumeric,
            group_length(Mode::Alphanumeric, characters),
        )?;
        let malformed = Error::Malformed {
            mode: Mode::Alphanumeric,
            value,
        };
        if characters == 2 {
            bytes.push(character(value / 45).ok_or(malformed)?);
        }
        bytes.push(
            character(value % 45)
                .filter(|_| characters == 2 || value < 45)
                .ok_or(malformed)?,
        );
        left -= characters;
    }
    Ok(())
}

/// `count` bytes, eight bits each.
fn byte(bits: &mut Bits<'_>, count: usize, bytes: &mut Vec<u8>) -> Result<(), Error> {
    if bits.remaining() / 8 < count {
        return Err(Error::SegmentTruncated { mode: Mode::Byte });
    }
    for _ in 0..count {
        bytes.push(u8::try_from(bits.of(Mode::Byte, 8)?).unwrap_or(u8::MAX));
    }
    Ok(())
}

/// `count` kanji in thirteen bits each, written back as their two bytes
/// of Shift JIS: the high byte times 0xC0 and the low byte, less 0x8140
/// for a character from 0x8140 to 0x9FFC and less 0xC140 above it
/// (section 7.4.6).
fn kanji(bits: &mut Bits<'_>, count: usize, bytes: &mut Vec<u8>) -> Result<(), Error> {
    if bits.remaining() / 13 < count {
        return Err(Error::SegmentTruncated { mode: Mode::Kanji });
    }
    for _ in 0..count {
        let value = bits.of(Mode::Kanji, 13)?;
        let compacted = ((value / 0xC0) << 8) | (value % 0xC0);
        let character = if compacted + 0x8140 <= 0x9FFC {
            compacted + 0x8140
        } else {
            compacted + 0xC140
        };
        let [_, _, high, low] = character.to_be_bytes();
        bytes.extend([high, low]);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use proptest::collection;
    use proptest::prelude::{any, proptest};

    use super::{Segments, count_length, decoded};
    use crate::Error;
    use crate::error::Mode;
    use crate::payload::{CharacterSet, Part, Payload, Run};

    /// Bits written as text, `0` and `1`, other characters ignored, packed
    /// into codewords and padded with nought.
    fn packed(text: &str) -> Vec<u8> {
        let bits: Vec<bool> = text
            .chars()
            .filter_map(|bit| match bit {
                '0' => Some(false),
                '1' => Some(true),
                _ => None,
            })
            .collect();
        bits.chunks(8)
            .map(|chunk| {
                chunk.iter().enumerate().fold(0, |byte, (place, bit)| {
                    byte | (u8::from(*bit) << (7 - place))
                })
            })
            .collect()
    }

    /// The segments of one run of `bytes` designated `character_set`.
    fn designated(character_set: Option<CharacterSet>, bytes: &[u8]) -> Segments {
        let mut payload = Payload::default();
        payload.push(character_set, bytes);
        Segments {
            payload,
            part: None,
        }
    }

    /// The segments of one run of `bytes` in no designated character set.
    fn payload(bytes: &[u8]) -> Segments {
        designated(None, bytes)
    }

    /// Verifies: REQ-QR-3, REQ-QR-5. Technique: syntax, boundary. Oracle: specification.
    #[test]
    fn a_numeric_segment_is_the_standard_s_example() {
        // Section 7.4.4: "01234567" at version 1, then the terminator.
        let data = packed("0001 0000001000 0000001100 0101011001 1000011 0000");
        assert_eq!(decoded(&data, 1), Ok(payload(b"01234567")));
        // And "0123456789012345": groups of three, the last one alone.
        let data = packed(
            "0001 0000010000 0000001100 0101011001 1010100110 1110000101 0011101010 0101 0000",
        );
        assert_eq!(decoded(&data, 1), Ok(payload(b"0123456789012345")));
    }

    /// Verifies: REQ-QR-3, REQ-QR-5. Technique: syntax, boundary. Oracle: specification.
    #[test]
    fn an_alphanumeric_segment_is_the_standard_s_example() {
        // Section 7.4.5: "AC-42" at version 1.
        let data = packed("0010 000000101 00111001110 11100111001 000010 0000");
        assert_eq!(decoded(&data, 1), Ok(payload(b"AC-42")));
    }

    /// Verifies: REQ-QR-3, REQ-QR-5. Technique: syntax, boundary. Oracle: specification.
    #[test]
    fn a_byte_segment_is_its_bytes() {
        let data = packed("0100 00000010 11111111 00000001 0000");
        assert_eq!(decoded(&data, 1), Ok(payload(&[0xFF, 0x01])));
        // From version 10 the count is sixteen bits.
        let data = packed("0100 0000000000000001 01000001");
        assert_eq!(decoded(&data, 10), Ok(payload(b"A")));
    }

    /// Verifies: REQ-QR-3, REQ-QR-5. Technique: syntax, boundary. Oracle: specification.
    #[test]
    fn a_kanji_segment_is_its_shift_jis_bytes() {
        // Section 7.4.6: 0x935F and 0xE4AA, the two examples.
        let data = packed("1000 00000010 0110110011111 1101010101010 0000");
        assert_eq!(
            decoded(&data, 1),
            Ok(designated(
                Some(CharacterSet::ShiftJis),
                &[0x93, 0x5F, 0xE4, 0xAA]
            ))
        );
    }

    /// Verifies: REQ-QR-3, REQ-QR-5. Technique: syntax, boundary. Oracle: specification.
    #[test]
    fn a_kanji_segment_beside_bytes_is_a_run_of_its_own() {
        // A byte "A", then the kanji 0x935F, then "B": three runs.
        let data =
            packed("0100 00000001 01000001 1000 00000001 0110110011111 0100 00000001 01000010");
        let read = decoded(&data, 1).map(|segments| segments.payload);
        let runs = read.as_ref().map(Payload::runs);
        assert_eq!(
            runs,
            Ok(&[
                Run {
                    character_set: None,
                    bytes: b"A".to_vec()
                },
                Run {
                    character_set: Some(CharacterSet::ShiftJis),
                    bytes: vec![0x93, 0x5F]
                },
                Run {
                    character_set: None,
                    bytes: b"B".to_vec()
                },
            ][..])
        );
        assert_eq!(
            read.map(|payload| payload.bytes()),
            Ok(vec![0x41, 0x93, 0x5F, 0x42])
        );
    }

    /// Verifies: REQ-QR-3, REQ-QR-5. Technique: syntax, boundary. Oracle: specification.
    #[test]
    fn a_byte_segment_after_an_eci_is_in_the_character_set_it_designates() {
        // ECI 26, UTF-8, then the bytes c3 a9; ECI 3 with the same bytes;
        // ECI 20 with 93 5f.
        let utf8 = packed("0111 00011010 0100 00000010 11000011 10101001");
        assert_eq!(
            decoded(&utf8, 1),
            Ok(designated(Some(CharacterSet::Utf8), &[0xC3, 0xA9]))
        );
        let latin = packed("0111 00000011 0100 00000010 11000011 10101001");
        assert_eq!(
            decoded(&latin, 1),
            Ok(designated(Some(CharacterSet::Iso8859_1), &[0xC3, 0xA9]))
        );
        let shift_jis = packed("0111 00010100 0100 00000010 10010011 01011111");
        assert_eq!(
            decoded(&shift_jis, 1),
            Ok(designated(Some(CharacterSet::ShiftJis), &[0x93, 0x5F]))
        );
    }

    /// Verifies: REQ-QR-3, REQ-QR-5. Technique: syntax, boundary. Oracle: specification.
    #[test]
    fn an_eci_designator_is_read_in_each_of_its_three_lengths_at_their_bounds() {
        // Table 4: 0 to 127 in one byte, 128 to 16 383 in two, 16 384 to
        // 999 999 in three, each in its shortest form; the values beyond
        // are refused. Only known designators read; the others are said by
        // their value, which shows the grammar read them whole.
        let said = |text: &str| decoded(&packed(text), 1);
        let unknown = |designator| Err(Error::UnknownCharacterSet { designator });
        let malformed = |value| {
            Err(Error::Malformed {
                mode: Mode::Eci,
                value,
            })
        };
        assert_eq!(said("0111 01111111"), unknown(127));
        assert_eq!(
            said("0111 11100000"),
            malformed(0xE0),
            "no length begins 111"
        );
        assert_eq!(said("0111 10000000 10000000"), unknown(128));
        assert_eq!(said("0111 10000000 01111111"), malformed(127), "127 in two");
        assert_eq!(said("0111 10111111 11111111"), unknown(16_383));
        assert_eq!(said("0111 11000000 0100000000000000"), unknown(16_384));
        assert_eq!(
            said("0111 11000000 0011111111111111"),
            malformed(16_383),
            "16 383 in three"
        );
        assert_eq!(said("0111 11001111 0100001000111111"), unknown(999_999));
        assert_eq!(said("0111 11001111 0100001001000000"), malformed(1_000_000));
        assert_eq!(said("0111 11011110 1000010010000000"), malformed(2_000_000));
    }

    /// Verifies: REQ-QR-3, REQ-QR-5. Technique: syntax, boundary. Oracle: specification.
    #[test]
    fn a_second_eci_like_the_first_is_one_and_an_unlike_one_is_refused() {
        // ECI 26 twice: one run. ECI 26 then 3: refused, both named.
        let twice =
            packed("0111 00011010 0100 00000001 01000001 0111 00011010 0100 00000001 01000010");
        assert_eq!(
            decoded(&twice, 1),
            Ok(designated(Some(CharacterSet::Utf8), b"AB"))
        );
        let unlike = packed("0111 00011010 0100 00000001 01000001 0111 00000011");
        assert_eq!(
            decoded(&unlike, 1),
            Err(Error::SecondCharacterSet {
                first: 26,
                second: 3
            })
        );
        // Designators 1 and 3 both name ISO/IEC 8859-1: one character set.
        let alike = packed("0111 00000001 0111 00000011 0100 00000001 01000001");
        assert_eq!(
            decoded(&alike, 1),
            Ok(designated(Some(CharacterSet::Iso8859_1), b"A"))
        );
    }

    /// Verifies: REQ-QR-3, REQ-QR-5. Technique: syntax, boundary. Oracle: specification.
    #[test]
    fn bytes_before_an_eci_stay_in_no_designated_character_set() {
        let data = packed("0100 00000001 01000001 0111 00011010 0100 00000001 01000010");
        let runs = decoded(&data, 1).map(|segments| segments.payload.runs().to_vec());
        assert_eq!(
            runs,
            Ok(vec![
                Run {
                    character_set: None,
                    bytes: b"A".to_vec()
                },
                Run {
                    character_set: Some(CharacterSet::Utf8),
                    bytes: b"B".to_vec()
                },
            ])
        );
    }

    /// Verifies: REQ-QR-3, REQ-QR-5. Technique: syntax, boundary. Oracle: specification.
    #[test]
    fn a_structured_append_header_at_the_start_is_the_symbol_s_part() {
        // Part 3 (index 2) of 5, parity 0xA5, then "A".
        let data = packed("0011 0010 0100 10100101 0100 00000001 01000001");
        assert_eq!(
            decoded(&data, 1),
            Ok(Segments {
                payload: payload(b"A").payload,
                part: Some(Part {
                    index: 2,
                    total: 5,
                    parity: 0xA5
                })
            })
        );
        // The largest: part 16 of 16.
        let data = packed("0011 1111 1111 00000000");
        assert_eq!(
            decoded(&data, 1).map(|segments| segments.part),
            Ok(Some(Part {
                index: 15,
                total: 16,
                parity: 0
            }))
        );
    }

    /// Verifies: REQ-QR-3, REQ-QR-5. Technique: boundary. Oracle:
    /// specification (section 8.2: the symbol's place among the parts).
    #[test]
    fn a_structured_append_header_placed_beyond_its_parts_is_refused() {
        // Place index 1 of 2 parts (the last place), then index 2 of 2.
        let last = packed("0011 0001 0001 00000000");
        assert_eq!(
            decoded(&last, 1).map(|segments| segments.part),
            Ok(Some(Part {
                index: 1,
                total: 2,
                parity: 0
            }))
        );
        assert_eq!(
            decoded(&packed("0011 0010 0001 00000000"), 1),
            Err(Error::Malformed {
                mode: Mode::StructuredAppend,
                value: 2
            })
        );
    }

    /// Verifies: REQ-QR-3, REQ-QR-5. Technique: syntax, boundary. Oracle: specification.
    #[test]
    fn a_structured_append_header_after_the_start_or_cut_short_is_refused() {
        let late = packed("0100 00000001 01000001 0011 0000 0001 00000000");
        assert_eq!(
            decoded(&late, 1),
            Err(Error::Malformed {
                mode: Mode::StructuredAppend,
                value: 0b0011
            })
        );
        assert_eq!(
            decoded(&packed("0011 0001 0001 0000"), 1),
            Err(Error::SegmentTruncated {
                mode: Mode::StructuredAppend
            })
        );
    }

    /// Verifies: REQ-QR-3, REQ-QR-5. Technique: syntax, boundary. Oracle: specification.
    #[test]
    fn the_end_of_the_data_or_a_short_remainder_ends_the_payload() {
        assert_eq!(decoded(&[], 1), Ok(payload(b"")));
        assert_eq!(
            decoded(&packed("0001 0000000010 0001100"), 1),
            Ok(payload(b"12")),
            "three bits left"
        );
    }

    /// Verifies: REQ-QR-3, REQ-QR-5. Technique: syntax, boundary. Oracle: specification.
    #[test]
    fn a_mode_indicator_of_no_mode_read_is_refused() {
        // FNC1 in the first and the second position are not read, nor any
        // indicator the standard does not define.
        for indicator in [0b0101, 0b1001, 0b0110, 0b1111] {
            let data = [indicator << 4];
            assert_eq!(
                decoded(&data, 1),
                Err(Error::UnknownMode { indicator }),
                "{indicator:#06b}"
            );
        }
    }

    /// Verifies: REQ-QR-3, REQ-QR-5. Technique: syntax, boundary. Oracle: specification.
    #[test]
    fn every_mode_cut_off_by_the_data_s_end_is_truncated() {
        for (mode, text) in [
            (Mode::Numeric, "0001 0000000011"),
            (Mode::Numeric, "0001 1111"),
            (Mode::Alphanumeric, "0010 000000010"),
            (Mode::Byte, "0100 00000010 00000000"),
            (Mode::Kanji, "1000 00000001 0000"),
            (Mode::Eci, "0111 1000"),
            (Mode::Eci, "0111 10000000"),
            (Mode::Eci, "0111 11000000"),
        ] {
            assert_eq!(
                decoded(&packed(text), 1),
                Err(Error::SegmentTruncated { mode }),
                "{text}"
            );
        }
    }

    /// Verifies: REQ-QR-3, REQ-QR-5. Technique: syntax, boundary. Oracle: specification.
    #[test]
    fn a_value_beyond_its_mode_s_grammar_is_malformed() {
        let cases = [
            (Mode::Numeric, "0001 0000000011 1111101000", 1000),
            (Mode::Numeric, "0001 0000000010 1100100", 100),
            (Mode::Numeric, "0001 0000000001 1010", 10),
            (Mode::Alphanumeric, "0010 000000010 11111101001", 2025),
            (Mode::Alphanumeric, "0010 000000001 101101", 45),
        ];
        for (mode, text, value) in cases {
            assert_eq!(
                decoded(&packed(text), 1),
                Err(Error::Malformed { mode, value }),
                "{text}"
            );
        }
    }

    /// Verifies: REQ-QR-3, REQ-QR-5. Technique: syntax, boundary. Oracle: specification.
    #[test]
    fn the_count_lengths_are_those_of_table_three() {
        let at = |version| {
            [
                Mode::Numeric,
                Mode::Alphanumeric,
                Mode::Byte,
                Mode::Kanji,
                Mode::Eci,
                Mode::StructuredAppend,
            ]
            .map(|mode| count_length(mode, version))
        };
        assert_eq!(at(9), [10, 9, 8, 8, 0, 0]);
        assert_eq!(at(10), [12, 11, 16, 10, 0, 0]);
        assert_eq!(at(27), [14, 13, 16, 12, 0, 0]);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-QR-3, REQ-QR-5. Technique: syntax, boundary. Oracle: specification.
        #[test]
        fn any_data_decodes_or_is_refused_without_a_panic(data in collection::vec(any::<u8>(), 0..200), version in 1..=40_u8) {
            // Numeric is the densest mode: three bytes for ten bits.
            if let Ok(segments) = decoded(&data, version) {
                proptest::prop_assert!(segments.payload.bytes().len() <= data.len() * 8 * 3 / 10 + 2);
            }
        }
    }
}
