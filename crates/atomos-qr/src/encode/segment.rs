// SPDX-License-Identifier: Apache-2.0
//
// From qrcodegen 1.8.0's `QrSegment`, `QrSegmentMode` and `BitBuffer` by
// Project Nayuki, under the MIT licence, whose notice is in this crate's
// ATTRIBUTION.md: the modes' bits and the choice of the one mode a payload
// fits are theirs. A character outside a mode's set refused rather than a
// panic, the structured append header, and the ECI designator taken from a
// character set rather than any number are atomos's own.

//! The segments of a symbol's data written (ISO/IEC 18004:2015 sections
//! 7.4 and 8): each a four-bit mode indicator, a character count whose
//! length the mode and the version decide, and its characters -- the same
//! modes, counts and character set the reader reads them by.

use crate::Mode;
use crate::encode::Unencodable;
use crate::payload::{CharacterSet, Part};
use crate::segments::{ALPHANUMERIC, PART_FIELDS, count_length, group_length};

/// The most parts a message is cut into: the parts less one are four bits
/// (section 8.2).
const MOST_PARTS: u8 = 16;

/// One segment of a symbol's data: its mode, its character count, and
/// its bits after them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Segment {
    /// Its mode, whose indicator it starts with (table 2).
    mode: Mode,
    /// Its characters; none for an ECI designator and a structured append
    /// header, which have no count.
    count: Option<usize>,
    /// Its bits after the character count, most significant first.
    bits: Vec<bool>,
    /// The character set an ECI designator names.
    designated: Option<CharacterSet>,
}

impl Segment {
    /// The decimal digits `digits`, in ASCII, as a numeric segment: three
    /// digits in ten bits, the last two in seven or one in four.
    ///
    /// # Errors
    ///
    /// [`Unencodable::OutsideCharacterSet`] for a byte that is no digit.
    pub fn numeric(digits: &[u8]) -> Result<Self, Unencodable> {
        let mut bits = Vec::with_capacity(digits.len() * 10 / 3 + 4);
        for group in digits.chunks(3) {
            let mut value = 0;
            for digit in group {
                if !digit.is_ascii_digit() {
                    return Err(outside(Mode::Numeric, *digit));
                }
                value = value * 10 + u32::from(digit - b'0');
            }
            pushed(&mut bits, value, group_length(Mode::Numeric, group.len()));
        }
        Ok(Self {
            mode: Mode::Numeric,
            count: Some(digits.len()),
            designated: None,
            bits,
        })
    }

    /// The characters `text` of the 45 of the alphanumeric mode -- digits,
    /// capital letters, space and `$%*+-./:` -- as an alphanumeric segment:
    /// a pair in eleven bits as 45 times the first and the second, the last
    /// one alone in six.
    ///
    /// # Errors
    ///
    /// [`Unencodable::OutsideCharacterSet`] for a byte that is none of the
    /// 45.
    pub fn alphanumeric(text: &[u8]) -> Result<Self, Unencodable> {
        let mut bits = Vec::with_capacity(text.len() * 11 / 2 + 6);
        for pair in text.chunks(2) {
            let mut value = 0;
            for character in pair {
                let place = ALPHANUMERIC
                    .iter()
                    .zip(0..)
                    .find_map(|(known, place)| (known == character).then_some(place))
                    .ok_or_else(|| outside(Mode::Alphanumeric, *character))?;
                value = value * 45 + place;
            }
            pushed(
                &mut bits,
                value,
                group_length(Mode::Alphanumeric, pair.len()),
            );
        }
        Ok(Self {
            mode: Mode::Alphanumeric,
            count: Some(text.len()),
            designated: None,
            bits,
        })
    }

    /// The bytes `bytes`, eight bits each, as a byte segment.
    #[must_use]
    pub fn bytes(bytes: &[u8]) -> Self {
        let mut bits = Vec::with_capacity(bytes.len() * 8);
        for byte in bytes {
            pushed(&mut bits, u32::from(*byte), 8);
        }
        Self {
            mode: Mode::Byte,
            count: Some(bytes.len()),
            designated: None,
            bits,
        }
    }

    /// The Extended Channel Interpretation that says the segments after it
    /// are in `character_set`: its designator in one byte, `0` and seven
    /// bits (section 7.4.3.2, table 4). Every character set this crate
    /// knows has a designator below 128; the two and three byte forms of
    /// larger designators are never written.
    #[must_use]
    pub fn eci(character_set: CharacterSet) -> Self {
        let mut bits = Vec::with_capacity(8);
        pushed(&mut bits, character_set.designator(), 8);
        Self {
            mode: Mode::Eci,
            count: None,
            designated: Some(character_set),
            bits,
        }
    }

    /// The structured append header of `part` (section 8.2): its place and
    /// the parts less one in four bits each, the message's parity in
    /// eight. It is the first segment of a symbol's data, or none.
    ///
    /// # Errors
    ///
    /// [`Unencodable::NoSuchPart`] for a message of no part or more than
    /// sixteen, or a place not among its parts.
    pub fn part(part: Part) -> Result<Self, Unencodable> {
        let Part {
            index,
            total,
            parity,
        } = part;
        if total == 0 || total > MOST_PARTS || index >= total {
            return Err(Unencodable::NoSuchPart { index, total });
        }
        let mut bits = Vec::with_capacity(16);
        let [index_length, last_length, parity_length] = PART_FIELDS;
        pushed(&mut bits, u32::from(index), index_length);
        pushed(&mut bits, u32::from(total - 1), last_length);
        pushed(&mut bits, u32::from(parity), parity_length);
        Ok(Self {
            mode: Mode::StructuredAppend,
            count: None,
            designated: None,
            bits,
        })
    }

    /// `payload` as the one segment of the densest mode that holds all of
    /// it: numeric where it is all digits, alphanumeric where it is all of
    /// the 45 characters, bytes otherwise.
    #[must_use]
    pub fn fitting(payload: &[u8]) -> Self {
        Self::numeric(payload)
            .or_else(|_| Self::alphanumeric(payload))
            .unwrap_or_else(|_| Self::bytes(payload))
    }

    /// The character set it names, where it is an ECI designator.
    pub(super) fn designated(&self) -> Option<CharacterSet> {
        self.designated
    }

    /// Whether it is a structured append header.
    pub(super) fn is_header(&self) -> bool {
        self.mode == Mode::StructuredAppend
    }

    /// Its length in a symbol of `version`, in bits: the mode indicator,
    /// the character count where its mode has one, and its bits.
    pub(super) fn length(&self, version: u8) -> usize {
        4 + self.count_length(version) + self.bits.len()
    }

    /// The length of its character count in a symbol of `version` (table
    /// 3); none for an ECI designator and a structured append header.
    fn count_length(&self, version: u8) -> usize {
        self.count.map_or(0, |_| count_length(self.mode, version))
    }

    /// Its bits in a symbol of `version` written after `bits`. A count
    /// always fits its field: the least count too long for a field is
    /// more bits than the largest symbol of the field's versions holds.
    pub(super) fn write(&self, bits: &mut Vec<bool>, version: u8) {
        pushed(bits, self.mode.indicator(), 4);
        if let Some(count) = self.count {
            let count = u32::try_from(count).unwrap_or(u32::MAX);
            pushed(bits, count, count_length(self.mode, version));
        }
        bits.extend_from_slice(&self.bits);
    }
}

/// The refusal of `byte` in a segment of `mode`.
fn outside(mode: Mode, byte: u8) -> Unencodable {
    Unencodable::OutsideCharacterSet { mode, byte }
}

/// `bits` with the `length` low bits of `value` after them, the most
/// significant first.
pub(super) fn pushed(bits: &mut Vec<bool>, value: u32, length: usize) {
    bits.extend((0..length).rev().map(|place| {
        u32::try_from(place)
            .ok()
            .and_then(|place| value.checked_shr(place))
            .is_some_and(|shifted| shifted & 1 == 1)
    }));
}

#[cfg(test)]
mod tests {
    use super::Segment;
    use crate::Mode;
    use crate::encode::Unencodable;
    use crate::payload::{CharacterSet, Part};
    use crate::segments::count_length;
    use crate::versions;

    /// The bits of `segment` in a symbol of `version`, as text of `0` and
    /// `1`.
    fn written(segment: &Segment, version: u8) -> String {
        let mut bits = Vec::new();
        segment.write(&mut bits, version);
        assert_eq!(
            bits.len(),
            segment.length(version),
            "its length is its bits"
        );
        bits.iter()
            .map(|bit| if *bit { '1' } else { '0' })
            .collect()
    }

    /// Verifies: REQ-QR-9. Technique: partition. Oracle: specification.
    #[test]
    fn a_numeric_segment_writes_the_standard_s_example() {
        // ISO/IEC 18004:2015 section 7.4.4: "01234567" at version 1 is
        // 0001 0000001000 0000001100 0101011001 1000011.
        let segment = Segment::numeric(b"01234567").expect("digits");
        assert_eq!(
            written(&segment, 1),
            "0001".to_owned() + "0000001000" + "0000001100" + "0101011001" + "1000011"
        );
        // One digit left over takes four bits.
        let segment = Segment::numeric(b"0123").expect("digits");
        assert_eq!(written(&segment, 1), "0001000000010000000011000011");
    }

    /// Verifies: REQ-QR-9. Technique: partition. Oracle: specification.
    #[test]
    fn an_alphanumeric_segment_writes_the_standard_s_example() {
        // Section 7.4.5: "AC-42" at version 1 is 0010 000000101
        // 00111001110 11100111001 000010.
        let segment = Segment::alphanumeric(b"AC-42").expect("characters of the set");
        assert_eq!(
            written(&segment, 1),
            "0010".to_owned() + "000000101" + "00111001110" + "11100111001" + "000010"
        );
    }

    /// Verifies: REQ-QR-9. Technique: partition. Oracle: specification.
    #[test]
    fn a_byte_segment_writes_each_byte_in_eight_bits() {
        let segment = Segment::bytes(&[0xA5, 0x0F]);
        assert_eq!(written(&segment, 1), "0100000000101010010100001111");
        // From version 10 the count is sixteen bits.
        assert_eq!(
            written(&segment, 10),
            "0100".to_owned() + "0000000000000010" + "1010010100001111"
        );
    }

    /// Verifies: REQ-QR-9. Technique: exhaustive. Oracle: specification.
    #[test]
    fn an_eci_designator_is_written_in_one_byte() {
        // Section 7.4.3.2, table 4: UTF-8's 26 as 0 and seven bits, with
        // no character count at any version.
        assert_eq!(
            written(&Segment::eci(CharacterSet::Utf8), 1),
            "0111".to_owned() + "00011010"
        );
        assert_eq!(
            written(&Segment::eci(CharacterSet::Ascii), 40),
            "0111".to_owned() + "00011011"
        );
        // Every character set a designator names is written by one below
        // 128, which one byte holds.
        for designator in 0..1_000_000 {
            if let Some(character_set) = CharacterSet::of_designator(designator) {
                assert!(character_set.designator() < 128, "{}", character_set.word());
            }
        }
    }

    /// Verifies: REQ-QR-9. Technique: boundary. Oracle: specification.
    #[test]
    fn a_structured_append_header_holds_place_parts_and_parity() {
        // Section 8.2: the fourth of sixteen parts, parity 0x5A: 0011
        // 0011 1111 01011010.
        let part = Part {
            index: 3,
            total: 16,
            parity: 0x5A,
        };
        let segment = Segment::part(part).expect("a part of sixteen");
        assert!(segment.is_header());
        assert_eq!(written(&segment, 1), "00110011111101011010");
        let first_of_one = Part {
            index: 0,
            total: 1,
            parity: 0,
        };
        assert!(
            Segment::part(first_of_one).is_ok(),
            "one part is not forbidden"
        );
        for (index, total) in [(0, 0), (0, 17), (2, 2), (16, 16)] {
            assert_eq!(
                Segment::part(Part {
                    index,
                    total,
                    parity: 0
                }),
                Err(Unencodable::NoSuchPart { index, total }),
                "part {index} of {total}"
            );
        }
        assert!(!Segment::bytes(b"").is_header());
    }

    /// Verifies: REQ-QR-9. Technique: partition. Oracle: specification.
    #[test]
    fn a_character_outside_its_mode_s_set_is_refused() {
        assert_eq!(
            Segment::numeric(b"12a4"),
            Err(Unencodable::OutsideCharacterSet {
                mode: Mode::Numeric,
                byte: b'a'
            })
        );
        assert_eq!(
            Segment::alphanumeric(b"AB#"),
            Err(Unencodable::OutsideCharacterSet {
                mode: Mode::Alphanumeric,
                byte: b'#'
            })
        );
        assert_eq!(
            Segment::alphanumeric(b"ab"),
            Err(Unencodable::OutsideCharacterSet {
                mode: Mode::Alphanumeric,
                byte: b'a'
            }),
            "small letters are not of the set"
        );
    }

    /// Verifies: REQ-QR-9. Technique: partition. Oracle: specification.
    #[test]
    fn a_payload_takes_the_densest_mode_that_holds_all_of_it() {
        assert_eq!(
            Segment::fitting(b"0123"),
            Segment::numeric(b"0123").expect("digits")
        );
        assert_eq!(
            Segment::fitting(b"0123 AB"),
            Segment::alphanumeric(b"0123 AB").expect("the set")
        );
        assert_eq!(Segment::fitting(b"0123 Ab"), Segment::bytes(b"0123 Ab"));
        assert_eq!(
            Segment::fitting(b"").length(1),
            14,
            "no digits: a numeric count of nought"
        );
    }

    /// Verifies: REQ-QR-9. Technique: boundary. Oracle: specification.
    #[test]
    fn the_least_count_too_long_for_its_field_never_fits_a_symbol() {
        // For each mode and each version class (table 3), a segment of
        // 2^(count length) characters is longer than the data of the
        // largest version of the class at level L.
        let classes = [9_u8, 26, 40];
        for mode in [Mode::Numeric, Mode::Alphanumeric, Mode::Byte] {
            for version in classes {
                let least = 1_usize << count_length(mode, version);
                let bits = match mode {
                    Mode::Numeric => least * 10 / 3,
                    Mode::Alphanumeric => least * 11 / 2,
                    _ => least * 8,
                };
                let most = versions::version(version)
                    .expect("a version")
                    .data_codewords(crate::ErrorCorrectionLevel::Low)
                    * 8;
                assert!(bits > most, "{mode} at version {version}");
            }
        }
    }
}
