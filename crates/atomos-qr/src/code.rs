// SPDX-License-Identifier: Apache-2.0
//
// After rqrr 0.11.0's `MetaData` and `Grid` by WanzenBug, under the MIT
// licence (ATTRIBUTION.md): the level as a type, the ECI designator kept
// and the capacity are atomos's own.

//! What a symbol read holds: its payload and what it says of itself.

use std::fmt;

use crate::payload::{Part, Payload};
use crate::versions;

/// The error correction level of a symbol (ISO/IEC 18004:2015 section
/// 5.3.8): how many of its codewords are spent on correcting the others.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ErrorCorrectionLevel {
    /// L: about seven per cent of the codewords recoverable.
    Low,
    /// M: about fifteen per cent.
    Medium,
    /// Q: about twenty-five per cent.
    Quartile,
    /// H: about thirty per cent.
    High,
}

impl ErrorCorrectionLevel {
    /// The level the two bits of the format information name (table 12):
    /// `01` L, `00` M, `11` Q, `10` H.
    pub(crate) fn of_bits(bits: u8) -> Self {
        match bits & 0b11 {
            0b01 => Self::Low,
            0b00 => Self::Medium,
            0b11 => Self::Quartile,
            _ => Self::High,
        }
    }

    /// The two bits of the format information that name the level.
    pub(crate) fn bits(self) -> u8 {
        match self {
            Self::Low => 0b01,
            Self::Medium => 0b00,
            Self::Quartile => 0b11,
            Self::High => 0b10,
        }
    }

    /// The level's place in the tables of the versions: L, M, Q, H.
    pub(crate) fn index(self) -> usize {
        match self {
            Self::Low => 0,
            Self::Medium => 1,
            Self::Quartile => 2,
            Self::High => 3,
        }
    }

    /// The letter the standard names the level by.
    #[must_use]
    pub(crate) fn word(self) -> &'static str {
        match self {
            Self::Low => "L",
            Self::Medium => "M",
            Self::Quartile => "Q",
            Self::High => "H",
        }
    }
}

impl fmt::Display for ErrorCorrectionLevel {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
    }
}

/// A symbol read: its payload and what it says of itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Code {
    /// Its segments' bytes, in runs of one character set each.
    pub payload: Payload,
    /// Which part of a message cut into several it is, where its data
    /// begins with a structured append header.
    pub part: Option<Part>,
    /// Its version, from 1 to 40: `17 + 4 * version` modules a side.
    pub version: u8,
    /// Its error correction level.
    pub level: ErrorCorrectionLevel,
    /// The data mask its encoder chose, from 0 to 7 (section 7.8.2).
    pub mask: u8,
    /// Whether it was read from its mirror image: a symbol printed or seen
    /// from behind, which the standard does not define and readers take.
    pub mirrored: bool,
    /// Whether it was read light on dark, its reflectance reversed (section
    /// 6.2): a symbol shown on a dark screen or printed in negative.
    pub inverted: bool,
    /// How many of its codewords were in error and corrected: nought for a
    /// symbol read clean, up to its blocks' capacity -- the margin left.
    pub corrected_codewords: usize,
}

/// The most bytes a symbol of `version` at `level` decodes to, or `None`
/// for no version from 1 to 40: its data codewords filled by one numeric
/// segment, the densest of the modes, three digits in ten bits -- the
/// numeric capacity of the standard's table 7.
#[must_use]
pub fn capacity(version: u8, level: ErrorCorrectionLevel) -> Option<usize> {
    let held = versions::version(version)?;
    let count_bits = match version {
        1..=9 => 10,
        10..=26 => 12,
        _ => 14,
    };
    let bits = (held.data_codewords(level) * 8).saturating_sub(4 + count_bits);
    let last = match bits % 10 {
        7..=9 => 2,
        4..=6 => 1,
        _ => 0,
    };
    Some(bits / 10 * 3 + last)
}

#[cfg(test)]
mod tests {
    use super::{ErrorCorrectionLevel, capacity};

    const LEVELS: [ErrorCorrectionLevel; 4] = [
        ErrorCorrectionLevel::Low,
        ErrorCorrectionLevel::Medium,
        ErrorCorrectionLevel::Quartile,
        ErrorCorrectionLevel::High,
    ];

    /// Verifies: REQ-QR-3. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_level_is_named_by_its_letter() {
        let words: Vec<String> = LEVELS.iter().map(ToString::to_string).collect();
        assert_eq!(words, ["L", "M", "Q", "H"]);
    }

    /// Verifies: REQ-QR-3. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_level_and_its_two_format_bits_name_each_other() {
        for level in LEVELS {
            assert_eq!(ErrorCorrectionLevel::of_bits(level.bits()), level);
        }
        assert_eq!(
            ErrorCorrectionLevel::of_bits(0b01),
            ErrorCorrectionLevel::Low,
            "table 12: 01 is L"
        );
        assert_eq!(
            ErrorCorrectionLevel::of_bits(0b10),
            ErrorCorrectionLevel::High,
            "table 12: 10 is H"
        );
        let places: Vec<usize> = LEVELS.iter().map(|level| level.index()).collect();
        assert_eq!(places, [0, 1, 2, 3]);
    }

    /// Verifies: REQ-QR-3. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn the_capacity_is_the_numeric_capacity_of_table_seven() {
        // ISO/IEC 18004:2015 table 7, numeric characters.
        let table = [
            (1, [41, 34, 27, 17]),
            (7, [370, 293, 207, 154]),
            (10, [652, 513, 364, 288]),
            (40, [7089, 5596, 3993, 3057]),
        ];
        for (version, numbers) in table {
            for (level, expected) in LEVELS.into_iter().zip(numbers) {
                assert_eq!(
                    capacity(version, level),
                    Some(expected),
                    "version {version} at {level}"
                );
            }
        }
    }

    /// Verifies: REQ-QR-3. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn no_version_outside_one_to_forty_has_a_capacity() {
        assert_eq!(capacity(0, ErrorCorrectionLevel::Low), None);
        assert_eq!(capacity(41, ErrorCorrectionLevel::High), None);
    }
}
