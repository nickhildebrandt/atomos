// SPDX-License-Identifier: Apache-2.0
//
// After rqrr 0.11.0's `read_format` and `correct_format` by WanzenBug,
// under the MIT licence, and quirc's `decode.c` by Daniel Beer, under the
// ISC licence, whose notices are in this crate's ATTRIBUTION.md: where the
// two copies of the format information lie is theirs. Their correction by
// Berlekamp-Massey over GF(16) is replaced by the nearest codeword of the
// standard's tables, and the version information, which neither read, is
// atomos's own.

//! The format and version information of a symbol (ISO/IEC 18004:2015
//! sections 7.9 and 7.10, annexes C and D): five bits -- the error
//! correction level and the data mask -- in a BCH (15, 5) code, and from
//! version 7 the version's six bits in a BCH (18, 6) code, each written
//! twice. A word read is taken as the codeword nearest it, where one lies
//! within three bits: both codes are at least seven bits apart, so no word
//! is within three of two codewords.

use crate::ErrorCorrectionLevel;
use crate::matrix::Matrix;
use crate::versions;

/// The generator of the format information's BCH code,
/// x^10 + x^8 + x^5 + x^4 + x^2 + x + 1.
const FORMAT_GENERATOR: u32 = 0b101_0011_0111;

/// The pattern the format information is masked with, so that no format
/// is all light (section 7.9.1).
const FORMAT_MASK: u32 = 0b101_0100_0001_0010;

/// The generator of the version information's BCH code,
/// x^12 + x^11 + x^10 + x^9 + x^8 + x^5 + x^2 + 1.
const VERSION_GENERATOR: u32 = 0b1_1111_0010_0101;

/// The most bits a word read may differ from its codeword in.
const CORRECTABLE: u32 = 3;

/// The first version that carries version information.
pub(crate) const FIRST_WITH_VERSION: u8 = 7;

/// The format a symbol's format information names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Format {
    /// The error correction level.
    pub(crate) level: ErrorCorrectionLevel,
    /// The data mask, from 0 to 7.
    pub(crate) mask: u8,
}

/// The remainder of `data`, shifted past the code's check bits, divided by
/// `generator` of degree `degree` over GF(2): the check bits of a
/// systematic BCH codeword.
fn remainder(data: u32, generator: u32, degree: u32) -> u32 {
    let mut value = data << degree;
    let mut bit = 31;
    while bit >= degree {
        if value & (1 << bit) != 0 {
            value ^= generator << (bit - degree);
        }
        bit -= 1;
    }
    value
}

/// The format information's codeword of `format`, masked as written.
pub(crate) fn format_codeword(format: Format) -> u32 {
    let data = (u32::from(format.level.bits()) << 3) | u32::from(format.mask & 0b111);
    ((data << 10) | remainder(data, FORMAT_GENERATOR, 10)) ^ FORMAT_MASK
}

/// The version information's codeword of `version`.
pub(crate) fn version_codeword(version: u8) -> u32 {
    let data = u32::from(version);
    (data << 12) | remainder(data, VERSION_GENERATOR, 12)
}

/// The format whose codeword is within three bits of `word`, the fifteen
/// bits read.
pub(crate) fn corrected_format(word: u32) -> Option<Format> {
    nearest_format(word).map(|(format, _)| format)
}

/// The format whose codeword is within three bits of `word`, and how many
/// bits it differs by. The codewords lie at least seven bits apart, so at
/// most one is that near.
fn nearest_format(word: u32) -> Option<(Format, u32)> {
    (0..32_u8)
        .map(|data| Format {
            level: ErrorCorrectionLevel::of_bits(data >> 3),
            mask: data & 0b111,
        })
        .map(|format| (format, (format_codeword(format) ^ word).count_ones()))
        .find(|(_, distance)| *distance <= CORRECTABLE)
}

/// The version from 7 to 40 whose codeword is within three bits of
/// `word`, the eighteen bits read.
pub(crate) fn corrected_version(word: u32) -> Option<u8> {
    (FIRST_WITH_VERSION..=versions::HIGHEST)
        .find(|version| (version_codeword(*version) ^ word).count_ones() <= CORRECTABLE)
}

/// Where the bits of the two copies of the format information lie in a
/// symbol of `side` modules a side (section 7.9.1, figure 25), each bit's
/// row and column, the least significant bit first: the first copy down
/// column 8 past the timing pattern, then left along row 8; the second
/// along row 8 from the right edge, then up column 8 from the bottom.
pub(crate) fn format_places(side: usize) -> [[(usize, usize); 15]; 2] {
    const COLUMNS: [usize; 15] = [8, 8, 8, 8, 8, 8, 8, 8, 7, 5, 4, 3, 2, 1, 0];
    const ROWS: [usize; 15] = [0, 1, 2, 3, 4, 5, 7, 8, 8, 8, 8, 8, 8, 8, 8];
    let first = std::array::from_fn(|bit| (ROWS[bit], COLUMNS[bit]));
    let second = std::array::from_fn(|bit| {
        if bit < 8 {
            (8, side.saturating_sub(1 + bit))
        } else {
            ((side + bit).saturating_sub(15), 8)
        }
    });
    [first, second]
}

/// Where the bits of the two blocks of version information lie in a
/// symbol of `side` modules a side (section 7.10, figure 27), the least
/// significant bit first: bit i in row i / 3 and column side - 11 + i % 3
/// of the block beside the top right finder pattern, and the transpose in
/// the block above the bottom left one.
pub(crate) fn version_places(side: usize) -> [[(usize, usize); 18]; 2] {
    let above_left = side.saturating_sub(11);
    let first = std::array::from_fn(|bit| (bit / 3, above_left + bit % 3));
    [first, first.map(|(row, column)| (column, row))]
}

/// The word the modules of `matrix` at `places` spell, the first place
/// its least significant bit.
fn word(matrix: &Matrix, places: &[(usize, usize)]) -> u32 {
    places
        .iter()
        .zip(0..)
        .fold(0, |word, ((row, column), bit)| {
            word | (u32::from(matrix.is_dark(*row, *column)) << bit)
        })
}

/// The formats `matrix` may have, read from its two copies -- the one
/// around the top left finder pattern, the one split between the other
/// two --, each within correction: the copy nearer a format's codeword
/// first, the first copy where both are as near, and the other copy's
/// where it reads another; none where neither is within correction. A
/// copy sampled amiss may lie nearer another codeword than the true copy
/// lies to its own, so the reader tries both.
pub(crate) fn formats(matrix: &Matrix) -> Vec<Format> {
    let [first, second] = format_places(matrix.side());
    let mut read: Vec<(Format, u32)> = [first, second]
        .iter()
        .filter_map(|places| nearest_format(word(matrix, places)))
        .collect();
    // A stable sort: the nearer copy first, the first where both are as
    // near.
    read.sort_by_key(|(_, distance)| *distance);
    read.dedup_by_key(|(format, _)| *format);
    read.into_iter().map(|(format, _)| format).collect()
}

/// The version the version information of `matrix` names, read from the
/// block beside the top right finder pattern and, where that is beyond
/// correction, from the block above the bottom left one; `None` where
/// neither reads.
pub(crate) fn version(matrix: &Matrix) -> Option<u8> {
    let [first, second] = version_places(matrix.side());
    corrected_version(word(matrix, &first)).or_else(|| corrected_version(word(matrix, &second)))
}

#[cfg(test)]
mod tests {
    use super::{
        FIRST_WITH_VERSION, Format, corrected_format, corrected_version, format_codeword,
        format_places, formats, version, version_codeword, version_places,
    };
    use crate::ErrorCorrectionLevel;
    use crate::matrix::Matrix;
    use crate::versions;

    /// Verifies: REQ-QR-3. Technique: partition, exhaustive. Oracle: specification.
    #[test]
    fn the_format_codewords_are_those_of_annex_c() {
        // ISO/IEC 18004:2015 annex C: L with mask 0 is 111011111000100,
        // and M with mask 0, whose five bits are all nought, the mask
        // itself.
        let low = Format {
            level: ErrorCorrectionLevel::Low,
            mask: 0,
        };
        assert_eq!(format_codeword(low), 0b111_0111_1100_0100);
        let medium = Format {
            level: ErrorCorrectionLevel::Medium,
            mask: 0,
        };
        assert_eq!(format_codeword(medium), 0b101_0100_0001_0010);
    }

    /// Verifies: REQ-QR-3. Technique: partition, exhaustive. Oracle: specification.
    #[test]
    fn the_version_codewords_are_those_of_annex_d() {
        // Table D.1: versions 7, 21 and 40.
        assert_eq!(version_codeword(7), 0x07C94);
        assert_eq!(version_codeword(21), 0x15683);
        assert_eq!(version_codeword(40), 0x28C69);
    }

    /// Verifies: REQ-QR-3. Technique: partition, exhaustive. Oracle: specification.
    #[test]
    fn every_format_reads_back_with_up_to_three_bits_wrong() {
        for data in 0..32_u8 {
            let written = Format {
                level: ErrorCorrectionLevel::of_bits(data >> 3),
                mask: data & 7,
            };
            let codeword = format_codeword(written);
            assert_eq!(corrected_format(codeword), Some(written));
            assert_eq!(
                corrected_format(codeword ^ 0b100_0000_0010_0001),
                Some(written),
                "three bits wrong"
            );
        }
    }

    /// Verifies: REQ-QR-3. Technique: partition, exhaustive. Oracle: specification.
    #[test]
    fn a_format_four_bits_from_any_codeword_is_unreadable() {
        // Four bits off the codeword of L with mask 0; the nearest other
        // codewords are farther still.
        let word = format_codeword(Format {
            level: ErrorCorrectionLevel::Low,
            mask: 0,
        }) ^ 0b000_0000_0000_1111;
        let nearest = (0..32_u8)
            .map(|data| {
                (format_codeword(Format {
                    level: ErrorCorrectionLevel::of_bits(data >> 3),
                    mask: data & 7,
                }) ^ word)
                    .count_ones()
            })
            .min();
        assert_eq!(nearest, Some(4));
        assert_eq!(corrected_format(word), None);
    }

    /// Verifies: REQ-QR-3. Technique: partition, exhaustive. Oracle: specification.
    #[test]
    fn every_version_reads_back_with_up_to_three_bits_wrong_and_not_with_four() {
        for number in FIRST_WITH_VERSION..=versions::HIGHEST {
            let codeword = version_codeword(number);
            assert_eq!(corrected_version(codeword), Some(number));
            assert_eq!(
                corrected_version(codeword ^ 0b10_0000_0100_0000_0001),
                Some(number)
            );
        }
        assert_eq!(corrected_version(version_codeword(7) ^ 0b1111), None);
        assert_eq!(
            corrected_version(version_codeword(6)),
            None,
            "version 6 carries no version information"
        );
    }

    /// A matrix of version `number`'s side, its format and version
    /// information written where the standard puts them, the first copies
    /// spoiled where `spoil` says.
    fn written(number: u8, written: Format, spoil: bool) -> Matrix {
        let side = versions::side(number);
        let mut modules = vec![false; side * side];
        let mut set = |row: usize, column: usize, dark: bool| modules[row * side + column] = dark;
        let word = format_codeword(written);
        let [first, second] = format_places(side);
        for bit in 0..15 {
            let dark = word & (1 << bit) != 0;
            set(first[bit].0, first[bit].1, dark != (spoil && bit < 4));
            set(second[bit].0, second[bit].1, dark);
        }
        if number >= FIRST_WITH_VERSION {
            let word = version_codeword(number);
            let [first, second] = version_places(side);
            for bit in 0..18 {
                let dark = word & (1 << bit) != 0;
                set(first[bit].0, first[bit].1, dark != (spoil && bit < 4));
                set(second[bit].0, second[bit].1, dark);
            }
        }
        Matrix::new(side, modules)
    }

    /// Verifies: REQ-QR-3. Technique: partition, exhaustive. Oracle: specification.
    #[test]
    fn the_format_is_read_from_either_copy() {
        let expected = Format {
            level: ErrorCorrectionLevel::Quartile,
            mask: 3,
        };
        let format = |matrix: &Matrix| formats(matrix).first().copied();
        assert_eq!(format(&written(1, expected, false)), Some(expected));
        assert_eq!(
            format(&written(1, expected, true)),
            Some(expected),
            "the second copy"
        );
        assert_eq!(format(&Matrix::new(21, vec![true; 21 * 21])), None);
    }

    /// Verifies: REQ-QR-3, REQ-QR-4. Technique: partition. Oracle:
    /// specification (ISO/IEC 18004:2015 7.9.2: the codeword nearest the
    /// bits read).
    #[test]
    fn of_two_copies_the_one_nearer_a_codeword_is_tried_first() {
        let expected = Format {
            level: ErrorCorrectionLevel::High,
            mask: 6,
        };
        let other = Format {
            level: ErrorCorrectionLevel::Low,
            mask: 1,
        };
        // The first copy three bits from another format -- within its
        // correction --, the second exact; then the first one bit off and
        // the second three.
        let side = 21;
        let matrix = |first: u32, second: u32| {
            let mut modules = vec![false; side * side];
            let [first_places, second_places] = format_places(side);
            for (places, word) in [(first_places, first), (second_places, second)] {
                for (bit, (row, column)) in places.iter().enumerate() {
                    modules[row * side + column] = word & (1 << bit) != 0;
                }
            }
            Matrix::new(side, modules)
        };
        let (word, wrong) = (format_codeword(expected), format_codeword(other));
        assert_eq!(formats(&matrix(wrong ^ 0b111, word)), [expected, other]);
        assert_eq!(formats(&matrix(word ^ 1, wrong ^ 0b111)), [expected, other]);
        assert_eq!(
            formats(&matrix(word, word ^ 0b11)),
            [expected],
            "one format, once"
        );
    }

    /// Verifies: REQ-QR-3. Technique: partition, exhaustive. Oracle: specification.
    #[test]
    fn the_version_is_read_from_either_block() {
        let any = Format {
            level: ErrorCorrectionLevel::Low,
            mask: 0,
        };
        assert_eq!(version(&written(7, any, false)), Some(7));
        assert_eq!(
            version(&written(32, any, true)),
            Some(32),
            "the bottom left block"
        );
        assert_eq!(
            version(&written(3, any, false)),
            None,
            "no version information below 7"
        );
        assert_eq!(version(&Matrix::new(5, Vec::new())), None, "no room for it");
    }

    /// Verifies: REQ-QR-9. Technique: boundary. Oracle: specification.
    #[test]
    fn the_information_lies_where_figures_twenty_five_and_twenty_seven_put_it() {
        // Version 1, 21 modules a side: the first copy's bits 0, 6, 7, 8
        // and 14 at the ends of its two arms and around the corner, the
        // second's 0 and 7 along row 8 and 8 and 14 up column 8, just
        // below the dark module at (13, 8).
        let [first, second] = format_places(21);
        let ends = [0, 5, 6, 7, 8, 14].map(|bit| first[bit]);
        assert_eq!(ends, [(0, 8), (5, 8), (7, 8), (8, 8), (8, 7), (8, 0)]);
        let ends = [0, 7, 8, 14].map(|bit| second[bit]);
        assert_eq!(ends, [(8, 20), (8, 13), (14, 8), (20, 8)]);
        // Version 7, 45 modules a side: bit 0 at the top right block's
        // top left, bit 17 at its bottom right; the other block the
        // transpose.
        let [first, second] = version_places(45);
        assert_eq!((first[0], first[2], first[17]), ((0, 34), (0, 36), (5, 36)));
        assert_eq!((second[0], second[17]), ((34, 0), (36, 5)));
    }
}
