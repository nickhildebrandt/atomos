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

use crate::EccLevel;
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
    pub(crate) ecc: EccLevel,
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
    let data = (u32::from(format.ecc.bits()) << 3) | u32::from(format.mask & 0b111);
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
    (0..32_u8)
        .map(|data| Format {
            ecc: EccLevel::of_bits(data >> 3),
            mask: data & 0b111,
        })
        .find(|format| (format_codeword(*format) ^ word).count_ones() <= CORRECTABLE)
}

/// The version from 7 to 40 whose codeword is within three bits of
/// `word`, the eighteen bits read.
pub(crate) fn corrected_version(word: u32) -> Option<u8> {
    (FIRST_WITH_VERSION..=versions::HIGHEST)
        .find(|version| (version_codeword(*version) ^ word).count_ones() <= CORRECTABLE)
}

/// The format of `matrix`, read from the copy around the top left finder
/// pattern and, where that is beyond correction, from the copy split
/// between the other two.
pub(crate) fn format(matrix: &Matrix) -> Option<Format> {
    // Bit i of the first copy, least significant first: down column 8,
    // past the timing pattern, then left along row 8.
    const COLUMNS: [usize; 15] = [8, 8, 8, 8, 8, 8, 8, 8, 7, 5, 4, 3, 2, 1, 0];
    const ROWS: [usize; 15] = [0, 1, 2, 3, 4, 5, 7, 8, 8, 8, 8, 8, 8, 8, 8];
    let first = COLUMNS
        .iter()
        .zip(ROWS)
        .enumerate()
        .fold(0, |word, (bit, (column, row))| {
            word | (u32::from(matrix.is_dark(row, *column)) << bit)
        });
    corrected_format(first).or_else(|| {
        // The second copy, most significant first: up column 8 from the
        // bottom, then along row 8 to the right edge.
        let side = matrix.side();
        let up = (0..7).map(|offset| (side - 1 - offset, 8));
        let along = (0..8).map(|offset| (8, side - 8 + offset));
        let second = up.chain(along).fold(0, |word, (row, column)| {
            (word << 1) | u32::from(matrix.is_dark(row, column))
        });
        corrected_format(second)
    })
}

/// The version the version information of `matrix` names, read from the
/// block beside the top right finder pattern and, where that is beyond
/// correction, from the block above the bottom left one; `None` where
/// neither reads.
pub(crate) fn version(matrix: &Matrix) -> Option<u8> {
    let side = matrix.side();
    let above_left = side.checked_sub(11)?;
    // Bit i lies in row i / 3 and column side - 11 + i % 3 of the one
    // block, the other the transpose.
    let word = |transposed: bool| {
        (0..18).fold(0, |word, bit: usize| {
            let (row, column) = (bit / 3, above_left + bit % 3);
            let dark = if transposed {
                matrix.is_dark(column, row)
            } else {
                matrix.is_dark(row, column)
            };
            word | (u32::from(dark) << bit)
        })
    };
    corrected_version(word(false)).or_else(|| corrected_version(word(true)))
}

#[cfg(test)]
mod tests {
    use super::{
        FIRST_WITH_VERSION, Format, corrected_format, corrected_version, format, format_codeword,
        version, version_codeword,
    };
    use crate::EccLevel;
    use crate::matrix::Matrix;
    use crate::versions;

    #[test]
    fn the_format_codewords_are_those_of_annex_c() {
        // ISO/IEC 18004:2015 annex C: L with mask 0 is 111011111000100,
        // and M with mask 0, whose five bits are all nought, the mask
        // itself.
        let low = Format {
            ecc: EccLevel::Low,
            mask: 0,
        };
        assert_eq!(format_codeword(low), 0b111_0111_1100_0100);
        let medium = Format {
            ecc: EccLevel::Medium,
            mask: 0,
        };
        assert_eq!(format_codeword(medium), 0b101_0100_0001_0010);
    }

    #[test]
    fn the_version_codewords_are_those_of_annex_d() {
        // Table D.1: versions 7, 21 and 40.
        assert_eq!(version_codeword(7), 0x07C94);
        assert_eq!(version_codeword(21), 0x15683);
        assert_eq!(version_codeword(40), 0x28C69);
    }

    #[test]
    fn every_format_reads_back_with_up_to_three_bits_wrong() {
        for data in 0..32_u8 {
            let written = Format {
                ecc: EccLevel::of_bits(data >> 3),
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

    #[test]
    fn a_format_four_bits_from_any_codeword_is_unreadable() {
        // Four bits off the codeword of L with mask 0; the nearest other
        // codewords are farther still.
        let word = format_codeword(Format {
            ecc: EccLevel::Low,
            mask: 0,
        }) ^ 0b000_0000_0000_1111;
        let nearest = (0..32_u8)
            .map(|data| {
                (format_codeword(Format {
                    ecc: EccLevel::of_bits(data >> 3),
                    mask: data & 7,
                }) ^ word)
                    .count_ones()
            })
            .min();
        assert_eq!(nearest, Some(4));
        assert_eq!(corrected_format(word), None);
    }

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
        let columns = [8, 8, 8, 8, 8, 8, 8, 8, 7, 5, 4, 3, 2, 1, 0];
        let rows = [0, 1, 2, 3, 4, 5, 7, 8, 8, 8, 8, 8, 8, 8, 8];
        for bit in 0..15 {
            let dark = word & (1 << bit) != 0;
            set(rows[bit], columns[bit], dark != (spoil && bit < 4));
            let place = if bit < 8 {
                (8, side - 1 - bit)
            } else {
                (side - 15 + bit, 8)
            };
            set(place.0, place.1, dark);
        }
        if number >= FIRST_WITH_VERSION {
            let word = version_codeword(number);
            for bit in 0..18 {
                let dark = word & (1 << bit) != 0;
                set(bit / 3, side - 11 + bit % 3, dark != (spoil && bit < 4));
                set(side - 11 + bit % 3, bit / 3, dark);
            }
        }
        Matrix::new(side, modules)
    }

    #[test]
    fn the_format_is_read_from_either_copy() {
        let expected = Format {
            ecc: EccLevel::Quartile,
            mask: 3,
        };
        assert_eq!(format(&written(1, expected, false)), Some(expected));
        assert_eq!(
            format(&written(1, expected, true)),
            Some(expected),
            "the second copy"
        );
        assert_eq!(format(&Matrix::new(21, vec![true; 21 * 21])), None);
    }

    #[test]
    fn the_version_is_read_from_either_block() {
        let any = Format {
            ecc: EccLevel::Low,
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
}
