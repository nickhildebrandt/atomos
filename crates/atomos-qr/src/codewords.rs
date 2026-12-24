// SPDX-License-Identifier: Apache-2.0
//
// From rqrr 0.11.0's `read_data`, `reserved_cell`, `mask_bit` and
// `codestream_ecc` by WanzenBug, under the MIT licence, and quirc's
// `decode.c` by Daniel Beer, under the ISC licence, whose notices are in
// this crate's ATTRIBUTION.md: the placement, the masks and the
// deinterleaving are theirs; the codewords held to the version's count
// rather than a fixed buffer of the largest are atomos's own.

//! A symbol's codewords (ISO/IEC 18004:2015 sections 7.7 and 7.8): read
//! from its modules two columns at a time, up and down from the bottom
//! right, past every function pattern, the data mask undone; and its data
//! codewords, its blocks taken apart and each corrected.

use crate::Error;
use crate::format::{FIRST_WITH_VERSION, Format};
use crate::matrix::Matrix;
use crate::reed_solomon;
use crate::versions::{self, Version};

/// Whether data mask `mask` inverts the module in `row` and `column`
/// (table 10).
pub(crate) fn is_masked(mask: u8, row: usize, column: usize) -> bool {
    let product = row * column;
    match mask & 0b111 {
        0 => (row + column).is_multiple_of(2),
        1 => row.is_multiple_of(2),
        2 => column.is_multiple_of(3),
        3 => (row + column).is_multiple_of(3),
        4 => (row / 2 + column / 3).is_multiple_of(2),
        5 => product % 2 + product % 3 == 0,
        6 => (product % 2 + product % 3).is_multiple_of(2),
        _ => ((row + column) % 2 + product % 3).is_multiple_of(2),
    }
}

/// Whether the module in `row` and `column` of a symbol of `version` is
/// part of a function pattern -- a finder pattern and its separator, the
/// format and version information, a timing pattern, an alignment
/// pattern -- rather than of the encoding region.
pub(crate) fn is_function_module(version: u8, row: usize, column: usize) -> bool {
    let side = versions::side(version);
    // The finder patterns with their separators and the format
    // information beside them: nine modules from three of the corners.
    let (top, left) = (row < 9, column < 9);
    let (bottom, right) = (row + 8 >= side, column + 8 >= side);
    let finder_and_format = (top && (left || right)) || (bottom && left);
    let timing = row == 6 || column == 6;
    let version_information = version >= FIRST_WITH_VERSION
        && ((row < 6 && column + 11 >= side) || (row + 11 >= side && column < 6));
    finder_and_format || timing || version_information || is_alignment_module(version, row, column)
}

/// Whether the module is part of an alignment pattern: within two modules
/// of a pair of centres, but the three pairs the finder patterns hold.
fn is_alignment_module(version: u8, row: usize, column: usize) -> bool {
    let centres = versions::version(version).map_or(&[][..], |held| held.alignment);
    let near = |place: usize| centres.iter().position(|centre| centre.abs_diff(place) < 3);
    let last = centres.len().saturating_sub(1);
    match (near(row), near(column)) {
        (Some(row), Some(column)) => ![(0, 0), (0, last), (last, 0)].contains(&(row, column)),
        _ => false,
    }
}

/// The modules of a symbol of `version` that hold its codewords and
/// remainder bits, in the order the standard places them (section 7.7.3):
/// two columns at a time from the bottom right, upward and downward in
/// turn, the right module of a row before the left, the vertical timing
/// pattern's column passed over, and every function module. The reader
/// reads its codewords along it, and the writer draws them.
pub(crate) fn placement(version: u8) -> impl Iterator<Item = (usize, usize)> {
    let side = versions::side(version);
    (0..side / 2)
        .flat_map(move |pair| {
            // The right column of the pair; left of the vertical timing
            // pattern, one column further left. A side is odd, so the
            // last pair's right column is 2, taken as 1.
            let right = side - 1 - 2 * pair;
            let right = if right <= 6 { right - 1 } else { right };
            (0..side).flat_map(move |step| {
                let row = if pair % 2 == 0 { side - 1 - step } else { step };
                [(row, right), (row, right - 1)]
            })
        })
        .filter(move |&(row, column)| !is_function_module(version, row, column))
}

/// The codewords of `matrix`, a symbol of `version` with the data mask
/// `mask`: its encoding region read in the order the standard places it,
/// eight modules a codeword, at most `count`, the remainder bits left
/// over.
pub(crate) fn read(matrix: &Matrix, version: u8, mask: u8, count: usize) -> Vec<u8> {
    let bits: Vec<bool> = placement(version)
        .take(count * 8)
        .map(|(row, column)| matrix.is_dark(row, column) != is_masked(mask, row, column))
        .collect();
    bits.as_chunks::<8>()
        .0
        .iter()
        .map(|byte| {
            byte.iter()
                .fold(0, |value, bit| (value << 1) | u8::from(*bit))
        })
        .collect()
}

/// The data codewords of a symbol, `version` and `held` its number and
/// version, at `format`, `codewords` its codewords in the order read: the
/// blocks taken apart -- every block's first data codeword, then every
/// block's second, and so on, the long blocks' last after the short blocks
/// ran out, then their error correction codewords alike -- each corrected
/// within the version's capacity at its level, and their data put end to
/// end; with the number of codewords corrected in all blocks.
///
/// # Errors
///
/// [`Error::Uncorrectable`] where a block holds more errors than it
/// corrects.
pub(crate) fn data(
    held: &Version,
    version: u8,
    format: Format,
    codewords: &[u8],
) -> Result<Corrected, Error> {
    let capacity = versions::correction_capacity(version, format.level).ok_or(Error::Format)?;
    let short = held.blocks(format.level);
    let long_blocks = held.long_blocks(format.level);
    let blocks = short.short_count + long_blocks;
    let parity = short.parity();
    let parity_start = short.data * blocks + long_blocks;
    let codeword = |place: usize| codewords.get(place).copied().unwrap_or(0);
    let mut data = Vec::with_capacity(held.data_codewords(format.level));
    let mut corrected = 0;
    for block_index in 0..blocks {
        let is_long = block_index >= short.short_count;
        let data_length = short.data + usize::from(is_long);
        let mut block: Vec<u8> = (0..short.data)
            .map(|place| codeword(place * blocks + block_index))
            .collect();
        if is_long {
            block.push(codeword(
                short.data * blocks + block_index - short.short_count,
            ));
        }
        block
            .extend((0..parity).map(|place| codeword(parity_start + place * blocks + block_index)));
        corrected += reed_solomon::corrected(&mut block, parity, capacity)?;
        data.extend_from_slice(&block[..data_length]);
    }
    Ok(Corrected { data, corrected })
}

/// A symbol's data codewords, corrected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Corrected {
    /// The data codewords of every block, end to end.
    pub(crate) data: Vec<u8>,
    /// How many codewords of all blocks were in error and corrected.
    pub(crate) corrected: usize,
}

#[cfg(test)]
mod tests {
    use super::{Corrected, data, is_alignment_module, is_function_module, is_masked, read};
    use crate::encode::parity;
    use crate::format::Format;
    use crate::matrix::Matrix;
    use crate::versions;
    use crate::{Error, ErrorCorrectionLevel};

    /// The mask's pattern over the top left seven by seven modules, as
    /// table 10 draws it: `1` inverted.
    fn pattern(mask: u8) -> Vec<String> {
        (0..7)
            .map(|row| {
                (0..7)
                    .map(|column| {
                        if is_masked(mask, row, column) {
                            '1'
                        } else {
                            '0'
                        }
                    })
                    .collect()
            })
            .collect()
    }

    /// Verifies: REQ-QR-3. Technique: partition, exhaustive. Oracle: specification.
    #[test]
    fn each_data_mask_inverts_the_modules_of_table_ten() {
        assert_eq!(pattern(0)[..2], ["1010101", "0101010"]);
        assert_eq!(pattern(1)[..2], ["1111111", "0000000"]);
        assert_eq!(pattern(2)[0], "1001001");
        assert_eq!(pattern(3)[..3], ["1001001", "0010010", "0100100"]);
        assert_eq!(pattern(4)[..3], ["1110001", "1110001", "0001110"]);
        assert_eq!(
            pattern(5)[..4],
            ["1111111", "1000001", "1001001", "1010101"]
        );
        assert_eq!(
            pattern(6)[..4],
            ["1111111", "1110001", "1101101", "1010101"]
        );
        assert_eq!(pattern(7)[..3], ["1010101", "0001110", "1000111"]);
    }

    /// Verifies: REQ-QR-3. Technique: partition, exhaustive. Oracle: specification.
    #[test]
    fn the_encoding_region_holds_the_codewords_and_the_remainder_bits() {
        // ISO/IEC 18004:2015 table 1: the remainder bits of each version.
        let remainder = |version: u8| match version {
            2..=6 => 7,
            14..=20 | 28..=34 => 3,
            21..=27 => 4,
            _ => 0,
        };
        for version in 1..=versions::HIGHEST {
            let side = versions::side(version);
            let mut modules = 0;
            for row in 0..side {
                for column in 0..side {
                    modules += usize::from(!is_function_module(version, row, column));
                }
            }
            let codewords = versions::version(version).expect("a version").codewords;
            assert_eq!(
                modules,
                codewords * 8 + remainder(version),
                "version {version}"
            );
        }
    }

    /// Verifies: REQ-QR-3. Technique: partition, exhaustive. Oracle: specification.
    #[test]
    fn the_alignment_patterns_skip_the_finder_corners() {
        // Version 7: centres 6, 22 and 38; none at (6, 6), (6, 38) or
        // (38, 6), where the finder patterns are, and one at every other
        // pair -- on the timing patterns too.
        for (row, column) in [(6, 6), (6, 38), (38, 6)] {
            assert!(!is_alignment_module(7, row, column), "({row}, {column})");
        }
        for (row, column) in [(22, 22), (38, 38), (6, 22), (22, 6), (38, 22)] {
            assert!(is_alignment_module(7, row, column), "({row}, {column})");
        }
        assert!(is_alignment_module(7, 20, 24), "the pattern's corner");
        assert!(!is_alignment_module(7, 19, 22), "just outside it");
        assert!(!is_alignment_module(1, 10, 10), "version 1 has none");
        assert!(
            is_function_module(7, 24, 20),
            "an alignment module is a function module"
        );
    }

    /// Verifies: REQ-QR-3. Technique: partition, exhaustive. Oracle: specification.
    #[test]
    fn the_codewords_are_read_in_two_columns_up_and_down() {
        // A version 1 symbol, mask 1, dark wherever the mask is: the
        // codewords read are all nought.
        let side = 21;
        let modules: Vec<bool> = (0..side * side)
            .map(|place| is_masked(1, place / side, place % side))
            .collect();
        let matrix = Matrix::new(side, modules);
        assert_eq!(read(&matrix, 1, 1, 26), vec![0; 26]);
        // Light but for the bottom right module and the one to its left:
        // the first codeword is read from (20, 20), (20, 19), (19, 20),
        // (19, 19), (18, 20), (18, 19), (17, 20) and (17, 19), the even
        // rows inverted by the mask.
        let mut modules = vec![false; side * side];
        modules[side * side - 1] = true;
        modules[side * side - 2] = true;
        let read_back = read(&Matrix::new(side, modules), 1, 1, 26);
        assert_eq!(read_back[0], 0b0000_1100);
        assert_eq!(read_back.len(), 26, "no more than the version's codewords");
    }

    /// Verifies: REQ-QR-3. Technique: partition, exhaustive. Oracle: specification.
    #[test]
    fn interleaved_blocks_are_taken_apart_and_corrected() {
        // Version 5 at Q: two short blocks of 15 data codewords and two
        // long of 16, each with 18 error correction codewords.
        let held = versions::version(5).expect("version 5");
        let format = Format {
            level: ErrorCorrectionLevel::Quartile,
            mask: 0,
        };
        let lengths = [15, 15, 16, 16];
        let blocks: Vec<Vec<u8>> = lengths
            .iter()
            .enumerate()
            .map(|(index, length)| {
                (0..*length)
                    .map(|place| u8::try_from(index * 40 + place).expect("a byte"))
                    .collect()
            })
            .collect();
        let parities: Vec<Vec<u8>> = blocks.iter().map(|block| parity(block, 18)).collect();
        let mut interleaved = Vec::new();
        for place in 0..16 {
            interleaved.extend(blocks.iter().filter_map(|block| block.get(place)));
        }
        for place in 0..18 {
            interleaved.extend(parities.iter().map(|parity| parity[place]));
        }
        assert_eq!(interleaved.len(), held.codewords);
        let expected: Vec<u8> = blocks.concat();
        assert_eq!(
            data(held, 5, format, &interleaved),
            Ok(Corrected {
                data: expected.clone(),
                corrected: 0
            })
        );
        // Eighteen error correction codewords correct nine errors in the
        // last long block, and not ten.
        let mut damaged = interleaved.clone();
        for place in 0..9 {
            damaged[place * 4 + 3] ^= 0xFF;
        }
        assert_eq!(
            data(held, 5, format, &damaged),
            Ok(Corrected {
                data: expected,
                corrected: 9
            }),
            "nine errors are corrected"
        );
        damaged[9 * 4 + 3] ^= 0xFF;
        assert_eq!(data(held, 5, format, &damaged), Err(Error::Uncorrectable));
    }

    /// Verifies: REQ-QR-3. Technique: partition, exhaustive. Oracle: specification.
    #[test]
    fn every_version_and_level_takes_apart_exactly_its_codewords() {
        for version in 1..=versions::HIGHEST {
            let held = versions::version(version).expect("a version");
            for level in [
                ErrorCorrectionLevel::Low,
                ErrorCorrectionLevel::Medium,
                ErrorCorrectionLevel::Quartile,
                ErrorCorrectionLevel::High,
            ] {
                let short = held.blocks(level);
                let blocks = short.short_count + held.long_blocks(level);
                // Every block of nought data and parity is a codeword.
                let taken = data(
                    held,
                    version,
                    Format { level, mask: 0 },
                    &vec![0; held.codewords],
                );
                assert_eq!(
                    taken.map(|taken| taken.data.len()),
                    Ok(held.data_codewords(level)),
                    "version {version} at {level}"
                );
                assert_eq!(
                    short.parity() * blocks + held.data_codewords(level),
                    held.codewords
                );
            }
        }
    }
}
