// SPDX-License-Identifier: Apache-2.0
//
// From hayro-ccitt's `tables.rs` at upstream commit abc33a272 by Laurenz
// Stampfl and the hayro authors, under Apache-2.0 OR MIT (ATTRIBUTION.md);
// the codes written as T.4 prints them, the lookups built once at run
// time without casts and the names are atomos's own. The codes are written
// by hand from T.4's tables; generating them from a source the repository
// holds (CONTRIBUTING section 5 rule 7) is roadmap M22.404.

//! The run-length codes of ITU-T T.4 tables 2 and 3 (terminating and
//! make-up codes of each colour, and the make-up codes both share), and the
//! lookup tables built from them once, when first read.
//!
//! A lookup table is read with the next [`LOOKUP_BITS`] bits of the data:
//! its entry holds the code's length in bits in its upper bits and the run
//! it stands for in its lower 12, or, where the bits begin no code,
//! [`LOOKUP_INVALID`] and one bit more than the longest prefix of a code
//! they share, so that the reader moves past the bits that could still
//! have been a code.

use std::sync::LazyLock;

/// The bits a lookup table is read with: the longest code, 13 bits.
pub(crate) const LOOKUP_BITS: u32 = 13;

/// The entries of a lookup table.
const LOOKUP_SIZE: usize = 1 << LOOKUP_BITS;

/// The run of an entry whose bits begin no code.
pub(crate) const LOOKUP_INVALID: u32 = 0xFFF;

/// A code: the run it stands for, and its bits as T.4 prints them.
type Code = (u32, &'static str);

/// T.4 table 2: the terminating codes of white runs, 0 to 63.
const WHITE_TERMINATING: [Code; 64] = [
    (0, "00110101"),
    (1, "000111"),
    (2, "0111"),
    (3, "1000"),
    (4, "1011"),
    (5, "1100"),
    (6, "1110"),
    (7, "1111"),
    (8, "10011"),
    (9, "10100"),
    (10, "00111"),
    (11, "01000"),
    (12, "001000"),
    (13, "000011"),
    (14, "110100"),
    (15, "110101"),
    (16, "101010"),
    (17, "101011"),
    (18, "0100111"),
    (19, "0001100"),
    (20, "0001000"),
    (21, "0010111"),
    (22, "0000011"),
    (23, "0000100"),
    (24, "0101000"),
    (25, "0101011"),
    (26, "0010011"),
    (27, "0100100"),
    (28, "0011000"),
    (29, "00000010"),
    (30, "00000011"),
    (31, "00011010"),
    (32, "00011011"),
    (33, "00010010"),
    (34, "00010011"),
    (35, "00010100"),
    (36, "00010101"),
    (37, "00010110"),
    (38, "00010111"),
    (39, "00101000"),
    (40, "00101001"),
    (41, "00101010"),
    (42, "00101011"),
    (43, "00101100"),
    (44, "00101101"),
    (45, "00000100"),
    (46, "00000101"),
    (47, "00001010"),
    (48, "00001011"),
    (49, "01010010"),
    (50, "01010011"),
    (51, "01010100"),
    (52, "01010101"),
    (53, "00100100"),
    (54, "00100101"),
    (55, "01011000"),
    (56, "01011001"),
    (57, "01011010"),
    (58, "01011011"),
    (59, "01001010"),
    (60, "01001011"),
    (61, "00110010"),
    (62, "00110011"),
    (63, "00110100"),
];

/// T.4 table 3: the make-up codes of white runs, 64 to 1728.
const WHITE_MAKEUP: [Code; 27] = [
    (64, "11011"),
    (128, "10010"),
    (192, "010111"),
    (256, "0110111"),
    (320, "00110110"),
    (384, "00110111"),
    (448, "01100100"),
    (512, "01100101"),
    (576, "01101000"),
    (640, "01100111"),
    (704, "011001100"),
    (768, "011001101"),
    (832, "011010010"),
    (896, "011010011"),
    (960, "011010100"),
    (1024, "011010101"),
    (1088, "011010110"),
    (1152, "011010111"),
    (1216, "011011000"),
    (1280, "011011001"),
    (1344, "011011010"),
    (1408, "011011011"),
    (1472, "010011000"),
    (1536, "010011001"),
    (1600, "010011010"),
    (1664, "011000"),
    (1728, "010011011"),
];

/// T.4 table 2: the terminating codes of black runs, 0 to 63.
const BLACK_TERMINATING: [Code; 64] = [
    (0, "0000110111"),
    (1, "010"),
    (2, "11"),
    (3, "10"),
    (4, "011"),
    (5, "0011"),
    (6, "0010"),
    (7, "00011"),
    (8, "000101"),
    (9, "000100"),
    (10, "0000100"),
    (11, "0000101"),
    (12, "0000111"),
    (13, "00000100"),
    (14, "00000111"),
    (15, "000011000"),
    (16, "0000010111"),
    (17, "0000011000"),
    (18, "0000001000"),
    (19, "00001100111"),
    (20, "00001101000"),
    (21, "00001101100"),
    (22, "00000110111"),
    (23, "00000101000"),
    (24, "00000010111"),
    (25, "00000011000"),
    (26, "000011001010"),
    (27, "000011001011"),
    (28, "000011001100"),
    (29, "000011001101"),
    (30, "000001101000"),
    (31, "000001101001"),
    (32, "000001101010"),
    (33, "000001101011"),
    (34, "000011010010"),
    (35, "000011010011"),
    (36, "000011010100"),
    (37, "000011010101"),
    (38, "000011010110"),
    (39, "000011010111"),
    (40, "000001101100"),
    (41, "000001101101"),
    (42, "000011011010"),
    (43, "000011011011"),
    (44, "000001010100"),
    (45, "000001010101"),
    (46, "000001010110"),
    (47, "000001010111"),
    (48, "000001100100"),
    (49, "000001100101"),
    (50, "000001010010"),
    (51, "000001010011"),
    (52, "000000100100"),
    (53, "000000110111"),
    (54, "000000111000"),
    (55, "000000100111"),
    (56, "000000101000"),
    (57, "000001011000"),
    (58, "000001011001"),
    (59, "000000101011"),
    (60, "000000101100"),
    (61, "000001011010"),
    (62, "000001100110"),
    (63, "000001100111"),
];

/// T.4 table 3: the make-up codes of black runs, 64 to 1728.
const BLACK_MAKEUP: [Code; 27] = [
    (64, "0000001111"),
    (128, "000011001000"),
    (192, "000011001001"),
    (256, "000001011011"),
    (320, "000000110011"),
    (384, "000000110100"),
    (448, "000000110101"),
    (512, "0000001101100"),
    (576, "0000001101101"),
    (640, "0000001001010"),
    (704, "0000001001011"),
    (768, "0000001001100"),
    (832, "0000001001101"),
    (896, "0000001110010"),
    (960, "0000001110011"),
    (1024, "0000001110100"),
    (1088, "0000001110101"),
    (1152, "0000001110110"),
    (1216, "0000001110111"),
    (1280, "0000001010010"),
    (1344, "0000001010011"),
    (1408, "0000001010100"),
    (1472, "0000001010101"),
    (1536, "0000001011010"),
    (1600, "0000001011011"),
    (1664, "0000001100100"),
    (1728, "0000001100101"),
];

/// T.4 table 3: the make-up codes both colours share, 1792 to 2560.
const COMMON_MAKEUP: [Code; 13] = [
    (1792, "00000001000"),
    (1856, "00000001100"),
    (1920, "00000001101"),
    (1984, "000000010010"),
    (2048, "000000010011"),
    (2112, "000000010100"),
    (2176, "000000010101"),
    (2240, "000000010110"),
    (2304, "000000010111"),
    (2368, "000000011100"),
    (2432, "000000011101"),
    (2496, "000000011110"),
    (2560, "000000011111"),
];

/// The lookup table of white runs.
pub(crate) static WHITE_LOOKUP: LazyLock<Vec<u32>> =
    LazyLock::new(|| lookup(&WHITE_TERMINATING, &WHITE_MAKEUP));

/// The lookup table of black runs.
pub(crate) static BLACK_LOOKUP: LazyLock<Vec<u32>> =
    LazyLock::new(|| lookup(&BLACK_TERMINATING, &BLACK_MAKEUP));

/// The lookup table of one colour's codes and the shared make-up codes.
fn lookup(terminating: &[Code], makeup: &[Code]) -> Vec<u32> {
    let codes: Vec<(u32, u32, u32)> = [terminating, makeup, &COMMON_MAKEUP]
        .into_iter()
        .flatten()
        .map(|&(run, bits)| {
            let (length, code) = value(bits);
            (run, length, code)
        })
        .collect();
    let mut lookup = vec![LOOKUP_INVALID; LOOKUP_SIZE];
    for &(run, length, code) in &codes {
        // Every entry whose first `length` bits are the code.
        let shift = LOOKUP_BITS - length;
        let start = usize::try_from(code << shift).unwrap_or(usize::MAX);
        let end = usize::try_from((code + 1) << shift).unwrap_or(usize::MAX);
        lookup
            .get_mut(start..end)
            .unwrap_or_default()
            .fill(run | length << 12);
    }
    for (bits, entry) in (0_u32..).zip(lookup.iter_mut()) {
        if *entry == LOOKUP_INVALID {
            // One bit more than the longest prefix these bits share with
            // any code.
            let longest_prefix = codes
                .iter()
                .map(|&(_, length, code)| {
                    length - ((bits >> (LOOKUP_BITS - length)) ^ code).bit_width()
                })
                .max()
                .unwrap_or(0);
            *entry = LOOKUP_INVALID | (longest_prefix + 1) << 12;
        }
    }
    lookup
}

/// The length and the value of a code written as its bits.
fn value(bits: &str) -> (u32, u32) {
    let value = bits
        .bytes()
        .fold(0, |value, bit| value << 1 | u32::from(bit == b'1'));
    (u32::try_from(bits.len()).unwrap_or(u32::MAX), value)
}

#[cfg(test)]
mod tests {
    use crate::Error;
    use crate::bit_reader::BitReader;
    use crate::tables::{
        BLACK_LOOKUP, BLACK_MAKEUP, BLACK_TERMINATING, COMMON_MAKEUP, Code, WHITE_LOOKUP,
        WHITE_MAKEUP, WHITE_TERMINATING,
    };

    /// The bytes of `written` bits followed by 40 ones.
    fn followed_by_ones(written: &str) -> Vec<u8> {
        let bits: Vec<bool> = written
            .bytes()
            .map(|bit| bit == b'1')
            .chain(std::iter::repeat_n(true, 40))
            .collect();
        bits.chunks(8)
            .map(|chunk| {
                chunk.iter().fold(0, |byte, &bit| byte << 1 | u8::from(bit)) << (8 - chunk.len())
            })
            .collect()
    }

    /// Asserts that every code of `codes` reads through `lookup` as its
    /// run, moving past its bits and no more.
    fn every_code_reads_as_its_run(codes: &[Code], lookup: &[u32]) {
        for &(run, written) in codes {
            let data = followed_by_ones(written);
            let mut reader = BitReader::new(&data);
            assert_eq!(reader.run_code(lookup), Ok(run), "{written}");
            assert_eq!(reader.peek(), u32::MAX, "{written}");
        }
    }

    /// Verifies: REQ-PDF-21. Technique: exhaustive. Oracle: specification.
    /// (Every code of T.4 tables 2 and 3, white, black and shared, read
    /// through its colour's lookup table: its run, its length.)
    #[test]
    fn every_code_of_the_tables_reads_as_its_run() {
        for (codes, lookup) in [
            (&WHITE_TERMINATING[..], &WHITE_LOOKUP),
            (&WHITE_MAKEUP[..], &WHITE_LOOKUP),
            (&COMMON_MAKEUP[..], &WHITE_LOOKUP),
            (&BLACK_TERMINATING[..], &BLACK_LOOKUP),
            (&BLACK_MAKEUP[..], &BLACK_LOOKUP),
            (&COMMON_MAKEUP[..], &BLACK_LOOKUP),
        ] {
            every_code_reads_as_its_run(codes, lookup);
        }
    }

    /// Verifies: REQ-PDF-21. Technique: syntax. Oracle: specification.
    /// (T.4 4.1.2's end of line, eleven zeros and a one, is no run code of
    /// either colour: the reader moves past the zeros a code could still
    /// have begun with -- eight for white, whose longest prefix of zeros is
    /// seven, and eight for black, whose is seven too.)
    #[test]
    fn an_end_of_line_is_no_run_code() {
        for lookup in [&WHITE_LOOKUP, &BLACK_LOOKUP] {
            let data = followed_by_ones("000000000001");
            let mut reader = BitReader::new(&data);
            assert_eq!(reader.run_code(lookup), Err(Error::InvalidCode));
            assert_eq!(reader.peek() >> 28, 0b0001);
        }
    }
}
