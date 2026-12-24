// SPDX-License-Identifier: Apache-2.0
//
// From rqrr 0.11.0's `version_db` by WanzenBug, under the MIT licence, and
// quirc's `version_db.c` by Daniel Beer, under the ISC licence, whose
// notices are in this crate's ATTRIBUTION.md: the numbers are theirs, which
// are ISO/IEC 18004's; the levels in the standard's order, the alignment
// centres without their padding and the accessors are atomos's own.

//! The forty versions of a QR code (ISO/IEC 18004:2015 tables 1 and 9,
//! annex E): how many codewords each holds, how they are cut into blocks at
//! each error correction level, and where its alignment patterns are.

use crate::ErrorCorrectionLevel;

/// The highest version: 177 modules a side.
pub(crate) const HIGHEST: u8 = 40;

/// The blocks of one version at one level. A version's codewords are cut
/// into `short_count` blocks of `codewords` each and, where they do not
/// divide evenly, the rest into blocks one codeword longer, whose one more
/// codeword is data; every block of the two has the same error correction
/// codewords.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Blocks {
    /// The codewords of a short block, data and error correction.
    pub(crate) codewords: usize,
    /// The data codewords of a short block.
    pub(crate) data: usize,
    /// How many blocks are short.
    pub(crate) short_count: usize,
}

impl Blocks {
    /// The blocks of `short_count` of `codewords`, `data` of them data.
    const fn new(codewords: usize, data: usize, short_count: usize) -> Self {
        Self {
            codewords,
            data,
            short_count,
        }
    }

    /// The error correction codewords of every block.
    pub(crate) fn parity(self) -> usize {
        self.codewords - self.data
    }
}

/// One version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Version {
    /// The codewords the symbol holds, data and error correction.
    pub(crate) codewords: usize,
    /// The rows and columns the centres of its alignment patterns are on,
    /// from the top and the left (annex E); none for version 1.
    pub(crate) alignment: &'static [usize],
    /// The blocks at each level, in the order of [`ErrorCorrectionLevel`].
    blocks: [Blocks; 4],
}

impl Version {
    /// The version holding `codewords`.
    const fn new(codewords: usize, alignment: &'static [usize], blocks: [Blocks; 4]) -> Self {
        Self {
            codewords,
            alignment,
            blocks,
        }
    }

    /// Its blocks at `level`.
    pub(crate) fn blocks(&self, level: ErrorCorrectionLevel) -> Blocks {
        self.blocks[level.index()]
    }

    /// How many of its blocks at `level` are long, one codeword longer than
    /// the short ones.
    pub(crate) fn long_blocks(&self, level: ErrorCorrectionLevel) -> usize {
        let short = self.blocks(level);
        (self.codewords - short.codewords * short.short_count) / (short.codewords + 1)
    }

    /// Its data codewords at `level`.
    pub(crate) fn data_codewords(&self, level: ErrorCorrectionLevel) -> usize {
        let short = self.blocks(level);
        short.data * short.short_count + (short.data + 1) * self.long_blocks(level)
    }
}

/// The misdecode protection codewords of a block of `version` at `level`:
/// the error correction codewords the standard keeps from correcting, so
/// that a word just beyond the capacity is refused rather than taken to
/// another codeword (section 7.5.1, table 9's p) -- 3, 2, 1 and 1 for
/// version 1 at L, M, Q and H, 2 for 2-L, 1 for 3-L, and none elsewhere.
pub(crate) fn misdecode_protection(version: u8, level: ErrorCorrectionLevel) -> usize {
    match (version, level) {
        (1, ErrorCorrectionLevel::Low) => 3,
        (1, ErrorCorrectionLevel::Medium) | (2, ErrorCorrectionLevel::Low) => 2,
        (1, ErrorCorrectionLevel::Quartile | ErrorCorrectionLevel::High)
        | (3, ErrorCorrectionLevel::Low) => 1,
        _ => 0,
    }
}

/// The codewords a block of `version` at `level` corrects: its error
/// correction codewords less the misdecode protection, halved (table 9's
/// "number of error correction codewords" and its t).
pub(crate) fn correction_capacity(version: u8, level: ErrorCorrectionLevel) -> Option<usize> {
    let parity = self::version(version)?.blocks(level).parity();
    Some(parity.saturating_sub(misdecode_protection(version, level)) / 2)
}

/// The modules on a side of a symbol of `version`: 21 for version 1, four
/// more each version.
pub(crate) fn side(version: u8) -> usize {
    usize::from(version) * 4 + 17
}

/// The modules on a side of a symbol of `version`, as a number of 16
/// bits, which a floating-point coordinate takes whole.
pub(crate) fn side_u16(version: u8) -> u16 {
    u16::from(version) * 4 + 17
}

/// The version whose symbol is `side` modules a side, where one is.
pub(crate) fn of_side(side: usize) -> Option<u8> {
    let above = side.checked_sub(17)?;
    if above % 4 != 0 {
        return None;
    }
    u8::try_from(above / 4)
        .ok()
        .filter(|version| (1..=HIGHEST).contains(version))
}

/// The version `number`, from 1 to [`HIGHEST`].
pub(crate) fn version(number: u8) -> Option<&'static Version> {
    VERSIONS.get(usize::from(number).checked_sub(1)?)
}

/// Versions 1 to 40, in order: the codewords, the alignment centres, and
/// the blocks at levels L, M, Q and H, each as the short block's codewords,
/// its data codewords and how many blocks are short.
const VERSIONS: [Version; HIGHEST as usize] = [
    Version::new(
        26,
        &[],
        [
            Blocks::new(26, 19, 1),
            Blocks::new(26, 16, 1),
            Blocks::new(26, 13, 1),
            Blocks::new(26, 9, 1),
        ],
    ),
    Version::new(
        44,
        &[6, 18],
        [
            Blocks::new(44, 34, 1),
            Blocks::new(44, 28, 1),
            Blocks::new(44, 22, 1),
            Blocks::new(44, 16, 1),
        ],
    ),
    Version::new(
        70,
        &[6, 22],
        [
            Blocks::new(70, 55, 1),
            Blocks::new(70, 44, 1),
            Blocks::new(35, 17, 2),
            Blocks::new(35, 13, 2),
        ],
    ),
    Version::new(
        100,
        &[6, 26],
        [
            Blocks::new(100, 80, 1),
            Blocks::new(50, 32, 2),
            Blocks::new(50, 24, 2),
            Blocks::new(25, 9, 4),
        ],
    ),
    Version::new(
        134,
        &[6, 30],
        [
            Blocks::new(134, 108, 1),
            Blocks::new(67, 43, 2),
            Blocks::new(33, 15, 2),
            Blocks::new(33, 11, 2),
        ],
    ),
    Version::new(
        172,
        &[6, 34],
        [
            Blocks::new(86, 68, 2),
            Blocks::new(43, 27, 4),
            Blocks::new(43, 19, 4),
            Blocks::new(43, 15, 4),
        ],
    ),
    Version::new(
        196,
        &[6, 22, 38],
        [
            Blocks::new(98, 78, 2),
            Blocks::new(49, 31, 4),
            Blocks::new(32, 14, 2),
            Blocks::new(39, 13, 4),
        ],
    ),
    Version::new(
        242,
        &[6, 24, 42],
        [
            Blocks::new(121, 97, 2),
            Blocks::new(60, 38, 2),
            Blocks::new(40, 18, 4),
            Blocks::new(40, 14, 4),
        ],
    ),
    Version::new(
        292,
        &[6, 26, 46],
        [
            Blocks::new(146, 116, 2),
            Blocks::new(58, 36, 3),
            Blocks::new(36, 16, 4),
            Blocks::new(36, 12, 4),
        ],
    ),
    Version::new(
        346,
        &[6, 28, 50],
        [
            Blocks::new(86, 68, 2),
            Blocks::new(69, 43, 4),
            Blocks::new(43, 19, 6),
            Blocks::new(43, 15, 6),
        ],
    ),
    Version::new(
        404,
        &[6, 30, 54],
        [
            Blocks::new(101, 81, 4),
            Blocks::new(80, 50, 1),
            Blocks::new(50, 22, 4),
            Blocks::new(36, 12, 3),
        ],
    ),
    Version::new(
        466,
        &[6, 32, 58],
        [
            Blocks::new(116, 92, 2),
            Blocks::new(58, 36, 6),
            Blocks::new(46, 20, 4),
            Blocks::new(42, 14, 7),
        ],
    ),
    Version::new(
        532,
        &[6, 34, 62],
        [
            Blocks::new(133, 107, 4),
            Blocks::new(59, 37, 8),
            Blocks::new(44, 20, 8),
            Blocks::new(33, 11, 12),
        ],
    ),
    Version::new(
        581,
        &[6, 26, 46, 66],
        [
            Blocks::new(145, 115, 3),
            Blocks::new(64, 40, 4),
            Blocks::new(36, 16, 11),
            Blocks::new(36, 12, 11),
        ],
    ),
    Version::new(
        655,
        &[6, 26, 48, 70],
        [
            Blocks::new(109, 87, 5),
            Blocks::new(65, 41, 5),
            Blocks::new(54, 24, 5),
            Blocks::new(36, 12, 11),
        ],
    ),
    Version::new(
        733,
        &[6, 26, 50, 74],
        [
            Blocks::new(122, 98, 5),
            Blocks::new(73, 45, 7),
            Blocks::new(43, 19, 15),
            Blocks::new(45, 15, 3),
        ],
    ),
    Version::new(
        815,
        &[6, 30, 54, 78],
        [
            Blocks::new(135, 107, 1),
            Blocks::new(74, 46, 10),
            Blocks::new(50, 22, 1),
            Blocks::new(42, 14, 2),
        ],
    ),
    Version::new(
        901,
        &[6, 30, 56, 82],
        [
            Blocks::new(150, 120, 5),
            Blocks::new(69, 43, 9),
            Blocks::new(50, 22, 17),
            Blocks::new(42, 14, 2),
        ],
    ),
    Version::new(
        991,
        &[6, 30, 58, 86],
        [
            Blocks::new(141, 113, 3),
            Blocks::new(70, 44, 3),
            Blocks::new(47, 21, 17),
            Blocks::new(39, 13, 9),
        ],
    ),
    Version::new(
        1085,
        &[6, 34, 62, 90],
        [
            Blocks::new(135, 107, 3),
            Blocks::new(67, 41, 3),
            Blocks::new(54, 24, 15),
            Blocks::new(43, 15, 15),
        ],
    ),
    Version::new(
        1156,
        &[6, 28, 50, 72, 94],
        [
            Blocks::new(144, 116, 4),
            Blocks::new(68, 42, 17),
            Blocks::new(50, 22, 17),
            Blocks::new(46, 16, 19),
        ],
    ),
    Version::new(
        1258,
        &[6, 26, 50, 74, 98],
        [
            Blocks::new(139, 111, 2),
            Blocks::new(74, 46, 17),
            Blocks::new(54, 24, 7),
            Blocks::new(37, 13, 34),
        ],
    ),
    Version::new(
        1364,
        &[6, 30, 54, 78, 102],
        [
            Blocks::new(151, 121, 4),
            Blocks::new(75, 47, 4),
            Blocks::new(54, 24, 11),
            Blocks::new(45, 15, 16),
        ],
    ),
    Version::new(
        1474,
        &[6, 28, 54, 80, 106],
        [
            Blocks::new(147, 117, 6),
            Blocks::new(73, 45, 6),
            Blocks::new(54, 24, 11),
            Blocks::new(46, 16, 30),
        ],
    ),
    Version::new(
        1588,
        &[6, 32, 58, 84, 110],
        [
            Blocks::new(132, 106, 8),
            Blocks::new(75, 47, 8),
            Blocks::new(54, 24, 7),
            Blocks::new(45, 15, 22),
        ],
    ),
    Version::new(
        1706,
        &[6, 30, 58, 86, 114],
        [
            Blocks::new(142, 114, 10),
            Blocks::new(74, 46, 19),
            Blocks::new(50, 22, 28),
            Blocks::new(46, 16, 33),
        ],
    ),
    Version::new(
        1828,
        &[6, 34, 62, 90, 118],
        [
            Blocks::new(152, 122, 8),
            Blocks::new(73, 45, 22),
            Blocks::new(53, 23, 8),
            Blocks::new(45, 15, 12),
        ],
    ),
    Version::new(
        1921,
        &[6, 26, 50, 74, 98, 122],
        [
            Blocks::new(147, 117, 3),
            Blocks::new(73, 45, 3),
            Blocks::new(54, 24, 4),
            Blocks::new(45, 15, 11),
        ],
    ),
    Version::new(
        2051,
        &[6, 30, 54, 78, 102, 126],
        [
            Blocks::new(146, 116, 7),
            Blocks::new(73, 45, 21),
            Blocks::new(53, 23, 1),
            Blocks::new(45, 15, 19),
        ],
    ),
    Version::new(
        2185,
        &[6, 26, 52, 78, 104, 130],
        [
            Blocks::new(145, 115, 5),
            Blocks::new(75, 47, 19),
            Blocks::new(54, 24, 15),
            Blocks::new(45, 15, 23),
        ],
    ),
    Version::new(
        2323,
        &[6, 30, 56, 82, 108, 134],
        [
            Blocks::new(145, 115, 13),
            Blocks::new(74, 46, 2),
            Blocks::new(54, 24, 42),
            Blocks::new(45, 15, 23),
        ],
    ),
    Version::new(
        2465,
        &[6, 34, 60, 86, 112, 138],
        [
            Blocks::new(145, 115, 17),
            Blocks::new(74, 46, 10),
            Blocks::new(54, 24, 10),
            Blocks::new(45, 15, 19),
        ],
    ),
    Version::new(
        2611,
        &[6, 30, 58, 86, 114, 142],
        [
            Blocks::new(145, 115, 17),
            Blocks::new(74, 46, 14),
            Blocks::new(54, 24, 29),
            Blocks::new(45, 15, 11),
        ],
    ),
    Version::new(
        2761,
        &[6, 34, 62, 90, 118, 146],
        [
            Blocks::new(145, 115, 13),
            Blocks::new(74, 46, 14),
            Blocks::new(54, 24, 44),
            Blocks::new(46, 16, 59),
        ],
    ),
    Version::new(
        2876,
        &[6, 30, 54, 78, 102, 126, 150],
        [
            Blocks::new(151, 121, 12),
            Blocks::new(75, 47, 12),
            Blocks::new(54, 24, 39),
            Blocks::new(45, 15, 22),
        ],
    ),
    Version::new(
        3034,
        &[6, 24, 50, 76, 102, 128, 154],
        [
            Blocks::new(151, 121, 6),
            Blocks::new(75, 47, 6),
            Blocks::new(54, 24, 46),
            Blocks::new(45, 15, 2),
        ],
    ),
    Version::new(
        3196,
        &[6, 28, 54, 80, 106, 132, 158],
        [
            Blocks::new(152, 122, 17),
            Blocks::new(74, 46, 29),
            Blocks::new(54, 24, 49),
            Blocks::new(45, 15, 24),
        ],
    ),
    Version::new(
        3362,
        &[6, 32, 58, 84, 110, 136, 162],
        [
            Blocks::new(152, 122, 4),
            Blocks::new(74, 46, 13),
            Blocks::new(54, 24, 48),
            Blocks::new(45, 15, 42),
        ],
    ),
    Version::new(
        3532,
        &[6, 26, 54, 82, 110, 138, 166],
        [
            Blocks::new(147, 117, 20),
            Blocks::new(75, 47, 40),
            Blocks::new(54, 24, 43),
            Blocks::new(45, 15, 10),
        ],
    ),
    Version::new(
        3706,
        &[6, 30, 58, 86, 114, 142, 170],
        [
            Blocks::new(148, 118, 19),
            Blocks::new(75, 47, 18),
            Blocks::new(54, 24, 34),
            Blocks::new(45, 15, 20),
        ],
    ),
];

#[cfg(test)]
mod tests {
    use super::{Blocks, HIGHEST, VERSIONS, Version, of_side, side, version};
    use crate::ErrorCorrectionLevel;

    const LEVELS: [ErrorCorrectionLevel; 4] = [
        ErrorCorrectionLevel::Low,
        ErrorCorrectionLevel::Medium,
        ErrorCorrectionLevel::Quartile,
        ErrorCorrectionLevel::High,
    ];

    /// Verifies: REQ-QR-3. Technique: exhaustive. Oracle: specification.
    #[test]
    fn a_side_names_its_version_and_no_other_side_does() {
        for number in 1..=HIGHEST {
            assert_eq!(of_side(side(number)), Some(number));
        }
        assert_eq!(side(1), 21);
        assert_eq!(super::side_u16(40), 177);
        assert_eq!(side(40), 177);
        for wrong in [0, 16, 17, 22, 23, 24, 181, 1000] {
            assert_eq!(of_side(wrong), None, "{wrong} modules is no version's side");
        }
    }

    /// Verifies: REQ-QR-3. Technique: exhaustive. Oracle: specification.
    #[test]
    fn a_version_and_its_blocks_hold_what_they_are_made_of() {
        let blocks = Blocks::new(26, 19, 1);
        assert_eq!(
            (
                blocks.codewords,
                blocks.data,
                blocks.short_count,
                blocks.parity()
            ),
            (26, 19, 1, 7)
        );
        let made = Version::new(
            26,
            &[],
            [
                blocks,
                Blocks::new(26, 16, 1),
                Blocks::new(26, 13, 1),
                Blocks::new(26, 9, 1),
            ],
        );
        assert_eq!(version(1), Some(&made), "version 1 of the table");
        assert_eq!(made.blocks(ErrorCorrectionLevel::Low), blocks);
    }

    /// Verifies: REQ-QR-3. Technique: exhaustive. Oracle: specification.
    #[test]
    fn only_versions_one_to_forty_are_held() {
        assert_eq!(version(0), None);
        assert_eq!(version(41), None);
        assert_eq!(version(1).map(|held| held.codewords), Some(26));
        assert_eq!(version(40).map(|held| held.codewords), Some(3706));
    }

    /// Verifies: REQ-QR-3. Technique: exhaustive. Oracle: specification.
    #[test]
    fn every_level_cuts_its_version_s_codewords_into_whole_blocks() {
        for (index, held) in VERSIONS.iter().enumerate() {
            for level in LEVELS {
                let short = held.blocks(level);
                let long = held.long_blocks(level);
                assert_eq!(
                    short.codewords * short.short_count + (short.codewords + 1) * long,
                    held.codewords,
                    "version {} at {level}: the blocks hold every codeword",
                    index + 1
                );
                assert!(
                    short.parity() <= 30,
                    "no block has more than 30 error correction codewords"
                );
            }
        }
    }

    /// Verifies: REQ-QR-3. Technique: exhaustive. Oracle: specification.
    #[test]
    fn the_data_codewords_are_those_of_the_standard_s_table_seven() {
        // ISO/IEC 18004:2015 table 7, the number of data codewords.
        let table = [
            (1, [19, 16, 13, 9]),
            (2, [34, 28, 22, 16]),
            (7, [156, 124, 88, 66]),
            (10, [274, 216, 154, 122]),
            (25, [1276, 1000, 718, 538]),
            (40, [2956, 2334, 1666, 1276]),
        ];
        for (number, data) in table {
            let held = version(number).expect("a version of the table");
            for (level, expected) in LEVELS.into_iter().zip(data) {
                assert_eq!(
                    held.data_codewords(level),
                    expected,
                    "version {number} at {level}"
                );
            }
        }
    }

    /// Verifies: REQ-QR-3. Technique: exhaustive. Oracle: specification.
    #[test]
    fn the_last_alignment_centre_is_seven_modules_from_the_far_edge() {
        assert!(
            VERSIONS[0].alignment.is_empty(),
            "version 1 has no alignment pattern"
        );
        for number in 2..=HIGHEST {
            let held = version(number).expect("a version");
            assert_eq!(
                held.alignment.first(),
                Some(&6),
                "version {number} starts on the timing pattern"
            );
            assert_eq!(
                held.alignment.last(),
                Some(&(side(number) - 7)),
                "version {number}"
            );
            assert!(held.alignment.windows(2).all(|pair| pair[0] < pair[1]));
        }
    }
}
