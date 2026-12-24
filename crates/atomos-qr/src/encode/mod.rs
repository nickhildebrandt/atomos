// SPDX-License-Identifier: Apache-2.0
//
// From qrcodegen 1.8.0's `QrCode` by Project Nayuki, under the MIT
// licence, whose notice is in this crate's ATTRIBUTION.md: the steps from
// segments to modules -- the least version that holds them, the
// terminator and the padding, the blocks' error correction and their
// interleaving, the function patterns, the placement, the mask of least
// penalty -- are theirs. The tables shared with the reader, every panic a
// refusal, and the error correction level kept as the caller gives it,
// never raised, are atomos's own.

//! QR codes written (ISO/IEC 18004:2015 section 7): segments put into the
//! data codewords of the least version that holds them at the level asked
//! for, the codewords cut into blocks, each given its Reed-Solomon error
//! correction codewords, the blocks interleaved and placed in the symbol
//! around its function patterns, and the mask chosen whose symbol scores
//! the least penalty. Every table is the reader's own -- the versions and
//! their blocks, the format and version codewords and where they lie, the
//! order codewords are placed in, the masks, the field --, so what this
//! module writes is what the reader takes apart, by one definition.
//!
//! [`encode`] writes segments. [`codewords`] and [`placed`] write data
//! codewords already made, in two halves -- the codewords with their error
//! correction, and their symbol -- for a caller that changes codewords
//! between them, as the fuzz target of the reader's correction does.

mod penalty;
mod segment;

use crate::codewords::{is_masked, placement};
use crate::format::{
    FIRST_WITH_VERSION, Format, format_codeword, format_places, version_codeword, version_places,
};
use crate::gf256::Element;
use crate::matrix::Matrix;
use crate::payload::CharacterSet;
use crate::versions::{self, HIGHEST, Version};
use crate::{ErrorCorrectionLevel, Mode};
use segment::pushed;

pub use segment::Segment;

/// The pad codewords that fill the data codewords after the data, in turn
/// (section 7.4.10).
const PAD: [u8; 2] = [0xEC, 0x11];

/// The data masks: 0 to 7 (section 7.8.2).
const MASKS: u8 = 8;

/// Why a symbol was not written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum Unencodable {
    /// The segments need more bits than the largest symbol holds at the
    /// level asked for.
    #[error(
        "the segments need {needed} bits, and the largest symbol at level {level} holds {most}"
    )]
    TooLong {
        /// The bits the segments need in a symbol of version 40.
        needed: usize,
        /// The data bits of version 40 at the level.
        most: usize,
        /// The error correction level asked for.
        level: ErrorCorrectionLevel,
    },
    /// A version that is none of 1 to 40.
    #[error("version {version} is none of 1 to 40")]
    NoSuchVersion {
        /// The version given.
        version: u8,
    },
    /// A data mask that is none of 0 to 7.
    #[error("mask {mask} is none of 0 to 7")]
    NoSuchMask {
        /// The mask given.
        mask: u8,
    },
    /// Codewords given where a symbol holds another number of them.
    #[error("{given} codewords were given where the symbol holds {needed}")]
    WrongCodewordCount {
        /// The codewords given.
        given: usize,
        /// The codewords the symbol holds.
        needed: usize,
    },
    /// A byte of a numeric or an alphanumeric segment that is none of its
    /// mode's characters.
    #[error("a {mode} segment cannot hold the byte {byte:#04x}")]
    OutsideCharacterSet {
        /// The segment's mode.
        mode: Mode,
        /// The byte.
        byte: u8,
    },
    /// A structured append header of a message of no part or more than
    /// sixteen, or of a place not among its parts (section 8.2).
    #[error("part {index} of {total} is no part of a message of 1 to 16 parts")]
    NoSuchPart {
        /// The place given, from nought.
        index: u8,
        /// The parts given.
        total: u8,
    },
    /// A structured append header that is not the data's first segment
    /// (section 8.2), where a reader refuses it.
    #[error("a structured append header is not the first segment")]
    HeaderNotFirst,
    /// A second ECI designator naming another character set than the
    /// first, which the reader refuses (decision 0265).
    #[error("an ECI names {} after one named {}", .second.word(), .first.word())]
    SecondCharacterSet {
        /// The character set the first names.
        first: CharacterSet,
        /// The other one the second names.
        second: CharacterSet,
    },
}

/// The modules of a symbol written, its quiet zone left out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Symbol {
    /// Its version.
    version: u8,
    /// Its data mask.
    mask: u8,
    /// Its modules.
    matrix: Matrix,
}

impl Symbol {
    /// Its version, from 1 to 40.
    #[must_use]
    pub fn version(&self) -> u8 {
        self.version
    }

    /// Its data mask, from 0 to 7.
    #[must_use]
    pub fn mask(&self) -> u8 {
        self.mask
    }

    /// The modules on a side: `17 + 4 * version`.
    #[must_use]
    pub fn side(&self) -> usize {
        self.matrix.side()
    }

    /// Whether the module in `row` and `column`, counted from the top
    /// left, is dark; a module outside the symbol is light, as its quiet
    /// zone is.
    #[must_use]
    pub fn is_dark(&self, row: usize, column: usize) -> bool {
        self.matrix.is_dark(row, column)
    }
}

/// The symbol of `segments`, in order, at `level`: the least version that
/// holds them, and the data mask `mask` or, where it is `None`, the mask
/// whose symbol scores the least penalty (section 7.8.3), the first of
/// several alike. The level is the one asked for, never raised.
///
/// # Errors
///
/// [`Unencodable::TooLong`] where no version holds the segments,
/// [`Unencodable::HeaderNotFirst`] for a structured append header after
/// the first segment, [`Unencodable::SecondCharacterSet`] for an ECI
/// designator naming another character set than one before it,
/// [`Unencodable::NoSuchMask`] for a mask beyond 7.
pub fn encode(
    segments: &[Segment],
    level: ErrorCorrectionLevel,
    mask: Option<u8>,
) -> Result<Symbol, Unencodable> {
    if segments.iter().skip(1).any(Segment::is_header) {
        return Err(Unencodable::HeaderNotFirst);
    }
    let mut designated = segments.iter().filter_map(Segment::designated);
    if let Some(first) = designated.next()
        && let Some(second) = designated.find(|second| *second != first)
    {
        return Err(Unencodable::SecondCharacterSet { first, second });
    }
    let length = |version: u8| segments.iter().map(|segment| segment.length(version)).sum();
    let capacity = |version: u8| data_codewords(version, level).unwrap_or(0) * 8;
    let version = (1..=HIGHEST)
        .find(|version| length(*version) <= capacity(*version))
        .ok_or(Unencodable::TooLong {
            needed: length(HIGHEST),
            most: capacity(HIGHEST),
            level,
        })?;
    let data = data(segments, version, capacity(version));
    let codewords = codewords(version, level, &data)?;
    if let Some(mask) = mask {
        return placed(version, level, mask, &codewords);
    }
    let unmasked = Unmasked::new(held(version)?, version, level, &codewords);
    let first = unmasked.masked(0);
    let least = (1..MASKS).map(|mask| unmasked.masked(mask)).fold(
        (penalty::penalty(&first.matrix), first),
        |least, symbol| {
            let score = penalty::penalty(&symbol.matrix);
            if score < least.0 {
                (score, symbol)
            } else {
                least
            }
        },
    );
    Ok(least.1)
}

/// Every codeword of a symbol of version `version` at `level` whose data
/// codewords are `data`, in the order they are placed: the data cut into
/// blocks, the short ones first, each block's error correction codewords
/// computed, and the blocks interleaved -- every block's first data
/// codeword, then every block's second, and so on, the long blocks' last
/// after the short ones ran out, then their error correction codewords
/// alike (section 7.6).
///
/// # Errors
///
/// [`Unencodable::NoSuchVersion`], and [`Unencodable::WrongCodewordCount`]
/// for data of another length than [`data_codewords`] says.
pub fn codewords(
    version: u8,
    level: ErrorCorrectionLevel,
    data: &[u8],
) -> Result<Vec<u8>, Unencodable> {
    let held = held(version)?;
    let needed = held.data_codewords(level);
    if data.len() != needed {
        return Err(Unencodable::WrongCodewordCount {
            given: data.len(),
            needed,
        });
    }
    let short = held.blocks(level);
    let count = short.short_count + held.long_blocks(level);
    let mut blocks = Vec::with_capacity(count);
    let mut rest = data;
    for index in 0..count {
        let length = short.data + usize::from(index >= short.short_count);
        let (block, after) = rest.split_at(length.min(rest.len()));
        blocks.push(block);
        rest = after;
    }
    let parities: Vec<Vec<u8>> = blocks
        .iter()
        .map(|block| parity(block, short.parity()))
        .collect();
    let mut interleaved = Vec::with_capacity(held.codewords);
    for place in 0..=short.data {
        interleaved.extend(blocks.iter().filter_map(|block| block.get(place)));
    }
    for place in 0..short.parity() {
        interleaved.extend(parities.iter().filter_map(|parity| parity.get(place)));
    }
    Ok(interleaved)
}

/// The symbol of version `version` at `level` with the data mask `mask`
/// whose codewords are `codewords`, every one in the order placed, as
/// [`codewords`] makes them: its function patterns drawn, the codewords
/// placed two columns at a time from the bottom right, the remainder bits
/// after them light, every module of the encoding region masked, and the
/// format and version information drawn.
///
/// # Errors
///
/// [`Unencodable::NoSuchVersion`], [`Unencodable::NoSuchMask`], and
/// [`Unencodable::WrongCodewordCount`] for codewords of another number
/// than the version holds.
pub fn placed(
    version: u8,
    level: ErrorCorrectionLevel,
    mask: u8,
    codewords: &[u8],
) -> Result<Symbol, Unencodable> {
    let held = held(version)?;
    if mask >= MASKS {
        return Err(Unencodable::NoSuchMask { mask });
    }
    if codewords.len() != held.codewords {
        return Err(Unencodable::WrongCodewordCount {
            given: codewords.len(),
            needed: held.codewords,
        });
    }
    Ok(Unmasked::new(held, version, level, codewords).masked(mask))
}

/// The data codewords of a symbol of `version` at `level`, or `None` for
/// no version from 1 to 40 (table 7).
#[must_use]
pub fn data_codewords(version: u8, level: ErrorCorrectionLevel) -> Option<usize> {
    versions::version(version).map(|held| held.data_codewords(level))
}

/// The codewords a block of a symbol of `version` at `level` corrects --
/// its error correction codewords less the misdecode protection, halved
/// (table 9) --, or `None` for no version from 1 to 40.
#[must_use]
pub fn correction_capacity(version: u8, level: ErrorCorrectionLevel) -> Option<usize> {
    versions::correction_capacity(version, level)
}

/// The `count` error correction codewords of the block `data` (section
/// 7.5.2): the remainder of the data, shifted by `count` codewords, divided
/// by the generator polynomial whose roots are alpha^0 to alpha^(count - 1).
pub(crate) fn parity(data: &[u8], count: usize) -> Vec<u8> {
    // The generator's coefficients, the highest power first: the product
    // of (x + alpha^i) for i from nought to count - 1.
    let mut generator = vec![Element::ONE];
    for exponent in 0..count {
        let root = Element::alpha_power(exponent);
        generator.push(Element::ZERO);
        for index in (1..generator.len()).rev() {
            let carried = generator[index - 1] * root;
            generator[index] += carried;
        }
    }
    let below_leading = generator.get(1..).unwrap_or_default();
    let mut remainder = vec![Element::ZERO; count];
    for codeword in data {
        let factor = Element(*codeword) + remainder.first().copied().unwrap_or_default();
        remainder = remainder
            .iter()
            .skip(1)
            .copied()
            .chain([Element::ZERO])
            .zip(below_leading)
            .map(|(term, coefficient)| term + *coefficient * factor)
            .collect();
    }
    remainder.iter().map(|element| element.0).collect()
}

/// The version `version`, or its refusal.
fn held(version: u8) -> Result<&'static Version, Unencodable> {
    versions::version(version).ok_or(Unencodable::NoSuchVersion { version })
}

/// The data codewords of `segments` in a symbol of `version` holding
/// `capacity` data bits, which they fit in: the segments' bits, the
/// terminator -- four bits of nought, or as many as there is room for --,
/// noughts to the end of the codeword, and the pad codewords in turn to the
/// end of the data (sections 7.4.9 and 7.4.10).
fn data(segments: &[Segment], version: u8, capacity: usize) -> Vec<u8> {
    let mut bits = Vec::with_capacity(capacity);
    for segment in segments {
        segment.write(&mut bits, version);
    }
    let terminator = capacity.saturating_sub(bits.len()).min(4);
    pushed(&mut bits, 0, terminator);
    let to_codeword_end = (8 - bits.len() % 8) % 8;
    pushed(&mut bits, 0, to_codeword_end);
    let mut data: Vec<u8> = bits
        .chunks(8)
        .map(|byte| {
            byte.iter()
                .fold(0, |value, bit| (value << 1) | u8::from(*bit))
        })
        .collect();
    let missing = (capacity / 8).saturating_sub(data.len());
    data.extend(PAD.iter().cycle().take(missing));
    data
}

/// A symbol with its codewords placed, before its mask: its function
/// patterns, and each module of its encoding region with the bit placed
/// in it.
struct Unmasked {
    /// Its version.
    version: u8,
    /// Its error correction level.
    level: ErrorCorrectionLevel,
    /// Its modules, the function patterns drawn but the format
    /// information, the rest light.
    modules: Canvas,
    /// The modules of its encoding region in the order placed, each with
    /// the bit placed in it: the codewords', most significant bit first,
    /// then the remainder bits', nought.
    region: Vec<((usize, usize), bool)>,
}

impl Unmasked {
    /// The symbol of `version`, `held`, at `level`, `codewords` placed.
    fn new(held: &Version, version: u8, level: ErrorCorrectionLevel, codewords: &[u8]) -> Self {
        let side = versions::side(version);
        let mut modules = Canvas::new(side);
        // The timing patterns, dark on even places; the finder patterns
        // draw over their ends, and their separators fall on odd places.
        for place in 0..side {
            modules.set((6, place), place % 2 == 0);
            modules.set((place, 6), place % 2 == 0);
        }
        // The finder patterns: dark but for the ring two modules from the
        // centre.
        for (top, left) in [(0, 0), (0, side - 7), (side - 7, 0)] {
            for row in 0..7_usize {
                for column in 0..7_usize {
                    let ring = row.abs_diff(3).max(column.abs_diff(3));
                    modules.set((top + row, left + column), ring != 2);
                }
            }
        }
        // The alignment patterns at every pair of centres but the three
        // the finder patterns hold: dark but for the ring one module from
        // the centre.
        let centres = held.alignment;
        let last = centres.len().saturating_sub(1);
        for (row_index, row) in centres.iter().enumerate() {
            for (column_index, column) in centres.iter().enumerate() {
                if [(0, 0), (0, last), (last, 0)].contains(&(row_index, column_index)) {
                    continue;
                }
                for down in 0..5_usize {
                    for across in 0..5_usize {
                        let ring = down.abs_diff(2).max(across.abs_diff(2));
                        modules.set((row + down - 2, column + across - 2), ring != 1);
                    }
                }
            }
        }
        // The dark module beside the bottom left finder pattern.
        modules.set((side - 8, 8), true);
        if version >= FIRST_WITH_VERSION {
            let word = version_codeword(version);
            for places in version_places(side) {
                modules.word(&places, word);
            }
        }
        let region = placement(version)
            .zip(0..)
            .map(|(place, bit): ((usize, usize), usize)| {
                let dark = codewords
                    .get(bit / 8)
                    .is_some_and(|codeword| (codeword >> (7 - bit % 8)) & 1 == 1);
                (place, dark)
            })
            .collect();
        Self {
            version,
            level,
            modules,
            region,
        }
    }

    /// The symbol masked by `mask`, its format information drawn.
    fn masked(&self, mask: u8) -> Symbol {
        let mut modules = self.modules.clone();
        for ((row, column), dark) in &self.region {
            modules.set((*row, *column), *dark != is_masked(mask, *row, *column));
        }
        let word = format_codeword(Format {
            level: self.level,
            mask,
        });
        for places in format_places(modules.side) {
            modules.word(&places, word);
        }
        Symbol {
            version: self.version,
            mask,
            matrix: Matrix::new(modules.side, modules.modules),
        }
    }
}

/// Modules being drawn, row after row.
#[derive(Clone)]
struct Canvas {
    /// The modules a side.
    side: usize,
    /// Whether each module is dark.
    modules: Vec<bool>,
}

impl Canvas {
    /// `side` modules a side, all light.
    fn new(side: usize) -> Self {
        Self {
            side,
            modules: vec![false; side * side],
        }
    }

    /// The module at `(row, column)` made dark or light; one outside is
    /// left.
    fn set(&mut self, (row, column): (usize, usize), dark: bool) {
        if column < self.side
            && let Some(module) = self.modules.get_mut(row * self.side + column)
        {
            *module = dark;
        }
    }

    /// The bits of `word` drawn at `places`, the least significant first.
    fn word(&mut self, places: &[(usize, usize)], word: u32) {
        for (place, bit) in places.iter().zip(0..) {
            self.set(*place, (word >> bit) & 1 == 1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Canvas, PAD, Segment, Symbol, Unencodable, codewords, correction_capacity, data,
        data_codewords, encode, parity, placed,
    };
    use crate::codewords::{self as reader, is_function_module, is_masked, placement};
    use crate::format::{self, Format};
    use crate::matrix::Matrix;
    use crate::payload::CharacterSet;
    use crate::versions;
    use crate::{ErrorCorrectionLevel, Mode};

    /// The symbol of `data`, a version's data codewords: [`codewords`],
    /// then [`placed`].
    fn drawn(
        version: u8,
        level: ErrorCorrectionLevel,
        mask: u8,
        data: &[u8],
    ) -> Result<Symbol, Unencodable> {
        placed(version, level, mask, &codewords(version, level, data)?)
    }

    const LEVELS: [ErrorCorrectionLevel; 4] = [
        ErrorCorrectionLevel::Low,
        ErrorCorrectionLevel::Medium,
        ErrorCorrectionLevel::Quartile,
        ErrorCorrectionLevel::High,
    ];

    /// The matrix of a symbol, as the reader takes it.
    fn matrix(symbol: &Symbol) -> Matrix {
        let side = symbol.side();
        let modules = (0..side * side)
            .map(|place| symbol.is_dark(place / side, place % side))
            .collect();
        Matrix::new(side, modules)
    }

    /// Verifies: REQ-QR-9. Technique: partition. Oracle: specification.
    #[test]
    fn the_standard_s_example_writes_its_data_and_error_correction_codewords() {
        // ISO/IEC 18004:2015 annex I.3: "01234567" at version 1-M, its 16
        // data codewords and their 10 error correction codewords.
        let segment = Segment::numeric(b"01234567").expect("digits");
        let data_written = data(std::slice::from_ref(&segment), 1, 16 * 8);
        let expected = [
            0x10, 0x20, 0x0C, 0x56, 0x61, 0x80, 0xEC, 0x11, 0xEC, 0x11, 0xEC, 0x11, 0xEC, 0x11,
            0xEC, 0x11,
        ];
        assert_eq!(data_written, expected);
        let parity_written = [0xA5, 0x24, 0xD4, 0xC1, 0xED, 0x36, 0xC7, 0x87, 0x2C, 0x55];
        assert_eq!(parity(&expected, 10), parity_written);
        let all = codewords(1, ErrorCorrectionLevel::Medium, &expected).expect("16 codewords");
        assert_eq!(
            all,
            [&expected[..], &parity_written[..]].concat(),
            "one block"
        );
        let symbol = encode(&[segment], ErrorCorrectionLevel::Medium, Some(2)).expect("fits");
        assert_eq!((symbol.version(), symbol.mask(), symbol.side()), (1, 2, 21));
        assert!(
            !symbol.is_dark(21, 0) && !symbol.is_dark(0, 21),
            "light outside"
        );
    }

    /// Verifies: REQ-QR-9. Technique: boundary. Oracle: specification.
    #[test]
    fn the_terminator_is_cut_short_where_the_data_is_full_and_pads_alternate() {
        // An empty byte segment is twelve bits: in a data of 32 the four
        // bits of the terminator follow, and the pad codewords in turn.
        let segment = Segment::bytes(&[]);
        assert_eq!(segment.length(1), 12);
        assert_eq!(
            data(std::slice::from_ref(&segment), 1, 32),
            [0x40, 0x00, PAD[0], PAD[1]]
        );
        // Twelve bits in sixteen: the terminator is four bits, and no pad.
        assert_eq!(data(std::slice::from_ref(&segment), 1, 16), [0x40, 0x00]);
        // Fourteen bits in sixteen: two bits of terminator.
        let digits = Segment::numeric(b"").expect("no digits");
        assert_eq!(data(&[digits], 1, 16), [0x10, 0x00]);
        // Two segments end to end, 24 bits: the terminator, four noughts
        // to the codeword's end, then a pad.
        assert_eq!(
            data(&[segment.clone(), segment], 1, 40),
            [0x40, 0x04, 0x00, 0x00, PAD[0]]
        );
    }

    /// Verifies: REQ-QR-9. Technique: boundary. Oracle: specification.
    #[test]
    fn the_largest_payload_of_a_version_fits_it_and_one_more_byte_does_not() {
        // ISO/IEC 18004:2015 table 7, bytes: 1-L 17, 1-M 14, 1-Q 11, 1-H
        // 7, 9-L 230 -- the last version of eight-bit counts --, 40-L
        // 2953 and 40-H 1273; numeric 40-L 7089, alphanumeric 40-L 4296.
        let cases = [
            (1, ErrorCorrectionLevel::Low, 17),
            (1, ErrorCorrectionLevel::Medium, 14),
            (1, ErrorCorrectionLevel::Quartile, 11),
            (1, ErrorCorrectionLevel::High, 7),
            (9, ErrorCorrectionLevel::Low, 230),
        ];
        for (version, level, most) in cases {
            let fits = encode(&[Segment::bytes(&vec![b'a'; most])], level, Some(0));
            assert_eq!(
                fits.map(|symbol| symbol.version()),
                Ok(version),
                "{most} at {level}"
            );
            let more = encode(&[Segment::bytes(&vec![b'a'; most + 1])], level, Some(0));
            assert_eq!(more.map(|symbol| symbol.version()), Ok(version + 1));
        }
        let largest = |segment: Segment, level| encode(&[segment], level, Some(0));
        let bytes = |count| Segment::bytes(&vec![0xFF; count]);
        assert_eq!(
            largest(bytes(2953), ErrorCorrectionLevel::Low).map(|s| s.version()),
            Ok(40)
        );
        assert_eq!(
            largest(bytes(2954), ErrorCorrectionLevel::Low),
            Err(Unencodable::TooLong {
                needed: 4 + 16 + 2954 * 8,
                most: 2956 * 8,
                level: ErrorCorrectionLevel::Low
            })
        );
        assert_eq!(
            largest(bytes(1273), ErrorCorrectionLevel::High).map(|s| s.version()),
            Ok(40)
        );
        assert!(largest(bytes(1274), ErrorCorrectionLevel::High).is_err());
        let digits = |count| Segment::numeric(&vec![b'7'; count]).expect("digits");
        assert_eq!(
            largest(digits(7089), ErrorCorrectionLevel::Low).map(|s| s.version()),
            Ok(40)
        );
        assert!(largest(digits(7090), ErrorCorrectionLevel::Low).is_err());
        let letters = |count| Segment::alphanumeric(&vec![b'Q'; count]).expect("letters");
        assert_eq!(
            largest(letters(4296), ErrorCorrectionLevel::Low).map(|s| s.version()),
            Ok(40)
        );
        assert!(largest(letters(4297), ErrorCorrectionLevel::Low).is_err());
    }

    /// Verifies: REQ-QR-9, REQ-QR-5. Technique: partition. Oracle:
    /// specification (decision 0265: a second ECI unlike the first is
    /// refused by the reader, so the writer writes none).
    #[test]
    fn a_second_character_set_is_refused_and_the_same_one_taken() {
        let level = ErrorCorrectionLevel::Low;
        let eci = Segment::eci;
        let (utf8, latin) = (CharacterSet::Utf8, CharacterSet::Iso8859_1);
        assert_eq!(
            encode(
                &[
                    eci(utf8),
                    Segment::bytes(b"a"),
                    eci(latin),
                    Segment::bytes(b"b")
                ],
                level,
                None
            ),
            Err(Unencodable::SecondCharacterSet {
                first: utf8,
                second: latin
            })
        );
        assert!(
            encode(
                &[
                    eci(utf8),
                    Segment::bytes(b"a"),
                    eci(utf8),
                    Segment::bytes(b"b")
                ],
                level,
                None
            )
            .is_ok(),
            "the same character set named again is taken, as the reader takes it"
        );
    }

    /// Verifies: REQ-QR-9. Technique: boundary. Oracle: invariant (a
    /// module outside the canvas is no module of the symbol, and drawing
    /// it changes none).
    #[test]
    fn a_module_outside_the_canvas_is_left() {
        let mut canvas = Canvas::new(3);
        canvas.set((0, 3), true);
        canvas.set((3, 0), true);
        assert_eq!(canvas.modules, [false; 9]);
        canvas.set((2, 2), true);
        assert_eq!(canvas.modules.iter().filter(|dark| **dark).count(), 1);
    }

    /// Verifies: REQ-QR-9. Technique: partition. Oracle: specification.
    #[test]
    fn every_refusal_says_what_was_refused() {
        let level = ErrorCorrectionLevel::Low;
        let header = Segment::part(crate::Part {
            index: 0,
            total: 2,
            parity: 0,
        })
        .expect("a part of two");
        let refused = encode(&[Segment::bytes(b"a"), header.clone()], level, None);
        assert_eq!(refused, Err(Unencodable::HeaderNotFirst));
        assert!(
            encode(&[header, Segment::bytes(b"a")], level, None).is_ok(),
            "first it is taken"
        );
        assert_eq!(
            encode(&[Segment::bytes(b"a")], level, Some(8)),
            Err(Unencodable::NoSuchMask { mask: 8 })
        );
        assert_eq!(
            drawn(0, level, 0, &[]),
            Err(Unencodable::NoSuchVersion { version: 0 })
        );
        assert_eq!(
            codewords(41, level, &[]),
            Err(Unencodable::NoSuchVersion { version: 41 })
        );
        assert_eq!(
            placed(41, level, 0, &[]),
            Err(Unencodable::NoSuchVersion { version: 41 })
        );
        assert_eq!(
            drawn(1, level, 0, &[0; 18]),
            Err(Unencodable::WrongCodewordCount {
                given: 18,
                needed: 19
            })
        );
        assert_eq!(
            placed(1, level, 0, &[0; 27]),
            Err(Unencodable::WrongCodewordCount {
                given: 27,
                needed: 26
            })
        );
        let messages = [
            (
                Unencodable::TooLong {
                    needed: 23_652,
                    most: 23_648,
                    level,
                },
                "the segments need 23652 bits, and the largest symbol at level L holds 23648",
            ),
            (
                Unencodable::NoSuchVersion { version: 41 },
                "version 41 is none of 1 to 40",
            ),
            (
                Unencodable::NoSuchMask { mask: 8 },
                "mask 8 is none of 0 to 7",
            ),
            (
                Unencodable::WrongCodewordCount {
                    given: 18,
                    needed: 19,
                },
                "18 codewords were given where the symbol holds 19",
            ),
            (
                Unencodable::OutsideCharacterSet {
                    mode: Mode::Numeric,
                    byte: b'a',
                },
                "a numeric segment cannot hold the byte 0x61",
            ),
            (
                Unencodable::NoSuchPart { index: 2, total: 2 },
                "part 2 of 2 is no part of a message of 1 to 16 parts",
            ),
            (
                Unencodable::HeaderNotFirst,
                "a structured append header is not the first segment",
            ),
            (
                Unencodable::SecondCharacterSet {
                    first: CharacterSet::Utf8,
                    second: CharacterSet::Iso8859_1,
                },
                "an ECI names ISO-8859-1 after one named UTF-8",
            ),
        ];
        for (refusal, message) in messages {
            assert_eq!(refusal.to_string(), message);
        }
    }

    /// Verifies: REQ-QR-9. Technique: exhaustive. Oracle: reference.
    #[test]
    fn every_version_and_level_reads_back_with_the_reader_s_own_tables() {
        // Each version at each level, a mask each: the format, the version
        // and the data codewords the reader takes from the matrix are the
        // ones written.
        for version in 1..=versions::HIGHEST {
            let held = versions::version(version).expect("a version");
            for (index, level) in LEVELS.into_iter().enumerate() {
                let count = data_codewords(version, level).expect("a version");
                let data: Vec<u8> = (0..count)
                    .map(|place| u8::try_from((place * 7 + index) % 256).expect("a byte"))
                    .collect();
                let mask = (version + u8::try_from(index).expect("a level")) % 8;
                let symbol = drawn(version, level, mask, &data).expect("a symbol");
                let matrix = matrix(&symbol);
                assert_eq!(versions::of_side(matrix.side()), Some(version));
                let formats = format::formats(&matrix);
                assert_eq!(formats, [Format { level, mask }], "version {version}");
                // Below version 7 those modules are data, and say nothing.
                if version >= 7 {
                    assert_eq!(format::version(&matrix), Some(version), "version {version}");
                }
                let placed = reader::read(&matrix, version, mask, held.codewords);
                let corrected = reader::data(held, version, Format { level, mask }, &placed);
                assert_eq!(
                    corrected.map(|corrected| corrected.data),
                    Ok(data),
                    "version {version} at {level}"
                );
            }
        }
        assert_eq!(correction_capacity(1, ErrorCorrectionLevel::Low), Some(2));
        assert_eq!(correction_capacity(41, ErrorCorrectionLevel::Low), None);
        assert_eq!(data_codewords(0, ErrorCorrectionLevel::Low), None);
    }

    /// Verifies: REQ-QR-9. Technique: partition. Oracle: specification.
    #[test]
    fn the_function_patterns_are_drawn_where_the_standard_puts_them() {
        // Version 7 at H, mask 0: finder patterns at three corners,
        // separators light, timing patterns alternating from dark, the
        // alignment pattern at (22, 22) and none at the finder corners,
        // the dark module at (side - 8, 8).
        let symbol = drawn(7, ErrorCorrectionLevel::High, 0, &[0; 66]).expect("a symbol");
        let side = symbol.side();
        let finder = [
            "#######", "#.....#", "#.###.#", "#.###.#", "#.###.#", "#.....#", "#######",
        ];
        for (top, left) in [(0, 0), (0, side - 7), (side - 7, 0)] {
            for (row, line) in finder.iter().enumerate() {
                for (column, module) in line.bytes().enumerate() {
                    let dark = symbol.is_dark(top + row, left + column);
                    assert_eq!(dark, module == b'#', "({top}, {left}) + ({row}, {column})");
                }
            }
        }
        assert!(
            !symbol.is_dark(7, 0) && !symbol.is_dark(0, 7),
            "the separator"
        );
        assert!(!symbol.is_dark(7, side - 1) && !symbol.is_dark(side - 8, 0));
        for place in 8..side - 8 {
            assert_eq!(
                symbol.is_dark(6, place),
                place % 2 == 0,
                "timing at {place}"
            );
            assert_eq!(
                symbol.is_dark(place, 6),
                place % 2 == 0,
                "timing at {place}"
            );
        }
        let alignment = |row: usize, column: usize| {
            (0..5_usize).all(|down| {
                (0..5_usize).all(|across| {
                    let ring = down.abs_diff(2).max(across.abs_diff(2));
                    symbol.is_dark(row + down - 2, column + across - 2) == (ring != 1)
                })
            })
        };
        assert!(alignment(22, 22) && alignment(38, 38) && alignment(6, 22) && alignment(22, 6));
        assert!(symbol.is_dark(side - 8, 8), "the dark module");
    }

    /// Verifies: REQ-QR-9. Technique: partition. Oracle: specification.
    #[test]
    fn the_remainder_bits_are_light_before_the_mask() {
        // Version 2 has seven remainder bits after its 44 codewords: the
        // last seven modules of the placement hold the mask alone.
        let symbol = drawn(2, ErrorCorrectionLevel::Low, 3, &[0xFF; 34]).expect("a symbol");
        let region: Vec<(usize, usize)> = placement(2).collect();
        assert_eq!(region.len(), 44 * 8 + 7);
        for (row, column) in &region[44 * 8..] {
            assert!(!is_function_module(2, *row, *column));
            assert_eq!(symbol.is_dark(*row, *column), is_masked(3, *row, *column));
        }
    }

    /// Verifies: REQ-QR-9. Technique: exhaustive. Oracle: relation.
    #[test]
    fn the_mask_chosen_is_the_first_of_least_penalty() {
        for payload in [&b"01234567"[..], b"HELLO WORLD", b"atomos", &[0; 100]] {
            let segments = [Segment::fitting(payload)];
            let level = ErrorCorrectionLevel::Quartile;
            let chosen = encode(&segments, level, None).expect("fits");
            let scores: Vec<usize> = (0..8)
                .map(|mask| {
                    let symbol = encode(&segments, level, Some(mask)).expect("fits");
                    super::penalty::penalty(&symbol.matrix)
                })
                .collect();
            let least = scores.iter().min().copied();
            let first = scores.iter().position(|score| Some(*score) == least);
            assert_eq!(Some(usize::from(chosen.mask())), first, "{scores:?}");
            let again = encode(
                &segments,
                level,
                first.and_then(|mask| u8::try_from(mask).ok()),
            );
            assert_eq!(again, Ok(chosen));
        }
    }
}
