// SPDX-License-Identifier: Apache-2.0
//
// From rqrr 0.11.0's `decode` by WanzenBug, under the MIT licence, and
// quirc's `quirc_decode` by Daniel Beer, under the ISC licence, whose
// notices are in this crate's ATTRIBUTION.md: the steps and the mirror
// image tried after the symbol are theirs; the version information asked
// where both fail is atomos's own.

//! A symbol's matrix read: its format, its codewords, corrected, and its
//! segments; and its mirror image where the symbol itself does not read.

use crate::codewords;
use crate::format::{self, FIRST_WITH_VERSION, Format};
use crate::matrix::Matrix;
use crate::segments::{self, Segments};
use crate::versions;
use crate::{Error, ErrorCorrectionLevel};

/// What a matrix reads as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Decoded {
    /// The version its side is.
    pub(crate) version: u8,
    /// Its error correction level.
    pub(crate) level: ErrorCorrectionLevel,
    /// Its data mask.
    pub(crate) mask: u8,
    /// Whether it was read from its mirror image.
    pub(crate) mirrored: bool,
    /// How many of its codewords were corrected.
    pub(crate) corrected: usize,
    /// Its segments.
    pub(crate) segments: Segments,
}

/// Which copies of the format information a grid must hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FormatCopies {
    /// Both, read as one format.
    Both,
    /// Either, read as a format.
    Either,
}

/// Whether the matrix holds `copies` of the format information, as it is
/// or mirrored: three finder patterns whose grid holds a format are a
/// symbol. One copy alone is little evidence: 32 codewords of 15 bits,
/// each with the 576 words within three bits of it, take 56 per cent of
/// all words, so a grid sampled across two symbols of a sheet would hold
/// "a format" every other time; two copies that agree, about once in a
/// hundred.
pub(crate) fn has_format(matrix: &Matrix, copies: FormatCopies) -> bool {
    holds_format(matrix, copies) || holds_format(&matrix.transposed(), copies)
}

/// Whether the matrix's copies of the format information read as
/// `copies` asks.
fn holds_format(matrix: &Matrix, copies: FormatCopies) -> bool {
    let read = format::format_places(matrix.side()).map(|places| {
        let word = places
            .iter()
            .enumerate()
            .fold(0, |word, (bit, (row, column))| {
                word | (u32::from(matrix.is_dark(*row, *column)) << bit)
            });
        format::corrected_format(word)
    });
    match copies {
        FormatCopies::Both => read[0].is_some() && read[0] == read[1],
        FormatCopies::Either => read[0].is_some() || read[1].is_some(),
    }
}

/// The matrix read, or its mirror image where it does not read.
///
/// # Errors
///
/// The error reading the matrix itself failed with -- but
/// [`Error::VersionMismatch`] where its version information names another
/// version than its side.
pub(crate) fn decoded(matrix: &Matrix) -> Result<Decoded, Error> {
    let version = versions::of_side(matrix.side()).ok_or(Error::Format)?;
    let error = match read(matrix, version, false) {
        Ok(decoded) => return Ok(decoded),
        Err(error) => error,
    };
    let mirrored = matrix.transposed();
    if let Ok(decoded) = read(&mirrored, version, true) {
        return Ok(decoded);
    }
    if version >= FIRST_WITH_VERSION
        && let Some(encoded) = format::version(matrix).or_else(|| format::version(&mirrored))
        && encoded != version
    {
        return Err(Error::VersionMismatch {
            measured: version,
            encoded,
        });
    }
    Err(error)
}

/// The matrix of a symbol of `version` read as it is, by each format its
/// copies may say in turn: the first that reads, or the first's error.
fn read(matrix: &Matrix, version: u8, mirrored: bool) -> Result<Decoded, Error> {
    let mut error = Error::Format;
    for (place, format) in format::formats(matrix).into_iter().enumerate() {
        match read_as(matrix, version, mirrored, format) {
            Ok(decoded) => return Ok(decoded),
            Err(refused) if place == 0 => error = refused,
            Err(_) => {}
        }
    }
    Err(error)
}

/// The matrix of a symbol of `version` read as it is, in `format`.
fn read_as(matrix: &Matrix, version: u8, mirrored: bool, format: Format) -> Result<Decoded, Error> {
    let held = versions::version(version).ok_or(Error::Format)?;
    let codewords = codewords::read(matrix, version, format.mask, held.codewords);
    let corrected = codewords::data(held, version, format, &codewords)?;
    Ok(Decoded {
        version,
        level: format.level,
        mask: format.mask,
        mirrored,
        corrected: corrected.corrected,
        segments: segments::decoded(&corrected.data, version)?,
    })
}

#[cfg(test)]
mod tests {
    use super::{FormatCopies, decoded, has_format};
    use crate::format::{
        Format, corrected_format, format_codeword, format_places, version_codeword,
    };
    use crate::matrix::Matrix;
    use crate::{Error, ErrorCorrectionLevel};

    /// Verifies: REQ-QR-3. Technique: partition. Oracle: specification.
    #[test]
    fn a_matrix_of_no_version_s_side_has_no_format() {
        assert_eq!(decoded(&Matrix::new(22, Vec::new())), Err(Error::Format));
    }

    /// Verifies: REQ-QR-3. Technique: partition. Oracle: specification.
    #[test]
    fn version_information_naming_another_version_is_the_reason_said() {
        // A matrix of version 7's side that reads no other way, its
        // version information naming version 8.
        let side = 45;
        let mut modules = vec![false; side * side];
        let word = version_codeword(8);
        for bit in 0..18 {
            modules[(bit / 3) * side + side - 11 + bit % 3] = word & (1 << bit) != 0;
        }
        assert_eq!(
            decoded(&Matrix::new(side, modules)),
            Err(Error::VersionMismatch {
                measured: 7,
                encoded: 8
            })
        );
        // Naming its own version, the reason is the one the read failed
        // with.
        let mut modules = vec![false; side * side];
        let word = version_codeword(7);
        for bit in 0..18 {
            modules[(bit / 3) * side + side - 11 + bit % 3] = word & (1 << bit) != 0;
        }
        assert_eq!(decoded(&Matrix::new(side, modules)), Err(Error::Format));
    }

    /// Verifies: REQ-QR-3. Technique: partition. Oracle: specification.
    #[test]
    fn a_blank_matrix_has_no_format() {
        let blank = Matrix::new(21, vec![false; 21 * 21]);
        assert_eq!(decoded(&blank), Err(Error::Format));
        assert!(!has_format(&blank, FormatCopies::Both));
    }

    /// A version-1 matrix whose two copies of the format information
    /// hold the words `first` and `second`, all else light.
    fn with_format_words(first: u32, second: u32) -> Matrix {
        let side = 21;
        let mut modules = vec![false; side * side];
        let [first_places, second_places] = format_places(side);
        for (places, word) in [(first_places, first), (second_places, second)] {
            for (bit, (row, column)) in places.iter().enumerate() {
                modules[row * side + column] = word & (1 << bit) != 0;
            }
        }
        Matrix::new(side, modules)
    }

    /// Verifies: REQ-QR-4. Technique: partition (both copies alike, one
    /// copy, none; as it is and mirrored). Oracle: specification
    /// (ISO/IEC 18004:2015 7.9: the format information in two copies).
    #[test]
    fn a_grid_holds_a_format_in_both_copies_or_in_either() {
        let word = format_codeword(Format {
            level: ErrorCorrectionLevel::Quartile,
            mask: 5,
        });
        let other = format_codeword(Format {
            level: ErrorCorrectionLevel::Low,
            mask: 2,
        });
        // A word more than three bits from every format codeword.
        let unreadable = (0..1 << 15)
            .find(|word| corrected_format(*word).is_none())
            .expect("some 15-bit word is no format's");
        let cases = [
            ((word, word), true, true),
            ((word, other), false, true),
            ((word, unreadable), false, true),
            ((unreadable, word), false, true),
            ((unreadable, unreadable), false, false),
        ];
        for ((first, second), both, either) in cases {
            let matrix = with_format_words(first, second);
            for matrix in [matrix.transposed(), matrix] {
                assert_eq!(
                    has_format(&matrix, FormatCopies::Both),
                    both,
                    "{first:#x} {second:#x}"
                );
                assert_eq!(
                    has_format(&matrix, FormatCopies::Either),
                    either,
                    "{first:#x} {second:#x}"
                );
            }
        }
    }
}
