// SPDX-License-Identifier: Apache-2.0
//
// After rqrr 0.11.0's `DeQRError` by WanzenBug, under the MIT licence
// (ATTRIBUTION.md): the image's refusals, the variants that say which
// segment and which value, and the version's mismatch are atomos's own.

//! Why an image was refused, or why a symbol found in it was not read.

use std::fmt;

/// A mode of a segment of a symbol's data (ISO/IEC 18004:2015 section
/// 7.4): how its bits are characters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Mode {
    /// Decimal digits, three in ten bits.
    Numeric,
    /// The 45 characters of the alphanumeric set, two in eleven bits.
    Alphanumeric,
    /// Bytes, eight bits each.
    Byte,
    /// Shift JIS double-byte characters, thirteen bits each.
    Kanji,
    /// An Extended Channel Interpretation: the designator of the character
    /// set the bytes after it are in.
    Eci,
}

impl Mode {
    /// The word the mode is named by.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Numeric => "numeric",
            Self::Alphanumeric => "alphanumeric",
            Self::Byte => "byte",
            Self::Kanji => "kanji",
            Self::Eci => "ECI",
        }
    }
}

impl fmt::Display for Mode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
    }
}

/// Why an image was refused, or why a symbol found in it was not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The image has no pixel: a side of it is nought.
    #[error("an image of {width} by {height} pixels has no pixel")]
    Empty {
        /// Its width, in pixels.
        width: usize,
        /// Its height, in pixels.
        height: usize,
    },
    /// A side of the image is longer than the reader takes.
    #[error("an image of {width} by {height} pixels has a side longer than the {most} pixels read")]
    TooLarge {
        /// Its width, in pixels.
        width: usize,
        /// Its height, in pixels.
        height: usize,
        /// The longest side read.
        most: usize,
    },
    /// A row's pixels do not fit between the starts of two rows.
    #[error("a row of {width} pixels does not fit a stride of {stride} bytes")]
    StrideShorterThanRow {
        /// The bytes from one row's start to the next's.
        stride: usize,
        /// The pixels of a row.
        width: usize,
    },
    /// The pixels given end before the image's last row does.
    #[error(
        "{height} rows of {width} pixels at a stride of {stride} bytes need {needed} bytes, and {given} were given"
    )]
    ShortPixels {
        /// The pixels of a row.
        width: usize,
        /// The rows.
        height: usize,
        /// The bytes from one row's start to the next's.
        stride: usize,
        /// The bytes the image needs: every row but the last at its
        /// stride, and the last row's pixels.
        needed: usize,
        /// The bytes given.
        given: usize,
    },
    /// Neither copy of the format information is a codeword within the
    /// three errors its BCH code corrects (section 7.9).
    #[error("neither copy of the format information is readable")]
    Format,
    /// The symbol's version information names another version than the
    /// one its grid measured, and the data read for the measured one
    /// failed (section 7.10).
    #[error(
        "the symbol's grid measured version {measured}, and its version information says {encoded}"
    )]
    VersionMismatch {
        /// The version the timing patterns measured.
        measured: u8,
        /// The version the version information names.
        encoded: u8,
    },
    /// A block of codewords holds more errors than its error correction
    /// codewords correct (section 7.5).
    #[error("a block of codewords holds more errors than its error correction corrects")]
    Uncorrectable,
    /// The data names a mode indicator that is no mode atomos reads
    /// (section 7.4.2): structured append, FNC1, or none of the standard's.
    #[error("the data names the mode indicator {indicator:#06b}, which is no mode read")]
    UnknownMode {
        /// The four bits of the indicator.
        indicator: u8,
    },
    /// A segment's characters run past the end of the data.
    #[error("a {mode} segment runs past the end of the data")]
    SegmentTruncated {
        /// The segment's mode.
        mode: Mode,
    },
    /// A segment holds a value its mode's grammar does not allow: a
    /// numeric group beyond its digits, an alphanumeric pair beyond the 45
    /// characters, an ECI designator of no defined length.
    #[error("a {mode} segment holds the value {value}, which its grammar does not allow")]
    Malformed {
        /// The segment's mode.
        mode: Mode,
        /// The value read.
        value: u32,
    },
}

#[cfg(test)]
mod tests {
    use super::{Error, Mode};

    #[test]
    fn every_mode_is_named_by_its_word() {
        let words = [
            Mode::Numeric,
            Mode::Alphanumeric,
            Mode::Byte,
            Mode::Kanji,
            Mode::Eci,
        ]
        .map(|mode| mode.to_string());
        assert_eq!(words, ["numeric", "alphanumeric", "byte", "kanji", "ECI"]);
    }

    #[test]
    fn an_error_of_the_data_says_its_mode_and_value() {
        let malformed = Error::Malformed {
            mode: Mode::Numeric,
            value: 1000,
        };
        assert_eq!(
            malformed.to_string(),
            "a numeric segment holds the value 1000, which its grammar does not allow"
        );
        let unknown = Error::UnknownMode { indicator: 0b0011 };
        assert_eq!(
            unknown.to_string(),
            "the data names the mode indicator 0b0011, which is no mode read"
        );
        let truncated = Error::SegmentTruncated { mode: Mode::Kanji };
        assert_eq!(
            truncated.to_string(),
            "a kanji segment runs past the end of the data"
        );
    }
}
