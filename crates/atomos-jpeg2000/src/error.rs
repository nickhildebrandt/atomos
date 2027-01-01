// SPDX-License-Identifier: Apache-2.0

//! Follows `hayro-jpeg2000`: `hayro-jpeg2000/src/error.rs`; its seven nested
//! enums made one, each variant named for what happened, one word for each
//! condition -- data that end early, a part not decoded, a bound passed, the
//! budget's stop -- and the budget's stop in place of upstream's cancellation
//! are atomos's own.
//!
//! Why an image could not be read or decoded.
//!
//! One variant says each condition the PDF codecs share: [`Error::Truncated`]
//! for data that end before what they promise, `Unsupported...` for a part
//! of T.800 this decoder does not decode, `TooMany...` for a count past the
//! decoder's bound, which its message names, and [`Error::Stopped`] for the
//! budget's stop; every other variant names the damage it found.

use atomos_budget::Stop;

atomos_error::error! {
    /// Why an image could not be read or decoded.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Error {
        /// The data end before what they promise: inside their signature, a
        /// box, the main header or a marker segment of it, or before the
        /// first tile-part's data. A codestream cut after that decodes as far
        /// as its data go, and its decode says it is not complete.
        Truncated(&'static str),
        /// The data start neither with a JP2 signature box nor with a
        /// codestream's SOC and SIZ markers.
        NoSignature,
        /// The JP2 file's second box is no file type box (T.800 I.5.2).
        NoFileType,
        /// A box of the JP2 file says what cannot be.
        BrokenBox,
        /// The JP2 file, read to its end, holds no header box or no
        /// contiguous codestream box.
        NoCodestream,
        /// The colour specification names an enumerated colour space this
        /// decoder does not convert (T.801 Table M.25).
        UnsupportedColourSpace,
        /// A component of more than 31 bits (T.800 Table A.11 allows 38): a
        /// coefficient is held in 32 bits, one of them its sign, as `OpenJPEG`
        /// holds it.
        UnsupportedPrecision,
        /// Where a marker was due, the bytes are no marker.
        NoMarker,
        /// A marker that T.800 Annex A does not define stands in a header.
        UnknownMarker,
        /// A marker other than the one T.800 Annex A requires stands there.
        MarkerExpected(&'static str),
        /// The main header lacks a marker T.800 Table A.2 requires.
        MarkerMissing(&'static str),
        /// A marker segment says what cannot be.
        BrokenMarker(&'static str),
        /// A tile-part's SOT names a tile the image does not have.
        TileIndexBeyond,
        /// The SIZ marker places the tiles where they do not cover the image.
        TileOffsetsInvalid,
        /// The SIZ marker's grid has more tiles than a tile-part can name:
        /// 65,535, Isot's indices 0 to 65,534 (T.800 A.4.2).
        TooManyTiles,
        /// A tile-part header holds a PPT marker although the main header
        /// holds PPM markers (T.800 A.7.4).
        PpmBesidePpt,
        /// The SIZ marker states an image, tile or offset of no size.
        DimensionsInvalid,
        /// The image has more colour channels than a colour space's count of
        /// a byte names.
        TooManyChannels,
        /// A component's size, coding style or quantisation is invalid.
        ComponentInvalid,
        /// A quantisation marker gives no step size at all.
        NoStepSizes,
        /// A quantisation marker gives fewer step sizes than the
        /// decomposition levels need (T.800 A.6.4).
        TooFewStepSizes,
        /// A derived quantisation's exponent falls below zero (T.800 E.1.1.1).
        ExponentInvalid,
        /// A code-block uses more than 31 bit-planes (T.800 equation E-2, less
        /// its zero bit-planes): a coefficient's magnitude has 31 bits beside
        /// its sign. A sub-band may state more where its code-blocks use
        /// fewer.
        TooManyBitplanes,
        /// A packet header gives a code-block's codeword segment a length of
        /// more than 32 bits: Lblock, or Lblock and the logarithm of the
        /// segment's passes (T.800 B.10.7.1). A length is read into a `u32`,
        /// and a tile-part of Psot's 32 bits holds no longer segment.
        TooManyLengthBits,
        /// The packet headers add more than 255 coding passes to a code-block
        /// in sum (T.800 Table B.4 lets a packet add 164): its count is held
        /// in a byte, and 31 bit-planes take 91.
        TooManyCodingPasses,
        /// A sub-band's guard bits, exponent and region shift give no bit-plane.
        BitplaneCountInvalid,
        /// A precinct's size leaves no room for a code-block (T.800 B.6).
        PrecinctInvalid,
        /// A progression order's precincts could not be laid out.
        ProgressionInvalid,
        /// A palette's component mapping names a component or a column that
        /// is not there (T.800 I.5.3.5).
        PaletteUnresolvable,
        /// The multiple component transformation applies to components of
        /// unlike wavelets or sizes (T.800 G.2).
        ComponentTransformImpossible,
        /// An sYCC or YCCK image has fewer than three components.
        YcbcrUnconvertible,
        /// A `CIELab` image has fewer than three components or one of fewer
        /// than four bits.
        LabUnconvertible,
        /// The budget refused the bytes or the work, or the request is stale.
        Stopped(#[from] Stop),
    }
}

impl Error {
    /// The error's sentence: what it found, in a few words, the same for
    /// every instance of its kind -- the words a caller that keeps only a
    /// static sentence (a PDF image's refusal) says it with; the error's
    /// own text (`Display`) adds what only this instance holds.
    #[must_use]
    pub const fn sentence(&self) -> &'static str {
        match self {
            Self::Truncated(_) => "the JPEG 2000 data end before what they promise",
            Self::NoSignature => "the data are neither a JP2 file nor a JPEG 2000 codestream",
            Self::NoFileType => {
                "the JP2 file has no file type box after its signature (T.800 I.5.2)"
            }
            Self::BrokenBox => "a box of the JP2 file says what T.800 Annex I does not allow",
            Self::NoCodestream => "the JP2 file holds no codestream (T.800 I.5.4)",
            Self::UnsupportedColourSpace => "the image's enumerated colour space is not supported",
            Self::UnsupportedPrecision => {
                "a sample precision of more than 31 bits is not supported"
            }
            Self::NoMarker => "the codestream holds no marker where T.800 Annex A requires one",
            Self::UnknownMarker => "the codestream holds a marker T.800 Annex A does not define",
            Self::MarkerExpected(_) => "the codestream lacks a marker where it was due",
            Self::MarkerMissing(_) => "the codestream's main header lacks a marker it requires",
            Self::BrokenMarker(_) => {
                "a marker segment of the codestream says what T.800 Annex A does not allow"
            }
            Self::TileIndexBeyond => "a tile-part names a tile index beyond the image's tiles",
            Self::TileOffsetsInvalid => {
                "the codestream's tile offsets do not cover the image (T.800 B.3)"
            }
            Self::TooManyTiles => "the codestream's grid has more than 65,535 tiles",
            Self::PpmBesidePpt => {
                "a tile-part holds a PPT marker beside the main header's PPM markers"
            }
            Self::DimensionsInvalid => "the codestream states an image of invalid dimensions",
            Self::TooManyChannels => "the image has more than 255 colour channels",
            Self::ComponentInvalid => "a component's parameters are invalid",
            Self::NoStepSizes => "a component's quantisation gives no step size",
            Self::TooFewStepSizes => {
                "a component's quantisation gives fewer step sizes than its levels need"
            }
            Self::ExponentInvalid => "a component's derived quantisation exponent is invalid",
            Self::TooManyBitplanes => "a code-block uses more than 31 bit-planes",
            Self::TooManyLengthBits => "a code-block's segment length takes more than 32 bits",
            Self::TooManyCodingPasses => "a code-block takes more than 255 coding passes",
            Self::BitplaneCountInvalid => "a sub-band's number of bit-planes is invalid",
            Self::PrecinctInvalid => "a precinct of the codestream is invalid",
            Self::ProgressionInvalid => "a progression order of the codestream is invalid",
            Self::PaletteUnresolvable => "the palette's indices could not be resolved",
            Self::ComponentTransformImpossible => {
                "the multiple component transformation is impossible on these components"
            }
            Self::YcbcrUnconvertible => "the image's YCbCr components could not be converted",
            Self::LabUnconvertible => "the image's CIELab components could not be converted",
            Self::Stopped(_) => "the JPEG 2000 decode was stopped",
        }
    }
}

impl core::fmt::Display for Error {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Truncated(place) => write!(formatter, "the JPEG 2000 data end {place}"),
            Self::MarkerExpected(marker) => {
                write!(
                    formatter,
                    "the codestream lacks its {marker} marker where it was due"
                )
            }
            Self::MarkerMissing(marker) => {
                write!(
                    formatter,
                    "the codestream's main header lacks its {marker} marker"
                )
            }
            Self::BrokenMarker(marker) => write!(
                formatter,
                "the codestream's {marker} marker segment says what T.800 Annex A does not allow"
            ),
            _ => formatter.write_str(self.sentence()),
        }
    }
}

impl From<atomos_budget::Exhausted> for Error {
    fn from(exhausted: atomos_budget::Exhausted) -> Self {
        Self::Stopped(Stop::Exhausted(exhausted))
    }
}

#[cfg(test)]
mod tests {
    use atomos_budget::{Budget, Limits, Stop};

    use super::Error;

    /// Verifies: REQ-PDF-140. Technique: exhaustive (every kind of error).
    /// Oracle: specification. Each kind says one sentence of its own,
    /// static for every instance: a kind without a field says it as its
    /// text; one with a field says its field in its text, and its sentence
    /// without it.
    #[test]
    fn each_error_says_a_sentence_of_its_own() {
        let stop = Budget::new(Limits {
            bytes: 0,
            work: u64::MAX,
        })
        .reserve(1)
        .map(drop)
        .map_err(Stop::from)
        .expect_err("a budget of no byte refuses one");
        let whole = [
            Error::NoSignature,
            Error::NoFileType,
            Error::BrokenBox,
            Error::NoCodestream,
            Error::UnsupportedColourSpace,
            Error::UnsupportedPrecision,
            Error::NoMarker,
            Error::UnknownMarker,
            Error::TileIndexBeyond,
            Error::TileOffsetsInvalid,
            Error::TooManyTiles,
            Error::PpmBesidePpt,
            Error::DimensionsInvalid,
            Error::TooManyChannels,
            Error::ComponentInvalid,
            Error::NoStepSizes,
            Error::TooFewStepSizes,
            Error::ExponentInvalid,
            Error::TooManyBitplanes,
            Error::TooManyLengthBits,
            Error::TooManyCodingPasses,
            Error::BitplaneCountInvalid,
            Error::PrecinctInvalid,
            Error::ProgressionInvalid,
            Error::PaletteUnresolvable,
            Error::ComponentTransformImpossible,
            Error::YcbcrUnconvertible,
            Error::LabUnconvertible,
            Error::Stopped(stop),
        ];
        let mut sentences = std::collections::BTreeSet::new();
        for error in whole {
            assert_eq!(error.to_string(), error.sentence());
            assert!(
                sentences.insert(error.sentence()),
                "{}",
                atomos_error::said(&error)
            );
        }
        for error in [
            Error::Truncated("FIELD"),
            Error::MarkerExpected("FIELD"),
            Error::MarkerMissing("FIELD"),
            Error::BrokenMarker("FIELD"),
        ] {
            assert!(
                error.to_string().contains("FIELD"),
                "{}",
                atomos_error::said(&error)
            );
            assert!(
                !error.sentence().contains("FIELD"),
                "{}",
                atomos_error::said(&error)
            );
            assert!(
                sentences.insert(error.sentence()),
                "{}",
                atomos_error::said(&error)
            );
        }
    }
}
