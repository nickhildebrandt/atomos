// SPDX-License-Identifier: Apache-2.0

//! Follows `hayro-jbig2`: `hayro-jbig2/src/error.rs`; the one enum in place of
//! upstream's nine, the variants that only its strict reading raised removed,
//! and the budget's stop are atomos's own.
//!
//! Why a JBIG2 stream could not be read or a page not decoded.

use atomos_budget::{Exhausted, Stop};

atomos_error::error! {
    /// Why a JBIG2 stream could not be read, or one of its pages not decoded.
    ///
    /// The decode is lenient where PDF readers are: a region that fails is
    /// left out of its page, and only what stops the whole page is an error.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Error {
        /// The data end inside a segment or a field: the data ended early.
        Truncated,
        /// A file does not start with T.88 Annex D.4.1's identifier.
        NotAFile,
        /// A file header sets one of its reserved flag bits.
        ReservedBits,
        /// A page has no page information segment (T.88 section 7.4.8).
        NoPageInformation,
        /// A page's height is left open, and no end-of-stripe segment says
        /// where it ends.
        UnknownPageHeight,
        /// A page or the size asked for it is 0 pixels wide or high.
        EmptyPage,
        /// A bitmap is wider or higher than 2^22 pixels, past which its
        /// coordinates would leave the range of `i32`: beyond the decoder's
        /// bound.
        BitmapTooLarge,
        /// A halftone grid is wider or higher than 2^22 cells: beyond the
        /// decoder's bound.
        GridTooLarge,
        /// A size delta -- a height class's, a symbol's width, a refined
        /// instance's width or height -- takes a size below 0.
        NegativeSize,
        /// A segment header gives 5 or 6 as its short count of referred-to
        /// segments, which T.88 section 7.2.4 reserves.
        ReferredCount,
        /// A segment refers to itself or to a segment after it.
        ForwardReference,
        /// An immediate generic region of unknown length has no end marker
        /// (T.88 section 7.2.7).
        MissingEndMarker,
        /// A segment other than an immediate generic region leaves its data
        /// length open, which T.88 section 7.2.7 allows that region alone.
        UnknownLength,
        /// A halftone region refers to no pattern dictionary.
        MissingPatternDictionary,
        /// A region uses the colour extension (T.88 section 7.4.1.5), a part
        /// of the standard not decoded.
        UnsupportedColourExtension,
        /// A region names a combination operator above 4.
        CombinationOperator,
        /// A region's stated size contradicts its data or its reference.
        RegionSize,
        /// An adaptive template pixel lies at or after the pixel it predicts.
        AdaptivePixel,
        /// Huffman-coded data holds no code of its table, or a table is
        /// broken.
        HuffmanCode,
        /// MMR-coded data hold a bit pattern that is no code of T.6 where it
        /// stands (section 6.2.6).
        MmrCode,
        /// A region's flags select a standard Huffman table that does not
        /// exist.
        HuffmanSelection,
        /// A region selects more custom Huffman tables than it refers to.
        MissingHuffmanTables,
        /// An arithmetic integer lies outside -2^31 to 2^31 - 1 (T.88 Annex
        /// A.2's last range: 32 bits and 4,436).
        IntegerTooLarge,
        /// An out-of-band value stands where a number must.
        OutOfBand,
        /// A symbol dictionary or text region would hold more than 2^20
        /// symbols: beyond the decoder's bound.
        TooManySymbols,
        /// A symbol dictionary holds more symbols than it states.
        MoreSymbolsThanStated,
        /// A symbol dictionary exports another number of symbols than it
        /// states.
        ExportedCount,
        /// A symbol ID names no symbol.
        SymbolOutOfRange,
        /// A symbol dictionary's data contradicts its header: an aggregate of
        /// no instance, more empty height classes than symbols, more export
        /// runs than symbols, reused contexts of another template.
        SymbolDictionary,
        /// A text region's strip delta overflows.
        StripDelta,
        /// A symbol's place in a text region overflows.
        Placement,
        /// A symbol index overflows.
        Index,
        /// The budget or the request stopped the decode; the stop, its source,
        /// names the bound it met: what was asked of which resource and what
        /// was left.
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
            Self::Truncated => "the JBIG2 data end inside a segment",
            Self::NotAFile => "the data does not start with the JBIG2 file header's identifier",
            Self::ReservedBits => "the JBIG2 file header sets reserved bits",
            Self::NoPageInformation => "the page has no page information segment",
            Self::UnknownPageHeight => {
                "the page's height is left open and no end of stripe gives it"
            }
            Self::EmptyPage => "the page is 0 pixels wide or high",
            Self::BitmapTooLarge => "a bitmap is wider or higher than 4,194,304 pixels",
            Self::GridTooLarge => "a halftone grid is wider or higher than 4,194,304 cells",
            Self::NegativeSize => "a size delta makes a width or height less than 0",
            Self::ReferredCount => {
                "a segment header gives a reserved count of referred-to segments"
            }
            Self::ForwardReference => "a segment refers to itself or to a segment after it",
            Self::MissingEndMarker => {
                "an immediate generic region of unknown length has no end marker"
            }
            Self::UnknownLength => {
                "a segment other than an immediate generic region leaves its length open"
            }
            Self::MissingPatternDictionary => "a halftone region refers to no pattern dictionary",
            Self::UnsupportedColourExtension => "a region's colour extension is not supported",
            Self::CombinationOperator => "a region names a combination operator above 4",
            Self::RegionSize => "a region's size contradicts its data or its reference",
            Self::AdaptivePixel => {
                "an adaptive template pixel lies at or after the pixel it predicts"
            }
            Self::HuffmanCode => "the Huffman-coded data holds no code of its table",
            Self::MmrCode => "the MMR-coded data hold a pattern that is no code where it stands",
            Self::HuffmanSelection => "a region selects a Huffman table that does not exist",
            Self::MissingHuffmanTables => {
                "a region selects more custom Huffman tables than it refers to"
            }
            Self::IntegerTooLarge => {
                "an arithmetic integer is more than 2,147,483,647 or less than -2,147,483,648"
            }
            Self::OutOfBand => "an out-of-band value stands where a number must",
            Self::TooManySymbols => {
                "a symbol dictionary or text region holds more than 1,048,576 symbols"
            }
            Self::MoreSymbolsThanStated => "a symbol dictionary holds more symbols than it states",
            Self::ExportedCount => {
                "a symbol dictionary exports another number of symbols than it states"
            }
            Self::SymbolOutOfRange => "a symbol ID names no symbol",
            Self::SymbolDictionary => "a symbol dictionary's data contradicts its header",
            Self::StripDelta => "a text region's strip delta overflows",
            Self::Placement => "a symbol's place overflows",
            Self::Index => "a symbol index overflows",
            Self::Stopped(_) => "the JBIG2 decode was stopped",
        }
    }
}

impl core::fmt::Display for Error {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str(self.sentence())
    }
}

impl From<Exhausted> for Error {
    fn from(refusal: Exhausted) -> Self {
        Self::Stopped(Stop::Exhausted(refusal))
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
            Error::Truncated,
            Error::NotAFile,
            Error::ReservedBits,
            Error::NoPageInformation,
            Error::UnknownPageHeight,
            Error::EmptyPage,
            Error::BitmapTooLarge,
            Error::GridTooLarge,
            Error::NegativeSize,
            Error::ReferredCount,
            Error::ForwardReference,
            Error::MissingEndMarker,
            Error::UnknownLength,
            Error::MissingPatternDictionary,
            Error::UnsupportedColourExtension,
            Error::CombinationOperator,
            Error::RegionSize,
            Error::AdaptivePixel,
            Error::HuffmanCode,
            Error::MmrCode,
            Error::HuffmanSelection,
            Error::MissingHuffmanTables,
            Error::IntegerTooLarge,
            Error::OutOfBand,
            Error::TooManySymbols,
            Error::MoreSymbolsThanStated,
            Error::ExportedCount,
            Error::SymbolOutOfRange,
            Error::SymbolDictionary,
            Error::StripDelta,
            Error::Placement,
            Error::Index,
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
    }
}
