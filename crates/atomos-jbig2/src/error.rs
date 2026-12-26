// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jbig2's `error.rs` at upstream commit abc33a272 by Laurenz
// Stampfl and the hayro authors, under Apache-2.0 OR MIT (ATTRIBUTION.md);
// the one enum in place of upstream's nine, the variants that only its
// strict reading raised removed, and the budget's stop are atomos's own.

//! Why a JBIG2 stream could not be read or a page not decoded.

use atomos_budget::{Exhausted, Stop};

/// Why a JBIG2 stream could not be read, or one of its pages not decoded.
///
/// The decode is lenient where PDF readers are: a region that fails is
/// left out of its page, and only what stops the whole page is an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The data ends inside a segment or a field.
    #[error("the JBIG2 data ends inside a segment")]
    Truncated,
    /// A file does not start with T.88 Annex D.4.1's identifier.
    #[error("the data does not start with the JBIG2 file header's identifier")]
    NotAFile,
    /// A file header sets one of its reserved flag bits.
    #[error("the JBIG2 file header sets reserved bits")]
    ReservedBits,
    /// A page has no page information segment (T.88 section 7.4.8).
    #[error("the page has no page information segment")]
    NoPageInformation,
    /// A page's height is left open, and no end-of-stripe segment says
    /// where it ends.
    #[error("the page's height is left open and no end of stripe gives it")]
    UnknownPageHeight,
    /// A page or the size asked for it is 0 pixels wide or high.
    #[error("the page is 0 pixels wide or high")]
    EmptyPage,
    /// A bitmap is wider or higher than 2^22 pixels, past which its
    /// coordinates would leave the range of `i32`.
    #[error("a bitmap is wider or higher than 4,194,304 pixels")]
    BitmapSize,
    /// A halftone grid is wider or higher than 2^22 cells.
    #[error("a halftone grid is wider or higher than 4,194,304 cells")]
    GridSize,
    /// A segment header gives 5 or 6 as its short count of referred-to
    /// segments, which T.88 section 7.2.4 reserves.
    #[error("a segment header gives a reserved count of referred-to segments")]
    ReferredCount,
    /// A segment refers to itself or to a segment after it.
    #[error("a segment refers to itself or to a segment after it")]
    ForwardReference,
    /// An immediate generic region of unknown length has no end marker
    /// (T.88 section 7.2.7).
    #[error("an immediate generic region of unknown length has no end marker")]
    MissingEndMarker,
    /// A halftone region refers to no pattern dictionary.
    #[error("a halftone region refers to no pattern dictionary")]
    MissingPatternDictionary,
    /// A region uses the colour extension (T.88 section 7.4.1.5), which
    /// is not decoded.
    #[error("a region uses the colour extension, which is not decoded")]
    ColourExtension,
    /// A region names a combination operator above 4.
    #[error("a region names a combination operator above 4")]
    CombinationOperator,
    /// A region's stated size contradicts its data or its reference.
    #[error("a region's size contradicts its data or its reference")]
    RegionSize,
    /// An adaptive template pixel lies at or after the pixel it predicts.
    #[error("an adaptive template pixel lies at or after the pixel it predicts")]
    AdaptivePixel,
    /// Huffman-coded data holds no code of its table, or a table is
    /// broken.
    #[error("the Huffman-coded data holds no code of its table")]
    HuffmanCode,
    /// A region's flags select a standard Huffman table that does not
    /// exist.
    #[error("a region selects a Huffman table that does not exist")]
    HuffmanSelection,
    /// A region selects more custom Huffman tables than it refers to.
    #[error("a region selects more custom Huffman tables than it refers to")]
    MissingHuffmanTables,
    /// An out-of-band value stands where a number must.
    #[error("an out-of-band value stands where a number must")]
    OutOfBand,
    /// A symbol dictionary or text region would hold more than 2^20
    /// symbols.
    #[error("more than 1,048,576 symbols")]
    SymbolCount,
    /// A symbol dictionary holds more symbols than it states.
    #[error("a symbol dictionary holds more symbols than it states")]
    TooManySymbols,
    /// A symbol dictionary exports another number of symbols than it
    /// states.
    #[error("a symbol dictionary exports another number of symbols than it states")]
    ExportedCount,
    /// A symbol ID names no symbol.
    #[error("a symbol ID names no symbol")]
    SymbolOutOfRange,
    /// A symbol dictionary's data contradicts its header: an aggregate of
    /// no instance, more empty height classes than symbols, more export
    /// runs than symbols, reused contexts of another template.
    #[error("a symbol dictionary's data contradicts its header")]
    SymbolDictionary,
    /// A text region's strip delta overflows.
    #[error("a text region's strip delta overflows")]
    StripDelta,
    /// A symbol's place in a text region overflows.
    #[error("a symbol's place overflows")]
    Placement,
    /// A symbol index overflows.
    #[error("a symbol index overflows")]
    Index,
    /// The budget or the request stopped the decode.
    #[error("the JBIG2 decode was stopped")]
    Stopped(#[from] Stop),
}

impl From<Exhausted> for Error {
    fn from(refusal: Exhausted) -> Self {
        Self::Stopped(Stop::Exhausted(refusal))
    }
}
