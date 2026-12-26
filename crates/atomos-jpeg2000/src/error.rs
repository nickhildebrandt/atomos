// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jpeg2000's `error` at upstream commit abc33a272 by Laurenz
// Stampfl and the hayro authors, under Apache-2.0 OR MIT (ATTRIBUTION.md);
// its seven nested enums made one, each variant named for what happened,
// and the budget's stop in place of upstream's cancellation are atomos's
// own.

//! Why an image could not be read or decoded.

use atomos_budget::Stop;

/// Why an image could not be read or decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The data start neither with a JP2 signature box nor with a
    /// codestream's SOC and SIZ markers.
    #[error("the data are neither a JP2 file nor a JPEG 2000 codestream")]
    NoSignature,
    /// The JP2 file's second box is no file type box (T.800 I.5.2).
    #[error("the JP2 file has no file type box after its signature")]
    NoFileType,
    /// A box of the JP2 file is cut short or says what cannot be.
    #[error("a box of the JP2 file is broken")]
    BrokenBox,
    /// The JP2 file holds no header box or no contiguous codestream box.
    #[error("the JP2 file holds no codestream")]
    NoCodestream,
    /// The colour specification names an enumerated colour space this
    /// decoder does not convert (T.801 Table M.25).
    #[error("the image's enumerated colour space is not supported")]
    UnsupportedColourSpace,
    /// Where a marker was due, the bytes are no marker.
    #[error("the codestream holds no marker where one was due")]
    NoMarker,
    /// A marker that T.800 Annex A does not define stands in a header.
    #[error("the codestream holds a marker this decoder does not know")]
    UnknownMarker,
    /// A marker other than the one T.800 Annex A requires stands there.
    #[error("the codestream lacks its {0} marker where it was due")]
    MarkerExpected(&'static str),
    /// The main header lacks a marker T.800 Table A.2 requires.
    #[error("the codestream's main header lacks its {0} marker")]
    MarkerMissing(&'static str),
    /// A marker segment is cut short or says what cannot be.
    #[error("the codestream's {0} marker segment is broken")]
    BrokenMarker(&'static str),
    /// A tile-part's SOT names a tile the image does not have.
    #[error("a tile-part names a tile index beyond the image's tiles")]
    TileIndexBeyond,
    /// The SIZ marker places the tiles where they do not cover the image.
    #[error("the codestream's tile offsets do not cover the image")]
    TileOffsetsInvalid,
    /// The SIZ marker's grid has more tiles than a tile-part can name:
    /// 65,535, Isot's indices 0 to 65,534 (T.800 A.4.2).
    #[error("the codestream's grid has more than 65,535 tiles")]
    TooManyTiles,
    /// A tile-part header holds a PPT marker although the main header
    /// holds PPM markers (T.800 A.7.4).
    #[error("a tile-part holds a PPT marker beside the main header's PPM markers")]
    PpmBesidePpt,
    /// The SIZ marker states an image, tile or offset of no size.
    #[error("the codestream states an image of invalid dimensions")]
    DimensionsInvalid,
    /// The image has more channels than a colour space can name.
    #[error("the image has more channels than a colour space names")]
    TooManyChannels,
    /// A component's size, coding style or quantisation is invalid.
    #[error("a component's parameters are invalid")]
    ComponentInvalid,
    /// A quantisation marker gives no step size at all.
    #[error("a component's quantisation gives no step size")]
    NoStepSizes,
    /// A quantisation marker gives fewer step sizes than the
    /// decomposition levels need (T.800 A.6.4).
    #[error("a component's quantisation gives fewer step sizes than its levels need")]
    TooFewStepSizes,
    /// A derived quantisation's exponent falls below zero (T.800 E.1.1.1).
    #[error("a component's derived quantisation exponent is invalid")]
    ExponentInvalid,
    /// A sub-band would need more bit-planes than 31 (T.800 E.1.1.2).
    #[error("a sub-band needs more bit-planes than the decoder holds")]
    TooManyBitplanes,
    /// A sub-band's guard bits, exponent and region shift give no bit-plane.
    #[error("a sub-band's number of bit-planes is invalid")]
    BitplaneCountInvalid,
    /// A precinct's size leaves no room for a code-block (T.800 B.6).
    #[error("a precinct of the codestream is invalid")]
    PrecinctInvalid,
    /// A progression order's precincts could not be laid out.
    #[error("a progression order of the codestream is invalid")]
    ProgressionInvalid,
    /// A palette's component mapping names a component or a column that
    /// is not there (T.800 I.5.3.5).
    #[error("the palette's indices could not be resolved")]
    PaletteUnresolvable,
    /// The multiple component transformation applies to components of
    /// unlike wavelets or sizes (T.800 G.2).
    #[error("the multiple component transformation is impossible on these components")]
    ComponentTransformImpossible,
    /// An sYCC or YCCK image has fewer than three components.
    #[error("the image's YCbCr components could not be converted")]
    YcbcrUnconvertible,
    /// A `CIELab` image has fewer than three components or one of fewer
    /// than four bits.
    #[error("the image's CIELab components could not be converted")]
    LabUnconvertible,
    /// The budget refused the bytes or the work, or the request is stale.
    #[error("the decode was stopped")]
    Stopped(#[from] Stop),
}

impl From<atomos_budget::Exhausted> for Error {
    fn from(exhausted: atomos_budget::Exhausted) -> Self {
        Self::Stopped(Stop::Exhausted(exhausted))
    }
}
