// SPDX-License-Identifier: Apache-2.0
//
// From rqrr 0.11.0 by WanzenBug, under the MIT licence, which follows
// quirc by Daniel Beer, under the ISC licence; their notices are in this
// crate's ATTRIBUTION.md. Adopted and changed for atomos as decision 0265
// records.

//! QR codes read from a greyscale image (decision 0265; ISO/IEC
//! 18004:2015): the Camera's viewfinder frames, read for a code to act on.
//!
//! It is rqrr adopted, and with it quirc's algorithm, in five steps:
//!
//! 1. the image is made black and white by a threshold that adapts to
//!    its surroundings, each pixel against the blocks of eight by eight
//!    pixels around its own -- the mean of their black points, as `ZXing`
//!    takes it, or, where that reads no symbol, the midpoint of their
//!    darkest and lightest pixel;
//! 2. the finder patterns are found -- the rows that cross a dark ring
//!    around a dark stone in the ratio 1:1:3:1:1 --, their corners measured
//!    by flood fill;
//! 3. they are grouped in threes, a corner and a neighbour along each of
//!    its axes, and each group's version measured along its timing
//!    patterns, its alignment pattern found and the homography from its
//!    modules to the image fitted and refined against every pattern the
//!    version has;
//! 4. each symbol's modules are sampled through its homography, its format
//!    information read, its codewords taken apart and corrected by
//!    Reed-Solomon;
//! 5. its data read as segments -- numeric, alphanumeric, byte, kanji, ECI
//!    designators and a structured append header -- into runs of bytes,
//!    each with the character set it is in.
//!
//! [`read`] says every symbol it found, each read or why it was not. No
//! input makes it panic, and its work is bounded by the image's size: an
//! image is read at most four times -- by each threshold, dark on light
//! and light on dark --, and in each reading at most 32 finder patterns
//! and 8 symbols are taken, as quirc takes them, the search for alignment
//! patterns visits at most as many places as the image has pixels, the
//! timing lines cross at most as many pixels again, and at most 32
//! homographies are refined, whatever the number of groups tried. Three
//! finder patterns whose grid holds no format that reads are no symbol,
//! and are not said, nor are three whose timing line changes as no
//! timing pattern does; the finder-like shapes of a symbol's data join no
//! group said not read once it is found, nor is a group said not read
//! whose modules cover a finder pattern of a symbol found -- so an outer
//! code not read around an inner one read is neither read nor said --, a
//! group that reads is a symbol wherever it lies, and every symbol that
//! reads is taken before any is said not read; three finder-like shapes
//! elsewhere whose grid holds a format by chance are said as a symbol not
//! read, never as a payload.
//!
//! ```
//! let pixels = vec![255_u8; 64 * 48];
//! let frame = atomos_qr::Grey::new(64, 48, 64, &pixels)?;
//! assert!(atomos_qr::read(&frame).is_empty(), "a blank frame holds no code");
//! # Ok::<(), atomos_qr::Refused>(())
//! ```

#![forbid(unsafe_code)]

mod code;
mod codewords;
mod decode;
mod encode;
mod error;
mod finder;
mod format;
mod geometry;
mod gf256;
mod grey;
mod grouping;
mod location;
mod matrix;
mod payload;
mod raster;
mod reed_solomon;
mod segments;
mod threshold;
mod versions;

pub use code::{Code, ErrorCorrectionLevel, capacity};
pub use encode::{
    Segment, Symbol, Unencodable, codewords, correction_capacity, data_codewords, encode, placed,
};
pub use error::{Error, Mode, Refused};
pub use grey::{Grey, LONGEST_SIDE, MOST_PIXELS};
pub use payload::{CharacterSet, Part, Payload, Run};

/// The readings a frame is read in, in turn, until one reads a symbol:
/// dark on light, then light on dark (section 6.2's reflectance
/// reversal), each first by the block threshold and then by the midpoint
/// (measurement 0331: the block threshold reads more symbols blurred, the
/// midpoint more of two or three pixels a module, turned or in
/// perspective; the two in turn read, condition by condition of the
/// seeded corpus, what either reads alone).
const READINGS: [(bool, threshold::Threshold); 4] = [
    (false, threshold::Threshold::Block),
    (false, threshold::Threshold::Midpoint),
    (true, threshold::Threshold::Block),
    (true, threshold::Threshold::Midpoint),
];

/// Every symbol found in `image`, each read or the reason it was not, in
/// the order they are found -- those read first, each pass of the
/// grouping in the order its corners are met scanning the image's rows
/// from the top, then those not read, the one whose function patterns the
/// image holds best first --: the same image gives the same answer, in the
/// same order. The image is read dark on light by the block threshold,
/// then by the midpoint, then light on dark by each (section 6.2's
/// reflectance reversal), and the first reading that reads a symbol is the
/// answer; where none reads one, the first that found a symbol not read.
/// The symbols found light on dark say so.
#[must_use]
pub fn read(image: &Grey<'_>) -> Vec<Result<Code, Error>> {
    let blocks = threshold::Blocks::of(*image);
    let mut refused = Vec::new();
    for (inverted, threshold) in READINGS {
        let found = symbols(&blocks, inverted, threshold);
        if found.iter().any(Result::is_ok) {
            return found;
        }
        if refused.is_empty() {
            refused = found;
        }
    }
    refused
}

/// Every symbol found in the image of `blocks` made black and white by
/// `threshold`, read as dark on light, or light on dark where `inverted`.
fn symbols(
    blocks: &threshold::Blocks<'_>,
    inverted: bool,
    threshold: threshold::Threshold,
) -> Vec<Result<Code, Error>> {
    let mut raster = threshold::binarised(blocks, inverted, threshold);
    let patterns = finder::located(&mut raster);
    grouping::symbols(&mut raster, &patterns)
        .into_iter()
        .map(|read| {
            let read = read?;
            Ok(Code {
                payload: read.segments.payload,
                part: read.segments.part,
                version: read.version,
                level: read.level,
                mask: read.mask,
                mirrored: read.mirrored,
                inverted,
                corrected_codewords: read.corrected,
            })
        })
        .collect()
}
