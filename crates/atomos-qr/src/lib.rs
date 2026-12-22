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
//! 1. the image is made black and white by an adaptive threshold, each
//!    pixel against a moving average along its row;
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
//! 5. its data read as segments -- numeric, alphanumeric, byte, kanji and
//!    ECI designators.
//!
//! [`read`] says every symbol it found, each read or why it was not. No
//! input makes it panic, and its work is bounded by the image's size: at
//! most 32 finder patterns and 8 symbols are taken, as quirc takes them.
//!
//! ```
//! let pixels = vec![255_u8; 64 * 48];
//! let frame = atomos_qr::Grey::new(64, 48, 64, &pixels)?;
//! assert!(atomos_qr::read(&frame).is_empty(), "a blank frame holds no code");
//! # Ok::<(), atomos_qr::Error>(())
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod code;
mod codewords;
mod decode;
mod error;
mod finder;
mod format;
mod geometry;
mod gf256;
mod grey;
mod grouping;
mod location;
mod matrix;
mod raster;
mod reed_solomon;
mod segments;
mod threshold;
mod versions;

pub use code::{Code, EccLevel, capacity};
pub use error::{Error, Mode};
pub use geometry::Point;
pub use grey::{Grey, LONGEST_SIDE};

/// Every symbol found in `image`, each read or the reason it was not, in
/// the order their corners are met scanning the image's rows from the
/// top: the same image gives the same answer, in the same order.
#[must_use]
pub fn read(image: &Grey<'_>) -> Vec<Result<Code, Error>> {
    let mut raster = threshold::binarised(image);
    let patterns = finder::located(&mut raster);
    let symbols = grouping::symbols(&mut raster, &patterns);
    symbols
        .iter()
        .map(|symbol| {
            let read = decode::decoded(&symbol.sampled(&raster))?;
            Ok(Code {
                payload: read.payload.bytes,
                eci: read.payload.eci,
                version: read.version,
                ecc: read.ecc,
                mask: read.mask,
                mirrored: read.mirrored,
                corners: symbol.corners,
            })
        })
        .collect()
}
