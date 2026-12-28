// SPDX-License-Identifier: Apache-2.0

//! The one ordered dither by which a page in grey becomes one bit of black
//! a pixel, for a printer that takes `black_1` and no grey: a blue-noise
//! threshold array of [`PERIOD`] by [`PERIOD`] cells, generated once by
//! Ulichney's void-and-cluster method ("The void-and-cluster method for
//! dither array generation", SPIE 1913, 1993) and kept as data
//! (`src/thresholds.rs`), its generator in the crate's tests
//! (`tests/dither.rs`), which hold the data to it byte for byte.
//!
//! The array's cells rank 0 to 4095; a cell of rank `r` holds the
//! threshold `r * 255 / 4096 + 1`, truncated, and a pixel of grey `g`
//! (sGray, 0 black) is inked where `g` is below its cell's threshold. Over
//! any [`PERIOD`] by [`PERIOD`] pixels a grey `g` leaves `ceil(g * 4096 /
//! 255)` of the 4096 uninked: the share of paper is `g / 255` within
//! 1/4096, 0 all ink and 255 none. A pixel's verdict depends on its place
//! on the page and its grey alone, so a page dithered in bands, in tiles
//! or on any number of threads is the same bits.

/// The side of the threshold array, in pixels: the dither's period across
/// and along the page.
pub const PERIOD: usize = 64;

use crate::thresholds::THRESHOLDS;

/// Whether the pixel at column `x` and line `y` of a page, of grey `grey`
/// in sGray, is inked by the dither.
///
/// ```
/// use atomos_printer_raster::inked;
///
/// assert!(inked(0, 0, 0));
/// assert!(!inked(0, 0, 255));
/// ```
#[must_use]
pub fn inked(x: usize, y: usize, grey: u8) -> bool {
    grey < THRESHOLDS[(y % PERIOD) * PERIOD + x % PERIOD]
}
