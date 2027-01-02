// SPDX-License-Identifier: Apache-2.0

//! The one resampler of atomos (decision 0247 §8, decision 0254 §2):
//! Lanczos3, three lobes a side, by separable convolution, in
//! premultiplied linear light.
//!
//! The decode helper sizes a photo's first frame to the screen with it
//! (`atomos-picture-loader`), and the display list (`atomos-paint`) holds
//! an image's pixels in its raster, for whatever draws the list to reduce
//! by the same filter. Both take it from this leaf, which depends on
//! nothing of atomos's, so that the decode helper does not link the
//! display list for it and the display list does not link the decode
//! helper's decoders.
//!
//! The resize averages light, so it runs in linear light (the image
//! editor's research, §7.4): the samples it is handed carry sRGB's
//! transfer, and each is taken out of the transfer as its row is read, the
//! sums put back into it as they are written. Averaged as they are stored,
//! a fine pattern of black and white would come out darker than its light,
//! at 128 of 255 where its light is 188. Alpha -- straight, not
//! premultiplied, in the raster handed over -- is multiplied into the
//! linear samples as they are read and divided out of the sums, so that a
//! transparent pixel lends a neighbour no colour.
//!
//! No linear copy of the picture is made: each row of the picture is read
//! once, taken into linear light and filtered along into a window of as
//! many rows, each the target's width, as the filter is tall, and each of
//! the target's rows is summed down the window's columns -- a sum over
//! whole rows, which the processor makes several lanes at a time. A
//! pixel's sums are four lanes, its channels padded, so that they too are
//! one vector each. The window is the target's width, so the room the
//! resize takes is the target's and the filter's, whatever the picture's.
//! The sums are 32-bit floats; the transfer is a table of the samples'
//! values each way.
//!
//! The target's rows are filtered in as many bands as the caller names,
//! the first on the caller's thread and each other on a scoped thread of
//! its own: the decode helper names eight (decision 0247 §8), a
//! rasteriser whose tiles are already spread over a pool names one.
//!
//! ```
//! use std::num::NonZeroUsize;
//!
//! use atomos_resample::{Layout, Raster, resized};
//!
//! // Columns of black and white one pixel wide, halved: away from the
//! // edges, where the filter reaches past the picture, the light of half
//! // of white, which sRGB's transfer encodes at 188 of 255.
//! let pixels = (0..16 * 8).map(|at| if at % 2 == 0 { 0 } else { 255 }).collect();
//! let raster = Raster { width: 16, height: 8, layout: Layout::G8, pixels };
//! let halved = resized(raster, 8, 4, NonZeroUsize::MIN)?;
//! let mut inner = halved.pixels.chunks(8).flat_map(|row| &row[2..6]);
//! assert!(inner.all(|&sample| (186..=190).contains(&sample)));
//! # Ok::<(), atomos_resample::Unfit>(())
//! ```

#![forbid(unsafe_code)]

mod filter;
mod transfer;

use std::num::NonZeroUsize;

/// How a raster's pixels lie: their channels, alpha the last where there
/// is one, of eight bits a sample or sixteen, little-endian.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Layout {
    /// Grey, eight bits.
    G8,
    /// Grey and alpha, eight bits each.
    G8a8,
    /// Red, green and blue, eight bits each.
    R8g8b8,
    /// Red, green, blue and alpha, eight bits each.
    R8g8b8a8,
    /// Grey, sixteen bits.
    G16,
    /// Grey and alpha, sixteen bits each.
    G16a16,
    /// Red, green and blue, sixteen bits each.
    R16g16b16,
    /// Red, green, blue and alpha, sixteen bits each.
    R16g16b16a16,
}

impl Layout {
    /// Every layout.
    pub const ALL: [Self; 8] = [
        Self::G8,
        Self::G8a8,
        Self::R8g8b8,
        Self::R8g8b8a8,
        Self::G16,
        Self::G16a16,
        Self::R16g16b16,
        Self::R16g16b16a16,
    ];

    /// The samples of a pixel.
    #[must_use]
    pub fn channels(self) -> usize {
        match self {
            Self::G8 | Self::G16 => 1,
            Self::G8a8 | Self::G16a16 => 2,
            Self::R8g8b8 | Self::R16g16b16 => 3,
            Self::R8g8b8a8 | Self::R16g16b16a16 => 4,
        }
    }

    /// Whether a sample has sixteen bits rather than eight.
    #[must_use]
    pub fn sixteen_bits(self) -> bool {
        matches!(
            self,
            Self::G16 | Self::G16a16 | Self::R16g16b16 | Self::R16g16b16a16
        )
    }

    /// Whether a pixel's last sample is its alpha.
    #[must_use]
    pub fn has_alpha(self) -> bool {
        self.channels().is_multiple_of(2)
    }

    /// The bytes of a pixel.
    #[must_use]
    pub fn pixel_bytes(self) -> usize {
        self.channels() * if self.sixteen_bits() { 2 } else { 1 }
    }
}

/// A picture's pixels: its rows top to bottom, without padding, its
/// samples in sRGB's transfer and its alpha straight. A record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Raster {
    /// Its width in pixels.
    pub width: u32,
    /// Its height in pixels.
    pub height: u32,
    /// How its pixels lie.
    pub layout: Layout,
    /// Its rows, top to bottom; sixteen-bit samples little-endian.
    pub pixels: Vec<u8>,
}

atomos_error::error! {
    /// A resize that cannot be made.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Unfit {
        /// The raster's pixels are not as many bytes as its size and layout
        /// make.
        #[error("the raster's pixels are not the bytes of its size")]
        Short,
        /// The raster, or the size asked for, has no pixel.
        #[error("the raster or the size asked for has no pixel")]
        Empty,
    }
}

/// `raster` resized to `width` by `height` in premultiplied linear light,
/// its rows filtered in `threads` bands: itself where it is that size
/// already.
///
/// # Errors
///
/// [`Unfit::Short`] where the raster's pixels are not its size's;
/// [`Unfit::Empty`] where the raster or the size asked for has no pixel.
pub fn resized(
    raster: Raster,
    width: u32,
    height: u32,
    threads: NonZeroUsize,
) -> Result<Raster, Unfit> {
    if [width, height, raster.width, raster.height].contains(&0) {
        return Err(Unfit::Empty);
    }
    let layout = raster.layout;
    let row_bytes = usize::try_from(raster.width)
        .ok()
        .and_then(|width| width.checked_mul(layout.pixel_bytes()));
    let whole = row_bytes.and_then(|row| {
        usize::try_from(raster.height)
            .ok()
            .and_then(|rows| rows.checked_mul(row))
    });
    if whole != Some(raster.pixels.len()) {
        return Err(Unfit::Short);
    }
    if (raster.width, raster.height) == (width, height) {
        return Ok(raster);
    }
    let pixels = filter::filtered(&raster, width, height, threads);
    Ok(Raster {
        width,
        height,
        layout,
        pixels,
    })
}
