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
//! The resampler takes a raster of `atomos-raster`, the one description of
//! pixels in memory (decision 0421 point 1): grey or RGB, an alpha after
//! them straight or none, of eight bits a sample or sixteen whole, its
//! colour in sRGB's transfer. A raster of any other form is refused by
//! name, never resized as if it were one of these.
//!
//! ```
//! use std::num::NonZeroUsize;
//!
//! use atomos_raster::{Alpha, Channels, Colour, Form, Layout, Raster, Sample};
//! use atomos_resample::resized;
//!
//! // Columns of black and white one pixel wide, halved: away from the
//! // edges, where the filter reaches past the picture, the light of half
//! // of white, which sRGB's transfer encodes at 188 of 255.
//! let pixels: Vec<u8> = (0..16 * 8).map(|at| if at % 2 == 0 { 0 } else { 255 }).collect();
//! let form = Form {
//!     width: 16,
//!     height: 8,
//!     layout: Layout::Interleaved(Channels::Grey),
//!     sample: Sample::U8,
//!     alpha: Alpha::None,
//!     colour: Colour::SRGB,
//! };
//! let halved = resized(Raster::packed(form, pixels)?, 8, 4, NonZeroUsize::MIN)?;
//! let mut inner = (0..4).flat_map(|y| halved.row(0, y).unwrap_or_default()[2..6].to_vec());
//! assert!(inner.all(|sample| (186..=190).contains(&sample)));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

mod filter;
mod transfer;

use std::borrow::Cow;
use std::num::NonZeroUsize;

use atomos_raster::{
    Alpha, Channels, ClosedForm, Colour, Form, Layout, Raster, Sample, Transfer,
    TransferCharacteristics, bounded,
};

/// How the filter reads a raster's pixels: their channels, alpha the last
/// where there is one, of eight bits a sample or sixteen, little-endian.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Samples {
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

impl Samples {
    /// How the filter reads pixels of `form`: none for a form it does not
    /// resize.
    fn of(form: &Form) -> Option<Self> {
        let sixteen = match form.sample {
            Sample::U8 => false,
            sample if sample == Sample::U16_WHOLE => true,
            _ => return None,
        };
        if form.alpha == Alpha::Premultiplied {
            return None;
        }
        let Layout::Interleaved(channels) = form.layout else {
            return None;
        };
        Some(match (channels, sixteen) {
            (Channels::Grey, false) => Self::G8,
            (Channels::GreyAlpha, false) => Self::G8a8,
            (Channels::Rgb, false) => Self::R8g8b8,
            (Channels::Rgba, false) => Self::R8g8b8a8,
            (Channels::Grey, true) => Self::G16,
            (Channels::GreyAlpha, true) => Self::G16a16,
            (Channels::Rgb, true) => Self::R16g16b16,
            (Channels::Rgba, true) => Self::R16g16b16a16,
            _ => return None,
        })
    }
}

/// A resize that cannot be made.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum Unfit {
    /// The size asked for has no pixel, or is beyond a raster's bounds.
    #[error("a raster of {width} by {height} pixels cannot be made")]
    Size {
        /// The width asked for.
        width: u32,
        /// The height asked for.
        height: u32,
    },
    /// The raster's samples are of a form the resampler does not read: not
    /// grey or RGB interleaved with a straight alpha last or none, or not
    /// of eight bits or sixteen whole.
    #[error("the resampler reads no {layout} of {sample}")]
    Layout {
        /// The raster's layout.
        layout: Layout,
        /// Its samples.
        sample: Sample,
    },
    /// The raster's colour is not in sRGB's transfer, which the resampler
    /// takes out of the samples to average their light.
    #[error("the resampler takes samples in sRGB's transfer, not of {colour}")]
    Transfer {
        /// Its colour.
        colour: Colour,
    },
}

/// Whether `colour` codes its light by sRGB's transfer.
fn srgb_transfer(colour: &Colour) -> bool {
    match colour {
        Colour::CodePoints(points) => points.transfer == TransferCharacteristics::Srgb,
        Colour::Closed(form) => matches!(
            **form,
            ClosedForm::Curves {
                transfer: Transfer::Named(TransferCharacteristics::Srgb),
                ..
            }
        ),
        Colour::Unstated => false,
    }
}

/// `raster` resized to `width` by `height` in premultiplied linear light,
/// its rows filtered in `threads` bands: itself where it is that size
/// already.
///
/// # Errors
///
/// [`Unfit::Size`] for a size of no pixel or beyond the bounds;
/// [`Unfit::Layout`] for samples the resampler does not read;
/// [`Unfit::Transfer`] for a colour not in sRGB's transfer.
pub fn resized(
    raster: Raster<'_>,
    width: u32,
    height: u32,
    threads: NonZeroUsize,
) -> Result<Raster<'_>, Unfit> {
    if !bounded(width, height) {
        return Err(Unfit::Size { width, height });
    }
    let form = raster.form();
    let samples = Samples::of(form).ok_or(Unfit::Layout {
        layout: form.layout,
        sample: form.sample,
    })?;
    if !srgb_transfer(&form.colour) {
        return Err(Unfit::Transfer {
            colour: form.colour.clone(),
        });
    }
    if (raster.width(), raster.height()) == (width, height) {
        return Ok(raster);
    }
    // The filter reads rows without padding: the plane as it is where its
    // stride is a row's, packed where it is not.
    let packed = if form.packed_length() == Some(raster.planes()[0].bytes().len()) {
        Cow::Borrowed(raster.planes()[0].bytes())
    } else {
        Cow::Owned(raster.packed_bytes())
    };
    let pixels = filter::filtered(
        &packed,
        samples,
        (raster.width(), raster.height()),
        (width, height),
        threads,
    );
    let form = Form {
        width,
        height,
        ..form.clone()
    };
    // The filter writes every row of the size asked for, packed.
    Raster::packed(form, pixels).map_err(|_| Unfit::Size { width, height })
}
