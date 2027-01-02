// SPDX-License-Identifier: Apache-2.0

//! An image item: a source that decodes at the scale it is asked for --
//! the codecs' reduced decodes, a JPEG's scaled inverse DCT -- the unit
//! square it is drawn on, and whether it is a stencil painted with a
//! colour (ISO 32000-2 §8.9.6.2).

use std::fmt;
use std::sync::Arc;

use atomos_budget::{Budget, Stop};
use atomos_raster::Raster;
use vello_cpu::kurbo::Affine;

use super::colour::ColourSpace;
use super::paint::Paint;

/// A source of an image's pixels, which the producer decodes.
pub trait Source: Send + Sync + fmt::Debug {
    /// The image's identity within its document: its decoded pixels are
    /// kept in the store under it.
    fn identity(&self) -> u64;

    /// Its stored width and height in pixels.
    fn size(&self) -> (u32, u32);

    /// Its pixels at the smallest scale the codec decodes at that still
    /// holds `width` by `height` -- the stored size where it has none --
    /// within `budget`: each pixel's components in the image's space
    /// ([`Image::space`]), and its alpha, straight, last where the raster
    /// has a channel more than the space has components. A grey or RGB
    /// raster of the grey or RGB space is in sRGB's transfer; a raster of
    /// another space says no colour of its own, the space governing its
    /// samples. `None` where there is nothing to draw.
    ///
    /// # Errors
    ///
    /// The budget's refusal or the request's cancellation, which stop the
    /// tile. A source whose pixels cannot be decoded answers no error but
    /// `None`, which the rasteriser leaves out and names as an unusable
    /// image.
    fn decoded(
        &self,
        width: u32,
        height: u32,
        budget: &Budget,
    ) -> Result<Option<Raster<'static>>, Stop>;
}

/// An image drawn. A record.
#[derive(Debug, Clone)]
pub struct Image {
    /// Its pixels' source.
    pub source: Arc<dyn Source>,
    /// The space its pixels' components are in, as the producer gave it:
    /// converted into sRGB at the item, as a colour's is
    /// ([`Colour::srgb`](super::colour::Colour::srgb)), before the image is
    /// resized. A stencil's pixels are its coverage, in no space.
    pub space: ColourSpace,
    /// The unit square, the image's first row at its top (y nought), into
    /// the list's space.
    pub transform: Affine,
    /// Whether it is smoothed where it is magnified (`/Interpolate`).
    pub interpolate: bool,
    /// For a stencil mask (`/ImageMask`), what is painted where its alpha
    /// -- or its grey, where it has none -- marks; `None` for an image
    /// drawn with its own colours.
    pub stencil: Option<Paint>,
}
