// SPDX-License-Identifier: Apache-2.0

//! The one description of pixels in memory and of their colour ([decision
//! 0421](../../../docs/decisions/0421-one-picture-library-of-atomos-s-own.md)
//! point 1): what a picture's decoder hands over, a video frame is, a
//! writer takes and a renderer draws, so that a still and a frame reach a
//! renderer in one form.
//!
//! - A [`Raster`] is a [`Form`] -- its width and height, its [`Layout`],
//!   its [`Sample`], its [`Alpha`] and its [`Colour`] -- and one to four
//!   [`Plane`]s, each owned or borrowed with its stride. Every constructor
//!   holds the planes to the form: a raster whose planes do not hold its
//!   layout exactly, its last row ending each, cannot be made, and each
//!   refusal names its reason ([`Refused`]).
//! - A [`Layout`] is interleaved -- grey, grey and alpha, RGB and RGBA in
//!   each order of their channels, a page's CMYK and its 1 to 32
//!   colourants ([`Channels`]) -- or Y', Cb and Cr in planes of their own
//!   ([`Planar`]), the chroma subsampled 4:4:4, 4:2:2, 4:2:0, 4:1:1 or
//!   4:4:0 and sited by the chroma sample location types 0 to 5 of H.264's
//!   and H.265's VUI, as FFmpeg's `AVChromaLocation` carries them
//!   ([`ChromaLocation`]), an alpha plane after them where there is one.
//! - A [`Sample`] is an eight-bit integer, a sixteen-bit one with its
//!   significant bits (9 to 16, the code in the low bits), or a 16- or
//!   32-bit float, little-endian.
//! - A [`Colour`] is ITU-T H.273's code points ([`CodePoints`]), a closed
//!   form a profile reduces to ([`ClosedForm`]: the chromaticities of the
//!   primaries and the white with a named transfer or a sampled curve of
//!   at most [`MOST_CURVE_ENTRIES`] entries a channel, or a table of at
//!   most 33^3 colours), or none of its own where a document's colour
//!   space governs the samples ([`Colour::Unstated`]).
//! - A [`Frame`] is a raster of an animation, how long it is shown and
//!   where it lies on the canvas, its disposal resolved; an [`Animation`]
//!   holds at most [`MOST_FRAMES`] of them within the bytes of its
//!   request's budget, refused at the frame past either.
//! - The bounds are a raster's own: [`LONGEST_SIDE`] and [`MOST_PIXELS`].
//!
//! What stays apart, as needed differences: the graphics card's own
//! texture formats (`atomos-graphics`), the compositor's ARGB8888 client
//! buffers (the Wayland wire's format), an editor's floating-point planes
//! (an algorithm's working store), and the PDF engine's packed forms --
//! samples of 1, 2 and 4 bits, indexed images, fax and JBIG2 bitmaps --
//! which it unpacks into a raster at its edge.
//!
//! ```
//! use atomos_raster::{Alpha, Channels, Colour, Form, Layout, Raster, Sample};
//!
//! let form = Form {
//!     width: 2,
//!     height: 1,
//!     layout: Layout::Interleaved(Channels::Rgb),
//!     sample: Sample::U8,
//!     alpha: Alpha::None,
//!     colour: Colour::SRGB,
//! };
//! let raster = Raster::packed(form.clone(), vec![255, 0, 0, 0, 0, 255])?;
//! assert_eq!(raster.row(0, 0), Some(&[255, 0, 0, 0, 0, 255][..]));
//! // Five bytes do not hold two pixels of RGB.
//! assert!(Raster::packed(form, vec![0; 5]).is_err());
//! # Ok::<(), atomos_raster::Refused>(())
//! ```

#![forbid(unsafe_code)]

mod code_points;
mod colour;
mod frame;
mod layout;
mod raster;

pub use code_points::{
    ChromaLocation, CodePoints, ColourPrimaries, MatrixCoefficients, Reserved, SampleRange,
    Subsampling, TransferCharacteristics,
};
pub use colour::{
    Chromaticities, Chromaticity, ClosedForm, Colour, Curve, MOST_CURVE_ENTRIES, MOST_TABLE_SIDE,
    Table, Transfer,
};
pub use frame::{Animation, Frame, MOST_FRAMES};
pub use layout::{Alpha, Channels, Colourants, Layout, Planar, Sample, Significant};
pub use raster::{Form, Plane, Raster, Refused, Region, bounded};

/// The longest side of a raster, in pixels: a JPEG's limit, and the image
/// editor's research's (`image-editor.md` §4.2); it keeps every index in a
/// `usize`.
pub const LONGEST_SIDE: u32 = 65_535;

/// The most pixels of a raster: 2^28, a 268-megapixel panorama, a gibibyte
/// of eight-bit RGBA.
pub const MOST_PIXELS: u64 = 1 << 28;
