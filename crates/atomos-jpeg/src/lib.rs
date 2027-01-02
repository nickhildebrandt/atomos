// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The one JPEG decoder of atomos (ITU-T T.81; C-TECHNOLOGIES-1): every JPEG
//! atomos shows or draws -- a picture the decode helper opens (decision
//! 0247), an image a PDF's `DCTDecode` filter carries (decision 0254) --
//! is read and decoded here, by `zune-jpeg`, the memory-safe decoder glycin
//! and hayro use, which no other crate of the workspace links but the two
//! `ci/format-dependents.tsv` names until their dated rows end.
//!
//! - [`Jpeg::read`]: a JPEG's header -- its frame's size and components,
//!   the coding its components are in, its Adobe marker's transform and
//!   its ICC profile -- read without decoding a sample. [`Damage`] says
//!   whether a JPEG that breaks the standard or ends early is refused
//!   (the decode helper: a picture shown in part would be one the file is
//!   not) or decoded as far as its data go (PDF, as other readers do).
//! - [`Jpeg::decode`]: its samples, interleaved, 8 bits each, in the
//!   [`Output`] asked for -- for a screen, grey as grey and every other
//!   coding RGB; or the frame's components, the encoder's colour
//!   transform undone where the caller says it was applied (ISO 32000-2
//!   Table 13) -- at the [`Size`] asked for: whole, or by the scaled
//!   inverse DCT at the smallest of an eighth, a quarter and a half that
//!   still holds a size. Adobe's YCCK is made CMYK by the one conversion
//!   of Y'CbCr, `atomos-colour`'s, as T.871 clause 7 rounds it.
//! - [`restated`]: a JPEG whose frame states a larger area than its
//!   caller knows it has (a PDF image dictionary's) read at the caller's
//!   size, as hayro and pdf.js read it, and one whose frame states no
//!   height read at the caller's.
//! - [`Error`]: why a JPEG could not be read or decoded.
//!
//! Every byte handed over comes from outside the machine, and a JPEG of a
//! few hundred bytes may state a frame of 65,535 pixels a side. So what the
//! decoder will hold is reserved from the [`Budget`](atomos_budget::Budget)
//! it is given before it allocates it (`zune-jpeg` is a dependency as
//! published, and allocates within itself): before the header is read, the
//! copies it keeps of the metadata segments of the whole stream; before any
//! scan is read, reckoned from the frame's header, its output, the
//! coefficients a frame of several scans keeps until its last, the rows a
//! row of MCUs is decoded and upsampled through, and at a scale its
//! components' samples at that scale. Its work is spent from the same
//! budget once a row of MCUs, through the decoder's cancellation check, so
//! that a refusal, or a stale request, stops it with [`Error::Stopped`] and
//! no samples. How much the budget holds is the caller's: the PDF engine's
//! document budget and a decode's fuel, the decode helper's address space.
//!
//! ```
//! use atomos_budget::{Budget, Limits};
//! use atomos_jpeg::{Coding, Damage, Jpeg, Output, Size};
//!
//! let path = concat!(env!("CARGO_MANIFEST_DIR"), "/data/pictures/rgb-64.jpg");
//! let data = std::fs::read(path)?;
//! let budget = Budget::new(Limits { bytes: 1 << 20, work: 1 << 20 });
//! let jpeg = Jpeg::read(&data, Damage::Refused, &budget)?;
//! assert_eq!((jpeg.width(), jpeg.height(), jpeg.coding()), (64, 64, Coding::YCbCr));
//!
//! let decoded = jpeg.decode(Output::Screen, Size::AtLeast { width: 10, height: 10 }, &budget)?;
//! assert_eq!((decoded.width, decoded.height, decoded.components), (16, 16, 3));
//! assert_eq!(decoded.samples.len(), 16 * 16 * 3);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

mod decoder;
mod error;
mod markers;

use atomos_budget::Reservation;

pub use decoder::Jpeg;
pub use error::{Error, Malformed};
pub use markers::{Restated, restated};

/// The longest side a JPEG frame states: sixteen bits (ITU-T T.81
/// B.2.2).
pub const LONGEST_SIDE: u32 = 0xFFFF;

/// What a JPEG that breaks the standard, or whose data end early, is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Damage {
    /// Refused: no samples of a JPEG the decoder finds broken, so that a
    /// picture is never shown as something the file is not (decision
    /// 0247).
    Refused,
    /// Concealed: decoded as far as its data go, what they do not reach
    /// filled as the decoder fills it, as PDF readers read a damaged image.
    Concealed,
}

/// The coding of a JPEG's components, as its header says it by the rules
/// libjpeg-turbo reads it by (`jdapimin.c`'s `default_decompress_parms`):
/// one component is grey; three are YCbCr where a JFIF marker says so,
/// RGB where an Adobe marker says transform 0 or the components are named
/// `R`, `G` and `B`, else YCbCr; four are CMYK without an Adobe marker or
/// under its transform 0, else YCCK. Fewer than a colour model has are
/// bands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Coding {
    /// One component of luma.
    Grey,
    /// Luma and two colour differences (ITU-T T.871).
    YCbCr,
    /// Red, green and blue, stored as they are.
    Rgb,
    /// Cyan, magenta, yellow and black, stored as Adobe stores them:
    /// inverted, each the ink's complement.
    Cmyk,
    /// Adobe's YCCK: the complements of cyan, magenta and yellow coded
    /// as YCbCr, and black as stored.
    Ycck,
    /// Bands of no colour model T.81, JFIF or Adobe names: two
    /// components -- a PDF image's two colourants of a `DeviceN` space,
    /// say. Only a header read with its damage concealed has them: the
    /// strict reading refuses a frame neither grey nor colour.
    Bands,
}

/// What a decode gives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Output {
    /// For a screen: one component of grey for a grey JPEG, three of RGB
    /// for any other -- YCbCr converted by T.871's equations, CMYK and
    /// YCCK by the decoder's formula for an ink stored as Adobe stores it.
    /// Bands have no colour to show.
    Screen,
    /// The frame's components, the colour transform its encoder applied
    /// undone where `transformed` says it was (ISO 32000-2 Table 13;
    /// Adobe's Technical Note 5116): three components then RGB, converted
    /// from YCbCr where the header's [`Coding`] is YCbCr, and four CMYK,
    /// converted from YCCK by `atomos-colour`'s conversion whatever the
    /// header says; otherwise the components as stored. Grey is grey and
    /// bands are as stored either way.
    Components {
        /// Whether the encoder applied its colour transform.
        transformed: bool,
    },
}

/// The size a decode gives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Size {
    /// The frame's whole size.
    Whole,
    /// The smallest of the scaled inverse DCT's sizes -- an eighth, a
    /// quarter and a half of each side, rounded up -- that is at least
    /// `width` by `height`; the whole size where none is. Each block's
    /// lowest frequencies give its picture at that scale directly
    /// (libjpeg's `scale_num` over `scale_denom`): a low-pass of the
    /// samples as they are stored, which averages their code values, not
    /// their light (decision 0247 §6; measurement 0173).
    AtLeast {
        /// The width wanted at least.
        width: u32,
        /// The height wanted at least.
        height: u32,
    },
}

/// A JPEG's samples.
#[derive(Debug)]
pub struct Decoded {
    /// The width decoded.
    pub width: u32,
    /// The height decoded.
    pub height: u32,
    /// The components of a sample: 1 to 4.
    pub components: u8,
    /// The samples, row after row from the top, each row's from the left,
    /// a sample's components in their order, a byte each.
    pub samples: Vec<u8>,
    /// The samples' bytes, held of the budget the decode was given.
    pub reservation: Reservation,
    /// Where the data ended before the frame's last scan was read whole,
    /// under concealed damage: the rows decoded from them before, which
    /// stand as the whole data would give them, the rest concealed; none
    /// where the data held every scan. The decoder is asked only of data
    /// that lack the end-of-image marker every JPEG ends with (T.81
    /// B.2.1): a scan cut short whose marker was put back after it is
    /// concealed unsaid.
    pub ended_at: Option<u32>,
}
