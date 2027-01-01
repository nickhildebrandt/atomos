// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The image filters of PDF (ISO 32000-2 sections 7.4.6 to 7.4.9) on
//! atomos's codecs: the one implementation of the syntax's
//! [`ImageCodec`] (decision 0254). It is adopted ahead of its product
//! callers: fuzz targets alone link it until roadmap M22.402 is done (its
//! row of `ci/dependency-direction.tsv`), and the PDF interpreter, roadmap
//! M22.192, is the code that will call it.
//!
//! - `DCTDecode`: JPEG, by atomos's one JPEG decoder, `atomos-jpeg`
//!   (C-TECHNOLOGIES-1), its Adobe `APP14` marker and `/ColorTransform` read,
//!   CMYK and YCCK kept as CMYK.
//! - `JPXDecode`: JPEG 2000, by `atomos-jpeg2000`; its own colour space
//!   and, with `/SMaskInData`, its opacity.
//! - `JBIG2Decode`: JBIG2, by `atomos-jbig2`, with the stream's
//!   `/JBIG2Globals`.
//! - `CCITTFaxDecode`: Group 3 and Group 4 fax, by `atomos-ccitt`, under
//!   every parameter of Table 11.
//!
//! A [`Decoder`] is made for one image: it knows what the image
//! dictionary says ([`ImageAttributes`]) and the size the image is drawn
//! at, so that a picture drawn small decodes small (REQ-PDF-23): JPEG 2000
//! at a reduced resolution level, JPEG by its scaled inverse DCT. Bilevel
//! images -- JBIG2's and the fax filter's -- stay packed one bit a pixel,
//! as PDF's samples of one bit are (REQ-PDF-24).
//!
//! Every decode draws its bytes from the budget it is handed, the codec
//! reserving its planes from the image's stated size before it allocates
//! them (REQ-PDF-17), and its work from a child of that budget whose
//! fuel is set by what the decode holds and reads ([`fuel`]), so that a stream that
//! states a small picture cannot make its codec compute without end
//! (REQ-PDF-18; JBIG2's refinement is the class of CVE-2021-30860).
//!
//! Colour is the interpreter's: the samples leave here in the colour space
//! the data is in, and what the data says of it beside the image
//! dictionary -- a JPEG 2000 file's own colour space -- is described, not
//! applied.
//!
//! A JPEG of 32 by 24 drawn at 4 by 3, decoded at an eighth of each side:
//!
//! ```
//! use atomos_budget::{Budget, Limits};
//! use atomos_pdf_image::{Decoder, ImageAttributes};
//! use atomos_pdf_syntax::context::{Context, Limits as DocumentLimits};
//! use atomos_pdf_syntax::filter::{ImageCodec, ImageFilter};
//! use atomos_pdf_syntax::object::Dictionary;
//!
//! let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../atomos-jpeg/data/pictures/rgb.jpg");
//! let jpeg = std::fs::read(path)?;
//! let document = Context::new(Budget::new(Limits::UNLIMITED), DocumentLimits::DEFAULT);
//! let attributes = ImageAttributes {
//!     width: 32,
//!     height: 24,
//!     bits_per_component: Some(8),
//!     components: Some(3),
//!     ..ImageAttributes::default()
//! };
//! let image = Decoder::new(&document, attributes)
//!     .drawn_at(4, 3)
//!     .decode(ImageFilter::Dct, &jpeg, &Dictionary::empty(), document.budget())
//!     .map_err(|refusal| format!("no image: {refusal:?}"))?;
//! let layout = image.description.layout;
//! assert_eq!((layout.width, layout.height, layout.components), (4, 3, 3));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

mod ccitt;
mod dct;
mod jbig2;
mod jpx;

use atomos_budget::{Budget, Limits};
use atomos_pdf_syntax::context::Context;
use atomos_pdf_syntax::filter::{DecodedImage, ImageCodec, ImageFilter, ImageRefusal};
use atomos_pdf_syntax::object::Dictionary;
use atomos_pdf_syntax::object::keys::{
    BITS_PER_COMPONENT, HEIGHT, IMAGE_MASK, SMASK_IN_DATA, WIDTH,
};

/// What an image dictionary (ISO 32000-2 Table 87) and its colour space
/// say of an image's samples, as far as its codec needs it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ImageAttributes {
    /// `/Width`: the samples of a row; 0 where the dictionary says none.
    pub width: u32,
    /// `/Height`: the rows; 0 where the dictionary says none.
    pub height: u32,
    /// `/BitsPerComponent`, where the dictionary says it.
    pub bits_per_component: Option<u8>,
    /// The components of the image's colour space, where the interpreter
    /// read one; `None` lets the data say (`JPXDecode`).
    pub components: Option<u8>,
    /// Whether the colour space is `/Indexed`: a JPEG 2000 image's palette
    /// is then left to it, its indices kept.
    pub indexed: bool,
    /// `/ImageMask true`.
    pub mask: bool,
    /// `/SMaskInData` 1 or 2: the opacity a JPEG 2000 image carries is
    /// the image's.
    pub alpha_in_data: bool,
}

impl ImageAttributes {
    /// What `dictionary`, an image dictionary, says; the colour space's
    /// components and whether it is indexed are the interpreter's to set.
    #[must_use]
    pub fn read(dictionary: &Dictionary<'_>) -> Self {
        let mask = dictionary.get::<bool>(IMAGE_MASK).unwrap_or(false);
        Self {
            width: dictionary.get::<u32>(WIDTH).unwrap_or(0),
            height: dictionary.get::<u32>(HEIGHT).unwrap_or(0),
            // An image mask's samples are one bit (section 8.9.6.2).
            bits_per_component: if mask {
                Some(1)
            } else {
                dictionary.get::<u8>(BITS_PER_COMPONENT)
            },
            components: mask.then_some(1),
            indexed: false,
            mask,
            alpha_in_data: dictionary
                .get::<u8>(SMASK_IN_DATA)
                .is_some_and(|value| value != 0),
        }
    }
}

/// The codec of one image: the syntax's [`ImageCodec`] for the image
/// filters, made with what the image dictionary says and the size the
/// image is drawn at.
#[derive(Debug, Clone, Copy)]
pub struct Decoder<'c> {
    context: &'c Context,
    attributes: ImageAttributes,
    drawn: Option<(u32, u32)>,
}

impl<'c> Decoder<'c> {
    /// The codec of an image `attributes` describe, of the document
    /// `context` reads (a JBIG2 image's globals are a stream of it).
    #[must_use]
    pub fn new(context: &'c Context, attributes: ImageAttributes) -> Self {
        Self {
            context,
            attributes,
            drawn: None,
        }
    }

    /// The same codec for an image drawn at `width` by `height` device
    /// pixels: a codec that can decode at a reduced size decodes at the
    /// smallest that is still at least that size (REQ-PDF-23).
    #[must_use]
    pub fn drawn_at(self, width: u32, height: u32) -> Self {
        Self {
            drawn: Some((width, height)),
            ..self
        }
    }
}

impl ImageCodec for Decoder<'_> {
    fn decode(
        &self,
        filter: ImageFilter,
        data: &[u8],
        parameters: &Dictionary<'_>,
        budget: &Budget,
    ) -> Result<DecodedImage, ImageRefusal> {
        match filter {
            ImageFilter::Dct => dct::decode(data, parameters, &self.attributes, self.drawn, budget),
            ImageFilter::Jpx => jpx::decode(data, &self.attributes, self.drawn, budget),
            ImageFilter::Jbig2 => {
                jbig2::decode(data, parameters, &self.attributes, self.context, budget)
            }
            ImageFilter::CcittFax => ccitt::decode(data, parameters, &self.attributes, budget),
        }
    }
}

/// The work units a decode may spend per 1,024 samples it computes. A
/// codec prices its work by the time its loops take, a unit about the time
/// of 1,024 samples computed: in JBIG2 1,024 pixels decoded
/// arithmetically, measured at most about 9 us, and every other step -- a
/// row, a symbol, an instance, a halftone cell, a copied word -- priced in
/// pixel-equivalents of its own time, so a row or a step costs a
/// sixty-fourth of a unit and a cell a five-hundred-and-twelfth; in JPEG
/// 2000 one a code-block a packet visits beside its samples; in CCITT the
/// rows it decodes (each codec's documentation says where). A sample is
/// computed a few times over -- a JPEG 2000
/// sample by each wavelet level and the colour transform, a JBIG2 pixel by
/// a generic region and the refinements of it -- and this is the bound on
/// how many times.
pub const FUEL_PER_KIB_OF_SAMPLES: u64 = 32;

/// The samples a row's own work is reckoned as, beside its samples: its
/// setup, priced as atomos-jbig2 measured a row's (`fuel::ROW`, 0.10 to
/// 0.13 us). A row buys the work of its samples and of that share, so a
/// tall image one sample wide buys some 17 samples' work a row -- a
/// sixtieth of a unit a pass -- where it bought 128 units a row whatever
/// its width, about 1.3 ms of work (archreview-r184 Q2-7).
pub const ROW_SAMPLES: u64 = 16;

/// The work units a decode may spend per byte of its coded data: what the
/// data itself names -- packets, code-blocks, segments, symbols, fax rows
/// -- costs at least a bit of it each.
pub const FUEL_PER_CODED_BYTE: u64 = 8;

/// The work units every decode may spend whatever its size: what a small
/// image's headers, segments and tables cost. 2^17 units, at most about
/// 1.2 s at the worst unit measured (some 9 us): archreview r82's sixth
/// stream, a JBIG2 halftone grid of 21 million cells off a page of 155 by
/// 101, needs 125,078, and at 2^16 the interpreter refused a page jbig2dec
/// draws in half a second.
pub const FUEL_FLOOR: u64 = 1 << 17;

/// What a decode's fuel is reckoned from. Each is either reserved from the
/// budget before the work it buys is done -- the samples and rows of the
/// planes or the page a codec holds -- or the coded data's own length, so
/// that a size a stream merely states buys no work until its bytes are
/// held (REQ-PDF-18).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Work {
    /// The samples computed.
    pub samples: u64,
    /// The rows of one component, over every component.
    pub rows: u64,
    /// The bytes of coded data read.
    pub coded_bytes: u64,
}

/// The fuel of a decode of `work`: [`FUEL_PER_KIB_OF_SAMPLES`] per 1,024
/// samples, each row counted as [`ROW_SAMPLES`] more, and
/// [`FUEL_PER_CODED_BYTE`] a coded byte, beyond [`FUEL_FLOOR`]: one rule
/// for every codec, the work an image asks for.
#[must_use]
pub fn fuel(work: Work) -> u64 {
    work.samples
        .saturating_add(work.rows.saturating_mul(ROW_SAMPLES))
        .div_ceil(1024)
        .saturating_mul(FUEL_PER_KIB_OF_SAMPLES)
        .saturating_add(work.coded_bytes.saturating_mul(FUEL_PER_CODED_BYTE))
        .saturating_add(FUEL_FLOOR)
}

/// The samples an image of `width` by `height` with `components` holds.
fn samples(width: u32, height: u32, components: u8) -> u64 {
    u64::from(width)
        .saturating_mul(u64::from(height))
        .saturating_mul(u64::from(components))
}

/// The bytes of coded data `data` holds, as a count.
fn coded(data: &[u8]) -> u64 {
    u64::try_from(data.len()).unwrap_or(u64::MAX)
}

/// A child of `budget` whose work is the fuel of `work`.
fn fuelled(budget: &Budget, work: Work) -> Budget {
    budget.child(Limits {
        bytes: u64::MAX,
        work: fuel(work),
    })
}
