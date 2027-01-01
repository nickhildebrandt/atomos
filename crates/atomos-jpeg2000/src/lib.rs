// SPDX-License-Identifier: Apache-2.0

//! Follows `hayro-jpeg2000`: `hayro-jpeg2000/src/lib.rs`,
//! `hayro-jpeg2000/src/j2c/mod.rs`; the budget every read and decode draws on,
//! the decode's bytes reckoned from the header and reserved before any plane
//! exists, the exact choice of the reduced resolution, the API trimmed to what
//! PDF needs and the reading without a strict mode are atomos's own.
//!
//! No product crate calls this crate yet: it is linked only through
//! `atomos-pdf-image`, which no program but the fuzz targets links before
//! roadmap M22.402 is done (its row in `ci/dependency-direction.tsv`), and the
//! code that will call it is the PDF interpreter of roadmap M22.192.
//!
//! The one decoder of JPEG 2000 (ITU-T T.800): raw codestreams and JP2
//! files, adopted from hayro-jpeg2000 (ATTRIBUTION.md), for PDF's
//! `JPXDecode` filter (ISO 32000-2 7.4.9).
//!
//! - [`Image::read`] and [`Image::read_codestream`]: an image's header --
//!   its size, components, depth, colour space and alpha -- read without
//!   decoding a sample.
//! - [`Image::decode`]: its samples, interleaved, 8 bits each, at the
//!   full resolution or at the reduced one [`Settings::target_size`]
//!   asks for.
//! - [`Error`]: why an image could not be read or decoded.
//!
//! Every byte handed over comes from outside the machine, and a codestream
//! of a hundred bytes may state an image of four billion samples a side. So
//! the decode reckons from the header, with checked arithmetic and before
//! any plane exists, the bytes its planes and its output will hold, and
//! reserves them from the [`Budget`] it is given; every other list whose
//! length the codestream decides -- tiles, precincts, code-blocks,
//! segments, the wavelet's buffers -- is reserved as it grows. Its work is
//! spent from the same budget as it computes: one unit per 1,024 samples,
//! nodes of a precinct's tag trees, or samples of rows with 16 beside each
//! row, and at least one per tile, tile-part, packet, precinct, tag tree,
//! run of rows and code-block a packet visits. A refusal, or a stale
//! request, stops the decode with [`Error::Stopped`] and no image. A grid
//! of more tiles than a tile-part can name -- 65,535, T.800 A.4.2 -- is
//! refused as the header is read ([`Error::TooManyTiles`]), so that a
//! decode drawn small, whose bytes are few, never walks billions of empty
//! tiles.
//!
//! The decoder is lenient as PDF needs: a codestream cut short after its
//! first tile-part's header decodes as far as its data go, as other
//! readers decode it, and says so ([`Decoded::complete`]); cut before
//! that, it is refused as [`Error::Truncated`].
//!
//! Two parts of T.800 are not decoded, a subset `OpenJPEG` keeps too: a
//! sample precision of 32 to 38 bits (Table A.11 allows 38), refused as
//! [`Error::UnsupportedPrecision`], and a code-block of more than 31
//! bit-planes, refused as [`Error::TooManyBitplanes`] -- a coefficient is
//! held in 32 bits, one of them its sign.
//!
//! ```
//! use atomos_budget::{Budget, Limits};
//! use atomos_jpeg2000::{ColourSpace, Image, Settings};
//!
//! let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/streams/jp2_colr_srgb.jp2");
//! let data = std::fs::read(path)?;
//! let budget = Budget::new(Limits { bytes: 1 << 26, work: 1 << 20 });
//! let image = Image::read(&data, &Settings::default(), &budget)?;
//! assert_eq!((image.width(), image.height()), (128, 96));
//! assert_eq!(image.colour_space(), &ColourSpace::Rgb);
//!
//! let decoded = image.decode(&budget)?;
//! assert_eq!(decoded.samples().len(), 128 * 96 * 3);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

mod codestream;
mod conversion;
mod error;
mod jp2;
mod reader;
mod work;

use atomos_budget::{Budget, Exhausted, Reservation, Resource};

use crate::codestream::{Codestream, ComponentData};
use crate::jp2::ImageBoxes;
use crate::jp2::colour::{ColourSpecification, EnumeratedColourSpace, icc_channels};
use crate::work::wide;

pub use error::Error;

/// The signature box a JP2 file starts with (T.800 I.5.1).
const JP2_MAGIC: &[u8] = b"\x00\x00\x00\x0C\x6A\x50\x20\x20";

/// The SOC and SIZ markers a codestream starts with (T.800 A.4.1).
const CODESTREAM_MAGIC: &[u8] = b"\xFF\x4F\xFF\x51";

/// The CC0 profile of ROMM-RGB, upstream's (data/profiles/README.md).
const ROMM_RGB_PROFILE: &[u8] = include_bytes!("../data/profiles/ProPhoto-v2-micro.icc");

/// The CC0 profile of `CIELab` with D50, upstream's.
const LAB_PROFILE: &[u8] = include_bytes!("../data/profiles/LAB.icc");

/// What a read and a decode do beyond the default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settings {
    /// Whether a palette's indices are resolved to its colours; without,
    /// an image with a palette decodes to its indices, one grey channel,
    /// as PDF's `/Indexed` colour space needs.
    pub resolve_palette_indices: bool,
    /// The size the image is wanted at: the decode discards the most
    /// decomposition levels -- at most every component's -- whose
    /// discarding leaves the image at least this wide and this high, and
    /// so decodes at the full resolution divided by a power of two
    /// (T.800 B.5). The full resolution where even it is smaller; none
    /// for an image with a palette, whose indices a reduction would mix.
    pub target_size: Option<(u32, u32)>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            resolve_palette_indices: true,
            target_size: None,
        }
    }
}

/// The colour space of an image's channels, alpha aside.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColourSpace<'a> {
    /// One grey channel.
    Grey,
    /// Red, green and blue (sRGB, e-sRGB, or sYCC converted).
    Rgb,
    /// Cyan, magenta, yellow and black (or YCCK converted).
    Cmyk,
    /// The space of an ICC profile: the file's own, or the CC0 profile of
    /// ROMM-RGB or of `CIELab` (whose values the decode has brought to the
    /// profile's ranges) where the file names one of those.
    Icc {
        /// The profile.
        profile: &'a [u8],
        /// The channels its colour space has.
        channels: u8,
    },
    /// A space the file does not name, of this many channels.
    Unknown {
        /// The channels.
        channels: u8,
    },
}

impl ColourSpace<'_> {
    /// The channels of the colour space.
    #[must_use]
    pub fn channels(&self) -> u8 {
        match self {
            Self::Grey => 1,
            Self::Rgb => 3,
            Self::Cmyk => 4,
            Self::Icc { channels, .. } | Self::Unknown { channels } => *channels,
        }
    }
}

/// A JPEG 2000 image: its header read, its samples not yet decoded.
#[derive(Debug)]
pub struct Image<'a> {
    codestream: Codestream<'a>,
    boxes: ImageBoxes<'a>,
    settings: Settings,
    has_alpha: bool,
    colour_space: ColourSpace<'a>,
}

impl<'a> Image<'a> {
    /// Reads a JP2 file or a raw codestream; a codestream's colour space
    /// is guessed from its components: grey for fewer than three, RGB,
    /// or sYCC where the second and third are subsampled alike.
    ///
    /// # Errors
    ///
    /// [`Error::NoSignature`] for data that are neither, and
    /// [`Error::Truncated`] for data that end inside a signature or before
    /// a JP2 file's codestream or a codestream's first tile-part; the
    /// error of the box or marker that cannot be read; [`Error::Stopped`] when the
    /// budget refuses the header's lists.
    pub fn read(data: &'a [u8], settings: &Settings, budget: &Budget) -> Result<Self, Error> {
        if data.starts_with(JP2_MAGIC) {
            let (boxes, codestream) = jp2::read(data, settings, budget)?;
            Self::with_boxes(codestream, boxes, settings)
        } else if data.starts_with(CODESTREAM_MAGIC) {
            let codestream = codestream::read(data, settings, budget)?;
            let components = &codestream.header.size.components;
            let subsampling = |index: usize| {
                components.get(index).map(|component| {
                    (
                        component.horizontal_resolution,
                        component.vertical_resolution,
                    )
                })
            };
            // Three components whose chroma is subsampled alike are YCbCr
            // in practice.
            let chroma_subsampled = components.len() == 3
                && matches!(
                    (subsampling(0), subsampling(1), subsampling(2)),
                    (Some(luma), Some(blue), Some(red))
                        if blue == red && blue != luma && blue.0 >= luma.0 && blue.1 >= luma.1
                );
            let space = if components.len() < 3 {
                EnumeratedColourSpace::Greyscale
            } else if chroma_subsampled {
                EnumeratedColourSpace::Sycc
            } else {
                EnumeratedColourSpace::Srgb
            };
            let boxes = ImageBoxes {
                colour_specification: Some(ColourSpecification::Enumerated(space)),
                ..ImageBoxes::default()
            };
            Self::with_boxes(codestream, boxes, settings)
        } else {
            Err(signature_error(data, &[JP2_MAGIC, CODESTREAM_MAGIC]))
        }
    }

    /// Reads a raw codestream whose colour space has `colour_channels`
    /// channels, as a PDF image's `/ColorSpace` says (ISO 32000-2 7.4.9):
    /// grey, RGB, CMYK or of that many channels, with alpha where the
    /// codestream has one component more.
    ///
    /// # Errors
    ///
    /// [`Error::NoSignature`] for data that are no codestream; as
    /// [`Image::read`] otherwise.
    pub fn read_codestream(
        data: &'a [u8],
        colour_channels: u8,
        settings: &Settings,
        budget: &Budget,
    ) -> Result<Self, Error> {
        if !data.starts_with(CODESTREAM_MAGIC) {
            return Err(signature_error(data, &[CODESTREAM_MAGIC]));
        }
        let codestream = codestream::read(data, settings, budget)?;
        let colour_space = match colour_channels {
            1 => ColourSpace::Grey,
            3 => ColourSpace::Rgb,
            4 => ColourSpace::Cmyk,
            channels => ColourSpace::Unknown { channels },
        };
        let has_alpha = codestream.header.components.len() == usize::from(colour_channels) + 1;
        Ok(Self {
            codestream,
            boxes: ImageBoxes::default(),
            settings: *settings,
            has_alpha,
            colour_space,
        })
    }

    fn with_boxes(
        codestream: Codestream<'a>,
        boxes: ImageBoxes<'a>,
        settings: &Settings,
    ) -> Result<Self, Error> {
        let (colour_space, has_alpha) = alpha_and_colour_space(&boxes, &codestream, settings)?;
        Ok(Self {
            codestream,
            boxes,
            settings: *settings,
            has_alpha,
            colour_space,
        })
    }

    /// The image's width at the full resolution.
    #[must_use]
    pub fn width(&self) -> u32 {
        self.codestream.header.size.full_width()
    }

    /// The image's height at the full resolution.
    #[must_use]
    pub fn height(&self) -> u32 {
        self.codestream.header.size.full_height()
    }

    /// The width and height [`Image::decode`] gives: the full ones, or
    /// the reduced ones of [`Settings::target_size`].
    #[must_use]
    pub fn decoded_size(&self) -> (u32, u32) {
        let size = &self.codestream.header.size;
        (size.image_width(), size.image_height())
    }

    /// The codestream's components.
    #[must_use]
    pub fn component_count(&self) -> usize {
        self.codestream.header.components.len()
    }

    /// The first component's bit depth, which PDF takes for every
    /// component's.
    #[must_use]
    pub fn bit_depth(&self) -> u8 {
        self.codestream
            .header
            .size
            .components
            .first()
            .map_or(0, |component| component.precision)
    }

    /// The colour space of the image's channels.
    #[must_use]
    pub fn colour_space(&self) -> &ColourSpace<'a> {
        &self.colour_space
    }

    /// Whether the image's last channel is an opacity.
    #[must_use]
    pub fn has_alpha(&self) -> bool {
        self.has_alpha
    }

    /// The bytes a decode holds at its most: a plane of `f32` for each
    /// component, one for each channel a palette resolves to, the
    /// interleaved 8-bit samples, and the lists of the planes and of
    /// their conversions -- all of the decoded size.
    fn planned_bytes(&self, budget: &Budget) -> Result<u64, Error> {
        let (width, height) = self.decoded_size();
        let samples = u64::from(width) * u64::from(height);
        let components = wide(self.component_count());
        let resolved = match (&self.boxes.palette, &self.boxes.component_mapping) {
            (Some(_), Some(mapping)) if self.settings.resolve_palette_indices => {
                wide(mapping.len())
            }
            _ => 0,
        };
        let channels = if resolved > 0 { resolved } else { components };
        let plane = samples.checked_mul(wide(size_of::<f32>()));
        let record = wide(2 * size_of::<ComponentData>() + 16);
        [
            plane.and_then(|plane| plane.checked_mul(components)),
            plane.and_then(|plane| plane.checked_mul(resolved)),
            samples.checked_mul(channels),
            (components + channels).checked_mul(record),
        ]
        .into_iter()
        .try_fold(0_u64, |sum, bytes| sum.checked_add(bytes?))
        .ok_or_else(|| beyond(budget))
    }

    /// Decodes the image's samples: interleaved, one byte a channel, each
    /// component scaled from its depth to 8 bits, alpha last; at the
    /// decoded size.
    ///
    /// The bytes the decode holds at its most are reckoned from the
    /// header and reserved from `budget` before any plane exists; the
    /// buffers of each tile are reserved as they grow; the work is spent
    /// from `budget` as it is done.
    ///
    /// # Errors
    ///
    /// [`Error::Stopped`] when `budget` refuses the bytes or the work, or
    /// its request is stale, with no image; [`Error::Truncated`] when the
    /// data end before the first tile-part's data; the error of a marker
    /// or a box the decode cannot read past.
    pub fn decode(&self, budget: &Budget) -> Result<Decoded, Error> {
        let mut reservation = budget.reserve(self.planned_bytes(budget)?)?;
        let header = &self.codestream.header;
        let codestream::Planes {
            mut planes,
            complete,
        } = codestream::decode(self.codestream.data, header, budget)?;
        if self.settings.resolve_palette_indices {
            planes = conversion::resolve_palette_indices(planes, &self.boxes, budget)?;
        }
        let mut planes = conversion::order_channels(planes, &self.boxes);
        conversion::convert_colour_space(&mut planes, &self.boxes, budget)?;
        let (width, height) = self.decoded_size();
        let channels = planes.len();
        work::spend_rows(budget, u64::from(width) * wide(channels), u64::from(height))?;
        // The output's bytes, held before the output is made: the plan
        // holds them already unless a channel definition or palette gave
        // more channels than it reckoned with.
        let length = u64::from(width)
            .saturating_mul(u64::from(height))
            .saturating_mul(wide(channels));
        reservation.grow(length.saturating_sub(reservation.bytes()))?;
        let length = usize::try_from(length).unwrap_or(usize::MAX);
        let mut samples = vec![0; length];
        conversion::interleave(&planes, &mut samples);
        drop(planes);
        reservation.shrink_to(wide(length));
        Ok(Decoded {
            samples,
            reservation,
            width,
            height,
            channels,
            complete,
        })
    }
}

/// Why `data` start with none of `signatures`: they end inside one, or
/// are of another format.
fn signature_error(data: &[u8], signatures: &[&[u8]]) -> Error {
    if signatures
        .iter()
        .any(|signature| signature.starts_with(data))
    {
        Error::Truncated("inside the signature")
    } else {
        Error::NoSignature
    }
}

/// The refusal of a size no `u64` of bytes counts.
fn beyond(budget: &Budget) -> Error {
    Error::from(Exhausted {
        resource: Resource::Bytes,
        asked: u64::MAX,
        available: budget.available(Resource::Bytes),
    })
}

/// The colour space and alpha of an image read from boxes: the colour
/// specification's, an opacity last where the channel definition says
/// so, and where the components are more or fewer than those name, the
/// space their count suggests.
fn alpha_and_colour_space<'a>(
    boxes: &ImageBoxes<'a>,
    codestream: &Codestream<'_>,
    settings: &Settings,
) -> Result<(ColourSpace<'a>, bool), Error> {
    let actual = codestream.header.components.len();
    let resolving = settings.resolve_palette_indices && boxes.palette.is_some();
    let channels = match &boxes.palette {
        Some(palette) if resolving => palette.depths.len(),
        _ => actual,
    };
    let mut has_alpha = boxes
        .channel_definition
        .as_ref()
        .and_then(|definitions| definitions.last())
        .is_some_and(|last| last.opacity);
    let mut colour_space = colour_space_of(boxes, channels)?;
    if boxes.palette.is_some() {
        if !settings.resolve_palette_indices {
            return Ok((ColourSpace::Grey, false));
        }
        return Ok((colour_space, has_alpha));
    }
    let named = usize::from(colour_space.channels()) + usize::from(has_alpha);
    if actual != named {
        if actual == usize::from(colour_space.channels()) + 1 && !has_alpha {
            // One extra component is taken for alpha (OpenJPEG's
            // orb-blue10-lin-j2k).
            has_alpha = true;
        } else {
            colour_space = match (actual, has_alpha) {
                (1, _) | (2, true) => ColourSpace::Grey,
                (3, _) | (4, true) => ColourSpace::Rgb,
                (4, false) => ColourSpace::Cmyk,
                _ => ColourSpace::Unknown {
                    channels: u8::try_from(actual - usize::from(has_alpha))
                        .map_err(|_| Error::TooManyChannels)?,
                },
            };
        }
    }
    Ok((colour_space, has_alpha))
}

/// The colour space the colour specification names for `channels`
/// channels.
fn colour_space_of<'a>(boxes: &ImageBoxes<'a>, channels: usize) -> Result<ColourSpace<'a>, Error> {
    Ok(match boxes.colour_specification {
        Some(ColourSpecification::Enumerated(space)) => match space {
            EnumeratedColourSpace::Cmyk | EnumeratedColourSpace::Ycck => ColourSpace::Cmyk,
            EnumeratedColourSpace::Srgb
            | EnumeratedColourSpace::EsRgb
            | EnumeratedColourSpace::Sycc => ColourSpace::Rgb,
            EnumeratedColourSpace::Greyscale => ColourSpace::Grey,
            EnumeratedColourSpace::RommRgb => ColourSpace::Icc {
                profile: ROMM_RGB_PROFILE,
                channels: 3,
            },
            EnumeratedColourSpace::CieLab(_) => ColourSpace::Icc {
                profile: LAB_PROFILE,
                channels: 3,
            },
            EnumeratedColourSpace::Other => return Err(Error::UnsupportedColourSpace),
        },
        // A profile whose header names no known space is taken for RGB
        // (OpenJPEG's orb-blue10-lin-jp2).
        Some(ColourSpecification::Icc(profile)) => {
            icc_channels(profile).map_or(ColourSpace::Rgb, |channels| ColourSpace::Icc {
                profile,
                channels,
            })
        }
        Some(ColourSpecification::Unknown) | None => match channels {
            1 => ColourSpace::Grey,
            3 => ColourSpace::Rgb,
            4 => ColourSpace::Cmyk,
            _ => ColourSpace::Unknown {
                channels: u8::try_from(channels).map_err(|_| Error::TooManyChannels)?,
            },
        },
    })
}

/// A decoded image: its samples, interleaved, one byte a channel, and
/// the reservation that holds their bytes.
#[derive(Debug)]
pub struct Decoded {
    samples: Vec<u8>,
    reservation: Reservation,
    width: u32,
    height: u32,
    channels: usize,
    complete: bool,
}

impl Decoded {
    /// The samples, row by row, the channels of each pixel together.
    #[must_use]
    pub fn samples(&self) -> &[u8] {
        &self.samples
    }

    /// The width: the decoded, possibly reduced, one.
    #[must_use]
    pub fn width(&self) -> u32 {
        self.width
    }

    /// The height: the decoded, possibly reduced, one.
    #[must_use]
    pub fn height(&self) -> u32 {
        self.height
    }

    /// The channels of each pixel, alpha among them.
    #[must_use]
    pub fn channels(&self) -> usize {
        self.channels
    }

    /// Whether the decode read every packet the codestream's headers
    /// promise -- each tile's, in its progression: false where the data end
    /// before one -- a codestream cut short, a tile no tile-part names --
    /// or one cannot be read, and the samples hold what was decoded
    /// before, as other readers give it.
    #[must_use]
    pub fn complete(&self) -> bool {
        self.complete
    }

    /// The samples and the reservation that holds their bytes, which the
    /// caller keeps as long as it keeps the samples.
    pub fn into_parts(self) -> (Vec<u8>, Reservation) {
        (self.samples, self.reservation)
    }
}
