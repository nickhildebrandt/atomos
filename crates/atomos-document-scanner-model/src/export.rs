// SPDX-License-Identifier: GPL-3.0-or-later

//! The document saved (upstream's `BookSaver` and `PDFWriter`,
//! `src/book.vala`): as one PDF of every page, or as an image a page --
//! PNG, lossless, or JPEG -- each file of several named by its page
//! (upstream's `make_indexed_file`).
//!
//! A PDF page's pixels are compressed both ways upstream compresses them --
//! by zlib, lossless, and as JPEG at the quality the person chose -- and
//! the smaller is kept. One departure keeps what the scanner made: a page
//! the scanner sent as JPEG and that is not cropped is written as the
//! scanner's own JPEG, its turn the page's `/Rotate`, so that it is never
//! compressed a second time; the same page saved as a JPEG file is the
//! scanner's file. A crop always writes the pixels anew, so that nothing
//! cropped away stays in the file. The PDF is written by atomos's one PDF
//! writer (`atomos-pdf-write`, decision 0254 §6) to PDF/A-2b's rules, its
//! pages' images deflated by it, its document information and metadata
//! naming this program and the moment it was saved, and proven by a fresh
//! read before a byte reaches the file. Upstream claims PDF/A-1a, level A, which
//! its files do not meet (they carry no output intent and no structure);
//! level B, the appearance kept, is what a scan is. The file claims no
//! conformance until veraPDF has passed it in the lab (D-20261227-2102).
//!
//! JPEG is encoded by the program ([`JpegEncoder`]), which says the colour
//! of the samples it wrote: the model has no JPEG encoder of its own, and
//! reads no JPEG back. A page's pixels are decoded by the decoder the
//! program hands over ([`Decoder`], the decode helper in the program).

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use atomos_budget::Limits;
use atomos_pdf_syntax::object::DateTime;
use atomos_pdf_write::image::{self, Image, ImageDocument, Information, Turn, Unwritten};
use atomos_pdf_write::reopen::InProcess;

use crate::page::Page;
use crate::pixels::{self, Colour, Decoder, Pixels, Rotation, Undecodable};

/// The formats the document is saved in (upstream's save filters, less
/// WebP).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// One PDF of every page.
    Pdf,
    /// A PNG file a page.
    Png,
    /// A JPEG file a page.
    Jpeg,
}

impl Kind {
    /// Every format, as the save dialog lists them.
    pub const ALL: [Self; 3] = [Self::Pdf, Self::Jpeg, Self::Png];

    /// Its media type, which the settings keep (upstream's `save-format`).
    #[must_use]
    pub fn media(self) -> &'static str {
        match self {
            Self::Pdf => "application/pdf",
            Self::Png => "image/png",
            Self::Jpeg => "image/jpeg",
        }
    }

    /// The format of the media type `media`.
    #[must_use]
    pub fn of(media: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.media() == media)
    }

    /// The image format each page is saved in, one file a page; none for
    /// a PDF, which is one file of every page.
    #[must_use]
    pub fn image(self) -> Option<pixels::Format> {
        match self {
            Self::Pdf => None,
            Self::Png => Some(pixels::Format::Png),
            Self::Jpeg => Some(pixels::Format::Jpeg),
        }
    }

    /// The extension a file of it is named with.
    #[must_use]
    pub fn extension(self) -> &'static str {
        match self {
            Self::Pdf => "pdf",
            Self::Png => "png",
            Self::Jpeg => "jpg",
        }
    }

    /// The format a file's name says by its extension, upstream's.
    #[must_use]
    pub fn of_name(name: &str) -> Option<Self> {
        let (_, extension) = name.rsplit_once('.')?;
        match extension.to_ascii_lowercase().as_str() {
            "pdf" => Some(Self::Pdf),
            "png" => Some(Self::Png),
            "jpg" | "jpeg" => Some(Self::Jpeg),
            _ => None,
        }
    }
}

/// A JPEG encoded: its bytes, and the colour of the samples it holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Encoded {
    /// The JPEG.
    pub bytes: Vec<u8>,
    /// Its samples: grey, or colour.
    pub colour: Colour,
}

/// What a document's pages are decoded and encoded by, both the
/// program's: the decode helper, and its JPEG encoder.
#[derive(Clone, Copy)]
pub struct Codecs<'a> {
    /// What decodes a page's bytes.
    pub decoder: &'a dyn Decoder,
    /// What encodes pixels as JPEG.
    pub encoder: &'a dyn JpegEncoder,
}

/// The codecs as a debugging line names them: both are the program's,
/// and neither says more of itself.
impl std::fmt::Debug for Codecs<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("Codecs").finish_non_exhaustive()
    }
}

/// What encodes pixels as JPEG: the program's.
pub trait JpegEncoder {
    /// `pixels` as a JPEG at `quality` (1 to 100), saying `resolution`
    /// dots per inch, with the colour of the samples it wrote.
    ///
    /// # Errors
    ///
    /// Where the encoder fails.
    fn encode(&self, pixels: &Pixels, quality: u8, resolution: u32) -> Result<Encoded, io::Error>;
}

/// The program the PDF names as its creator.
const CREATOR: &str = "atomos Document Scanner";

/// The local time of `year` to `second`, `offset` minutes from UTC, as a
/// PDF dates a document: the offset as hours and minutes, both of its
/// sign. An offset of a day or more is none a PDF writes; its hours are
/// given as the most there are, and the writer refuses the date.
#[must_use]
pub fn moment(
    year: u16,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
    offset: i16,
) -> DateTime {
    DateTime {
        year,
        month,
        day,
        hour,
        minute,
        second,
        utc_offset_hour: i8::try_from(offset / 60).unwrap_or(i8::MAX),
        // A remainder by sixty is within -59 to 59.
        utc_offset_minute: i8::try_from(offset % 60).unwrap_or(0),
    }
}

/// What a document is saved with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Saving {
    /// The JPEG quality, 1 to 100 (upstream's `jpeg-quality`).
    pub quality: u8,
    /// When it was made, the local time with its offset from UTC: the
    /// PDF's creation and modification date.
    pub created: DateTime,
}

atomos_error::error! {
    /// What saving failed with.
    #[derive(Debug)]
    pub enum Error {
        /// A page could not be decoded.
        #[error("page {page} could not be decoded")]
        Page {
            /// The page, from one.
            page: usize,
            /// Its resolution in dots per inch, by which a page too large is
            /// told a resolution it is taken at (`advice::of_page`).
            resolution: u32,
            /// Why.
            #[source]
            source: Undecodable,
        },
        /// A page could not be encoded.
        #[error("page {page} could not be encoded")]
        Encoding {
            /// The page, from one.
            page: usize,
            /// Why.
            #[source]
            source: io::Error,
        },
        /// The PDF writer did not write the document: a page PDF/A does not
        /// allow, or a file that did not read back as it was written.
        #[error("the PDF could not be made")]
        Pdf(#[source] Unwritten),
        /// The file could not be written.
        #[error("the file could not be written")]
        Write(#[source] io::Error),
        /// The document has no pages.
        #[error("a document of no pages is not saved")]
        Empty,
    }
}

/// The name of the file of page `index` (from nought) of `count` saved as
/// `path`: `path` itself for one page, otherwise its stem, a dash and the
/// page's number from one, as wide as the count's, before its extension.
#[must_use]
pub fn indexed(path: &Path, index: usize, count: usize) -> PathBuf {
    if count == 1 {
        return path.to_owned();
    }
    let name = path
        .file_name()
        .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
    let (stem, extension) = match name.rfind('.') {
        Some(dot) => name.split_at(dot),
        None => (name.as_str(), ""),
    };
    let width = count.to_string().len();
    path.with_file_name(format!("{stem}-{:0width$}{extension}", index + 1))
}

/// `page`, page `number` from one, as an image file of `format` written to
/// `out`, its pixels decoded and encoded by `codecs`.
///
/// # Errors
///
/// [`Error`] as named.
pub fn image(
    page: &Page,
    number: usize,
    format: pixels::Format,
    saving: &Saving,
    codecs: Codecs<'_>,
    out: &mut dyn Write,
) -> Result<(), Error> {
    let scan = page.scan();
    let untouched = page.rotation() == Rotation::Upright && page.crop().is_none();
    if format == pixels::Format::Jpeg
        && untouched
        && pixels::Format::of(scan.media()) == Some(pixels::Format::Jpeg)
    {
        return out.write_all(scan.bytes()).map_err(Error::Write);
    }
    let composed = page
        .composed(codecs.decoder)
        .map_err(|source| Error::Page {
            page: number,
            resolution: scan.resolution(),
            source,
        })?;
    let bytes = match format {
        pixels::Format::Jpeg => codecs
            .encoder
            .encode(&composed, saving.quality, scan.resolution())
            .map(|encoded| encoded.bytes),
        pixels::Format::Png => png(&composed, scan.resolution()),
    }
    .map_err(encoding(number))?;
    out.write_all(&bytes).map_err(Error::Write)
}

/// What encoding page `number` failed with, as an [`Error`].
fn encoding(number: usize) -> impl Fn(io::Error) -> Error + Copy {
    move |source| Error::Encoding {
        page: number,
        source,
    }
}

/// `pixels` as a PNG that says `resolution`.
fn png(pixels: &Pixels, resolution: u32) -> Result<Vec<u8>, io::Error> {
    let mut bytes = Vec::new();
    let mut encoder = png::Encoder::new(&mut bytes, pixels.width, pixels.height);
    encoder.set_color(match pixels.colour {
        Colour::Grey => png::ColorType::Grayscale,
        Colour::Rgb => png::ColorType::Rgb,
    });
    encoder.set_depth(png::BitDepth::Eight);
    // Dots per inch as pixels per metre, an inch 0.0254 m.
    let per_metre = u32::try_from((u64::from(resolution) * 10_000 + 127) / 254).unwrap_or(u32::MAX);
    encoder.set_pixel_dims(Some(png::PixelDimensions {
        xppu: per_metre,
        yppu: per_metre,
        unit: png::Unit::Meter,
    }));
    let mut writer = encoder.write_header().map_err(io::Error::other)?;
    writer
        .write_image_data(&pixels.samples)
        .map_err(io::Error::other)?;
    writer.finish().map_err(io::Error::other)?;
    Ok(bytes)
}

/// The writer's colour of `colour`.
fn colour(colour: Colour) -> image::Colour {
    match colour {
        Colour::Grey => image::Colour::Grey,
        Colour::Rgb => image::Colour::Rgb,
    }
}

/// The writer's turn of `rotation`.
fn turn(rotation: Rotation) -> Turn {
    match rotation {
        Rotation::Upright => Turn::Upright,
        Rotation::Right => Turn::Right,
        Rotation::Half => Turn::Half,
        Rotation::Left => Turn::Left,
    }
}

/// Page `number`'s page of the PDF: the scanner's JPEG where the page is
/// not cropped and its colours are as stored -- its samples then the ones
/// the colour space named stands for --, turned as the page is; otherwise
/// its pixels as shown, deflated or encoded as JPEG, whichever is smaller:
/// a page colour-managed into sRGB is written from the helper's pixels, in
/// the colour space they are in.
fn pdf_page(
    page: &Page,
    number: usize,
    quality: u8,
    codecs: Codecs<'_>,
) -> Result<image::Page, Error> {
    let scan = page.scan();
    let resolution = scan.resolution();
    if page.crop().is_none()
        && scan.colours() == pixels::Colours::Stored
        && pixels::Format::of(scan.media()) == Some(pixels::Format::Jpeg)
    {
        let header = scan.header();
        return Ok(image::Page {
            image: Image::jpeg(
                Arc::from(scan.bytes()),
                header.width,
                header.height,
                colour(header.colour),
            ),
            resolution,
            turn: turn(page.rotation()),
        });
    }
    let composed = page
        .composed(codecs.decoder)
        .map_err(|source| Error::Page {
            page: number,
            resolution: scan.resolution(),
            source,
        })?;
    let encoding = encoding(number);
    let jpeg = codecs
        .encoder
        .encode(&composed, quality, resolution)
        .map_err(encoding)?;
    // The composed pixels are whole pixels of their colour: only zlib can
    // refuse them.
    let (width, height) = (composed.width, composed.height);
    let samples = Image::samples(
        width,
        height,
        colour(composed.colour),
        &composed.samples,
        None,
    );
    let deflated = samples.map_err(|source| encoding(io::Error::other(source)))?;
    let image = if deflated.encoded_bytes() <= jpeg.bytes.len() {
        deflated
    } else {
        Image::jpeg(Arc::from(jpeg.bytes), width, height, colour(jpeg.colour))
    };
    Ok(image::Page {
        image,
        resolution,
        turn: Turn::Upright,
    })
}

/// `pages` as one PDF written to `out`, their pixels decoded and encoded by
/// `codecs`.
///
/// # Errors
///
/// [`Error`] as named.
pub fn pdf(
    pages: &[Page],
    saving: &Saving,
    codecs: Codecs<'_>,
    out: &mut dyn Write,
) -> Result<(), Error> {
    if pages.is_empty() {
        return Err(Error::Empty);
    }
    let pages = pages
        .iter()
        .enumerate()
        .map(|(index, page)| pdf_page(page, index + 1, saving.quality, codecs))
        .collect::<Result<Vec<_>, _>>()?;
    let document = ImageDocument {
        pages,
        information: Information {
            title: None,
            creator: CREATOR.to_owned(),
            created: saving.created,
        },
    };
    // The file was made here, from pages this program composed: read again
    // in this process, held to no budget but the reader's limits.
    let reopen = InProcess {
        budget: Limits::UNLIMITED,
    };
    let written = image::write(&document, &reopen).map_err(Error::Pdf)?;
    out.write_all(written.bytes.as_ref()).map_err(Error::Write)
}
