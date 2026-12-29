// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `simple-scan`: `src/book.vala`; ported to Rust, the PDF without upstream's PDF/A claim
//! and a scanner's own JPEG kept where the page is not cropped.
//!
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
//! cropped away stays in the file. The PDF is PDF 1.3 with its document
//! information; upstream's claim of PDF/A-1a conformance, which its files
//! do not meet (they carry no output intent), is not made.
//!
//! JPEG is encoded by the program ([`JpegEncoder`]): the model has no JPEG
//! encoder of its own.

use std::fmt::Write as _;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use atomos_archive_encoder::{Encoder, Encoding};
use atomos_archive_methods::Zlib;

use crate::page::Page;
use crate::pixels::{self, Colour, Pixels, Rotation, Undecodable};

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

/// What encodes pixels as JPEG: the program's.
pub trait JpegEncoder {
    /// `pixels` as a JPEG at `quality` (1 to 100), saying `resolution`
    /// dots per inch.
    ///
    /// # Errors
    ///
    /// Where the encoder fails.
    fn encode(&self, pixels: &Pixels, quality: u8, resolution: u32) -> Result<Vec<u8>, io::Error>;
}

/// When a document was made, as its PDF says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Created {
    /// The year.
    pub year: u16,
    /// The month, from 1.
    pub month: u8,
    /// The day, from 1.
    pub day: u8,
    /// The hour.
    pub hour: u8,
    /// The minute.
    pub minute: u8,
    /// The second.
    pub second: u8,
    /// The local time's offset from UTC in minutes.
    pub offset: i16,
}

impl Created {
    /// The date as a PDF writes it: `D:YYYYMMDDHHmmSS+HH'mm'`.
    #[must_use]
    pub fn pdf(self) -> String {
        let sign = if self.offset < 0 { '-' } else { '+' };
        let offset = self.offset.unsigned_abs();
        format!(
            "D:{:04}{:02}{:02}{:02}{:02}{:02}{sign}{:02}'{:02}'",
            self.year,
            self.month,
            self.day,
            self.hour,
            self.minute,
            self.second,
            offset / 60,
            offset % 60,
        )
    }
}

/// What a document is saved with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Saving {
    /// The JPEG quality, 1 to 100 (upstream's `jpeg-quality`).
    pub quality: u8,
    /// When it was made.
    pub created: Created,
    /// The PDF's identifier: sixteen bytes of the program's choosing,
    /// different for each file.
    pub identifier: [u8; 16],
}

/// What saving failed with.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A page could not be decoded.
    #[error("page {page} could not be decoded")]
    Page {
        /// The page, from one.
        page: usize,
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
    /// The file could not be written.
    #[error("the file could not be written")]
    Write(#[source] io::Error),
    /// The document has no pages.
    #[error("a document of no pages is not saved")]
    Empty,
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
/// `out`.
///
/// # Errors
///
/// [`Error`] as named.
pub fn image(
    page: &Page,
    number: usize,
    format: pixels::Format,
    saving: &Saving,
    encoder: &dyn JpegEncoder,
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
    let composed = page.composed().map_err(|source| Error::Page {
        page: number,
        source,
    })?;
    let bytes = match format {
        pixels::Format::Jpeg => encoder.encode(&composed, saving.quality, scan.resolution()),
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

/// A page's image as a PDF holds it.
struct Image {
    /// Its width and height in pixels.
    size: (u32, u32),
    /// `DeviceGray` or `DeviceRGB`.
    space: &'static str,
    /// `FlateDecode` or `DCTDecode`.
    filter: &'static str,
    /// Its data.
    data: Vec<u8>,
    /// The page's `/Rotate`.
    rotation: Rotation,
}

/// The colour space of a JPEG's samples.
fn space(colour: Colour) -> &'static str {
    match colour {
        Colour::Grey => "DeviceGray",
        Colour::Rgb => "DeviceRGB",
    }
}

/// Page `number`'s image: the scanner's JPEG where the page is not
/// cropped, otherwise its pixels compressed by zlib or as JPEG, whichever
/// is smaller.
fn image_of(
    page: &Page,
    number: usize,
    quality: u8,
    encoder: &dyn JpegEncoder,
) -> Result<Image, Error> {
    let scan = page.scan();
    if page.crop().is_none() && pixels::Format::of(scan.media()) == Some(pixels::Format::Jpeg) {
        let header = scan.header();
        return Ok(Image {
            size: (header.width, header.height),
            space: space(header.colour),
            filter: "DCTDecode",
            data: scan.bytes().to_vec(),
            rotation: page.rotation(),
        });
    }
    let composed = page.composed().map_err(|source| Error::Page {
        page: number,
        source,
    })?;
    let encoding = encoding(number);
    let jpeg = encoder
        .encode(&composed, quality, scan.resolution())
        .map_err(encoding)?;
    let mut zlib = Encoder::new(Encoding::Zlib(Zlib(6)), Vec::new()).map_err(encoding)?;
    zlib.write_all(&composed.samples).map_err(encoding)?;
    let deflated = zlib.finish().map_err(encoding)?;
    if deflated.len() <= jpeg.len() {
        return Ok(Image {
            size: (composed.width, composed.height),
            space: space(composed.colour),
            filter: "FlateDecode",
            data: deflated,
            rotation: Rotation::Upright,
        });
    }
    let header = pixels::header("image/jpeg", &jpeg).map_err(|source| Error::Page {
        page: number,
        source,
    })?;
    Ok(Image {
        size: (composed.width, composed.height),
        space: space(header.colour),
        filter: "DCTDecode",
        data: jpeg,
        rotation: Rotation::Upright,
    })
}

/// A writer that counts the bytes written, for the cross-reference table.
struct Counted<'a> {
    out: &'a mut dyn Write,
    written: u64,
    offsets: Vec<u64>,
}

impl Counted<'_> {
    /// `bytes` written.
    fn write(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.out.write_all(bytes).map_err(Error::Write)?;
        self.written += u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        Ok(())
    }

    /// Object `number` begun, its offset noted.
    fn begin(&mut self, number: usize, dictionary: &str) -> Result<(), Error> {
        // Objects are begun in their numbers' order, so the offset of
        // object `number` is the `number`th noted.
        self.offsets.push(self.written);
        self.write(format!("{number} 0 obj\n{dictionary}").as_bytes())
    }
}

/// A length in pixels at `resolution` as points, a seventy-second of an
/// inch, to the hundredth.
fn points(pixels: u32, resolution: u32) -> String {
    let hundredths = (u64::from(pixels) * 7200 + u64::from(resolution) / 2) / u64::from(resolution);
    format!("{}.{:02}", hundredths / 100, hundredths % 100)
}

/// `pages` as one PDF written to `out`.
///
/// # Errors
///
/// [`Error`] as named.
pub fn pdf(
    pages: &[Page],
    saving: &Saving,
    encoder: &dyn JpegEncoder,
    out: &mut dyn Write,
) -> Result<(), Error> {
    if pages.is_empty() {
        return Err(Error::Empty);
    }
    let mut file = Counted {
        out,
        written: 0,
        offsets: Vec::new(),
    };
    // The header, and a comment of bytes above 127 that marks the file
    // binary, as the standard recommends.
    file.write(b"%PDF-1.3\n%\xe2\xe3\xcf\xd3\n")?;
    file.begin(1, "<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")?;
    let kids = (0..pages.len())
        .map(|index| format!("{} 0 R", 4 + 3 * index))
        .collect::<Vec<_>>()
        .join(" ");
    file.begin(
        2,
        &format!(
            "<< /Type /Pages /Kids [{kids}] /Count {} >>\nendobj\n",
            pages.len()
        ),
    )?;
    let created = saving.created.pdf();
    file.begin(
        3,
        &format!(
            "<< /Creator (atomos Document Scanner) /Producer (atomos Document Scanner) /CreationDate ({created}) /ModDate ({created}) >>\nendobj\n"
        ),
    )?;
    for (index, page) in pages.iter().enumerate() {
        let number = 4 + 3 * index;
        let image = image_of(page, index + 1, saving.quality, encoder)?;
        let resolution = page.scan().resolution();
        let (width, height) = (
            points(image.size.0, resolution),
            points(image.size.1, resolution),
        );
        file.begin(
            number,
            &format!(
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {width} {height}] /Rotate {} /Resources << /XObject << /Im{index} {} 0 R >> >> /Contents {} 0 R >>\nendobj\n",
                image.rotation.degrees(),
                number + 2,
                number + 1,
            ),
        )?;
        let content = format!("q\n{width} 0 0 {height} 0 0 cm\n/Im{index} Do\nQ\n");
        file.begin(
            number + 1,
            &format!(
                "<< /Length {} >>\nstream\n{content}endstream\nendobj\n",
                content.len()
            ),
        )?;
        file.begin(
            number + 2,
            &format!(
                "<< /Type /XObject /Subtype /Image /Width {} /Height {} /ColorSpace /{} /BitsPerComponent 8 /Filter /{} /Length {} >>\nstream\n",
                image.size.0,
                image.size.1,
                image.space,
                image.filter,
                image.data.len(),
            ),
        )?;
        file.write(&image.data)?;
        file.write(b"\nendstream\nendobj\n")?;
    }
    let start = file.written;
    let mut table = format!("xref\n0 {}\n0000000000 65535 f \n", file.offsets.len() + 1);
    for offset in &file.offsets {
        let _ = writeln!(table, "{offset:010} 00000 n ");
    }
    let identifier = hex::encode_upper(saving.identifier);
    let _ = write!(
        table,
        "trailer\n<< /Size {} /Root 1 0 R /Info 3 0 R /ID [<{identifier}> <{identifier}>] >>\nstartxref\n{start}\n%%EOF\n",
        file.offsets.len() + 1,
    );
    file.write(table.as_bytes())
}
