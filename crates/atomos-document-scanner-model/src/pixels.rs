// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `simple-scan`: `src/page.vala`; `get_image`'s turn and crop ported to Rust; the decoding
//! by memory-safe decoders under a bound of pixels is atomos's own.
//!
//! A scanned page's pixels: decoded from the format the scanner handed it
//! over in, turned, cropped, and reduced for the screen.
//!
//! A page comes from a device on the network, so it is decoded by the
//! memory-safe decoders glycin's loaders use -- `png` and `zune-jpeg`, as
//! Files decodes its thumbnails (decision 0235) -- never by a C loader,
//! and its size is read from its header and held to [`MAXIMUM_PIXELS`]
//! before anything is allocated for its pixels. A page in a format of
//! neither -- TIFF, or a scanner's own PDF -- is refused by name: the app
//! cannot show it yet. Pixels are eight bits a sample, grey or RGB: a PNG's
//! alpha is dropped (a scanner sends none), its sixteen-bit samples cut to
//! eight and its palette and bits expanded.

use std::io::Cursor;

use zune_jpeg::JpegDecoder;
use zune_jpeg::zune_core::bytestream::ZCursor;
use zune_jpeg::zune_core::options::DecoderOptions;

/// The most pixels a page may have: an A4 page at 1200 dpi is about 140
/// million; its RGB is 420 MiB.
pub const MAXIMUM_PIXELS: u64 = 1 << 28;

/// The formats a page is decoded from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Format {
    /// PNG, lossless.
    Png,
    /// JPEG, lossy.
    Jpeg,
}

impl Format {
    /// The format of the media type `media`, as the scan service names a
    /// page's.
    #[must_use]
    pub fn of(media: &str) -> Option<Self> {
        match media {
            "image/png" => Some(Self::Png),
            "image/jpeg" => Some(Self::Jpeg),
            _ => None,
        }
    }

    /// Its name.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Png => "PNG",
            Self::Jpeg => "JPEG",
        }
    }
}

/// How a pixel's samples are kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Colour {
    /// One sample of grey.
    Grey,
    /// Red, green and blue.
    Rgb,
}

impl Colour {
    /// The samples of a pixel.
    #[must_use]
    pub fn samples(self) -> usize {
        match self {
            Self::Grey => 1,
            Self::Rgb => 3,
        }
    }
}

/// A quarter turn's multiple, clockwise.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Rotation {
    /// As scanned.
    #[default]
    Upright,
    /// A quarter turn clockwise.
    Right,
    /// Half a turn.
    Half,
    /// A quarter turn anticlockwise.
    Left,
}

impl Rotation {
    /// Turned a quarter clockwise.
    #[must_use]
    pub fn right(self) -> Self {
        match self {
            Self::Upright => Self::Right,
            Self::Right => Self::Half,
            Self::Half => Self::Left,
            Self::Left => Self::Upright,
        }
    }

    /// Turned a quarter anticlockwise.
    #[must_use]
    pub fn left(self) -> Self {
        self.right().right().right()
    }

    /// The degrees clockwise, as a PDF page's `/Rotate` says them.
    #[must_use]
    pub fn degrees(self) -> u32 {
        match self {
            Self::Upright => 0,
            Self::Right => 90,
            Self::Half => 180,
            Self::Left => 270,
        }
    }

    /// Whether it swaps width and height.
    #[must_use]
    pub fn sideways(self) -> bool {
        matches!(self, Self::Right | Self::Left)
    }
}

/// A rectangle of pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Rectangle {
    /// From the left edge.
    pub x: u32,
    /// From the top edge.
    pub y: u32,
    /// Its width.
    pub width: u32,
    /// Its height.
    pub height: u32,
}

/// A page decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pixels {
    /// Its width.
    pub width: u32,
    /// Its height.
    pub height: u32,
    /// Its samples.
    pub colour: Colour,
    /// Its samples, row after row, with nothing between rows.
    pub samples: Vec<u8>,
}

/// What a page's bytes could not be decoded for.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Undecodable {
    /// It is in a format the app does not decode.
    #[error("a page in {media} cannot be shown")]
    Format {
        /// Its media type.
        media: String,
    },
    /// It declares more pixels than [`MAXIMUM_PIXELS`].
    #[error("a page of {width} by {height} pixels is larger than the app takes")]
    TooLarge {
        /// Its width.
        width: u32,
        /// Its height.
        height: u32,
    },
    /// The decoder refused it: cut short, or breaking its format.
    #[error("a page's {} could not be decoded", .0.word())]
    Corrupt(Format),
}

/// The header of a page: its size and samples, read without its pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// Its width.
    pub width: u32,
    /// Its height.
    pub height: u32,
    /// Its samples once decoded.
    pub colour: Colour,
}

/// The header of `bytes` in the media type `media`.
///
/// # Errors
///
/// [`Undecodable`] as [`decode`] says.
pub fn header(media: &str, bytes: &[u8]) -> Result<Header, Undecodable> {
    match Format::of(media) {
        Some(Format::Png) => {
            let reader = png_reader(bytes)?;
            let info = reader.info();
            bounded(
                Format::Png,
                Header {
                    width: info.width,
                    height: info.height,
                    colour: png_colour(info.color_type),
                },
            )
        }
        Some(Format::Jpeg) => {
            let mut decoder = jpeg_decoder(bytes);
            decoder
                .decode_headers()
                .map_err(|_| Undecodable::Corrupt(Format::Jpeg))?;
            let info = decoder.info().ok_or(Undecodable::Corrupt(Format::Jpeg))?;
            bounded(
                Format::Jpeg,
                Header {
                    width: u32::from(info.width),
                    height: u32::from(info.height),
                    colour: if info.components == 1 {
                        Colour::Grey
                    } else {
                        Colour::Rgb
                    },
                },
            )
        }
        None => Err(Undecodable::Format {
            media: media.to_owned(),
        }),
    }
}

/// `header` of a page in `format`, where it has pixels and they are
/// within [`MAXIMUM_PIXELS`].
fn bounded(format: Format, header: Header) -> Result<Header, Undecodable> {
    if header.width == 0 || header.height == 0 {
        return Err(Undecodable::Corrupt(format));
    }
    if u64::from(header.width) * u64::from(header.height) > MAXIMUM_PIXELS {
        return Err(Undecodable::TooLarge {
            width: header.width,
            height: header.height,
        });
    }
    Ok(header)
}

/// The pixels of `bytes` in the media type `media`.
///
/// # Errors
///
/// [`Undecodable::Format`] for a format the app does not decode,
/// [`Undecodable::TooLarge`] for a page beyond [`MAXIMUM_PIXELS`] -- told
/// by its header, before its pixels are decoded -- and
/// [`Undecodable::Corrupt`] for one its decoder refuses.
pub fn decode(media: &str, bytes: &[u8]) -> Result<Pixels, Undecodable> {
    let header = header(media, bytes)?;
    match Format::of(media) {
        Some(Format::Png) => png(bytes, header),
        _ => jpeg(bytes, header),
    }
}

/// A PNG's reader, past its header: its palette and bits expanded and its
/// samples cut to eight bits. A palette of other than whole entries is
/// corrupt: `png` 0.18.1 panics on the one to two bytes left over as it
/// expands the first row (the decode helper's fuzz target
/// `decode_picture_png` found it, decision 0247), and a panic ends the app.
/// A palette of more than 256 entries `png` refuses itself, by its chunk's
/// length.
fn png_reader(bytes: &[u8]) -> Result<png::Reader<Cursor<&[u8]>>, Undecodable> {
    let mut decoder = png::Decoder::new(Cursor::new(bytes));
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    decoder.set_ignore_text_chunk(true);
    decoder.set_ignore_iccp_chunk(true);
    let reader = decoder
        .read_info()
        .map_err(|_| Undecodable::Corrupt(Format::Png))?;
    if reader
        .info()
        .palette
        .as_deref()
        .is_some_and(|palette| palette.len() % 3 != 0)
    {
        return Err(Undecodable::Corrupt(Format::Png));
    }
    Ok(reader)
}

/// The samples a PNG of `colour` is kept in: grey for grey, with or
/// without alpha, RGB for the rest.
fn png_colour(colour: png::ColorType) -> Colour {
    match colour {
        png::ColorType::Grayscale | png::ColorType::GrayscaleAlpha => Colour::Grey,
        png::ColorType::Rgb | png::ColorType::Rgba | png::ColorType::Indexed => Colour::Rgb,
    }
}

/// A PNG decoded, its alpha dropped.
fn png(bytes: &[u8], header: Header) -> Result<Pixels, Undecodable> {
    let mut reader = png_reader(bytes)?;
    let length = reader
        .output_buffer_size()
        .ok_or(Undecodable::Corrupt(Format::Png))?;
    let mut decoded = vec![0; length];
    let output = reader
        .next_frame(&mut decoded)
        .map_err(|_| Undecodable::Corrupt(Format::Png))?;
    // Eight bits a sample once cut: a row's bytes are its samples.
    let channels = output.line_size / usize::try_from(header.width).unwrap_or(usize::MAX).max(1);
    let kept = header.colour.samples();
    let mut samples = Vec::with_capacity(pixel_count(header) * kept);
    for row in decoded
        .chunks_exact(output.line_size)
        .take(row_count(header))
    {
        for pixel in row.chunks_exact(channels) {
            samples.extend_from_slice(&pixel[..kept]);
        }
    }
    Ok(Pixels {
        width: header.width,
        height: header.height,
        colour: header.colour,
        samples,
    })
}

/// A JPEG's decoder, strict: a JPEG cut short or breaking the standard is
/// refused rather than shown in part.
fn jpeg_decoder(bytes: &[u8]) -> JpegDecoder<ZCursor<&[u8]>> {
    let options = DecoderOptions::default()
        .set_strict_mode(true)
        .set_max_width(usize::from(u16::MAX))
        .set_max_height(usize::from(u16::MAX));
    JpegDecoder::new_with_options(ZCursor::new(bytes), options)
}

/// A JPEG decoded: as RGB, and a grey one's samples taken from it.
fn jpeg(bytes: &[u8], header: Header) -> Result<Pixels, Undecodable> {
    let rgb = jpeg_decoder(bytes)
        .decode()
        .map_err(|_| Undecodable::Corrupt(Format::Jpeg))?;
    let samples = match header.colour {
        Colour::Grey => rgb
            .as_chunks::<3>()
            .0
            .iter()
            .map(|pixel| pixel[0])
            .collect(),
        Colour::Rgb => rgb,
    };
    Ok(Pixels {
        width: header.width,
        height: header.height,
        colour: header.colour,
        samples,
    })
}

/// The pixels of `header`.
fn pixel_count(header: Header) -> usize {
    usize::try_from(u64::from(header.width) * u64::from(header.height)).unwrap_or(usize::MAX)
}

/// The rows of `header`.
fn row_count(header: Header) -> usize {
    usize::try_from(header.height).unwrap_or(usize::MAX)
}

impl Pixels {
    /// The bytes of a row.
    fn stride(&self) -> usize {
        usize::try_from(self.width).unwrap_or(usize::MAX) * self.colour.samples()
    }

    /// The samples of the pixel at `(x, y)`.
    fn pixel(&self, x: u32, y: u32) -> &[u8] {
        let samples = self.colour.samples();
        let start = usize::try_from(y).unwrap_or(usize::MAX) * self.stride()
            + usize::try_from(x).unwrap_or(usize::MAX) * samples;
        &self.samples[start..start + samples]
    }

    /// The page turned by `rotation`.
    #[must_use]
    pub fn rotated(&self, rotation: Rotation) -> Self {
        if rotation == Rotation::Upright {
            return self.clone();
        }
        let (width, height) = if rotation.sideways() {
            (self.height, self.width)
        } else {
            (self.width, self.height)
        };
        let mut samples = Vec::with_capacity(self.samples.len());
        for y in 0..height {
            for x in 0..width {
                // The source pixel that lands at (x, y).
                let (from_x, from_y) = match rotation {
                    Rotation::Right => (y, self.height - 1 - x),
                    Rotation::Half => (self.width - 1 - x, self.height - 1 - y),
                    Rotation::Left | Rotation::Upright => (self.width - 1 - y, x),
                };
                samples.extend_from_slice(self.pixel(from_x, from_y));
            }
        }
        Self {
            width,
            height,
            colour: self.colour,
            samples,
        }
    }

    /// The part of the page within `rectangle`, which is clipped to the
    /// page; none where nothing of it lies within.
    #[must_use]
    pub fn cropped(&self, rectangle: Rectangle) -> Option<Self> {
        let right = rectangle.x.saturating_add(rectangle.width).min(self.width);
        let bottom = rectangle
            .y
            .saturating_add(rectangle.height)
            .min(self.height);
        if rectangle.x >= right || rectangle.y >= bottom {
            return None;
        }
        let samples = self.colour.samples();
        let mut kept = Vec::new();
        for y in rectangle.y..bottom {
            let start = usize::try_from(y).unwrap_or(usize::MAX) * self.stride()
                + usize::try_from(rectangle.x).unwrap_or(usize::MAX) * samples;
            let length = usize::try_from(right - rectangle.x).unwrap_or(usize::MAX) * samples;
            kept.extend_from_slice(&self.samples[start..start + length]);
        }
        Some(Self {
            width: right - rectangle.x,
            height: bottom - rectangle.y,
            colour: self.colour,
            samples: kept,
        })
    }

    /// The page reduced to fit within `longest` pixels on its longer side,
    /// each pixel the mean of the box of the page it covers; the page as it
    /// is where it fits already.
    #[must_use]
    pub fn reduced(&self, longest: u32) -> Self {
        let longer = self.width.max(self.height);
        if longer <= longest || longest == 0 {
            return self.clone();
        }
        let scale = |length: u32| {
            u32::try_from(u64::from(length) * u64::from(longest) / u64::from(longer))
                .unwrap_or(u32::MAX)
                .max(1)
        };
        let (width, height) = (scale(self.width), scale(self.height));
        let samples = self.colour.samples();
        let mut reduced = Vec::with_capacity(
            usize::try_from(u64::from(width) * u64::from(height)).unwrap_or(0) * samples,
        );
        let span = |index: u32, to: u32, from: u32| {
            let start = u64::from(index) * u64::from(from) / u64::from(to);
            let end = (u64::from(index + 1) * u64::from(from) / u64::from(to)).max(start + 1);
            (
                u32::try_from(start).unwrap_or(u32::MAX),
                u32::try_from(end).unwrap_or(u32::MAX),
            )
        };
        for y in 0..height {
            let (top, bottom) = span(y, height, self.height);
            for x in 0..width {
                let (left, right) = span(x, width, self.width);
                let mut sums = [0_u64; 3];
                for source_y in top..bottom {
                    for source_x in left..right {
                        for (sum, sample) in sums.iter_mut().zip(self.pixel(source_x, source_y)) {
                            *sum += u64::from(*sample);
                        }
                    }
                }
                let count = u64::from(bottom - top) * u64::from(right - left);
                for sum in &sums[..samples] {
                    reduced.push(u8::try_from((sum + count / 2) / count).unwrap_or(u8::MAX));
                }
            }
        }
        Self {
            width,
            height,
            colour: self.colour,
            samples: reduced,
        }
    }

    /// The page as RGB, a grey sample repeated.
    #[must_use]
    pub fn rgb(&self) -> Vec<u8> {
        match self.colour {
            Colour::Rgb => self.samples.clone(),
            Colour::Grey => self
                .samples
                .iter()
                .flat_map(|sample| [*sample; 3])
                .collect(),
        }
    }
}
