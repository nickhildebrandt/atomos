// SPDX-License-Identifier: GPL-3.0-or-later

//! A scanned page's pixels: decoded from the format the scanner handed it
//! over in, turned, cropped, and reduced for the screen.
//!
//! A page comes from a device on the network, so no decoder of the app's
//! reads it: it is decoded by the decode helper of decision 0247, through
//! its client (`atomos_picture::client`), in the confinement the helper
//! lays on itself, and the app's process sees a frame the client checked,
//! a refusal, or a helper that ended -- never a decoder's crash of its own
//! (decision 0246, as amended 2026-12-30). The helper holds a page to its
//! bounds -- a side of at most `LONGEST_SIDE`, at most `MOST_PIXELS` in
//! all (`atomos_picture::protocol`) -- and each request of the app's to
//! what its decode holds, at most [`MOST_MEBIBYTES`] ([`request`]), before
//! anything is allocated for its pixels, and says which bound a page met.
//! That bound counts the helper's bytes, not the page the app keeps, so it
//! refuses pages the app took when it decoded them itself: which, and the
//! rule it counts by, [`MOST_MEBIBYTES`] says. A page refused for its size
//! is said with a resolution it is taken at ([`fitting`]). A page in a
//! format the app does not take -- TIFF, or a scanner's own PDF -- is refused by its media
//! type before a helper is started: the app cannot show it yet.
//!
//! The helper answers the page whole ([`Helper`]): in its own colours
//! where they are sRGB's -- the colours as the scanner stored them -- and
//! otherwise converted into sRGB, a page of another profile or a Display
//! P3 one colour-managed ([`Colours`]). The app keeps eight bits a sample,
//! grey or RGB ([`Pixels::of_frame`]): an alpha is dropped (a scanner
//! sends none), and a sixteen-bit sample keeps its most significant byte,
//! as the page was kept when the app decoded it itself.

use std::num::NonZeroU16;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use atomos_picture::client::{self, Loader};
use atomos_picture::protocol::{self, Pixels as Asked, Request};
use atomos_raster::{CodePoints, LONGEST_SIDE, Layout};

/// The most a page's decode may hold, in mebibytes (attack-r30-1): 768
/// MiB, the size of the largest page the app kept when it decoded pages
/// itself -- `MOST_PIXELS` at eight bits RGB -- so that a frame the helper
/// hands over, which lands in the app's own memory, is no larger than that
/// page. A page past it is refused by its count before its pixels are
/// allocated (`Refusal::TooManyPixels`).
///
/// Each request is counted by itself, as what the helper holds at once
/// for it (`Wanted::held` of `atomos-picture-loader`): the decoded pixels'
/// bytes, and beside them the bytes of their colours converted, where the
/// request asks them converted. The app's first request asks a page in its
/// own colours (`Colour::Native`): a page that names no profile, or sRGB's
/// or Display P3's, is held as it is; a page of any other profile is
/// converted into BT.2020 at sixteen bits, six bytes a pixel. Its second,
/// for a page not in sRGB, asks it in sRGB (`Colour::Into(CodePoints::SRGB)`):
/// eight bits RGB, three bytes a pixel, from a page of eight bits, and six
/// from one of sixteen. A page is refused where either request is past
/// 805,306,368 bytes. So, of the pages a scanner sends -- grey or RGB, at
/// eight bits or sixteen --, these are refused that the app took before:
///
/// - RGB at sixteen bits, naming no profile or sRGB's (its own colours,
///   six bytes a pixel): past 2^27 pixels, 134,217,728 -- A4 at 1200 dpi in
///   48-bit RGB, 9,921 by 14,031, holds 835,209,306 bytes;
/// - RGB at eight bits in Display P3 or another profile (into sRGB, three
///   and three): past 2^27 pixels -- A4 at 1200 dpi in 24-bit RGB tagged
///   Display P3 among them;
/// - grey at eight bits of a profile not sRGB's (its own colours
///   converted, one and six): past 115,043,766 pixels;
/// - grey at sixteen bits of such a profile (two and six): past
///   100,663,296 pixels;
/// - RGB at eight bits of a profile neither sRGB's nor Display P3's (its
///   own colours converted, three and six): past 89,478,485 pixels;
/// - RGB at sixteen bits in Display P3 or another profile (six and six,
///   on the sRGB request for Display P3, whose own colours are held as
///   they are, six bytes a pixel; on either for another profile): past
///   2^26 pixels, 67,108,864 -- A4 at 900 dpi in 48-bit Adobe RGB, 78.3
///   million, among them.
///
/// Grey at eight or sixteen bits naming no profile or sRGB's, and RGB at
/// eight bits naming none or sRGB's, are never refused by it before
/// `MOST_PIXELS`.
pub const MOST_MEBIBYTES: NonZeroU16 = NonZeroU16::MIN.saturating_add(767);

/// The most bytes of a frame the app takes from the helper, which the
/// client holds the frame to before a pixel is read (`Loader::frame`): the
/// bound of its decode, [`MOST_MEBIBYTES`], of which the frame is a part.
pub const MOST_FRAME_BYTES: u64 = (MOST_MEBIBYTES.get() as u64) << 20;

/// The most bytes a pixel of a page holds in the helper on any request of
/// the app's: sixteen, RGBA at sixteen bits whose colours are converted
/// beside it, at sixteen bits too.
const MOST_BYTES_A_PIXEL: u128 = 16;

/// The resolution, in dots per inch, at which a page of `sides` scanned at
/// `resolution` fits every bound a page is held to, whatever its colour
/// depth and profile: the highest below `resolution` at which its pixels,
/// at sixteen bytes each (`MOST_BYTES_A_PIXEL`), are within [`MOST_MEBIBYTES`] and its longer
/// side within `LONGEST_SIDE` (and so within `MOST_PIXELS`); at least one.
/// What a page refused for its size is said with, so that the resolution
/// the person is told works at any colour depth.
#[must_use]
pub fn fitting(sides: protocol::Sides, resolution: u32) -> u32 {
    let most = u128::from(MOST_MEBIBYTES.get()) << 20;
    let pixels = u128::from(sides.width) * u128::from(sides.height);
    let longer = u128::from(sides.width.max(sides.height));
    let scanned = u128::from(resolution);
    let fits = |at: u32| {
        let at = u128::from(at);
        pixels
            .checked_mul(at * at * MOST_BYTES_A_PIXEL)
            .is_some_and(|held| held <= most * scanned * scanned)
            && longer * at <= u128::from(LONGEST_SIDE) * scanned
    };
    let (mut low, mut high) = (1, resolution.saturating_sub(1).max(1));
    while low < high {
        let middle = high - (high - low) / 2;
        if fits(middle) {
            low = middle;
        } else {
            high = middle - 1;
        }
    }
    low
}

/// The request the app asks the decode helper for a page: the page whole,
/// finished in `colour`, its decode held to [`MOST_MEBIBYTES`].
///
/// # Errors
///
/// `Malformed::Colour` for a colour no request may ask for, which neither
/// the app's own colours nor sRGB is.
pub fn request(colour: protocol::Colour) -> Result<Request, protocol::Malformed> {
    Request::whole(Asked::Finished(colour)).map(|request| request.holding_at_most(MOST_MEBIBYTES))
}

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

    /// The decode helper's name of the same format.
    #[must_use]
    pub fn picture(self) -> protocol::Format {
        match self {
            Self::Png => protocol::Format::Png,
            Self::Jpeg => protocol::Format::Jpeg,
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
#[derive(Debug, Clone, thiserror::Error)]
pub enum Undecodable {
    /// It is in a format the app does not decode: no helper was asked.
    #[error("a page in {media} cannot be shown")]
    Format {
        /// Its media type.
        media: String,
    },
    /// The decode helper refused it, and said why: past one of its bounds
    /// -- a side, or the pixels in all --, cut short, or breaking its
    /// format.
    #[error("a page's {} could not be decoded: {refusal}", .format.word())]
    Refused {
        /// The format its media type names.
        format: Format,
        /// The helper's reason.
        refusal: protocol::Refusal,
    },
    /// The helper decoded a picture of another format than the page's
    /// media type names: a page that is not what it says it is.
    #[error("a page named {} holds a picture of another format", .format.word())]
    Mislabelled {
        /// The format its media type names.
        format: Format,
    },
    /// The helper failed: it could not be started, did not answer in
    /// time, ended before it answered, or broke its protocol. It was
    /// ended.
    #[error("a page's {} could not be decoded", .format.word())]
    Helper {
        /// The format its media type names.
        format: Format,
        /// How the helper failed.
        #[source]
        source: Arc<client::Error>,
    },
}

impl Undecodable {
    /// Whether the helper failed -- it could not be started, ran past its
    /// time, ended, or broke its protocol -- rather than judged the page:
    /// the page itself may be whole, and is decoded again later.
    #[must_use]
    pub fn helper_failed(&self) -> bool {
        matches!(self, Self::Helper { .. })
    }

    /// The undecodable page of `format` the client's `error` says.
    #[must_use]
    pub fn of_client(format: Format, error: client::Error) -> Self {
        match error {
            client::Error::Refused { refusal } => Self::Refused { format, refusal },
            error => Self::Helper {
                format,
                source: Arc::new(error),
            },
        }
    }
}

/// Whether a page's colours are as the scanner stored them, or were
/// converted into sRGB by the decode helper.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Colours {
    /// As stored: the page is sRGB's, or names no profile, and its samples
    /// are the file's own -- the scanner's JPEG stands for the page.
    Stored,
    /// Converted into sRGB from the page's own profile: its samples are
    /// the helper's, and the page is written from them.
    Converted,
}

/// A page decoded: its pixels, and whether their colours are as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decoded {
    /// The pixels.
    pub pixels: Pixels,
    /// Whether their colours are the file's own.
    pub colours: Colours,
}

impl Decoded {
    /// `pixels`, their colours as stored.
    #[must_use]
    pub fn stored(pixels: Pixels) -> Self {
        Self {
            pixels,
            colours: Colours::Stored,
        }
    }
}

/// The header of a page: its size and samples, as its frame says them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// Its width.
    pub width: u32,
    /// Its height.
    pub height: u32,
    /// Its samples once decoded.
    pub colour: Colour,
}

/// What a page's bytes are decoded by: the decode helper ([`Helper`]) in
/// the program, a test's own stand-in in the model's tests.
pub trait Decoder {
    /// The pixels of `bytes`, a page in the media type `media`, and
    /// whether their colours are as stored.
    ///
    /// # Errors
    ///
    /// [`Undecodable`] as it names.
    fn decoded(&self, media: &str, bytes: &[u8]) -> Result<Decoded, Undecodable>;
}

/// The decode helper a page is decoded by (decision 0247): its program and
/// how long it is given for a page. One helper is started for each page
/// and ended with its answer -- a page is a picture of its own origin
/// (decision 0350, "Lifetime") -- and handed a sealed copy of the page's
/// bytes (`Loader::start_copied`), so that it holds no file of the app's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Helper {
    /// The helper's program.
    program: PathBuf,
    /// How long it is given for a page.
    within: Duration,
}

impl Helper {
    /// The time a frame of a page is given: the processor time the
    /// helper allows itself (`protocol::PROCESSOR_SECONDS`, decision 0247,
    /// section 9). A page at the helper's bounds takes about that much of
    /// it, so the deadline is the helper's own limit, and the helper ends
    /// a decode by it.
    pub const ANSWER: Duration = Duration::from_secs(protocol::PROCESSOR_SECONDS);

    /// The helper at `program` -- `atomos_picture::client::PROGRAM` in an
    /// image -- given `within` for each page.
    #[must_use]
    pub fn new(program: &Path, within: Duration) -> Self {
        Self {
            program: program.to_path_buf(),
            within,
        }
    }

    /// The helper as an image installs it, given [`Helper::ANSWER`].
    #[must_use]
    pub fn installed() -> Self {
        Self::new(Path::new(client::PROGRAM), Self::ANSWER)
    }
}

impl Decoder for Helper {
    /// The page whole, decoded by the helper and kept as
    /// [`Pixels::of_frame`] keeps a frame: asked in its own colours first,
    /// which are kept where the helper names them sRGB's
    /// ([`Colours::Stored`]), and otherwise let go and asked again of the
    /// same helper, converted into sRGB ([`Colours::Converted`]), so that
    /// the app never holds the two frames at once. Each frame is asked by
    /// [`request`] and given the helper's time.
    fn decoded(&self, media: &str, bytes: &[u8]) -> Result<Decoded, Undecodable> {
        let format = Format::of(media).ok_or_else(|| Undecodable::Format {
            media: media.to_owned(),
        })?;
        let failed = |error| Undecodable::of_client(format, error);
        // Neither colour is refused: each is one a request may ask for.
        let unasked = |_| Undecodable::Format {
            media: media.to_owned(),
        };
        let native = request(protocol::Colour::Native).map_err(unasked)?;
        let srgb = request(protocol::Colour::Into(CodePoints::SRGB)).map_err(unasked)?;
        let mut loader = Loader::start_copied(&self.program, bytes).map_err(failed)?;
        let native = loader
            .frame(native, self.within, MOST_FRAME_BYTES)
            .map_err(failed)?;
        // The helper names a picture's own colours sRGB's where its profile
        // is sRGB by the helper's probe or it names none (decision 0247,
        // section 7): its pixels are then as stored, and the same as a
        // conversion into sRGB gives, at eight bits and at sixteen.
        let (frame, colours) = if native.header().colour == CodePoints::SRGB {
            (native, Colours::Stored)
        } else {
            drop(native);
            let converted = loader
                .frame(srgb, self.within, MOST_FRAME_BYTES)
                .map_err(failed)?;
            (converted, Colours::Converted)
        };
        if frame.header().format != format.picture() {
            return Err(Undecodable::Mislabelled { format });
        }
        let samples = frame
            .pixels()
            .map_err(client::Error::Memory)
            .map_err(failed)?;
        Ok(Decoded {
            pixels: Pixels::of_frame(frame.header(), &samples),
            colours,
        })
    }
}

impl Pixels {
    /// The frame of `header` whose pixels are `samples`, as the app keeps
    /// a page: grey stays grey, colour is RGB, an alpha is dropped, and a
    /// sixteen-bit sample -- little-endian in a frame -- keeps its most
    /// significant byte. Rows past `samples`' end are left out, as are
    /// samples past the frame's rows: a frame the client checked has
    /// exactly its rows.
    #[must_use]
    pub fn of_frame(header: &protocol::Header, samples: &[u8]) -> Self {
        // A finished frame is interleaved; the client held it so.
        let channels = match header.layout {
            Layout::Interleaved(channels) => channels,
            Layout::Planar(_) => atomos_raster::Channels::Rgb,
        };
        let colour = if channels.grey() {
            Colour::Grey
        } else {
            Colour::Rgb
        };
        let wide = header.sample.bytes();
        let kept = colour.samples();
        let pixel = channels.count() * wide;
        let width = usize::try_from(header.width).unwrap_or(usize::MAX);
        let row = width.saturating_mul(pixel);
        let rows = usize::try_from(header.height).unwrap_or(usize::MAX);
        let mut pixels = Vec::with_capacity(width.saturating_mul(rows).saturating_mul(kept));
        for line in samples.chunks_exact(row.max(1)).take(rows) {
            for each in line.chunks_exact(pixel.max(1)) {
                // The most significant byte of each sample kept: the last
                // of a little-endian pair, the one byte of eight bits.
                pixels.extend(
                    each.chunks_exact(wide)
                        .take(kept)
                        .filter_map(|sample| sample.last().copied()),
                );
            }
        }
        Self {
            width: header.width,
            height: header.height,
            colour,
            samples: pixels,
        }
    }

    /// Its header: its size and samples.
    #[must_use]
    pub fn header(&self) -> Header {
        Header {
            width: self.width,
            height: self.height,
            colour: self.colour,
        }
    }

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
