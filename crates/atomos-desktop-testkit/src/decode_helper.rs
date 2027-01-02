// SPDX-License-Identifier: Apache-2.0

//! The decode helper's stand-in (decision 0247): what an app's window
//! tests start where the app starts `atomos-picture-loader`, so that no
//! app's tests run the helper program's library (the coordinator's ruling
//! of 2026-12-30 on `ci/program-libraries.tsv`, C-LISTS-2). It speaks the
//! helper's protocol (`atomos_picture::protocol`) on the helpers' channel
//! (`atomos_confinement::channel`) as the helper does -- the picture at
//! descriptor 0, its channel at 1, each request answered by a frame in the
//! memory the request brought, or by a refusal -- but it confines nothing
//! and decodes nothing (the review of 2026-12-31, decision 3): a test's
//! picture carries the frame the stand-in answers, written beside the
//! picture's own data by [`carrying`] or [`png`] -- in a PNG a private
//! ancillary chunk, [`CHUNK`], in a JPEG an `APP15` segment right after
//! its start ([`SEGMENT`]). A PNG's sides are read from its header, and
//! its framing held, by the one reader of a PNG's framing (`atomos-png`);
//! a side longer than the helper decodes is refused as the helper refuses
//! it, a file that is neither a PNG nor a JPEG as no picture, a PNG whose
//! framing breaks, or a picture that carries no frame of its sides, as
//! corrupt, and a frame asked in a space but sRGB's as one whose colours
//! could not be converted. A PNG that carries a chunk of [`ENDING`]'s type
//! stands for a picture that takes the helper's decoder over: the stand-in
//! ends without an answer, as the helper's confinement ends the helper
//! (decision 0139). As the helper, it resizes nothing (decision 0247 as
//! amended 2026-12-31): a frame is the region asked for, the whole picture
//! where none is named, as carried, whatever box is asked -- the scale of
//! a codec without reduced ones, a PNG's --; it is named sRGB's, laid as
//! it was carried, at eight bits; its record is empty.
//!
//! What the helper itself makes of a picture -- its confinement, its
//! decoders, its resampler, its colours and its record -- is held by the
//! helper's own tests, a consumer's call against the helper's program among
//! them (`atomos-picture-loader`'s `tests/thumbnails.rs` and
//! `tests/scanned.rs`, §5d rule 4).
//!
//! A test target's `main` calls [`served`] first: a process started under
//! the helper's name -- as [`linked`] puts the target's program -- is the
//! stand-in and never returns.

use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, Read};
use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};

use atomos_confinement::channel::Serving;
use atomos_confinement::helper::{self, Ended};
use atomos_picture::client;
use atomos_picture::protocol::{
    Colour, Format, Header, Malformed, Message, Pixels, Refusal, Request, Requests, Sides,
};
use atomos_raster::{
    Alpha, Channels, CodePoints, LONGEST_SIDE, Layout as RasterLayout, Region, Sample,
};

/// The stand-in, as what it says of its work names it.
const NAME: &str = "the decode helper's stand-in";

/// The type of the chunk a test's PNG carries its frame in: ancillary
/// (its first letter small), private (its second), safe to copy (its
/// fourth) -- a chunk every other reader of a PNG passes over (W3C PNG
/// Specification, section 5.4).
pub const CHUNK: [u8; 4] = *b"atFr";

/// The type of the chunk of a test's PNG that takes the helper's decoder
/// over ([`ending`]): ancillary, private and safe to copy, as [`CHUNK`].
pub const ENDING: [u8; 4] = *b"atEn";

/// The marker of the segment a test's JPEG carries its frame in, `APP15`,
/// whose data begins with [`CHUNK`]'s letters: an application's segment,
/// which every other reader of a JPEG passes over (ITU-T T.81, B.2.4.6).
pub const SEGMENT: u8 = 0xef;

/// How the samples of a carried frame are laid: eight bits each.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layout {
    /// Grey.
    Grey,
    /// Grey, then alpha.
    GreyAlpha,
    /// Red, green and blue.
    Rgb,
    /// Red, green, blue and alpha.
    Rgba,
}

impl Layout {
    /// Its samples a pixel.
    #[must_use]
    pub fn channels(self) -> u8 {
        match self {
            Self::Grey => 1,
            Self::GreyAlpha => 2,
            Self::Rgb => 3,
            Self::Rgba => 4,
        }
    }

    /// Its colour type in a PNG's header (section 11.2.1).
    fn colour_type(self) -> u8 {
        match self {
            Self::Grey => 0,
            Self::GreyAlpha => 4,
            Self::Rgb => 2,
            Self::Rgba => 6,
        }
    }

    /// The layout of `channels` samples a pixel.
    fn of(channels: u8) -> Option<Self> {
        [Self::Grey, Self::GreyAlpha, Self::Rgb, Self::Rgba]
            .into_iter()
            .find(|layout| layout.channels() == channels)
    }

    /// Its channels in the one description of pixels (`atomos_raster`).
    #[must_use]
    pub fn raster(self) -> Channels {
        match self {
            Self::Grey => Channels::Grey,
            Self::GreyAlpha => Channels::GreyAlpha,
            Self::Rgb => Channels::Rgb,
            Self::Rgba => Channels::Rgba,
        }
    }
}

/// A frame a test's picture carries: `width` by `height` pixels laid as
/// `layout` says, row after row, no byte between them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Carried<'a> {
    /// Its width.
    pub width: u32,
    /// Its height.
    pub height: u32,
    /// How its samples are laid.
    pub layout: Layout,
    /// Its samples.
    pub samples: &'a [u8],
}

impl Carried<'_> {
    /// Its bytes as a picture carries them: its width and its height, four
    /// bytes each with the most significant first, its samples a pixel,
    /// and its samples; none where they are not as many as its sides say.
    fn bytes(&self) -> Option<Vec<u8>> {
        let mut bytes = Vec::with_capacity(9 + self.samples.len());
        bytes.extend(self.width.to_be_bytes());
        bytes.extend(self.height.to_be_bytes());
        bytes.push(self.layout.channels());
        bytes.extend_from_slice(self.samples);
        (Some(self.samples.len()) == length(self.width, self.height, self.layout)).then_some(bytes)
    }
}

/// The bytes of `width` by `height` pixels laid as `layout` says.
fn length(width: u32, height: u32, layout: Layout) -> Option<usize> {
    let pixels = u64::from(width) * u64::from(height) * u64::from(layout.channels());
    usize::try_from(pixels).ok()
}

/// `picture`, a PNG or a JPEG of any writer's, carrying `frame` for the
/// stand-in: a PNG with a chunk of [`CHUNK`]'s type before its `IEND`,
/// framed by the one framing of PNG; a JPEG with an [`SEGMENT`] segment
/// right after its start. None for bytes that are neither, a PNG whose
/// framing breaks, a frame whose samples are not as many as its sides
/// say, or one longer than a JPEG's segment holds.
#[must_use]
pub fn carrying(picture: &[u8], frame: &Carried<'_>) -> Option<Vec<u8>> {
    let carried = frame.bytes()?;
    if atomos_png::read(picture).is_ok() {
        return before_its_end(picture, CHUNK, &carried);
    }
    let after = picture.strip_prefix(&[0xff, 0xd8])?;
    let length = u16::try_from(2 + CHUNK.len() + carried.len()).ok()?;
    let mut jpeg = vec![0xff, 0xd8, 0xff, SEGMENT];
    jpeg.extend(length.to_be_bytes());
    jpeg.extend(CHUNK);
    jpeg.extend(carried);
    jpeg.extend_from_slice(after);
    Some(jpeg)
}

/// `png`, a PNG of any writer's, with a chunk of `kind` holding `data`
/// before its `IEND`, framed by the one framing of PNG; none for a PNG
/// whose framing breaks before it.
fn before_its_end(png: &[u8], kind: [u8; 4], data: &[u8]) -> Option<Vec<u8>> {
    let end = atomos_png::read(png)
        .ok()?
        .find_map(|chunk| chunk.ok().filter(|chunk| &chunk.kind == b"IEND"))?;
    let (before, after) = png.split_at(end.at);
    let chunk = atomos_png::framed(kind, data)?;
    Some([before, &chunk, after].concat())
}

/// `png`, a PNG of any writer's, as one that takes the helper's decoder
/// over: with an empty chunk of [`ENDING`]'s type before its `IEND`. The
/// stand-in asked for any of its frames ends without an answer. None for
/// a PNG whose framing breaks.
#[must_use]
pub fn ending(png: &[u8]) -> Option<Vec<u8>> {
    before_its_end(png, ENDING, &[])
}

/// A PNG of `frame` that carries it ([`carrying`]): its rows unfiltered,
/// deflated in blocks stored as they are (RFC 1950, RFC 1951 section
/// 3.2.4), each chunk framed by the one framing of PNG -- a picture every
/// reader of a PNG reads as the frame. None where [`carrying`] gives none.
#[must_use]
pub fn png(frame: &Carried<'_>) -> Option<Vec<u8>> {
    let row = usize::try_from(frame.width).ok()? * usize::from(frame.layout.channels());
    let raw: Vec<u8> = frame
        .samples
        .chunks(row.max(1))
        .flat_map(|line| std::iter::once(0).chain(line.iter().copied()))
        .collect();
    let mut deflated = vec![0x78, 0x01];
    let blocks: Vec<&[u8]> = raw.chunks(usize::from(u16::MAX)).collect();
    for (index, block) in blocks.iter().enumerate() {
        let length = u16::try_from(block.len()).ok()?;
        deflated.push(u8::from(index + 1 == blocks.len()));
        deflated.extend(length.to_le_bytes());
        deflated.extend((!length).to_le_bytes());
        deflated.extend_from_slice(block);
    }
    let (mut low, mut high) = (1_u32, 0_u32);
    for byte in &raw {
        low = (low + u32::from(*byte)) % 65_521;
        high = (high + low) % 65_521;
    }
    deflated.extend(((high << 16) | low).to_be_bytes());
    let mut header = Vec::new();
    header.extend(frame.width.to_be_bytes());
    header.extend(frame.height.to_be_bytes());
    header.extend([8, frame.layout.colour_type(), 0, 0, 0]);
    let mut stored = atomos_png::SIGNATURE.to_vec();
    for (kind, data) in [
        (*b"IHDR", header),
        (*b"IDAT", deflated),
        (*b"IEND", Vec::new()),
    ] {
        stored.extend(atomos_png::framed(kind, &data)?);
    }
    carrying(&stored, frame)
}

/// The name the helper's program is installed under, which the stand-in is
/// started under.
fn program_name() -> Option<&'static OsStr> {
    Path::new(client::PROGRAM).file_name()
}

/// The stand-in's life where this process was started under the helper's
/// name: what it was handed taken, each request answered and why its work
/// ended said, as every helper's (`atomos_confinement::helper::main`), and
/// then its exit. Started under another name, it returns at once.
pub fn served() {
    let started_as_it = std::env::current_exe().is_ok_and(|path| {
        path.file_name()
            .is_some_and(|name| Some(name) == program_name())
    });
    if started_as_it {
        helper::main(
            NAME,
            &[],
            |_| (),
            |given, ()| serve(&mut given.input, &given.channel),
        );
    }
}

/// This process's program linked into `directory` under the helper's name:
/// the stand-in a test's app starts as its helper. A hard link, never a
/// copy: a copy written by this process could be held open for writing by
/// a fork on another thread when it is started (§5d rule 36).
///
/// # Errors
///
/// What the kernel answered: the program not found, the name taken in
/// `directory`, or the two on different file systems.
pub fn linked(directory: &Path) -> Result<PathBuf, io::Error> {
    let program = std::env::current_exe()?;
    let name = program_name().ok_or(io::ErrorKind::InvalidInput)?;
    let path = directory.join(name);
    atomos_testkit::links::hard(&program, &path)?;
    Ok(path)
}

/// The stand-in's work: the picture read from `image`, then each request
/// read from `channel` with the memory beside it and answered, for as long
/// as requests come -- as the helper's own `serve` does; for a picture
/// that takes the decoder over ([`ending`]), the first request ends it,
/// unanswered.
pub fn serve(image: &mut impl Read, channel: &dyn Serving) -> Ended<Malformed> {
    let mut bytes = Vec::new();
    let picture = image
        .read_to_end(&mut bytes)
        .ok()
        .ok_or(Refusal::Unreadable)
        .and_then(|_| read(&bytes));
    let takes_over = taking_over(&bytes);
    helper::serve::<Requests>(channel, |received| {
        if takes_over {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        let memory = received.descriptors.into_iter().next().map(File::from);
        let memory = memory.ok_or(io::ErrorKind::InvalidInput)?;
        let answered = picture
            .as_ref()
            .map_err(|refusal| *refusal)
            .and_then(|picture| picture.answer(received.message, &memory));
        match answered {
            Ok(header) => {
                channel.answer(&Message::Metadata(Vec::new()).bytes(), &[])?;
                channel.answer(&Message::Frame(header).bytes(), &[])?;
            }
            Err(refusal) => channel.answer(&Message::Refused(refusal).bytes(), &[])?,
        }
        Ok(())
    })
}

/// A picture as the stand-in read it: its format and the frame it carries.
struct Picture {
    /// Its format, by its first bytes.
    format: Format,
    /// Its width.
    width: u32,
    /// Its height.
    height: u32,
    /// How the carried samples are laid, eight bits each.
    channels: Channels,
    /// The carried samples.
    samples: Vec<u8>,
}

/// Whether `bytes` are a PNG that takes the helper's decoder over: one
/// with a chunk of [`ENDING`]'s type ([`ending`]).
fn taking_over(bytes: &[u8]) -> bool {
    atomos_png::read(bytes)
        .is_ok_and(|mut chunks| chunks.any(|chunk| chunk.is_ok_and(|chunk| chunk.kind == ENDING)))
}

/// The picture of `bytes`, or why the helper would refuse it.
fn read(bytes: &[u8]) -> Result<Picture, Refusal> {
    let format = Format::of_signature(bytes).ok_or(Refusal::Unsupported)?;
    let carried = match format {
        Format::Png => {
            let (sides, carried) = framed(bytes).ok_or(Refusal::Corrupt)?;
            held(sides)?;
            carried.filter(|carried| (carried.width, carried.height) == (sides.width, sides.height))
        }
        Format::Jpeg => bytes
            .strip_prefix(&[0xff, 0xd8, 0xff, SEGMENT])
            .and_then(segment)
            .and_then(|data| data.strip_prefix(&CHUNK))
            .and_then(read_carried),
    };
    let carried = carried.ok_or(Refusal::Corrupt)?;
    held(Sides {
        width: carried.width,
        height: carried.height,
    })?;
    Ok(Picture {
        format,
        width: carried.width,
        height: carried.height,
        channels: carried.layout.raster(),
        samples: carried.samples.to_vec(),
    })
}

/// A PNG's sides as its header states them, and the frame it carries,
/// where it carries one; none for a PNG whose framing breaks.
fn framed(png: &[u8]) -> Option<(Sides, Option<Carried<'_>>)> {
    let chunks = atomos_png::read(png)
        .ok()?
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    let header = chunks.first().filter(|chunk| &chunk.kind == b"IHDR")?;
    let (width, rest) = header.data.split_first_chunk::<4>()?;
    let (height, _) = rest.split_first_chunk::<4>()?;
    let sides = Sides {
        width: u32::from_be_bytes(*width),
        height: u32::from_be_bytes(*height),
    };
    let carried = chunks
        .iter()
        .find(|chunk| chunk.kind == CHUNK)
        .and_then(|chunk| read_carried(chunk.data));
    Some((sides, carried))
}

/// The data of the JPEG segment whose length begins `bytes`: as many
/// bytes after its length as it says, less the length's own two.
fn segment(bytes: &[u8]) -> Option<&[u8]> {
    let (length, data) = bytes.split_first_chunk::<2>()?;
    data.get(..usize::from(u16::from_be_bytes(*length)).checked_sub(2)?)
}

/// The frame of a picture's carried bytes, as [`carrying`] writes them;
/// none for bytes that are not one.
fn read_carried(bytes: &[u8]) -> Option<Carried<'_>> {
    let (width, rest) = bytes.split_first_chunk::<4>()?;
    let (height, rest) = rest.split_first_chunk::<4>()?;
    let (channels, samples) = rest.split_first()?;
    let carried = Carried {
        width: u32::from_be_bytes(*width),
        height: u32::from_be_bytes(*height),
        layout: Layout::of(*channels)?,
        samples,
    };
    (Some(samples.len()) == length(carried.width, carried.height, carried.layout))
        .then_some(carried)
}

/// A picture of `sides` held to the helper's longest side.
fn held(sides: Sides) -> Result<(), Refusal> {
    if sides.width > LONGEST_SIDE || sides.height > LONGEST_SIDE {
        Err(Refusal::SideTooLong(sides))
    } else {
        Ok(())
    }
}

impl Picture {
    /// The frame `request` asks for, its pixels written into `memory`: its
    /// header, or why the helper would refuse it. As the helper, it
    /// resizes nothing: its frame is the region asked for -- the whole
    /// picture where none is named -- as carried, whatever box is asked,
    /// at the scale of a codec without reduced ones; its pixels finished,
    /// in sRGB, whichever way they are asked.
    fn answer(&self, request: Request, memory: &File) -> Result<Header, Refusal> {
        if let Pixels::Finished(Colour::Into(points)) = request.pixels()
            && points != CodePoints::SRGB
        {
            return Err(Refusal::Colour);
        }
        let region = request
            .region()
            .unwrap_or_else(|| Region::whole(self.width, self.height));
        if !region.within(self.width, self.height) {
            return Err(Refusal::Region);
        }
        let pixels = self.picked(region).ok_or(Refusal::Memory)?;
        memory
            .write_all_at(&pixels, 0)
            .ok()
            .ok_or(Refusal::Memory)?;
        Ok(Header {
            format: self.format,
            stored_width: self.width,
            stored_height: self.height,
            region,
            reduction: 1,
            width: region.width,
            height: region.height,
            layout: RasterLayout::Interleaved(self.channels),
            sample: Sample::U8,
            alpha: if self.channels.alpha().is_some() {
                Alpha::Straight
            } else {
                Alpha::None
            },
            colour: CodePoints::SRGB,
            more_images: false,
            dropped: None,
        })
    }

    /// The carried pixels of `region`, which lies within them, row after
    /// row.
    fn picked(&self, region: Region) -> Option<Vec<u8>> {
        let pixel = self.channels.count();
        let stride = usize::try_from(self.width).ok()? * pixel;
        let left = usize::try_from(region.x).ok()? * pixel;
        let across = usize::try_from(region.width).ok()? * pixel;
        let mut pixels = Vec::new();
        for y in region.y..region.y.checked_add(region.height)? {
            let start = usize::try_from(y).ok()? * stride + left;
            pixels.extend_from_slice(self.samples.get(start..start + across)?);
        }
        Some(pixels)
    }
}
