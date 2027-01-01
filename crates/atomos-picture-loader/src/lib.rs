// SPDX-License-Identifier: GPL-3.0-or-later

//! The decode helper's confinement and its work, a library so that the
//! probe of its tests (`tests/confined.rs`) lays the same layers with the
//! same limits and list and does the same work, so that its tests decode
//! in their own process (§5d rule 4), and so that the fuzz targets
//! `decode_picture_jpeg` and `decode_picture_png` reach the decoding. The
//! program is `src/main.rs`, which reads its words by its tree
//! ([`command_line`]) first.
//!
//! The helper (decisions 0139 and 0247) is handed a picture a program must
//! not trust and answers frames of it in the protocol of
//! `atomos_picture::protocol`. Before it reads a byte of the picture it has
//! taken what it was handed as the desktop's helpers take it
//! (`atomos_confinement::helper`, decision 0350: the picture at 0, its
//! channel at 1) and confined itself ([`confine`]) by its [`LIMITS`] and
//! its list of system calls, `data/system-calls`, the trace of its
//! reference work. Then, for each request ([`serve`]) -- one that breaks
//! the channel, does not read or comes without its one memory ends the
//! work, as the program never sends one:
//!
//! 1. the picture's format is told by its first bytes, and its metadata
//!    read by the one metadata engine (decisions 0233 and 0315) -- the
//!    orientation it is shown in, and whether a JPEG holds further
//!    pictures -- on a thread beside the decode;
//! 2. it is decoded ([`decode`]): a JPEG at the smallest scale of its
//!    inverse DCT that holds the frame either way round, any other picture
//!    whole;
//! 3. it is resized to exactly the size asked for ([`resized`], by the one
//!    resampler of `atomos-resample`), in linear light, the box turned
//!    where the orientation turns the picture; and
//! 4. its colours are managed ([`colour`]): kept where they are sRGB or
//!    Display P3, converted where another space is asked for -- at the
//!    frame's size, after the resize. A picture of another profile is
//!    converted first, into BT.2020's primaries with sRGB's transfer, in
//!    which the resize averages light, and resized after;
//! 5. the pixels are written into the memory file the request brought,
//!    which the program made and seals once the frame's header has come
//!    ([`memory`]), and the orientation, in the protocol's metadata block
//!    (`atomos_picture::protocol::metadata`), and the frame's header are
//!    sent. The helper
//!    hands over no descriptor: a descriptor's send depends on how many the
//!    person's other processes have in flight (`atomos_picture::protocol`).
//!
//! What the program sees is a frame it checks, a refusal, or a helper that
//! ended -- never a decoder's crash in its own process.

#![forbid(unsafe_code)]

pub mod colour;
pub mod command_line;
pub mod decode;
pub mod memory;

use std::fs::File;
use std::io::{self, Read};
use std::num::NonZeroUsize;

use atomos_confinement::channel::Serving;
use atomos_confinement::helper::{self, Ended};
use atomos_confinement::layers::{self, Confinement, Limits};
use atomos_confinement::system_calls::{AllowList, Restriction};
use atomos_metadata::container::{Format as Container, Part};
use atomos_metadata::{Orientation, Record};
use atomos_picture::protocol::{
    self, Format, Header, MAXIMUM_IMAGE_BYTES, MOST_PIXELS, Malformed, MemoryFormat, Refusal,
    Request, Requests,
};
use atomos_resample::Layout;
use atomos_syscall_process::bounded;

use crate::decode::{Holding, Raster};

/// The helper, as what it says of its work names it.
const NAME: &str = "the decode helper";

/// The bytes of the largest frame: the most pixels a picture may have, at
/// sixteen bits a sample with alpha.
pub const LARGEST_FRAME: u64 = MOST_PIXELS * 8;

/// The helper's limits: an address space for two of the largest frame --
/// a whole picture and its colours converted beside it -- and a gibibyte
/// for the picture's file and the decoders' working memory; a
/// memory file the size of the largest frame -- the frame's memory is the
/// one file it writes, and the kernel counts a memory file's size against
/// this limit as any file's; eight descriptors: the three it is handed
/// and the memory each request brings, none handed over; and the
/// processor time the protocol names, `protocol::PROCESSOR_SECONDS`.
pub const LIMITS: Limits = Limits {
    address_space: 2 * LARGEST_FRAME + (1 << 30),
    file_size: LARGEST_FRAME,
    descriptors: 8,
    processor_seconds: protocol::PROCESSOR_SECONDS,
};

/// The helper's list of system calls, compiled in: the trace of its
/// reference work (`tests/confined.rs` makes it again with
/// `ATOMOS_BLESS=1`).
pub const SYSTEM_CALLS: &str = include_str!("../data/system-calls");

/// The helper's list: [`SYSTEM_CALLS`] read, and `fcntl` on it restricted
/// to the one command it is listed for, `F_GETFD` -- the standard library's
/// check that a descriptor it closes is open --, so that a lock or a lease
/// on the picture's file, its status flags changed, a descriptor copied,
/// seals or pipe sizes set end the helper (decision 0247, as amended
/// 2026-12-23). The restriction is laid here, in the helper's code, as
/// every program lays its own (`AllowList::restricted`). A list not made
/// holds why, and the helper's start ends with it (`AllowList::made`).
#[must_use]
pub fn system_calls() -> AllowList {
    AllowList::made(SYSTEM_CALLS, [Restriction::descriptor_flags_read()])
}

/// The helper confined by its limits and its list, for good: first thing
/// after it took what it was handed, while it has one thread. A layer that
/// cannot be laid ends it (`layers::confine`).
pub fn confine() {
    layers::confine(&Confinement {
        limits: LIMITS,
        system_calls: &system_calls(),
        beneath: &[],
    });
}

/// The helper's work on what it was handed -- its `input`, the picture,
/// and its `channel` --: [`serve`]d. What it was handed is never dropped:
/// the descriptors are the helper's to the end, which its filter makes.
pub fn work(input: &mut File, channel: &dyn Serving) -> Ended<Malformed> {
    serve(input, channel)
}

/// The helper's life after its `--version`, as every helper's
/// (`atomos_confinement::helper::main`): what it was handed taken,
/// confined, each request answered and why its work ended said.
pub fn main() -> ! {
    helper::main(
        NAME,
        &[],
        |_| confine(),
        |given, ()| work(&mut given.input, &given.channel),
    )
}

/// The helper's work: the picture read from `image`, then each request
/// read from `channel` with the memory beside it and answered, for as long
/// as requests come: what ended it -- the channel's failure or end, a
/// request refused, or an answer not sent.
pub fn serve(image: &mut impl Read, channel: &dyn Serving) -> Ended<Malformed> {
    let picture = read_picture(image);
    helper::serve::<Requests>(channel, |received| {
        // Its kind carries one memory, which the channel held it to.
        let memory = received.descriptors.into_iter().next().map(File::from);
        let memory = memory.ok_or(io::ErrorKind::InvalidInput)?;
        let answered = picture
            .as_deref()
            .map_err(|refusal| *refusal)
            .and_then(|bytes| answer(bytes, received.message));
        match answered {
            Ok(answer) => memory::handed(channel, &answer, &memory),
            Err(refusal) => memory::refused(channel, refusal),
        }
    })
}

/// The picture's bytes, all of them up to [`MAXIMUM_IMAGE_BYTES`], read
/// through the one bounded read (`atomos_syscall_process::bounded`).
fn read_picture(image: &mut impl Read) -> Result<Vec<u8>, Refusal> {
    bounded::read(image, MAXIMUM_IMAGE_BYTES).map_err(|error| match error {
        bounded::Error::Longer { .. } => Refusal::TooLarge,
        bounded::Error::Unread { .. } => Refusal::Unreadable,
    })
}

/// A frame made: the orientation the picture is shown in, the frame's
/// header and its pixels.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    /// The orientation the picture is shown in ([`Shown::orientation`]).
    pub orientation: Orientation,
    /// The frame's header.
    pub header: Header,
    /// The frame's pixels, `header.length()` bytes.
    pub pixels: Vec<u8>,
}

impl Answer {
    /// The orientation as the metadata message carries it, the protocol's
    /// block of it (`protocol::metadata`).
    #[must_use]
    pub fn metadata(&self) -> Vec<u8> {
        protocol::metadata(self.orientation)
    }
}

/// What a picture's metadata says of how it is shown, as the one metadata
/// engine reads it (`atomos_metadata`, decisions 0233 and 0315).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Shown {
    /// The orientation the file asks for: EXIF's, else XMP's, upright where
    /// it names none (`Record::orientation`).
    pub orientation: Orientation,
    /// Whether a JPEG holds pictures beside the one decoded: a
    /// Multi-Picture Format index (CIPA DC-007), or data after its end --
    /// an HDR gain map, a Motion Photo's video.
    pub further_pictures: bool,
}

impl Shown {
    /// What the metadata of `bytes` says; upright and alone where the
    /// engine does not read the file's container, for the pixels decide
    /// whether it is a picture at all and a broken file is shown as
    /// stored. A metadata block that does not read names nothing
    /// (`Record::unreadable`): a photo whose EXIF is broken is turned by
    /// its XMP, or not at all.
    #[must_use]
    pub fn read(bytes: &[u8]) -> Self {
        Record::read(bytes).map_or_else(
            |_| Self::default(),
            |record| Self {
                orientation: record.orientation(),
                further_pictures: record.format() == Container::Jpeg
                    && [Part::MultiPicture, Part::Trailer]
                        .into_iter()
                        .any(|part| record.layout().all(part).next().is_some()),
            },
        )
    }
}

/// The frame of the picture `bytes` that `request` asks for.
///
/// # Errors
///
/// [`Refusal::Unsupported`] for a file that is no JPEG and no PNG; the
/// decoder's -- [`Refusal::TooManyPixels`] for a picture past the bytes
/// the request lets its decode hold among them --, the resize's and the
/// colour management's refusals.
pub fn answer(bytes: &[u8], request: Request) -> Result<Answer, Refusal> {
    let format = Format::of_signature(bytes).ok_or(Refusal::Unsupported)?;
    let holding = Holding::of(request);
    let within = holding.within;
    // The metadata is read on a thread beside the decode, which takes a
    // scale that holds the frame either way round and so need not wait for
    // the orientation. A file whose metadata does not read is a picture
    // without metadata: the pixels decide whether it is one. A panic of
    // the reader's is the scope's, as it would be inline.
    let mut shown = Shown::default();
    let decoded = std::thread::scope(|scope| {
        scope.spawn(|| shown = Shown::read(bytes));
        decode::decode_held(format, bytes, &holding)
    })?;
    let turned = |(width, height): (u32, u32)| {
        if shown.orientation.transposes() {
            (height, width)
        } else {
            (width, height)
        }
    };
    let target = within.map(turned);
    let (width, height) = target.map_or((decoded.stored_width, decoded.stored_height), |target| {
        protocol::fitted(
            decoded.stored_width,
            decoded.stored_height,
            target.0,
            target.1,
        )
    });
    // The resize takes its samples out of sRGB's transfer to average their
    // light: a picture in it is resized first and its colours managed at
    // the frame's size; any other is converted into a space with it first.
    let description = &decoded.description;
    let (raster, space) = if colour::srgb_transfer(description, decoded.raster.memory) {
        let raster = resized(decoded.raster, width, height)?;
        colour::managed(raster, description, request.colour())?
    } else {
        let (raster, space) = colour::managed(decoded.raster, description, request.colour())?;
        (resized(raster, width, height)?, space)
    };
    let stride =
        width * u32::try_from(raster.memory.pixel_bytes()).map_err(|_| Refusal::Corrupt)?;
    Ok(Answer {
        header: Header {
            format,
            stored_width: decoded.stored_width,
            stored_height: decoded.stored_height,
            width,
            height,
            stride,
            memory: raster.memory,
            space,
            more_images: shown.further_pictures || decoded.animated,
            dropped: colour::dropped(description),
        },
        orientation: shown.orientation,
        pixels: raster.pixels,
    })
}

/// The bands a frame's rows are filtered in, each on a thread of its own,
/// the first on the helper's -- a laptop's hardware threads at the least,
/// while the decode before is one thread's (decision 0247, §8). A number,
/// not the machine's: the standard library counts processors by reading
/// the cgroup's files, which the helper's Landlock and filter refuse.
const RESIZE_BANDS: NonZeroUsize = NonZeroUsize::new(8).expect("eight is no nought");

/// `raster`, its samples in sRGB's transfer, resized to `width` by
/// `height` by the one resampler (`atomos_resample`), in premultiplied
/// linear light: itself where it is that size already.
///
/// # Errors
///
/// [`Refusal::Corrupt`] where the raster's pixels are not its size's, which
/// a decoder's never are not, or the raster or the size asked for has no
/// pixel.
pub fn resized(raster: Raster, width: u32, height: u32) -> Result<Raster, Refusal> {
    let memory = raster.memory;
    let unfit = |_unfit: atomos_resample::Unfit| Refusal::Corrupt;
    let resampled = atomos_resample::resized(
        atomos_resample::Raster {
            width: raster.width,
            height: raster.height,
            layout: layout(memory),
            pixels: raster.pixels,
        },
        width,
        height,
        RESIZE_BANDS,
    )
    .map_err(unfit)?;
    Ok(Raster {
        width: resampled.width,
        height: resampled.height,
        memory,
        pixels: resampled.pixels,
    })
}

/// How the resampler reads a frame's memory format: the same eight
/// layouts of samples.
fn layout(memory: MemoryFormat) -> Layout {
    match memory {
        MemoryFormat::G8 => Layout::G8,
        MemoryFormat::G8a8 => Layout::G8a8,
        MemoryFormat::R8g8b8 => Layout::R8g8b8,
        MemoryFormat::R8g8b8a8 => Layout::R8g8b8a8,
        MemoryFormat::G16 => Layout::G16,
        MemoryFormat::G16a16 => Layout::G16a16,
        MemoryFormat::R16g16b16 => Layout::R16g16b16,
        MemoryFormat::R16g16b16a16 => Layout::R16g16b16a16,
    }
}
