// SPDX-License-Identifier: GPL-3.0-or-later

//! The decode helper's confinement and its work, a library so that the
//! probe of its tests (`tests/confined.rs`) lays the same layers with the
//! same limits and list and does the same work, so that its tests decode
//! in their own process (§5d rule 4), and so that the fuzz targets
//! `decode_picture_jpeg` and `decode_picture_png` reach the decoding. The
//! program is `src/main.rs`.
//!
//! The helper (decisions 0139 and 0247) is handed a picture a program must
//! not trust and answers frames of it in the protocol of
//! `atomos_picture::protocol`. Before it reads a byte of the picture it has
//! taken its descriptors ([`given`]) and confined itself ([`confine`]) by
//! its [`LIMITS`] and its list of system calls, `data/system-calls`, the
//! trace of its reference work. Then, for each request ([`serve`]):
//!
//! 1. the picture's format is told by its first bytes, and its metadata
//!    read by the one metadata reader (decision 0233) -- a record of what
//!    its allow-list keeps, the orientation among it -- on a thread beside
//!    the decode;
//! 2. it is decoded ([`decode`]): a JPEG at the smallest scale of its
//!    inverse DCT that holds the frame either way round, any other picture
//!    whole;
//! 3. it is resized to exactly the size asked for ([`resize`]), in linear
//!    light, the box turned where the orientation turns the picture; and
//! 4. its colours are managed ([`colour`]): kept where they are sRGB or
//!    Display P3, converted where another space is asked for -- at the
//!    frame's size, after the resize. A picture of another profile is
//!    converted first, into BT.2020's primaries with sRGB's transfer, in
//!    which the resize averages light, and resized after;
//! 5. the pixels are written into a memory file that is then sealed
//!    against every change ([`memory`]), and the record, written as a fresh
//!    EXIF block by the reader's own writer, and the frame's header are
//!    sent, the memory beside the header.
//!
//! What the program sees is a frame it checks, a refusal, or a helper that
//! ended -- never a decoder's crash in its own process.

#![forbid(unsafe_code)]

pub mod colour;
pub mod decode;
pub mod memory;
pub mod resize;

use std::fs::File;
use std::io::{self, Read};
use std::os::fd::AsFd as _;
use std::os::unix::net::UnixDatagram;

use atomos_confinement::layers::{self, Confinement, Limits};
use atomos_confinement::system_calls::AllowList;
use atomos_image_viewer_model::metadata::{self, Record};
use atomos_image_viewer_model::picture::MOST_PIXELS;
use atomos_image_viewer_model::saving::Location;
use atomos_picture::protocol::{
    self, Format, Header, MAXIMUM_IMAGE_BYTES, Message, REQUEST_LENGTH, Refusal, Request, Size,
};

/// The bytes of the largest frame: the most pixels a picture may have, at
/// sixteen bits a sample with alpha.
pub const LARGEST_FRAME: u64 = MOST_PIXELS * 8;

/// The descriptors the helper may hold: the default of every program of
/// the person's (`RLIMIT_NOFILE`'s soft limit as systemd sets it). Not a
/// wall: what keeps the helper from opening anything is its list of
/// system calls, which holds no `open`, `socket` or `accept`, so its
/// descriptors are the three it is handed and its frames' memory files.
/// The number is the bound the kernel holds a descriptor's send to: it
/// refuses the frame's memory with `ETOOMANYREFS` while the person's
/// programs together hold more descriptors in flight than the sender's
/// limit, and a busy desktop holds more than eight (decision 0247 §9).
pub const DESCRIPTORS: u64 = 1024;

/// The helper's limits: an address space for two of the largest frame --
/// a whole picture and its colours converted beside it -- and a gibibyte
/// for the picture's file and the decoders' working memory; a
/// memory file the size of the largest frame -- the frame's memory is the
/// one file it writes, and the kernel counts a memory file's size against
/// this limit as any file's; [`DESCRIPTORS`]; and thirty seconds of
/// processor time, which a picture at the limit of pixels decodes and
/// converts within on the development host.
pub const LIMITS: Limits = Limits {
    address_space: 2 * LARGEST_FRAME + (1 << 30),
    file_size: LARGEST_FRAME,
    descriptors: DESCRIPTORS,
    processor_seconds: 30,
};

/// The helper's list of system calls, compiled in: the trace of its
/// reference work (`tests/confined.rs` makes it again with
/// `ATOMOS_BLESS=1`).
pub const SYSTEM_CALLS: &str = include_str!("../data/system-calls");

/// The helper's list: [`SYSTEM_CALLS`] read. A list that did not read
/// would be no list at all -- every call ends the helper -- and the tests
/// read it, so that none ships.
#[must_use]
pub fn system_calls() -> AllowList {
    AllowList::read(SYSTEM_CALLS).unwrap_or_else(|_| AllowList::of([]))
}

/// What the helper is handed: the picture's file, descriptor 0, and the
/// channel, descriptor 1.
#[derive(Debug)]
pub struct Given {
    /// The picture's file, read-only.
    pub image: File,
    /// The channel to the program.
    pub channel: UnixDatagram,
}

/// The helper's descriptors taken, while a descriptor may still be copied.
///
/// # Errors
///
/// What the kernel answered where one could not be copied.
#[expect(
    clippy::disallowed_methods,
    reason = "standard output is the helper's channel to the app that started it, no person's (CONTRIBUTING.md §6b)"
)]
pub fn given() -> Result<Given, io::Error> {
    let image = io::stdin().as_fd().try_clone_to_owned()?;
    let channel = io::stdout().as_fd().try_clone_to_owned()?;
    Ok(Given {
        image: File::from(image),
        channel: UnixDatagram::from(channel),
    })
}

/// The helper confined by its limits and its list, for good: first thing
/// after [`given`], while it has one thread. A layer that cannot be laid
/// ends it (`layers::confine`).
pub fn confine() {
    layers::confine(&Confinement {
        limits: LIMITS,
        system_calls: &system_calls(),
    });
}

/// The helper's work on what it was handed: [`serve`]d, and why it ended
/// said to the journal ([`layers::say_why_the_work_ended`]), or nothing
/// where its descriptors could not be taken -- there is nothing to answer
/// on. `given` is borrowed and never dropped: the descriptors it holds are
/// the helper's to the end, which its filter makes.
pub fn work(given: &mut Result<Given, io::Error>) {
    if let Ok(Given { image, channel }) = given {
        layers::say_why_the_work_ended(&serve(image, channel));
    }
}

/// Why the helper's work ended: its channel failed.
#[derive(Debug, thiserror::Error)]
pub enum Ended {
    /// A request could not be received: the channel is no socket, or the
    /// kernel refused the receive.
    #[error("the decode helper's request could not be received")]
    Received(#[source] io::Error),
    /// An answer could not be sent: the program's end is gone, or the
    /// kernel refused the message -- a frame's memory with `ETOOMANYREFS`
    /// among it ([`DESCRIPTORS`]).
    #[error("the decode helper's answer could not be sent")]
    Sent(#[source] io::Error),
}

/// The helper's work: the picture read from `image`, then each request
/// read from `channel` and answered, for as long as requests come, and
/// why it ended: a channel that fails ends the work.
pub fn serve(image: &mut impl Read, channel: &UnixDatagram) -> Ended {
    let picture = read_picture(image);
    let mut request = [0; REQUEST_LENGTH + 1];
    loop {
        let length = match channel.recv(&mut request) {
            Ok(length) => length,
            Err(error) => return Ended::Received(error),
        };
        let answered = Request::read(&request[..length])
            .map_err(|_| Refusal::Request)
            .and_then(|request| {
                let bytes = picture.as_deref().map_err(|refusal| *refusal)?;
                answer(bytes, request)
            });
        let sent = match answered {
            Ok(answer) => memory::sent(channel, &answer),
            Err(refusal) => channel.send(&Message::Refused(refusal).bytes()).map(|_| ()),
        };
        if let Err(error) = sent {
            return Ended::Sent(error);
        }
    }
}

/// The picture's bytes, all of them up to [`MAXIMUM_IMAGE_BYTES`].
fn read_picture(image: &mut impl Read) -> Result<Vec<u8>, Refusal> {
    let mut bytes = Vec::new();
    image
        .take(MAXIMUM_IMAGE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Refusal::Unreadable)?;
    if u64::try_from(bytes.len()).map_or(true, |length| length > MAXIMUM_IMAGE_BYTES) {
        return Err(Refusal::TooLarge);
    }
    Ok(bytes)
}

/// A frame made: the picture's record, the frame's header and its pixels.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    /// The picture's metadata, as the one reader read it.
    pub record: Record,
    /// The frame's header.
    pub header: Header,
    /// The frame's pixels, `header.length()` bytes.
    pub pixels: Vec<u8>,
}

impl Answer {
    /// The record as the metadata message carries it: a fresh EXIF block
    /// of every entry kept, the orientation the file asks for, written by
    /// the reader's own writer; empty for a record with neither.
    ///
    /// # Errors
    ///
    /// The writer's, which a record the reader read never meets.
    pub fn metadata(&self) -> Result<Vec<u8>, metadata::Error> {
        if self.record.entries.is_empty() && self.record.orientation.is_none() {
            return Ok(Vec::new());
        }
        let orientation = self.record.orientation.unwrap_or(1);
        self.record.exif(Location::Kept, orientation)
    }
}

/// The frame of the picture `bytes` that `request` asks for.
///
/// # Errors
///
/// [`Refusal::Unsupported`] for a file that is no JPEG and no PNG; the
/// decoder's, the resize's and the colour management's refusals.
pub fn answer(bytes: &[u8], request: Request) -> Result<Answer, Refusal> {
    let format = Format::of_signature(bytes).ok_or(Refusal::Unsupported)?;
    let within = match request.size() {
        Size::Fitted { width, height } => Some((width, height)),
        Size::Whole => None,
    };
    // The metadata is read on a thread beside the decode, which takes a
    // scale that holds the frame either way round and so need not wait for
    // the orientation. A file whose metadata does not read is a picture
    // without metadata: the pixels decide whether it is one. A panic of
    // the reader's is the scope's, as it would be inline.
    let mut record = Record::default();
    let decoded = std::thread::scope(|scope| {
        scope.spawn(|| record = metadata::read(bytes).unwrap_or_default());
        decode::decode(format, bytes, within)
    })?;
    let turned = |(width, height): (u32, u32)| {
        if record.file_orientation().transposes() {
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
        let raster = resize::resized(decoded.raster, width, height)?;
        colour::managed(raster, description, request.colour())?
    } else {
        let (raster, space) = colour::managed(decoded.raster, description, request.colour())?;
        (resize::resized(raster, width, height)?, space)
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
            more_images: record.more_images,
        },
        record,
        pixels: raster.pixels,
    })
}
