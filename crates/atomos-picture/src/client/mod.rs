// SPDX-License-Identifier: GPL-3.0-or-later

//! The parent's side of the decode helper (decision 0247), on the parent's
//! side of the desktop's helpers (decision 0350): the helper started, asked
//! for frames, waited for with a deadline and ended.
//!
//! The helper is started one way ([`Loader::start_copied`]): on the
//! picture's bytes, which the program has read, copied into a memory file
//! sealed against every change -- never on the person's file, which a
//! helper a picture took over could otherwise hold open or lock for as
//! long as it runs (decision 0247, "The person's file in the helper",
//! closed 2026-12-31). It is started with the one map of descriptors
//! (`atomos_confinement::parent`): **0** the sealed copy, **1** its end of
//! the one framed channel, **2** the program's standard error, where a
//! helper that could not confine itself says why. The environment is
//! nothing of the program's but where a build measured for coverage
//! counts.
//!
//! [`Loader::frame`] asks for a frame and reads the answer, holding it to
//! the protocol and to the request before a pixel is read:
//!
//! - each message is held to the channel's bound and read by
//!   `protocol::read`, total and bounded ([`protocol::Answers`]); one that
//!   brings a descriptor breaks the channel -- the helper hands over none
//!   (`protocol`'s documentation says why);
//! - the metadata is the orientation the one metadata engine read in the
//!   helper (decisions 0233 and 0315), read from its block by
//!   `protocol::orientation`, which takes one of the eight orientations
//!   and nothing else: a helper the picture took over can say no more in
//!   it than a file could;
//! - the frame is of the region asked for, or of the whole picture where
//!   none was, at a reduction the protocol names, and holds the size
//!   `protocol::fitted` gives for the region and the box -- the box turned
//!   where the orientation turns the picture --, or is the region at its
//!   own scale where the whole was asked for;
//! - finished pixels are grey or RGB, an alpha after them straight or
//!   none, of eight bits or sixteen, in the space asked for -- or, where
//!   the picture's own was, in sRGB, Display P3 or BT.2020's primaries
//!   with sRGB's transfer; planes say their primaries and transfer;
//! - its bytes are at most the most the program takes, which it names
//!   with each request: the helper resizes nothing and answers at a
//!   codec's reduction, the picture's own scale where the codec has none
//!   (a PNG's always), so a frame's size is bounded by the program that
//!   reads it, once, here, before its memory is sealed or read;
//! - its pixels are in the memory file the program made for the request
//!   and handed over beside it, empty: once the frame's header has come,
//!   the program seals it against writing, growing, shrinking and further
//!   seals (`memfd_create(2)`'s seals) -- which the kernel refuses while a
//!   mapping that could write it is left -- and holds its length to the
//!   frame's bytes: no process, the helper included, can change them any
//!   more, so the checks hold for as long as the frame lives.
//!
//! What the helper says it dropped of the picture's file to make a frame
//! ([`protocol::Dropped`]) -- a profile past its bound, shown in sRGB --
//! the program says to the journal, once for the picture however many
//! frames of it are asked for: the owner's "detect and warn"
//! ([`PICTURE_PART_DROPPED`]).
//!
//! A frame that fails any of these but the bound on its bytes is refused,
//! and the helper ended; one past the bound is refused and the helper
//! kept. The helper is kept for further frames of the same picture -- the
//! screen-sized one first, the whole one when the person zooms in -- for
//! the [`Loader`]'s life, as before decision 0350 (an idle time does not
//! end it: decision 0247 as amended 2026-12-30), started again, on the same
//! copy, by the next request after its end, and ended when the [`Loader`]
//! is dropped.

use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, Seek as _, SeekFrom};
use std::os::fd::{AsFd as _, BorrowedFd};
use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_confinement::parent::{self, Deadline, Kept, Start, Started};
use atomos_journal::message::picture::PICTURE_PART_DROPPED;
use atomos_journal::{Journal, Priority};
use atomos_metadata::Orientation;
use atomos_raster::{
    Alpha, Channels, CodePoints, ColourPrimaries, Layout, MatrixCoefficients, Raster, Region,
    Sample, Subsampling, TransferCharacteristics,
};
use atomos_syscall::fs::{
    MemfdFlags, SEALS, Unsealed, fcntl_add_seals, memfd_create, memfd_sealed,
};
use atomos_syscall::process::ChildStatus;

use crate::protocol::{
    self, Answers, Colour, Header, LONGEST_MESSAGE, Message, Pixels, Refusal, Request, Size,
};

/// Where an image installs the helper.
pub const PROGRAM: &str = atomos_programs::PICTURE_LOADER.path;

/// The words the helper is started with after its name: none. What it is
/// handed are its descriptors -- the picture, its channel and the program's
/// standard error --, and its command line takes no word of its own.
pub const ARGUMENTS: &[&OsStr] = &[];

/// The helper, as what the program says of it names it.
pub const NAME: &str = "the decode helper";

/// The name a frame's memory file is given, which `/proc` shows.
const MEMORY_NAME: &str = "atomos-picture-frame";

/// A frame that could not be had.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The picture's bytes could not be copied into a sealed memory file.
    #[error("the picture could not be copied for the decode helper")]
    Copy(#[source] Unsealed),
    /// The picture could not be read again from its start for a helper
    /// started anew on it.
    #[error("the picture could not be handed again to another decode helper")]
    Again(#[source] io::Error),
    /// The helper failed: it could not be started, its channel failed, it
    /// had not answered by the deadline, it ended, or its answer broke the
    /// channel or the protocol. It was ended.
    #[error(transparent)]
    Helper(#[from] parent::Failure<Breach>),
    /// The frame's memory could not be made or its length read.
    #[error("the frame's memory could not be made or checked")]
    Memory(#[source] io::Error),
    /// The helper made no frame.
    #[error("the decode helper made no frame: {refusal}")]
    Refused {
        /// Why.
        refusal: Refusal,
    },
    /// The frame holds more bytes than the program takes: not sealed and
    /// not read. The helper is kept.
    #[error("the decode helper's frame of {length} bytes is larger than the {most} taken")]
    Larger {
        /// The frame's bytes, as its header says them.
        length: u64,
        /// The most the program takes.
        most: u64,
    },
}

/// How an answer breaks the protocol or the request.
#[derive(Debug, thiserror::Error)]
pub enum Breach {
    /// A message does not read.
    #[error("its message does not read")]
    Message(#[from] protocol::Malformed),
    /// The metadata names no orientation (`protocol::orientation`).
    #[error("its metadata names no orientation")]
    Metadata,
    /// A frame came without the metadata before it.
    #[error("it brought a frame before its metadata")]
    Unannounced,
    /// Metadata came twice.
    #[error("it brought its metadata twice")]
    Repeated,
    /// A frame that does not hold the size asked for, or the whole
    /// region at a reduction.
    #[error(
        "it brought a frame of {width} by {height} pixels, which does not hold the \
         {expected_width} by {expected_height} asked for"
    )]
    Size {
        /// Its width.
        width: u32,
        /// Its height.
        height: u32,
        /// The width it must hold.
        expected_width: u32,
        /// The height it must hold.
        expected_height: u32,
    },
    /// A frame of more bytes than its request lets the decode hold
    /// (attack-r30-1): a helper keeping to the request counts the frame
    /// within that bound, so only a helper taken over answers one past it.
    #[error(
        "it brought a frame of {length} bytes, past the {most} its request lets the decode hold"
    )]
    Bound {
        /// The frame's bytes, as its header says them.
        length: u64,
        /// The most its request lets the decode hold.
        most: u64,
    },
    /// A frame of another region than asked for.
    #[error(
        "it brought a frame of the region {} by {} at {}, {}, not of {} by {} at {}, {}",
        region.width,
        region.height,
        region.x,
        region.y,
        expected.width,
        expected.height,
        expected.x,
        expected.y
    )]
    Region {
        /// Its region.
        region: Region,
        /// The region asked for.
        expected: Region,
    },
    /// Finished pixels of another layout, sample or alpha than finished
    /// pixels have.
    #[error("it brought finished pixels of another layout")]
    Layout,
    /// A frame in another colour than asked for, or planes whose primaries
    /// or transfer are unspecified.
    #[error("it brought a frame in another colour than asked for")]
    Colour,
    /// A frame's memory the kernel would not seal: the helper left a
    /// mapping that could write it, or sealed it against further seals.
    #[error("it left the frame's memory where it cannot be sealed")]
    Unsealable,
    /// A frame's memory of another length than its header says.
    #[error("it brought a frame of {length} bytes, whose header says {expected}")]
    Length {
        /// Its length.
        length: u64,
        /// The header's.
        expected: u64,
    },
}

/// A frame of a picture, checked: its header, the orientation it is shown
/// in, and its pixels in sealed memory.
#[derive(Debug)]
pub struct Frame {
    header: Header,
    orientation: Orientation,
    memory: File,
}

impl Frame {
    /// The frame's header.
    #[must_use]
    pub fn header(&self) -> &Header {
        &self.header
    }

    /// The orientation the picture is shown in, as the one metadata engine
    /// read it in the helper (`atomos_metadata::Record::orientation`):
    /// upright where the file names none or its metadata does not read.
    /// The frame's pixels are as stored; the program turns them by it.
    #[must_use]
    pub fn orientation(&self) -> Orientation {
        self.orientation
    }

    /// The memory holding the pixels, sealed: `header().length()` bytes,
    /// its planes' packed rows one after another. The program sealed it against
    /// writing, so no process can change a byte of it any more and no
    /// mapping that could is left: the program may map it read-only --
    /// GLib's `GMappedFile` -- and hand it to GDK as it is, or read it
    /// ([`Frame::pixels`]).
    #[must_use]
    pub fn memory(&self) -> &File {
        &self.memory
    }

    /// The pixels, read from the memory: its planes one after another.
    ///
    /// # Errors
    ///
    /// What reading the memory answered.
    pub fn pixels(&self) -> Result<Vec<u8>, io::Error> {
        let length = usize::try_from(self.header.length()).map_err(io::Error::other)?;
        let mut pixels = vec![0; length];
        self.memory.read_exact_at(&mut pixels, 0)?;
        Ok(pixels)
    }

    /// The frame as a raster of its own pixels, read from the memory.
    ///
    /// # Errors
    ///
    /// What reading the memory answered.
    pub fn raster(&self) -> Result<Raster<'static>, io::Error> {
        // The header was held to a raster's form and the memory to its
        // length, so its planes hold it.
        Raster::packed(self.header.form(), self.pixels()?).map_err(io::Error::other)
    }
}

/// A decode helper kept for one picture: its program, the picture it reads
/// -- a sealed copy of its bytes --, and the helper while one is kept.
#[derive(Debug)]
pub struct Loader {
    /// The helper's program.
    program: PathBuf,
    /// The picture, the helper's input.
    input: File,
    /// The helper, while one is kept.
    kept: Kept<()>,
    /// A message as it is received.
    buffer: Vec<u8>,
    /// Whether what the helper dropped of the picture was said.
    said_dropped: bool,
}

impl Loader {
    /// The helper at `program` -- an absolute path, [`PROGRAM`] in an image
    /// -- started on `picture`, bytes the program has read, handed over as
    /// a copy in a memory file sealed against every change: the helper
    /// never holds the person's file, nor a descriptor it could write
    /// through, and decodes exactly the bytes the program read (decision
    /// 0247, "The person's file in the helper"). Bytes past
    /// `protocol::MAXIMUM_IMAGE_BYTES` the helper refuses as it reads them.
    ///
    /// # Errors
    ///
    /// [`Error::Copy`] before anything is started; [`Error::Helper`] where
    /// the helper could not be started.
    pub fn start_copied(program: &Path, picture: &[u8]) -> Result<Self, Error> {
        let copy = memfd_sealed("picture", picture).map_err(Error::Copy)?;
        Self::started(program, copy)
    }

    /// The helper at `program` started on `input`, the sealed copy.
    fn started(program: &Path, input: File) -> Result<Self, Error> {
        let mut loader = Self {
            program: program.to_path_buf(),
            input,
            // Kept for the loader's life: no idle time ends it.
            kept: Kept::new(Duration::MAX),
            buffer: Vec::with_capacity(LONGEST_MESSAGE),
            said_dropped: false,
        };
        kept(
            &mut loader.kept,
            &loader.program,
            &loader.input,
            Instant::now(),
        )?;
        Ok(loader)
    }

    /// The frame `request` asks for, of at most `most` bytes, within
    /// `within`, or for as long as it takes where `within` reaches past the
    /// clock's end. Blocking: the program asks from a thread of its own. A
    /// refusal, a frame past `most`, and a request the program could not
    /// make or send, leave the helper for another request; any other
    /// failure ends it, and the next request starts another.
    ///
    /// # Errors
    ///
    /// [`Error::Memory`] for a request whose memory could not be made, or
    /// whose length could not be read; [`Error::Again`] where a helper
    /// started anew could not be handed the picture; [`Error::Helper`] --
    /// a request the kernel would not send leaves the helper as it is;
    /// [`Error::Refused`] with the helper's reason; [`Error::Larger`] for a
    /// frame whose header says more than `most` bytes.
    pub fn frame(&mut self, request: Request, within: Duration, most: u64) -> Result<Frame, Error> {
        let deadline = Deadline::after(within);
        let memory = frame_memory()?;
        let helper = kept(&mut self.kept, &self.program, &self.input, Instant::now())?;
        helper.send(&request.bytes(), &[memory.as_fd()], &deadline, None)?;
        let answered = {
            let buffer = &mut self.buffer;
            let mut next = || {
                helper
                    .receive::<Answers, Breach>(buffer, &deadline, None)
                    .map(|received| received.message)
            };
            answered(request, most, memory, &mut next)
        };
        match answered {
            Ok(frame) => {
                self.say_dropped(frame.header(), &mut atomos_journal::Process);
                Ok(frame)
            }
            Err(Stop::Failed(failure)) => Err(Error::Helper(failure)),
            Err(Stop::Breach(breach)) => Err(Error::Helper(helper.breached(breach))),
            Err(Stop::Refused(refusal)) => Err(Error::Refused { refusal }),
            Err(Stop::Memory(error)) => Err(Error::Memory(error)),
            Err(Stop::Larger(length)) => Err(Error::Larger { length, most }),
        }
    }

    /// What the helper dropped to make the frame of `header`, said to
    /// `journal` as a warning with the picture's format and why, the first
    /// time it says one for the picture: once a picture, not a frame.
    fn say_dropped(&mut self, header: &Header, journal: &mut dyn Journal) {
        if let Some(dropped) = header.dropped
            && !self.said_dropped
        {
            self.said_dropped = true;
            journal.say(
                Priority::Warning,
                &PICTURE_PART_DROPPED,
                format_args!(
                    "a {} picture was shown without a part of its file: {dropped}",
                    header.format.word()
                ),
            );
        }
    }

    /// The helper's pidfd, which names it for as long as it is kept: to
    /// watch it end, or to tell it among the processes this one started;
    /// none where no helper is kept. It is never waited on: the loader
    /// waits for its helper itself.
    #[must_use]
    pub fn pidfd(&self) -> Option<BorrowedFd<'_>> {
        self.kept.held().map(Started::pidfd)
    }

    /// The helper ended and waited for: how it ended, none where none was
    /// kept.
    ///
    /// # Errors
    ///
    /// [`Error::Helper`] where it could not be ended or waited for.
    pub fn end(mut self) -> Result<Option<ChildStatus>, Error> {
        self.kept
            .take()
            .map(|mut helper| {
                helper.end().map_err(|source| {
                    Error::Helper(parent::Failure::Ending {
                        helper: NAME,
                        source,
                    })
                })
            })
            .transpose()
    }
}

/// The helper `kept` holds for the picture `input`, asked `now`: one
/// started on it by `program` where none is kept, the picture read from its
/// start again -- a helper reads its input from where the descriptor
/// stands, and one before it read it through.
fn kept<'k>(
    kept: &'k mut Kept<()>,
    program: &Path,
    input: &File,
    now: Instant,
) -> Result<&'k mut Started, Error> {
    kept.helper((), now, || {
        let mut input = input;
        input.seek(SeekFrom::Start(0)).map_err(Error::Again)?;
        Ok(Started::start(&Start {
            name: NAME,
            program,
            arguments: ARGUMENTS,
            input: Some(input.as_fd()),
            further: &[],
        })?)
    })
}

/// A frame's memory, as the program makes one for each request: empty,
/// open to sealing, closed across an exec.
fn frame_memory() -> Result<File, Error> {
    memfd_create(MEMORY_NAME, MemfdFlags::ALLOW_SEALING)
        .map(File::from)
        .map_err(io::Error::from)
        .map_err(Error::Memory)
}

/// Why an answer stopped short of a frame.
#[derive(Debug)]
enum Stop {
    /// The helper failed, and was ended.
    Failed(parent::Failure<Breach>),
    /// The answer breaks the protocol or the request: the helper is to be
    /// ended.
    Breach(Breach),
    /// The helper made no frame, and is kept.
    Refused(Refusal),
    /// The frame's memory's length could not be read.
    Memory(io::Error),
    /// The frame holds more bytes than the program takes, as many as this
    /// says: the helper is kept.
    Larger(u64),
}

/// The frame `request` asks for, of at most `most` bytes, its pixels in
/// `memory`, from the helper's messages as `next` receives them, each read
/// and checked; a frame past `most` before its memory is sealed or read.
fn answered(
    request: Request,
    most: u64,
    memory: File,
    next: &mut dyn FnMut() -> Result<Message, parent::Failure<Breach>>,
) -> Result<Frame, Stop> {
    let mut shown = None;
    loop {
        match next().map_err(Stop::Failed)? {
            Message::Refused(refusal) => return Err(Stop::Refused(refusal)),
            Message::Metadata(block) => {
                if shown.is_some() {
                    return Err(Stop::Breach(Breach::Repeated));
                }
                shown = Some(protocol::orientation(&block).ok_or(Stop::Breach(Breach::Metadata))?);
            }
            Message::Frame(header) => {
                let orientation = shown.ok_or(Stop::Breach(Breach::Unannounced))?;
                checked(&header, orientation, request).map_err(Stop::Breach)?;
                let length = header.length();
                if length > most {
                    return Err(Stop::Larger(length));
                }
                let memory = sealed(memory, &header)?;
                return Ok(Frame {
                    header,
                    orientation,
                    memory,
                });
            }
        }
    }
}

/// The spaces finished pixels of the picture's own colour are in: sRGB,
/// Display P3, or BT.2020's primaries with sRGB's transfer (decision 0247
/// §7).
const NATIVE: [CodePoints; 3] = [
    CodePoints::SRGB,
    CodePoints::DISPLAY_P3,
    CodePoints::BT2020_SRGB_TRANSFER,
];

/// `header` held to `request`: the frame of the region asked for -- the
/// whole picture where none was --; one that holds the box's fit of the
/// region, the box turned where `orientation` turns the picture, or the
/// region at its own scale where the whole was asked for; its bytes
/// within what the request lets the decode hold; and its pixels the ones
/// asked for. A whole picture's sides are the helper's word alone: the
/// bound keeps a helper taken over from handing the program more than it
/// asked to hold.
fn checked(header: &Header, orientation: Orientation, request: Request) -> Result<(), Breach> {
    let expected = request
        .region()
        .unwrap_or_else(|| Region::whole(header.stored_width, header.stored_height));
    if header.region != expected {
        return Err(Breach::Region {
            region: header.region,
            expected,
        });
    }
    let region = header.region;
    let (expected_width, expected_height) = match request.size() {
        Size::Fitted { width, height } => {
            let (width, height) = if orientation.transposes() {
                (height, width)
            } else {
                (width, height)
            };
            protocol::fitted(region.width, region.height, width, height)
        }
        Size::Whole => (region.width, region.height),
    };
    // The reduction holds the fit by the region's own sides divided by
    // it; the frame, the reduced pixels the region touches (the reader
    // holds it to them), holds it then too.
    let reduction = u64::from(header.reduction);
    let holds = match request.size() {
        Size::Fitted { .. } => {
            u64::from(region.width) >= u64::from(expected_width) * reduction
                && u64::from(region.height) >= u64::from(expected_height) * reduction
        }
        Size::Whole => header.reduction == 1,
    };
    if !holds {
        return Err(Breach::Size {
            width: header.width,
            height: header.height,
            expected_width,
            expected_height,
        });
    }
    if let Some(most) = request.most_bytes()
        && header.length() > most
    {
        return Err(Breach::Bound {
            length: header.length(),
            most,
        });
    }
    match request.pixels() {
        Pixels::Finished(colour) => {
            let finished = matches!(
                header.layout,
                Layout::Interleaved(
                    Channels::Grey | Channels::GreyAlpha | Channels::Rgb | Channels::Rgba
                )
            ) && (header.sample == Sample::U8 || header.sample == Sample::U16_WHOLE)
                && header.alpha != Alpha::Premultiplied;
            if !finished {
                return Err(Breach::Layout);
            }
            let coloured = match colour {
                Colour::Native => NATIVE.contains(&header.colour),
                Colour::Into(points) => header.colour == points,
            };
            if coloured {
                Ok(())
            } else {
                Err(Breach::Colour)
            }
        }
        Pixels::Planes => {
            // Planes a program can convert: of whole numbers, and the
            // identity's whole, as no subsampling is a conversion of it.
            let convertible = match header.layout {
                Layout::Planar(planar) => {
                    !header.sample.float()
                        && (header.colour.matrix != MatrixCoefficients::Identity
                            || planar.subsampling == Subsampling::Chroma444)
                }
                Layout::Interleaved(_) => true,
            };
            if !convertible {
                return Err(Breach::Layout);
            }
            let stated = header.colour.primaries != ColourPrimaries::Unspecified
                && header.colour.transfer != TransferCharacteristics::Unspecified;
            if stated { Ok(()) } else { Err(Breach::Colour) }
        }
    }
}

/// `memory`, holding the frame of `header`: sealed by the program against
/// every change -- the seals of every memory file atomos hands to be read
/// ([`SEALS`]), added here by the receiving side, since the helper filled
/// it -- and exactly the frame's bytes long.
#[expect(
    clippy::disallowed_methods,
    reason = "the receiving side seals what the helper filled, then reads its length (decision 0247)"
)]
fn sealed(memory: File, header: &Header) -> Result<File, Stop> {
    // The program made the memory open to sealing and gave it no seal:
    // only the helper can have made the kernel refuse these.
    fcntl_add_seals(&memory, SEALS).map_err(|_| Stop::Breach(Breach::Unsealable))?;
    let status = atomos_syscall::fs::fstat(&memory)
        .map_err(io::Error::from)
        .map_err(Stop::Memory)?;
    let length = u64::try_from(status.st_size).unwrap_or(u64::MAX);
    if length != header.length() {
        return Err(Stop::Breach(Breach::Length {
            length,
            expected: header.length(),
        }));
    }
    Ok(memory)
}

#[cfg(test)]
mod tests;
