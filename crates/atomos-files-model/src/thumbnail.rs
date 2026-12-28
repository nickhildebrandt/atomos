// SPDX-License-Identifier: GPL-3.0-or-later

//! Files's thumbnails: which files get one and how large it is made, the
//! protocol Files speaks with the thumbnailer, and the parent's side of it
//! -- the helper started, asked, waited for with a deadline and ended
//! (decision 0139).
//!
//! GNOME Files 49 decodes an image for its thumbnail through glycin, whose
//! loaders run in a sandbox of their own (`nautilus-thumbnails.c`). atomos
//! decodes it in a helper of its own, `atomos-files-thumbnailer`: a program
//! of the image, started through `atomos-confinement`'s launcher with the
//! image and a channel as its only descriptors, which confines itself --
//! its limits, no new privileges, a Landlock domain without paths, a
//! seccomp list made from its trace -- before it reads a byte of the image.
//! Whatever the image does to the decoder, it does it in a process that
//! can open nothing, reach nobody and use no more than its limits; Files
//! sees a refusal or a helper that ended, never a crash of its own.
//!
//! # Which files, and how large
//!
//! As upstream's `nautilus_file_should_show_thumbnail` has it: a file of a
//! content type the thumbnailer decodes ([`decodes`], [`CONTENT_TYPES`]: PNG and JPEG,
//! by the Rust decoders glycin uses, at first), at most the size of the
//! `thumbnail-limit` setting ([`LIMIT`], 50 megabytes, upstream's
//! default) -- and never more than the thumbnailer reads,
//! [`MAXIMUM_IMAGE_BYTES`] ([`thumbnailed`]). A thumbnail is shown in place
//! of an icon of at least [`MINIMUM_ICON_SIZE`] pixels ([`shown_at`]). Its
//! size is upstream's `get_thumbnail_scale`: the freedesktop thumbnail
//! specification's *large* (256 pixels), *x-large* (512) or *xx-large*
//! (1024) for the largest scale factor of the monitors, never the zoom
//! level, which shows the one thumbnail at each of its icon sizes
//! ([`size_for_scale`]); the specification's *normal*, 128, is no size
//! Files asks for.
//!
//! # The protocol
//!
//! The helper is handed three descriptors: **0** the image, opened
//! read-only by Files; **1** its end of a stream socket, the channel;
//! **2** Files's standard error, where a helper that could not confine
//! itself says why. On the channel:
//!
//! - **the request**, Files's: [`MAGIC`], then the size asked for -- the
//!   longest side in pixels, 1 to [`MAXIMUM_SIZE`] -- as a little-endian
//!   `u32` ([`Request`], [`REQUEST_LENGTH`] bytes);
//! - **the answer**, the helper's: [`MAGIC`], a status byte, and for a
//!   thumbnail made (status 0) its width, height and stride as
//!   little-endian `u32`s and its rows of pixels, `stride` bytes each; for
//!   a refusal, its code and nothing more ([`Answer`], [`Refusal`]). The
//!   pixels are RGBA, eight bits each, their alpha **straight, not
//!   premultiplied** -- what the decoders give, and GDK's
//!   `MemoryFormat::R8g8b8a8`, which a texture is made of as they are;
//! - the helper then waits on its channel; Files ends it.
//!
//! Neither side trusts a length the other wrote: a width, a height and a
//! stride are each bounded before they are multiplied, the answer is at
//! most [`MAXIMUM_ANSWER_LENGTH`] bytes, and its reader, [`read`], is total
//! -- every input is an answer or a [`Malformed`] that says why, never a
//! panic (fuzzed as `read_thumbnail`).

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::io::{self, Read as _, Write as _};
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use atomos_confinement::launch::{self, Helper, Program};
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::process::{ChildStatus, pidfd_send_signal};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::process::Signal;

/// The bytes both a request and an answer begin with.
pub const MAGIC: [u8; 4] = *b"ATMT";

/// The longest side of a thumbnail, in pixels: the freedesktop thumbnail
/// specification's largest size, *xx-large*.
pub const MAXIMUM_SIZE: u32 = 1024;

/// The bytes of an image the thumbnailer reads at most: an image longer is
/// refused, unread beyond them.
pub const MAXIMUM_IMAGE_BYTES: u64 = 64 << 20;

/// The pixels of an image the thumbnailer decodes at most, as the image
/// declares them: an image of more is refused before its pixels are
/// allocated. 2^27 is a camera's 134 megapixels -- 16384 by 8192 -- and at
/// most 512 MiB decoded.
pub const MAXIMUM_PIXELS: u64 = 1 << 27;

/// The bytes of a request.
pub const REQUEST_LENGTH: usize = 8;

/// The bytes of an answer's header: the magic and the status.
pub const HEADER_LENGTH: usize = 5;

/// The bytes of a thumbnail's header: the magic, the status, its width,
/// height and stride.
pub const MADE_HEADER_LENGTH: usize = 17;

/// The bytes of the longest answer: a thumbnail of the largest size, each
/// of its rows the longest stride.
pub const MAXIMUM_ANSWER_LENGTH: usize = MADE_HEADER_LENGTH + MAXIMUM_STRIDE * MAXIMUM_SIDE;

/// The longest stride, in bytes: a row of the largest size, four bytes a
/// pixel.
const MAXIMUM_STRIDE: usize = 4 * MAXIMUM_SIDE;

/// [`MAXIMUM_SIZE`] as a count.
const MAXIMUM_SIDE: usize = 1024;

/// The bytes of a pixel.
const PIXEL_BYTES: u32 = 4;

/// The content types the thumbnailer decodes: PNG with `png` and JPEG with
/// `zune-jpeg`, compiled into the helper, so that it loads nothing once it
/// is confined (decision 0235).
pub const CONTENT_TYPES: [&str; 2] = ["image/png", "image/jpeg"];

/// The bytes of the largest file thumbnailed: upstream's `thumbnail-limit`
/// setting's default, 50 megabytes of 1,000,000 bytes each
/// (`nautilus-file.c`'s `MEGA_TO_BASE_RATE`).
pub const LIMIT: u64 = 50 * 1_000_000;

/// The smallest icon a thumbnail is shown in place of, in pixels
/// (`NAUTILUS_THUMBNAIL_MINIMUM_ICON_SIZE`).
pub const MINIMUM_ICON_SIZE: u32 = 32;

/// Whether a file of `content_type`, `bytes` long, is thumbnailed under a
/// `limit` of bytes: a type the thumbnailer decodes, and no longer than the
/// limit or than the thumbnailer reads.
#[must_use]
pub fn thumbnailed(content_type: &str, bytes: u64, limit: u64) -> bool {
    decodes(content_type) && bytes <= limit.min(MAXIMUM_IMAGE_BYTES)
}

/// Whether the thumbnailer decodes a file of `content_type`: one of
/// [`CONTENT_TYPES`].
#[must_use]
pub fn decodes(content_type: &str) -> bool {
    CONTENT_TYPES.contains(&content_type)
}

/// Whether an icon of `icon_size` pixels is shown as the file's thumbnail.
#[must_use]
pub fn shown_at(icon_size: u32) -> bool {
    icon_size >= MINIMUM_ICON_SIZE
}

/// The size thumbnails are made at for monitors whose largest scale factor
/// is `scale`: 256 pixels at 1 (or none), 512 at 2, 1024 above.
#[must_use]
pub fn size_for_scale(scale: u32) -> u32 {
    match scale {
        0 | 1 => 256,
        2 => 512,
        _ => MAXIMUM_SIZE,
    }
}

/// A thumbnail: its rows of RGBA pixels, straight alpha, eight bits each.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Thumbnail {
    /// Its width in pixels, 1 to [`MAXIMUM_SIZE`].
    pub width: u32,
    /// Its height in pixels, 1 to [`MAXIMUM_SIZE`].
    pub height: u32,
    /// The bytes from one row to the next: at least four a pixel.
    pub stride: u32,
    /// Its rows, `stride` bytes each, `height` of them.
    pub pixels: Vec<u8>,
}

/// Why the thumbnailer made no thumbnail, as it says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Refusal {
    /// The request was not one: Files and the helper do not speak alike.
    Request,
    /// The image could not be read.
    Unreadable,
    /// The image is longer than [`MAXIMUM_IMAGE_BYTES`].
    TooLarge,
    /// The image is no PNG and no JPEG, by its first bytes.
    Unsupported,
    /// The image declares more than [`MAXIMUM_PIXELS`].
    TooManyPixels,
    /// The decoder refused the image.
    Corrupt,
}

impl Refusal {
    /// Every refusal, in the order of its code.
    pub const ALL: [Self; 6] = [
        Self::Request,
        Self::Unreadable,
        Self::TooLarge,
        Self::Unsupported,
        Self::TooManyPixels,
        Self::Corrupt,
    ];

    /// Its status byte in an answer: 1 and up, 0 being a thumbnail made.
    #[must_use]
    pub fn code(self) -> u8 {
        match self {
            Self::Request => 1,
            Self::Unreadable => 2,
            Self::TooLarge => 3,
            Self::Unsupported => 4,
            Self::TooManyPixels => 5,
            Self::Corrupt => 6,
        }
    }

    /// The refusal of a status byte, where it is one.
    #[must_use]
    pub fn of_code(code: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|refusal| refusal.code() == code)
    }
}

/// What the thumbnailer says it refused.
impl fmt::Display for Refusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Request => "the request was not one",
            Self::Unreadable => "the image could not be read",
            Self::TooLarge => "the image is longer than the thumbnailer reads",
            Self::Unsupported => "the image is no PNG and no JPEG",
            Self::TooManyPixels => "the image declares more pixels than the thumbnailer decodes",
            Self::Corrupt => "the decoder refused the image",
        })
    }
}

/// The thumbnailer's answer.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Answer {
    /// The thumbnail.
    Made(Thumbnail),
    /// No thumbnail, and why.
    Refused(Refusal),
}

impl Answer {
    /// The answer as the helper writes it on its channel.
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        let mut bytes = MAGIC.to_vec();
        match self {
            Self::Made(thumbnail) => {
                bytes.push(0);
                for word in [thumbnail.width, thumbnail.height, thumbnail.stride] {
                    bytes.extend_from_slice(&word.to_le_bytes());
                }
                bytes.extend_from_slice(&thumbnail.pixels);
            }
            Self::Refused(refusal) => bytes.push(refusal.code()),
        }
        bytes
    }
}

/// A request or an answer that does not read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Malformed {
    /// It does not begin with [`MAGIC`].
    #[error("it does not begin with the thumbnailer's magic")]
    Magic,
    /// Its status is no thumbnail and no refusal.
    #[error("its status {status} is no thumbnail and no refusal")]
    Status {
        /// The status byte.
        status: u8,
    },
    /// A size asked for outside 1 to [`MAXIMUM_SIZE`].
    #[error("the size {size} is outside 1 to 1024 pixels")]
    Size {
        /// The size.
        size: u32,
    },
    /// A thumbnail's width or height outside 1 to [`MAXIMUM_SIZE`].
    #[error("a thumbnail of {width} by {height} pixels is outside 1 to 1024 a side")]
    Dimensions {
        /// Its width.
        width: u32,
        /// Its height.
        height: u32,
    },
    /// A thumbnail larger than the size asked for.
    #[error("a thumbnail of {width} by {height} pixels is larger than the {size} asked for")]
    Larger {
        /// Its width.
        width: u32,
        /// Its height.
        height: u32,
        /// The size asked for.
        size: u32,
    },
    /// A stride shorter than a row of the width or longer than the longest.
    #[error("a stride of {stride} bytes does not fit a row of {width} pixels")]
    Stride {
        /// The stride.
        stride: u32,
        /// The width.
        width: u32,
    },
    /// Fewer or more bytes than its header says.
    #[error("it is {length} bytes long, and its header says {expected}")]
    Length {
        /// What its header says, or the least a header needs where there
        /// is not one yet.
        expected: usize,
        /// Its length.
        length: usize,
    },
}

/// A request: the size asked for, 1 to [`MAXIMUM_SIZE`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Request {
    size: u32,
}

impl Request {
    /// The request for a thumbnail whose longest side is `size` pixels.
    ///
    /// # Errors
    ///
    /// [`Malformed::Size`] outside 1 to [`MAXIMUM_SIZE`].
    pub fn new(size: u32) -> Result<Self, Malformed> {
        if (1..=MAXIMUM_SIZE).contains(&size) {
            Ok(Self { size })
        } else {
            Err(Malformed::Size { size })
        }
    }

    /// The size asked for.
    #[must_use]
    pub fn size(self) -> u32 {
        self.size
    }

    /// The request as Files writes it.
    #[must_use]
    pub fn bytes(self) -> [u8; REQUEST_LENGTH] {
        let mut bytes = [0; REQUEST_LENGTH];
        bytes[..4].copy_from_slice(&MAGIC);
        bytes[4..].copy_from_slice(&self.size.to_le_bytes());
        bytes
    }

    /// A request as the helper reads it.
    ///
    /// # Errors
    ///
    /// [`Malformed::Length`] for other than [`REQUEST_LENGTH`] bytes,
    /// [`Malformed::Magic`], [`Malformed::Size`].
    pub fn read(input: &[u8]) -> Result<Self, Malformed> {
        let bytes: [u8; REQUEST_LENGTH] = input.try_into().map_err(|_| Malformed::Length {
            expected: REQUEST_LENGTH,
            length: input.len(),
        })?;
        let (magic, size) = bytes.split_at(4);
        if magic != MAGIC {
            return Err(Malformed::Magic);
        }
        Self::new(u32::from_le_bytes(word(size)))
    }
}

/// Four bytes as a `u32`'s, from a slice the caller cut four long.
fn word(bytes: &[u8]) -> [u8; 4] {
    let mut word = [0; 4];
    word.copy_from_slice(bytes);
    word
}

/// The length of the answer `prefix` begins: `None` where it is too short
/// to say. A prefix may be the whole answer or more.
///
/// # Errors
///
/// [`Malformed::Magic`], [`Malformed::Status`], [`Malformed::Dimensions`]
/// and [`Malformed::Stride`], as soon as the bytes that say them are there.
pub fn answer_length(prefix: &[u8]) -> Result<Option<usize>, Malformed> {
    let magic = prefix.len().min(MAGIC.len());
    if prefix[..magic] != MAGIC[..magic] {
        return Err(Malformed::Magic);
    }
    let Some(&status) = prefix.get(MAGIC.len()) else {
        return Ok(None);
    };
    if status != 0 {
        return Refusal::of_code(status)
            .map(|_| Some(HEADER_LENGTH))
            .ok_or(Malformed::Status { status });
    }
    let Some(header) = prefix.get(HEADER_LENGTH..MADE_HEADER_LENGTH) else {
        return Ok(None);
    };
    let width = u32::from_le_bytes(word(&header[..4]));
    let height = u32::from_le_bytes(word(&header[4..8]));
    let stride = u32::from_le_bytes(word(&header[8..]));
    if !(1..=MAXIMUM_SIZE).contains(&width) || !(1..=MAXIMUM_SIZE).contains(&height) {
        return Err(Malformed::Dimensions { width, height });
    }
    // Both bounded now, and so is their product.
    let row = width * PIXEL_BYTES;
    if stride < row || stride > MAXIMUM_SIZE * PIXEL_BYTES {
        return Err(Malformed::Stride { stride, width });
    }
    let rows = usize::try_from(u64::from(stride) * u64::from(height)).unwrap_or(usize::MAX);
    Ok(Some(MADE_HEADER_LENGTH + rows))
}

/// An answer as Files reads it, whole.
///
/// # Errors
///
/// Any of [`answer_length`]'s, and [`Malformed::Length`] where the input is
/// shorter or longer than its header says.
pub fn read(input: &[u8]) -> Result<Answer, Malformed> {
    let expected = answer_length(input)?.unwrap_or(if input.len() < HEADER_LENGTH {
        HEADER_LENGTH
    } else {
        MADE_HEADER_LENGTH
    });
    if input.len() != expected {
        return Err(Malformed::Length {
            expected,
            length: input.len(),
        });
    }
    match Refusal::of_code(input[MAGIC.len()]) {
        Some(refusal) => Ok(Answer::Refused(refusal)),
        None => Ok(Answer::Made(Thumbnail {
            width: u32::from_le_bytes(word(&input[5..9])),
            height: u32::from_le_bytes(word(&input[9..13])),
            stride: u32::from_le_bytes(word(&input[13..17])),
            pixels: input[MADE_HEADER_LENGTH..].to_vec(),
        })),
    }
}

/// A thumbnail that could not be made.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The size asked for is outside 1 to [`MAXIMUM_SIZE`].
    #[error("a thumbnail of {size} pixels was asked for; its longest side is 1 to 1024")]
    Size {
        /// The size.
        size: u32,
    },
    /// The image could not be opened, is no regular file, or is longer than
    /// the thumbnailer reads.
    #[error("the image could not be handed to the thumbnailer")]
    File(#[source] launch::Input),
    /// The channel could not be made, written or read.
    #[error("the thumbnailer's channel failed")]
    Channel(#[source] io::Error),
    /// The thumbnailer could not be started.
    #[error("the thumbnailer could not be started")]
    Start(#[source] launch::Error),
    /// The thumbnailer had not answered by the deadline, and was ended.
    #[error("the thumbnailer had not answered within {within:?}, and was ended")]
    Deadline {
        /// The time it was given.
        within: Duration,
    },
    /// The thumbnailer ended before its answer was whole: a limit or its
    /// filter ended it, or it crashed.
    #[error("the thumbnailer ended before it answered: {}", launch::Ending(*.status))]
    Ended {
        /// How it ended.
        status: ChildStatus,
    },
    /// The thumbnailer could not be waited for or ended.
    #[error("the thumbnailer could not be waited for or ended")]
    Ending(#[source] launch::Error),
    /// The answer does not read.
    #[error("the thumbnailer's answer does not read")]
    Answer(#[source] Malformed),
    /// The thumbnailer made no thumbnail.
    #[error("the thumbnailer made no thumbnail: {refusal}")]
    Refused {
        /// Why.
        refusal: Refusal,
    },
    /// The thumbnail's asker had gone ([`Stop::stop`]): no thumbnailer was
    /// started for it.
    #[error("the thumbnail's asker had gone: no thumbnailer was started")]
    Stopped,
    /// The thumbnailer could not be noted to be ended with its asker: no
    /// descriptor was left to name it by.
    #[error("the thumbnailer could not be noted to be ended with its asker")]
    Noted(#[source] io::Error),
}

/// What ends the thumbnails being made for one asker -- a window -- as the
/// asker goes: once [`Stop::stop`] is called, each thumbnailer running for
/// it is ended at once, by `SIGKILL`, and none is started for it any more.
/// The call that started a thumbnailer still waits for it, as it does for
/// every helper ([`make`]): a stop ends work, it waits for none. Clones
/// are the same stop.
#[derive(Debug, Clone, Default)]
pub struct Stop(Arc<Mutex<Stopping>>);

/// What a [`Stop`] knows.
#[derive(Debug, Default)]
struct Stopping {
    /// Whether it was called.
    stopped: bool,
    /// The thumbnailers running for its asker, each by a pidfd of its own
    /// and the number its note was given.
    running: Vec<(u64, OwnedFd)>,
    /// The number the next note is given.
    next: u64,
}

impl Stop {
    /// Ends each thumbnailer running for the asker, and starts none any
    /// more.
    pub fn stop(&self) {
        let mut stopping = self.locked();
        stopping.stopped = true;
        for (_, helper) in &stopping.running {
            // One that has ended meanwhile is ended already; its call
            // waits for it.
            let _ = pidfd_send_signal(helper, Signal::KILL);
        }
    }

    /// The thumbnailer `start` starts, noted as running for the asker --
    /// one lock around both, so that a stop finds it noted or the start
    /// not begun -- unless the asker has gone.
    fn started(
        &self,
        start: impl FnOnce() -> Result<Helper, Error>,
    ) -> Result<(Helper, Running<'_>), Error> {
        let mut stopping = self.locked();
        if stopping.stopped {
            return Err(Error::Stopped);
        }
        let helper = start()?;
        let pidfd = helper.pidfd().try_clone_to_owned().map_err(Error::Noted)?;
        let number = stopping.next;
        stopping.next += 1;
        stopping.running.push((number, pidfd));
        Ok((helper, Running { stop: self, number }))
    }

    /// What it knows, whatever a thread that panicked holding it left.
    fn locked(&self) -> MutexGuard<'_, Stopping> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// A thumbnailer's note as running for its asker, taken away as its call
/// ends.
struct Running<'stop> {
    /// The stop it is noted for.
    stop: &'stop Stop,
    /// Its note's number.
    number: u64,
}

impl Drop for Running<'_> {
    fn drop(&mut self) {
        self.stop
            .locked()
            .running
            .retain(|(number, _)| *number != self.number);
    }
}

/// The bytes read from the channel at a time, at most.
const CHUNK: usize = 64 << 10;

/// The thumbnail of `image` whose longest side is at most `size` pixels,
/// made by the thumbnailer at `helper` -- an absolute path -- within
/// `within`, or for as long as it takes where `within` reaches past the
/// clock's end. Blocking: the program calls it from a thread of its own.
///
/// The image is opened read-only, without taking a terminal or waiting on
/// a pipe, and must be a regular file of at most [`MAXIMUM_IMAGE_BYTES`];
/// the helper is handed it, its end of the channel and the standard error,
/// and an environment of nothing of the program's but where a build
/// measured for coverage counts -- read by no program built without the
/// measurement (decision 0139, "Coverage"). The helper is ended once its
/// answer is read, at the deadline, where anything fails, or as its asker
/// goes (`stop`): none outlives the call.
///
/// # Errors
///
/// [`Error::Size`] and [`Error::File`] before anything is started;
/// [`Error::Stopped`] where `stop` was called; [`Error::Start`],
/// [`Error::Noted`],
/// [`Error::Channel`]; [`Error::Deadline`]; [`Error::Ended`] for a helper
/// that ended, or closed its channel, before its answer was whole;
/// [`Error::Answer`] for an answer that does not read or is larger than
/// asked for; [`Error::Refused`] with the helper's reason;
/// [`Error::Ending`].
#[expect(
    clippy::disallowed_methods,
    reason = "the helper inherits the app's standard error for its journal line; nothing is written to it here (CONTRIBUTING.md §6b)"
)]
pub fn make(
    helper: &Path,
    image: &Path,
    size: u32,
    within: Duration,
    stop: &Stop,
) -> Result<Thumbnail, Error> {
    let deadline = Instant::now().checked_add(within);
    let request = Request::new(size).map_err(|_| Error::Size { size })?;
    let file = launch::opened(image, MAXIMUM_IMAGE_BYTES).map_err(Error::File)?;
    let (mut channel, theirs) = UnixStream::pair().map_err(Error::Channel)?;
    let environment = launch::environment();
    let environment: Vec<&OsStr> = environment.iter().map(OsString::as_os_str).collect();
    let standard_error = io::stderr();
    // Noted as running for its asker while the call lasts.
    let (mut started, _running) = stop.started(|| {
        Helper::start(&Program {
            path: helper,
            arguments: &[],
            descriptors: &[
                (file.as_fd(), 0),
                (theirs.as_fd(), 1),
                (standard_error.as_fd(), 2),
            ],
            environment: &environment,
        })
        .map_err(Error::Start)
    })?;
    drop(theirs);
    drop(file);
    let answer = Exchange {
        channel: &mut channel,
        helper: &mut started,
        within,
        deadline,
    }
    .answer(request)?;
    started.end().map_err(Error::Ending)?;
    match read(&answer).map_err(Error::Answer)? {
        Answer::Made(thumbnail) if thumbnail.width.max(thumbnail.height) > size => {
            Err(Error::Answer(Malformed::Larger {
                width: thumbnail.width,
                height: thumbnail.height,
                size,
            }))
        }
        Answer::Made(thumbnail) => Ok(thumbnail),
        Answer::Refused(refusal) => Err(Error::Refused { refusal }),
    }
}

/// A request and its answer on the channel of a started helper.
struct Exchange<'a> {
    /// Files's end of the channel.
    channel: &'a mut UnixStream,
    /// The helper.
    helper: &'a mut Helper,
    /// The time the helper was given.
    within: Duration,
    /// When that time is up, if ever.
    deadline: Option<Instant>,
}

impl Exchange<'_> {
    /// `request` written and the whole answer read, by the deadline: no
    /// byte read past the length its header says.
    fn answer(self, request: Request) -> Result<Vec<u8>, Error> {
        // A request that cannot be written is one whose reader is gone,
        // which the read below finds the channel closed by and says how it
        // ended: the write's own error says less.
        let _ = self.channel.write_all(&request.bytes());
        let mut answer = Vec::new();
        let mut chunk = vec![0; CHUNK];
        loop {
            let length = answer_length(&answer).map_err(Error::Answer)?;
            if length.is_some_and(|length| length <= answer.len()) {
                return Ok(answer);
            }
            // At least one byte: a length not yet known is a header's.
            let wanted = length
                .unwrap_or(MADE_HEADER_LENGTH)
                .saturating_sub(answer.len())
                .min(CHUNK);
            if !self.readable().map_err(Error::Channel)? {
                return Err(Error::Deadline {
                    within: self.within,
                });
            }
            let count = match self.channel.read(&mut chunk[..wanted]) {
                // Closed -- or closed with the request unread, which the
                // kernel says as a reset.
                Ok(0) => return Err(self.ended()),
                Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {
                    return Err(self.ended());
                }
                count => count.map_err(Error::Channel)?,
            };
            answer.extend_from_slice(&chunk[..count]);
        }
    }

    /// Whether the channel has something to read, or was closed, before
    /// the deadline.
    fn readable(&self) -> Result<bool, io::Error> {
        let polled = again(|| {
            let left = self.deadline.map(|deadline| {
                let left = deadline.saturating_duration_since(Instant::now());
                Timespec {
                    tv_sec: i64::try_from(left.as_secs()).unwrap_or(i64::MAX),
                    tv_nsec: i64::from(left.subsec_nanos()),
                }
            });
            poll(
                &mut [PollFd::new(&*self.channel, PollFlags::IN)],
                left.as_ref(),
            )
        });
        Ok(polled? > 0)
    }

    /// What a helper that closed its channel before its answer was whole is
    /// said as: how it ended -- by itself, or ended now. A helper that
    /// closed its end ended, or ends at once: the kernel keeps the status
    /// of one that ended before the signal.
    fn ended(self) -> Error {
        self.helper
            .end()
            .map_or_else(Error::Ending, |status| Error::Ended { status })
    }
}

/// `call` made again for as long as a signal interrupts it (`EINTR`): a
/// wait on the channel that a stop and a continue interrupt is no failure.
fn again<T>(
    mut call: impl FnMut() -> Result<T, atomos_syscall_process::Errno>,
) -> Result<T, io::Error> {
    loop {
        match call() {
            Err(atomos_syscall_process::Errno::INTR) => {}
            answered => return answered.map_err(io::Error::from),
        }
    }
}

#[cfg(test)]
mod tests {
    use atomos_syscall_process::Errno;

    use super::again;

    #[test]
    fn a_wait_a_signal_interrupts_is_made_again_and_any_other_answer_is_kept() {
        let mut answers = vec![Ok(5), Err(Errno::INTR), Err(Errno::INTR)];
        let answered = again(|| answers.pop().expect("an answer"));
        assert_eq!(answered.expect("answered"), 5);
        assert_eq!(answers, Vec::<Result<u8, Errno>>::new());
        let refused = again(|| Err::<u8, _>(Errno::BADF)).expect_err("refused");
        assert_eq!(refused.raw_os_error(), Some(9));
    }
}
