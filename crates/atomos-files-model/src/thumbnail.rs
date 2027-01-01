// SPDX-License-Identifier: GPL-3.0-or-later

//! Files's thumbnails: which files get one and how large it is made, and
//! the parent's side of the protocol Files speaks with the thumbnailer --
//! the helper started, asked, waited for with a deadline and ended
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
//! The request and the answer, their bounds and their readers are
//! [`atomos_files_thumbnailer_interface`]'s, a crate of their own, which
//! the helper links in place of this model (CONTRIBUTING §5d rule 4). The
//! helper is handed three descriptors: **0** the image, opened read-only
//! here; **1** its end of a stream socket, the channel; **2** Files's
//! standard error, where a helper that could not confine itself says why.
//! The client trusts no length the helper wrote: the answer is read no
//! further than the length its header says, and a thumbnail larger than
//! the size asked for is refused ([`make`]).

use std::ffi::{OsStr, OsString};
use std::io::{self, Read as _, Write as _};
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use atomos_confinement::launch::{self, Helper, Program};
use atomos_files_thumbnailer_interface::{
    Answer, MADE_HEADER_LENGTH, MAXIMUM_IMAGE_BYTES, MAXIMUM_SIZE, Malformed, Refusal, Request,
    Thumbnail, answer_length, read,
};
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::process::{ChildStatus, pidfd_send_signal};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::process::Signal;

/// The words [`make`] starts the thumbnailer with after its name: none --
/// the thumbnailer takes no word of its own, what it reads comes on its
/// descriptors (`atomos_files_thumbnailer::command_line`).
pub const ARGUMENTS: &[&OsStr] = &[];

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

atomos_error::error! {
    /// A thumbnail that could not be made.
    #[derive(Debug)]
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
        #[error("the thumbnailer ended before it answered: {}", launch::Ending(*status))]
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
    reason = "the helper inherits the app's standard error for its journal line; nothing is written to it here (CONTRIBUTING.md §6b); and it is started by the launcher until 24-picturehelper2 moves it onto the parent's side (decision 0350)"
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
            arguments: ARGUMENTS,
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
    /// the deadline: a wait a stop and a continue interrupt (`EINTR`) is
    /// made again, no failure.
    #[expect(
        clippy::disallowed_methods,
        reason = "a wait of its own over poll(2), standing when the row came, granted until 08-onebackoff takes it onto `poll_until`, by 2027-03-26 (ci/owners.tsv, decision 0149)"
    )]
    fn readable(&self) -> Result<bool, io::Error> {
        let left = self
            .deadline
            .map(|deadline| Timespec::from(deadline.saturating_duration_since(Instant::now())));
        let polled = poll(
            &mut [PollFd::new(&*self.channel, PollFlags::IN)],
            left.as_ref(),
        )?;
        Ok(polled > 0)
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
