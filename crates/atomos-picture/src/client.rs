// SPDX-License-Identifier: GPL-3.0-or-later

//! The parent's side of the decode helper (decision 0247): the helper
//! started, asked for frames, waited for with a deadline and ended.
//!
//! [`Loader::start`] opens the picture's file read-only -- a regular file of
//! at most `MAXIMUM_IMAGE_BYTES` -- and starts the helper through
//! `atomos-confinement`'s launcher (decision 0139) with three descriptors
//! and no other: **0** the file, **1** its end of a datagram socket pair,
//! **2** the program's standard error, where a helper that could not
//! confine itself says why. The environment is nothing of the program's
//! but where a build measured for coverage counts. A program that has read
//! the picture's bytes already -- the Settings, which look at a person's
//! picture before it is decoded -- hands them over instead
//! ([`Loader::start_copied`]): descriptor 0 is then a copy of them in a
//! memory file sealed against every change, and the helper never holds the
//! person's file.
//!
//! [`Loader::frame`] asks for a frame and reads the answer, holding it to
//! the protocol and to the request before a pixel is read:
//!
//! - each message is read by `protocol::read`, total and bounded;
//! - the metadata is read again by the one metadata reader that wrote it
//!   (decision 0233): a helper the picture took over can say no more in it
//!   than a file could;
//! - the frame's size is exactly the one `protocol::fitted` gives for the
//!   picture and the box -- the box turned where the record's orientation
//!   turns the picture -- or the picture's own for the whole; its space
//!   the one asked for, where one was;
//! - its pixels are in the memory file the program made for the request
//!   and handed over beside it, empty: once the frame's header has come,
//!   the program seals it against writing, growing, shrinking and further
//!   seals (`memfd_create(2)`'s seals) -- which the kernel refuses while a
//!   mapping that could write it is left -- and holds its length to the
//!   frame's bytes: no process, the helper included, can change them any
//!   more, so the checks hold for as long as the frame lives.
//!
//! The helper hands over no descriptor (`protocol`'s documentation says
//! why); a message that brings one breaks the protocol.
//!
//! A frame that fails any of these is refused, and the helper ended. The
//! helper stays for further frames of the same picture -- the screen-sized
//! one first, the whole one when the person zooms in -- and is ended when
//! the [`Loader`] is dropped.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::fd::{AsFd as _, BorrowedFd};
use std::os::unix::fs::FileExt as _;
use std::os::unix::net::UnixDatagram;
use std::path::Path;
use std::time::{Duration, Instant};

use atomos_confinement::launch::{self, Helper, Program};
use atomos_metadata::Record;
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::fs::{MemfdFlags, SealFlags, fcntl_add_seals, memfd_create};
use atomos_syscall::io::retry_on_intr;
use atomos_syscall::net::{RecvFlags, SendFlags, recvmsg, sendmsg};
use atomos_syscall::process::ChildStatus;
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;

use crate::protocol::{
    self, Colour, Header, LONGEST_MESSAGE, MAXIMUM_IMAGE_BYTES, Malformed, Message, Refusal,
    Request, Size,
};

/// Where an image installs the helper.
pub const PROGRAM: &str = atomos_programs::PICTURE_LOADER.path;

/// The name a frame's memory file is given, which `/proc` shows.
const MEMORY_NAME: &str = "atomos-picture-frame";

/// The seals the program gives a frame's memory once its pixels are in
/// it: no write, no growth, no shrinking, and no seal added or taken after.
const SEALS: SealFlags = SealFlags::WRITE
    .union(SealFlags::GROW)
    .union(SealFlags::SHRINK)
    .union(SealFlags::SEAL);

/// A frame that could not be had.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The picture's file could not be opened, is no regular file, or is
    /// longer than the helper reads.
    #[error("the picture could not be handed to the decode helper")]
    File(#[source] launch::Input),
    /// The picture's bytes could not be copied into a sealed memory file.
    #[error("the picture could not be copied for the decode helper")]
    Copy(#[source] io::Error),
    /// The channel could not be made, written or read.
    #[error("the decode helper's channel failed")]
    Channel(#[source] io::Error),
    /// The helper could not be started.
    #[error("the decode helper could not be started")]
    Start(#[source] launch::Error),
    /// The helper had not answered by the deadline, and was ended.
    #[error("the decode helper had not answered within {within:?}, and was ended")]
    Deadline {
        /// The time it was given.
        within: Duration,
    },
    /// The helper ended before its answer was whole.
    #[error("the decode helper ended before it answered: {}", launch::Ending(*.status))]
    Ended {
        /// How it ended.
        status: ChildStatus,
    },
    /// The helper could not be waited for or ended.
    #[error("the decode helper could not be waited for or ended")]
    Ending(#[source] launch::Error),
    /// A message does not read.
    #[error("the decode helper's message does not read")]
    Message(#[source] Malformed),
    /// The answer breaks the protocol or the request.
    #[error("the decode helper's answer {0}")]
    Answer(Breach),
    /// The metadata does not read as the reader writes it.
    #[error("the decode helper's metadata does not read")]
    Metadata(#[source] atomos_metadata::Error),
    /// The frame's memory could not be made or its length read.
    #[error("the frame's memory could not be made or checked")]
    Memory(#[source] io::Error),
    /// The helper made no frame.
    #[error("the decode helper made no frame: {refusal}")]
    Refused {
        /// Why.
        refusal: Refusal,
    },
}

/// How an answer breaks the protocol or the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Breach {
    /// A frame came without the metadata before it.
    Unannounced,
    /// Metadata came twice.
    Repeated,
    /// A message came with descriptors: the helper hands over none.
    Descriptors {
        /// How many came.
        count: usize,
    },
    /// A frame of another size than asked for.
    Size {
        /// Its width.
        width: u32,
        /// Its height.
        height: u32,
        /// The width asked for.
        expected_width: u32,
        /// The height asked for.
        expected_height: u32,
    },
    /// A frame in another space than asked for.
    Space,
    /// A frame's memory the kernel would not seal: the helper left a
    /// mapping that could write it, or sealed it against further seals.
    Unsealable,
    /// The helper left requests unread until no more could be sent.
    Unread,
    /// A frame's memory of another length than its header says.
    Length {
        /// Its length.
        length: u64,
        /// The header's.
        expected: u64,
    },
}

/// What an answer's breach is said as.
impl std::fmt::Display for Breach {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unannounced => formatter.write_str("brought a frame before its metadata"),
            Self::Repeated => formatter.write_str("brought its metadata twice"),
            Self::Descriptors { count } => write!(formatter, "brought {count} descriptors"),
            Self::Size {
                width,
                height,
                expected_width,
                expected_height,
            } => write!(
                formatter,
                "brought a frame of {width} by {height} pixels, not the \
                 {expected_width} by {expected_height} asked for"
            ),
            Self::Space => formatter.write_str("brought a frame in another space than asked for"),
            Self::Unsealable => {
                formatter.write_str("left the frame's memory where it cannot be sealed")
            }
            Self::Unread => formatter.write_str("left its requests unread"),
            Self::Length { length, expected } => write!(
                formatter,
                "brought a frame of {length} bytes, whose header says {expected}"
            ),
        }
    }
}

/// A frame of a picture, checked: its header, the picture's metadata, and
/// its pixels in sealed memory.
#[derive(Debug)]
pub struct Frame {
    header: Header,
    record: Record,
    memory: File,
}

impl Frame {
    /// The frame's header.
    #[must_use]
    pub fn header(&self) -> &Header {
        &self.header
    }

    /// The picture's metadata, as the one reader read it from the block
    /// the helper wrote: its orientation the one the frame is shown in --
    /// always named, the upright 1 where the file named none, which
    /// `file_orientation` reads alike.
    #[must_use]
    pub fn record(&self) -> &Record {
        &self.record
    }

    /// The memory holding the pixels, sealed: `header().length()` bytes,
    /// rows of `header().stride` bytes. The program sealed it against
    /// writing, so no process can change a byte of it any more and no
    /// mapping that could is left: the program may map it read-only --
    /// GLib's `GMappedFile` -- and hand it to GDK as it is, or read it
    /// ([`Frame::pixels`]).
    #[must_use]
    pub fn memory(&self) -> &File {
        &self.memory
    }

    /// The pixels, read from the memory.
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
}

/// A started decode helper, and the channel to it.
#[derive(Debug)]
pub struct Loader {
    helper: Helper,
    channel: UnixDatagram,
}

impl Loader {
    /// The helper at `program` -- an absolute path, [`PROGRAM`] in an image
    /// -- started on the picture at `image`.
    ///
    /// # Errors
    ///
    /// [`Error::File`] before anything is started; [`Error::Channel`] and
    /// [`Error::Start`].
    pub fn start(program: &Path, image: &Path) -> Result<Self, Error> {
        let file = launch::opened(image, MAXIMUM_IMAGE_BYTES).map_err(Error::File)?;
        Self::started(program, &file)
    }

    /// The helper at `program` started on `picture`, bytes the program has
    /// read already, handed over as a copy in a memory file sealed against
    /// every change: the helper never holds the person's file, nor a
    /// descriptor it could write through, and decodes exactly the bytes
    /// the program read (decision 0247, "The person's file in the helper").
    /// Bytes past [`MAXIMUM_IMAGE_BYTES`] the helper refuses as it reads
    /// them, as it refuses such a file.
    ///
    /// # Errors
    ///
    /// [`Error::Copy`] before anything is started; [`Error::Channel`] and
    /// [`Error::Start`].
    pub fn start_copied(program: &Path, picture: &[u8]) -> Result<Self, Error> {
        Self::started(program, &sealed_copy(picture)?)
    }

    /// The helper at `program` started on `image`, which it reads from its
    /// start.
    #[expect(
        clippy::disallowed_methods,
        reason = "the helper inherits the app's standard error for its journal line; nothing is written to it here (CONTRIBUTING.md §6b)"
    )]
    fn started(program: &Path, image: &File) -> Result<Self, Error> {
        let (channel, theirs) = UnixDatagram::pair().map_err(Error::Channel)?;
        let environment = launch::environment();
        let environment: Vec<&OsStr> = environment.iter().map(OsString::as_os_str).collect();
        let standard_error = io::stderr();
        let helper = Helper::start(&Program {
            path: program,
            arguments: &[],
            descriptors: &[
                (image.as_fd(), 0),
                (theirs.as_fd(), 1),
                (standard_error.as_fd(), 2),
            ],
            environment: &environment,
        })
        .map_err(Error::Start)?;
        Ok(Self { helper, channel })
    }

    /// The frame `request` asks for, within `within`, or for as long as it
    /// takes where `within` reaches past the clock's end. Blocking: the
    /// program asks from a thread of its own. A refusal, and a request the
    /// program could not make or send, leave the helper for another
    /// request; any other failure ends it.
    ///
    /// # Errors
    ///
    /// [`Error::Memory`] and [`Error::Channel`] for a request whose memory
    /// could not be made or that could not be sent, the helper kept;
    /// [`Error::Channel`] for an answer that could not be received;
    /// [`Error::Deadline`]; [`Error::Ended`] for a helper that ended before
    /// its answer was whole; [`Error::Message`], [`Error::Answer`] and
    /// [`Error::Metadata`] for an answer that breaks the protocol, the
    /// request or the memory's seals; [`Error::Memory`] for a memory whose
    /// length could not be read; [`Error::Refused`] with the helper's
    /// reason; [`Error::Ending`].
    pub fn frame(&mut self, request: Request, within: Duration) -> Result<Frame, Error> {
        let answered = Exchange {
            channel: &self.channel,
            ended: self.helper.pidfd(),
            within,
            deadline: Instant::now().checked_add(within),
        }
        .answer(request);
        match answered {
            Ok(frame) => Ok(frame),
            Err(Stop::Failed(error @ Error::Refused { .. }) | Stop::Unasked(error)) => Err(error),
            // A helper that broke the protocol, or did not answer in time,
            // is ended.
            Err(Stop::Failed(error)) => {
                let _ = self.helper.end();
                self.drained();
                Err(error)
            }
            Err(Stop::Ended) => {
                let ended = self.helper.end();
                self.drained();
                Err(ended.map_or_else(Error::Ending, |status| Error::Ended { status }))
            }
        }
    }

    /// The channel emptied of what an ended helper left in it, and any
    /// descriptor that came with it closed.
    fn drained(&self) {
        let mut buffer = [0; 1];
        while recvmsg(&self.channel, &mut buffer, RecvFlags::DONTWAIT).is_ok() {}
    }

    /// The helper's pidfd, which names it for as long as the loader lives:
    /// to watch it end, or to tell it among the processes this one started.
    /// It is never waited on: the loader waits for its helper itself.
    #[must_use]
    pub fn pidfd(&self) -> BorrowedFd<'_> {
        self.helper.pidfd()
    }

    /// The helper ended and waited for: how it ended.
    ///
    /// # Errors
    ///
    /// [`Error::Ending`].
    pub fn end(mut self) -> Result<ChildStatus, Error> {
        self.helper.end().map_err(Error::Ending)
    }
}

/// Why an exchange stopped short of a frame.
#[derive(Debug)]
enum Stop {
    /// The request could not be made or sent: the helper was not asked,
    /// and waits for a request as it did.
    Unasked(Error),
    /// It failed.
    Failed(Error),
    /// The helper ended before its answer was whole: how is the
    /// [`Loader`]'s to ask.
    Ended,
}

impl From<Error> for Stop {
    fn from(error: Error) -> Self {
        Self::Failed(error)
    }
}

/// A request and its answer on the channel to a helper.
struct Exchange<'a> {
    /// The program's end of the channel.
    channel: &'a UnixDatagram,
    /// What is readable once the helper has ended: its pidfd.
    ended: BorrowedFd<'a>,
    /// The time the helper was given.
    within: Duration,
    /// When that time is up, if ever.
    deadline: Option<Instant>,
}

impl Exchange<'_> {
    /// `request` written, the frame's memory beside it, and its answer read
    /// and checked.
    fn answer(&self, request: Request) -> Result<Frame, Stop> {
        let memory = File::from(
            memfd_create(MEMORY_NAME, MemfdFlags::ALLOW_SEALING)
                .map_err(io::Error::from)
                .map_err(Error::Memory)
                .map_err(Stop::Unasked)?,
        );
        // A request is never waited to be sent: a helper that leaves its
        // requests unread breaches the protocol. One whose reader is gone
        // is not sent either, and the wait below finds the helper's end.
        sent(sendmsg(
            self.channel,
            &request.bytes(),
            &[memory.as_fd()],
            SendFlags::DONTWAIT | SendFlags::NOSIGNAL,
        ))?;
        let mut record = None;
        loop {
            match self.received()? {
                Message::Refused(refusal) => return Err(Error::Refused { refusal }.into()),
                Message::Metadata(block) => {
                    if record.is_some() {
                        return Err(Error::Answer(Breach::Repeated).into());
                    }
                    record = Some(read_record(&block)?);
                }
                Message::Frame(header) => {
                    let mut record = record.ok_or(Error::Answer(Breach::Unannounced))?;
                    record.more_images = header.more_images;
                    checked(&header, &record, request)?;
                    let memory = sealed(memory, &header)?;
                    return Ok(Frame {
                        header,
                        record,
                        memory,
                    });
                }
            }
        }
    }

    /// The next message, by the deadline: one that brought descriptors --
    /// closed as they are dropped -- breaks the protocol, and one longer
    /// than any, which the receive cut, is refused by its whole length
    /// ([`Malformed::Length`]).
    fn received(&self) -> Result<Message, Stop> {
        let (readable, ended) = self.ready().map_err(Error::Channel)?;
        if readable {
            let mut buffer = vec![0; LONGEST_MESSAGE];
            // The channel is readable: the receive does not wait.
            let received = recvmsg(self.channel, &mut buffer, RecvFlags::TRUNC)
                .map_err(|errno| Error::Channel(io::Error::from(errno)))?;
            let count = received.descriptors.len() + usize::from(received.descriptors_cut);
            if count > 0 {
                return Err(Error::Answer(Breach::Descriptors { count }).into());
            }
            if received.data_cut {
                return Err(Error::Message(Malformed::Length {
                    expected: LONGEST_MESSAGE,
                    length: received.full_length,
                })
                .into());
            }
            Ok(protocol::read(&buffer[..received.length]).map_err(Error::Message)?)
        } else if ended {
            Err(Stop::Ended)
        } else {
            Err(Error::Deadline {
                within: self.within,
            }
            .into())
        }
    }

    /// Whether the channel has a message, and whether the helper ended,
    /// once either is so or the deadline has passed -- neither, then.
    fn ready(&self) -> Result<(bool, bool), io::Error> {
        let mut waited = [
            PollFd::new(&self.channel, PollFlags::IN),
            PollFd::new(&self.ended, PollFlags::IN),
        ];
        retry_on_intr(|| {
            let left = self.deadline.map(|deadline| {
                let left = deadline.saturating_duration_since(Instant::now());
                Timespec {
                    tv_sec: i64::try_from(left.as_secs()).unwrap_or(i64::MAX),
                    tv_nsec: i64::from(left.subsec_nanos()),
                }
            });
            poll(&mut waited, left.as_ref())
        })?;
        looked_again(
            self.channel,
            waited[0].revents().contains(PollFlags::IN),
            !waited[1].revents().is_empty(),
        )
    }
}

/// What a poll saw -- whether `channel` was `readable` and whether the
/// helper had `ended` -- made whole: a poll looks at the channel before the
/// helper's pidfd, so a helper that sent its last message and ended between
/// the two looks is seen ended with nothing to read. Once it has ended, its
/// channel holds all it sent, and a second look without waiting finds it.
fn looked_again(
    channel: &UnixDatagram,
    readable: bool,
    ended: bool,
) -> Result<(bool, bool), io::Error> {
    if readable || !ended {
        return Ok((readable, ended));
    }
    let mut again = [PollFd::new(&channel, PollFlags::IN)];
    retry_on_intr(|| poll(&mut again, Some(&Timespec::from(Duration::ZERO))))?;
    Ok((again[0].revents().contains(PollFlags::IN), ended))
}

/// The record the helper wrote, read by the reader that wrote it -- its
/// EXIF reader alone, as the writer writes nothing but an EXIF block: an
/// empty block is an empty record.
fn read_record(block: &[u8]) -> Result<Record, Error> {
    if block.is_empty() {
        return Ok(Record::default());
    }
    atomos_metadata::exif::read(block).map_err(Error::Metadata)
}

/// `header` held to `request`: the frame's size the one `fitted` gives --
/// the box turned where `record`'s orientation turns the picture -- or the
/// picture's own, and its space the one asked for.
fn checked(header: &Header, record: &Record, request: Request) -> Result<(), Error> {
    let (expected_width, expected_height) = match request.size() {
        Size::Fitted { width, height } => {
            let (width, height) = if record.file_orientation().transposes() {
                (height, width)
            } else {
                (width, height)
            };
            protocol::fitted(header.stored_width, header.stored_height, width, height)
        }
        Size::Whole => (header.stored_width, header.stored_height),
    };
    if (header.width, header.height) != (expected_width, expected_height) {
        return Err(Error::Answer(Breach::Size {
            width: header.width,
            height: header.height,
            expected_width,
            expected_height,
        }));
    }
    match request.colour() {
        Colour::Into(space) if space != header.space => Err(Error::Answer(Breach::Space)),
        _ => Ok(()),
    }
}

/// What the request's send answered, held to the protocol: sent, or not
/// sent to a reader that is gone -- the wait for the answer finds the
/// helper's end -- or a helper that left its requests unread, a breach.
/// Any other refusal is the channel's, the helper unasked: a send the
/// kernel refused, as it refuses a descriptor's while the person's
/// processes have more in flight than the program may open, would
/// otherwise be waited out to the deadline.
fn sent(sent: Result<usize, Errno>) -> Result<(), Stop> {
    match sent {
        Ok(_) | Err(Errno::CONNREFUSED | Errno::NOTCONN) => Ok(()),
        Err(Errno::AGAIN) => Err(Stop::Failed(Error::Answer(Breach::Unread))),
        Err(errno) => Err(Stop::Unasked(Error::Channel(io::Error::from(errno)))),
    }
}

/// `memory`, holding the frame of `header`: sealed by the program against
/// every change, and exactly the frame's bytes long.
fn sealed(memory: File, header: &Header) -> Result<File, Error> {
    // The program made the memory open to sealing and gave it no seal:
    // only the helper can have made the kernel refuse these.
    fcntl_add_seals(&memory, SEALS).map_err(|_| Error::Answer(Breach::Unsealable))?;
    let status = atomos_syscall::fs::fstat(&memory)
        .map_err(io::Error::from)
        .map_err(Error::Memory)?;
    let length = u64::try_from(status.st_size).unwrap_or(u64::MAX);
    if length != header.length() {
        return Err(Error::Answer(Breach::Length {
            length,
            expected: header.length(),
        }));
    }
    Ok(memory)
}

/// `picture` copied into a memory file sealed against writing, growing,
/// shrinking and further seals, its offset at its start: what
/// [`Loader::start_copied`] hands the helper.
fn sealed_copy(picture: &[u8]) -> Result<File, Error> {
    copy_file()
        .and_then(|copy| filled(copy, picture))
        .map_err(Error::Copy)
}

/// A memory file that takes seals, closed across an exec.
fn copy_file() -> Result<File, io::Error> {
    Ok(File::from(memfd_create(
        "picture",
        MemfdFlags::ALLOW_SEALING,
    )?))
}

/// `copy` holding `picture` and sealed: one step of the copy, refused
/// alike whether the writing or the sealing fails.
fn filled(copy: File, picture: &[u8]) -> Result<File, io::Error> {
    // Written by position, so that the helper reads it from its start.
    copy.write_all_at(picture, 0)?;
    fcntl_add_seals(&copy, SEALS)?;
    Ok(copy)
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::os::fd::{AsFd as _, BorrowedFd};
    use std::os::unix::fs::FileExt as _;
    use std::os::unix::net::UnixDatagram;
    use std::time::{Duration, Instant};

    use atomos_metadata::Record;
    use atomos_syscall::fs::{MemfdFlags, SealFlags, fcntl_add_seals, memfd_create};
    use atomos_syscall::net::{RecvFlags, SendFlags, recvmsg, sendmsg};
    use atomos_syscall::process::ChildStatus;
    use atomos_syscall::seccomp::{Action, Instruction, SystemCall, seccomp_set_mode_filter};
    use atomos_syscall::thread::set_no_new_privs;
    use atomos_syscall_process::Errno;
    use atomos_syscall_process::process::Signal;
    use atomos_testkit::timeout::Timeout;

    use super::{
        Breach, Error, Exchange, Frame, Loader, Stop, filled, launch, looked_again, sealed_copy,
        sent,
    };
    use crate::protocol::{
        Colour, Format, Header, LONGEST_MESSAGE, MAXIMUM_IMAGE_BYTES, Malformed, MemoryFormat,
        Message, Refusal, Request, Space,
    };

    /// A frame's header of 4 by 3 RGB pixels of a picture of 8 by 6.
    fn header() -> Header {
        Header {
            format: Format::Png,
            stored_width: 8,
            stored_height: 6,
            width: 4,
            height: 3,
            stride: 12,
            memory: MemoryFormat::R8g8b8,
            space: Space::Srgb,
            more_images: true,
        }
    }

    /// Every seal.
    fn sealed() -> SealFlags {
        SealFlags::WRITE | SealFlags::GROW | SealFlags::SHRINK | SealFlags::SEAL
    }

    /// What a helper of the test's says: each datagram and the
    /// descriptors beside it.
    type Said = Vec<(Vec<u8>, Vec<std::fs::File>)>;

    /// A helper of the test's: what it writes into the memory its request
    /// brought, the seals it then gives the memory itself, and what it says.
    struct Fake {
        written: Vec<u8>,
        seals: SealFlags,
        said: Said,
    }

    /// A helper that writes `written` into the memory and says `said`.
    fn fake(written: &[u8], said: Said) -> Fake {
        Fake {
            written: written.to_vec(),
            seals: SealFlags::empty(),
            said,
        }
    }

    /// The exchange of `request` with `fake`, which ends where `ends`,
    /// within `within`; and the descriptors its request brought.
    fn exchanged(
        request: Request,
        fake: Fake,
        ends: bool,
        within: Duration,
    ) -> (Result<Frame, Stop>, usize) {
        exchanged_where_unsupported(&[], request, fake, ends, within)
    }

    /// `exchange`'s answer, on a thread of its own on which each of `calls`
    /// fails as one the kernel does not have (`ENOSYS`): a seccomp filter
    /// of that thread alone, so that the program's own calls fail where
    /// nothing else would make them.
    fn answered_where_unsupported<T: Send>(
        calls: &[&str],
        exchange: impl FnOnce() -> T + Send,
    ) -> T {
        let mut filter = vec![Instruction::load_system_call()];
        for call in calls {
            let call: SystemCall = call.parse().expect("a call the kernel knows");
            filter.push(Instruction::jump_if_equal(call.number(), 0, 1));
            filter.push(Instruction::give(Action::Unsupported));
        }
        filter.push(Instruction::give(Action::Allow));
        std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    if !calls.is_empty() {
                        set_no_new_privs(true).expect("no new privileges for the thread");
                        seccomp_set_mode_filter(&filter).expect("the thread's filter");
                    }
                    exchange()
                })
                .join()
                .expect("the exchange")
        })
    }

    /// As [`exchanged`], each of `calls` unsupported on the program's side
    /// ([`answered_where_unsupported`]).
    fn exchanged_where_unsupported(
        calls: &[&str],
        request: Request,
        fake: Fake,
        ends: bool,
        within: Duration,
    ) -> (Result<Frame, Stop>, usize) {
        let (ours, theirs) = UnixDatagram::pair().expect("a channel");
        let (ended, ending) = UnixDatagram::pair().expect("an end");
        let helper = std::thread::spawn(move || {
            let mut request = [0; 64];
            let received = recvmsg(&theirs, &mut request, RecvFlags::empty()).expect("asked");
            let brought = received.descriptors.len();
            for memory in received.descriptors.into_iter().map(std::fs::File::from) {
                memory.write_all_at(&fake.written, 0).expect("written");
                if !fake.seals.is_empty() {
                    fcntl_add_seals(&memory, fake.seals).expect("sealed by the helper");
                }
            }
            for (bytes, files) in &fake.said {
                let descriptors: Vec<BorrowedFd<'_>> =
                    files.iter().map(std::os::fd::AsFd::as_fd).collect();
                sendmsg(&theirs, bytes, &descriptors, SendFlags::empty()).expect("said");
            }
            if ends {
                ending.send(b"ended").expect("ended");
            }
            (theirs, brought)
        });
        let answered = answered_where_unsupported(calls, || {
            Exchange {
                channel: &ours,
                ended: ended.as_fd(),
                within,
                deadline: Instant::now().checked_add(within),
            }
            .answer(request)
        });
        let (theirs, brought) = helper.join().expect("the helper");
        drop(theirs);
        (answered, brought)
    }

    /// The exchange of a request for a box of 4 by 4 with `fake`.
    fn answered(fake: Fake) -> Result<Frame, Stop> {
        let request = Request::fitted(4, 4, Colour::Native).expect("a box");
        exchanged(request, fake, false, Timeout::Answer.duration()).0
    }

    /// The breach an exchange stopped at.
    fn breach(answered: Result<Frame, Stop>) -> Breach {
        match answered {
            Err(Stop::Failed(Error::Answer(breach))) => breach,
            other => panic!("no breach: {other:?}"),
        }
    }

    /// The metadata message of an empty record.
    fn no_metadata() -> (Vec<u8>, Vec<std::fs::File>) {
        (Message::Metadata(Vec::new()).bytes(), Vec::new())
    }

    /// The frame message of `header`.
    fn frame(header: Header) -> (Vec<u8>, Vec<std::fs::File>) {
        (Message::Frame(header).bytes(), Vec::new())
    }

    /// A memory file of the test's.
    fn memory() -> std::fs::File {
        std::fs::File::from(
            memfd_create("frame", MemfdFlags::ALLOW_SEALING).expect("a memory file"),
        )
    }

    /// Verifies: REQ-PAINT-9. Technique: state transition -- the memory
    /// made, written by the helper, sealed by the program, read. Oracle:
    /// `fcntl(2)`'s seals and the frame's stride times its height.
    #[test]
    fn a_frame_written_into_the_programs_memory_is_sealed_by_the_program_and_handed_over_whole() {
        let pixels: Vec<u8> = (0..36).collect();
        let request = Request::fitted(4, 4, Colour::Native).expect("a box");
        let (frame, brought) = exchanged(
            request,
            fake(&pixels, vec![no_metadata(), frame(header())]),
            false,
            Timeout::Answer.duration(),
        );
        // The request brought its memory, and only it.
        assert_eq!(brought, 1);
        let frame = frame.expect("a frame");
        assert_eq!(*frame.header(), header());
        assert_eq!(
            *frame.record(),
            Record {
                more_images: true,
                ..Record::default()
            }
        );
        assert_eq!(frame.pixels().expect("its pixels"), pixels);
        assert_eq!(
            atomos_syscall::fs::fcntl_get_seals(frame.memory()).expect("its seals"),
            sealed()
        );
        assert!(
            frame.memory().write_at(&[9], 0).is_err(),
            "a sealed byte written"
        );
        assert!(
            frame.memory().set_len(8).is_err(),
            "a sealed memory shortened"
        );
    }

    /// Verifies: REQ-PAINT-9. Technique: decision table over each breach of
    /// the protocol and of the request, a memory the program cannot seal
    /// and one of another length among them. Oracle: the breach the
    /// protocol names for each.
    #[test]
    fn a_frame_breaking_the_protocol_or_the_request_is_refused_with_the_breach() {
        let pixels = [0; 36];
        assert_eq!(
            breach(answered(fake(&pixels, vec![frame(header())]))),
            Breach::Unannounced
        );
        assert_eq!(
            breach(answered(fake(&pixels, vec![no_metadata(), no_metadata()]))),
            Breach::Repeated
        );
        // The helper hands over no descriptor, with any message.
        assert_eq!(
            breach(answered(fake(
                &pixels,
                vec![(Message::Metadata(Vec::new()).bytes(), vec![memory()])]
            ))),
            Breach::Descriptors { count: 1 }
        );
        assert_eq!(
            breach(answered(fake(
                &pixels,
                vec![
                    no_metadata(),
                    (Message::Frame(header()).bytes(), vec![memory(), memory()])
                ]
            ))),
            Breach::Descriptors { count: 2 }
        );
        let larger = Header {
            width: 8,
            height: 6,
            stride: 24,
            ..header()
        };
        assert_eq!(
            breach(answered(fake(
                &[0; 144],
                vec![no_metadata(), frame(larger)]
            ))),
            Breach::Size {
                width: 8,
                height: 6,
                expected_width: 4,
                expected_height: 3
            }
        );
        // A helper that sealed the memory against further seals keeps the
        // program from sealing it against writes.
        let mut sealing = fake(&pixels, vec![no_metadata(), frame(header())]);
        sealing.seals = SealFlags::SEAL;
        assert_eq!(breach(answered(sealing)), Breach::Unsealable);
        assert_eq!(
            breach(answered(fake(
                &[0; 35],
                vec![no_metadata(), frame(header())]
            ))),
            Breach::Length {
                length: 35,
                expected: 36
            }
        );
    }

    #[test]
    fn the_whole_picture_and_a_space_asked_for_are_held_to() {
        let pixels = [0; 36];
        let (whole, _) = exchanged(
            Request::whole(Colour::Native),
            fake(&pixels, vec![no_metadata(), frame(header())]),
            false,
            Timeout::Answer.duration(),
        );
        assert!(matches!(
            breach(whole),
            Breach::Size {
                expected_width: 8,
                ..
            }
        ));
        let request = Request::fitted(4, 4, Colour::Into(Space::DisplayP3)).expect("a box");
        let (other, _) = exchanged(
            request,
            fake(&pixels, vec![no_metadata(), frame(header())]),
            false,
            Timeout::Answer.duration(),
        );
        assert_eq!(breach(other), Breach::Space);
        // A turned picture's box is turned: 4 by 8 shown is 8 by 4 stored.
        let turned = atomos_metadata::Record {
            orientation: Some(6),
            ..Record::default()
        };
        let block = turned
            .exif(atomos_metadata::Location::Kept, 6)
            .expect("a block");
        let request = Request::fitted(4, 8, Colour::Native).expect("a box");
        let turned_frame = || {
            frame(Header {
                stored_width: 8,
                stored_height: 6,
                width: 5,
                height: 4,
                stride: 15,
                ..header()
            })
        };
        let (frame, _) = exchanged(
            request,
            fake(
                &[0; 60],
                vec![
                    (Message::Metadata(block).bytes(), Vec::new()),
                    turned_frame(),
                ],
            ),
            false,
            Timeout::Answer.duration(),
        );
        let frame = frame.expect("a turned frame");
        assert_eq!((frame.header().width, frame.header().height), (5, 4));
        assert!(frame.record().file_orientation().transposes());
        // Unturned, the same box fits the picture at 4 by 3.
        let (unturned, _) = exchanged(
            request,
            fake(&[0; 60], vec![no_metadata(), turned_frame()]),
            false,
            Timeout::Answer.duration(),
        );
        assert_eq!(
            breach(unturned),
            Breach::Size {
                width: 5,
                height: 4,
                expected_width: 4,
                expected_height: 3
            }
        );
    }

    #[test]
    fn a_refusal_a_malformed_message_and_unreadable_metadata_are_said() {
        assert!(matches!(
            answered(fake(
                &[],
                vec![(Message::Refused(Refusal::Memory).bytes(), Vec::new())]
            )),
            Err(Stop::Failed(Error::Refused {
                refusal: Refusal::Memory
            }))
        ));
        assert!(matches!(
            answered(fake(&[], vec![(b"ATPI\x09".to_vec(), Vec::new())])),
            Err(Stop::Failed(Error::Message(_)))
        ));
        assert!(matches!(
            answered(fake(
                &[],
                vec![(Message::Metadata(b"II*\0\xff".to_vec()).bytes(), Vec::new())]
            )),
            Err(Stop::Failed(Error::Metadata(_)))
        ));
    }

    /// Technique: boundary value -- a message of [`LONGEST_MESSAGE`] bytes,
    /// the most, and of one more. Oracle: the protocol (decision 0247) --
    /// no message is longer than [`LONGEST_MESSAGE`] -- and recvmsg(2) and
    /// recv(2) -- `MSG_TRUNC` in the flags says a datagram longer than the
    /// buffer, and asked for, the receive returns its real length.
    #[test]
    fn a_message_longer_than_the_longest_is_refused_by_its_whole_length() {
        let mut longest = Message::Metadata(Vec::new()).bytes();
        longest.resize(LONGEST_MESSAGE, 0);
        // The longest is read whole: its block reaches the metadata
        // reader, which finds no EXIF in noughts.
        assert!(matches!(
            answered(fake(&[], vec![(longest.clone(), Vec::new())])),
            Err(Stop::Failed(Error::Metadata(_)))
        ));
        longest.push(0);
        assert!(matches!(
            answered(fake(&[], vec![(longest, Vec::new())])),
            Err(Stop::Failed(Error::Message(Malformed::Length {
                expected: LONGEST_MESSAGE,
                length,
            }))) if length == LONGEST_MESSAGE + 1
        ));
    }

    #[test]
    fn a_channel_that_refuses_the_receive_is_said_as_the_channels_failure() {
        // A readable descriptor that is no socket: the poll says a message
        // waits, and the receive is refused.
        let (reader, mut writer) = std::io::pipe().expect("a pipe");
        writer.write_all(b"x").expect("written");
        let channel = UnixDatagram::from(std::os::fd::OwnedFd::from(reader));
        let (_ours, ended) = UnixDatagram::pair().expect("an end");
        let within = Timeout::Answer.duration();
        let received = Exchange {
            channel: &channel,
            ended: ended.as_fd(),
            within,
            deadline: Instant::now().checked_add(within),
        }
        .received();
        assert!(matches!(
            received,
            Err(Stop::Failed(Error::Channel(ref error)))
                if error.raw_os_error() == Some(Errno::NOTSOCK.raw_os_error())
        ));
    }

    #[test]
    fn a_request_to_a_helper_gone_is_left_to_the_wait_and_one_the_kernel_refuses_is_said() {
        // The kernel's answers to sends after the peer closed: the first
        // send is refused as nobody receiving, every one after as no
        // connection. Both leave the helper's end to the wait.
        let (ours, theirs) = UnixDatagram::pair().expect("a channel");
        drop(theirs);
        let send = || sendmsg(&ours, b"x", &[ours.as_fd()], SendFlags::DONTWAIT);
        let (first, then) = (send(), send());
        assert_eq!(
            (first, then),
            (Err(Errno::CONNREFUSED), Err(Errno::NOTCONN))
        );
        assert!(sent(first).is_ok());
        assert!(sent(then).is_ok());
        assert!(sent(Ok(16)).is_ok());
        assert!(matches!(
            sent(Err(Errno::AGAIN)),
            Err(Stop::Failed(Error::Answer(Breach::Unread)))
        ));
        // A descriptor's send refused while the person's processes have
        // more in flight than the program may open (`ETOOMANYREFS`) is the
        // channel's failure, said at once rather than waited out.
        assert!(matches!(
            sent(Err(Errno::TOOMANYREFS)),
            Err(Stop::Unasked(Error::Channel(ref error)))
                if error.raw_os_error() == Some(Errno::TOOMANYREFS.raw_os_error())
        ));
    }

    #[test]
    fn a_request_that_cannot_be_sent_is_said_and_the_helper_is_kept() {
        // A helper of the test's that waits, and a channel that is no
        // socket: the request's send is refused, the helper never asked.
        let (reader, writer) = std::io::pipe().expect("a pipe");
        drop(reader);
        let sleeper = launch::Helper::start(&launch::Program {
            path: std::path::Path::new("/bin/sleep"),
            arguments: &[std::ffi::OsStr::new("60")],
            descriptors: &[],
            environment: &[],
        })
        .expect("a helper");
        let mut loader = Loader {
            helper: sleeper,
            channel: UnixDatagram::from(std::os::fd::OwnedFd::from(writer)),
        };
        let request = Request::fitted(4, 4, Colour::Native).expect("a box");
        assert!(matches!(
            loader.frame(request, Timeout::Answer.duration()),
            Err(Error::Channel(ref error))
                if error.raw_os_error() == Some(Errno::NOTSOCK.raw_os_error())
        ));
        assert_eq!(
            loader.helper.wait_within(Duration::ZERO).expect("waited"),
            None,
            "the helper kept"
        );
        assert_eq!(
            loader.end().expect("ended"),
            ChildStatus::Killed(Signal::KILL)
        );
    }

    #[test]
    fn a_helper_that_is_silent_is_given_up_and_one_that_ended_is_said() {
        let request = Request::fitted(4, 4, Colour::Native).expect("a box");
        let within = Duration::from_millis(50);
        assert!(matches!(
            exchanged(request, fake(&[], Vec::new()), false, within).0,
            Err(Stop::Failed(Error::Deadline { within: waited })) if waited == within
        ));
        assert!(matches!(
            exchanged(
                request,
                fake(&[], Vec::new()),
                true,
                Timeout::Answer.duration()
            )
            .0,
            Err(Stop::Ended)
        ));
    }

    #[test]
    fn a_helper_that_leaves_its_requests_unread_is_given_up_without_a_wait() {
        let (ours, theirs) = UnixDatagram::pair().expect("a channel");
        let (ended, _ending) = UnixDatagram::pair().expect("an end");
        // Requests the helper never reads, until no more fit.
        let request = Request::whole(Colour::Native);
        while sendmsg(&ours, &request.bytes(), &[], SendFlags::DONTWAIT).is_ok() {}
        let within = Timeout::Answer.duration();
        let answered = Exchange {
            channel: &ours,
            ended: ended.as_fd(),
            within,
            deadline: Instant::now().checked_add(within),
        }
        .answer(request);
        assert_eq!(breach(answered), Breach::Unread);
        drop(theirs);
    }

    #[test]
    fn a_picture_longer_than_the_helper_reads_is_refused_before_a_start() {
        let picture = tempfile::NamedTempFile::new().expect("a file");
        picture
            .as_file()
            .set_len(MAXIMUM_IMAGE_BYTES + 1)
            .expect("lengthened");
        match Loader::start(
            std::path::Path::new("/nonexistent/atomos-picture-loader"),
            picture.path(),
        ) {
            Err(Error::File(launch::Input::TooLarge { bytes, .. })) => {
                assert_eq!(bytes, MAXIMUM_IMAGE_BYTES + 1);
            }
            other => panic!("not refused as too large: {other:?}"),
        }
    }

    /// The program's own memory, made before the request is sent: where the
    /// kernel refuses to make it, that is said as the memory's failure, and
    /// no request reaches the helper -- it was never asked, and is kept
    /// ([`Loader::frame`] ends only a helper that was).
    #[test]
    fn a_memory_the_program_cannot_make_is_said_and_no_request_is_sent() {
        let (ours, theirs) = UnixDatagram::pair().expect("a channel");
        let (ended, _ending) = UnixDatagram::pair().expect("an end");
        let request = Request::fitted(4, 4, Colour::Native).expect("a box");
        let within = Timeout::Answer.duration();
        let answered = answered_where_unsupported(&["memfd_create"], || {
            Exchange {
                channel: &ours,
                ended: ended.as_fd(),
                within,
                deadline: Instant::now().checked_add(within),
            }
            .answer(request)
        });
        match answered {
            Err(Stop::Unasked(Error::Memory(error))) => {
                assert_eq!(error.raw_os_error(), Some(Errno::NOSYS.raw_os_error()));
            }
            other => panic!("not the memory's failure: {other:?}"),
        }
        assert_eq!(
            recvmsg(&theirs, &mut [0; 64], RecvFlags::DONTWAIT).map(|received| received.length),
            Err(Errno::AGAIN),
            "a request sent without its memory"
        );
    }

    /// The memory's length, read once it is sealed: where the kernel
    /// refuses to say it, that is said as the memory's failure, not taken
    /// for a length.
    #[test]
    fn a_memory_whose_length_the_kernel_does_not_say_is_said_as_the_memorys_failure() {
        let pixels = [0; 36];
        let request = Request::fitted(4, 4, Colour::Native).expect("a box");
        let (answered, brought) = exchanged_where_unsupported(
            &["fstat", "newfstatat", "statx"],
            request,
            fake(&pixels, vec![no_metadata(), frame(header())]),
            false,
            Timeout::Answer.duration(),
        );
        assert_eq!(brought, 1);
        match answered {
            Err(Stop::Failed(Error::Memory(error))) => {
                assert_eq!(error.raw_os_error(), Some(Errno::NOSYS.raw_os_error()));
            }
            other => panic!("not the memory's failure: {other:?}"),
        }
    }

    /// Verifies: REQ-PAINT-9. Technique: fault injection -- the program's
    /// seal refused by the kernel (`fcntl(2)` unsupported on its thread),
    /// of a memory one byte short of the frame. Oracle: REQ-PAINT-9's
    /// order: the memory is sealed before its length is read, so that the
    /// length judged is one no helper can change after, and a seal the
    /// kernel refuses is the breach said, never the length. That the
    /// kernel refuses `F_SEAL_WRITE` while the helper keeps a writable
    /// shared mapping is `fcntl(2)`'s own contract (`F_ADD_SEALS`:
    /// `EBUSY`); this test does not map the memory itself, it proves what
    /// the program does with any refusal.
    #[test]
    fn a_memory_is_sealed_before_its_length_is_read_and_a_refused_seal_is_the_breach() {
        let request = Request::fitted(4, 4, Colour::Native).expect("a box");
        let (answered, brought) = exchanged_where_unsupported(
            &["fcntl"],
            request,
            fake(&[0; 35], vec![no_metadata(), frame(header())]),
            false,
            Timeout::Answer.duration(),
        );
        assert_eq!(brought, 1);
        assert_eq!(breach(answered), Breach::Unsealable);
    }

    #[test]
    fn a_sealed_copy_holds_the_bytes_from_its_start_and_refuses_every_change() {
        let picture: Vec<u8> = (0..=255).cycle().take(5000).collect();
        let mut copy = sealed_copy(&picture).expect("a copy");
        // Read from its offset, as the helper reads descriptor 0.
        let mut read = Vec::new();
        std::io::Read::read_to_end(&mut copy, &mut read).expect("read");
        assert_eq!(read, picture);
        assert_eq!(
            atomos_syscall::fs::fcntl_get_seals(&copy).expect("its seals"),
            sealed()
        );
        assert_eq!(
            copy.write_all_at(b"x", 0)
                .map_err(|error| error.raw_os_error()),
            Err(Some(Errno::PERM.raw_os_error()))
        );
        assert_eq!(
            copy.set_len(1).map_err(|error| error.raw_os_error()),
            Err(Some(Errno::PERM.raw_os_error()))
        );
        assert_eq!(fcntl_add_seals(&copy, SealFlags::WRITE), Err(Errno::PERM));
    }

    #[test]
    fn a_file_that_takes_no_seals_is_refused_as_a_copy() {
        // A memory file made without leave to seal is written, and then
        // refuses the seals: the kernel sealed it against seals at birth.
        let file =
            std::fs::File::from(memfd_create("unsealable", MemfdFlags::empty()).expect("a file"));
        let mut kept = file.try_clone().expect("a second descriptor");
        assert_eq!(
            filled(file, b"picture")
                .err()
                .and_then(|error| error.raw_os_error()),
            Some(Errno::PERM.raw_os_error())
        );
        let mut read = Vec::new();
        std::io::Read::read_to_end(&mut kept, &mut read).expect("read");
        assert_eq!(read, b"picture");
    }

    #[test]
    fn bytes_are_copied_and_sealed_before_the_helper_is_started() {
        // No helper at the path: the copy was made and sealed, and the
        // start is what failed.
        match Loader::start_copied(
            std::path::Path::new("/nonexistent/atomos-picture-loader"),
            b"\x89PNG\r\n\x1a\n",
        ) {
            Err(Error::Start(launch::Error::Start { source, .. })) => {
                assert_eq!(source, Errno::NOENT);
            }
            other => panic!("not refused at the start: {other:?}"),
        }
    }

    #[test]
    fn every_error_and_breach_says_itself() {
        let breaches = [
            Breach::Unannounced,
            Breach::Repeated,
            Breach::Descriptors { count: 2 },
            Breach::Size {
                width: 1,
                height: 2,
                expected_width: 3,
                expected_height: 4,
            },
            Breach::Space,
            Breach::Length {
                length: 1,
                expected: 2,
            },
        ];
        for breach in breaches {
            assert!(
                Error::Answer(breach)
                    .to_string()
                    .starts_with("the decode helper's answer brought")
            );
        }
        assert_eq!(
            Error::Copy(std::io::Error::other("full")).to_string(),
            "the picture could not be copied for the decode helper"
        );
        assert_eq!(
            Error::Answer(Breach::Unread).to_string(),
            "the decode helper's answer left its requests unread"
        );
        assert_eq!(
            Error::Answer(Breach::Unsealable).to_string(),
            "the decode helper's answer left the frame's memory where it cannot be sealed"
        );
        assert_eq!(
            Error::Memory(std::io::Error::other("none")).to_string(),
            "the frame's memory could not be made or checked"
        );
        for status in [
            ChildStatus::Exited(3),
            ChildStatus::Killed(Signal::SYS),
            ChildStatus::Dumped(Signal::SYS),
        ] {
            let said = Error::Ended { status }.to_string();
            assert!(said.contains(&launch::Ending(status).to_string()), "{said}");
        }
        assert_eq!(
            Error::Ended {
                status: ChildStatus::Killed(Signal::SYS)
            }
            .to_string(),
            "the decode helper ended before it answered: its filter ended it at a system call \
             off its list (SIGSYS)"
        );
        assert_eq!(
            Error::Refused {
                refusal: Refusal::Memory
            }
            .to_string(),
            "the decode helper made no frame: the frame could not be written into its memory"
        );
    }

    #[test]
    fn a_message_sent_before_the_helper_ended_is_read_though_the_poll_saw_only_its_end() {
        // A poll that looked at the channel before the message came and at
        // the pidfd after the helper ended: the second look reads the
        // message; with none sent, the end is the answer.
        let (channel, helper) = UnixDatagram::pair().expect("a channel");
        assert_eq!(
            looked_again(&channel, false, true).expect("looked"),
            (false, true)
        );
        helper.send(b"the last message").expect("sent");
        drop(helper);
        assert_eq!(
            looked_again(&channel, false, true).expect("looked"),
            (true, true)
        );
        // What the poll saw whole is taken as it is.
        assert_eq!(
            looked_again(&channel, true, true).expect("looked"),
            (true, true)
        );
        assert_eq!(
            looked_again(&channel, false, false).expect("looked"),
            (false, false)
        );
    }
}
