// SPDX-License-Identifier: Apache-2.0

//! The way to the TPM, atomos's own: the transmission interface (TCTI) the
//! ESAPI is handed, over a descriptor atomos opens itself, closed when the
//! process executes a program from the moment it is opened -- the kernel's
//! resource manager, `/dev/tpmrm0`, opened `O_CLOEXEC`, or a test's `swtpm`
//! on the loopback, connected `SOCK_CLOEXEC` for each command, as the
//! standard library opens every file and socket. A program another thread
//! starts while a command is under way inherits no TPM.
//!
//! tpm2-tss's own interfaces, which its loader loaded, opened theirs without
//! the flag -- the swtpm interface inside the command itself --, so that a
//! child started at the wrong moment held the TPM, or an emulator's one
//! connection, for as long as it lived; no marking afterwards closes that
//! window, and so the loader left the binding (the brief tpmtransport).
//!
//! A message of TPM 2.0 -- a command or a response -- is framed by its own
//! header (TPM 2.0 Part 1, section 18: a tag of two bytes, the message's
//! whole size in four, big-endian, then the command's or the response's
//! code): [`Message`] takes it in as the channel hands it, in pieces of any
//! length, and never believes a size before it is bounded -- at least its
//! header, at most [`Message::MOST`], tpm2-tss's `TPM2_MAX_RESPONSE_SIZE`,
//! the most the ESAPI sends or takes -- nor asks the channel for a byte
//! past the size it declared. A channel that ends before the message, or a
//! size out of those bounds, is a [`Malformed`] message, named; [`read`]
//! reads one whole from a stream.
//!
//! ```
//! use atomos_tss2::transport::{Malformed, read};
//!
//! // TPM_ST_NO_SESSIONS, ten bytes, TPM_RC_SUCCESS: a response alone.
//! let answer = [0x80, 0x01, 0, 0, 0, 10, 0, 0, 0, 0];
//! assert_eq!(read(&mut &answer[..]), Ok(answer.to_vec()));
//! // The same header, the channel ending after seven of its bytes.
//! assert_eq!(
//!     read(&mut &answer[..7]).map_err(|fault| fault.to_string()),
//!     Err("the answer: the channel ended after 7 of its bytes".to_owned())
//! );
//! # let _ = Malformed::Closed;
//! ```

use std::io::{ErrorKind, Read as _, Write as _};
use std::os::fd::{AsFd as _, BorrowedFd};

use crate::Transmission;

/// The size of a message's header: its tag, its size and its code.
const HEADER: usize = 10;

/// Where a message's size stands in its header.
const SIZE: core::ops::Range<usize> = 2..6;

atomos_error::error! {
    /// What went wrong with a message of TPM 2.0 as it came, in the words of its
    /// own header.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Malformed {
        /// The channel ended before the first byte of the message: the TPM, or
        /// the emulator, closed its end.
        #[error("no byte of the message came")]
        Closed,
        /// The channel ended within the message: a partial read, of so many
        /// bytes, that nothing completes.
        #[error("the channel ended after {after} of its bytes")]
        Partial {
            /// The bytes that came.
            after: usize,
        },
        /// A size shorter than the header it is read from.
        #[error("a size of {declared} bytes, shorter than its own header of 10")]
        Short {
            /// The size the header declared.
            declared: u32,
        },
        /// A size beyond the most a message may be: a response longer than the
        /// ESAPI asked for, refused before a byte of its body is read.
        #[error("a size of {declared} bytes, beyond the {most} a message may be")]
        Longer {
            /// The size the header declared.
            declared: u32,
            /// The most a message may be.
            most: usize,
        },
        /// Bytes past the size the header declared, where a message was handed
        /// whole: a command longer than it says.
        #[error("{length} bytes, where its size says {declared}")]
        Beyond {
            /// The size the header declared.
            declared: u32,
            /// The bytes handed.
            length: usize,
        },
    }
}

/// A message of TPM 2.0 taken in as a channel hands it: whole once its
/// bytes are as many as its header declared.
#[derive(Clone)]
pub struct Message {
    /// Its bytes, [`Message::MOST`] of them, the first `held` the message's.
    bytes: Box<[u8; Message::MOST]>,
    /// How many bytes came.
    held: usize,
}

impl core::fmt::Debug for Message {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        out.debug_struct("Message")
            .field("held", &self.held)
            .finish_non_exhaustive()
    }
}

impl Default for Message {
    fn default() -> Self {
        Self::new()
    }
}

/// Where a message stands after bytes came.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Progress {
    /// More of it is to come.
    More,
    /// It is whole.
    Whole,
}

impl Message {
    /// The most a message may be: tpm2-tss's `TPM2_MAX_RESPONSE_SIZE`, and
    /// its `TPM2_MAX_COMMAND_SIZE`, the buffer the ESAPI sends a command
    /// from and takes a response into.
    pub const MOST: usize = 4096;

    /// A message of which nothing came yet.
    #[must_use]
    pub fn new() -> Self {
        Self {
            bytes: Box::new([0; Self::MOST]),
            held: 0,
        }
    }

    /// The size its header declared, where as much of it came.
    fn declared(&self) -> Option<u32> {
        let size = self.bytes.get(SIZE).filter(|_| self.held >= SIZE.end)?;
        Some(u32::from_be_bytes(<[u8; 4]>::try_from(size).ok()?))
    }

    /// How many bytes it still wants: up to its size's end until the size
    /// came, then up to the size -- never a byte past either, so that the
    /// channel is asked for the message's bytes alone, and a size out of
    /// its bounds is refused at the same byte however the bytes came.
    fn wanted(&self) -> usize {
        let end = self.declared().map_or(SIZE.end, |declared| {
            usize::try_from(declared)
                .unwrap_or(Self::MOST)
                .clamp(HEADER, Self::MOST)
        });
        end.saturating_sub(self.held)
    }

    /// The place the channel's next bytes are read into: as many as the
    /// message still wants.
    pub fn room(&mut self) -> &mut [u8] {
        let end = self.held.saturating_add(self.wanted());
        self.bytes.get_mut(self.held..end).unwrap_or_default()
    }

    /// `count` bytes read into [`Message::room`]: whether it is whole now,
    /// or wants more.
    ///
    /// # Errors
    ///
    /// [`Malformed::Closed`] and [`Malformed::Partial`] where no byte came
    /// (the channel's end); [`Malformed::Short`] and [`Malformed::Longer`]
    /// for a size out of its bounds, as soon as the header says it.
    pub fn took(&mut self, count: usize) -> Result<Progress, Malformed> {
        if count == 0 {
            return Err(match self.held {
                0 => Malformed::Closed,
                after => Malformed::Partial { after },
            });
        }
        self.held = self.held.saturating_add(count.min(self.wanted()));
        let Some(declared) = self.declared() else {
            return Ok(Progress::More);
        };
        let size = usize::try_from(declared).unwrap_or(usize::MAX);
        if size < HEADER {
            return Err(Malformed::Short { declared });
        }
        if size > Self::MOST {
            return Err(Malformed::Longer {
                declared,
                most: Self::MOST,
            });
        }
        Ok(if self.held == size {
            Progress::Whole
        } else {
            Progress::More
        })
    }

    /// The bytes that came.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        self.bytes.get(..self.held).unwrap_or_default()
    }

    /// `bytes`, whole as they are: a command as the ESAPI hands it over.
    ///
    /// # Errors
    ///
    /// [`Malformed`] as [`Message::took`] says it, [`Malformed::Partial`]
    /// where the bytes end before their size, and [`Malformed::Beyond`]
    /// where they go on past it.
    pub fn whole(bytes: &[u8]) -> Result<Self, Malformed> {
        let mut message = Self::new();
        let mut left = bytes;
        loop {
            let room = message.room();
            let count = room.len().min(left.len());
            let (now, later) = left.split_at(count);
            room.get_mut(..count)
                .unwrap_or_default()
                .copy_from_slice(now);
            left = later;
            if message.took(count)? == Progress::Whole {
                return match message.declared() {
                    Some(declared) if !left.is_empty() => Err(Malformed::Beyond {
                        declared,
                        length: bytes.len(),
                    }),
                    _ => Ok(message),
                };
            }
        }
    }
}

atomos_error::error! {
    /// What kept a command from its answer: the channel, or the message.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Fault {
        /// The device or the emulator could not be opened or connected to.
        #[error("{at} could not be reached: {said}")]
        Unreached {
            /// The device's path, or the emulator's address.
            at: String,
            /// What the kernel answered, as its kind.
            kind: ErrorKind,
            /// What the kernel answered, in its words.
            said: String,
        },
        /// The command could not be written whole.
        #[error("the command could not be sent: {said}")]
        Unsent {
            /// What the kernel answered, as its kind.
            kind: ErrorKind,
            /// What the kernel answered, in its words.
            said: String,
        },
        /// The answer could not be read.
        #[error("the answer could not be read: {said}")]
        Unread {
            /// What the kernel answered, as its kind.
            kind: ErrorKind,
            /// What the kernel answered, in its words.
            said: String,
        },
        /// The command the ESAPI handed over is no whole message.
        #[error("the command: {0}")]
        Command(Malformed),
        /// The answer is no whole message.
        #[error("the answer: {0}")]
        Answer(Malformed),
        /// A callback the ESAPI called out of the order TCG's TCTI specification
        /// gives them: a command while another waits for its answer, an answer
        /// asked with no command sent.
        #[error("{0} called out of its order")]
        Sequence(&'static str),
        /// A callback panicked; the panic is resumed where the call that called
        /// it back returns.
        #[error("a callback of the transport panicked")]
        Panicked,
    }
}

impl Fault {
    /// `error`'s kind and its text: the one place an error of the kernel's
    /// becomes a fault's text. The binding links no `atomos_error` (decision
    /// 0200's row of `atomos-tss2`); an error `open`, `connect`, `read` or
    /// `write` answers is the kernel's number, whose text is the whole of
    /// it -- no cause under it.
    fn told(error: &std::io::Error) -> (ErrorKind, String) {
        (error.kind(), error.to_string())
    }

    /// `error`, of the step `made` names, as the fault it is.
    fn of(made: fn(ErrorKind, String) -> Self, error: &std::io::Error) -> Self {
        let (kind, said) = Self::told(error);
        made(kind, said)
    }

    /// An [`Fault::Unreached`] at `at`, by `error`.
    fn unreached(at: String, error: &std::io::Error) -> Self {
        let (kind, said) = Self::told(error);
        Self::Unreached { at, kind, said }
    }

    /// An [`Fault::Unsent`].
    fn unsent(kind: ErrorKind, said: String) -> Self {
        Self::Unsent { kind, said }
    }

    /// An [`Fault::Unread`].
    fn unread(kind: ErrorKind, said: String) -> Self {
        Self::Unread { kind, said }
    }
}

/// One message read whole from `source`, asked for no byte past it.
///
/// # Errors
///
/// [`Fault::Answer`] where the message is malformed or the source ends
/// within it; [`Fault::Unread`] where reading fails, of the error's kind,
/// `WouldBlock` where the source would wait before the message is whole (an
/// interrupted read is made again).
pub fn read(source: &mut impl std::io::Read) -> Result<Vec<u8>, Fault> {
    let mut message = Message::new();
    match read_on(&mut message, source)? {
        Progress::Whole => Ok(message.bytes().to_vec()),
        Progress::More => Err(Fault::Unread {
            kind: ErrorKind::WouldBlock,
            said: format!(
                "the source would wait after {} of the message's bytes",
                message.held
            ),
        }),
    }
}

/// `message` read on from `source` until it is whole -- the one step both
/// [`read`] and a transport's receive take --, or, where the source would
/// have to wait and may not (it answers `WouldBlock`, and that alone), not
/// yet: what came is kept in `message`, for the next call to read on. An
/// interrupted read is made again; any other error, `TimedOut` too, is the
/// fault [`Fault::Unread`] of its kind.
fn read_on(message: &mut Message, source: &mut impl std::io::Read) -> Result<Progress, Fault> {
    loop {
        let count = match source.read(message.room()) {
            Ok(count) => count,
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) if error.kind() == ErrorKind::WouldBlock => return Ok(Progress::More),
            Err(error) => return Err(Fault::of(Fault::unread, &error)),
        };
        if message.took(count).map_err(Fault::Answer)? == Progress::Whole {
            return Ok(Progress::Whole);
        }
    }
}

/// Whether a write of `count` bytes took a command of `length` whole, as a
/// device takes a command in one write or not at all.
fn whole(count: usize, length: usize) -> Result<(), Fault> {
    if count == length {
        Ok(())
    } else {
        Err(Fault::Unsent {
            kind: ErrorKind::WriteZero,
            said: format!("{count} of the command's {length} bytes written"),
        })
    }
}

/// The open way to a TPM.
enum Channel {
    /// A character device, opened read-write: each command one write, its
    /// response read after it.
    Device(std::fs::File),
    /// `swtpm`'s commands' port: a connection for each command, closed once
    /// its response is read, since the emulator serves one connection at a
    /// time and another program -- `tpm2-tools` in a test -- asks it
    /// between the commands of a context.
    #[cfg(feature = "tpm-emulator")]
    Swtpm {
        /// The emulator's host.
        host: String,
        /// Its commands' port.
        port: u16,
        /// The connection of the command under way.
        connection: Option<std::net::TcpStream>,
    },
}

impl Channel {
    /// The channel `transmission` names, opened where it is a device. An
    /// emulator is connected to once and let go at once: one that does not
    /// serve is unreached as the context opens, as a device missing is --
    /// and as the context opened before, through tpm2-tss's loader --, not
    /// at its first command.
    fn opened(transmission: &Transmission) -> Result<Self, Fault> {
        match transmission {
            Transmission::Device(path) => std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(path)
                .map(Self::Device)
                .map_err(|error| Fault::unreached(path.clone(), &error)),
            #[cfg(feature = "tpm-emulator")]
            Transmission::Swtpm { host, port } => {
                std::net::TcpStream::connect((host.as_str(), *port))
                    .map_err(|error| Fault::unreached(format!("{host}:{port}"), &error))?;
                Ok(Self::Swtpm {
                    host: host.clone(),
                    port: *port,
                    connection: None,
                })
            }
        }
    }

    /// `command` sent: written in one write to a device, which takes a
    /// command whole or not at all, or to the emulator over a connection
    /// made for it.
    fn sent(&mut self, command: &[u8]) -> Result<(), Fault> {
        match self {
            Self::Device(device) => match device.write(command) {
                Ok(count) => whole(count, command.len()),
                Err(error) => Err(Fault::of(Fault::unsent, &error)),
            },
            #[cfg(feature = "tpm-emulator")]
            Self::Swtpm {
                host,
                port,
                connection,
            } => {
                let mut connected = std::net::TcpStream::connect((host.as_str(), *port))
                    .map_err(|error| Fault::unreached(format!("{host}:{port}"), &error))?;
                connected
                    .write_all(command)
                    .map_err(|error| Fault::of(Fault::unsent, &error))?;
                *connection = Some(connected);
                Ok(())
            }
        }
    }

    /// The descriptor the answer comes on, where one is open.
    #[cfg_attr(
        not(feature = "tpm-emulator"),
        expect(
            clippy::unnecessary_wraps,
            reason = "only the emulator's connection may be closed: a device's descriptor is always open"
        )
    )]
    fn descriptor(&self) -> Option<BorrowedFd<'_>> {
        match self {
            Self::Device(device) => Some(device.as_fd()),
            #[cfg(feature = "tpm-emulator")]
            Self::Swtpm { connection, .. } => connection.as_ref().map(|open| open.as_fd()),
        }
    }

    /// Its reads made to wait for the answer, or not at all. A device
    /// waits for nothing either way: the kernel transmits a command written
    /// to a descriptor opened blocking within the write (Linux's
    /// `tpm_common_write`), so that the response is whole before the write
    /// returns and a read of it never waits. The emulator's connection is
    /// read blocking, or not blocking -- `WouldBlock` where nothing came.
    #[cfg_attr(
        not(feature = "tpm-emulator"),
        expect(
            unused_variables,
            clippy::unnecessary_wraps,
            reason = "only the emulator's connection is read without waiting, and only its setting fails"
        )
    )]
    fn waiting(&mut self, wait: Wait) -> Result<(), std::io::Error> {
        match self {
            Self::Device(_) => Ok(()),
            #[cfg(feature = "tpm-emulator")]
            Self::Swtpm { connection, .. } => connection
                .as_mut()
                .map_or(Ok(()), |open| open.set_nonblocking(wait == Wait::Not)),
        }
    }

    /// Bytes of the answer read into `room`: how many, none at the
    /// channel's end. A device's answer may be read in parts, as the
    /// framing asks for it -- the header, then the rest: Linux's
    /// `tpm_common_read` hands at most `room`'s length and keeps the rest
    /// of the response, at the file's offset, for the next read (partial
    /// reads, Linux 4.19 on); a read with no response left answers none,
    /// which the framing names ([`Malformed::Closed`],
    /// [`Malformed::Partial`]).
    fn received(&mut self, room: &mut [u8]) -> Result<usize, std::io::Error> {
        match self {
            Self::Device(device) => device.read(room),
            #[cfg(feature = "tpm-emulator")]
            Self::Swtpm { connection, .. } => {
                connection.as_mut().map_or(Ok(0), |open| open.read(room))
            }
        }
    }

    /// The answer read whole: the emulator's connection closed.
    #[cfg_attr(
        not(feature = "tpm-emulator"),
        expect(
            clippy::unused_self,
            reason = "only the emulator's connection is closed once its answer is read"
        )
    )]
    fn answered(&mut self) {
        #[cfg(feature = "tpm-emulator")]
        if let Self::Swtpm { connection, .. } = self {
            *connection = None;
        }
    }
}

/// Where the exchange of a command stands (TCG's TCTI specification: a
/// command is sent, then its response received).
enum State {
    /// Ready for a command.
    Ready,
    /// A command sent, its response coming in.
    Sent(Message),
    /// The response whole, not yet handed over: its size was asked, or the
    /// buffer it was asked into was too short.
    Received(Message),
}

/// What a receive answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Received {
    /// The response, of so many bytes, handed over.
    Handed(usize),
    /// The response is so many bytes, and kept: its size was asked, or the
    /// buffer was too short for it.
    Kept(usize),
    /// The timeout passed before the response was whole; what came is
    /// kept.
    Later,
}

/// A transmission interface's state and channel: what its callbacks act on.
pub(crate) struct Transport {
    /// The channel, or the fault that closed it -- a fault of the channel
    /// or of a message, or the finalisation --, which every later call
    /// answers: a transport is never mended, its context is opened anew.
    channel: Result<Channel, Fault>,
    /// Where the exchange stands.
    state: State,
    /// The fault it answered since the context last asked, which the
    /// context names a failed call's cause by.
    fault: Option<Fault>,
}

impl Transport {
    /// The transport `transmission` names, its device opened.
    pub(crate) fn opened(transmission: &Transmission) -> Result<Self, Fault> {
        Ok(Self {
            channel: Ok(Channel::opened(transmission)?),
            state: State::Ready,
            fault: None,
        })
    }

    /// A transport over `device`, a descriptor a test stands where a device
    /// would.
    #[cfg(test)]
    pub(crate) fn over(device: std::fs::File) -> Self {
        Self {
            channel: Ok(Channel::Device(device)),
            state: State::Ready,
            fault: None,
        }
    }

    /// The fault it answered since the last time this was asked, taken.
    pub(crate) fn answered(&mut self) -> Option<Fault> {
        self.fault.take()
    }

    /// `fault` kept as the one answered, and answered.
    fn failed<T>(&mut self, fault: Fault) -> Result<T, Fault> {
        self.fault = Some(fault.clone());
        Err(fault)
    }

    /// `fault` kept and answered, the channel closed by it: nothing after
    /// it is sent.
    fn broken<T>(&mut self, fault: Fault) -> Result<T, Fault> {
        self.channel = Err(fault.clone());
        self.state = State::Ready;
        self.failed(fault)
    }

    /// `command` sent.
    pub(crate) fn transmit(&mut self, command: &[u8]) -> Result<(), Fault> {
        if !matches!(self.state, State::Ready) {
            return self.failed(Fault::Sequence("transmit"));
        }
        if let Err(malformed) = Message::whole(command) {
            return self.failed(Fault::Command(malformed));
        }
        let sent = match &mut self.channel {
            Ok(channel) => channel.sent(command),
            Err(closed) => Err(closed.clone()),
        };
        match sent {
            Ok(()) => {
                self.state = State::Sent(Message::new());
                Ok(())
            }
            Err(fault) => self.broken(fault),
        }
    }

    /// The response, into `into` where it is given and long enough, read
    /// waiting for it, or not.
    pub(crate) fn receive(
        &mut self,
        into: Option<&mut [u8]>,
        wait: Wait,
    ) -> Result<Received, Fault> {
        let message = match core::mem::replace(&mut self.state, State::Ready) {
            State::Ready => {
                let fault = self.closed().unwrap_or(Fault::Sequence("receive"));
                return self.failed(fault);
            }
            State::Received(message) => message,
            State::Sent(message) => match self.read(message, wait) {
                Ok(Some(message)) => message,
                Ok(None) => return Ok(Received::Later),
                Err(fault) => return self.broken(fault),
            },
        };
        let length = message.bytes().len();
        if let Some(place) = into.and_then(|into| into.get_mut(..length)) {
            place.copy_from_slice(message.bytes());
            Ok(Received::Handed(length))
        } else {
            self.state = State::Received(message);
            Ok(Received::Kept(length))
        }
    }

    /// `message` read on from the channel until it is whole -- or, where
    /// the channel would have to wait and may not, none, what came kept for
    /// the next receive. A channel that would not wait where it was asked
    /// to is a fault, not asked again: the ESAPI would ask it again at once,
    /// as long as it answered so.
    fn read(&mut self, mut message: Message, wait: Wait) -> Result<Option<Message>, Fault> {
        let channel = self.channel.as_mut().map_err(|closed| closed.clone())?;
        let mut waiting = Waiting { channel, wait };
        match (read_on(&mut message, &mut waiting)?, wait) {
            (Progress::Whole, _) => {
                waiting.channel.answered();
                Ok(Some(message))
            }
            (Progress::More, Wait::Not) => {
                self.state = State::Sent(message);
                Ok(None)
            }
            (Progress::More, Wait::Block) => Err(Fault::Unread {
                kind: ErrorKind::WouldBlock,
                said: format!(
                    "the channel would not wait, asked to, after {} of the answer's bytes",
                    message.held
                ),
            }),
        }
    }

    /// The fault that closed the channel, where one did.
    fn closed(&self) -> Option<Fault> {
        self.channel.as_ref().err().cloned()
    }

    /// The descriptor a caller waits on for the response: the device's,
    /// or the emulator's connection while a command is under way.
    pub(crate) fn descriptor(&self) -> Option<BorrowedFd<'_>> {
        self.channel.as_ref().ok().and_then(Channel::descriptor)
    }

    /// Whether a command may be sent now: a locality is set only between
    /// commands, and never once the channel is closed.
    pub(crate) fn ready(&mut self, call: &'static str) -> Result<(), Fault> {
        if let Some(closed) = self.closed() {
            self.failed(closed)
        } else if matches!(self.state, State::Ready) {
            Ok(())
        } else {
            self.failed(Fault::Sequence(call))
        }
    }

    /// The transport finalised: its channel closed, every later call
    /// refused.
    pub(crate) fn finalised(&mut self) {
        self.channel = Err(Fault::Sequence("a call after the finalisation"));
        self.state = State::Ready;
    }

    /// A callback's panic, kept as the fault its call answered.
    pub(crate) fn panicked(&mut self) {
        self.fault = Some(Fault::Panicked);
    }
}

/// Whether a receive may wait for the response.
///
/// TCG's TCTI specification gives `receive` a timeout: -1
/// (`TSS2_TCTI_TIMEOUT_BLOCK`), as long as it takes, or so many
/// milliseconds. The ESAPI's synchronous calls, the only ones this binding
/// makes -- it binds no `Esys_SetTimeout` and no `_Async` half --, always
/// ask with -1. Any other timeout is taken as one that may not wait at
/// all, which never waits longer than it asks: a timeout waited out would
/// need a wait until a deadline of the transport's own, which decision 0149
/// leaves to the event loop and `atomos_syscall::event::poll_until` and
/// decision 0279 section 2 refuses a second of, or a socket's own timeout,
/// which CONTRIBUTING's rule 38 leaves to `atomos_cryptography`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Wait {
    /// As long as it takes.
    Block,
    /// Not at all: what has come is read, and the rest kept for later.
    Not,
}

impl Wait {
    /// The wait a receive's `timeout` asks: as long as it takes where it is
    /// negative -- -1, `TSS2_TCTI_TIMEOUT_BLOCK`, and any other below zero,
    /// as `poll(2)` takes one --, else none.
    pub(crate) fn within(timeout: i32) -> Self {
        if timeout < 0 { Self::Block } else { Self::Not }
    }
}

/// A channel read waiting, or not.
struct Waiting<'a> {
    /// The channel.
    channel: &'a mut Channel,
    /// Whether a read may wait.
    wait: Wait,
}

impl std::io::Read for Waiting<'_> {
    fn read(&mut self, room: &mut [u8]) -> Result<usize, std::io::Error> {
        self.channel.waiting(self.wait)?;
        self.channel.received(room)
    }
}

#[cfg(test)]
mod tests;
