// SPDX-License-Identifier: Apache-2.0

//! A Varlink connection over a Unix stream socket that does not wait: the
//! bytes that came, cut into messages at their NUL by the one
//! [`Framer`], each with the descriptors that came with it; and the
//! messages to send, each with its descriptors, sent as far as the socket
//! takes them.
//!
//! **Descriptors beside a message** (`SCM_RIGHTS`, unix(7)), as systemd's
//! own Varlink passes them: a message sent with descriptors is sent alone,
//! in a write of its own, and its descriptors with its first byte. The
//! kernel hands descriptors to the read that takes the bytes of the write
//! they came with, and ends that read after them; a read may begin with
//! the end of earlier messages, never with a later write's bytes. So the
//! descriptors of a read belong to the last message that begins in it,
//! and to no other: a read with descriptors and no message beginning in it
//! is a peer that did not send them so, and ends the connection.
//!
//! **Bounds.** The framer's ([`crate::framer`]): a message is at most the
//! connection's limit long, NUL not counted, and refused before it is held
//! whole; messages sent ahead of their answers are held up to
//! [`AHEAD`](crate::framer::AHEAD) times the limit in all, and more ends
//! the connection: a peer is never read without bound. At most
//! [`MAX_DESCRIPTORS`] descriptors wait at once. A connection told to take
//! no descriptors refuses any, and is ended -- their copies closed.
//!
//! **Descriptors the kernel cut** (`MSG_CTRUNC`: the process could open no
//! more) end the connection, unless it was told to mark them
//! ([`Descriptors::Marked`]): then the message they came with is read
//! marked ([`Received::cut`]), with what of them was handed over, and the
//! connection goes on -- for a peer whose messages each stand alone, so
//! that the exhaustion costs the one message, not every later one.

use std::collections::VecDeque;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;

use atomos_secret::Buffer;
use atomos_syscall::event::PollFlags;
use atomos_syscall::io::retry_on_intr;
use atomos_syscall::net::{MAX_DESCRIPTORS, RecvFlags, SendFlags};
use atomos_syscall_process::Errno;

use crate::framer::{self, Framer};
use crate::message::{self, Message};

/// How much one read takes at most.
const CHUNK: usize = 16 * 1024;

/// Whether a connection takes descriptors beside its messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Descriptors {
    /// It refuses any.
    Refused,
    /// It takes them.
    Taken,
    /// It takes them, and marks the message whose descriptors the kernel
    /// cut rather than ending.
    Marked,
}

/// What a read found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Filled {
    /// Bytes came.
    Read,
    /// Nothing is there now.
    Waiting,
    /// The peer ended the connection, between two messages.
    Ended,
}

/// A message read, with the descriptors that came with it.
#[derive(Debug)]
pub struct Received {
    /// The message.
    pub message: Message,
    /// Its descriptors, in the order they were sent.
    pub descriptors: Vec<OwnedFd>,
    /// Whether the kernel cut descriptors that came with it: only on a
    /// connection that marks them ([`Descriptors::Marked`]).
    pub cut: bool,
}

atomos_error::error! {
    /// Why a connection failed: each ends it.
    #[derive(Debug)]
    pub enum Error {
        /// The socket failed.
        #[error("the connection's socket failed")]
        Socket(#[source] Errno),
        /// A message longer than the connection takes, or more sent ahead of
        /// its answers than it holds.
        #[error(transparent)]
        Framing(#[from] framer::Error),
        /// A message that could not be read.
        #[error("a message could not be read")]
        Message(#[source] message::Error),
        /// Descriptors where the connection takes none.
        #[error("descriptors came where none are taken")]
        Descriptors,
        /// Descriptors that came with no message's beginning.
        #[error("descriptors came with no message's first byte")]
        Misplaced,
        /// More descriptors than wait at once.
        #[error("more than {MAX_DESCRIPTORS} descriptors came to wait at once")]
        TooManyDescriptors,
        /// The kernel had more descriptors than it handed over.
        #[error("descriptors that came were cut by the kernel")]
        DescriptorsCut,
        /// The peer ended the connection in the middle of a message.
        #[error("the peer ended the connection in the middle of a message")]
        EndedInMessage,
        /// The peer ended the connection.
        #[error("the peer ended the connection")]
        Ended,
        /// What was waited for did not come in time.
        #[error("no answer came within {0:?}")]
        TimedOut(std::time::Duration),
        /// A call came where a reply was awaited, or a reply where a call.
        #[error("a {0} came where none is answered")]
        Unexpected(&'static str),
    }
}

impl atomos_error::Sided for Error {
    /// The peer's for everything it sent, sent wrongly or left unsent: a
    /// message too long, unreadable or out of turn, descriptors where none
    /// are taken or more than a read holds -- the kernel cuts what a peer
    /// sends beyond a read's room, so a cut is the peer's too -- the
    /// connection ended, or nothing in time. The socket's own failure is
    /// the peer's where the peer ended the connection under it (`EPIPE`,
    /// `ECONNRESET`), the program's own otherwise.
    fn side(&self) -> atomos_error::Side {
        match self {
            Self::Socket(errno) => atomos_error::Side::of_stream(&std::io::Error::from(*errno)),
            Self::Framing(_)
            | Self::Message(_)
            | Self::Descriptors
            | Self::Misplaced
            | Self::TooManyDescriptors
            | Self::DescriptorsCut
            | Self::EndedInMessage
            | Self::Ended
            | Self::TimedOut(_)
            | Self::Unexpected(_) => atomos_error::Side::Peer,
        }
    }
}

/// A message's bytes, its NUL last.
#[derive(Debug)]
enum Wire {
    /// A call or a reply that carries no secret, in ordinary memory.
    Plain(Vec<u8>),
    /// A call that carries a secret ([`message::secret_call`]): in secret
    /// memory, wiped when it goes.
    Secret(Buffer),
}

impl Wire {
    /// The bytes.
    fn bytes(&self) -> &[u8] {
        match self {
            Self::Plain(bytes) => bytes,
            Self::Secret(frame) => frame.expose_secret(),
        }
    }
}

/// A message to send, and how far it is sent.
#[derive(Debug)]
struct Outgoing {
    /// Its bytes.
    bytes: Wire,
    /// How many of them are sent.
    sent: usize,
    /// Its descriptors, until its first byte is sent.
    descriptors: Vec<OwnedFd>,
}

/// One connection.
#[derive(Debug)]
pub struct Connection {
    stream: UnixStream,
    descriptors_taken: Descriptors,
    /// The bytes read and not yet taken as messages.
    framer: Framer,
    /// The descriptors waiting, each with the place in the stream of the
    /// first byte of the message they came with, and whether the kernel cut
    /// some of them.
    waiting: VecDeque<(u64, Vec<OwnedFd>, bool)>,
    output: VecDeque<Outgoing>,
    queued: usize,
}

impl Connection {
    /// A connection over `stream`, its messages at most `limit` bytes
    /// long. The stream is never waited on: each read and write asks the
    /// kernel not to wait (`MSG_DONTWAIT`), whatever the socket's own mode.
    #[must_use]
    pub fn new(stream: UnixStream, limit: usize, taken: Descriptors) -> Self {
        Self {
            stream,
            descriptors_taken: taken,
            framer: Framer::new(limit),
            waiting: VecDeque::new(),
            output: VecDeque::new(),
            queued: 0,
        }
    }

    /// One read of what came, as much as a message may still need.
    ///
    /// # Errors
    ///
    /// [`Error`], each of which ends the connection.
    pub fn fill(&mut self) -> Result<Filled, Error> {
        let room = self.framer.room()?.min(CHUNK);
        let mut chunk = vec![0; room];
        let received = match retry_on_intr(|| {
            atomos_syscall::net::recvmsg(&self.stream, &mut chunk, RecvFlags::DONTWAIT)
        }) {
            Err(Errno::AGAIN) => return Ok(Filled::Waiting),
            Err(error) => return Err(Error::Socket(error)),
            Ok(received) => received,
        };
        if received.descriptors_cut && self.descriptors_taken != Descriptors::Marked {
            return Err(Error::DescriptorsCut);
        }
        if !received.descriptors.is_empty() && self.descriptors_taken == Descriptors::Refused {
            return Err(Error::Descriptors);
        }
        let length = received.length.min(room);
        if length == 0 {
            // Between two messages where nothing follows the last one's
            // end: what came whole is still there to be taken.
            return if self.framer.between_messages() {
                Ok(Filled::Ended)
            } else {
                Err(Error::EndedInMessage)
            };
        }
        // The place of the last message that begins in this read: its
        // descriptors' message.
        let begins = self.framer.push(&chunk[..length])?;
        if !received.descriptors.is_empty() || received.descriptors_cut {
            let place = begins.ok_or(Error::Misplaced)?;
            let held: usize = self
                .waiting
                .iter()
                .map(|(_, descriptors, _)| descriptors.len())
                .sum();
            if held + received.descriptors.len() > MAX_DESCRIPTORS {
                return Err(Error::TooManyDescriptors);
            }
            self.waiting
                .push_back((place, received.descriptors, received.descriptors_cut));
        }
        Ok(Filled::Read)
    }

    /// The next message read whole, with its descriptors; none where its
    /// end has not come yet.
    ///
    /// # Errors
    ///
    /// [`Error::Framing`] and [`Error::Message`].
    pub fn received(&mut self) -> Result<Option<Received>, Error> {
        let Some(framed) = self.framer.pop()? else {
            return Ok(None);
        };
        let message = message::read(&framed.message).map_err(Error::Message)?;
        let mut descriptors = Vec::new();
        let mut cut = false;
        if self
            .waiting
            .front()
            .is_some_and(|(place, _, _)| *place == framed.place)
            && let Some((_, theirs, theirs_cut)) = self.waiting.pop_front()
        {
            descriptors = theirs;
            cut = theirs_cut;
        }
        Ok(Some(Received {
            message,
            descriptors,
            cut,
        }))
    }

    /// How many bytes the messages taken so far were on the wire, each's
    /// NUL among them: what a reader bounds a peer's answers by.
    #[must_use]
    pub const fn consumed(&self) -> u64 {
        self.framer.consumed()
    }

    /// Whether a message read whole waits to be taken.
    #[must_use]
    pub fn holds_message(&self) -> bool {
        self.framer.holds_message()
    }

    /// `message` -- a call's or a reply's JSON, without its NUL -- queued to
    /// be sent with `descriptors`, which are closed here once sent.
    pub fn send(&mut self, message: &[u8], descriptors: Vec<OwnedFd>) {
        let mut bytes = Vec::with_capacity(message.len() + 1);
        bytes.extend_from_slice(message);
        bytes.push(0);
        self.enqueue(Wire::Plain(bytes), descriptors);
    }

    /// `frame` -- a call that carries a secret, [`message::secret_call`]'s
    /// -- queued to be sent with `descriptors`, its bytes kept in the
    /// secret memory they were written into until they are sent and wiped.
    pub fn send_secret(&mut self, mut frame: Buffer, descriptors: Vec<OwnedFd>) {
        frame.push(0);
        self.enqueue(Wire::Secret(frame), descriptors);
    }

    /// `bytes` queued with `descriptors`.
    fn enqueue(&mut self, bytes: Wire, descriptors: Vec<OwnedFd>) {
        self.queued += bytes.bytes().len();
        self.output.push_back(Outgoing {
            bytes,
            sent: 0,
            descriptors,
        });
    }

    /// Sends what is queued as far as the socket takes it, and says
    /// whether all of it is sent.
    ///
    /// # Errors
    ///
    /// [`Error::Socket`], which ends the connection.
    pub fn flush(&mut self) -> Result<bool, Error> {
        while let Some(outgoing) = self.output.front_mut() {
            let borrowed: Vec<BorrowedFd<'_>> =
                outgoing.descriptors.iter().map(AsFd::as_fd).collect();
            let sent = match retry_on_intr(|| {
                atomos_syscall::net::sendmsg(
                    &self.stream,
                    &outgoing.bytes.bytes()[outgoing.sent..],
                    &borrowed,
                    SendFlags::NOSIGNAL | SendFlags::DONTWAIT,
                )
            }) {
                Err(Errno::AGAIN) => return Ok(false),
                Err(error) => return Err(Error::Socket(error)),
                Ok(sent) => sent,
            };
            drop(borrowed);
            // The descriptors went with the first byte: the kernel holds
            // its own copies, and these are closed.
            outgoing.descriptors.clear();
            outgoing.sent += sent;
            self.queued -= sent;
            if outgoing.sent == outgoing.bytes.bytes().len() {
                self.output.pop_front();
            }
        }
        Ok(true)
    }

    /// How many bytes wait to be sent.
    #[must_use]
    pub fn queued(&self) -> usize {
        self.queued
    }

    /// What a wait on the connection waits for (poll(2)): what comes on it,
    /// and, where anything waits to be sent, room to send it -- never room
    /// alone, or every wait would wake at once.
    #[must_use]
    pub fn interest(&self) -> PollFlags {
        if self.queued > 0 {
            PollFlags::IN | PollFlags::OUT
        } else {
            PollFlags::IN
        }
    }

    /// How many messages wait to be sent, one sent in part among them.
    #[must_use]
    pub fn queued_messages(&self) -> usize {
        self.output.len()
    }

    /// The connection after a reply to a call that asked to `upgrade`: the
    /// socket, and the bytes read past the last message taken -- the first
    /// of the protocol it carries from then on, which is no longer
    /// Varlink's. What is queued and not sent is dropped, and descriptors
    /// that came and were not taken are closed: the caller flushes first.
    #[must_use]
    pub fn upgraded(self) -> (UnixStream, Vec<u8>) {
        (self.stream, self.framer.into_held())
    }
}

/// The connection's socket, as the kernel knows it: who is at its other end
/// is `atomos-peer`'s to name (`User::of`, `Caller::of`, decision 0216), the one way
/// every service names a caller -- a Varlink connection says nothing of it.
impl AsFd for Connection {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.stream.as_fd()
    }
}
