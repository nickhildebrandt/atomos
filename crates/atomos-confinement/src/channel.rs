// SPDX-License-Identifier: Apache-2.0

//! A channel of records between two processes: a `SOCK_SEQPACKET` socket of
//! the Unix family (unix(7)), each record kept whole and in order, its
//! bound stated by the channel's owner, and descriptors beside a record
//! (`SCM_RIGHTS`). It is the one channel of atomos's processes: the
//! browser's seam (the seam protocol of roadmap M22.701, read by
//! `atomos-web-protocol`) and the framed channel between a confined helper
//! and its parent (decision 0350), each record read by one reader.
//!
//! What a peer sends is read as untrusted: a record longer than the bound
//! is refused as a breach -- the kernel says its whole length
//! (`MSG_TRUNC`), so it is never taken for a shorter one --, and so are a
//! record whose descriptors the control data could not hold
//! (`MSG_CTRUNC`), descriptors past the bound on them, and an empty
//! record, which no protocol of atomos sends and no sender here can send.
//! Both an empty record and the peer's end read as nothing; the socket's
//! state tells them apart, asked once without waiting: the end is a peer
//! hung up (`POLLRDHUP`, set for good once the peer is gone), an empty
//! record from a peer still there a breach, never taken for the end. A
//! peer that closed its end with a record of ours unread (`ECONNRESET`)
//! has ended too. A breach leaves the channel to its owner to end; nothing
//! is repaired. Every descriptor received is closed when the process
//! executes a program (`MSG_CMSG_CLOEXEC`).
//!
//! One end reads an empty record otherwise: a helper's end, as its parent
//! handed it at its start ([`Handed`], made by [`crate::helper::given`]
//! from descriptor 1 alone). Its peer is the parent that started it,
//! whose sends refuse an empty record ([`Channel::send`]), so nothing it
//! reads is an empty record but the end; and the helper's list of system
//! calls holds no `poll(2)` to ask (decision 0350 as amended 2026-12-31,
//! the coordinator's ruling of 2026-12-31 11:14; REQ-WEBPROTOCOL-8).
//!
//! A helper's messages are held to their kind on top of the record, in
//! one place ([`Frame::read`]): each side reads the other's messages by a
//! reader of the helper's own behind one trait, [`Messages`] -- the
//! longest message of the kind, a total reader of one message's bytes,
//! and the kinds of the descriptors a message carries:
//!
//! - one longer than its kind's longest is refused by its whole length
//!   before its reader reads a byte of it ([`Breach::Oversized`]);
//! - one whose descriptors the kernel cut is a breach
//!   ([`Breach::Truncated`]);
//! - one that does not read is refused with its reader's reason;
//! - one with another count of descriptors than its kind carries, or one
//!   of another kind of file, is a breach ([`Breach::Descriptors`],
//!   [`Breach::Kind`]).
//!
//! Every descriptor that came with a refused message is closed as the
//! frame is dropped. What a breach ends is the receiving side's: a parent
//! ends its helper ([`crate::parent`]), a helper ends its work
//! ([`crate::helper`]).

use std::fmt;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::time::Duration;

use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::fs::FileType;
use atomos_syscall::io::retry_on_intr;
use atomos_syscall::net::{
    AddressFamily, RecvFlags, SendFlags, SocketType, recvmsg, send, sendmsg, socketpair,
    sockopt::socket_type,
};
use atomos_syscall_process::Errno;

/// The most descriptors one record carries: the kernel's `SCM_MAX_FD`.
pub const MOST_DESCRIPTORS: usize = atomos_syscall::net::MAX_DESCRIPTORS;

/// The bounds of a helper's channel, both ways: 128 KiB, above every
/// helper's longest message -- each held to its own kind's longest where
/// it is read ([`Messages::LONGEST`]) -- and within what the kernel's
/// socket buffer holds of one record; and as many descriptors as the
/// kernel carries, each message's count held to its kind.
pub const FRAMED: Bounds = Bounds {
    bytes: 128 << 10,
    descriptors: MOST_DESCRIPTORS,
};

/// A channel's bounds: the most bytes and the most descriptors a record
/// carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounds {
    /// The most bytes of a record.
    pub bytes: usize,
    /// The most descriptors beside a record, at most [`MOST_DESCRIPTORS`].
    pub descriptors: usize,
}

/// One end of a channel of records.
#[derive(Debug)]
pub struct Channel {
    /// The socket.
    socket: OwnedFd,
    /// Its bounds.
    bounds: Bounds,
}

/// A record received: its bytes and the descriptors beside it, each owned.
#[derive(Debug)]
pub struct Record {
    /// The bytes.
    pub bytes: Vec<u8>,
    /// The descriptors, in the order they were sent.
    pub descriptors: Vec<OwnedFd>,
}

atomos_error::error! {
    /// Why a record was not sent or received.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Error {
        /// The kernel refused the call: [`Errno::AGAIN`] where the socket does
        /// not wait, `EPIPE` where the peer is gone.
        #[error("the channel's socket failed")]
        Kernel(#[source] Errno),
        /// The descriptor handed over is no `SOCK_SEQPACKET` socket.
        #[error("the descriptor is no SOCK_SEQPACKET socket")]
        NotRecords,
        /// The descriptor is no socket at all.
        #[error("the descriptor is no socket")]
        NotSocket,
        /// The channel's bound on descriptors is past what the kernel carries.
        #[error("a bound of {0} descriptors, more than the kernel carries with one record")]
        Bounds(usize),
        /// A record to send or one received that breaks the channel's bounds.
        #[error("a record that breaks the channel's bounds: {0}")]
        Breach(Breach),
    }
}

atomos_error::error! {
    /// How a record or a message breaks the channel, whatever its protocol.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Breach {
        /// A record longer than its bound, or a message than its kind's
        /// longest: as many bytes as the kernel said came.
        #[error("a message of {length} bytes came, longer than the {longest} its kind may be")]
        Oversized {
            /// Its length.
            length: usize,
            /// The longest it may be.
            longest: usize,
        },
        /// No bytes, from a peer still there.
        #[error("an empty record came from a peer still there")]
        Empty,
        /// More descriptors than the channel's bound.
        #[error("a record came with {0} descriptors, more than the channel carries")]
        TooManyDescriptors(usize),
        /// A record whose descriptors the kernel cut: more than the receiver
        /// may hold, which the kernel closed.
        #[error("a message came with more descriptors than the receiver may hold")]
        Truncated,
        /// A message with another count of descriptors than its kind carries.
        #[error("a message came with {came} descriptors, where its kind carries {expected}")]
        Descriptors {
            /// How many came.
            came: usize,
            /// How many its kind carries.
            expected: usize,
        },
        /// A descriptor of another kind of file than its message's kind says.
        #[error("a message's descriptor {index} is a {found}, where its kind carries a {expected}")]
        Kind {
            /// Which, counted from nought.
            index: usize,
            /// What it is.
            found: Kind,
            /// What its message's kind says.
            expected: Kind,
        },
    }
}

/// A kind of file, as a breach says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Kind(pub FileType);

impl fmt::Display for Kind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self.0 {
            FileType::RegularFile => "regular file",
            FileType::Directory => "folder",
            FileType::Symlink => "symbolic link",
            FileType::Fifo => "pipe",
            FileType::Socket => "socket",
            FileType::CharacterDevice => "character device",
            FileType::BlockDevice => "block device",
            FileType::Unknown => "file of no known kind",
        })
    }
}

/// The messages one side of a helper's channel reads -- a helper's
/// requests, or its answers -- as the helper's protocol states them.
pub trait Messages {
    /// The longest message of the kind, in bytes: a frame longer is
    /// refused before a byte of it is read.
    const LONGEST: usize;

    /// A message, as its reader reads it from the bytes it came in.
    type Message<'a>;

    /// Why a message does not read.
    type Malformed: std::error::Error + Send + Sync + 'static;

    /// The message `bytes` hold, at most [`Messages::LONGEST`] of them:
    /// total, every input answered.
    ///
    /// # Errors
    ///
    /// [`Messages::Malformed`] for bytes that are no message of the kind.
    fn read(bytes: &[u8]) -> Result<Self::Message<'_>, Self::Malformed>;

    /// The descriptors `message` carries beside it, the kind of each, in
    /// their order: none for a message of most kinds.
    fn descriptors(message: &Self::Message<'_>) -> &'static [FileType];
}

atomos_error::error! {
    /// Why a message was not received: the channel's failure, a breach of the
    /// channel, or a message that does not read.
    #[derive(Debug)]
    pub enum Fault<M> {
        /// The channel failed: what the kernel answered.
        Channel(#[source] Errno),
        /// The message breaks the channel.
        Breach(Breach),
        /// The message does not read.
        Malformed(#[source] M),
    }
}

impl<M> fmt::Display for Fault<M> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Channel(..) => formatter.write_str("the channel failed"),
            Self::Breach(breach) => write!(formatter, "{breach}"),
            Self::Malformed(..) => formatter.write_str("a message does not read"),
        }
    }
}

/// A message received and held to its kind, the descriptors that came
/// beside it in their order.
#[derive(Debug)]
pub struct Received<T> {
    /// The message.
    pub message: T,
    /// Its descriptors, each of the kind its message carries.
    pub descriptors: Vec<OwnedFd>,
}

/// One record as the kernel handed it into a buffer of its reader's, not
/// yet read: how long it was, what came beside it, and the bounds of the
/// channel it came on.
#[derive(Debug)]
pub struct Frame {
    /// The bytes it put into the buffer.
    length: usize,
    /// Its whole length, as the kernel said it.
    whole: usize,
    /// Its descriptors.
    descriptors: Vec<OwnedFd>,
    /// Whether the kernel cut its descriptors.
    cut: bool,
    /// The bounds of its channel.
    bounds: Bounds,
}

impl Frame {
    /// The frame, `buffer` holding the bytes it put, held to its channel's
    /// bounds -- as every record is --, then read as a message of `M` and
    /// held to it ([`Messages`]).
    ///
    /// # Errors
    ///
    /// [`Fault::Breach`] and [`Fault::Malformed`]; [`Fault::Channel`]
    /// where the kernel does not say a descriptor's kind. The descriptors
    /// that came are closed.
    pub fn read<M: Messages>(
        self,
        buffer: &[u8],
    ) -> Result<Received<M::Message<'_>>, Fault<M::Malformed>> {
        if let Some(breach) = breach(self.bounds, self.whole, self.descriptors.len(), self.cut) {
            return Err(Fault::Breach(breach));
        }
        if self.whole > M::LONGEST || self.whole > self.length {
            return Err(Fault::Breach(Breach::Oversized {
                length: self.whole,
                longest: M::LONGEST,
            }));
        }
        let bytes = buffer.get(..self.length).unwrap_or(buffer);
        let message = M::read(bytes).map_err(Fault::Malformed)?;
        let expected = M::descriptors(&message);
        if expected.len() != self.descriptors.len() {
            return Err(Fault::Breach(Breach::Descriptors {
                came: self.descriptors.len(),
                expected: expected.len(),
            }));
        }
        for (index, (descriptor, &expected)) in self.descriptors.iter().zip(expected).enumerate() {
            let found = kind_of(descriptor).map_err(Fault::Channel)?;
            if found != expected {
                return Err(Fault::Breach(Breach::Kind {
                    index,
                    found: Kind(found),
                    expected: Kind(expected),
                }));
            }
        }
        Ok(Received {
            message,
            descriptors: self.descriptors,
        })
    }
}

/// The kind of file `descriptor` is open on.
fn kind_of(descriptor: &OwnedFd) -> Result<FileType, Errno> {
    atomos_syscall::fs::fstat(descriptor).map(|status| FileType::from_raw_mode(status.st_mode))
}

/// How a read of nothing -- no bytes, no descriptors -- is told.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Nothing {
    /// The socket's state asked: the end where the peer hung up, else an
    /// empty record.
    Asked,
    /// The end, unasked: a helper's end, whose peer sends no empty record
    /// ([`Handed`]).
    End,
}

/// A record as the one reader took it.
#[derive(Debug)]
struct Taken {
    /// The bytes it put into the buffer.
    length: usize,
    /// Its whole length.
    whole: usize,
    /// Its descriptors.
    descriptors: Vec<OwnedFd>,
    /// Whether the kernel cut its descriptors.
    cut: bool,
}

impl Channel {
    /// A connected pair of channels of `bounds`: a parent's end and the
    /// end it hands a child, each closed when its process executes a
    /// program.
    ///
    /// # Errors
    ///
    /// Bounds past what the kernel carries, or the kernel's refusal.
    pub fn pair(bounds: Bounds) -> Result<(Self, Self), Error> {
        checked(bounds)?;
        let (one, other) =
            socketpair(AddressFamily::UNIX, SocketType::SEQPACKET, None).map_err(Error::Kernel)?;
        Ok((
            Self {
                socket: one,
                bounds,
            },
            Self {
                socket: other,
                bounds,
            },
        ))
    }

    /// The channel over `socket`, an end a parent handed down.
    ///
    /// # Errors
    ///
    /// Bounds past what the kernel carries, a descriptor that is no
    /// `SOCK_SEQPACKET` socket, or the kernel's refusal to say.
    pub fn of(socket: OwnedFd, bounds: Bounds) -> Result<Self, Error> {
        checked(bounds)?;
        if socket_type(&socket).map_err(Error::Kernel)? != SocketType::SEQPACKET {
            return Err(Error::NotRecords);
        }
        Ok(Self { socket, bounds })
    }

    /// The channel's bounds.
    #[must_use]
    pub const fn bounds(&self) -> Bounds {
        self.bounds
    }

    /// `bytes` sent as one record, `descriptors` beside it, waiting as the
    /// socket waits. A record without descriptors is sent by `send(2)`,
    /// whose call is `sendto(2)` with no address: a helper's list of
    /// system calls holds that call alone, never `sendmsg(2)`, so that its
    /// filter ends a helper taken over at a descriptor it would hand on
    /// (decision 0247 §3).
    ///
    /// # Errors
    ///
    /// A record that breaks the bounds -- an empty one among them --,
    /// refused before anything is sent, or the kernel's refusal: `EPIPE`
    /// where the peer is gone, never a `SIGPIPE`.
    pub fn send(&self, bytes: &[u8], descriptors: &[BorrowedFd<'_>]) -> Result<(), Error> {
        self.sent(bytes, descriptors, true)
    }

    /// `bytes` sent as [`Channel::send`] sends them, but at once:
    /// [`Errno::AGAIN`] where the channel has no room.
    ///
    /// # Errors
    ///
    /// As [`Channel::send`]'s.
    pub fn send_now(&self, bytes: &[u8], descriptors: &[BorrowedFd<'_>]) -> Result<(), Error> {
        self.sent(bytes, descriptors, false)
    }

    /// The next record, or none where the peer has closed its end.
    ///
    /// # Errors
    ///
    /// A record that breaks the bounds -- its descriptors closed -- or the
    /// kernel's refusal: [`Errno::AGAIN`] where the socket does not wait
    /// and nothing came.
    pub fn receive(&self) -> Result<Option<Record>, Error> {
        let mut buffer = vec![0_u8; self.bounds.bytes.saturating_add(1)];
        let Some(taken) = self
            .take(&mut buffer, true, Nothing::Asked)
            .map_err(Error::Kernel)?
        else {
            return Ok(None);
        };
        if let Some(breach) = breach(self.bounds, taken.whole, taken.descriptors.len(), taken.cut) {
            return Err(Error::Breach(breach));
        }
        buffer.truncate(taken.whole);
        Ok(Some(Record {
            bytes: buffer,
            descriptors: taken.descriptors,
        }))
    }

    /// The next record into `buffer`, which bounds what is read of it --
    /// a record longer is cut, and its whole length said --, with what came
    /// beside it, to be read as a message ([`Frame::read`]): none where the
    /// peer has closed its end. At once where `waits` is false:
    /// [`Errno::AGAIN`] where none is there.
    ///
    /// # Errors
    ///
    /// What the kernel answered.
    pub fn frame(&self, buffer: &mut [u8], waits: bool) -> Result<Option<Frame>, Errno> {
        self.framed(buffer, waits, Nothing::Asked)
    }

    /// Every record left in the channel taken and dropped, with the
    /// descriptors that came beside them: what a helper that was ended
    /// left unread.
    pub fn drain(&self) {
        let mut buffer = [0; 1];
        while let Ok(Some(_)) = self.take(&mut buffer, false, Nothing::Asked) {}
    }
}

impl Channel {
    /// The one send: `bytes` and `descriptors` held to the bounds, then
    /// sent, waiting where `waits` says.
    fn sent(&self, bytes: &[u8], descriptors: &[BorrowedFd<'_>], waits: bool) -> Result<(), Error> {
        if bytes.is_empty() {
            return Err(Error::Breach(Breach::Empty));
        }
        if bytes.len() > self.bounds.bytes {
            return Err(Error::Breach(Breach::Oversized {
                length: bytes.len(),
                longest: self.bounds.bytes,
            }));
        }
        if descriptors.len() > self.bounds.descriptors {
            return Err(Error::Breach(Breach::TooManyDescriptors(descriptors.len())));
        }
        let sent = if waits && descriptors.is_empty() {
            retry_on_intr(|| send(&self.socket, bytes))
        } else {
            let flags = if waits {
                SendFlags::NOSIGNAL
            } else {
                SendFlags::NOSIGNAL | SendFlags::DONTWAIT
            };
            retry_on_intr(|| sendmsg(&self.socket, bytes, descriptors, flags))
        };
        sent.map(|_| ()).map_err(Error::Kernel)
    }

    /// The next record into `buffer` as a frame, a read of nothing told
    /// as `nothing` says.
    fn framed(
        &self,
        buffer: &mut [u8],
        waits: bool,
        nothing: Nothing,
    ) -> Result<Option<Frame>, Errno> {
        Ok(self.take(buffer, waits, nothing)?.map(|taken| Frame {
            length: taken.length,
            whole: taken.whole,
            descriptors: taken.descriptors,
            cut: taken.cut,
            bounds: self.bounds,
        }))
    }

    /// The one reader: the next record into `buffer`, its whole length
    /// said (`MSG_TRUNC`), waiting where `waits` says; none where the peer
    /// has ended -- a read of nothing told as `nothing` says, or a peer
    /// that closed its end with a record unread (`ECONNRESET`).
    fn take(
        &self,
        buffer: &mut [u8],
        waits: bool,
        nothing: Nothing,
    ) -> Result<Option<Taken>, Errno> {
        let flags = if waits {
            RecvFlags::TRUNC
        } else {
            RecvFlags::TRUNC | RecvFlags::DONTWAIT
        };
        let received = match retry_on_intr(|| recvmsg(&self.socket, buffer, flags)) {
            Ok(received) => received,
            Err(Errno::CONNRESET) => return Ok(None),
            Err(errno) => return Err(errno),
        };
        if received.full_length == 0 && received.descriptors.is_empty() && !received.descriptors_cut
        {
            let ended = match nothing {
                Nothing::End => true,
                Nothing::Asked => self.hung_up()?,
            };
            if ended {
                return Ok(None);
            }
        }
        Ok(Some(Taken {
            length: received.length,
            whole: received.full_length,
            descriptors: received.descriptors,
            cut: received.descriptors_cut,
        }))
    }

    /// Whether the peer has hung up: the socket's state, asked once with no
    /// wait. What follows a read of nothing, which is the peer's end or an
    /// empty record.
    #[expect(
        clippy::disallowed_methods,
        reason = "a wait of its own over poll(2), standing when the row came, granted by 2027-03-26; no brief moves it yet, which is the coordinator's to name (ci/owners.tsv, decision 0149)"
    )]
    fn hung_up(&self) -> Result<bool, Errno> {
        let no_wait = Duration::ZERO.into();
        let mut asked = [PollFd::new(&self.socket, PollFlags::READ_HANG_UP)];
        retry_on_intr(|| poll(&mut asked, Some(&no_wait)))?;
        Ok(asked[0]
            .revents()
            .intersects(PollFlags::READ_HANG_UP | PollFlags::HUP))
    }
}

impl AsFd for Channel {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.socket.as_fd()
    }
}

impl From<Channel> for OwnedFd {
    fn from(channel: Channel) -> Self {
        channel.socket
    }
}

impl Error {
    /// Whether the call found nothing to read on a socket that does not
    /// wait ([`Errno::AGAIN`]): the one failure after which the same call
    /// may be made again.
    #[must_use]
    pub fn would_block(&self) -> bool {
        *self == Self::Kernel(Errno::AGAIN)
    }
}

impl From<Error> for io::Error {
    fn from(error: Error) -> Self {
        match error {
            Error::Kernel(errno) => errno.into(),
            other => Self::other(other),
        }
    }
}

/// A helper's channel: the parent's end, and the helper's, to be handed to
/// it as its descriptor 1, both of [`FRAMED`] bounds. Both are closed when
/// the process executes a program; the launcher hands the helper's on by
/// its map alone.
///
/// # Errors
///
/// What the kernel answered: [`Errno::MFILE`] where the process has no
/// descriptor left.
pub fn pair() -> Result<(Channel, OwnedFd), Error> {
    let (ours, theirs) = Channel::pair(FRAMED)?;
    Ok((ours, OwnedFd::from(theirs)))
}

/// A helper's end of its channel, as the parent that started it handed it
/// at the start, made from that descriptor alone ([`crate::helper::given`]):
/// the one reader that reads a record of nothing as the channel's end
/// without asking the socket, as a helper's list of system calls holds no
/// `poll(2)` and its parent sends no empty record ([`Channel::send`];
/// decision 0350 as amended 2026-12-31, the coordinator's ruling of
/// 2026-12-31 11:14). Every other record it reads is judged as every
/// channel's is.
#[derive(Debug)]
pub struct Handed {
    /// The channel.
    channel: Channel,
}

impl Handed {
    /// The helper's end, from `socket`, the descriptor its parent handed
    /// it as 1.
    ///
    /// # Errors
    ///
    /// A descriptor that is no `SOCK_SEQPACKET` socket, or the kernel's
    /// refusal to say.
    pub(crate) fn of(socket: OwnedFd) -> Result<Self, Error> {
        Channel::of(socket, FRAMED).map(|channel| Self { channel })
    }
}

impl AsFd for Handed {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.channel.as_fd()
    }
}

/// An end a helper's requests are read from and its answers sent on: the
/// end its parent handed it ([`Handed`]), or -- where a test serves in its
/// own process -- a channel's end, which reads as every channel does.
pub trait Serving: fmt::Debug {
    /// The next request into `buffer`, waited for, as [`Channel::frame`]
    /// takes it: none where the parent has closed its end.
    ///
    /// # Errors
    ///
    /// What the kernel answered.
    fn request(&self, buffer: &mut [u8]) -> Result<Option<Frame>, Errno>;

    /// `message` sent with `descriptors` beside it, as [`Channel::send`]
    /// sends it.
    ///
    /// # Errors
    ///
    /// As [`Channel::send`]'s.
    fn answer(&self, message: &[u8], descriptors: &[BorrowedFd<'_>]) -> Result<(), Error>;
}

impl Serving for Handed {
    fn request(&self, buffer: &mut [u8]) -> Result<Option<Frame>, Errno> {
        self.channel.framed(buffer, true, Nothing::End)
    }

    fn answer(&self, message: &[u8], descriptors: &[BorrowedFd<'_>]) -> Result<(), Error> {
        self.channel.send(message, descriptors)
    }
}

impl Serving for Channel {
    fn request(&self, buffer: &mut [u8]) -> Result<Option<Frame>, Errno> {
        self.frame(buffer, true)
    }

    fn answer(&self, message: &[u8], descriptors: &[BorrowedFd<'_>]) -> Result<(), Error> {
        self.send(message, descriptors)
    }
}

/// Nothing, where `descriptor` is a socket of any type: what a receiver
/// holds a descriptor named as a socket to.
///
/// # Errors
///
/// [`Error::NotSocket`] where it is another file, or the kernel's refusal
/// to say.
pub fn socket(descriptor: BorrowedFd<'_>) -> Result<(), Error> {
    match socket_type(descriptor) {
        Ok(_) => Ok(()),
        Err(Errno::NOTSOCK) => Err(Error::NotSocket),
        Err(errno) => Err(Error::Kernel(errno)),
    }
}

/// What a received record of `length` bytes and `descriptors`
/// descriptors breaks of `bounds`, where `cut` says the kernel closed
/// descriptors its control data could not hold; none where it keeps
/// them. A receive makes room for every control message a socket asks
/// for, so a cut is a kernel's or a sender's surprise, never a bound met.
const fn breach(bounds: Bounds, length: usize, descriptors: usize, cut: bool) -> Option<Breach> {
    if length > bounds.bytes {
        return Some(Breach::Oversized {
            length,
            longest: bounds.bytes,
        });
    }
    if cut {
        return Some(Breach::Truncated);
    }
    if descriptors > bounds.descriptors {
        return Some(Breach::TooManyDescriptors(descriptors));
    }
    if length == 0 {
        return Some(Breach::Empty);
    }
    None
}

/// `bounds`, where the kernel carries their descriptors.
const fn checked(bounds: Bounds) -> Result<(), Error> {
    if bounds.descriptors > MOST_DESCRIPTORS {
        return Err(Error::Bounds(bounds.descriptors));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    //! The channel held to its records and its frames. Technique:
    //! equivalence partitioning (a record of each length about the bound,
    //! each count of descriptors, each kind of file, each way a read of
    //! nothing is told) and properties over lengths; oracle: the kernel's
    //! own record of what was sent.

    use std::fs::File;
    use std::io::{Read as _, Write as _};
    use std::os::fd::{AsFd as _, OwnedFd};

    use atomos_syscall::fs::{FileType, Mode, OFlags, fcntl_getfl, fcntl_setfl, open};
    use atomos_syscall::net::sockopt::set_socket_passcred;
    use atomos_syscall::net::{AddressFamily, SendFlags, SocketType, sendmsg, socketpair};
    use atomos_syscall_process::Errno;
    use proptest::prelude::{prop_assert, prop_assert_eq, proptest};

    use super::{
        Bounds, Breach, Channel, Error, FRAMED, Fault, Frame, Handed, Kind, MOST_DESCRIPTORS,
        Messages, Received, Serving as _, breach, pair, socket,
    };
    use crate::tests::refusing;

    /// The bounds the tests' channels have: 64 bytes, two descriptors.
    const BOUNDS: Bounds = Bounds {
        bytes: 64,
        descriptors: 2,
    };

    /// A file holding `text`, as a descriptor.
    fn file(text: &str) -> OwnedFd {
        let mut file = tempfile::tempfile().expect("a file");
        file.write_all(text.as_bytes()).expect("written");
        OwnedFd::from(file)
    }

    /// The text a received descriptor's file holds, read from its start.
    fn text(descriptor: OwnedFd) -> String {
        let mut file = File::from(descriptor);
        std::io::Seek::rewind(&mut file).expect("rewound");
        let mut text = String::new();
        file.read_to_string(&mut text).expect("read");
        text
    }

    /// Verifies: REQ-WEBPROTOCOL-8. Technique: partition. Oracle: observation.
    /// The channel carries a record and its descriptors whole.
    #[test]
    fn a_record_and_its_descriptors_arrive_whole_and_in_order() {
        let (parent, child) = Channel::pair(BOUNDS).expect("a pair");
        let first = file("first");
        let second = file("second");
        parent
            .send(b"a record", &[first.as_fd(), second.as_fd()])
            .expect("sent");
        let record = child.receive().expect("received").expect("a record");
        assert_eq!(record.bytes, b"a record");
        let texts: Vec<String> = record.descriptors.into_iter().map(text).collect();
        assert_eq!(texts, ["first", "second"]);
        assert_eq!(child.bounds(), BOUNDS);
    }

    /// Verifies: REQ-WEBPROTOCOL-8. Technique: state-transition. Oracle: observation.
    /// The peer's close is told apart from an empty record, alone or with
    /// a descriptor beside it.
    #[test]
    fn the_end_of_the_channel_is_none_and_an_empty_record_a_breach() {
        let (parent, child) = Channel::pair(BOUNDS).expect("a pair");
        let raw = OwnedFd::from(parent);
        sendmsg(&raw, b"", &[], SendFlags::NOSIGNAL).expect("an empty record sent");
        let file = file("beside");
        sendmsg(&raw, b"", &[file.as_fd()], SendFlags::NOSIGNAL).expect("sent");
        for _ in 0..2 {
            assert_eq!(
                child
                    .receive()
                    .map(|record| record.map(|record| record.bytes)),
                Err(Error::Breach(Breach::Empty)),
                "an empty record from a peer still there is never the end"
            );
        }
        drop(raw);
        assert_eq!(child.receive().map(|record| record.is_none()), Ok(true));
        assert_eq!(
            child.receive().map(|record| record.is_none()),
            Ok(true),
            "the end stays the end"
        );
    }

    /// Verifies: REQ-WEBPROTOCOL-8. Technique: state-transition. Oracle:
    /// observation, and the calls the reading may make.
    /// A helper's end, as its parent handed it, reads a record of nothing
    /// as the end and asks the socket nothing -- its list holds no
    /// `poll(2)` --, where a channel's end asks, and reads the same record
    /// from a peer still there as a breach (the coordinator's ruling of
    /// 2026-12-31 11:14).
    #[test]
    fn a_helpers_end_reads_nothing_as_the_end_without_asking_and_a_channel_asks() {
        let (parent, child) = Channel::pair(FRAMED).expect("a pair");
        let handed = Handed::of(OwnedFd::from(child)).expect("the helper's end");
        sendmsg(&parent, b"", &[], SendFlags::NOSIGNAL).expect("an empty record sent");
        let mut buffer = [0; 8];
        let read = refusing(&["poll", "ppoll"], || {
            handed.request(&mut buffer).map(|frame| frame.is_none())
        });
        assert_eq!(read, Ok(true), "the end, unasked");
        let (helper, theirs) = pair().expect("a pair");
        let theirs = Channel::of(theirs, FRAMED).expect("a channel");
        sendmsg(&theirs, b"", &[], SendFlags::NOSIGNAL).expect("an empty record sent");
        let asked = refusing(&["poll", "ppoll"], || {
            helper
                .frame(&mut buffer, false)
                .map(|frame| frame.is_none())
        });
        assert_eq!(asked, Err(Errno::NOSYS), "a channel's end asks the socket");
        sendmsg(&theirs, b"", &[], SendFlags::NOSIGNAL).expect("an empty record sent");
        let frame = helper
            .frame(&mut buffer, false)
            .expect("read")
            .expect("a record");
        assert!(matches!(
            frame.read::<Counted>(&buffer),
            Err(Fault::Breach(Breach::Empty))
        ));
        drop(theirs);
        assert!(helper.frame(&mut buffer, false).expect("read").is_none());
    }

    /// Verifies: REQ-WEBPROTOCOL-8. Technique: partition. Oracle:
    /// specification, and the calls the send may make.
    /// No send of a channel sends an empty record -- so a parent never
    /// says its helper's end by mistake --: refused before a call, waiting
    /// or not; and a record without descriptors goes by `sendto(2)`, the
    /// one call a helper's list holds for it, never `sendmsg(2)`.
    #[test]
    fn no_send_sends_an_empty_record_and_a_record_alone_goes_by_sendto() {
        let (parent, child) = pair().expect("a pair");
        let handed = Handed::of(child).expect("the helper's end");
        let refused = refusing(&["sendto", "sendmsg"], || {
            [
                parent.send(&[], &[]),
                parent.send_now(&[], &[]),
                handed.answer(&[], &[]),
            ]
        });
        let empty: Result<(), Error> = Err(Error::Breach(Breach::Empty));
        assert_eq!(refused, [empty; 3]);
        let sent = refusing(&["sendmsg"], || handed.answer(b"x", &[]));
        assert_eq!(sent, Ok(()));
        let mut buffer = [0; 8];
        let frame = parent
            .frame(&mut buffer, false)
            .expect("read")
            .expect("a record");
        assert!(matches!(
            frame.read::<Counted>(&buffer),
            Err(Fault::Malformed(Uncounted))
        ));
    }

    /// Verifies: REQ-WEBPROTOCOL-8. Technique: boundary. Oracle: specification.
    /// A record longer than the bound is a breach, never cut short.
    #[test]
    fn a_record_past_the_bound_is_refused_at_its_whole_length() {
        let (one, other) =
            socketpair(AddressFamily::UNIX, SocketType::SEQPACKET, None).expect("a pair");
        let child = Channel::of(other, BOUNDS).expect("a channel");
        sendmsg(&one, &[7; 64], &[], SendFlags::NOSIGNAL).expect("sent");
        sendmsg(&one, &[7; 65], &[], SendFlags::NOSIGNAL).expect("sent");
        sendmsg(&one, &[7; 1000], &[], SendFlags::NOSIGNAL).expect("sent");
        assert_eq!(
            child
                .receive()
                .expect("received")
                .expect("a record")
                .bytes
                .len(),
            64
        );
        assert_eq!(
            child.receive().map(|_| ()),
            Err(Error::Breach(Breach::Oversized {
                length: 65,
                longest: 64
            }))
        );
        assert_eq!(
            child.receive().map(|_| ()),
            Err(Error::Breach(Breach::Oversized {
                length: 1000,
                longest: 64
            }))
        );
    }

    /// Verifies: REQ-WEBPROTOCOL-8. Technique: boundary. Oracle: specification.
    /// Descriptors are bounded per record.
    #[test]
    fn descriptors_past_the_bound_are_refused_both_ways() {
        let (one, other) =
            socketpair(AddressFamily::UNIX, SocketType::SEQPACKET, None).expect("a pair");
        let parent = Channel::of(one, BOUNDS).expect("a channel");
        let child = Channel::of(other, BOUNDS).expect("a channel");
        let files = [file("a"), file("b"), file("c")];
        let all: Vec<_> = files.iter().map(|file| file.as_fd()).collect();
        assert_eq!(
            parent.send(b"three", &all),
            Err(Error::Breach(Breach::TooManyDescriptors(3)))
        );
        sendmsg(&parent, b"three", &all, SendFlags::NOSIGNAL).expect("sent past the channel");
        assert_eq!(
            child.receive().map(|_| ()),
            Err(Error::Breach(Breach::TooManyDescriptors(3)))
        );
    }

    /// Verifies: REQ-WEBPROTOCOL-8. Technique: partition. Oracle: specification.
    /// A truncated control part is a breach, whatever else the record holds.
    #[test]
    fn descriptors_the_control_data_cannot_hold_are_a_breach() {
        for (length, descriptors) in [(4, 0), (4, 1), (0, 0), (4, MOST_DESCRIPTORS)] {
            assert_eq!(
                breach(BOUNDS, length, descriptors, true),
                Some(Breach::Truncated),
                "{length} bytes, {descriptors} descriptors"
            );
        }
        assert_eq!(breach(BOUNDS, 4, 2, false), None);
    }

    /// Verifies: REQ-WEBPROTOCOL-8. Technique: boundary. Oracle: observation.
    /// A socket that asked for credentials still receives the most
    /// descriptors whole, so the channel's own bound refuses them.
    #[test]
    fn the_most_descriptors_beside_credentials_arrive_whole_and_meet_the_bound() {
        let (one, other) =
            socketpair(AddressFamily::UNIX, SocketType::SEQPACKET, None).expect("a pair");
        let child = Channel::of(other, BOUNDS).expect("a channel");
        set_socket_passcred(&child, true).expect("credentials asked for");
        let files: Vec<OwnedFd> = (0..MOST_DESCRIPTORS).map(|_| file("x")).collect();
        let borrowed: Vec<_> = files.iter().map(|file| file.as_fd()).collect();
        sendmsg(&one, b"many", &borrowed, SendFlags::NOSIGNAL).expect("sent");
        assert_eq!(
            child.receive().map(|_| ()),
            Err(Error::Breach(Breach::TooManyDescriptors(MOST_DESCRIPTORS)))
        );
    }

    /// Verifies: REQ-WEBPROTOCOL-8. Technique: partition. Oracle: specification.
    /// The channel refuses what it cannot carry before it asks the kernel.
    #[test]
    fn records_and_bounds_out_of_reach_are_refused_before_a_call() {
        let (parent, _child) = Channel::pair(BOUNDS).expect("a pair");
        assert_eq!(parent.send(&[], &[]), Err(Error::Breach(Breach::Empty)));
        assert_eq!(
            parent.send(&[0; 65], &[]),
            Err(Error::Breach(Breach::Oversized {
                length: 65,
                longest: 64
            }))
        );
        let too_many = Bounds {
            bytes: 1,
            descriptors: MOST_DESCRIPTORS + 1,
        };
        assert_eq!(
            Channel::pair(too_many).map(|_| ()),
            Err(Error::Bounds(MOST_DESCRIPTORS + 1))
        );
        let (stream, _) =
            socketpair(AddressFamily::UNIX, SocketType::STREAM, None).expect("a pair");
        assert_eq!(
            Channel::of(stream, BOUNDS).map(|_| ()),
            Err(Error::NotRecords)
        );
        let (seqpacket, _) =
            socketpair(AddressFamily::UNIX, SocketType::SEQPACKET, None).expect("a pair");
        assert_eq!(
            Channel::of(seqpacket, too_many).map(|_| ()),
            Err(Error::Bounds(MOST_DESCRIPTORS + 1))
        );
        let not_a_socket = OwnedFd::from(tempfile::tempfile().expect("a file"));
        assert_eq!(
            Channel::of(not_a_socket, BOUNDS).map(|_| ()),
            Err(Error::Kernel(Errno::NOTSOCK))
        );
    }

    /// Verifies: REQ-WEBPROTOCOL-8. Technique: state-transition. Oracle: observation.
    /// A peer gone is an error, never SIGPIPE.
    #[test]
    fn a_send_to_a_gone_peer_is_said_without_a_signal() {
        let (parent, child) = Channel::pair(BOUNDS).expect("a pair");
        drop(child);
        assert_eq!(parent.send(b"late", &[]), Err(Error::Kernel(Errno::PIPE)));
        assert_eq!(
            parent.send_now(b"late", &[]),
            Err(Error::Kernel(Errno::PIPE))
        );
    }

    /// Verifies: REQ-WEBPROTOCOL-7. Technique: partition. Oracle: specification.
    /// A descriptor named as a socket is held to being one: a socket of
    /// any type passes, a file is no socket, and a descriptor the kernel
    /// cannot ask is its refusal.
    #[test]
    fn a_socket_is_told_from_a_file() {
        let (stream, _) = std::os::unix::net::UnixStream::pair().expect("a pair");
        assert_eq!(socket(stream.as_fd()), Ok(()));
        let (records, _) = Channel::pair(BOUNDS).expect("a pair");
        assert_eq!(socket(records.as_fd()), Ok(()));
        assert_eq!(socket(file("x").as_fd()), Err(Error::NotSocket));
        let path = open("/proc", OFlags::PATH, Mode::empty()).expect("opened");
        assert_eq!(socket(path.as_fd()), Err(Error::Kernel(Errno::BADF)));
    }

    /// Verifies: REQ-WEBPROTOCOL-6. Technique: partition. Oracle: specification.
    /// A socket that does not wait and holds nothing is the one failure a
    /// caller may read again after; every other is not.
    #[test]
    fn nothing_yet_on_a_socket_that_does_not_wait_is_told_apart() {
        let (one, other) = Channel::pair(BOUNDS).expect("a pair");
        let flags = fcntl_getfl(one.as_fd()).expect("flags");
        fcntl_setfl(one.as_fd(), flags | OFlags::NONBLOCK).expect("set");
        let nothing = one.receive().expect_err("nothing yet");
        assert!(nothing.would_block(), "{nothing:?}");
        other.send(b"x", &[]).expect("sent");
        assert_eq!(one.receive().expect("read").expect("a record").bytes, b"x");
        assert!(!Error::Kernel(Errno::PIPE).would_block());
        assert!(!Error::NotSocket.would_block());
    }

    /// A kind of message of the tests': at most eight bytes, the first of
    /// them saying how many regular files come beside it; an empty one,
    /// or one whose first byte is past two, does not read.
    struct Counted;

    atomos_error::error! {
        #[error("no counted message")]
        #[derive(Debug, PartialEq, Eq)]
        struct Uncounted;
    }

    /// The files a counted message carries: none, one or two.
    const FILES: [&[FileType]; 3] = [
        &[],
        &[FileType::RegularFile],
        &[FileType::RegularFile, FileType::RegularFile],
    ];

    impl Messages for Counted {
        const LONGEST: usize = 8;
        type Message<'a> = &'a [u8];
        type Malformed = Uncounted;

        fn read(bytes: &[u8]) -> Result<&[u8], Uncounted> {
            match bytes.first() {
                Some(&count) if count <= 2 => Ok(bytes),
                _ => Err(Uncounted),
            }
        }

        fn descriptors(message: &&[u8]) -> &'static [FileType] {
            FILES[usize::from(message[0])]
        }
    }

    /// `message` and `descriptors` sent on one end of a helper's channel
    /// and read on the other as a counted message.
    fn through(
        message: &[u8],
        descriptors: &[std::os::fd::BorrowedFd<'_>],
    ) -> Result<(Vec<u8>, usize), Fault<Uncounted>> {
        let (ours, theirs) = Channel::pair(FRAMED).expect("a pair");
        theirs.send_now(message, descriptors).expect("sent");
        let mut buffer = vec![0; Counted::LONGEST];
        let frame = ours
            .frame(&mut buffer, false)
            .map_err(Fault::Channel)?
            .expect("a frame");
        let Received {
            message,
            descriptors,
        } = frame.read::<Counted>(&buffer)?;
        Ok((message.to_vec(), descriptors.len()))
    }

    /// A regular file of the test's.
    fn regular() -> File {
        tempfile::tempfile().expect("a file")
    }

    #[test]
    fn a_message_and_its_descriptors_come_whole_and_held_to_their_kind() {
        let (first, second) = (regular(), regular());
        assert_eq!(through(&[0, 7], &[]).expect("read"), (vec![0, 7], 0));
        assert_eq!(
            through(&[2, 1, 2, 3, 4, 5, 6, 7], &[first.as_fd(), second.as_fd()]).expect("read"),
            (vec![2, 1, 2, 3, 4, 5, 6, 7], 2)
        );
    }

    #[test]
    fn descriptors_of_another_count_or_kind_than_the_message_carries_are_a_breach() {
        let (first, second) = (regular(), regular());
        assert!(matches!(
            through(&[1], &[]),
            Err(Fault::Breach(Breach::Descriptors {
                came: 0,
                expected: 1
            }))
        ));
        assert!(matches!(
            through(&[1], &[first.as_fd(), second.as_fd()]),
            Err(Fault::Breach(Breach::Descriptors {
                came: 2,
                expected: 1
            }))
        ));
        // A socket where a regular file is carried.
        let (socket, _other) = Channel::pair(FRAMED).expect("a pair");
        assert!(matches!(
            through(&[2], &[first.as_fd(), socket.as_fd()]),
            Err(Fault::Breach(Breach::Kind {
                index: 1,
                found: Kind(FileType::Socket),
                expected: Kind(FileType::RegularFile),
            }))
        ));
    }

    #[test]
    fn a_message_that_does_not_read_is_refused_with_its_readers_reason() {
        assert!(matches!(
            through(&[3], &[]),
            Err(Fault::Malformed(Uncounted))
        ));
    }

    #[test]
    fn a_message_whose_descriptors_the_kernel_cut_is_a_breach() {
        // As the kernel hands a record whose descriptors the receiver could
        // not hold (`MSG_CTRUNC`, atomos-syscall's `descriptors_cut`): the
        // ones it installed come, and the frame is refused before its
        // bytes are read, whatever they say.
        let frame = Frame {
            length: 1,
            whole: 1,
            descriptors: vec![OwnedFd::from(regular())],
            cut: true,
            bounds: FRAMED,
        };
        assert!(matches!(
            frame.read::<Counted>(&[1]),
            Err(Fault::Breach(Breach::Truncated))
        ));
    }

    #[test]
    fn an_end_closed_is_said_as_no_frame_and_an_empty_channel_as_again() {
        let (ours, theirs) = Channel::pair(FRAMED).expect("a pair");
        let mut buffer = [0; 8];
        assert_eq!(
            ours.frame(&mut buffer, false).map(|_| ()),
            Err(Errno::AGAIN)
        );
        drop(theirs);
        assert!(ours.frame(&mut buffer, false).expect("closed").is_none());
        // A send to an end that is gone is said, never by a signal.
        assert_eq!(ours.send_now(&[0], &[]), Err(Error::Kernel(Errno::PIPE)));
        // A channel of which no record waits is drained at once.
        ours.drain();
    }

    #[test]
    fn an_end_closed_with_a_record_unread_is_the_end() {
        let (ours, theirs) = Channel::pair(FRAMED).expect("a pair");
        ours.send_now(&[0], &[]).expect("sent");
        // Closed with our record unread: the kernel says `ECONNRESET`.
        drop(theirs);
        let mut buffer = [0; 8];
        assert!(ours.frame(&mut buffer, false).expect("closed").is_none());
        assert_eq!(ours.receive().map(|record| record.is_none()), Ok(true));
    }

    #[test]
    fn what_a_helper_left_unread_is_drained_with_its_descriptors() {
        let (ours, theirs) = Channel::pair(FRAMED).expect("a pair");
        let first = regular();
        for _ in 0..3 {
            theirs.send_now(&[1], &[first.as_fd()]).expect("sent");
        }
        ours.drain();
        let mut buffer = [0; 8];
        assert_eq!(
            ours.frame(&mut buffer, false).map(|_| ()),
            Err(Errno::AGAIN)
        );
    }

    #[test]
    fn every_breach_says_itself() {
        for (breach, said) in [
            (
                Breach::Oversized {
                    length: 9,
                    longest: 8,
                },
                "a message of 9 bytes came, longer than the 8 its kind may be",
            ),
            (
                Breach::Empty,
                "an empty record came from a peer still there",
            ),
            (
                Breach::TooManyDescriptors(3),
                "a record came with 3 descriptors, more than the channel carries",
            ),
            (
                Breach::Truncated,
                "a message came with more descriptors than the receiver may hold",
            ),
            (
                Breach::Descriptors {
                    came: 2,
                    expected: 1,
                },
                "a message came with 2 descriptors, where its kind carries 1",
            ),
            (
                Breach::Kind {
                    index: 0,
                    found: Kind(FileType::Fifo),
                    expected: Kind(FileType::RegularFile),
                },
                "a message's descriptor 0 is a pipe, where its kind carries a regular file",
            ),
        ] {
            assert_eq!(breach.to_string(), said);
        }
        for (kind, said) in [
            (FileType::Directory, "folder"),
            (FileType::Symlink, "symbolic link"),
            (FileType::CharacterDevice, "character device"),
            (FileType::BlockDevice, "block device"),
            (FileType::Unknown, "file of no known kind"),
            (FileType::Socket, "socket"),
        ] {
            assert_eq!(Kind(kind).to_string(), said);
        }
        assert_eq!(
            Fault::<Uncounted>::Channel(Errno::PIPE).to_string(),
            "the channel failed"
        );
        assert_eq!(
            Fault::Malformed(Uncounted).to_string(),
            "a message does not read"
        );
        assert_eq!(
            Fault::<Uncounted>::Breach(Breach::Truncated).to_string(),
            "a message came with more descriptors than the receiver may hold"
        );
        assert_eq!(
            std::io::Error::from(Error::Kernel(Errno::PIPE)).raw_os_error(),
            Some(Errno::PIPE.raw_os_error())
        );
        assert_eq!(
            std::io::Error::from(Error::Breach(Breach::Empty)).to_string(),
            "a record that breaks the channel's bounds: an empty record came from a peer still there"
        );
    }

    /// A descriptor whose kind the kernel does not say (`fstat(2)`
    /// refused): the channel's failure, never taken for a kind.
    #[test]
    fn a_descriptor_whose_kind_the_kernel_does_not_say_is_the_channels_failure() {
        let (ours, theirs) = Channel::pair(FRAMED).expect("a pair");
        let file = regular();
        theirs.send_now(&[1], &[file.as_fd()]).expect("sent");
        let mut buffer = vec![0; Counted::LONGEST];
        let frame = ours
            .frame(&mut buffer, false)
            .expect("received")
            .expect("a frame");
        let read = refusing(&["fstat", "newfstatat", "statx"], || {
            frame
                .read::<Counted>(&buffer)
                .map(|received| received.descriptors.len())
        });
        assert!(
            matches!(read, Err(Fault::Channel(Errno::NOSYS))),
            "{read:?}"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-WEBPROTOCOL-8. Technique: property. Oracle: relation.
        /// Every record within the bound arrives whole.
        #[test]
        fn every_record_within_the_bound_arrives_as_it_was_sent(
            bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 1..=64)
        ) {
            let (parent, child) = Channel::pair(BOUNDS).expect("a pair");
            parent.send(&bytes, &[]).expect("sent");
            let record = child.receive().expect("received").expect("a record");
            prop_assert_eq!(record.bytes, bytes);
        }

        /// Verifies: decision 0350 (the framed channel). Technique:
        /// property over every length about the bound. Oracle: the
        /// length sent: a message over the bound is refused by its whole
        /// length before its reader reads it, any other comes whole.
        #[test]
        fn a_frame_over_the_bound_is_refused_before_it_is_read(length in 1_usize..64) {
            let message = vec![0_u8; length];
            let answered = through(&message, &[]);
            if length > Counted::LONGEST {
                let refused = matches!(
                    answered,
                    Err(Fault::Breach(Breach::Oversized { length: came, longest: 8 })) if came == length
                );
                prop_assert!(refused);
            } else {
                prop_assert_eq!(answered.expect("read"), (message, 0));
            }
        }
    }
}
