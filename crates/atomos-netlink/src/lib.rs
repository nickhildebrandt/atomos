// SPDX-License-Identifier: Apache-2.0

//! Netlink (netlink(7), RFC 3549), framed and read once (decision 0312):
//! a request with its sequence number and flags, and the kernel's answer to
//! it, for every family atomos speaks -- route netlink, the connection
//! tracker's, the sockets' diagnostics -- with no input or output.
//!
//! - [`Requests`] numbers a socket's requests and frames each
//!   ([`Request`]): the header, `NLM_F_REQUEST` and the flags asked, the
//!   payload of whichever family it is.
//! - [`Answer`] reads the kernel's answer to one request, datagram by
//!   datagram: the messages of its sequence handed on in order, those of
//!   another passed over unread; an acknowledgement, or a refusal with its
//!   errno -- an error message's, or the end of a dump that carries one --;
//!   the end of a dump, and whether the kernel changed what it dumped
//!   meanwhile (`NLM_F_DUMP_INTR`).
//! - [`redumped`]: a dump the kernel changed under it asked again, at most
//!   [`DUMPS`] times.
//! - [`route`]: the route family's links, addresses, routes, rules and
//!   neighbours, as the kernel says them, and bridge ports' flags and
//!   VLANs.
//! - [`on_link`]: the machine's on-link networks, by the one rule every
//!   reader of them keeps, from the route family's links and routes.
//! - [`follow`]: what the kernel has, kept by its announcements -- the one
//!   follower of the route family's links, addresses, routes and rules.
//! - [`diagnostics`]: the sockets' diagnostics -- every socket of a network
//!   namespace, of the internet's, the Unix and the packet families, with
//!   what the kernel says of each.
//! - [`conntrack`]: the connection tracker's requests and the entries of
//!   its dump -- each connection's ends, protocol, status, TCP state,
//!   counters and start, and the bytes that name it for its deletion.
//! - [`generic`]: the generic families, each by the number its controller
//!   says ([`generic::controller::Families`]); of them [`ethtool`] -- a
//!   card's features, link modes, link state, channels and rings -- and
//!   [`nl80211`]'s subset -- a radio's interface types, combinations and
//!   protections, its interfaces and the regulatory domain.
//! - [`nftables`]: the tables `nf_tables` holds, read only.
//! - [`wireguard`]: a WireGuard device's keys, port and peers, its dump
//!   made whole of its parts, and the settings that change it, split
//!   into requests within netlink's bounds.
//! - [`attributes`]: netlink's attributes, read and written for the
//!   families whose messages are atomos's own.
//!
//! **A refusal says why where the socket asked** (`NETLINK_EXT_ACK`, set
//! by the caller through `atomos-syscall`): the kernel's words and the
//! attribute it refused come with the errno ([`Explanation`]).
//!
//! **The messages are atomos's own** (decisions 0312, 0360 and this
//! block's record): the header of netlink(7) and its control messages are
//! read and written here, each family's payload by its module -- the route
//! family's ([`route`]), the sockets' diagnostics ([`diagnostics`]), the
//! controller, ethtool, nl80211, `nf_tables` -- or by the program that
//! speaks a family alone. Anything that is a [`Payload`] is framed, and
//! anything that is [`Readable`] read. Each number is the kernel's, held to
//! its own headers by the tests (`linux-raw-sys`, `libc`) and to the kernel
//! itself in a network namespace (`tests/kernel.rs`). An attribute a reader
//! does not know is kept as the kernel wrote it, never an error.
//!
//! **The socket is the caller's** (decision 0125: every system call is
//! `atomos-syscall`'s), and so is how it waits: the Network Manager polls
//! its own, dyndns waits through a frozen unit's signal, the test harness
//! reads without waiting. A program hands this crate the bytes it sent and
//! received, and is told what they say.
//!
//! **An answer is read whole or refused.** A message of the answer that
//! its family's reader cannot read, a datagram that is no netlink message
//! and a code no errno can be refuse the answer ([`Error::Undecodable`]):
//! a message passed over would read as an object not there. A message of
//! another sequence -- an announcement, a request given up on -- is no part
//! of the answer and is not read at all.
//!
//! ```
//! use atomos_netlink::route::{LinkMessage, RouteNetlinkMessage};
//! use atomos_netlink::{CONTROL_ERROR, Heard, Requests, flags, frame};
//!
//! let mut requests = Requests::default();
//! let link = RouteNetlinkMessage::SetLink(LinkMessage::default());
//! let request = requests.framed(&link, flags::ACKNOWLEDGE);
//! // The kernel's acknowledgement: an error message of the request's
//! // sequence, carrying no error, and the request's header echoed.
//! let mut payload = 0_i32.to_ne_bytes().to_vec();
//! payload.extend_from_slice(&request.bytes()[..16]);
//! let datagram = frame(CONTROL_ERROR, 0, request.sequence(), &payload);
//! let mut answer = request.answer();
//! let heard = answer.read(&datagram, |_: RouteNetlinkMessage| {});
//! assert_eq!(heard.expect("an answer"), Heard::Acknowledged);
//! ```

#![forbid(unsafe_code)]

pub mod attributes;
pub mod conntrack;
pub mod diagnostics;
pub mod ethtool;
pub mod follow;
pub mod generic;
pub mod nftables;
pub mod nl80211;
pub mod on_link;
pub mod route;
pub mod wireguard;

use std::{fmt, io};

use crate::attributes::Malformed;

/// The flags of a message's header (`nlmsg_flags`, `linux/netlink.h`): the
/// ones atomos asks with and reads.
pub mod flags {
    /// A request (`NLM_F_REQUEST`): every message atomos sends.
    pub const REQUEST: u16 = 0x1;
    /// A part of an answer of several (`NLM_F_MULTIPART`).
    pub const MULTIPART: u16 = 0x2;
    /// Asks the kernel to acknowledge the request (`NLM_F_ACK`).
    pub const ACKNOWLEDGE: u16 = 0x4;
    /// A dump the kernel changed while it was read (`NLM_F_DUMP_INTR`).
    pub const DUMP_INTERRUPTED: u16 = 0x10;
    /// Asks for every object of a kind (`NLM_F_DUMP`, `NLM_F_ROOT` and
    /// `NLM_F_MATCH`).
    pub const DUMP: u16 = 0x300;
    /// Replaces the object of the same key (`NLM_F_REPLACE`).
    pub const REPLACE: u16 = 0x100;
    /// Refuses to make an object that is there (`NLM_F_EXCL`).
    pub const EXCLUSIVE: u16 = 0x200;
    /// Makes the object where it is not there (`NLM_F_CREATE`).
    pub const CREATE: u16 = 0x400;
    /// Of an acknowledgement: the request is echoed by its header alone
    /// (`NLM_F_CAPPED`).
    pub const CAPPED: u16 = 0x100;
    /// Of an acknowledgement or a dump's end: the extended
    /// acknowledgement's attributes follow (`NLM_F_ACK_TLVS`).
    pub const ACKNOWLEDGEMENT_ATTRIBUTES: u16 = 0x200;
}

/// The address families netlink's messages are said in (`AF_*`,
/// `linux/socket.h`): of the route family's objects and of the sockets'
/// diagnostics.
pub mod family {
    /// No family: every one (`AF_UNSPEC`).
    pub const UNSPECIFIED: u8 = 0;
    /// The Unix family's sockets (`AF_UNIX`).
    pub const UNIX: u8 = 1;
    /// IPv4 (`AF_INET`).
    pub const INET: u8 = 2;
    /// A bridge's own (`AF_BRIDGE`): its ports' VLANs and flags.
    pub const BRIDGE: u8 = 7;
    /// IPv6 (`AF_INET6`).
    pub const INET6: u8 = 10;
    /// The packet family's sockets (`AF_PACKET`).
    pub const PACKET: u8 = 17;
}

/// The control messages (`NLMSG_NOOP`, `NLMSG_ERROR`, `NLMSG_DONE` and
/// `NLMSG_OVERRUN`, `linux/netlink.h`): the types below
/// `NLMSG_MIN_TYPE`, which no family's message has.
pub const CONTROL_NOTHING: u16 = 1;
/// An error message, or an acknowledgement: an errno negated, or nought.
pub const CONTROL_ERROR: u16 = 2;
/// The end of a dump, carrying an errno negated, or nought.
pub const CONTROL_DONE: u16 = 3;
/// Data lost (`NLMSG_OVERRUN`), which the kernel does not send.
pub const CONTROL_OVERRUN: u16 = 4;
/// `NLMSG_MIN_TYPE`: the least type a family's message has.
const LEAST_FAMILY_TYPE: u16 = 0x10;

/// What a request carries after its header: a family's message, framed by
/// [`Requests::framed`].
pub trait Payload {
    /// Its type (`nlmsg_type`).
    fn message_type(&self) -> u16;

    /// Its bytes, appended to `bytes`: the request's own buffer, so that
    /// nothing it writes is copied anywhere else ([`Buffer`]).
    fn write(&self, bytes: &mut Buffer);
}

/// A family's message, read from the kernel's answer or announcement.
pub trait Readable: Sized {
    /// The message of `message_type` whose bytes after the header are
    /// `payload`.
    ///
    /// # Errors
    ///
    /// [`Malformed`] for a type the family has no message of, and bytes
    /// that are no message of the type.
    fn read(message_type: u16, payload: &[u8]) -> Result<Self, Malformed>;
}

/// One netlink message as the kernel frames it: its header -- its length,
/// `message_type`, `flags`, `sequence` and port nought -- then `payload`,
/// padded to the next multiple of four as the next message starts. The
/// payload is never longer than a message's length can say: a request is
/// written by atomos, an answer by the kernel, each far below 4 GiB.
#[must_use]
pub fn frame(message_type: u16, flags: u16, sequence: u32, payload: &[u8]) -> Vec<u8> {
    framed_by(message_type, flags, sequence, |bytes| {
        bytes.extend_from_slice(payload);
    })
    .into_vec()
}

/// One netlink message as [`frame`] lays it out, its payload what `write`
/// appends after the header: written in place, in the message's one
/// [`Buffer`], and no copy of the payload left anywhere else.
fn framed_by(
    message_type: u16,
    flags: u16,
    sequence: u32,
    write: impl FnOnce(&mut Buffer),
) -> Buffer {
    let mut bytes = Buffer::new();
    bytes.extend_from_slice(&0_u32.to_ne_bytes());
    bytes.extend_from_slice(&message_type.to_ne_bytes());
    bytes.extend_from_slice(&flags.to_ne_bytes());
    bytes.extend_from_slice(&sequence.to_ne_bytes());
    bytes.extend_from_slice(&0_u32.to_ne_bytes());
    write(&mut bytes);
    let length = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    bytes[..4].copy_from_slice(&length.to_ne_bytes());
    bytes.pad();
    bytes
}

/// Bytes written for the kernel, in one buffer. A request is written into
/// one whole: its header by [`Requests::framed`], its payload by
/// [`Payload::write`], its attributes by [`attributes::Writer`], a nest in
/// place. A buffer a key is written into leaves no copy of it behind
/// (decision 0156): from the key on, where it has no room it moves to a
/// larger one and wipes the one it leaves -- growing in place would free
/// that unwiped --, and it is wiped when it goes. A key is written by a
/// keyed writer alone ([`attributes::Keyed`], [`attributes::Writer::secret`]),
/// which takes the secret type and marks the buffer; a buffer whose bytes
/// carry a mark into another marks that one too, so the request a key is
/// framed into is marked. A marked buffer is never a caller's: a keyed
/// writer's bytes go into its command alone
/// ([`generic::Command::keyed`]), and a request's are lent, never handed
/// on. The messages that carry a key are WireGuard's that set a device
/// ([`wireguard`]: its private key, a peer's preshared key). A buffer that
/// holds none -- a link's, a route's, a rule's -- grows and goes as any
/// vector does. Its `Debug` says how much it holds, never what.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct Buffer {
    bytes: Vec<u8>,
    /// Whether a secret was written into it, from then on wiped.
    secret: bool,
}

impl Drop for Buffer {
    fn drop(&mut self) {
        if self.secret {
            atomos_secret::Zeroize::zeroize(&mut self.bytes);
        }
    }
}

impl fmt::Debug for Buffer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Buffer")
            .field("length", &self.bytes.len())
            .field("secret", &self.secret)
            .finish()
    }
}

/// What was written, read and patched in place: a length known only once
/// what it counts is written.
impl std::ops::Deref for Buffer {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.bytes
    }
}

impl std::ops::DerefMut for Buffer {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.bytes
    }
}

impl Buffer {
    /// A buffer that holds nothing.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// `more` appended.
    pub fn extend_from_slice(&mut self, more: &[u8]) {
        self.room(more.len());
        self.bytes.extend_from_slice(more);
    }

    /// Noughts appended up to the next multiple of four, where netlink's
    /// next message or attribute starts.
    pub fn pad(&mut self) {
        let padded = self.bytes.len().next_multiple_of(4);
        self.room(padded - self.bytes.len());
        self.bytes.resize(padded, 0);
    }

    /// `more`'s bytes appended, and its mark with them: a buffer a key was
    /// written into marks this one, which is wiped from then on.
    pub(crate) fn extend_from_buffer(&mut self, more: &Self) {
        if more.secret {
            self.mark_secret();
        }
        self.extend_from_slice(more);
    }

    /// Whether a key was written into it, so that it wipes what it leaves as
    /// it grows and when it goes.
    #[must_use]
    pub fn wipes(&self) -> bool {
        self.secret
    }

    /// Its bytes, handed on as a plain vector, which nothing wipes. A buffer
    /// a caller holds is never marked: a plain writer's or one of its own,
    /// as a keyed writer's goes into its command alone and a request's is
    /// lent.
    #[must_use]
    pub fn into_vec(mut self) -> Vec<u8> {
        std::mem::take(&mut self.bytes)
    }

    /// Marked as holding a secret: what it holds and what it will hold is
    /// wiped as it grows and when it goes. Its bytes up to now are no secret,
    /// so the places they were freed from hold none.
    pub(crate) fn mark_secret(&mut self) {
        self.secret = true;
    }

    /// Room for `more` bytes, of twice the size or more where it has none.
    /// A buffer that holds a secret moves its bytes into the new one and
    /// wipes the one it leaves; one that holds none grows as a vector does,
    /// in place where the allocator can.
    fn room(&mut self, more: usize) {
        let needed = self.bytes.len() + more;
        if needed <= self.bytes.capacity() {
            return;
        }
        let capacity = needed.max(self.bytes.capacity() * 2).max(64);
        if !self.secret {
            self.bytes.reserve_exact(capacity - self.bytes.len());
            return;
        }
        let mut grown = Vec::with_capacity(capacity);
        grown.extend_from_slice(&self.bytes);
        atomos_secret::Zeroize::zeroize(&mut self.bytes);
        self.bytes = grown;
    }
}

/// One message of a datagram, its payload not read yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Framed<'a> {
    /// Its type (`nlmsg_type`).
    pub message_type: u16,
    /// Its flags (`nlmsg_flags`).
    pub flags: u16,
    /// Its sequence number (`nlmsg_seq`).
    pub sequence: u32,
    /// Its bytes after the header.
    pub payload: &'a [u8],
}

/// Every message of `datagram` in order, each told by its header
/// (`NLMSG_NEXT`): the next starts at the next multiple of four after it.
///
/// # Errors
///
/// An item is [`Error::Undecodable`] where the bytes left are no message:
/// fewer than a header, or a length less than one or past the datagram. It
/// is the last.
pub fn messages(datagram: &[u8]) -> impl Iterator<Item = Result<Framed<'_>, Error>> {
    let mut rest = Some(datagram);
    std::iter::from_fn(move || {
        let bytes = rest.take()?;
        if bytes.is_empty() {
            return None;
        }
        let Some(framed) = framed(bytes) else {
            return Some(Err(Error::Undecodable));
        };
        let length = HEADER + framed.payload.len();
        rest = Some(bytes.get(length.next_multiple_of(4)..).unwrap_or_default());
        Some(Ok(framed))
    })
}

/// The message `bytes` begin with, none where they are no message.
fn framed(bytes: &[u8]) -> Option<Framed<'_>> {
    let header: &[u8; HEADER] = bytes.get(..HEADER)?.try_into().ok()?;
    let [l0, l1, l2, l3, t0, t1, f0, f1, s0, s1, s2, s3, ..] = *header;
    let length = usize::try_from(u32::from_ne_bytes([l0, l1, l2, l3])).ok()?;
    let payload = bytes.get(HEADER..length)?;
    Some(Framed {
        message_type: u16::from_ne_bytes([t0, t1]),
        flags: u16::from_ne_bytes([f0, f1]),
        sequence: u32::from_ne_bytes([s0, s1, s2, s3]),
        payload,
    })
}

/// The code a control message's payload begins with: an errno negated, or
/// nought; none where the payload is shorter than one.
fn code(payload: &[u8]) -> Option<(i32, &[u8])> {
    let (code, rest) = payload.split_first_chunk::<4>()?;
    Some((i32::from_ne_bytes(*code), rest))
}

/// The highest errno the kernel has (`MAX_ERRNO`, `include/linux/err.h`):
/// the code of an error message, or of the end of a dump, is nought or an
/// errno negated, so in `-MAX_ERRNO..=0`.
const MOST_ERRNO: i32 = 4095;

/// How often a dump the kernel changed while it was read is asked again
/// before the reader gives up: a table that changes during every one of
/// this many dumps is a storm, which the next announcement asks about
/// again.
pub const DUMPS: u32 = 8;

/// Why an answer is none.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Bytes that are no netlink message, a message of the answer its
    /// family's reader cannot read, or a code no errno is. The decoder's
    /// error is not kept: its message may quote the bytes it was handed
    /// (§6).
    #[error("the kernel's answer cannot be read as netlink messages of its family")]
    Undecodable,
    /// The kernel refused the request, or ended its dump early: the errno
    /// it said, and why, where the socket asked it to say
    /// (`NETLINK_EXT_ACK`).
    #[error("the kernel refused the request{explanation}")]
    Refused {
        /// The errno.
        #[source]
        errno: io::Error,
        /// What the kernel said beside it.
        explanation: Explanation,
    },
}

impl Error {
    /// The errno of a refusal; none for an answer that cannot be read.
    #[must_use]
    pub fn errno(&self) -> Option<i32> {
        match self {
            Self::Refused { errno, .. } => errno.raw_os_error(),
            Self::Undecodable => None,
        }
    }

    /// The kernel's refusal with `errno`, and nothing said beside it.
    #[must_use]
    pub fn refused(errno: i32) -> Self {
        Self::Refused {
            errno: io::Error::from_raw_os_error(errno),
            explanation: Explanation::default(),
        }
    }
}

/// What the kernel says of a refusal beyond its errno, on a socket that
/// asked it to (`NETLINK_EXT_ACK`, the extended acknowledgement of
/// netlink(7)): each part where it said it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Explanation {
    /// Its words (`NLMSGERR_ATTR_MSG`).
    pub message: Option<String>,
    /// Where the attribute it refused begins in the request, in bytes from
    /// the start of the request's netlink header (`NLMSGERR_ATTR_OFFS`).
    pub offset: Option<u32>,
    /// The type of an attribute the request lacks
    /// (`NLMSGERR_ATTR_MISS_TYPE`).
    pub missing: Option<u32>,
}

/// The kernel's words, as said after what it refused -- "the kernel refused
/// the request, saying ..." --: nothing where it said none, its text
/// quoted and escaped otherwise, as the kernel's bytes are no text of
/// atomos's.
impl fmt::Display for Explanation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.message {
            Some(message) => write!(formatter, ", saying {message:?}"),
            None => Ok(()),
        }
    }
}

/// `NLMSGERR_ATTR_MSG`, `NLMSGERR_ATTR_OFFS` and `NLMSGERR_ATTR_MISS_TYPE`
/// (`linux/netlink.h`): the attributes of an extended acknowledgement read.
const EXPLAINED_MESSAGE: u16 = 1;
const EXPLAINED_OFFSET: u16 = 2;
const EXPLAINED_MISSING: u16 = 5;

/// The size of a netlink message's header (`struct nlmsghdr`).
const HEADER: usize = 16;

/// What an extended acknowledgement's attributes, `tlvs`, say.
fn explained(tlvs: &[u8]) -> Result<Explanation, Error> {
    let mut explanation = Explanation::default();
    for attribute in attributes::read(tlvs).map_err(|_| Error::Undecodable)? {
        let undecodable = |_| Error::Undecodable;
        match attribute.kind {
            EXPLAINED_MESSAGE => {
                explanation.message = Some(attribute.string().map_err(undecodable)?);
            }
            EXPLAINED_OFFSET => explanation.offset = Some(attribute.u32().map_err(undecodable)?),
            EXPLAINED_MISSING => explanation.missing = Some(attribute.u32().map_err(undecodable)?),
            // A cookie, the policy refused by and the nest missed in: no
            // part of what is said.
            _ => {}
        }
    }
    Ok(explanation)
}

/// What an error message carrying `code` says beside it: after the code,
/// the request it answers -- its header alone where the kernel capped it
/// (`NLM_F_CAPPED`), else whole -- then, where `flags` say there are some
/// (`NLM_F_ACK_TLVS`), the attributes of the extended acknowledgement.
fn error_explained(flags: u16, after_code: &[u8]) -> Result<Explanation, Error> {
    if flags & flags::ACKNOWLEDGEMENT_ATTRIBUTES == 0 {
        return Ok(Explanation::default());
    }
    let echoed = if flags & flags::CAPPED == 0 {
        let length = after_code.get(..4).ok_or(Error::Undecodable)?;
        u32::from_ne_bytes([length[0], length[1], length[2], length[3]]) as usize
    } else {
        HEADER
    };
    let tlvs = after_code
        .get(echoed.max(HEADER).next_multiple_of(4)..)
        .ok_or(Error::Undecodable)?;
    explained(tlvs)
}

/// An answer that is none, as input and output say it: a refusal as the
/// errno the kernel said, an answer that cannot be read as itself.
impl From<Error> for io::Error {
    fn from(error: Error) -> Self {
        match error {
            Error::Refused { errno, .. } => errno,
            undecodable @ Error::Undecodable => Self::other(undecodable),
        }
    }
}

/// A dump the kernel changed while it was read, during every one of
/// [`DUMPS`] attempts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the kernel changed its tables during every one of {} dumps", DUMPS)]
pub struct Interrupted;

/// A dump given up on is an error of input and output where the caller's
/// socket speaks in those.
impl From<Interrupted> for io::Error {
    fn from(interrupted: Interrupted) -> Self {
        Self::other(interrupted)
    }
}

/// What one datagram said of an answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Heard {
    /// Nothing that ends it: messages of a dump, or of an answer
    /// acknowledged after them, or nothing of the answer at all.
    Continues,
    /// The end of a dump (`NLMSG_DONE`), carrying no error.
    Dumped,
    /// The acknowledgement (`NLMSG_ERROR` carrying no error).
    Acknowledged,
}

/// The requests of one socket, each numbered after the one before, so that
/// the kernel's answer to each is told from every other message the socket
/// receives.
#[derive(Debug, Default)]
pub struct Requests {
    last: u32,
}

impl Requests {
    /// `payload` framed as the next request: its netlink header with the
    /// next sequence number, `NLM_F_REQUEST` and `flags`. Nought is no
    /// request's number, as it is the number of the kernel's announcements.
    #[must_use]
    pub fn framed<T: Payload>(&mut self, payload: &T, flags: u16) -> Request {
        self.last = self.last.checked_add(1).unwrap_or(1);
        Request {
            sequence: self.last,
            bytes: framed_by(
                payload.message_type(),
                flags::REQUEST | flags,
                self.last,
                |bytes| payload.write(bytes),
            ),
        }
    }
}

/// A request, framed: what is sent, and the number its answer carries.
/// Its bytes are a [`Buffer`], wiped when it goes, and its `Debug` says
/// their length alone, as a request may carry a secret (a WireGuard key;
/// decision 0156).
#[derive(Clone, PartialEq, Eq)]
pub struct Request {
    sequence: u32,
    bytes: Buffer,
}

impl fmt::Debug for Request {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Request")
            .field("sequence", &self.sequence)
            .field("bytes", &self.bytes.len())
            .finish()
    }
}

impl Request {
    /// The bytes to send.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Its sequence number.
    #[must_use]
    pub fn sequence(&self) -> u32 {
        self.sequence
    }

    /// Whether it carries a secret, so that its buffer wipes it when it
    /// goes ([`Buffer::wipes`]).
    #[must_use]
    pub fn wipes(&self) -> bool {
        self.bytes.wipes()
    }

    /// Its answer, nothing of it read yet.
    #[must_use]
    pub fn answer(&self) -> Answer {
        Answer {
            sequence: self.sequence,
            interrupted: false,
        }
    }
}

/// The kernel's answer to one request, read datagram by datagram.
#[derive(Debug, Clone)]
pub struct Answer {
    sequence: u32,
    interrupted: bool,
}

impl Answer {
    /// The kernel's announcements, as a socket joined to their groups
    /// receives them, read as one answer that never ends: they carry the
    /// number nought, which no request does ([`Requests::framed`]).
    #[must_use]
    pub fn announcements() -> Self {
        Self {
            sequence: 0,
            interrupted: false,
        }
    }

    /// Reads what one datagram says of the answer, handing each message of
    /// it to `each` in order: messages of another sequence are passed over
    /// unread; the answer's own read as `T`, its family's messages.
    ///
    /// # Errors
    ///
    /// [`Error::Undecodable`] for a datagram that is no netlink message, a
    /// message of the answer that is no `T`, and a code no errno is;
    /// [`Error::Refused`] for the kernel's refusal, or a dump it ended
    /// early.
    pub fn read<T: Readable>(
        &mut self,
        datagram: &[u8],
        mut each: impl FnMut(T),
    ) -> Result<Heard, Error> {
        for message in messages(datagram) {
            let message = message?;
            if message.sequence != self.sequence {
                continue;
            }
            self.interrupted |= message.flags & flags::DUMP_INTERRUPTED != 0;
            match message.message_type {
                // A dump the kernel ended early says why in its last
                // message: what it read is not the whole. The end of a dump
                // carries the extended acknowledgement's attributes right
                // after its code.
                CONTROL_DONE => {
                    let (code, after) = code(message.payload).ok_or(Error::Undecodable)?;
                    return match code {
                        0 => Ok(Heard::Dumped),
                        code => Err(refusal(
                            code,
                            if message.flags & flags::ACKNOWLEDGEMENT_ATTRIBUTES == 0 {
                                Explanation::default()
                            } else {
                                explained(after)?
                            },
                        )),
                    };
                }
                CONTROL_ERROR => {
                    let (code, after) = code(message.payload).ok_or(Error::Undecodable)?;
                    return match code {
                        0 => Ok(Heard::Acknowledged),
                        code => Err(refusal(code, error_explained(message.flags, after)?)),
                    };
                }
                // `NLMSG_NOOP`, and `NLMSG_OVERRUN`, which the kernel does
                // not send, and a control type netlink(7) has not named: no
                // part of the answer.
                kind if kind < LEAST_FAMILY_TYPE => {}
                kind => each(T::read(kind, message.payload).map_err(|_| Error::Undecodable)?),
            }
        }
        Ok(Heard::Continues)
    }

    /// Whether the kernel changed what it dumped while the answer was read
    /// (`NLM_F_DUMP_INTR` on any message of it): what was read may hold an
    /// object twice or miss one, and the dump is asked again.
    #[must_use]
    pub fn interrupted(&self) -> bool {
        self.interrupted
    }
}

/// The refusal a code says, with what the kernel said beside it: an errno
/// negated, or no answer at all where it is none (the least `i32`, whose
/// negation overflows, a positive one).
fn refusal(code: i32, explanation: Explanation) -> Error {
    if (-MOST_ERRNO..0).contains(&code) {
        Error::Refused {
            errno: io::Error::from_raw_os_error(-code),
            explanation,
        }
    } else {
        Error::Undecodable
    }
}

/// Whether a socket's announcements were all read, or some were lost to
/// an overrun of its queue (`ENOBUFS`): a reader that keeps what they say
/// asks the kernel again after one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Overrun {
    /// Every announcement made was read.
    None,
    /// Some were lost.
    Lost,
}

/// What an announcement is read as. An announcement says only that
/// something changed -- a reason to look again --, so a message of a kind
/// its reader does not read at all, which a group carries beside those it
/// does (ethtool's Wake-on-LAN and coalescing, nl80211's beacon hints), is
/// passed over by [`announced`]; one of a kind it reads is read whole or
/// refused. An answer is never passed over: it is read whole or refused.
pub trait Announcement: Readable {
    /// Whether a message of `message_type`, carrying `payload`, is of a
    /// kind the reader reads.
    fn reads(message_type: u16, payload: &[u8]) -> bool;
}

/// Every message of the kernel's announcements in `datagram`, read as
/// `T`'s and handed to `each` in order: an announcement carries no
/// request's sequence, and is no part of an answer. A control message --
/// `NLMSG_NOOP`, an error, the end of a dump -- says nothing announced,
/// and a message of a kind `T` does not read is passed over
/// ([`Announcement`]).
///
/// # Errors
///
/// [`Error::Undecodable`] for bytes that are no netlink message and a
/// message of a kind `T` reads that is no `T`.
pub fn announced<T: Announcement>(datagram: &[u8], mut each: impl FnMut(T)) -> Result<(), Error> {
    for message in messages(datagram) {
        let message = message?;
        let kind = message.message_type;
        if kind < LEAST_FAMILY_TYPE || !T::reads(kind, message.payload) {
            continue;
        }
        each(T::read(kind, message.payload).map_err(|_| Error::Undecodable)?);
    }
    Ok(())
}

/// What `dump` answers -- its objects, and the [`Answer`] they were read
/// by, which says whether the kernel changed them meanwhile
/// ([`Answer::interrupted`]) -- asked again where the kernel did, at most
/// [`DUMPS`] times. The answer it was read by is handed back, not a flag
/// taken from it, so that a dump says whether it was changed only through
/// what read it.
///
/// # Errors
///
/// What `dump` fails with, and [`Interrupted`] after [`DUMPS`] dumps the
/// kernel each changed.
pub fn redumped<T, E: From<Interrupted>>(
    mut dump: impl FnMut() -> Result<(T, Answer), E>,
) -> Result<T, E> {
    for _ in 0..DUMPS {
        let (objects, answer) = dump()?;
        if !answer.interrupted() {
            return Ok(objects);
        }
    }
    Err(Interrupted.into())
}

/// The seed `name` of the fuzz target `target`: a datagram of the kernel's
/// answer, which the tests of each family read as what it stands for.
#[cfg(test)]
fn seed(target: &str, name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/../../fuzz/corpus/{target}/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .expect("a seed")
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{any, proptest};

    use super::flags::{
        ACKNOWLEDGE, ACKNOWLEDGEMENT_ATTRIBUTES, CAPPED, DUMP, DUMP_INTERRUPTED, MULTIPART, REQUEST,
    };
    use super::{
        Answer, Buffer, CONTROL_DONE, CONTROL_ERROR, CONTROL_NOTHING, CONTROL_OVERRUN, DUMPS,
        Error, Explanation, Heard, Interrupted, Payload, Requests, frame, redumped,
    };
    use crate::attributes::Writer;
    use crate::route::{self, LinkMessage, RouteNetlinkMessage, link_attribute};

    /// A message's type and its bytes after the header.
    type Said = (u16, Vec<u8>);

    /// One message of `sequence` with `flags`, as the kernel writes it,
    /// padded to the next multiple of four as the next message starts.
    fn bytes(sequence: u32, flags: u16, (message_type, payload): Said) -> Vec<u8> {
        frame(message_type, flags, sequence, &payload)
    }

    fn named(name: &str) -> RouteNetlinkMessage {
        let mut writer = Writer::new();
        writer.string(link_attribute::NAME, name);
        RouteNetlinkMessage::NewLink(LinkMessage {
            attributes: writer.bytes().expect("written").into_vec(),
            ..LinkMessage::default()
        })
    }

    fn link(name: &str) -> Said {
        let message = named(name);
        let mut payload = Buffer::new();
        message.write(&mut payload);
        (message.message_type(), payload.into_vec())
    }

    fn done(code: i32) -> Said {
        (CONTROL_DONE, code.to_ne_bytes().to_vec())
    }

    fn error(code: i32) -> Said {
        (CONTROL_ERROR, code.to_ne_bytes().to_vec())
    }

    /// The names of the links `message` says.
    fn names_in(message: &RouteNetlinkMessage) -> Vec<String> {
        route::link_in(message)
            .map(|link| link.name)
            .into_iter()
            .collect()
    }

    /// What the answer to request 7 reads `datagram` as: the outcome, the
    /// names of the links handed on, and whether it was interrupted.
    fn heard(datagram: &[u8]) -> (Result<Heard, Error>, Vec<String>, bool) {
        let mut requests = Requests { last: 6 };
        let mut answer = requests.framed(&named("asked"), DUMP).answer();
        let mut names = Vec::new();
        let outcome = answer.read(datagram, |message: RouteNetlinkMessage| {
            names.extend(names_in(&message));
        });
        (outcome, names, answer.interrupted())
    }

    /// Verifies: REQ-NETLINK-1. Technique: partition. Oracle: specification.
    #[test]
    fn a_request_is_framed_with_its_number_its_flags_and_its_payload() {
        // Specification: netlink(7)'s `nlmsghdr` -- length, type, flags,
        // sequence, port -- then the payload, in the host's byte order.
        let mut requests = Requests::default();
        let first = requests.framed(&named("lo"), DUMP);
        let second = requests.framed(&named("lo"), ACKNOWLEDGE);
        assert_eq!((first.sequence(), second.sequence()), (1, 2));
        let header = |request: &super::Request| {
            let bytes = request.bytes();
            (
                u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize,
                u16::from_ne_bytes([bytes[4], bytes[5]]),
                u16::from_ne_bytes([bytes[6], bytes[7]]),
                u32::from_ne_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
            )
        };
        // RTM_NEWLINK (16), a request and a dump.
        assert_eq!(header(&first), (first.bytes().len(), 16, REQUEST | DUMP, 1));
        assert_eq!(header(&second).2, REQUEST | ACKNOWLEDGE);
    }

    /// Verifies: REQ-NETLINK-2. Technique: partition. Oracle: specification.
    /// The kernel's announcements are read by the number they carry,
    /// nought: an answer to a request in the same datagram is passed over.
    #[test]
    fn the_kernel_s_announcements_are_read_as_an_answer_that_never_ends() {
        let mut datagram = bytes(0, 0, link("announced"));
        datagram.extend(bytes(7, 0, link("asked")));
        let mut names = Vec::new();
        let heard = Answer::announcements().read(&datagram, |message: RouteNetlinkMessage| {
            names.extend(names_in(&message));
        });
        assert_eq!(heard.expect("read"), Heard::Continues);
        assert_eq!(names, ["announced"]);
    }

    /// Verifies: REQ-NETLINK-1. Technique: boundary. Oracle: specification.
    #[test]
    fn the_numbers_wrap_past_nought_which_the_kernel_s_announcements_carry() {
        let mut requests = Requests { last: u32::MAX };
        assert_eq!(requests.framed(&named("lo"), 0).sequence(), 1);
    }

    /// Verifies: REQ-NETLINK-2. Technique: partition. Oracle: specification.
    #[test]
    fn a_dump_s_messages_are_handed_on_in_order_and_others_passed_over() {
        let mut datagram = bytes(7, MULTIPART, link("lo"));
        datagram.extend(bytes(9, MULTIPART, link("announced")));
        datagram.extend(bytes(7, MULTIPART, (CONTROL_NOTHING, Vec::new())));
        datagram.extend(bytes(7, MULTIPART, link("eth0")));
        let (outcome, names, interrupted) = heard(&datagram);
        assert_eq!(outcome.expect("read"), Heard::Continues);
        assert_eq!(names, ["lo", "eth0"]);
        assert!(!interrupted);
        let (outcome, names, _) = heard(&bytes(9, 0, link("announced")));
        assert_eq!(outcome.expect("read"), Heard::Continues);
        assert_eq!(names, Vec::<String>::new(), "another sequence alone");
        assert_eq!(heard(&[]).0.expect("read"), Heard::Continues);
    }

    /// Verifies: REQ-NETLINK-3, REQ-NETLINK-5. Technique: partition. Oracle: specification.
    #[test]
    fn a_dump_ends_and_says_where_the_kernel_changed_it_meanwhile() {
        let mut datagram = bytes(7, MULTIPART | DUMP_INTERRUPTED, link("lo"));
        datagram.extend(bytes(7, MULTIPART, done(0)));
        // What comes after the end is no part of the answer.
        datagram.extend(bytes(7, MULTIPART, link("after")));
        let (outcome, names, interrupted) = heard(&datagram);
        assert_eq!(outcome.expect("read"), Heard::Dumped);
        assert_eq!(names, ["lo"]);
        assert!(interrupted, "DUMP_INTERRUPTED");
        let (_, _, interrupted) = heard(&bytes(7, MULTIPART, done(0)));
        assert!(!interrupted);
    }

    /// Verifies: REQ-NETLINK-3. Technique: partition. Oracle: specification.
    #[test]
    fn an_acknowledgement_and_a_refusal_are_told_apart() {
        let (outcome, _, _) = heard(&bytes(7, 0, error(0)));
        assert_eq!(outcome.expect("read"), Heard::Acknowledged);
        let (outcome, _, _) = heard(&bytes(7, 0, error(-17)));
        let refused = outcome.expect_err("EEXIST");
        assert_eq!(refused.errno(), Some(17));
        assert_eq!(refused.to_string(), "the kernel refused the request");
        assert_eq!(
            atomos_error::said(&refused),
            "the kernel refused the request: File exists (os error 17)"
        );
    }

    /// Verifies: REQ-NETLINK-3. Technique: partition. Oracle: specification.
    #[test]
    fn a_dump_the_kernel_ended_with_an_errno_is_refused_with_it() {
        // ENOMEM, as a dump callback says it in its last message
        // (`NLMSG_DONE` carrying the errno negated).
        let mut datagram = bytes(7, MULTIPART, link("lo"));
        datagram.extend(bytes(7, MULTIPART, done(-12)));
        let (outcome, names, _) = heard(&datagram);
        assert_eq!(outcome.expect_err("refused").errno(), Some(12));
        assert_eq!(names, ["lo"], "what came before is no answer either");
    }

    /// Verifies: REQ-NETLINK-4. Technique: boundary. Oracle: specification.
    #[test]
    fn a_code_no_errno_is_is_no_answer() {
        // Boundaries of `-MAX_ERRNO..=-1`: one past each end, the least
        // `i32` (whose negation overflows) and a positive code.
        for code in [i32::MIN, -4096, 1, i32::MAX] {
            for payload in [done(code), error(code)] {
                let (outcome, _, _) = heard(&bytes(7, 0, payload));
                assert!(matches!(outcome, Err(Error::Undecodable)), "{code}");
            }
        }
        let (outcome, _, _) = heard(&bytes(7, 0, error(-4095)));
        assert_eq!(outcome.expect_err("refused").errno(), Some(4095));
        let (outcome, _, _) = heard(&bytes(7, 0, error(-1)));
        assert_eq!(outcome.expect_err("refused").errno(), Some(1));
    }

    /// Verifies: REQ-NETLINK-4. Technique: partition. Oracle: specification.
    #[test]
    fn bytes_that_are_no_message_are_undecodable() {
        let (outcome, _, _) = heard(&[1, 2, 3]);
        let undecodable = outcome.expect_err("no message");
        assert!(matches!(undecodable, Error::Undecodable));
        assert_eq!(undecodable.errno(), None);
        assert_eq!(
            undecodable.to_string(),
            "the kernel's answer cannot be read as netlink messages of its family"
        );
        let mut cut = bytes(7, 0, link("lo"));
        // A length that says more than the datagram holds.
        cut[0] = 200;
        assert!(matches!(heard(&cut).0, Err(Error::Undecodable)));
    }

    /// Verifies: REQ-NETLINK-4. Technique: partition. Oracle: specification.
    #[test]
    fn an_answer_that_is_none_is_said_as_input_and_output_say_it() {
        let (refused, _, _) = heard(&bytes(7, 0, error(-19)));
        let refused = std::io::Error::from(refused.expect_err("refused"));
        assert_eq!(refused.raw_os_error(), Some(19));
        let (undecodable, _, _) = heard(&[1, 2, 3]);
        let undecodable = std::io::Error::from(undecodable.expect_err("no message"));
        assert_eq!(undecodable.raw_os_error(), None);
        assert_eq!(undecodable.kind(), std::io::ErrorKind::Other);
        assert_eq!(
            undecodable.to_string(),
            "the kernel's answer cannot be read as netlink messages of its family"
        );
    }

    /// Verifies: REQ-NETLINK-4, REQ-NETLINK-2. Technique: partition. Oracle: specification.
    #[test]
    fn a_message_of_the_answer_that_cannot_be_read_refuses_it_whole() {
        // A message type no route netlink message has, of the answer's
        // sequence: the answer is refused, not read without it.
        let mut unknown = bytes(7, 0, link("lo"));
        unknown[4] = 0xff;
        unknown[5] = 0xff;
        let mut datagram = bytes(7, MULTIPART, link("eth0"));
        datagram.extend(&unknown);
        assert!(matches!(heard(&datagram).0, Err(Error::Undecodable)));
        // One of another sequence is passed over unread.
        unknown[8] = 9;
        let mut datagram = unknown;
        datagram.extend(bytes(7, MULTIPART, link("eth0")));
        let (outcome, names, _) = heard(&datagram);
        assert_eq!(outcome.expect("read"), Heard::Continues);
        assert_eq!(names, ["eth0"]);
    }

    /// An error message of request 7 carrying `code`, the request echoed as
    /// the kernel echoes it -- its header alone where `capped`, else whole
    /// -- and, where `tlvs` are some, the extended acknowledgement's
    /// attributes after it (`netlink_ack`).
    fn acknowledged(code: i32, capped: bool, tlvs: Option<Vec<u8>>) -> Vec<u8> {
        let request = Requests { last: 6 }.framed(&named("asked"), ACKNOWLEDGE);
        let echoed = if capped {
            request.bytes()[..16].to_vec()
        } else {
            request.bytes().to_vec()
        };
        let mut flags = 0;
        if capped {
            flags |= CAPPED;
        }
        let mut after_code = echoed;
        if let Some(tlvs) = tlvs {
            flags |= ACKNOWLEDGEMENT_ATTRIBUTES;
            after_code.resize(after_code.len().next_multiple_of(4), 0);
            after_code.extend(tlvs);
        }
        let mut payload = code.to_ne_bytes().to_vec();
        payload.extend(after_code);
        bytes(7, flags, (CONTROL_ERROR, payload))
    }

    /// The extended acknowledgement's attributes: the kernel's words, the
    /// offset of the attribute it refused, the type it missed, and a
    /// cookie, which says nothing read.
    fn explaining() -> Vec<u8> {
        let mut writer = crate::attributes::Writer::new();
        writer
            .string(1, "no device matches name")
            .u32(2, 24)
            .u32(5, 2)
            .put(3, &[1, 2, 3, 4]);
        writer.bytes().expect("written").into_vec()
    }

    /// Verifies: REQ-NETLINK-27, REQ-NETLINK-3. Technique: partition. Oracle: specification.
    /// netlink(7)'s extended acknowledgement: the kernel's words, the
    /// refused attribute's offset and the missing type are read after the
    /// echoed request, whole or capped; without `ACKNOWLEDGEMENT_ATTRIBUTES` nothing
    /// is said beside the errno.
    #[test]
    fn a_refusal_says_the_kernel_s_words_and_the_attribute_it_refused() {
        for capped in [true, false] {
            let (outcome, _, _) = heard(&acknowledged(-19, capped, Some(explaining())));
            let refused = outcome.expect_err("ENODEV");
            assert_eq!(refused.errno(), Some(19));
            let Error::Refused { explanation, .. } = &refused else {
                panic!("a refusal");
            };
            assert_eq!(
                explanation,
                &Explanation {
                    message: Some("no device matches name".to_owned()),
                    offset: Some(24),
                    missing: Some(2),
                },
                "capped: {capped}"
            );
            assert_eq!(
                refused.to_string(),
                "the kernel refused the request, saying \"no device matches name\""
            );
            assert_eq!(
                atomos_error::said(&refused),
                "the kernel refused the request, saying \"no device matches name\": No such \
                 device (os error 19)"
            );
        }
        let (outcome, _, _) = heard(&acknowledged(-19, false, None));
        let Err(Error::Refused { explanation, .. }) = outcome else {
            panic!("a refusal");
        };
        assert_eq!(explanation, Explanation::default());
        // The acknowledgement of a request done may carry a warning: it is
        // done all the same.
        let (outcome, _, _) = heard(&acknowledged(0, true, Some(explaining())));
        assert_eq!(outcome.expect("done"), Heard::Acknowledged);
    }

    /// Verifies: REQ-NETLINK-27, REQ-NETLINK-4. Technique: boundary. Oracle: specification.
    /// An extended acknowledgement that does not hold together -- an echoed
    /// request longer than the message, attributes that overrun, words
    /// without their NUL, an offset of the wrong size -- refuses the
    /// answer as undecodable.
    #[test]
    fn an_explanation_that_does_not_hold_together_is_undecodable() {
        let mut overrun = acknowledged(-22, false, Some(explaining()));
        // The echoed request's length (after the header and the code) says
        // more than the message holds.
        overrun[20..24].copy_from_slice(&4096_u32.to_ne_bytes());
        assert!(matches!(heard(&overrun).0, Err(Error::Undecodable)));
        let mut short = acknowledged(-22, false, None);
        short.truncate(20);
        short[..4].copy_from_slice(&20_u32.to_ne_bytes());
        short[6..8].copy_from_slice(&ACKNOWLEDGEMENT_ATTRIBUTES.to_ne_bytes());
        assert!(
            matches!(heard(&short).0, Err(Error::Undecodable)),
            "no echo"
        );
        for tlvs in [
            vec![9, 0, 1, 0, b'x'],
            vec![5, 0, 1, 0, b'x', 0, 0, 0],
            vec![5, 0, 2, 0, 1, 0, 0, 0],
        ] {
            let (outcome, _, _) = heard(&acknowledged(-22, true, Some(tlvs.clone())));
            assert!(matches!(outcome, Err(Error::Undecodable)), "{tlvs:?}");
        }
        let mut missing = crate::attributes::Writer::new();
        missing.u8(5, 1);
        let missing = missing.bytes().expect("written").into_vec();
        let (outcome, _, _) = heard(&acknowledged(-22, true, Some(missing)));
        assert!(matches!(outcome, Err(Error::Undecodable)));
    }

    /// Verifies: REQ-NETLINK-27, REQ-NETLINK-3. Technique: partition. Oracle: specification.
    /// A dump the kernel ended with an errno says why right after its code.
    #[test]
    fn a_dump_ended_with_an_errno_says_why_after_its_code() {
        let mut done = (-22_i32).to_ne_bytes().to_vec();
        done.extend(explaining());
        let (outcome, _, _) = heard(&bytes(
            7,
            MULTIPART | ACKNOWLEDGEMENT_ATTRIBUTES,
            (CONTROL_DONE, done.clone()),
        ));
        let Err(Error::Refused { explanation, .. }) = outcome else {
            panic!("a refusal");
        };
        assert_eq!(explanation.offset, Some(24));
        let (outcome, _, _) = heard(&bytes(7, MULTIPART, (CONTROL_DONE, done)));
        let Err(Error::Refused { explanation, .. }) = outcome else {
            panic!("a refusal");
        };
        assert_eq!(
            explanation,
            Explanation::default(),
            "no ACKNOWLEDGEMENT_ATTRIBUTES"
        );
        let mut broken = (-22_i32).to_ne_bytes().to_vec();
        broken.extend([9, 0, 1, 0]);
        let (outcome, _, _) = heard(&bytes(
            7,
            ACKNOWLEDGEMENT_ATTRIBUTES,
            (CONTROL_DONE, broken),
        ));
        assert!(matches!(outcome, Err(Error::Undecodable)));
        assert_eq!(Error::refused(1).errno(), Some(1));
    }

    /// Verifies: REQ-NETLINK-2, REQ-NETLINK-4. Technique: partition. Oracle: specification.
    /// Announcements are read whatever their sequence, each message in
    /// order, control messages passed over; bytes that are no message, or
    /// a message of another family, refuse them.
    #[test]
    fn announcements_are_read_in_order_whatever_their_sequence() {
        let mut datagram = bytes(0, 0, link("eth0"));
        datagram.extend(bytes(0, 0, (CONTROL_NOTHING, Vec::new())));
        datagram.extend(bytes(9, 0, link("eth1")));
        datagram.extend(bytes(0, 0, done(0)));
        let mut names = Vec::new();
        super::announced(&datagram, |message: RouteNetlinkMessage| {
            names.extend(names_in(&message));
        })
        .expect("read");
        assert_eq!(names, ["eth0", "eth1"]);
        assert!(matches!(
            super::announced(&[1, 2, 3], |_: RouteNetlinkMessage| {}),
            Err(Error::Undecodable)
        ));
        let mut unknown = bytes(0, 0, link("lo"));
        unknown[4] = 0xff;
        unknown[5] = 0xff;
        assert!(matches!(
            super::announced(&unknown, |_: RouteNetlinkMessage| {}),
            Err(Error::Undecodable)
        ));
    }

    /// The answer to request 7, read from one datagram that ends its dump,
    /// changed by the kernel meanwhile where `interrupted` says so.
    fn dumped(interrupted: bool) -> super::Answer {
        let flags = if interrupted {
            MULTIPART | DUMP_INTERRUPTED
        } else {
            MULTIPART
        };
        let mut answer = Requests { last: 6 }.framed(&named("asked"), DUMP).answer();
        let heard = answer.read(&bytes(7, flags, done(0)), |_: RouteNetlinkMessage| {});
        assert_eq!(heard.expect("read"), Heard::Dumped);
        answer
    }

    /// Verifies: REQ-NETLINK-5. Technique: boundary. Oracle: specification.
    #[test]
    fn a_dump_interrupted_is_asked_again_and_given_up_after_its_count() {
        let mut dumps = 0;
        let answer: Result<u32, Interrupted> = redumped(|| {
            dumps += 1;
            Ok((dumps, dumped(dumps < 3)))
        });
        assert_eq!(answer, Ok(3));
        let mut dumps = 0;
        let answer: Result<(), Interrupted> = redumped(|| {
            dumps += 1;
            Ok(((), dumped(true)))
        });
        assert_eq!(answer, Err(Interrupted));
        assert_eq!(dumps, DUMPS);
        assert_eq!(
            Interrupted.to_string(),
            "the kernel changed its tables during every one of 8 dumps"
        );
        let failed: Result<(), Interrupted> = redumped(|| Err(Interrupted));
        assert_eq!(failed, Err(Interrupted), "a dump's own failure ends it");
        let said = std::io::Error::from(Interrupted);
        assert_eq!(said.kind(), std::io::ErrorKind::Other);
        assert_eq!(said.to_string(), Interrupted.to_string());
    }

    /// Verifies: REQ-NETLINK-31, REQ-NETLINK-1. Technique: partition. Oracle: specification.
    /// The header's flags, the control messages' types and the extended
    /// acknowledgement's attributes are the kernel's own
    /// (`linux/netlink.h`, as `linux-raw-sys` holds it).
    #[test]
    fn the_flags_and_control_types_are_the_kernel_s() {
        use linux_raw_sys::netlink as kernel;
        let number = |constant: u32| u16::try_from(constant).expect("sixteen bits");
        assert_eq!(REQUEST, number(kernel::NLM_F_REQUEST));
        assert_eq!(MULTIPART, number(kernel::NLM_F_MULTI));
        assert_eq!(ACKNOWLEDGE, number(kernel::NLM_F_ACK));
        assert_eq!(DUMP_INTERRUPTED, number(kernel::NLM_F_DUMP_INTR));
        assert_eq!(DUMP, number(kernel::NLM_F_DUMP));
        assert_eq!(super::flags::REPLACE, number(kernel::NLM_F_REPLACE));
        assert_eq!(super::flags::EXCLUSIVE, number(kernel::NLM_F_EXCL));
        assert_eq!(super::flags::CREATE, number(kernel::NLM_F_CREATE));
        assert_eq!(CAPPED, number(kernel::NLM_F_CAPPED));
        assert_eq!(ACKNOWLEDGEMENT_ATTRIBUTES, number(kernel::NLM_F_ACK_TLVS));
        assert_eq!(CONTROL_NOTHING, number(kernel::NLMSG_NOOP));
        assert_eq!(CONTROL_ERROR, number(kernel::NLMSG_ERROR));
        assert_eq!(CONTROL_DONE, number(kernel::NLMSG_DONE));
        assert_eq!(CONTROL_OVERRUN, number(kernel::NLMSG_OVERRUN));
        assert_eq!(super::LEAST_FAMILY_TYPE, number(kernel::NLMSG_MIN_TYPE));
        for (ours, theirs) in [
            (
                super::EXPLAINED_MESSAGE,
                kernel::nlmsgerr_attrs::NLMSGERR_ATTR_MSG,
            ),
            (
                super::EXPLAINED_OFFSET,
                kernel::nlmsgerr_attrs::NLMSGERR_ATTR_OFFS,
            ),
            (
                super::EXPLAINED_MISSING,
                kernel::nlmsgerr_attrs::NLMSGERR_ATTR_MISS_TYPE,
            ),
        ] {
            assert_eq!(ours, number(theirs as u32), "{theirs:?}");
        }
    }

    /// Verifies: REQ-NETLINK-1. Technique: partition. Oracle: specification.
    /// netlink(7)'s `nlmsghdr`: the length counts the header and the
    /// payload, not the padding after it; the port is nought.
    #[test]
    fn a_message_is_framed_with_its_length_and_padded() {
        let framed = frame(0x1d, MULTIPART, 9, &[1, 2, 3]);
        assert_eq!(framed.len(), 20);
        assert_eq!(framed[..4], 19_u32.to_ne_bytes());
        assert_eq!(framed[4..6], 0x1d_u16.to_ne_bytes());
        assert_eq!(framed[6..8], MULTIPART.to_ne_bytes());
        assert_eq!(framed[8..12], 9_u32.to_ne_bytes());
        assert_eq!(framed[12..16], [0; 4]);
        assert_eq!(framed[16..], [1, 2, 3, 0]);
        let datagram = [framed.clone(), framed].concat();
        let read: Vec<_> = super::messages(&datagram).collect();
        assert_eq!(read.len(), 2);
        let first = read[0].as_ref().expect("a message");
        assert_eq!(
            (
                first.message_type,
                first.flags,
                first.sequence,
                first.payload
            ),
            (0x1d, MULTIPART, 9, &[1, 2, 3][..])
        );
    }

    /// Verifies: REQ-NETLINK-4. Technique: boundary. Oracle: specification.
    /// Bytes that are no message end the messages with one refusal: fewer
    /// than a header, and a length below a header's.
    #[test]
    fn bytes_that_are_no_message_end_the_messages_refused() {
        let mut short = frame(0x1d, 0, 1, &[]);
        short[..4].copy_from_slice(&15_u32.to_ne_bytes());
        for bytes in [&[1, 2, 3][..], &short] {
            let read: Vec<_> = super::messages(bytes).collect();
            assert!(
                matches!(read.as_slice(), [Err(Error::Undecodable)]),
                "{bytes:?}"
            );
        }
        assert_eq!(super::messages(&[]).count(), 0);
    }

    /// Verifies: REQ-NETLINK-3, REQ-NETLINK-4. Technique: boundary. Oracle: specification.
    /// A control message too short for its code is no answer; one of a
    /// control type netlink(7) does not name, and an overrun, are passed
    /// over as no part of it.
    #[test]
    fn control_messages_without_their_code_are_undecodable() {
        for kind in [CONTROL_DONE, CONTROL_ERROR] {
            let (outcome, _, _) = heard(&bytes(7, 0, (kind, vec![0, 0])));
            assert!(matches!(outcome, Err(Error::Undecodable)), "{kind}");
        }
        let mut datagram = bytes(7, 0, (CONTROL_OVERRUN, Vec::new()));
        datagram.extend(bytes(7, 0, (5, vec![1])));
        datagram.extend(bytes(7, MULTIPART, link("lo")));
        let (outcome, names, _) = heard(&datagram);
        assert_eq!(outcome.expect("read"), Heard::Continues);
        assert_eq!(names, ["lo"]);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-NETLINK-1, REQ-NETLINK-2. Technique: property. Oracle: relation.
        /// Property: what the framer writes, the reader reads back --
        /// every message of the answer's sequence in the order written, and
        /// none of another (`ours` says which are the answer's).
        #[test]
        fn frames_written_read_back_in_order_and_foreign_ones_passed_over(
            messages in proptest::collection::vec(("[a-z]{1,15}", any::<bool>()), 0..24),
        ) {
            let mut ours = Requests::default();
            let asked = ours.framed(&named("asked"), DUMP);
            let mut theirs = Requests { last: asked.sequence() };
            let mut datagram = Vec::new();
            let mut expected = Vec::new();
            for (name, of_the_answer) in &messages {
                let framed = if *of_the_answer {
                    expected.push(name.clone());
                    // The answer's own number, as the kernel's reply carries.
                    Requests { last: asked.sequence() - 1 }.framed(&named(name), MULTIPART)
                } else {
                    theirs.framed(&named(name), MULTIPART)
                };
                datagram.extend_from_slice(framed.bytes());
                datagram.resize(datagram.len().next_multiple_of(4), 0);
            }
            let mut answer = asked.answer();
            let mut read = Vec::new();
            let heard = answer.read(&datagram, |message: RouteNetlinkMessage| {
                read.extend(names_in(&message));
            });
            proptest::prop_assert_eq!(heard.expect("read"), Heard::Continues);
            proptest::prop_assert_eq!(read, expected);
        }

        /// Verifies: REQ-NETLINK-4. Technique: property. Oracle: invariant.
        /// Property: any bytes are read or refused, never a panic.
        #[test]
        fn any_bytes_are_read_or_refused(
            bytes in proptest::collection::vec(any::<u8>(), 0..512),
        ) {
            let mut answer = Requests::default().framed(&named("asked"), DUMP).answer();
            let _ = answer.read(&bytes, |_: RouteNetlinkMessage| {});
        }
    }
}
