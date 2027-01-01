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
//! - [`nftables`]: the tables `nf_tables` holds, their sets and elements,
//!   read; and a transaction of them written as one batch, committed whole
//!   or refused at the change that failed.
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
//! **The messages are `netlink-packet-core`'s** (decision 0121), each
//! family's payload the route family's crate's or its reader's own type --
//! the controller, ethtool, nl80211, `nf_tables` (decision 0360), the
//! sockets' diagnostics (decision 0312 §4, amended 2026-12-29):
//! anything that is
//! [`netlink_packet_core::NetlinkDeserializable`] is read here, and anything
//! that is [`netlink_packet_core::NetlinkSerializable`] framed.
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
//! use atomos_netlink::{Heard, Requests};
//! use netlink_packet_core::{
//!     ErrorMessage, NLM_F_ACK, NetlinkHeader, NetlinkMessage, NetlinkPayload,
//! };
//! use netlink_packet_route::RouteNetlinkMessage;
//! use netlink_packet_route::link::LinkMessage;
//!
//! let mut requests = Requests::default();
//! let link = RouteNetlinkMessage::SetLink(LinkMessage::default());
//! let request = requests.framed(link, NLM_F_ACK);
//! // The kernel's acknowledgement: an error message of the request's
//! // sequence, carrying no error.
//! let mut header = NetlinkHeader::default();
//! header.sequence_number = request.sequence();
//! let payload = NetlinkPayload::Error(ErrorMessage::default());
//! let mut acknowledgement = NetlinkMessage::<RouteNetlinkMessage>::new(header, payload);
//! acknowledgement.finalize();
//! let mut datagram = vec![0; acknowledgement.buffer_len()];
//! acknowledgement.serialize(&mut datagram);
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

use netlink_packet_core::{
    NLM_F_ACK_TLVS, NLM_F_CAPPED, NLM_F_DUMP_INTR, NLM_F_REQUEST, NLMSG_DONE, NLMSG_ERROR,
    NLMSG_NOOP, NLMSG_OVERRUN, NetlinkBuffer,
};

// The payload of a request and of an answer is `netlink-packet-core`'s
// (decision 0121): a caller frames and reads whatever implements its
// traits, so it names the very traits this crate was built against.
pub use netlink_packet_core::{NetlinkDeserializable, NetlinkSerializable};
// The flag a request for every object of a kind is framed with, so that a
// caller asks a dump of this crate and of no other reader of netlink's
// (C-TECHNOLOGIES-1).
// The flag a request for every object of a kind carries, a dump's.
pub use netlink_packet_core::NLM_F_DUMP;
// A message as the kernel frames it -- its header, its payload, the end of
// a dump and the flag of each message a dump holds -- which a caller's tests
// write as the kernel would, for its reading of what the kernel answers.
pub use netlink_packet_core::{
    DoneMessage, NLM_F_MULTIPART, NetlinkHeader, NetlinkMessage, NetlinkPayload,
};
// The flags a request that makes or changes an object carries: an answer
// asked, an object made, made only where none is, or one replaced.
pub use netlink_packet_core::{NLM_F_ACK, NLM_F_CREATE, NLM_F_EXCL, NLM_F_REPLACE};
// The route family's messages, which `route` reads into its objects and a
// caller asks the kernel in, are `netlink-packet-route`'s (decision 0121).
pub use netlink_packet_route::RouteNetlinkMessage;
// Each kind of the route family's messages `route` reads one object of.
pub use netlink_packet_route::address::AddressMessage;
// An address's attributes, which a caller writes an address it asks the
// kernel to hold with, and a test frames an address the kernel would say.
pub use netlink_packet_route::address::AddressAttribute;
// A link's message, read by `route::link`, and the operational state the
// kernel says a link is in (RFC 2863), which `route::KernelLink` holds.
pub use netlink_packet_route::link::{LinkMessage, State as OperationalState};
// A link's attributes, which a caller reads of a link the kernel says
// beyond `route::link`'s object, and the test daemon's tests write into the
// requests it answers.
pub use netlink_packet_route::link::LinkAttribute;
// A link's kind, its flags and a virtual Ethernet pair's data, and the
// attribute that carries them, which a caller writes a link it asks the
// kernel to make with.
pub use netlink_packet_route::link::{InfoData, InfoKind, InfoVeth, LinkFlags, LinkInfo};
// A neighbour's message, read by `route::neighbour`, and the state the
// kernel says a neighbour is in, which `route::KernelNeighbour` holds.
pub use netlink_packet_route::neighbour::{NeighbourMessage, NeighbourState};
// The family an address is of, which a caller writes a neighbour's message
// with.
pub use netlink_packet_route::AddressFamily;
// A neighbour's attributes, its address and its flags, which a caller
// writes a neighbour it asks the kernel to hold with.
pub use netlink_packet_route::neighbour::{NeighbourAddress, NeighbourAttribute, NeighbourFlags};
// A route's message, read by `route::route`.
pub use netlink_packet_route::route::RouteMessage;
// A routing rule's message, read by `route::rule`.
pub use netlink_packet_route::rule::RuleMessage;

/// The highest errno the kernel has (`MAX_ERRNO`, `include/linux/err.h`):
/// the code of an error message, or of the end of a dump, is nought or an
/// errno negated, so in `-MAX_ERRNO..=0`.
const MOST_ERRNO: i32 = 4095;

/// How often a dump the kernel changed while it was read is asked again
/// before the reader gives up: a table that changes during every one of
/// this many dumps is a storm, which the next announcement asks about
/// again.
pub const DUMPS: u32 = 8;

atomos_error::error! {
    /// Why an answer is none.
    #[derive(Debug)]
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
    if flags & NLM_F_ACK_TLVS == 0 {
        return Ok(Explanation::default());
    }
    let echoed = if flags & NLM_F_CAPPED == 0 {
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

atomos_error::error! {
    /// A dump the kernel changed while it was read, during every one of
    /// [`DUMPS`] attempts.
    #[error("the kernel changed its tables during every one of {} dumps", DUMPS)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Interrupted;
}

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
    pub fn framed<T: NetlinkSerializable>(&mut self, payload: T, flags: u16) -> Request {
        let sequence = self.next();
        let mut header = NetlinkHeader::default();
        header.flags = NLM_F_REQUEST | flags;
        header.sequence_number = sequence;
        let mut message = NetlinkMessage::new(header, NetlinkPayload::InnerMessage(payload));
        message.finalize();
        let mut bytes = vec![0; message.buffer_len()];
        message.serialize(&mut bytes);
        Request { sequence, bytes }
    }

    /// The next sequence number, nought passed over: a request's, or a
    /// message's of a batch of `nf_tables` ([`nftables::batch`]).
    pub(crate) fn next(&mut self) -> u32 {
        self.last = self.last.checked_add(1).unwrap_or(1);
        self.last
    }
}

/// A request, framed: what is sent, and the number its answer carries.
/// Its bytes are wiped when it goes, and its `Debug` says their length
/// alone, as a request may carry a secret (a WireGuard key; decision
/// 0156).
#[derive(Clone, PartialEq, Eq)]
pub struct Request {
    sequence: u32,
    bytes: Vec<u8>,
}

impl Drop for Request {
    fn drop(&mut self) {
        atomos_secret::Zeroize::zeroize(&mut self.bytes);
    }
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
    pub fn read<T: NetlinkDeserializable>(
        &mut self,
        datagram: &[u8],
        mut each: impl FnMut(T),
    ) -> Result<Heard, Error> {
        let mut rest = datagram;
        while !rest.is_empty() {
            let buffer = NetlinkBuffer::new_checked(rest).map_err(|_| Error::Undecodable)?;
            let length = buffer.length() as usize;
            let ours = buffer.sequence_number() == self.sequence;
            let message = &rest[..length];
            // The next message starts at the next multiple of four.
            rest = rest.get(length.next_multiple_of(4)..).unwrap_or_default();
            if !ours {
                continue;
            }
            let message =
                NetlinkMessage::<T>::deserialize(message).map_err(|_| Error::Undecodable)?;
            let flags = message.header.flags;
            self.interrupted |= flags & NLM_F_DUMP_INTR != 0;
            match message.payload {
                NetlinkPayload::InnerMessage(inner) => each(inner),
                // A dump the kernel ended early says why in its last
                // message: what it read is not the whole.
                NetlinkPayload::Done(done) => {
                    return match done.code {
                        0 => Ok(Heard::Dumped),
                        // The end of a dump carries the extended
                        // acknowledgement's attributes right after its
                        // code.
                        code => Err(refusal(
                            code,
                            if flags & NLM_F_ACK_TLVS == 0 {
                                Explanation::default()
                            } else {
                                explained(&done.extended_ack)?
                            },
                        )),
                    };
                }
                NetlinkPayload::Error(error) => {
                    return match error.code {
                        None => Ok(Heard::Acknowledged),
                        Some(code) => {
                            Err(refusal(code.get(), error_explained(flags, &error.header)?))
                        }
                    };
                }
                // `NLMSG_NOOP`, and `NLMSG_OVERRUN`, which the kernel does
                // not send: no part of the answer.
                _ => {}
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
pub trait Announcement: NetlinkDeserializable {
    /// Whether a message of `message_type`, carrying `payload`, is of a
    /// kind the reader reads.
    fn reads(message_type: u16, payload: &[u8]) -> bool;
}

impl Announcement for RouteNetlinkMessage {
    /// Every one: the groups atomos hears of the route family -- links,
    /// addresses, routes, rules -- announce no kind its reader does not
    /// read.
    fn reads(_: u16, _: &[u8]) -> bool {
        true
    }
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
    let mut rest = datagram;
    while !rest.is_empty() {
        let buffer = NetlinkBuffer::new_checked(rest).map_err(|_| Error::Undecodable)?;
        let length = buffer.length() as usize;
        let kind = buffer.message_type();
        let control = matches!(kind, NLMSG_NOOP | NLMSG_ERROR | NLMSG_DONE | NLMSG_OVERRUN);
        let read = control || T::reads(kind, buffer.payload());
        let message = &rest[..length];
        rest = rest.get(length.next_multiple_of(4)..).unwrap_or_default();
        if !read {
            continue;
        }
        let message = NetlinkMessage::<T>::deserialize(message).map_err(|_| Error::Undecodable)?;
        if let NetlinkPayload::InnerMessage(inner) = message.payload {
            each(inner);
        }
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
    use std::num::NonZeroI32;

    use netlink_packet_core::{
        DoneMessage, ErrorMessage, NLM_F_ACK, NLM_F_ACK_TLVS, NLM_F_CAPPED, NLM_F_DUMP,
        NLM_F_DUMP_INTR, NLM_F_MULTIPART, NLM_F_REQUEST, NetlinkHeader, NetlinkMessage,
        NetlinkPayload,
    };
    use netlink_packet_route::RouteNetlinkMessage;
    use netlink_packet_route::link::{LinkAttribute, LinkMessage};
    use proptest::prelude::{any, proptest};

    use super::{Answer, DUMPS, Error, Explanation, Heard, Interrupted, Requests, redumped};

    /// One message of `sequence` with `flags`, as the kernel writes it,
    /// padded to the next multiple of four as the next message starts.
    fn bytes(sequence: u32, flags: u16, payload: NetlinkPayload<RouteNetlinkMessage>) -> Vec<u8> {
        let mut header = NetlinkHeader::default();
        header.sequence_number = sequence;
        header.flags = flags;
        let mut message = NetlinkMessage::new(header, payload);
        message.finalize();
        let mut bytes = vec![0; message.buffer_len()];
        message.serialize(&mut bytes);
        bytes.resize(bytes.len().next_multiple_of(4), 0);
        bytes
    }

    fn named(name: &str) -> RouteNetlinkMessage {
        let mut message = LinkMessage::default();
        message
            .attributes
            .push(LinkAttribute::IfName(name.to_owned()));
        RouteNetlinkMessage::NewLink(message)
    }

    fn link(name: &str) -> NetlinkPayload<RouteNetlinkMessage> {
        NetlinkPayload::InnerMessage(named(name))
    }

    fn done(code: i32) -> NetlinkPayload<RouteNetlinkMessage> {
        let mut done = DoneMessage::default();
        done.code = code;
        NetlinkPayload::Done(done)
    }

    fn error(code: i32) -> NetlinkPayload<RouteNetlinkMessage> {
        let mut message = ErrorMessage::default();
        message.code = NonZeroI32::new(code);
        NetlinkPayload::Error(message)
    }

    /// What the answer to request 7 reads `datagram` as: the outcome, the
    /// names of the links handed on, and whether it was interrupted.
    fn heard(datagram: &[u8]) -> (Result<Heard, Error>, Vec<String>, bool) {
        let mut requests = Requests { last: 6 };
        let mut answer = requests.framed(named("asked"), NLM_F_DUMP).answer();
        let mut names = Vec::new();
        let outcome = answer.read(datagram, |message: RouteNetlinkMessage| {
            if let RouteNetlinkMessage::NewLink(link) = message {
                for attribute in link.attributes {
                    if let LinkAttribute::IfName(name) = attribute {
                        names.push(name);
                    }
                }
            }
        });
        (outcome, names, answer.interrupted())
    }

    /// Verifies: REQ-NETLINK-1. Technique: partition. Oracle: specification.
    #[test]
    fn a_request_is_framed_with_its_number_its_flags_and_its_payload() {
        // Specification: netlink(7)'s `nlmsghdr` -- length, type, flags,
        // sequence, port -- then the payload, in the host's byte order.
        let mut requests = Requests::default();
        let first = requests.framed(named("lo"), NLM_F_DUMP);
        let second = requests.framed(named("lo"), NLM_F_ACK);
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
        assert_eq!(
            header(&first),
            (first.bytes().len(), 16, NLM_F_REQUEST | NLM_F_DUMP, 1)
        );
        assert_eq!(header(&second).2, NLM_F_REQUEST | NLM_F_ACK);
    }

    /// Verifies: REQ-NETLINK-2. Technique: partition. Oracle: specification.
    /// The kernel's announcements are read by the number they carry,
    /// nought: an answer to a request in the same datagram is passed over.
    #[test]
    fn the_kernel_s_announcements_are_read_as_an_answer_that_never_ends() {
        let mut datagram = bytes(0, 0, link("announced"));
        datagram.extend(bytes(7, 0, link("asked")));
        let mut names = Vec::new();
        let heard =
            Answer::announcements().read(&datagram, |message: RouteNetlinkMessage| {
                if let RouteNetlinkMessage::NewLink(link) = message {
                    names.extend(link.attributes.into_iter().filter_map(
                        |attribute| match attribute {
                            LinkAttribute::IfName(name) => Some(name),
                            _ => None,
                        },
                    ));
                }
            });
        assert_eq!(heard.expect("read"), Heard::Continues);
        assert_eq!(names, ["announced"]);
    }

    /// Verifies: REQ-NETLINK-1. Technique: boundary. Oracle: specification.
    #[test]
    fn the_numbers_wrap_past_nought_which_the_kernel_s_announcements_carry() {
        let mut requests = Requests { last: u32::MAX };
        assert_eq!(requests.framed(named("lo"), 0).sequence(), 1);
    }

    /// Verifies: REQ-NETLINK-2. Technique: partition. Oracle: specification.
    #[test]
    fn a_dump_s_messages_are_handed_on_in_order_and_others_passed_over() {
        let mut datagram = bytes(7, NLM_F_MULTIPART, link("lo"));
        datagram.extend(bytes(9, NLM_F_MULTIPART, link("announced")));
        datagram.extend(bytes(7, NLM_F_MULTIPART, NetlinkPayload::Noop));
        datagram.extend(bytes(7, NLM_F_MULTIPART, link("eth0")));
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
        let mut datagram = bytes(7, NLM_F_MULTIPART | NLM_F_DUMP_INTR, link("lo"));
        datagram.extend(bytes(7, NLM_F_MULTIPART, done(0)));
        // What comes after the end is no part of the answer.
        datagram.extend(bytes(7, NLM_F_MULTIPART, link("after")));
        let (outcome, names, interrupted) = heard(&datagram);
        assert_eq!(outcome.expect("read"), Heard::Dumped);
        assert_eq!(names, ["lo"]);
        assert!(interrupted, "NLM_F_DUMP_INTR");
        let (_, _, interrupted) = heard(&bytes(7, NLM_F_MULTIPART, done(0)));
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
        let mut datagram = bytes(7, NLM_F_MULTIPART, link("lo"));
        datagram.extend(bytes(7, NLM_F_MULTIPART, done(-12)));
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
        let mut datagram = bytes(7, NLM_F_MULTIPART, link("eth0"));
        datagram.extend(&unknown);
        assert!(matches!(heard(&datagram).0, Err(Error::Undecodable)));
        // One of another sequence is passed over unread.
        unknown[8] = 9;
        let mut datagram = unknown;
        datagram.extend(bytes(7, NLM_F_MULTIPART, link("eth0")));
        let (outcome, names, _) = heard(&datagram);
        assert_eq!(outcome.expect("read"), Heard::Continues);
        assert_eq!(names, ["eth0"]);
    }

    /// An error message of request 7 carrying `code`, the request echoed as
    /// the kernel echoes it -- its header alone where `capped`, else whole
    /// -- and, where `tlvs` are some, the extended acknowledgement's
    /// attributes after it (`netlink_ack`).
    fn acknowledged(code: i32, capped: bool, tlvs: Option<Vec<u8>>) -> Vec<u8> {
        let request = Requests { last: 6 }.framed(named("asked"), NLM_F_ACK);
        let echoed = if capped {
            request.bytes()[..16].to_vec()
        } else {
            request.bytes().to_vec()
        };
        let mut flags = 0;
        if capped {
            flags |= NLM_F_CAPPED;
        }
        let mut after_code = echoed;
        if let Some(tlvs) = tlvs {
            flags |= NLM_F_ACK_TLVS;
            after_code.resize(after_code.len().next_multiple_of(4), 0);
            after_code.extend(tlvs);
        }
        let mut message = ErrorMessage::default();
        message.code = NonZeroI32::new(code);
        message.header = after_code;
        bytes(7, flags, NetlinkPayload::Error(message))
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
        writer.bytes().expect("written")
    }

    /// Verifies: REQ-NETLINK-27, REQ-NETLINK-3. Technique: partition. Oracle: specification.
    /// netlink(7)'s extended acknowledgement: the kernel's words, the
    /// refused attribute's offset and the missing type are read after the
    /// echoed request, whole or capped; without `NLM_F_ACK_TLVS` nothing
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
        short[6..8].copy_from_slice(&NLM_F_ACK_TLVS.to_ne_bytes());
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
        let missing = missing.bytes().expect("written");
        let (outcome, _, _) = heard(&acknowledged(-22, true, Some(missing)));
        assert!(matches!(outcome, Err(Error::Undecodable)));
    }

    /// Verifies: REQ-NETLINK-27, REQ-NETLINK-3. Technique: partition. Oracle: specification.
    /// A dump the kernel ended with an errno says why right after its code.
    #[test]
    fn a_dump_ended_with_an_errno_says_why_after_its_code() {
        let mut done = DoneMessage::default();
        done.code = -22;
        done.extended_ack = explaining();
        let (outcome, _, _) = heard(&bytes(
            7,
            NLM_F_MULTIPART | NLM_F_ACK_TLVS,
            NetlinkPayload::Done(done.clone()),
        ));
        let Err(Error::Refused { explanation, .. }) = outcome else {
            panic!("a refusal");
        };
        assert_eq!(explanation.offset, Some(24));
        let (outcome, _, _) = heard(&bytes(7, NLM_F_MULTIPART, NetlinkPayload::Done(done)));
        let Err(Error::Refused { explanation, .. }) = outcome else {
            panic!("a refusal");
        };
        assert_eq!(explanation, Explanation::default(), "no NLM_F_ACK_TLVS");
        let mut broken = DoneMessage::default();
        broken.code = -22;
        broken.extended_ack = vec![9, 0, 1, 0];
        let (outcome, _, _) = heard(&bytes(7, NLM_F_ACK_TLVS, NetlinkPayload::Done(broken)));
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
        datagram.extend(bytes(0, 0, NetlinkPayload::Noop));
        datagram.extend(bytes(9, 0, link("eth1")));
        datagram.extend(bytes(0, 0, done(0)));
        let mut names = Vec::new();
        super::announced(&datagram, |message: RouteNetlinkMessage| {
            if let RouteNetlinkMessage::NewLink(link) = message {
                for attribute in link.attributes {
                    if let LinkAttribute::IfName(name) = attribute {
                        names.push(name);
                    }
                }
            }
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
            NLM_F_MULTIPART | NLM_F_DUMP_INTR
        } else {
            NLM_F_MULTIPART
        };
        let mut answer = Requests { last: 6 }
            .framed(named("asked"), NLM_F_DUMP)
            .answer();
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
            let asked = ours.framed(named("asked"), NLM_F_DUMP);
            let mut theirs = Requests { last: asked.sequence() };
            let mut datagram = Vec::new();
            let mut expected = Vec::new();
            for (name, of_the_answer) in &messages {
                let framed = if *of_the_answer {
                    expected.push(name.clone());
                    // The answer's own number, as the kernel's reply carries.
                    Requests { last: asked.sequence() - 1 }.framed(named(name), NLM_F_MULTIPART)
                } else {
                    theirs.framed(named(name), NLM_F_MULTIPART)
                };
                datagram.extend_from_slice(framed.bytes());
                datagram.resize(datagram.len().next_multiple_of(4), 0);
            }
            let mut answer = asked.answer();
            let mut read = Vec::new();
            let heard = answer.read(&datagram, |message: RouteNetlinkMessage| {
                if let RouteNetlinkMessage::NewLink(link) = message {
                    for attribute in link.attributes {
                        if let LinkAttribute::IfName(name) = attribute {
                            read.push(name);
                        }
                    }
                }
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
            let mut answer = Requests::default().framed(named("asked"), NLM_F_DUMP).answer();
            let _ = answer.read(&bytes, |_: RouteNetlinkMessage| {});
        }
    }
}
