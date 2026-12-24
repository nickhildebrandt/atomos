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
//!   neighbours, as the kernel says them.
//!
//! **The messages are `netlink-packet-core`'s** (decision 0121), each
//! family's payload its own crate's or, for a family no maintained crate
//! has, its reader's own type: anything that is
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

pub mod route;

use std::io;

use netlink_packet_core::{
    NLM_F_DUMP_INTR, NLM_F_REQUEST, NetlinkBuffer, NetlinkHeader, NetlinkMessage, NetlinkPayload,
};

// The payload of a request and of an answer is `netlink-packet-core`'s
// (decision 0121): a caller frames and reads whatever implements its
// traits, so it names the very traits this crate was built against.
pub use netlink_packet_core::{NetlinkDeserializable, NetlinkSerializable};
// The flag a request for every object of a kind is framed with, so that a
// caller asks a dump of this crate and of no other reader of netlink's
// (C-FORMATS-1).
pub use netlink_packet_core::NLM_F_DUMP;
// The route family's messages, which `route` reads into its objects and a
// caller asks the kernel in, are `netlink-packet-route`'s (decision 0121).
pub use netlink_packet_route::RouteNetlinkMessage;
// Each kind of the route family's messages `route` reads one object of.
pub use netlink_packet_route::address::AddressMessage;
// A link's message, read by `route::link`, and the operational state the
// kernel says a link is in (RFC 2863), which `route::KernelLink` holds.
pub use netlink_packet_route::link::{LinkMessage, State as OperationalState};
// A neighbour's message, read by `route::neighbour`, and the state the
// kernel says a neighbour is in, which `route::KernelNeighbour` holds.
pub use netlink_packet_route::neighbour::{NeighbourMessage, NeighbourState};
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
    /// it said.
    #[error("the kernel refused the request")]
    Refused(#[source] io::Error),
}

impl Error {
    /// The errno of a refusal; none for an answer that cannot be read.
    #[must_use]
    pub fn errno(&self) -> Option<i32> {
        match self {
            Self::Refused(source) => source.raw_os_error(),
            Self::Undecodable => None,
        }
    }
}

/// An answer that is none, as input and output say it: a refusal as the
/// errno the kernel said, an answer that cannot be read as itself.
impl From<Error> for io::Error {
    fn from(error: Error) -> Self {
        match error {
            Error::Refused(refusal) => refusal,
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
    pub fn framed<T: NetlinkSerializable>(&mut self, payload: T, flags: u16) -> Request {
        self.last = self.last.checked_add(1).unwrap_or(1);
        let mut header = NetlinkHeader::default();
        header.flags = NLM_F_REQUEST | flags;
        header.sequence_number = self.last;
        let mut message = NetlinkMessage::new(header, NetlinkPayload::InnerMessage(payload));
        message.finalize();
        let mut bytes = vec![0; message.buffer_len()];
        message.serialize(&mut bytes);
        Request {
            sequence: self.last,
            bytes,
        }
    }
}

/// A request, framed: what is sent, and the number its answer carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    sequence: u32,
    bytes: Vec<u8>,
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
            self.interrupted |= message.header.flags & NLM_F_DUMP_INTR != 0;
            match message.payload {
                NetlinkPayload::InnerMessage(inner) => each(inner),
                // A dump the kernel ended early says why in its last
                // message: what it read is not the whole.
                NetlinkPayload::Done(done) => {
                    return match done.code {
                        0 => Ok(Heard::Dumped),
                        code => Err(refusal(code)),
                    };
                }
                NetlinkPayload::Error(error) => {
                    return match error.code {
                        None => Ok(Heard::Acknowledged),
                        Some(code) => Err(refusal(code.get())),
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

/// The refusal a code says: an errno negated, or no answer at all where it
/// is none (the least `i32`, whose negation overflows, a positive one).
fn refusal(code: i32) -> Error {
    if (-MOST_ERRNO..0).contains(&code) {
        Error::Refused(io::Error::from_raw_os_error(-code))
    } else {
        Error::Undecodable
    }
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

#[cfg(test)]
mod tests {
    use std::num::NonZeroI32;

    use netlink_packet_core::{
        DoneMessage, ErrorMessage, NLM_F_ACK, NLM_F_DUMP, NLM_F_DUMP_INTR, NLM_F_MULTIPART,
        NLM_F_REQUEST, NetlinkHeader, NetlinkMessage, NetlinkPayload,
    };
    use netlink_packet_route::RouteNetlinkMessage;
    use netlink_packet_route::link::{LinkAttribute, LinkMessage};
    use proptest::prelude::{any, proptest};

    use super::{Answer, DUMPS, Error, Heard, Interrupted, Requests, redumped};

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
