// SPDX-License-Identifier: Apache-2.0

//! The kernel's route netlink family (rtnetlink(7)), spoken synchronously:
//! a request and its acknowledgement, a dump read to its end, and the
//! kernel's announcements of what changed.
//!
//! **The socket is atomos-syscall's; the messages are
//! `netlink-packet-route`'s.** Every system call goes through
//! `atomos-syscall`, the one crate the owner's decision A-2 (2026-12-18)
//! gathers atomos's system calls in (decision 0125); `netlink-sys`, which
//! the research named, would be a second layer of system calls beside it,
//! with `unsafe` of its own (decision 0121). What it has no call for yet --
//! extended acknowledgements (`NETLINK_EXT_ACK`), strict dumps, membership
//! of a multicast group above 32 -- is added there when it is needed; until
//! then a refusal says its errno alone, a dump is filtered here, and the
//! groups the reconciler hears are all below 32.
//!
//! **Level-triggered.** An announcement is a reason to look again, never a
//! change to apply: the reconciler reads the kernel whole after each burst
//! of them, so that one it missed -- the socket overrun (`ENOBUFS`), a dump
//! interrupted (`NLM_F_DUMP_INTR`) -- costs a look and nothing else
//! (research section 4.7).
//!
//! **A look is whole or none.** A message of a dump that cannot be read --
//! an object of a kind or with an attribute `netlink-packet-route` does not
//! know -- refuses the whole dump ([`Error::Undecodable`], decision 0121):
//! an object passed over would read as not there, a card as absent, a link
//! as one to make again.

mod decode;
mod request;

use std::io;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::net::netlink::SocketAddrNetlink;
use atomos_syscall::net::{RecvFlags, Waiting};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;
use netlink_packet_core::{
    NLM_F_ACK, NLM_F_DUMP, NLM_F_DUMP_INTR, NLM_F_REQUEST, NetlinkBuffer, NetlinkHeader,
    NetlinkMessage, NetlinkPayload,
};
use netlink_packet_route::RouteNetlinkMessage;
use netlink_packet_route::address::AddressMessage;
use netlink_packet_route::link::LinkMessage;
use netlink_packet_route::route::RouteMessage;
use netlink_packet_route::rule::RuleMessage;

use crate::kernel::{Action, Kernel, KernelKind, Observed};

pub use decode::observed;

/// Why the kernel could not be read or written.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The socket could not be made, written or read.
    #[error("the route netlink socket failed")]
    Socket(#[source] io::Error),
    /// The kernel refused a request.
    #[error("the kernel refused {what}")]
    Refused {
        /// The request, in words.
        what: String,
        /// The errno it answered with.
        #[source]
        source: io::Error,
    },
    /// An answer that is no netlink message, or one of the route family
    /// that cannot be read. The decoder's error is not kept: its message
    /// may quote the bytes it was handed (§6).
    #[error("the kernel's answer cannot be read as route netlink messages")]
    Undecodable,
    /// A dump the kernel changed while it was read, again and again.
    #[error("the kernel changed its tables during every one of {0} dumps")]
    Interrupted(u32),
}

impl Error {
    /// Whether the kernel refused because what was asked about is not
    /// there: no such route or process (`ESRCH`), entry (`ENOENT`), address
    /// (`EADDRNOTAVAIL`) or link (`ENODEV`).
    #[must_use]
    pub fn gone(&self) -> bool {
        matches!(
            self,
            Self::Refused { source, .. }
                if matches!(source.raw_os_error(), Some(2 | 3 | 19 | 99))
        )
    }
}

/// A system call on the socket that failed.
fn failed(error: Errno) -> Error {
    Error::Socket(error.into())
}

/// The multicast groups the reconciler hears, each the bit of its number
/// less one (`RTMGRP_*`, all below 32): links, the addresses and routes of
/// both families, and the rules of both.
pub const GROUPS: u32 = group(1) // RTNLGRP_LINK
    | group(5) // RTNLGRP_IPV4_IFADDR
    | group(7) // RTNLGRP_IPV4_ROUTE
    | group(8) // RTNLGRP_IPV4_RULE
    | group(9) // RTNLGRP_IPV6_IFADDR
    | group(11) // RTNLGRP_IPV6_ROUTE
    | group(19); // RTNLGRP_IPV6_RULE

/// The bit of the multicast group of `number`.
const fn group(number: u32) -> u32 {
    1 << (number - 1)
}

/// How often a dump the kernel changed under it is read again before the
/// look is given up: a table changing at every dump for this long is a
/// storm, which the next announcement asks about again.
const DUMPS: u32 = 8;

/// The most the kernel sends in one datagram, until a larger one is read:
/// a dump's datagram is at most a page or eight kilobytes, whichever is
/// larger (`NLMSG_GOODSIZE`); a peek says the size of one that is larger.
const DATAGRAM: usize = 32 * 1024;

/// A route netlink socket.
#[derive(Debug)]
pub struct Socket {
    fd: OwnedFd,
    sequence: u32,
    buffer: Vec<u8>,
}

/// What one datagram held for the request it was read for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Heard {
    /// Messages of a dump, and whether the dump goes on.
    Dumped(bool),
    /// The acknowledgement.
    Acknowledged,
}

impl Socket {
    /// A socket for requests and dumps, of no multicast group.
    ///
    /// # Errors
    ///
    /// [`Error::Socket`].
    pub fn requests() -> Result<Self, Error> {
        Self::bound(0, Waiting::Blocks)
    }

    /// A socket that hears the kernel's announcements of `groups`, and does
    /// not wait when none is there.
    ///
    /// # Errors
    ///
    /// [`Error::Socket`].
    pub fn announcements(groups: u32) -> Result<Self, Error> {
        let socket = Self::bound(groups, Waiting::Returns)?;
        // As much as the kernel lets an unprivileged socket have; a burst
        // larger still is an overrun, which costs a look and nothing else.
        atomos_syscall::net::sockopt::set_socket_recv_buffer_size(&socket.fd, 4 * 1024 * 1024)
            .map_err(failed)?;
        Ok(socket)
    }

    fn bound(groups: u32, waiting: Waiting) -> Result<Self, Error> {
        let fd = atomos_syscall::net::netlink::socket(atomos_syscall::net::netlink::ROUTE, waiting)
            .map_err(failed)?;
        atomos_syscall::net::bind(&fd, &SocketAddrNetlink::new(0, groups)).map_err(failed)?;
        Ok(Self {
            fd,
            sequence: 0,
            buffer: vec![0; DATAGRAM],
        })
    }

    /// Whether the kernel announced anything since the last call: every
    /// announcement waiting is read, and an overrun counts as one.
    ///
    /// # Errors
    ///
    /// [`Error::Socket`], but for an overrun.
    pub fn announced(&mut self) -> Result<bool, Error> {
        let mut heard = false;
        loop {
            match atomos_syscall::net::recv(&self.fd, &mut self.buffer[..], RecvFlags::DONTWAIT) {
                Err(Errno::AGAIN) => return Ok(heard),
                // An overrun: announcements were lost, which is a reason to
                // look as good as any of them.
                Err(Errno::NOBUFS) => heard = true,
                received => {
                    received.map_err(failed)?;
                    heard = true;
                }
            }
        }
    }

    /// Waits for an announcement or for one of `beside` to be ready,
    /// `longest` at most where it says a time, and says whether an
    /// announcement came: every one waiting is read. A wait a signal
    /// interrupts is made again.
    ///
    /// # Errors
    ///
    /// [`Error::Socket`], where the socket cannot be waited on or read.
    pub fn wait(
        &mut self,
        beside: &[PollFd<'_>],
        longest: Option<Duration>,
    ) -> Result<bool, Error> {
        let timeout = longest.map(Timespec::from);
        let mut watched = vec![PollFd::new(&self.fd, PollFlags::IN)];
        watched.extend_from_slice(beside);
        atomos_syscall::io::retry_on_intr(|| {
            atomos_syscall::event::poll(&mut watched, timeout.as_ref())
        })
        .map_err(failed)?;
        self.announced()
    }

    /// Sends one message, and returns its sequence number.
    fn send(&mut self, message: RouteNetlinkMessage, flags: u16) -> Result<u32, Error> {
        self.sequence = self.sequence.wrapping_add(1);
        let mut header = NetlinkHeader::default();
        header.flags = NLM_F_REQUEST | flags;
        header.sequence_number = self.sequence;
        let mut packet = NetlinkMessage::new(header, NetlinkPayload::InnerMessage(message));
        packet.finalize();
        let mut bytes = vec![0; packet.buffer_len()];
        packet.serialize(&mut bytes);
        atomos_syscall::net::sendto(&self.fd, &bytes, &SocketAddrNetlink::new(0, 0))
            .map_err(failed)?;
        Ok(self.sequence)
    }

    /// Reads one datagram whole, however large. The program installs no
    /// signal handler, so that no call is interrupted (`EINTR`).
    fn receive(&mut self) -> Result<usize, Error> {
        // A peek with the size the datagram truly has (`MSG_TRUNC`), so that
        // one larger than the buffer grows the buffer rather than being cut.
        let (_, size) = atomos_syscall::net::recv(
            &self.fd,
            &mut self.buffer[..],
            RecvFlags::PEEK | RecvFlags::TRUNC,
        )
        .map_err(failed)?;
        if size > self.buffer.len() {
            self.buffer.resize(size, 0);
        }
        let (size, _) =
            atomos_syscall::net::recv(&self.fd, &mut self.buffer[..], RecvFlags::empty())
                .map_err(failed)?;
        Ok(size)
    }

    /// Reads datagrams until the answer to `sequence` is complete, handing
    /// each message of a dump to `each`.
    fn answer(
        &mut self,
        sequence: u32,
        what: &str,
        each: &mut dyn FnMut(RouteNetlinkMessage),
    ) -> Result<bool, Error> {
        let mut interrupted = false;
        loop {
            let size = self.receive()?;
            match read(&self.buffer[..size], sequence, what, &mut interrupted, each)? {
                Some(Heard::Acknowledged | Heard::Dumped(false)) => return Ok(interrupted),
                Some(Heard::Dumped(true)) | None => {}
            }
        }
    }

    /// Asks the kernel to do one thing, and waits for its acknowledgement.
    ///
    /// # Errors
    ///
    /// [`Error::Refused`], with the kernel's errno, and [`Error::Socket`].
    pub fn request(
        &mut self,
        message: RouteNetlinkMessage,
        flags: u16,
        what: &str,
    ) -> Result<(), Error> {
        let sequence = self.send(message, flags | NLM_F_ACK)?;
        self.answer(sequence, what, &mut |_| {})?;
        Ok(())
    }

    /// Every object the kernel answers a dump request with, read again
    /// where the kernel changed the table while it was read.
    ///
    /// # Errors
    ///
    /// [`Error::Interrupted`] after eight dumps the kernel each
    /// changed, and what [`Socket::request`] fails with.
    pub fn dump(
        &mut self,
        message: &RouteNetlinkMessage,
    ) -> Result<Vec<RouteNetlinkMessage>, Error> {
        redumped(|| {
            let sequence = self.send(message.clone(), NLM_F_DUMP)?;
            let mut messages = Vec::new();
            let interrupted =
                self.answer(sequence, "a dump", &mut |message| messages.push(message))?;
            Ok((messages, interrupted))
        })
    }
}

/// What a dump answers, asked again where the kernel changed the table
/// while it was read, up to [`DUMPS`] times.
fn redumped<T>(mut dump: impl FnMut() -> Result<(T, bool), Error>) -> Result<T, Error> {
    for _ in 0..DUMPS {
        let (answer, interrupted) = dump()?;
        if !interrupted {
            return Ok(answer);
        }
    }
    Err(Error::Interrupted(DUMPS))
}

/// Reads what one datagram says of the answer to `sequence`, handing each
/// object a dump answers with to `each`: messages of another sequence -- an
/// announcement on a socket that hears some -- are passed over, and one of
/// the answer that cannot be read refuses it whole. `interrupted` is set
/// where the kernel changed the table during the dump; `what` names the
/// request in a refusal.
///
/// # Errors
///
/// [`Error::Undecodable`] for a datagram that is no netlink message, or an
/// answer's message that cannot be read; [`Error::Refused`] for the
/// kernel's refusal, or a dump it ended early.
pub fn read(
    datagram: &[u8],
    sequence: u32,
    what: &str,
    interrupted: &mut bool,
    each: &mut dyn FnMut(RouteNetlinkMessage),
) -> Result<Option<Heard>, Error> {
    let mut rest = datagram;
    let mut outcome = None;
    while !rest.is_empty() {
        let buffer = NetlinkBuffer::new_checked(rest).map_err(|_| Error::Undecodable)?;
        let length = buffer.length() as usize;
        let ours = buffer.sequence_number() == sequence;
        let message = &rest[..length];
        // The next message starts at the next multiple of four.
        rest = rest.get(length.next_multiple_of(4)..).unwrap_or_default();
        if !ours {
            continue;
        }
        let message = NetlinkMessage::<RouteNetlinkMessage>::deserialize(message)
            .map_err(|_| Error::Undecodable)?;
        *interrupted |= message.header.flags & NLM_F_DUMP_INTR != 0;
        match message.payload {
            NetlinkPayload::InnerMessage(inner) => {
                each(inner);
                outcome = Some(Heard::Dumped(true));
            }
            // A dump the kernel ended early says why in its last message:
            // what it read is not the whole, and the look is refused.
            NetlinkPayload::Done(done) if done.code < 0 => {
                return Err(Error::Refused {
                    what: what.to_owned(),
                    source: errno(done.code),
                });
            }
            NetlinkPayload::Done(_) => return Ok(Some(Heard::Dumped(false))),
            NetlinkPayload::Error(error) => match error.code {
                None => return Ok(Some(Heard::Acknowledged)),
                Some(code) => {
                    return Err(Error::Refused {
                        what: what.to_owned(),
                        source: errno(code.get()),
                    });
                }
            },
            _ => {}
        }
    }
    Ok(outcome)
}

/// The error of a code the kernel answers with, its errno negated: one no
/// errno can be -- the least `i32`, whose negation overflows -- is said as
/// the largest, which no errno is either.
fn errno(code: i32) -> io::Error {
    io::Error::from_raw_os_error(code.saturating_neg())
}

/// The kernel, over route netlink: the reconciler's.
#[derive(Debug)]
pub struct Rtnetlink {
    socket: Socket,
    devices: PathBuf,
}

impl Rtnetlink {
    /// The kernel of the network namespace the process is in, its network
    /// devices' directory `devices` -- `/sys/class/net`, [`DEVICES`] --
    /// telling its wireless cards.
    ///
    /// # Errors
    ///
    /// [`Error::Socket`].
    pub fn new(devices: &Path) -> Result<Self, Error> {
        Ok(Self {
            socket: Socket::requests()?,
            devices: devices.to_owned(),
        })
    }
}

/// The kernel's directory of network devices, each by its name.
pub const DEVICES: &str = "/sys/class/net";

/// `observed` with each card a wireless driver made said as one
/// ([`KernelKind::Wireless`]): route netlink says a card's kind no more
/// than a device, and the device's type its uevent under `devices` holds
/// -- `DEVTYPE=wlan`, the type cfg80211 gives every card it registers, as
/// systemd-networkd reads it -- says it. A card gone between the dump and
/// the reading, whose uevent is not there, stays a device.
#[must_use]
pub fn radios(mut observed: Observed, devices: &Path) -> Observed {
    for link in &mut observed.links {
        if link.kind == KernelKind::Device
            && std::fs::read_to_string(devices.join(&link.name).join("uevent"))
                .is_ok_and(|uevent| uevent.lines().any(|line| line == "DEVTYPE=wlan"))
        {
            link.kind = KernelKind::Wireless;
        }
    }
    observed
}

impl Kernel for Rtnetlink {
    fn observe(&mut self) -> Result<Observed, Error> {
        let links = self
            .socket
            .dump(&RouteNetlinkMessage::GetLink(LinkMessage::default()))?;
        let addresses = self
            .socket
            .dump(&RouteNetlinkMessage::GetAddress(AddressMessage::default()))?;
        let routes = self
            .socket
            .dump(&RouteNetlinkMessage::GetRoute(RouteMessage::default()))?;
        let rules = self
            .socket
            .dump(&RouteNetlinkMessage::GetRule(RuleMessage::default()))?;
        Ok(radios(
            decode::observed(links.iter().chain(&addresses).chain(&routes).chain(&rules)),
            &self.devices,
        ))
    }

    fn apply(&mut self, action: &Action) -> Result<(), Error> {
        let (message, flags) = request::of(action);
        self.socket.request(message, flags, &action.to_string())
    }
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::num::NonZeroI32;

    use netlink_packet_core::{
        DoneMessage, ErrorMessage, NLM_F_DUMP_INTR, NLM_F_MULTIPART, NetlinkHeader, NetlinkMessage,
        NetlinkPayload,
    };
    use netlink_packet_route::RouteNetlinkMessage;
    use netlink_packet_route::link::{LinkAttribute, LinkMessage};

    use super::{DUMPS, Error, GROUPS, Heard, Socket, group, read, redumped};

    /// One message of `sequence` with `flags`, as the kernel writes it.
    fn bytes(sequence: u32, flags: u16, payload: NetlinkPayload<RouteNetlinkMessage>) -> Vec<u8> {
        let mut header = NetlinkHeader::default();
        header.sequence_number = sequence;
        header.flags = flags;
        let mut message = NetlinkMessage::new(header, payload);
        message.finalize();
        let mut bytes = vec![0; message.buffer_len()];
        message.serialize(&mut bytes);
        // Padded to the next multiple of four, as the next message starts.
        bytes.resize(bytes.len().next_multiple_of(4), 0);
        bytes
    }

    fn link(name: &str) -> NetlinkPayload<RouteNetlinkMessage> {
        let mut message = LinkMessage::default();
        message
            .attributes
            .push(LinkAttribute::IfName(name.to_owned()));
        NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewLink(message))
    }

    fn ack(code: i32) -> NetlinkPayload<RouteNetlinkMessage> {
        let mut message = ErrorMessage::default();
        message.code = NonZeroI32::new(code);
        NetlinkPayload::Error(message)
    }

    fn hear(datagram: &[u8]) -> (Result<Option<Heard>, Error>, Vec<RouteNetlinkMessage>, bool) {
        let mut messages = Vec::new();
        let mut interrupted = false;
        let outcome = read(datagram, 7, "a test", &mut interrupted, &mut |message| {
            messages.push(message);
        });
        (outcome, messages, interrupted)
    }

    #[test]
    fn the_groups_are_the_kernel_s_bits() {
        // RTMGRP_LINK, RTMGRP_IPV4_IFADDR, RTMGRP_IPV4_ROUTE,
        // RTMGRP_IPV4_RULE, RTMGRP_IPV6_IFADDR, RTMGRP_IPV6_ROUTE as
        // rtnetlink.h has them, and RTNLGRP_IPV6_RULE (19), which has no
        // RTMGRP_ name.
        assert_eq!(GROUPS, 0x1 | 0x10 | 0x40 | 0x80 | 0x100 | 0x400 | 0x4_0000);
        assert_eq!(group(19), 0x4_0000);
    }

    #[test]
    fn a_dump_s_messages_are_handed_on_and_others_passed_over() {
        let mut datagram = bytes(7, NLM_F_MULTIPART, link("lo"));
        datagram.extend(bytes(9, NLM_F_MULTIPART, link("announced")));
        datagram.extend(bytes(7, NLM_F_MULTIPART, NetlinkPayload::Noop));
        datagram.extend(bytes(7, NLM_F_MULTIPART, link("eth0")));
        let (outcome, messages, interrupted) = hear(&datagram);
        assert!(matches!(outcome, Ok(Some(Heard::Dumped(true)))));
        assert_eq!(messages.len(), 2);
        assert!(!interrupted);
        let (outcome, messages, _) = hear(&bytes(9, 0, link("announced")));
        assert!(
            matches!(outcome, Ok(None)),
            "another sequence alone says nothing"
        );
        assert_eq!(messages, Vec::new());
        let (outcome, _, _) = hear(&[]);
        assert!(matches!(outcome, Ok(None)));
    }

    #[test]
    fn a_dump_ends_and_says_when_it_was_interrupted() {
        let mut datagram = bytes(7, NLM_F_MULTIPART | NLM_F_DUMP_INTR, link("lo"));
        datagram.extend(bytes(
            7,
            NLM_F_MULTIPART,
            NetlinkPayload::Done(DoneMessage::default()),
        ));
        let (outcome, messages, interrupted) = hear(&datagram);
        assert!(matches!(outcome, Ok(Some(Heard::Dumped(false)))));
        assert_eq!(messages.len(), 1);
        assert!(interrupted);
    }

    #[test]
    fn an_acknowledgement_and_a_refusal_are_told_apart() {
        let (outcome, _, _) = hear(&bytes(7, 0, ack(0)));
        assert!(matches!(outcome, Ok(Some(Heard::Acknowledged))));
        let (outcome, _, _) = hear(&bytes(7, 0, ack(-17)));
        // EEXIST, said with the request's words.
        assert!(matches!(
            outcome,
            Err(Error::Refused { what, source })
                if what == "a test" && source.raw_os_error() == Some(17)
        ));
    }

    #[test]
    fn a_datagram_that_is_no_message_is_undecodable() {
        let (outcome, _, _) = hear(&[1, 2, 3]);
        assert!(matches!(outcome, Err(Error::Undecodable)));
        let mut cut = bytes(7, 0, link("lo"));
        // A length that says more than the datagram holds.
        cut[0] = 200;
        let (outcome, _, _) = hear(&cut);
        assert!(matches!(outcome, Err(Error::Undecodable)));
    }

    #[test]
    fn a_message_of_the_answer_that_cannot_be_read_refuses_it_whole() {
        // A message type no route netlink message has, of the answer's
        // sequence: the dump is refused, not read without it.
        let mut unknown = bytes(7, 0, link("lo"));
        unknown[4] = 0xff;
        unknown[5] = 0xff;
        let mut datagram = bytes(7, NLM_F_MULTIPART, link("eth0"));
        datagram.extend(&unknown);
        let (outcome, _, _) = hear(&datagram);
        assert!(matches!(outcome, Err(Error::Undecodable)), "{outcome:?}");
        assert_eq!(
            atomos_error::said(&outcome.expect_err("refused"))
                .split(": ")
                .next(),
            Some("the kernel's answer cannot be read as route netlink messages")
        );
        // One of another sequence -- an announcement -- is passed over
        // unread.
        unknown[8] = 9;
        let mut datagram = unknown;
        datagram.extend(bytes(7, NLM_F_MULTIPART, link("eth0")));
        let (outcome, messages, _) = hear(&datagram);
        assert!(matches!(outcome, Ok(Some(Heard::Dumped(true)))));
        assert_eq!(messages.len(), 1);
    }

    /// The fuzz target's seeds read as the kernel's answers they stand
    /// for, so that its runs start from what the kernel says.
    #[test]
    fn the_fuzzers_seeds_are_read() {
        let seed = |name: &str| {
            let datagram = std::fs::read(format!(
                "{}/../../fuzz/corpus/read_route_netlink/{name}",
                env!("CARGO_MANIFEST_DIR")
            ))
            .expect("a seed");
            let mut messages = Vec::new();
            let mut interrupted = false;
            let outcome = read(&datagram, 1, "a seed", &mut interrupted, &mut |message| {
                messages.push(message);
            });
            (outcome, super::observed(messages.iter()))
        };
        let (outcome, links) = seed("links.bin");
        assert!(matches!(outcome, Ok(Some(Heard::Dumped(false)))));
        assert_eq!(links.link("lan_a").map(|link| link.master), Some(Some(7)));
        let (_, addresses) = seed("addresses.bin");
        assert!(addresses.addresses[0].failed);
        let (_, routes) = seed("routes-and-rules.bin");
        assert_eq!((routes.routes.len(), routes.rules.len()), (1, 1));
        let (outcome, _) = seed("refused.bin");
        assert!(
            matches!(&outcome, Err(Error::Refused { source, .. }) if source.raw_os_error() == Some(17)),
            "{outcome:?}"
        );
    }

    #[test]
    fn a_code_no_errno_can_be_is_a_refusal_all_the_same() {
        // The least `i32`, found by the fuzz target: its negation overflows.
        let mut done = DoneMessage::default();
        done.code = i32::MIN;
        let (outcome, _, _) = hear(&bytes(7, NLM_F_MULTIPART, NetlinkPayload::Done(done)));
        assert!(matches!(
            outcome,
            Err(Error::Refused { source, .. }) if source.raw_os_error() == Some(i32::MAX)
        ));
        let (outcome, _, _) = hear(&bytes(7, 0, ack(i32::MIN)));
        assert!(matches!(
            outcome,
            Err(Error::Refused { source, .. }) if source.raw_os_error() == Some(i32::MAX)
        ));
    }

    #[test]
    fn a_dump_the_kernel_ended_early_is_refused() {
        let mut done = DoneMessage::default();
        // ENOMEM, as the kernel's dump callback says it.
        done.code = -12;
        let (outcome, _, _) = hear(&bytes(7, NLM_F_MULTIPART, NetlinkPayload::Done(done)));
        assert!(matches!(
            outcome,
            Err(Error::Refused { what, source })
                if what == "a test" && source.raw_os_error() == Some(12)
        ));
    }

    #[test]
    fn a_refusal_of_what_is_not_there_is_told_apart() {
        let refused = |errno| Error::Refused {
            what: "a test".to_owned(),
            source: std::io::Error::from_raw_os_error(errno),
        };
        for gone in [2, 3, 19, 99] {
            assert!(refused(gone).gone(), "{gone}");
        }
        assert!(!refused(17).gone());
        assert!(!Error::Interrupted(DUMPS).gone());
    }

    #[test]
    fn a_dump_interrupted_is_read_again_and_given_up_after_its_count() {
        let mut dumps = 0;
        let answer = redumped(|| {
            dumps += 1;
            Ok((dumps, dumps < 3))
        });
        assert_eq!(answer.expect("a dump read whole"), 3);
        let mut dumps = 0;
        let answer = redumped(|| {
            dumps += 1;
            Ok(((), true))
        });
        assert!(matches!(answer, Err(Error::Interrupted(DUMPS))));
        assert_eq!(dumps, DUMPS);
        assert_eq!(
            Error::Interrupted(DUMPS).to_string(),
            "the kernel changed its tables during every one of 8 dumps"
        );
    }

    #[test]
    fn a_datagram_larger_than_the_buffer_grows_it() {
        // Every link of the namespace the tests run in, read by a socket
        // whose buffer holds no message: no privilege is needed to read.
        let mut socket = Socket::requests().expect("a route netlink socket");
        socket.buffer = vec![0; 16];
        let links = socket
            .dump(&RouteNetlinkMessage::GetLink(LinkMessage::default()))
            .expect("the links");
        assert!(!links.is_empty(), "the loopback link at least");
        assert!(socket.buffer.len() > 16);
    }

    #[test]
    fn a_socket_that_is_none_fails_every_call() {
        let socket = || Socket {
            fd: File::open("/dev/null").expect("/dev/null").into(),
            sequence: 0,
            buffer: vec![0; 64],
        };
        let said = |error: Error| atomos_error::said(&error);
        assert_eq!(
            said(socket().announced().expect_err("no socket")),
            "the route netlink socket failed: Socket operation on non-socket (os error 88)"
        );
        assert!(matches!(
            socket().dump(&RouteNetlinkMessage::GetLink(LinkMessage::default())),
            Err(Error::Socket(_))
        ));
        assert!(matches!(socket().receive(), Err(Error::Socket(_))));
    }
}
