// SPDX-License-Identifier: Apache-2.0

//! The kernel's netlink families, spoken synchronously: route netlink
//! (rtnetlink(7)) -- a request and its acknowledgement, a dump read to its
//! end, and the kernel's announcements of what changed --, the generic
//! families by the numbers their controller says ([`generic`]), and the
//! firewall's tables read over `nf_tables` ([`netfilter`]).
//!
//! **The socket is atomos-syscall's; the framing and the messages are
//! atomos-netlink's** (decision 0312), the one reading of netlink every
//! program shares. Every system call goes through `atomos-syscall`, the
//! one crate the owner's decision A-2 (2026-12-18) gathers atomos's system
//! calls in (decision 0125); `netlink-sys`, which the research named, would
//! be a second layer of system calls beside it, with `unsafe` of its own
//! (decision 0121). Every socket asks the kernel to say why it refuses
//! (`NETLINK_EXT_ACK`) and to check a dump's request whole
//! (`NETLINK_GET_STRICT_CHK`), and to echo a refused request's header alone
//! (`NETLINK_CAP_ACK`), never a key it carried; a group of any number is
//! joined by it (`NETLINK_ADD_MEMBERSHIP`; decision 0360).
//!
//! **Level-triggered.** An announcement is a reason to look again, never a
//! change to apply: the reconciler reads the kernel whole after each burst
//! of them, so that one it missed -- the socket overrun (`ENOBUFS`), a dump
//! interrupted (`NLM_F_DUMP_INTR`) -- costs a look and nothing else
//! (research section 4.7).
//!
//! **A look is whole or none.** A message of a dump that cannot be read --
//! an object of a kind or with an attribute its family's reader does not
//! know -- refuses the whole dump ([`Error::Undecodable`], decision 0121):
//! an object passed over would read as not there, a card as absent, a link
//! as one to make again.

pub mod devices;
pub mod generic;
pub mod netfilter;
mod request;

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_netlink::route::{KernelKind, Observed, PortVlans, port_vlans};
use atomos_netlink::{
    Announcement, Answer, Explanation, Heard, Interrupted, NetlinkDeserializable,
    NetlinkSerializable, Overrun, Requests,
};
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::net::netlink::{SocketAddrNetlink, Switch};
use atomos_syscall::net::{Protocol, RecvFlags, Waiting};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;
use netlink_packet_core::{NLM_F_ACK, NLM_F_DUMP, NetlinkBuffer, NetlinkMessage, NetlinkPayload};
use netlink_packet_route::RouteNetlinkMessage;
use netlink_packet_route::address::AddressMessage;
use netlink_packet_route::link::{LinkFlags, LinkMessage};
use netlink_packet_route::route::RouteMessage;
use netlink_packet_route::rule::RuleMessage;

use crate::kernel::{Action, Devices, Kernel};
use crate::netlink::devices::DeviceFamilies;
use crate::netlink::netfilter::Protected;
use crate::netlink::request::Request;

atomos_error::error! {
    /// Why the kernel could not be read or written.
    #[derive(Debug)]
    pub enum Error {
        /// The socket could not be made, written or read.
        #[error("the netlink socket failed")]
        Socket(#[source] io::Error),
        /// The kernel refused a request.
        #[error("the kernel refused {what}{explanation}")]
        Refused {
            /// The request, in words.
            what: String,
            /// The errno it answered with.
            #[source]
            source: io::Error,
            /// What the kernel said beside it.
            explanation: Explanation,
        },
        /// An answer that is no netlink message, or one of its family that
        /// cannot be read. The decoder's error is not kept: its message may
        /// quote the bytes it was handed (§6).
        #[error("the kernel's answer cannot be read as netlink messages of its family")]
        Undecodable,
        /// A dump the kernel changed while it was read, again and again.
        #[error(transparent)]
        Interrupted(#[from] Interrupted),
        /// A request with a value longer than a netlink attribute can say: a
        /// name or a list of the caller's.
        #[error(transparent)]
        Overlong(#[from] atomos_netlink::attributes::Overlong),
        /// A `WireGuard` device's dump whose parts make no device within the
        /// bounds of `atomos_netlink::wireguard`.
        #[error(transparent)]
        Incoherent(#[from] atomos_netlink::wireguard::Incoherent),
        /// A `WireGuard` setting past the bounds of `atomos_netlink::wireguard`,
        /// or with a name no attribute says.
        #[error(transparent)]
        Unwritable(#[from] atomos_netlink::wireguard::Unwritable),
        /// A multicast group its generic family's controller does not say.
        #[error("the generic family {family} has no group {group}")]
        NoGroup {
            /// The family, by its name.
            family: String,
            /// The group, by its name.
            group: String,
        },
        /// udev's socket of the cards' events could not be made or read.
        #[error("udev's socket of the cards' events failed")]
        Cards(#[source] io::Error),
        /// The kernel's radio switches (`/dev/rfkill`) could not be opened,
        /// read or written.
        #[error("the kernel's radio switches failed")]
        Switches(#[source] io::Error),
    }
}

impl Error {
    /// Whether the kernel refused the request as invalid (`EINVAL`): what
    /// it answers a route naming a congestion control it has not loaded
    /// and cannot load, among other things.
    #[must_use]
    pub fn invalid(&self) -> bool {
        matches!(
            self,
            Self::Refused { source, .. } if source.raw_os_error() == Some(22)
        )
    }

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

/// What the kernel's answer to `what` said instead of answering it.
fn unanswered(error: atomos_netlink::Error, what: &str) -> Error {
    match error {
        atomos_netlink::Error::Undecodable => Error::Undecodable,
        atomos_netlink::Error::Refused { errno, explanation } => Error::Refused {
            what: what.to_owned(),
            source: errno,
            explanation,
        },
    }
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

/// The links `datagram` announces administratively down -- an
/// `RTM_NEWLINK` without `IFF_UP` --, by index. What cannot be read is
/// passed over: the look an announcement starts reads the kernel whole.
fn downs_in(datagram: &[u8]) -> Vec<u32> {
    let mut downs = Vec::new();
    let mut rest = datagram;
    while let Ok(buffer) = NetlinkBuffer::new_checked(rest) {
        let length = buffer.length() as usize;
        let message = NetlinkMessage::<RouteNetlinkMessage>::deserialize(&rest[..length]);
        // The next message starts at the next multiple of four.
        rest = rest.get(length.next_multiple_of(4)..).unwrap_or_default();
        if let Ok(NetlinkMessage {
            payload: NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewLink(link)),
            ..
        }) = message
            && !link.header.flags.contains(LinkFlags::Up)
        {
            downs.push(link.header.index);
        }
    }
    downs
}

/// The bit of the multicast group of `number`.
const fn group(number: u32) -> u32 {
    1 << (number - 1)
}

/// The most the kernel sends in one datagram, until a larger one is read:
/// the kernel fills a dump's datagram to 32 KiB at most (`netlink_dump`,
/// `SKB_WITH_OVERHEAD(32768)`); a peek says the size of one that is
/// larger all the same.
const DATAGRAM: usize = 32 * 1024;

/// What ended a wait of the service's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Waited {
    /// A reason to look at the kernel came: an announcement of its, or
    /// udev's of a card.
    pub announced: bool,
    /// Anything waited on was ready as the wait ended -- a descriptor, an
    /// announcement among them --, and not only the time passed.
    pub ready: bool,
}

/// A netlink socket of one protocol.
#[derive(Debug)]
pub struct Socket {
    fd: OwnedFd,
    requests: Requests,
    buffer: Vec<u8>,
    /// The links announced administratively down since they were last
    /// asked for, by index.
    downs: BTreeSet<u32>,
}

/// What the socket last read may have said a secret: its buffer is wiped
/// when it goes, whoever read through it.
impl Drop for Socket {
    fn drop(&mut self) {
        self.wipe();
    }
}

impl Socket {
    /// A route netlink socket for requests and dumps, of no multicast
    /// group.
    ///
    /// # Errors
    ///
    /// [`Error::Socket`].
    pub fn requests() -> Result<Self, Error> {
        Self::of(atomos_syscall::net::netlink::ROUTE)
    }

    /// A socket of `protocol` for requests and dumps, of no multicast
    /// group.
    ///
    /// # Errors
    ///
    /// [`Error::Socket`].
    pub fn of(protocol: Protocol) -> Result<Self, Error> {
        Self::bound(protocol, 0, Waiting::Blocks)
    }

    /// A route netlink socket that hears the kernel's announcements of
    /// `groups`, and does not wait when none is there.
    ///
    /// # Errors
    ///
    /// [`Error::Socket`].
    pub fn announcements(groups: u32) -> Result<Self, Error> {
        let socket = Self::bound(
            atomos_syscall::net::netlink::ROUTE,
            groups,
            Waiting::Returns,
        )?;
        socket.enlarged()
    }

    /// A socket of `protocol` that hears the kernel's announcements of the
    /// multicast group numbered `group` -- of any number, above 32 too
    /// (`NETLINK_ADD_MEMBERSHIP`) -- and does not wait when none is there.
    ///
    /// # Errors
    ///
    /// [`Error::Socket`], and where the kernel refuses the membership.
    pub fn member(protocol: Protocol, group: u32) -> Result<Self, Error> {
        let socket = Self::bound(protocol, 0, Waiting::Returns)?;
        atomos_syscall::net::netlink::add_membership(&socket.fd, group).map_err(failed)?;
        socket.enlarged()
    }

    /// As much as the kernel lets an unprivileged socket have; a burst
    /// larger still is an overrun, which costs a look and nothing else.
    fn enlarged(self) -> Result<Self, Error> {
        atomos_syscall::net::sockopt::set_socket_recv_buffer_size(&self.fd, 4 * 1024 * 1024)
            .map_err(failed)?;
        Ok(self)
    }

    fn bound(protocol: Protocol, groups: u32, waiting: Waiting) -> Result<Self, Error> {
        let fd = atomos_syscall::net::netlink::socket(protocol, waiting).map_err(failed)?;
        // The kernel's words and the refused attribute with every refusal,
        // and a dump's request checked whole: a filter the family does not
        // know is refused, never passed over. A refusal echoes the request's
        // header alone: a request may carry a secret (a WireGuard device's
        // private key), which no answer is to hold again.
        for switch in [
            Switch::ExtendedAcknowledgement,
            Switch::StrictCheck,
            Switch::CappedAcknowledgement,
        ] {
            atomos_syscall::net::netlink::set_switch(&fd, switch, true).map_err(failed)?;
        }
        atomos_syscall::net::bind(&fd, &SocketAddrNetlink::new(0, groups)).map_err(failed)?;
        Ok(Self {
            fd,
            requests: Requests::default(),
            buffer: vec![0; DATAGRAM],
            downs: BTreeSet::new(),
        })
    }

    /// Whether the kernel announced anything since the last call: every
    /// announcement waiting is read, and an overrun counts as one. The
    /// links each announces administratively down are kept for
    /// [`Socket::downs`]; those an overrun lost are not known.
    ///
    /// # Errors
    ///
    /// [`Error::Socket`], but for an overrun.
    pub fn announced(&mut self) -> Result<bool, Error> {
        // An overrun: announcements were lost, which is a reason to look as
        // good as any of them.
        let mut downs = Vec::new();
        let (datagrams, overrun) = self.drained(|datagram| {
            downs.extend(downs_in(datagram));
            Ok(())
        })?;
        self.downs.extend(downs);
        Ok(datagrams > 0 || overrun == Overrun::Lost)
    }

    /// The links announced administratively down since the last call, by
    /// index.
    pub fn downs(&mut self) -> BTreeSet<u32> {
        std::mem::take(&mut self.downs)
    }

    /// Waits for an announcement or for one of `beside` to be ready,
    /// `longest` at most where it says a time, and says whether an
    /// announcement came and whether anything was ready: every announcement
    /// waiting is read. A wait a signal interrupts is made again.
    ///
    /// # Errors
    ///
    /// [`Error::Socket`], where the socket cannot be waited on or read.
    pub fn wait(
        &mut self,
        beside: &[PollFd<'_>],
        longest: Option<Duration>,
    ) -> Result<Waited, Error> {
        let timeout = longest.map(Timespec::from);
        let mut watched = vec![PollFd::new(&self.fd, PollFlags::IN)];
        watched.extend_from_slice(beside);
        let ready = atomos_syscall::event::poll(&mut watched, timeout.as_ref()).map_err(failed)?;
        Ok(Waited {
            announced: self.announced()?,
            ready: ready > 0,
        })
    }

    /// Every datagram waiting read and passed over: announcements that only
    /// say to look again, whatever they say. Whether there was one.
    ///
    /// # Errors
    ///
    /// [`Error::Socket`] where the socket failed.
    pub fn emptied(&mut self) -> Result<bool, Error> {
        self.drained(|_| Ok(()))
            .map(|(datagrams, overrun)| datagrams > 0 || overrun == Overrun::Lost)
    }

    /// Every message the kernel announced since the last call, read as
    /// `T`'s and handed to `each` in order; an overrun is said as such,
    /// none of its messages being there to read.
    ///
    /// # Errors
    ///
    /// [`Error::Socket`], and [`Error::Undecodable`] for an announcement
    /// of a kind `T` reads that is no message of `T`'s; one of a kind it
    /// does not read is passed over ([`Announcement`]).
    pub fn heard<T: Announcement>(&mut self, mut each: impl FnMut(T)) -> Result<Overrun, Error> {
        let (_, overrun) = self.drained(|datagram| {
            atomos_netlink::announced(datagram, &mut each).map_err(|_| Error::Undecodable)
        })?;
        Ok(overrun)
    }

    /// Every datagram waiting, each read whole and handed to `each`: how
    /// many there were, and whether the socket overran (`ENOBUFS`) before
    /// them.
    fn drained(
        &mut self,
        mut each: impl FnMut(&[u8]) -> Result<(), Error>,
    ) -> Result<(usize, Overrun), Error> {
        let mut datagrams = 0;
        let mut overrun = Overrun::None;
        loop {
            match self.whole(RecvFlags::DONTWAIT) {
                Err(Errno::AGAIN) => return Ok((datagrams, overrun)),
                Err(Errno::NOBUFS) => overrun = Overrun::Lost,
                received => {
                    let size = received.map_err(failed)?;
                    datagrams += 1;
                    each(&self.buffer[..size])?;
                }
            }
        }
    }

    /// Reads one datagram whole, however large: a peek with the size the
    /// datagram truly has (`MSG_TRUNC`), so that one larger than the
    /// buffer grows the buffer rather than being cut.
    fn whole(&mut self, flags: RecvFlags) -> Result<usize, Errno> {
        let (_, size) = atomos_syscall::net::recv(
            &self.fd,
            &mut self.buffer[..],
            flags | RecvFlags::PEEK | RecvFlags::TRUNC,
        )?;
        // Grown zeroed as it is allocated, not zero by zero as
        // `Vec::resize` writes them: what it held is read again whole.
        if size > self.buffer.len() {
            // What the buffer left held may be a secret (a WireGuard
            // device's private key): wiped before it is freed.
            atomos_secret::Zeroize::zeroize(&mut self.buffer);
            self.buffer = vec![0; size];
        }
        let (size, _) = atomos_syscall::net::recv(&self.fd, &mut self.buffer[..], flags)?;
        Ok(size)
    }

    /// The buffer every answer is read into, wiped: after an answer that
    /// said a secret, a WireGuard device's private key or a peer's
    /// preshared key.
    pub(crate) fn wipe(&mut self) {
        atomos_secret::Zeroize::zeroize(self.buffer.as_mut_slice());
    }

    /// Sends one message, and returns its answer, nothing of it read yet.
    #[expect(
        clippy::disallowed_methods,
        reason = "the network manager's requests to the kernel's route family, netlink (ci/raw-datagram-senders.tsv)"
    )]
    fn send<T: NetlinkSerializable>(&mut self, message: T, flags: u16) -> Result<Answer, Error> {
        let request = self.requests.framed(message, flags);
        atomos_syscall::net::sendto(&self.fd, request.bytes(), &SocketAddrNetlink::new(0, 0))
            .map_err(failed)?;
        Ok(request.answer())
    }

    /// Reads one datagram whole, however large. The program installs no
    /// signal handler, so that no call is interrupted (`EINTR`).
    fn receive(&mut self) -> Result<usize, Error> {
        self.whole(RecvFlags::empty()).map_err(failed)
    }

    /// Reads datagrams until `answer` is complete, handing each message of
    /// a dump to `each`; the answer, read, which says whether the kernel
    /// changed what it dumped meanwhile. `what` names the request in a
    /// refusal.
    fn answered<T: NetlinkDeserializable>(
        &mut self,
        mut answer: Answer,
        what: &str,
        mut each: impl FnMut(T),
    ) -> Result<Answer, Error> {
        loop {
            let size = self.receive()?;
            match answer
                .read(&self.buffer[..size], &mut each)
                .map_err(|error| unanswered(error, what))?
            {
                Heard::Acknowledged | Heard::Dumped => return Ok(answer),
                Heard::Continues => {}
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
        // An acknowledged request is answered by its acknowledgement alone:
        // no message of the family's comes to drop.
        self.ask(
            message,
            flags | NLM_F_ACK,
            what,
            drop::<RouteNetlinkMessage>,
        )
    }

    /// Sends `message` with `flags` and reads its answer to its end,
    /// handing each of its messages -- `T`'s -- to `each`. `what` names the
    /// request in a refusal.
    ///
    /// # Errors
    ///
    /// [`Error::Refused`], with the kernel's errno and words,
    /// [`Error::Undecodable`] and [`Error::Socket`].
    pub fn ask<Q: NetlinkSerializable, T: NetlinkDeserializable>(
        &mut self,
        message: Q,
        flags: u16,
        what: &str,
        each: impl FnMut(T),
    ) -> Result<(), Error> {
        let answer = self.send(message, flags)?;
        self.answered(answer, what, each)?;
        Ok(())
    }

    /// Every object the kernel answers a dump request with, read again
    /// where the kernel changed the table while it was read.
    ///
    /// # Errors
    ///
    /// [`Error::Interrupted`] after [`atomos_netlink::DUMPS`] dumps the
    /// kernel each changed, and what [`Socket::request`] fails with.
    pub fn dump(
        &mut self,
        message: &RouteNetlinkMessage,
    ) -> Result<Vec<RouteNetlinkMessage>, Error> {
        self.dumped(message, "a dump")
    }

    /// Every message of `T`'s the kernel answers the dump `message` with,
    /// read again where the kernel changed what it dumped while it was
    /// read. `what` names the dump in a refusal.
    ///
    /// # Errors
    ///
    /// [`Error::Interrupted`] after [`atomos_netlink::DUMPS`] dumps the
    /// kernel each changed, and what [`Socket::ask`] fails with.
    pub fn dumped<Q: NetlinkSerializable + Clone, T: NetlinkDeserializable>(
        &mut self,
        message: &Q,
        what: &str,
    ) -> Result<Vec<T>, Error> {
        self.folded(message, what, Vec::new, Vec::push)
    }

    /// Every message of `T`'s the kernel answers the dump `message` with,
    /// handed to `each` with what `start` made as it is read -- never kept
    /// all at once --, read again from a new start where the kernel
    /// changed what it dumped while it was read. `what` names the dump in a
    /// refusal.
    ///
    /// # Errors
    ///
    /// What [`Socket::dumped`] fails with.
    pub fn folded<Q: NetlinkSerializable + Clone, T: NetlinkDeserializable, A>(
        &mut self,
        message: &Q,
        what: &str,
        start: impl Fn() -> A,
        mut each: impl FnMut(&mut A, T),
    ) -> Result<A, Error> {
        atomos_netlink::redumped(|| {
            let answer = self.send(message.clone(), NLM_F_DUMP)?;
            let mut folded = start();
            let answer = self.answered(answer, what, |message| each(&mut folded, message))?;
            Ok((folded, answer))
        })
    }
}

impl AsFd for Socket {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

/// The kernel, over route netlink and the families that say its devices:
/// the reconciler's.
#[derive(Debug)]
pub struct Rtnetlink {
    socket: Socket,
    devices: PathBuf,
    families: DeviceFamilies,
    /// What it was made by: the firewall's policy table, found loaded.
    _protected: Protected,
}

impl Rtnetlink {
    /// The kernel of the network namespace `socket` -- a route netlink
    /// socket's, [`Socket::requests`] -- is in, written only once the
    /// firewall's policy table was found loaded there (`protected`, O3),
    /// its network devices' directory `devices` -- `/sys/class/net`,
    /// [`DEVICES`] -- telling its wireless cards, and `families` its
    /// devices' offloads, regulatory domain and radios.
    #[must_use]
    pub fn new(
        socket: Socket,
        protected: Protected,
        devices: &Path,
        families: DeviceFamilies,
    ) -> Self {
        Self {
            socket,
            devices: devices.to_owned(),
            families,
            _protected: protected,
        }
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

/// The VLANs of every bridge's port and of every bridge itself that the
/// bridge family's dump `messages` says, read whole, each link once: a
/// port's VLANs that do not read are no answer at all (decision 0121),
/// never fewer of them. A port whose driver answers the dump itself
/// (`ndo_bridge_getlink`: ixgbe, i40e, ice, mlx5) is said twice, by its
/// bridge and by its driver, whose message carries no VLAN: the VLANs a
/// message of the link says are its, whichever comes first, and a message
/// that says none adds nothing to them.
///
/// # Errors
///
/// [`Error::Undecodable`] where a port's VLANs do not read.
pub fn vlans_in(messages: &[RouteNetlinkMessage]) -> Result<Vec<PortVlans>, Error> {
    let mut vlans: BTreeMap<u32, PortVlans> = BTreeMap::new();
    for message in messages {
        if let RouteNetlinkMessage::NewLink(message) = message
            && let Some(port) = port_vlans(message).map_err(|_| Error::Undecodable)?
        {
            let held = vlans.entry(port.index).or_insert_with(|| PortVlans {
                index: port.index,
                vlans: BTreeMap::new(),
            });
            if held.vlans.is_empty() {
                held.vlans = port.vlans;
            }
        }
    }
    Ok(vlans.into_values().collect())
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
        let bridged = self
            .socket
            .dumped(&atomos_netlink::route::bridge_vlans(), "the bridges' VLANs")?;
        let mut observed = atomos_netlink::route::observed(
            links.iter().chain(&addresses).chain(&routes).chain(&rules),
        );
        observed.vlans = vlans_in(&bridged)?;
        Ok(radios(observed, &self.devices))
    }

    fn devices(&mut self, _: &Observed) -> Result<Devices, Error> {
        self.families.read()
    }

    fn watched(&self) -> Vec<(BorrowedFd<'_>, PollFlags)> {
        self.families.watched()
    }

    fn heard(&mut self) -> Result<bool, Error> {
        self.families.heard()
    }

    fn apply(&mut self, action: &Action) -> Result<(), Error> {
        let what = action.to_string();
        match request::of(action)? {
            Request::Route(message, flags) => self.socket.request(message, flags, &what),
            Request::Ethtool(_) | Request::Regulatory { .. } | Request::Rfkill(_) => {
                self.families.written(action).map(drop)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::fs::File;

    use atomos_netlink::{Explanation, Requests};
    use netlink_packet_core::NetlinkMessage;
    use netlink_packet_route::AddressFamily;
    use netlink_packet_route::RouteNetlinkMessage;
    use netlink_packet_route::address::AddressMessage;
    use netlink_packet_route::link::{
        AfSpecBridge, BridgeVlanInfo, BridgeVlanInfoFlags, LinkAttribute, LinkFlags, LinkMessage,
    };

    use super::{Error, GROUPS, Socket, downs_in, group, unanswered, vlans_in};

    /// A message of the bridge family's dump of the port of `index`, with
    /// `infos`.
    fn bridged(index: u32, infos: &[(BridgeVlanInfoFlags, u16)]) -> RouteNetlinkMessage {
        let mut message = LinkMessage::default();
        message.header.interface_family = AddressFamily::Bridge;
        message.header.index = index;
        message.attributes.push(LinkAttribute::AfSpecBridge(
            infos
                .iter()
                .map(|(flags, vid)| {
                    AfSpecBridge::VlanInfo(BridgeVlanInfo {
                        flags: *flags,
                        vid: *vid,
                    })
                })
                .collect(),
        ));
        RouteNetlinkMessage::NewLink(message)
    }

    /// Verifies: REQ-NET-850. Technique: partition. Oracle: specification
    /// (decision 0121: read whole or refused).
    /// The bridge family's dump read port by port; one port's VLANs that do
    /// not read -- a range that never closes -- make the whole answer
    /// unreadable, never a port read as fewer VLANs.
    #[test]
    fn the_bridges_vlans_are_read_whole_or_not_at_all() {
        let read = vlans_in(&[
            bridged(4, &[(BridgeVlanInfoFlags::empty(), 30)]),
            bridged(
                5,
                &[(
                    BridgeVlanInfoFlags::Pvid | BridgeVlanInfoFlags::Untagged,
                    30,
                )],
            ),
            RouteNetlinkMessage::NewAddress(AddressMessage::default()),
        ])
        .expect("read");
        assert_eq!(
            read.iter().map(|port| port.index).collect::<Vec<_>>(),
            [4, 5]
        );
        assert!(matches!(
            vlans_in(&[
                bridged(4, &[(BridgeVlanInfoFlags::empty(), 30)]),
                bridged(5, &[(BridgeVlanInfoFlags::RangeBegin, 30)]),
            ]),
            Err(Error::Undecodable)
        ));
    }

    /// Verifies: REQ-NET-850. Technique: partition. Oracle: specification
    /// (the kernel's `rtnl_bridge_getlink`: a port whose driver has its own
    /// `ndo_bridge_getlink` is said by its bridge and again by its driver,
    /// with no VLAN).
    /// A port said twice is one port, carrying the VLANs one of its messages
    /// says, whichever of the two comes first.
    #[test]
    fn a_port_its_driver_says_again_without_vlans_is_one_port_with_its_vlans() {
        let carrying = || bridged(4, &[(BridgeVlanInfoFlags::empty(), 30)]);
        let empty = || bridged(4, &[]);
        for messages in [[carrying(), empty()], [empty(), carrying()]] {
            let read = vlans_in(&messages).expect("read");
            assert_eq!(read.len(), 1, "{read:?}");
            assert_eq!(read[0].index, 4);
            assert_eq!(read[0].vlans.keys().copied().collect::<Vec<_>>(), [30]);
        }
    }

    /// `messages` framed as the kernel frames announcements, one after
    /// another in one datagram.
    fn datagram(messages: Vec<RouteNetlinkMessage>) -> Vec<u8> {
        let mut bytes = Vec::new();
        for message in messages {
            let mut framed = NetlinkMessage::from(message);
            framed.finalize();
            let mut buffer = vec![0; framed.buffer_len()];
            framed.serialize(&mut buffer);
            buffer.resize(buffer.len().next_multiple_of(4), 0);
            bytes.extend(buffer);
        }
        bytes
    }

    /// A link message of `index`, up where `up`.
    fn link(index: u32, up: bool) -> RouteNetlinkMessage {
        let mut message = LinkMessage::default();
        message.header.index = index;
        if up {
            message.header.flags = LinkFlags::Up;
        }
        RouteNetlinkMessage::NewLink(message)
    }

    /// Verifies: the coordinator's ruling of 2026-12-24 on departuresaid
    /// (a link's down keyed on the announcements heard). Technique:
    /// partition. Oracle: specification.
    #[test]
    fn the_links_an_announcement_says_down_are_read_and_nothing_else() {
        let mut bytes = datagram(vec![
            link(3, false),
            link(4, true),
            RouteNetlinkMessage::NewAddress(AddressMessage::default()),
            RouteNetlinkMessage::DelLink(LinkMessage::default()),
            link(7, false),
        ]);
        assert_eq!(downs_in(&bytes), [3, 7]);
        // A message of a type route netlink does not have is passed over,
        // and what follows it read.
        let mut unknown = datagram(vec![link(9, false)]);
        unknown[4] = 0xff;
        unknown[5] = 0xff;
        unknown.extend(datagram(vec![link(10, false)]));
        assert_eq!(downs_in(&unknown), [10]);
        // A datagram cut short is read as far as it is whole.
        bytes.truncate(bytes.len() - 1);
        assert_eq!(downs_in(&bytes), [3]);
        assert_eq!(downs_in(&[]), Vec::<u32>::new());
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

    /// Verifies: REQ-NETLINK-3, REQ-NETLINK-4. Technique: partition. Oracle: specification.
    #[test]
    fn an_answer_that_is_none_is_said_in_the_request_s_words() {
        let refused = unanswered(atomos_netlink::Error::refused(17), "a test");
        assert!(matches!(
            &refused,
            Error::Refused { what, source, .. }
                if what == "a test" && source.raw_os_error() == Some(17)
        ));
        assert_eq!(
            atomos_error::said(&refused),
            "the kernel refused a test: File exists (os error 17)"
        );
        let explained = unanswered(
            atomos_netlink::Error::Refused {
                errno: std::io::Error::from_raw_os_error(19),
                explanation: Explanation {
                    message: Some("no device matches name".to_owned()),
                    offset: Some(24),
                    missing: None,
                },
            },
            "the card's features",
        );
        assert_eq!(
            atomos_error::said(&explained),
            "the kernel refused the card's features, saying \"no device matches name\": No \
             such device (os error 19)"
        );
        let undecodable = unanswered(atomos_netlink::Error::Undecodable, "a test");
        assert_eq!(
            undecodable.to_string(),
            "the kernel's answer cannot be read as netlink messages of its family"
        );
        assert_eq!(
            Error::from(atomos_netlink::Interrupted).to_string(),
            "the kernel changed its tables during every one of 8 dumps"
        );
    }

    /// Verifies: REQ-NETLINK-3. Technique: partition. Oracle: specification.
    #[test]
    fn a_refusal_of_what_is_not_there_is_told_apart() {
        let refused = |errno| Error::Refused {
            what: "a test".to_owned(),
            source: std::io::Error::from_raw_os_error(errno),
            explanation: Explanation::default(),
        };
        for gone in [2, 3, 19, 99] {
            assert!(refused(gone).gone(), "{gone}");
        }
        assert!(!refused(17).gone());
        assert!(!Error::Interrupted(atomos_netlink::Interrupted).gone());
    }

    /// Verifies: REQ-NETLINK-2. Technique: boundary. Oracle: observation.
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

    /// Verifies: REQ-NETLINK-30. Technique: state-transition. Oracle: observation.
    #[test]
    fn what_a_socket_read_is_wiped_from_its_buffer() {
        // The links of the namespace the tests run in, read and then wiped,
        // as an answer that said a key is: nothing of it is left. A buffer
        // grown past its datagram had what it held wiped before it went
        // (`whole`), and one dropped is wiped as it goes.
        let mut socket = Socket::requests().expect("a route netlink socket");
        socket
            .dump(&RouteNetlinkMessage::GetLink(LinkMessage::default()))
            .expect("the links");
        assert!(socket.buffer.iter().any(|byte| *byte != 0));
        socket.wipe();
        assert!(socket.buffer.iter().all(|byte| *byte == 0));
    }

    #[test]
    fn a_socket_that_is_none_fails_every_call() {
        let socket = || Socket {
            fd: File::open("/dev/null").expect("/dev/null").into(),
            requests: Requests::default(),
            buffer: vec![0; 64],
            downs: BTreeSet::new(),
        };
        let said = |error: Error| atomos_error::said(&error);
        assert_eq!(
            said(socket().announced().expect_err("no socket")),
            "the netlink socket failed: Socket operation on non-socket (os error 88)"
        );
        assert!(matches!(
            socket().dump(&RouteNetlinkMessage::GetLink(LinkMessage::default())),
            Err(Error::Socket(_))
        ));
        assert!(matches!(socket().receive(), Err(Error::Socket(_))));
    }
}
