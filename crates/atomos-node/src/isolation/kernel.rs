// SPDX-License-Identifier: Apache-2.0

//! The kernel's neighbour table, as a process without privilege reads it:
//! dumped over route netlink (`RTM_GETNEIGH`, rtnetlink(7)), framed and read
//! by atomos-netlink, the one reading of netlink (decision 0312), and its
//! changes waited for as the kernel announces them to the neighbours'
//! group (`RTNLGRP_NEIGH`), which any process may join. No capability is
//! asked for either, and nothing is written: the table is the kernel's, and
//! the observer only reads it (research network-isolation §6.1).
//!
//! The dump ([`dumped`]) and the waiting ([`Announcements::of`]) are said
//! of any of the kernel's tables and groups: the observer of overlaps reads
//! the machine's addresses by them ([`crate::overlap::kernel`]).
//!
//! A dump is asked on a socket of its own, which never waits: the kernel
//! queues the first part of its answer within the `sendto` that asks for it
//! and each further part within the receive before it (`netlink_dump`), so
//! an answer that stops short is a fault of the kernel's, said at once,
//! never a wait (CONTRIBUTING §5d rules 35 and 38).

use std::ops::ControlFlow;
use std::os::fd::{AsFd as _, OwnedFd};
use std::time::Duration;

use atomos_interface_name::InterfaceName;
use atomos_netlink::route::{KernelNeighbour, NeighbourMessage, RouteNetlinkMessage};
use atomos_netlink::{Answer, Heard, Requests, flags};
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::net::netlink::SocketAddrNetlink;
use atomos_syscall::net::{RecvFlags, Waiting};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;

/// `RTMGRP_NEIGH`: the group the kernel announces each neighbour added,
/// changed or removed to (rtnetlink(7)).
pub const NEIGHBOURS: u32 = 0x4;

/// A group of the kernel's announcements, and what each call on it is
/// named in a refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Group {
    /// Its bit, as `nl_groups` takes it (rtnetlink(7)'s `RTMGRP_*`).
    pub bits: u32,
    /// The joining of it, named.
    pub joining: &'static str,
    /// A wait on it, named.
    pub waiting: &'static str,
    /// A read of what it announced, named.
    pub reading: &'static str,
}

/// The neighbours' announcements ([`NEIGHBOURS`]).
pub const NEIGHBOUR_CHANGES: Group = Group {
    bits: NEIGHBOURS,
    joining: "joining the neighbours' announcements",
    waiting: "waiting for the neighbours' announcements",
    reading: "reading the neighbours' announcements",
};

/// The most one datagram of a dump holds: the kernel fills a dump's
/// datagram to 32 KiB at most (`netlink_dump`), which this room holds
/// whole.
const DATAGRAM: usize = 32 * 1024;

/// The most datagrams of announcements one wait reads away: a segment
/// whose neighbours change without pause -- a flood of ARP where nothing
/// keeps the ports apart -- still has its table read every round.
const DRAINED: usize = 64;

atomos_error::error! {
    /// Why the table could not be read.
    #[derive(Debug)]
    pub enum Error {
        /// The kernel refused a call.
        #[error("the kernel refused {call}")]
        Refused {
            /// What was asked.
            call: &'static str,
            /// What it said.
            #[source]
            errno: Errno,
        },
        /// The kernel's answer could not be read, or it refused the dump.
        #[error("the kernel's answer to a dump of its table cannot be read")]
        Unread(#[source] atomos_netlink::Error),
        /// The kernel changed the table during every dump of it.
        #[error("the kernel's table changed during every dump of it")]
        Unsettled(#[source] atomos_netlink::Interrupted),
        /// An answer the kernel stopped before its end.
        #[error("the kernel's answer to a dump stopped before its end")]
        Unended,
    }
}

impl From<atomos_netlink::Interrupted> for Error {
    fn from(interrupted: atomos_netlink::Interrupted) -> Self {
        Self::Unsettled(interrupted)
    }
}

/// A call the kernel refused, named.
fn refused(call: &'static str) -> impl FnOnce(Errno) -> Error {
    move |errno| Error::Refused { call, errno }
}

/// Every entry of the kernel's neighbour table now, of every link and
/// family -- a bridge's forwarding entries and proxy entries are no
/// neighbours, and are not among them.
///
/// # Errors
///
/// [`Error`]: what the kernel refused, or an answer it did not end.
pub fn neighbours() -> Result<Vec<KernelNeighbour>, Error> {
    dumped(
        || RouteNetlinkMessage::GetNeighbour(NeighbourMessage::default()),
        (
            "asking for the neighbour table",
            "reading the neighbour table",
        ),
        read,
    )
}

/// Every object of one of the kernel's tables now: `asked` dumped, each
/// datagram of the answer read into the objects by `read`, which says
/// whether the dump is done -- asked again, whole, where the kernel changed
/// the table during it. `asking` and `reading` name the dump's two calls
/// in a refusal.
///
/// # Errors
///
/// [`Error`]: what the kernel refused, or an answer it did not end.
#[expect(
    clippy::disallowed_methods,
    reason = "asks the kernel's route family for one of its tables, a netlink request (ci/raw-datagram-senders.tsv)"
)]
pub fn dumped<T>(
    asked: impl Fn() -> RouteNetlinkMessage,
    (asking, reading): (&'static str, &'static str),
    read: impl Fn(&mut Answer, &[u8], &mut Vec<T>) -> Result<bool, atomos_netlink::Error>,
) -> Result<Vec<T>, Error> {
    let socket =
        atomos_syscall::net::netlink::socket(atomos_syscall::net::netlink::ROUTE, Waiting::Returns)
            .map_err(refused("a route netlink socket"))?;
    atomos_syscall::net::bind(&socket, &SocketAddrNetlink::new(0, 0))
        .map_err(refused("binding the route netlink socket"))?;
    let mut requests = Requests::default();
    let mut buffer = vec![0_u8; DATAGRAM];
    atomos_netlink::redumped(|| {
        let request = requests.framed(&asked(), flags::DUMP);
        atomos_syscall::net::sendto(&socket, request.bytes(), &SocketAddrNetlink::new(0, 0))
            .map_err(refused(asking))?;
        let mut answer = request.answer();
        let mut found = Vec::new();
        loop {
            let read_now = atomos_syscall::net::recv(&socket, &mut buffer, RecvFlags::empty());
            let received = received(read_now.map(|(size, _)| size), reading)?;
            if read(&mut answer, &buffer[..received], &mut found).map_err(Error::Unread)? {
                return Ok((found, answer));
            }
        }
    })
}

/// What one read of a dump's socket gave: the size of the datagram read,
/// or the end that never came -- the socket is not waited on, and the
/// kernel queues a dump's datagrams before it is read. `reading` names the
/// call in a refusal.
///
/// # Errors
///
/// [`Error::Unended`] where nothing was queued; what the kernel refused.
fn received(read_now: Result<usize, Errno>, reading: &'static str) -> Result<usize, Error> {
    match read_now {
        Ok(size) => Ok(size),
        Err(Errno::AGAIN) => Err(Error::Unended),
        Err(errno) => Err(refused(reading)(errno)),
    }
}

/// The neighbours one datagram of a dump's `answer` holds, added to
/// `found`: whether the dump is done.
///
/// # Errors
///
/// What the kernel answered instead of its neighbours
/// ([`atomos_netlink::Error`]).
pub fn read(
    answer: &mut Answer,
    datagram: &[u8],
    found: &mut Vec<KernelNeighbour>,
) -> Result<bool, atomos_netlink::Error> {
    let heard = answer.read(datagram, |message: RouteNetlinkMessage| {
        if let RouteNetlinkMessage::NewNeighbour(message) = message {
            found.extend(atomos_netlink::route::neighbour(&message));
        }
    })?;
    Ok(heard != Heard::Continues)
}

/// The index of the interface `name` now: none where it is not there.
///
/// # Errors
///
/// What the kernel refused, but that there is no such interface.
pub fn link(name: &InterfaceName) -> Result<Option<u32>, Error> {
    let socket =
        atomos_syscall::net::netlink::socket(atomos_syscall::net::netlink::ROUTE, Waiting::Returns)
            .map_err(refused("a route netlink socket"))?;
    // Asked of the kernel each round, over the socket at hand (netdevice(7):
    // any socket answers): an interface made again -- a VLAN, a card that
    // came back -- has another index under the same name.
    indexed(atomos_syscall_process::netdevice::name_to_index(
        &socket, name,
    ))
}

/// What the kernel answered for an interface's index: none where there is
/// no such interface.
///
/// # Errors
///
/// What the kernel refused.
fn indexed(answered: Result<u32, Errno>) -> Result<Option<u32>, Error> {
    match answered {
        Ok(index) => Ok(Some(index)),
        Err(Errno::NODEV) => Ok(None),
        Err(errno) => Err(refused("naming an interface's index")(errno)),
    }
}

/// The kernel's announcements of a table's changes, joined: the neighbour
/// table's, or another [`Group`]'s.
#[derive(Debug)]
pub struct Announcements {
    socket: OwnedFd,
    group: Group,
}

impl Announcements {
    /// Listening to the neighbour table's changes, before the table is
    /// first dumped: a change between the two is announced rather than
    /// missed.
    ///
    /// # Errors
    ///
    /// What the kernel refused.
    pub fn joined() -> Result<Self, Error> {
        Self::of(NEIGHBOUR_CHANGES)
    }

    /// Listening to `group`'s announcements, before its table is first
    /// dumped.
    ///
    /// # Errors
    ///
    /// What the kernel refused.
    pub fn of(group: Group) -> Result<Self, Error> {
        let socket = atomos_syscall::net::netlink::socket(
            atomos_syscall::net::netlink::ROUTE,
            Waiting::Returns,
        )
        .map_err(refused("a route netlink socket"))?;
        atomos_syscall::net::bind(&socket, &SocketAddrNetlink::new(0, group.bits))
            .map_err(refused(group.joining))?;
        Ok(Self { socket, group })
    }

    /// Until the kernel announces a change of the table, or `longest`
    /// passes where it is one: whether it announced one. The announcements already queued
    /// are read away with the first, so that a burst of them is one round --
    /// 64 datagrams at the most, so that a flood of them still lets the
    /// round come, the rest read with the next wait;
    /// announcements lost to a full queue (`ENOBUFS`) say that the table
    /// changed, and are answered as one is, by a dump; so is a signal, as
    /// a unit frozen and thawed sends, since a change may have come while
    /// the process stood.
    ///
    /// # Errors
    ///
    /// What the kernel refused.
    #[expect(
        clippy::disallowed_methods,
        reason = "a wait of its own over poll(2), standing when the row came, granted by 2027-03-26; no brief moves it yet, which is the coordinator's to name (ci/owners.tsv, decision 0149)"
    )]
    pub fn waited(&self, longest: Option<Duration>) -> Result<bool, Error> {
        let timeout = longest.map(Timespec::from);
        let mut watched = [PollFd::new(&self.socket, PollFlags::IN)];
        let mut heard = polled(
            atomos_syscall::event::poll(&mut watched, timeout.as_ref()),
            self.group.waiting,
        )?;
        let mut queue = vec![0_u8; DATAGRAM];
        for _ in 0..DRAINED {
            let read_now =
                atomos_syscall::net::recv(self.socket.as_fd(), &mut queue, RecvFlags::empty());
            match drained(read_now.map(|(size, _)| size), heard, self.group.reading) {
                ControlFlow::Continue(now) => heard = now,
                ControlFlow::Break(answer) => return answer,
            }
        }
        Ok(true)
    }
}

/// What a wait on the announcements gave: whether one is queued -- or may
/// be, after a signal, as a unit frozen and thawed sends. `waiting` names
/// the call in a refusal.
///
/// # Errors
///
/// What the kernel refused.
fn polled(ready: Result<usize, Errno>, waiting: &'static str) -> Result<bool, Error> {
    match ready {
        Ok(ready) => Ok(ready > 0),
        Err(Errno::INTR) => Ok(true),
        Err(errno) => Err(refused(waiting)(errno)),
    }
}

/// One read of the announcements' queue, after whether one was `heard`:
/// read on, or the wait's answer -- every one read away, or some lost to a
/// full queue, which says that the table changed. `reading` names the call
/// in a refusal.
fn drained(
    read_now: Result<usize, Errno>,
    heard: bool,
    reading: &'static str,
) -> ControlFlow<Result<bool, Error>, bool> {
    match read_now {
        Ok(_) => ControlFlow::Continue(true),
        Err(Errno::INTR) => ControlFlow::Continue(heard),
        Err(Errno::NOBUFS) => ControlFlow::Break(Ok(true)),
        Err(Errno::AGAIN) => ControlFlow::Break(Ok(heard)),
        Err(errno) => ControlFlow::Break(Err(refused(reading)(errno))),
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::ops::ControlFlow;
    use std::time::Duration;

    use atomos_interface_name::InterfaceName;
    use atomos_netlink::attributes::Writer;
    use atomos_netlink::route::{
        LinkMessage, NeighbourMessage, NeighbourState, RouteNetlinkMessage, neighbour_attribute,
    };
    use atomos_netlink::{Buffer, CONTROL_DONE, Payload as _, Requests, family, flags, frame};
    use atomos_syscall_process::Errno;

    use super::{
        Announcements, Error, NEIGHBOUR_CHANGES, drained, indexed, neighbours, polled, read,
        received,
    };

    /// The neighbour table's read, named as a refusal names it.
    const TABLE: &str = "reading the neighbour table";

    /// `message` as a part of the dump of sequence 1, as the kernel writes
    /// it.
    fn datagram(message: &RouteNetlinkMessage) -> Vec<u8> {
        let mut payload = Buffer::new();
        message.write(&mut payload);
        frame(message.message_type(), flags::MULTIPART, 1, &payload)
    }

    /// The end of the dump of sequence 1, its code nought.
    fn ended() -> Vec<u8> {
        frame(CONTROL_DONE, flags::MULTIPART, 1, &0_i32.to_ne_bytes())
    }

    /// `NUD_STALE` (`linux/neighbour.h`).
    const STALE: u16 = 0x04;

    /// Verifies: a dump's neighbours are read with their link, address,
    /// hardware address and state, and the dump's end ends the reading.
    /// Technique: scenario over a dump of two datagrams. Oracle:
    /// rtnetlink(7)'s neighbour message.
    #[test]
    fn a_dump_s_neighbours_are_read_until_its_end() {
        let mut attributes = Writer::new();
        attributes
            .address(
                neighbour_attribute::DESTINATION,
                IpAddr::V4(Ipv4Addr::new(192, 168, 10, 23)),
            )
            .put(
                neighbour_attribute::LINK_LAYER_ADDRESS,
                &[2, 0, 0, 0, 0, 23],
            );
        let message = NeighbourMessage {
            family: family::INET,
            index: 3,
            state: STALE,
            attributes: attributes.bytes().expect("written").into_vec(),
            ..NeighbourMessage::default()
        };
        let request = Requests::default().framed(
            &RouteNetlinkMessage::GetNeighbour(NeighbourMessage::default()),
            flags::DUMP,
        );
        let mut answer = request.answer();
        let mut found = Vec::new();
        let first = datagram(&RouteNetlinkMessage::NewNeighbour(message));
        assert!(!read(&mut answer, &first, &mut found).expect("read"));
        assert!(read(&mut answer, &ended(), &mut found).expect("read"));
        assert_eq!(found.len(), 1);
        assert_eq!(
            (found[0].link, found[0].address.to_string(), found[0].state),
            (3, "192.168.10.23".to_owned(), NeighbourState::Stale)
        );
        assert_eq!(
            found[0].link_layer.as_deref(),
            Some(&[2, 0, 0, 0, 0, 23][..])
        );
    }

    /// Verifies: the kernel's own table is dumped to its end without
    /// privilege, and what it holds of the loopback -- which resolves no
    /// neighbour, its entries `noarp` where it has any -- is no evidence of
    /// a frame seen. Technique: scenario on the test's own network.
    /// Oracle: the kernel (`RTM_GETNEIGH` dumps to any process; a link
    /// without ARP holds its entries `NUD_NOARP`).
    #[test]
    fn the_kernel_s_table_is_dumped_without_privilege() {
        let table = neighbours().expect("the kernel's neighbour table");
        let lo = super::link(&InterfaceName::LOOPBACK).expect("the loopback's index");
        assert!(lo.is_some());
        assert!(
            table
                .iter()
                .filter(|neighbour| Some(neighbour.link) == lo)
                .all(|neighbour| !crate::isolation::evidence::confirmed(neighbour.state)),
            "{table:?}"
        );
        assert_eq!(
            super::link(&InterfaceName::new("atomos-none")).expect("asked"),
            None
        );
    }

    /// Verifies: each answer of the kernel's to the observer's calls is
    /// what the call's contract makes of it -- the dump unended where its
    /// socket is empty, no interface where there is none, a signal taken as
    /// a change, a full queue as a change, an empty one as the end of the
    /// wait -- and every other refusal named by its call. Technique:
    /// partition over the errno each call can return. Oracle: recv(2),
    /// poll(2), netdevice(7) and rtnetlink(7)'s `ENOBUFS`.
    #[test]
    fn each_answer_of_the_kernel_is_taken_as_its_call_says() {
        let named = |error: Error| atomos_error::said(&error);
        assert_eq!(received(Ok(40), TABLE).expect("read"), 40);
        assert!(matches!(
            received(Err(Errno::AGAIN), TABLE),
            Err(Error::Unended)
        ));
        assert!(
            named(received(Err(Errno::NOMEM), TABLE).expect_err("refused"))
                .contains("reading the neighbour table")
        );
        assert_eq!(indexed(Ok(3)).expect("asked"), Some(3));
        assert_eq!(indexed(Err(Errno::NODEV)).expect("asked"), None);
        assert!(
            named(indexed(Err(Errno::INVAL)).expect_err("refused"))
                .contains("naming an interface's index")
        );
        assert!(polled(Ok(1), NEIGHBOUR_CHANGES.waiting).expect("waited"));
        assert!(!polled(Ok(0), NEIGHBOUR_CHANGES.waiting).expect("waited"));
        assert!(polled(Err(Errno::INTR), NEIGHBOUR_CHANGES.waiting).expect("waited"));
        assert!(
            named(polled(Err(Errno::INVAL), NEIGHBOUR_CHANGES.waiting).expect_err("refused"))
                .contains("waiting for the neighbours' announcements")
        );
        assert!(matches!(
            drained(Ok(64), false, NEIGHBOUR_CHANGES.reading),
            ControlFlow::Continue(true)
        ));
        assert!(matches!(
            drained(Err(Errno::INTR), false, NEIGHBOUR_CHANGES.reading),
            ControlFlow::Continue(false)
        ));
        assert!(matches!(
            drained(Err(Errno::INTR), true, NEIGHBOUR_CHANGES.reading),
            ControlFlow::Continue(true)
        ));
        assert!(matches!(
            drained(Err(Errno::NOBUFS), false, NEIGHBOUR_CHANGES.reading),
            ControlFlow::Break(Ok(true))
        ));
        assert!(matches!(
            drained(Err(Errno::AGAIN), false, NEIGHBOUR_CHANGES.reading),
            ControlFlow::Break(Ok(false))
        ));
        assert!(matches!(
            drained(Err(Errno::AGAIN), true, NEIGHBOUR_CHANGES.reading),
            ControlFlow::Break(Ok(true))
        ));
        let ControlFlow::Break(Err(error)) =
            drained(Err(Errno::BADF), true, NEIGHBOUR_CHANGES.reading)
        else {
            panic!("a refusal is the wait's answer");
        };
        assert!(named(error).contains("reading the neighbours' announcements"));
        let unsettled = Error::from(atomos_netlink::Interrupted);
        assert!(named(unsettled).contains("changed during every dump"));
    }

    /// Verifies: a message of a dump that is no neighbour -- a link the
    /// kernel says among them -- is passed over. Technique: error guessing.
    /// Oracle: rtnetlink(7): `RTM_NEWNEIGH` alone carries a neighbour.
    #[test]
    fn a_message_of_a_dump_that_is_no_neighbour_is_passed_over() {
        let request = Requests::default().framed(
            &RouteNetlinkMessage::GetNeighbour(NeighbourMessage::default()),
            flags::DUMP,
        );
        let mut answer = request.answer();
        let mut found = Vec::new();
        let other = datagram(&RouteNetlinkMessage::NewLink(LinkMessage::default()));
        assert!(!read(&mut answer, &other, &mut found).expect("read"));
        assert_eq!(found.len(), 0, "{found:?}");
    }

    /// Verifies: the neighbours' announcements are joined without
    /// privilege, and a wait of no time ends at once. Technique: scenario.
    /// Oracle: rtnetlink(7) (any process may join `RTNLGRP_NEIGH`); that an
    /// announcement wakes a wait is `tests/isolation.rs`'s, in a network of
    /// the test's own.
    #[test]
    fn announcements_are_joined_without_privilege() {
        let announcements = Announcements::joined().expect("joined");
        announcements.waited(Some(Duration::ZERO)).expect("waited");
    }
}
