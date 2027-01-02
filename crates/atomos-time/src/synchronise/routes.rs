// SPDX-License-Identifier: Apache-2.0

//! The kernel's word that a route came (rtnetlink(7)), waited on beside the
//! servers' sockets, so that a machine started without a network asks its
//! servers the moment it has a way to them.
//!
//! **Why the time service waits for no network.** It starts with the
//! machine, never after `network-online.target`: no unit
//! `multi-user.target` or `graphical.target` waits for may wait for the
//! network, as a network that never answers -- a socket with a link and no
//! DHCP server, a Wi-Fi not joined yet -- would hold the boot, and with it
//! the assessment of a version on trial, for the world's doing (decision
//! 0207 as amended 2026-12-27). A server whose key exchange failed is asked
//! again after a wait that doubles, up to [`super::LAST_RETRY`]; a route
//! made cuts every such wait short -- to [`super::FIRST_RETRY`] after the
//! server's last exchange began at the latest --, and the waits start over
//! from the first. The clock is set by the one signal it always was, the kernel's
//! mark (decision 0207); this only says when to ask.
//!
//! **Which announcements say a way.** The socket joins the groups of IPv4's
//! and IPv6's routes ([`atomos_netlink::route::ROUTE_ANNOUNCEMENTS`]) as
//! the process starts, before its first key exchange, so that no route
//! made after that is missed. A unicast route made (`RTM_NEWROUTE` of
//! `RTN_UNICAST`) is a way somewhere: the route to a network an address
//! was given on, a default route. A route taken away is none, nor is the
//! kernel's local or broadcast route of an address, nor the route to a
//! link's own link-local addresses, which the kernel makes for every link
//! it brings up, a network answering on it or not. A queue that ran over
//! (`ENOBUFS`), a datagram cut short and one that is no netlink message may
//! each have held a route made, and are taken as one: an announcement is a
//! reason to ask again, never lost.

use std::net::IpAddr;
use std::os::fd::{AsFd, OwnedFd};

use atomos_netlink::route::{ROUTE_ANNOUNCEMENTS, RouteNetlinkMessage, UNICAST, route};
use atomos_syscall::net::netlink::{ROUTE, SocketAddrNetlink, socket};
use atomos_syscall::net::{Came, RecvFlags, Waiting, bind, recv};
use atomos_syscall_process::Errno;

/// The largest datagram of announcements read whole: a page, which the
/// kernel fills with announcements at most.
const LONGEST_ANNOUNCEMENT: usize = 8192;

/// The socket the routes made are announced on: route netlink's, in the
/// groups of IPv4's and IPv6's routes, read without waiting.
///
/// # Errors
///
/// What the kernel answered: `EAFNOSUPPORT` where the process may open no
/// netlink socket.
pub fn announcements() -> Result<OwnedFd, Errno> {
    let socket = socket(ROUTE, Waiting::Returns)?;
    bind(&socket, &SocketAddrNetlink::new(0, ROUTE_ANNOUNCEMENTS))?;
    Ok(socket)
}

/// What one read of the socket came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Read {
    /// A datagram of this many bytes, read whole.
    Whole(usize),
    /// Announcements lost: the queue ran over, or a datagram was longer
    /// than it was read into.
    Lost,
    /// Nothing more waits.
    Drained,
}

/// What `received`, the answer of a read into a buffer of `room` bytes,
/// says.
///
/// # Errors
///
/// What the kernel answered, but that nothing waits and that the queue ran
/// over.
pub(super) fn read(received: Result<Came, Errno>, room: usize) -> Result<Read, Errno> {
    match received {
        Ok(came) if came.full_length > room => Ok(Read::Lost),
        Ok(came) => Ok(Read::Whole(came.length)),
        Err(Errno::AGAIN) => Ok(Read::Drained),
        Err(Errno::NOBUFS) => Ok(Read::Lost),
        Err(error) => Err(error),
    }
}

/// Whether the announcements in `datagram` say a route was made that leads
/// somewhere -- or are none that can be read, which may have said one.
#[must_use]
pub(super) fn says_a_way(datagram: &[u8]) -> bool {
    let mut way = false;
    let read = atomos_netlink::announced(datagram, |message: RouteNetlinkMessage| {
        way |= matches!(&message, RouteNetlinkMessage::NewRoute(made)
            if route(made).is_some_and(|made| made.kind == UNICAST
                && !link_local(made.destination.address())));
    });
    way || read.is_err()
}

/// Whether `destination` is a link-local address (RFC 3927, RFC 4291
/// section 2.5.6): the kernel routes `fe80::/64` on every link it brings
/// up, whether a network answers on it or not, and no server is reached
/// there.
fn link_local(destination: IpAddr) -> bool {
    match destination {
        IpAddr::V4(destination) => destination.is_link_local(),
        IpAddr::V6(destination) => destination.is_unicast_link_local(),
    }
}

/// Whether the announcements waiting on `socket` -- every one taken, so
/// that the socket is not readable again for them -- say a route was made
/// that leads somewhere.
///
/// # Errors
///
/// What the kernel answered, but that nothing waits and that the queue ran
/// over.
pub(super) fn came(socket: impl AsFd) -> Result<bool, Errno> {
    let mut datagram = [0_u8; LONGEST_ANNOUNCEMENT];
    let mut way = false;
    loop {
        let received = recv(
            &socket,
            &mut datagram,
            RecvFlags::DONTWAIT | RecvFlags::TRUNC,
        );
        match read(received, datagram.len())? {
            Read::Whole(size) => way |= says_a_way(&datagram[..size]),
            Read::Lost => way = true,
            Read::Drained => return Ok(way),
        }
    }
}

#[cfg(test)]
pub(super) mod tests {
    use atomos_netlink::Requests;
    use atomos_netlink::route::{KernelRoute, RouteNetlinkMessage, UNICAST, route_message};
    use atomos_syscall::net::{AddressFamily, SocketType, Waiting, send, socketpair_waiting};
    use atomos_syscall_process::Errno;

    use super::{Came, Read, announcements, came, read, says_a_way};

    /// The type of the kernel's route of an address of its own
    /// (`RTN_LOCAL`, rtnetlink(7)).
    pub(in crate::synchronise) const LOCAL: u8 = 2;
    /// The type of the kernel's route of a network's broadcast address
    /// (`RTN_BROADCAST`).
    const BROADCAST: u8 = 3;
    /// The type of a route that drops what it is given (`RTN_BLACKHOLE`).
    const BLACKHOLE: u8 = 6;

    /// The kernel's announcement of `message`, framed as netlink's one
    /// writer frames a message; an announcement's sequence is not read.
    pub(in crate::synchronise) fn announced(message: &RouteNetlinkMessage) -> Vec<u8> {
        Requests::default().framed(message, 0).bytes().to_vec()
    }

    /// A route of `kind` to `destination` in the main table, as the kernel
    /// says it made one.
    fn made_to(kind: u8, destination: &str, gateway: Option<&str>) -> RouteNetlinkMessage {
        RouteNetlinkMessage::NewRoute(
            route_message(&KernelRoute {
                table: 254,
                destination: destination.parse().expect("a prefix"),
                gateway: gateway.map(|gateway| gateway.parse().expect("an address")),
                link: Some(2),
                metric: 0,
                protocol: 0,
                kind,
                congestion: None,
            })
            .expect("a route's attributes are written"),
        )
    }

    /// A route of IPv4 of type `kind` to 192.0.2.0/24, as the kernel says
    /// it made one.
    pub(in crate::synchronise) fn made(kind: u8) -> RouteNetlinkMessage {
        made_to(kind, "192.0.2.0/24", None)
    }

    /// A pair of datagram sockets, the second read as the kernel's
    /// announcements are.
    pub(in crate::synchronise) fn pair() -> (std::os::fd::OwnedFd, std::os::fd::OwnedFd) {
        socketpair_waiting(
            AddressFamily::UNIX,
            SocketType::DGRAM,
            None,
            Waiting::Returns,
        )
        .expect("a pair")
    }

    #[test]
    fn a_unicast_route_made_says_a_way_and_nothing_else_does() {
        assert!(says_a_way(&announced(&made(UNICAST))));
        // The kernel's own routes of an address, and a route that leads
        // nowhere.
        for kind in [LOCAL, BROADCAST, BLACKHOLE] {
            assert!(!says_a_way(&announced(&made(kind))), "{kind}");
        }
        // The routes to a link's own link-local addresses, which the
        // kernel makes as it brings a link up, a network on it or not.
        for destination in ["fe80::/64", "169.254.0.0/16"] {
            assert!(
                !says_a_way(&announced(&made_to(UNICAST, destination, None))),
                "{destination}"
            );
        }
        // A route taken away.
        let RouteNetlinkMessage::NewRoute(gone) = made(UNICAST) else {
            unreachable!("a route made");
        };
        assert!(!says_a_way(&announced(&RouteNetlinkMessage::DeleteRoute(
            gone
        ))));
        // A default route of IPv6, which names no destination, through a
        // router of the link.
        assert!(says_a_way(&announced(&made_to(
            UNICAST,
            "::/0",
            Some("fe80::1")
        ))));
        // Two announcements in one datagram, the way the second.
        let mut both = announced(&made(LOCAL));
        both.extend(announced(&made(UNICAST)));
        assert!(says_a_way(&both));
        // A datagram that is no netlink message may have said one.
        assert!(says_a_way(&[1, 2, 3]));
        // Nothing at all says nothing.
        assert!(!says_a_way(&[]));
    }

    #[test]
    fn a_read_is_a_datagram_whole_a_loss_or_the_end_of_what_waits() {
        let taken = |length, full_length| Came {
            length,
            full_length,
            data_cut: full_length > length,
        };
        assert_eq!(read(Ok(taken(40, 40)), 8192), Ok(Read::Whole(40)));
        assert_eq!(read(Ok(taken(8192, 9000)), 8192), Ok(Read::Lost));
        assert_eq!(read(Err(Errno::NOBUFS), 8192), Ok(Read::Lost));
        assert_eq!(read(Err(Errno::AGAIN), 8192), Ok(Read::Drained));
        assert_eq!(read(Err(Errno::BADF), 8192), Err(Errno::BADF));
    }

    #[test]
    fn every_announcement_waiting_is_taken_and_a_way_among_them_heard() {
        let (announcing, heard) = pair();
        // Nothing waits: no way.
        assert_eq!(came(&heard), Ok(false));
        // A local route, then a unicast one, then a route taken away: a way
        // among them, and the socket empty after.
        send(&announcing, &announced(&made(LOCAL))).expect("sent");
        send(&announcing, &announced(&made(UNICAST))).expect("sent");
        assert_eq!(came(&heard), Ok(true));
        assert_eq!(came(&heard), Ok(false));
        // A datagram longer than a page: lost, and taken as a way.
        send(&announcing, &[0; 9000]).expect("sent");
        assert_eq!(came(&heard), Ok(true));
        // A descriptor that is no socket is refused.
        let (pipe, _writer) = std::io::pipe().expect("a pipe");
        assert_eq!(came(&pipe), Err(Errno::NOTSOCK));
    }

    #[test]
    fn the_kernel_s_routes_are_heard_on_a_socket_of_their_own() {
        // Made as the program makes it; what the kernel of the machine the
        // test runs on announces is not read (CONTRIBUTING.md §7, a test
        // never reaches the services of the machine it runs on).
        let socket = announcements().expect("a socket of route netlink");
        assert_eq!(
            atomos_syscall::net::sockopt::socket_type(&socket),
            Ok(SocketType::RAW)
        );
    }
}
