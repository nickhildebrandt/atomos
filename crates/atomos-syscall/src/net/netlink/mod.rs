// SPDX-License-Identifier: Apache-2.0
//
// The address follows rustix 1.1.6's `net::netlink` by Dan Gohman and the
// rustix contributors, under the Apache License 2.0 (ATTRIBUTION.md).

//! netlink(7): the kernel's own sockets, their address and the protocols
//! atomos speaks over them.

pub mod uevent;

use std::os::fd::OwnedFd;

use atomos_syscall_process::Errno;

use super::address::{Encoded, SocketAddress, sealed};
use super::{AddressFamily, Protocol, Waiting};
use crate::raw;

/// `NETLINK_ROUTE`: the kernel's links, addresses, routes and rules
/// (rtnetlink(7)).
pub const ROUTE: Protocol = Protocol::of(libc::NETLINK_ROUTE);

/// `NETLINK_SOCK_DIAG`: the kernel's sockets, listed (`sock_diag(7)`).
pub const SOCK_DIAG: Protocol = Protocol::of(libc::NETLINK_SOCK_DIAG);

/// `NETLINK_NETFILTER`: netfilter's tables, among them the connection
/// tracker.
pub const NETFILTER: Protocol = Protocol::of(libc::NETLINK_NETFILTER);

/// `NETLINK_KOBJECT_UEVENT`: the kernel's announcements of its devices --
/// added, removed, changed -- which a process without privilege may hear
/// in the kernel's group.
pub const KOBJECT_UEVENT: Protocol = Protocol::of(libc::NETLINK_KOBJECT_UEVENT);

/// A netlink socket's address, `struct sockaddr_nl`: a port, nought for
/// the kernel, and the multicast groups.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SocketAddrNetlink {
    port: u32,
    groups: u32,
}

impl SocketAddrNetlink {
    /// The address of `port` -- nought, bound, for the kernel to choose,
    /// and as a destination the kernel itself -- in `groups`.
    #[must_use]
    pub const fn new(port: u32, groups: u32) -> Self {
        Self { port, groups }
    }
}

/// `socket(2)` of a netlink socket of `protocol`: a datagram socket of the
/// kernel's (`SOCK_RAW`, which netlink(7) takes as `SOCK_DGRAM`), closed
/// when the process executes a program, whose calls wait as `waiting` says.
///
/// # Errors
///
/// What the kernel answered: `EPROTONOSUPPORT` for a protocol it has not.
pub fn socket(protocol: Protocol, waiting: Waiting) -> Result<OwnedFd, Errno> {
    raw::net::socket(
        libc::AF_NETLINK,
        libc::SOCK_RAW | libc::SOCK_CLOEXEC | waiting.bits(),
        protocol.0.cast_signed(),
    )
}

impl sealed::Sealed for SocketAddrNetlink {}

impl SocketAddress for SocketAddrNetlink {
    fn encoded(&self) -> Encoded {
        Encoded::of(
            AddressFamily::NETLINK,
            &[
                &[0; 2],
                &self.port.to_ne_bytes(),
                &self.groups.to_ne_bytes(),
            ],
        )
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use atomos_syscall_process::Errno;

    use super::{KOBJECT_UEVENT, NETFILTER, ROUTE, SOCK_DIAG, SocketAddrNetlink};
    use crate::fs::OFlags;
    use crate::io::FdFlags;
    use crate::net::{RecvFlags, Waiting};

    /// The lab's wires: virtual cards made for the tests of `net`,
    /// `net::sockopt` and this module, by the test harness's one way.
    pub(crate) mod wire {
        /// Two virtual cards made in the caller's network namespace, the
        /// ends of one wire (veth(4)): what one sends, the other receives;
        /// both up and transmitting as the one rule of atomos says
        /// (`atomos_testkit::card::transmitting`, REQ-NETLINK-9), so that a
        /// frame sent on one is never dropped. Whether they were made --
        /// the caller has `CAP_NET_ADMIN` there, a network namespace of a
        /// user namespace of its own.
        pub(crate) fn made(one: &str, other: &str) -> bool {
            use atomos_testkit::card;
            card::wire(one, other)
                .and_then(|()| card::up(one))
                .and_then(|()| card::up(other))
                .and_then(|()| card::transmitting(one))
                .and_then(|()| card::transmitting(other))
                .is_ok()
        }
    }

    #[test]
    fn the_protocols_are_the_kernel_s() {
        use linux_raw_sys::netlink as kernel;
        assert_eq!(ROUTE.as_raw(), kernel::NETLINK_ROUTE);
        assert_eq!(SOCK_DIAG.as_raw(), kernel::NETLINK_SOCK_DIAG);
        assert_eq!(NETFILTER.as_raw(), kernel::NETLINK_NETFILTER);
        assert_eq!(KOBJECT_UEVENT.as_raw(), kernel::NETLINK_KOBJECT_UEVENT);
    }

    #[test]
    fn the_kernel_s_announcements_are_heard_without_privilege() {
        let socket = super::socket(KOBJECT_UEVENT, Waiting::Returns).expect("a uevent socket");
        // The kernel's own group, the first: joined by anyone.
        crate::net::bind(&socket, &SocketAddrNetlink::new(0, 1)).expect("bound");
        // Nothing waits, or an announcement the machine just made.
        let mut buffer = [0_u8; 64];
        let heard = crate::net::recv(&socket, &mut buffer, RecvFlags::empty());
        assert!(matches!(heard, Ok(_) | Err(Errno::AGAIN)), "{heard:?}");
    }

    /// A route netlink request for every link, as rtnetlink(7) frames one:
    /// `struct nlmsghdr` -- its length, `RTM_GETLINK`, `NLM_F_REQUEST |
    /// NLM_F_DUMP`, a sequence number, the kernel's port -- then `struct
    /// ifinfomsg` of no family.
    fn every_link() -> Vec<u8> {
        let flags = u16::try_from(libc::NLM_F_REQUEST | libc::NLM_F_DUMP).expect("16 bits");
        let kind = libc::RTM_GETLINK;
        let mut request = Vec::new();
        request.extend(32_u32.to_ne_bytes());
        request.extend(kind.to_ne_bytes());
        request.extend(flags.to_ne_bytes());
        request.extend(1_u32.to_ne_bytes());
        request.extend(0_u32.to_ne_bytes());
        request.extend([0; 16]);
        request
    }

    #[test]
    fn a_route_socket_is_asked_for_its_links_and_peeked_at_before_it_is_read() {
        let socket = super::socket(ROUTE, Waiting::Blocks).expect("a route socket");
        assert!(
            crate::io::fcntl_getfd(&socket)
                .expect("its flags")
                .contains(FdFlags::CLOEXEC)
        );
        assert!(
            !crate::fs::fcntl_getfl(&socket)
                .expect("its flags")
                .contains(OFlags::NONBLOCK)
        );
        crate::net::bind(&socket, &SocketAddrNetlink::new(0, 0)).expect("bound");
        let request = every_link();
        let sent = crate::net::sendto(&socket, &request, &SocketAddrNetlink::new(0, 0));
        assert_eq!(sent, Ok(request.len()));
        // A buffer too small for the answer: the peek says how large the
        // datagram is and leaves it, the read takes it whole.
        let mut small = [0_u8; 16];
        let (put, came) = crate::net::recv(&socket, &mut small, RecvFlags::PEEK | RecvFlags::TRUNC)
            .expect("peeked");
        assert_eq!(put, small.len());
        assert!(came > small.len(), "{came}");
        let mut whole = vec![0_u8; came];
        assert_eq!(
            crate::net::recv(&socket, &mut whole, RecvFlags::empty()),
            Ok((came, came))
        );
        assert_eq!(&whole[..16], &small);
    }

    #[test]
    fn a_socket_that_does_not_wait_says_so_where_nothing_came() {
        let socket = super::socket(ROUTE, Waiting::Returns).expect("a route socket");
        assert!(
            crate::fs::fcntl_getfl(&socket)
                .expect("its flags")
                .contains(OFlags::NONBLOCK)
        );
        // RTMGRP_LINK: announcements of links, of which none comes here.
        crate::net::bind(&socket, &SocketAddrNetlink::new(0, 1)).expect("bound");
        let mut buffer = [0_u8; 64];
        assert_eq!(
            crate::net::recv(&socket, &mut buffer, RecvFlags::empty()),
            Err(Errno::AGAIN)
        );
        // 32, `MAX_LINKS`: past every protocol the kernel numbers.
        assert_eq!(
            super::socket(crate::net::Protocol::of(32), Waiting::Blocks).map(drop),
            Err(Errno::from_raw_os_error(libc::EPROTONOSUPPORT))
        );
    }
}
