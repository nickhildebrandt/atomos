// SPDX-License-Identifier: MIT OR Apache-2.0

//! Follows `rustix`: `src/net/types.rs`; the netlink options, `ROUTE` and the
//! netlink socket are atomos's own.
//!
//! netlink(7): the kernel's own sockets, their address and the protocols
//! atomos speaks over them.

pub mod udev;
pub mod uevent;

use std::os::fd::{AsFd, OwnedFd};
use std::time::Duration;

use atomos_syscall_process::Errno;

use super::address::{Encoded, SocketAddress, sealed};
use super::{AddressFamily, Came, Protocol, RecvFlags, Waiting};
use crate::event::{PollFd, PollFlags};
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

/// `NETLINK_GENERIC`: the generic families (genetlink) -- ethtool's,
/// nl80211's, `wireguard`'s and every other the kernel registers under a
/// name, whose number and multicast groups its controller says.
pub const GENERIC: Protocol = Protocol::of(libc::NETLINK_GENERIC);

/// `NETLINK_AUDIT`: the kernel's audit subsystem, its status asked by a
/// process that holds `CAP_AUDIT_CONTROL` (`atomos_netlink::audit`, by
/// [`asked`]).
pub const AUDIT: Protocol = Protocol::of(libc::NETLINK_AUDIT);

/// A switch of a netlink socket's own (netlink(7), level `SOL_NETLINK`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Switch {
    /// `NETLINK_EXT_ACK`: a refusal carries the kernel's words and the
    /// attribute it refused (`NLMSGERR_ATTR_MSG`, `NLMSGERR_ATTR_OFFS`),
    /// beside the errno.
    ExtendedAcknowledgement,
    /// `NETLINK_GET_STRICT_CHK`: a dump request is checked whole -- a
    /// header field or an attribute the family does not filter by is
    /// refused (`EINVAL`) rather than passed over -- and filtered by the
    /// kernel where its family filters dumps.
    StrictCheck,
    /// `NETLINK_CAP_ACK`: a refusal echoes the refused request's header
    /// alone, never its payload -- which may carry a secret, a WireGuard
    /// device's private key among it.
    CappedAcknowledgement,
}

impl Switch {
    /// The option's name.
    const fn raw(self) -> libc::c_int {
        match self {
            Self::ExtendedAcknowledgement => libc::NETLINK_EXT_ACK,
            Self::StrictCheck => libc::NETLINK_GET_STRICT_CHK,
            Self::CappedAcknowledgement => libc::NETLINK_CAP_ACK,
        }
    }
}

/// `setsockopt(SOL_NETLINK)` of `switch`: on, or off.
///
/// # Errors
///
/// What the kernel answered: `ENOPROTOOPT` on a socket of no netlink.
pub fn set_switch(socket: impl AsFd, switch: Switch, on: bool) -> Result<(), Errno> {
    raw::net::setsockopt(
        socket.as_fd(),
        libc::SOL_NETLINK,
        switch.raw(),
        &libc::c_int::from(on),
    )
}

/// `setsockopt(NETLINK_ADD_MEMBERSHIP)`: the socket made a member of the
/// multicast group numbered `group`, of any number its protocol has -- the
/// one way to a group above 32, which the address's bitmap of
/// [`SocketAddrNetlink`] cannot name, and the way to a generic family's
/// group, whose number the controller says.
///
/// # Errors
///
/// What the kernel answered: `EINVAL` for nought or a number past the
/// protocol's groups, `EPERM` for a group its family keeps to the
/// privileged.
pub fn add_membership(socket: impl AsFd, group: u32) -> Result<(), Errno> {
    // The group's number is an `int` as the kernel reads it
    // (`netlink_setsockopt`): one past an `int`'s is refused before the
    // call, as no protocol has that many groups.
    let group = libc::c_int::try_from(group).map_err(|_| Errno::INVAL)?;
    raw::net::setsockopt(
        socket.as_fd(),
        libc::SOL_NETLINK,
        libc::NETLINK_ADD_MEMBERSHIP,
        &group,
    )
}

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

    /// The port: nought for the kernel; a bound socket's own, by which the
    /// kernel names it -- the owner of an `nf_tables` table among others.
    #[must_use]
    pub const fn port(&self) -> u32 {
        self.port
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

/// `request`, netlink's frame of a question, sent to the kernel on a new
/// socket of `protocol`, and the first datagram the socket receives after
/// it put in `answer`, waited for `patience` at most: a question whose
/// answer the kernel sends from a thread of its own after it took the
/// request -- the audit family's status (`atomos_netlink::audit`), which a
/// caller frames and reads by `atomos-netlink`; a refusal comes at once.
///
/// # Errors
///
/// What the kernel answered -- `EPROTONOSUPPORT` for a protocol it has not,
/// and the errors of sending and receiving --, and [`Errno::TIMEDOUT`]
/// where nothing came within `patience`.
#[expect(
    clippy::disallowed_methods,
    reason = "sends a caller's netlink question to the kernel, a netlink request (ci/raw-datagram-senders.tsv), and waits for the answer by atomos-syscall's own wait, over the poll(2) it owns (ci/owners.tsv, decision 0149)"
)]
pub fn asked(
    protocol: Protocol,
    request: &[u8],
    answer: &mut [u8],
    patience: Duration,
) -> Result<Came, Errno> {
    let socket = socket(protocol, Waiting::Returns)?;
    crate::net::sendto(&socket, request, &SocketAddrNetlink::new(0, 0))?;
    let mut watched = [PollFd::new(&socket, PollFlags::IN)];
    if crate::event::poll(&mut watched, Some(&patience.into()))? == 0 {
        return Err(Errno::TIMEDOUT);
    }
    crate::net::recv(&socket, answer, RecvFlags::empty())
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
mod tests {
    use atomos_syscall_process::Errno;

    use super::{
        AUDIT, GENERIC, KOBJECT_UEVENT, NETFILTER, ROUTE, SOCK_DIAG, SocketAddrNetlink, Switch,
    };
    use crate::fs::OFlags;
    use crate::io::FdFlags;
    use crate::net::{RecvFlags, Waiting};

    #[test]
    fn the_protocols_are_the_kernel_s() {
        use linux_raw_sys::netlink as kernel;
        assert_eq!(ROUTE.as_raw(), kernel::NETLINK_ROUTE);
        assert_eq!(SOCK_DIAG.as_raw(), kernel::NETLINK_SOCK_DIAG);
        assert_eq!(NETFILTER.as_raw(), kernel::NETLINK_NETFILTER);
        assert_eq!(KOBJECT_UEVENT.as_raw(), kernel::NETLINK_KOBJECT_UEVENT);
        assert_eq!(GENERIC.as_raw(), kernel::NETLINK_GENERIC);
        assert_eq!(AUDIT.as_raw(), kernel::NETLINK_AUDIT);
    }

    /// Verifies: REQ-SYSCALL-104. Technique: partition. Oracle: specification.
    /// The options' names and level are `linux/netlink.h`'s.
    #[test]
    fn the_switches_and_memberships_are_the_kernel_s_options() {
        use linux_raw_sys::netlink as kernel;
        let raw = |switch: Switch| u32::try_from(switch.raw()).expect("a name");
        assert_eq!(
            raw(Switch::ExtendedAcknowledgement),
            kernel::NETLINK_EXT_ACK
        );
        assert_eq!(raw(Switch::StrictCheck), kernel::NETLINK_GET_STRICT_CHK);
        assert_eq!(raw(Switch::CappedAcknowledgement), kernel::NETLINK_CAP_ACK);
        assert_eq!(
            u32::try_from(libc::NETLINK_ADD_MEMBERSHIP).expect("a name"),
            kernel::NETLINK_ADD_MEMBERSHIP
        );
        assert_eq!(libc::SOL_NETLINK, 270);
    }

    /// Verifies: REQ-SYSCALL-104. Technique: partition. Oracle: observation.
    /// A bound socket's address, read back, is of the netlink family and
    /// names a port the kernel chose, never its own nought, and the groups
    /// it was bound in; an address of another family is none.
    #[test]
    fn a_bound_socket_s_address_reads_back_with_its_port() {
        let socket = super::socket(ROUTE, Waiting::Blocks).expect("a route socket");
        crate::net::bind(&socket, &SocketAddrNetlink::new(0, 1)).expect("bound");
        let address = crate::net::getsockname(&socket).expect("its address");
        let read = SocketAddrNetlink::try_from(address).expect("a netlink address");
        assert_ne!(read.port(), 0);
        assert_eq!(read, SocketAddrNetlink::new(read.port(), 1));
        let other =
            crate::net::SocketAddrAny::read(&[2, 0, 0, 22, 127, 0, 0, 1]).expect("an IPv4 address");
        assert!(SocketAddrNetlink::try_from(other).is_err());
        let short = crate::net::SocketAddrAny::read(&16_u16.to_ne_bytes()).expect("a family");
        assert!(SocketAddrNetlink::try_from(short).is_err());
    }

    /// `getsockopt(SOL_NETLINK)` of `switch`: whether the kernel says it is
    /// on -- `EOPNOTSUPP` on a socket of IPv4 or IPv6, whose
    /// `ip_getsockopt` refuses a level not its own.
    fn switched(socket: impl std::os::fd::AsFd, switch: Switch) -> Result<bool, Errno> {
        let on: libc::c_int =
            crate::raw::net::getsockopt(socket.as_fd(), libc::SOL_NETLINK, switch.raw())?;
        Ok(on != 0)
    }

    /// Verifies: REQ-SYSCALL-104. Technique: state-transition. Oracle: observation.
    /// Each switch is off on a new socket, on once set, off once cleared:
    /// the kernel says so when asked back.
    #[test]
    fn each_switch_is_set_and_cleared_as_the_kernel_says_back() {
        let socket = super::socket(ROUTE, Waiting::Blocks).expect("a route socket");
        for switch in [
            Switch::ExtendedAcknowledgement,
            Switch::StrictCheck,
            Switch::CappedAcknowledgement,
        ] {
            assert_eq!(switched(&socket, switch), Ok(false), "{switch:?}");
            super::set_switch(&socket, switch, true).expect("set");
            assert_eq!(switched(&socket, switch), Ok(true), "{switch:?}");
            super::set_switch(&socket, switch, false).expect("cleared");
            assert_eq!(switched(&socket, switch), Ok(false), "{switch:?}");
        }
        // A socket of no netlink has no such option: IPv4's refuses it as
        // `ip_setsockopt` and `ip_getsockopt` each refuse a level not their
        // own.
        let datagram = crate::net::socket(
            crate::net::AddressFamily::INET,
            crate::net::SocketType::DGRAM,
            None,
        )
        .expect("a socket");
        assert_eq!(
            super::set_switch(&datagram, Switch::StrictCheck, true),
            Err(Errno::NOPROTOOPT)
        );
        assert_eq!(
            switched(&datagram, Switch::StrictCheck),
            Err(Errno::OPNOTSUPP)
        );
    }

    /// Verifies: REQ-SYSCALL-104. Technique: boundary. Oracle: specification.
    /// A group above 32 is joined by its number, which no bitmap of an
    /// address can name -- `RTNLGRP_BRVLAN`, 33 (that it is then heard, the
    /// Network Manager's namespace tests show); nought, a number past the
    /// protocol's groups and one past an `int` are refused.
    #[test]
    fn a_group_above_32_is_joined_by_its_number() {
        let socket = super::socket(ROUTE, Waiting::Blocks).expect("a route socket");
        crate::net::bind(&socket, &SocketAddrNetlink::new(0, 0)).expect("bound");
        let brvlan = linux_raw_sys::netlink::rtnetlink_groups::RTNLGRP_BRVLAN as u32;
        assert_eq!(brvlan, 33);
        assert_eq!(super::add_membership(&socket, brvlan), Ok(()));
        for refused in [0, 10_000, u32::MAX] {
            assert_eq!(
                super::add_membership(&socket, refused),
                Err(Errno::INVAL),
                "{refused}"
            );
        }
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
    #[expect(
        clippy::disallowed_methods,
        reason = "its tests ask the kernel's route family over netlink (ci/raw-datagram-senders.tsv)"
    )]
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
        let peeked = crate::net::recv(&socket, &mut small, RecvFlags::PEEK | RecvFlags::TRUNC)
            .expect("peeked");
        assert_eq!(peeked.length, small.len());
        assert!(peeked.data_cut, "{peeked:?}");
        let came = peeked.full_length;
        assert!(came > small.len(), "{came}");
        let mut whole = vec![0_u8; came];
        assert_eq!(
            crate::net::recv(&socket, &mut whole, RecvFlags::empty()),
            Ok(crate::net::Came {
                length: came,
                full_length: came,
                data_cut: false
            })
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
            Err(Errno::PROTONOSUPPORT)
        );
    }

    /// A netlink message's header of `kind` with `flags`, numbered 1,
    /// carrying nothing.
    fn header(kind: u16, flags: u16) -> Vec<u8> {
        [
            &16_u32.to_ne_bytes()[..],
            &kind.to_ne_bytes(),
            &flags.to_ne_bytes(),
            &1_u32.to_ne_bytes(),
            &0_u32.to_ne_bytes(),
        ]
        .concat()
    }

    /// Verifies: M4.97 (every wait has a bound), REQ-SYSCALL-104.
    /// Technique: boundary (no answer within no patience; an answer within
    /// the bound) and the kernel itself as the oracle. Oracle:
    /// specification -- netlink(7): a message without `NLM_F_REQUEST` is
    /// none the kernel answers, so nothing comes and the wait ends at its
    /// bound alone; `AUDIT_GET`, a request, is answered with the status, or
    /// refused at once without `CAP_AUDIT_CONTROL` (`EPERM`) or outside the
    /// first user namespace (`ECONNREFUSED`).
    #[test]
    fn a_question_is_answered_within_its_bound_or_said_unanswered() {
        let mut answer = [0_u8; 256];
        assert_eq!(
            super::asked(
                ROUTE,
                &header(18, 0),
                &mut answer,
                std::time::Duration::ZERO
            ),
            Err(Errno::TIMEDOUT)
        );
        let patience = atomos_testkit::timeout::Timeout::Answer.duration();
        let came = super::asked(AUDIT, &header(1000, 1), &mut answer, patience).expect("an answer");
        // An answer, a status or a refusal, of the kernel's: a message of
        // the question's number.
        let answered = answer.get(..came.length).expect("within the buffer");
        assert!(answered.len() >= 16, "{answered:?}");
        assert_eq!(answered.get(8..12), Some(&1_u32.to_ne_bytes()[..]));
    }
}
