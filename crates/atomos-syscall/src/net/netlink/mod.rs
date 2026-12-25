// SPDX-License-Identifier: Apache-2.0
//
// The address follows rustix 1.1.6's `net::netlink` by Dan Gohman and the
// rustix contributors, under the Apache License 2.0 (ATTRIBUTION.md).

//! netlink(7): the kernel's own sockets, their address and the protocols
//! atomos speaks over them.

pub mod audit;
pub mod uevent;

use std::os::fd::{AsFd, OwnedFd};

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

/// `NETLINK_GENERIC`: the generic families (genetlink) -- ethtool's,
/// nl80211's, `wireguard`'s and every other the kernel registers under a
/// name, whose number and multicast groups its controller says.
pub const GENERIC: Protocol = Protocol::of(libc::NETLINK_GENERIC);

/// `NETLINK_AUDIT`: the kernel's audit subsystem, its status asked by a
/// process that holds `CAP_AUDIT_CONTROL` ([`audit`]).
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
}

impl Switch {
    /// The option's name.
    const fn raw(self) -> libc::c_int {
        match self {
            Self::ExtendedAcknowledgement => libc::NETLINK_EXT_ACK,
            Self::StrictCheck => libc::NETLINK_GET_STRICT_CHK,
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

/// `getsockopt(SOL_NETLINK)` of `switch`: whether it is on.
///
/// # Errors
///
/// What the kernel answered: `EOPNOTSUPP` on a socket of IPv4 or IPv6, whose
/// `ip_getsockopt` refuses a level not its own so.
pub fn switch(socket: impl AsFd, switch: Switch) -> Result<bool, Errno> {
    let on: libc::c_int = raw::net::getsockopt(socket.as_fd(), libc::SOL_NETLINK, switch.raw())?;
    Ok(on != 0)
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

    use super::{
        AUDIT, GENERIC, KOBJECT_UEVENT, NETFILTER, ROUTE, SOCK_DIAG, SocketAddrNetlink, Switch,
    };
    use crate::fs::OFlags;
    use crate::io::FdFlags;
    use crate::net::{RecvFlags, Waiting};

    /// The lab's wires: virtual cards made over route netlink for the tests of
    /// `net`, `net::sockopt` and this module.
    pub(crate) mod wire {
        /// A route netlink attribute, `struct nlattr` and its value, padded to four
        /// bytes as rtnetlink(7) aligns one.
        pub(super) fn attribute(kind: u16, value: &[u8]) -> Vec<u8> {
            let length = u16::try_from(4 + value.len()).expect("a short attribute");
            let mut bytes = Vec::new();
            bytes.extend_from_slice(&length.to_ne_bytes());
            bytes.extend_from_slice(&kind.to_ne_bytes());
            bytes.extend_from_slice(value);
            bytes.resize(bytes.len().next_multiple_of(4), 0);
            bytes
        }

        /// A `struct ifinfomsg` of the card `index` -- nought for one to be made
        /// -- with `flags` changed where `change` says.
        pub(super) fn link_message(index: i32, flags: u32, change: u32) -> Vec<u8> {
            let mut bytes = vec![0_u8; 4];
            bytes.extend_from_slice(&index.to_ne_bytes());
            bytes.extend_from_slice(&flags.to_ne_bytes());
            bytes.extend_from_slice(&change.to_ne_bytes());
            bytes
        }

        /// A route netlink request of `kind`, as rtnetlink(7) frames one:
        /// `struct nlmsghdr` -- its length, `kind`, `NLM_F_REQUEST` and
        /// `flags`, sequence and port nought -- then `body`.
        pub(super) fn request(kind: u16, flags: u16, body: &[u8]) -> Vec<u8> {
            const REQUEST: u16 = 0x1;
            let length = u32::try_from(16 + body.len()).expect("a short message");
            [
                &length.to_ne_bytes()[..],
                &kind.to_ne_bytes(),
                &(REQUEST | flags).to_ne_bytes(),
                &[0; 8],
                body,
            ]
            .concat()
        }

        /// `message` sent to the kernel over a socket of the caller's network
        /// namespace, and its one datagram of answer -- a link's whole
        /// description among them, its statistics and each family's settings
        /// -- read whole; `None` where either call was refused.
        fn answered(message: &[u8]) -> Option<Vec<u8>> {
            let socket = crate::net::netlink::socket(
                crate::net::netlink::ROUTE,
                crate::net::Waiting::Blocks,
            )
            .ok()?;
            let kernel = crate::net::netlink::SocketAddrNetlink::new(0, 0);
            crate::net::sendto(&socket, message, &kernel).ok()?;
            let mut answer = vec![0_u8; 65_536];
            let (put, _) =
                crate::net::recv(&socket, &mut answer, crate::net::RecvFlags::empty()).ok()?;
            answer.truncate(put);
            Some(answer)
        }

        /// `RTM_NEWLINK` of `body`, with `flags` beside `NLM_F_REQUEST | NLM_F_ACK`;
        /// whether the kernel answered that it did it.
        pub(super) fn new_link(flags: u16, body: &[u8]) -> bool {
            const ACK: u16 = 0x4;
            // The answer is an `NLMSG_ERROR` whose error, after its header, is
            // nought where the kernel did what it was asked.
            answered(&request(libc::RTM_NEWLINK, ACK | flags, body))
                .is_some_and(|answer| answer.get(16..20) == Some(&[0_u8; 4][..]))
        }

        /// The RFC 2863 operational state of the card `index`, its
        /// `IFLA_OPERSTATE` in the kernel's answer to `RTM_GETLINK`: one of
        /// `IF_OPER_*` (`if.h`), or `None` where no answer of a link said one
        /// -- an `NLMSG_ERROR` for a card that is not there among them.
        pub(super) fn operational_state(index: i32) -> Option<u8> {
            let answer = answered(&request(libc::RTM_GETLINK, 0, &link_message(index, 0, 0)))?;
            // `struct nlmsghdr`, then `struct ifinfomsg`, then the attributes,
            // each its length, its kind and its value, every one aligned to four.
            if answer.get(4..6)? != libc::RTM_NEWLINK.to_ne_bytes() {
                return None;
            }
            let mut attributes = answer.get(32..)?;
            loop {
                let length = usize::from(u16::from_ne_bytes([
                    *attributes.first()?,
                    *attributes.get(1)?,
                ]));
                let kind = u16::from_ne_bytes([*attributes.get(2)?, *attributes.get(3)?]);
                if kind == libc::IFLA_OPERSTATE {
                    return attributes.get(4).copied();
                }
                attributes = attributes.get(length.max(4).next_multiple_of(4)..)?;
            }
        }

        /// `IFLA_IFNAME`, `IFLA_LINKINFO`, `IFLA_INFO_KIND`, `IFLA_INFO_DATA`
        /// (`if_link.h`) and `VETH_INFO_PEER` (`veth.h`): the attributes of a wire,
        /// held to the kernel's by `the_wire_s_attributes_are_the_kernel_s` -- the
        /// last, which linux-raw-sys does not carry, by the kernel making the
        /// wire's second card by it.
        pub(super) const NAME: u16 = 3;
        pub(super) const LINK_INFORMATION: u16 = 18;
        pub(super) const KIND: u16 = 1;
        pub(super) const DATA: u16 = 2;
        const PEER: u16 = 1;

        /// Two virtual cards made in the caller's network namespace, the ends of
        /// one wire (veth(4)): what one sends, the other receives; both up and
        /// operational, so that a frame sent on one is never dropped. The caller
        /// has `CAP_NET_ADMIN` there, a network namespace of a user namespace of
        /// its own; a step the kernel refused fails the test, saying which.
        pub(crate) fn made(one: &str, other: &str) {
            const CREATE_EXCLUSIVE: u16 = 0x400 | 0x200;
            let named = |name: &str| attribute(NAME, format!("{name}\0").as_bytes());
            let peer = [link_message(0, 0, 0), named(other)].concat();
            let information = [
                attribute(KIND, b"veth\0"),
                attribute(DATA, &attribute(PEER, &peer)),
            ]
            .concat();
            let body = [
                link_message(0, 0, 0),
                named(one),
                attribute(LINK_INFORMATION, &information),
            ]
            .concat();
            let up = libc::IFF_UP.cast_unsigned();
            let probe = crate::net::socket(
                crate::net::AddressFamily::INET,
                crate::net::SocketType::DGRAM,
                None,
            )
            .expect("a socket to ask for cards by");
            let index = |name: &str| {
                crate::net::netdevice::name_to_index(&probe, name)
                    .ok()
                    .and_then(|index| i32::try_from(index).ok())
                    .unwrap_or_else(|| panic!("the card {name} there"))
            };
            // Up, then operational: the kernel's link watch, a worker of its
            // own, sees the carrier and only then gives each card the queue its
            // frames leave by -- until then a frame sent is dropped, though its
            // send succeeds. The end brought up first has its queue from the
            // link watch alone; the second, whose opening brings both carriers,
            // gives its own at once. The link watch writes the card's
            // operational state, up, and gives the queue in one hold of the
            // routing lock, which a request taken after the state is seen up
            // waits for: once that request is answered, the queue is the card's.
            // The operational state is read itself (operstates.rst), never as
            // `IFF_RUNNING`, which the kernel also says of a state unknown: a
            // new card's is unknown until the link watch first looks at it,
            // which it may put off for a second while other cards' changes
            // come -- as in a stage, whose other tests make and end cards --
            // and a card was then called running with no queue to send by.
            // The kernel announces each change of a card to RTMGRP_LINK: a
            // card not yet operational is looked at again once an announcement
            // came, within the bound of an answer in all.
            let announced = crate::net::netlink::socket(
                crate::net::netlink::ROUTE,
                crate::net::Waiting::Returns,
            )
            .expect("a socket for the cards' announcements");
            crate::net::bind(
                &announced,
                &crate::net::netlink::SocketAddrNetlink::new(0, 1),
            )
            .expect("RTMGRP_LINK joined");
            let within = atomos_testkit::timeout::Timeout::Answer.duration();
            let deadline = std::time::Instant::now() + within;
            let operational = |name: &str| loop {
                let state = operational_state(index(name));
                if state == u8::try_from(libc::IF_OPER_UP).ok() {
                    return;
                }
                let left = deadline.saturating_duration_since(std::time::Instant::now());
                let mut watched = [crate::event::PollFd::new(
                    &announced,
                    crate::event::PollFlags::IN,
                )];
                assert!(
                    !left.is_zero()
                        && crate::event::poll(
                            &mut watched,
                            Some(&crate::time::Timespec::from(left))
                        ) == Ok(1),
                    "{name} operational within {within:?}: its state {state:?} (if.h's IF_OPER_*)"
                );
                // What came is read away; the state is asked again.
                let mut announcement = [0_u8; 4096];
                while crate::net::recv(
                    &announced,
                    &mut announcement,
                    crate::net::RecvFlags::empty(),
                )
                .is_ok()
                {}
            };
            assert!(
                new_link(CREATE_EXCLUSIVE, &body),
                "the wire of {one} and {other} made"
            );
            for name in [one, other] {
                assert!(new_link(0, &link_message(index(name), up, up)), "{name} up");
            }
            for name in [one, other] {
                operational(name);
                assert!(
                    new_link(0, &link_message(index(name), up, up)),
                    "{name} up, asked again after its link watch"
                );
            }
        }
    }

    /// Verifies: REQ-SYSCALL-3. Technique: partition. Oracle: specification.
    #[test]
    fn the_wire_s_attributes_are_the_kernel_s() {
        use linux_raw_sys::netlink as kernel;
        assert_eq!(kernel::IFLA_IFNAME as u32, u32::from(wire::NAME));
        assert_eq!(
            kernel::IFLA_LINKINFO as u32,
            u32::from(wire::LINK_INFORMATION)
        );
        assert_eq!(kernel::IFLA_INFO_KIND as u32, u32::from(wire::KIND));
        assert_eq!(kernel::IFLA_INFO_DATA as u32, u32::from(wire::DATA));
        assert_eq!(size_of::<kernel::ifinfomsg>(), 16);
        assert_eq!(size_of::<kernel::nlattr>(), 4);
        assert_eq!(wire::link_message(0, 0, 0).len(), 16);
    }

    /// Verifies: REQ-SYSCALL-3. Technique: partition. Oracle: specification.
    /// The premise of `wire::made`, held to the kernel (operstates.rst): a
    /// card up whose operational state nothing ever wrote -- the loopback's,
    /// whose carrier never changes -- is unknown, and the kernel calls it
    /// running all the same; a card that is not there has no state.
    #[test]
    fn a_card_in_an_operational_state_unknown_is_called_running() {
        let status = crate::raw::process::forked(|| {
            assert!(
                crate::thread::in_namespaces()
                    && crate::thread::unshare(crate::thread::UnshareFlags::NEWNET).is_ok(),
                "a network of the test's own"
            );
            let probe = crate::net::socket(
                crate::net::AddressFamily::INET,
                crate::net::SocketType::DGRAM,
                None,
            )
            .expect("made");
            let loopback =
                i32::try_from(crate::net::netdevice::name_to_index(&probe, "lo").expect("a card"))
                    .expect("an index");
            let up = libc::IFF_UP.cast_unsigned();
            assert!(wire::new_link(0, &wire::link_message(loopback, up, up)));
            let flags = crate::net::netdevice::interface_flags(&probe, "lo").expect("its flags");
            assert!(flags.contains(crate::net::netdevice::InterfaceFlags::RUNNING));
            assert_eq!(
                wire::operational_state(loopback),
                u8::try_from(libc::IF_OPER_UNKNOWN).ok()
            );
            assert_eq!(wire::operational_state(999), None);
            true
        });
        assert_eq!(status, 0);
    }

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
        assert_eq!(
            u32::try_from(libc::NETLINK_ADD_MEMBERSHIP).expect("a name"),
            kernel::NETLINK_ADD_MEMBERSHIP
        );
        assert_eq!(libc::SOL_NETLINK, 270);
    }

    /// Verifies: REQ-SYSCALL-104. Technique: state-transition. Oracle: observation.
    /// Each switch is off on a new socket, on once set, off once cleared:
    /// the kernel says so when asked back.
    #[test]
    fn each_switch_is_set_and_cleared_as_the_kernel_says_back() {
        let socket = super::socket(ROUTE, Waiting::Blocks).expect("a route socket");
        for switch in [Switch::ExtendedAcknowledgement, Switch::StrictCheck] {
            assert_eq!(super::switch(&socket, switch), Ok(false), "{switch:?}");
            super::set_switch(&socket, switch, true).expect("set");
            assert_eq!(super::switch(&socket, switch), Ok(true), "{switch:?}");
            super::set_switch(&socket, switch, false).expect("cleared");
            assert_eq!(super::switch(&socket, switch), Ok(false), "{switch:?}");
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
            Err(Errno::from_raw_os_error(libc::ENOPROTOOPT))
        );
        assert_eq!(
            super::switch(&datagram, Switch::StrictCheck),
            Err(Errno::from_raw_os_error(libc::EOPNOTSUPP))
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

    /// A route netlink request for every link: `RTM_GETLINK` with
    /// `NLM_F_DUMP`, of a `struct ifinfomsg` of no family.
    fn every_link() -> Vec<u8> {
        let dump = u16::try_from(libc::NLM_F_DUMP).expect("16 bits");
        wire::request(libc::RTM_GETLINK, dump, &[0; 16])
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
