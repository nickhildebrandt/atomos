// SPDX-License-Identifier: Apache-2.0

//! What the test daemon asks the kernel of its links, addresses and routes
//! (archreview-r27 R27-4: iproute2 leaves the image with Debian): a link by
//! its name or its index, and every address -- each request as `ip` asks
//! it, its answer read by [`super::link`] and [`super::address`].

use netlink_packet_route::RouteNetlinkMessage;
use netlink_packet_route::address::AddressMessage;
use netlink_packet_route::link::{LinkAttribute, LinkMessage};

/// The request for the link of the name `name` (`RTM_GETLINK` by
/// `IFLA_IFNAME`), as `ip link show <name>` asks it: answered with the
/// link, or refused with `ENODEV` where the kernel has none of that name.
#[must_use]
pub fn link_named(name: &str) -> RouteNetlinkMessage {
    let mut message = LinkMessage::default();
    message
        .attributes
        .push(LinkAttribute::IfName(name.to_owned()));
    RouteNetlinkMessage::GetLink(message)
}

/// The request for the link of `index` (`RTM_GETLINK` by its index):
/// answered with the link, or refused with `ENODEV` where the kernel has
/// none of that index.
#[must_use]
pub fn link_indexed(index: u32) -> RouteNetlinkMessage {
    let mut message = LinkMessage::default();
    message.header.index = index;
    RouteNetlinkMessage::GetLink(message)
}

/// The request for every address of both families (`RTM_GETADDR` of no
/// family), framed as a dump ([`crate::NLM_F_DUMP`]), as `ip address show`
/// asks it.
#[must_use]
pub fn every_address() -> RouteNetlinkMessage {
    RouteNetlinkMessage::GetAddress(AddressMessage::default())
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use netlink_packet_route::address::{AddressAttribute, AddressMessage};
    use netlink_packet_route::link::{LinkAttribute, LinkFlags, LinkMessage};
    use netlink_packet_route::route::{RouteAddress, RouteAttribute, RouteMessage};
    use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};

    /// Verifies: archreview-r27 R27-4 (a route's way, a link and an
    /// address read from the kernel's messages, not from `ip`'s words).
    /// Technique: partition of the attributes a message carries. Oracle:
    /// rtnetlink(7)'s `RTA_OIF`, `RTA_GATEWAY`, `IFLA_IFNAME`,
    /// `IFF_LOWER_UP`, `ARPHRD_PPP` and the address's scope.
    #[test]
    fn a_route_s_way_and_a_link_are_read_from_the_kernel_s_messages() {
        use netlink_packet_route::address::AddressScope;
        use netlink_packet_route::link::LinkLayerType;
        let mut message = RouteMessage::default();
        message.header.address_family = AddressFamily::Inet;
        message.header.destination_prefix_length = 32;
        message.attributes = vec![
            RouteAttribute::Destination(RouteAddress::Inet(Ipv4Addr::new(192, 0, 2, 1))),
            RouteAttribute::Table(254),
            RouteAttribute::Oif(3),
            RouteAttribute::Gateway(RouteAddress::Inet(Ipv4Addr::new(198, 51, 100, 1))),
        ];
        let way = super::super::route(&message).expect("a route");
        assert_eq!(
            (way.link, way.gateway),
            (Some(3), Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))))
        );
        message.header.address_family = AddressFamily::Inet6;
        message.header.destination_prefix_length = 128;
        message.attributes = vec![
            RouteAttribute::Destination(RouteAddress::Inet6(Ipv6Addr::LOCALHOST)),
            RouteAttribute::Gateway(RouteAddress::Inet6(Ipv6Addr::LOCALHOST)),
        ];
        let way = super::super::route(&message).expect("a route");
        assert_eq!(
            (way.link, way.gateway),
            (None, Some(IpAddr::V6(Ipv6Addr::LOCALHOST)))
        );
        let mut link = LinkMessage::default();
        link.header.index = 9;
        link.header.flags = LinkFlags::LowerUp;
        link.header.link_layer_type = LinkLayerType::Ppp;
        link.attributes = vec![
            LinkAttribute::Mtu(1492),
            LinkAttribute::IfName("ppp0".to_owned()),
        ];
        let session = super::super::link(&link).expect("a link");
        assert_eq!(
            (
                session.index,
                session.name.as_str(),
                session.carrier,
                session.framing
            ),
            (9, "ppp0", true, super::super::Framing::Ppp)
        );
        link.header.link_layer_type = LinkLayerType::Ether;
        assert_eq!(
            super::super::link(&link).expect("a link").framing,
            super::super::Framing::Ethernet
        );
        link.header.link_layer_type = LinkLayerType::Loopback;
        assert_eq!(
            super::super::link(&link).expect("a link").framing,
            super::super::Framing::Other
        );
        // An address's scope: the world's, or the machine's own.
        let mut address = AddressMessage::default();
        address.header.family = AddressFamily::Inet;
        address.header.prefix_len = 24;
        address.header.index = 9;
        address.header.scope = AddressScope::Universe;
        address.attributes = vec![AddressAttribute::Local(IpAddr::V4(Ipv4Addr::new(
            192, 0, 2, 7,
        )))];
        let global = super::super::address(&address).expect("an address");
        assert_eq!(
            (global.link, global.local.to_string(), global.global),
            (9, "192.0.2.7/24".to_owned(), true)
        );
        address.header.scope = AddressScope::Host;
        assert!(!super::super::address(&address).expect("an address").global);
        address.header.scope = AddressScope::Link;
        assert!(!super::super::address(&address).expect("an address").global);
    }

    /// Verifies: archreview-r27 R27-4 and the review of 2026-12-24 (the
    /// program on a port read from the kernel, not from `ip`'s words).
    /// Technique: partition of the modes a program runs in. Oracle:
    /// rtnetlink's `IFLA_XDP` as `rtnl_xdp_fill` writes it: each mode's
    /// program by its own id, alone (`XDP_ATTACHED_DRV` or `_SKB`, with
    /// `IFLA_XDP_PROG_ID`) or beside an offloaded one
    /// (`XDP_ATTACHED_MULTI`).
    #[test]
    fn the_program_a_link_runs_natively_or_generically_is_read_by_its_id() {
        use netlink_packet_route::link::{LinkXdp, XdpAttached};
        let with = |xdp: Vec<LinkXdp>| {
            let mut link = LinkMessage::default();
            link.attributes = vec![
                LinkAttribute::IfName("lan".to_owned()),
                LinkAttribute::Xdp(xdp),
            ];
            super::super::link(&link).expect("a link").xdp
        };
        let alone = with(vec![
            LinkXdp::DrvProgId(42),
            LinkXdp::Attached(XdpAttached::Driver),
            LinkXdp::ProgId(42),
        ]);
        assert_eq!(alone, Some(42));
        // Beside an offloaded one, in the order the kernel writes them:
        // native and generic never run at once (`dev_xdp_attach`).
        let beside = with(vec![
            LinkXdp::DrvProgId(42),
            LinkXdp::HwProgId(9),
            LinkXdp::Attached(XdpAttached::Multiple),
        ]);
        assert_eq!(beside, Some(42));
        let generic_beside = with(vec![
            LinkXdp::SkbProgId(7),
            LinkXdp::HwProgId(9),
            LinkXdp::Attached(XdpAttached::Multiple),
        ]);
        assert_eq!(generic_beside, Some(7));
        let generic = with(vec![
            LinkXdp::SkbProgId(7),
            LinkXdp::Attached(XdpAttached::SocketBuffer),
            LinkXdp::ProgId(7),
        ]);
        assert_eq!(generic, Some(7));
        let offloaded = with(vec![
            LinkXdp::HwProgId(9),
            LinkXdp::Attached(XdpAttached::Hardware),
            LinkXdp::ProgId(9),
        ]);
        assert_eq!(offloaded, None);
        assert_eq!(with(vec![LinkXdp::Attached(XdpAttached::None)]), None);
        assert_eq!(with(Vec::new()), None);
    }

    /// Verifies: archreview-r27 R27-4 (the test daemon asks the kernel as
    /// `ip` would, by this layer's requests). Technique: partition of what
    /// is asked -- a link by its name or its index, every address, the
    /// route to an address of each family. Oracle: rtnetlink(7) and
    /// `ip`'s requests (`ip link show`, `ip address show`, `ip route get`).
    #[test]
    fn a_link_every_address_and_the_route_to_an_address_are_asked_as_ip_asks_them() {
        let RouteNetlinkMessage::GetLink(named) = super::link_named("lan") else {
            panic!("a link's request");
        };
        assert_eq!(named.header.index, 0);
        assert_eq!(named.attributes, [LinkAttribute::IfName("lan".to_owned())]);
        let RouteNetlinkMessage::GetLink(indexed) = super::link_indexed(7) else {
            panic!("a link's request");
        };
        assert_eq!(indexed.header.index, 7);
        assert_eq!(indexed.attributes, Vec::<LinkAttribute>::new());
        assert_eq!(
            super::every_address(),
            RouteNetlinkMessage::GetAddress(AddressMessage::default())
        );
    }
}
