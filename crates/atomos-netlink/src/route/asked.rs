// SPDX-License-Identifier: Apache-2.0

//! What the test daemon asks the kernel of its links, addresses and routes
//! (archreview-r27 R27-4: iproute2 leaves the image with Debian): a link by
//! its name or its index, and every address -- each request as `ip` asks
//! it, on atomos's own messages ([`super::RouteNetlinkMessage`]), its
//! answer read by [`super::link`] and [`super::address`].

use super::{AddressMessage, LinkMessage, RouteNetlinkMessage, link_attribute};
use crate::attributes::{Overlong, Writer};

/// The request for the link of the name `name` (`RTM_GETLINK` by
/// `IFLA_IFNAME`), as `ip link show <name>` asks it: answered with the
/// link, or refused with `ENODEV` where the kernel has none of that name.
///
/// # Errors
///
/// [`Overlong`] for a name longer than an attribute's length can say,
/// which no link's name is.
pub fn link_named(name: &str) -> Result<RouteNetlinkMessage, Overlong> {
    let mut writer = Writer::new();
    writer.string(link_attribute::NAME, name);
    Ok(RouteNetlinkMessage::GetLink(LinkMessage {
        attributes: writer.bytes()?.into_vec(),
        ..LinkMessage::default()
    }))
}

/// The request for the link of `index` (`RTM_GETLINK` by its index):
/// answered with the link, or refused with `ENODEV` where the kernel has
/// none of that index.
#[must_use]
pub fn link_indexed(index: u32) -> RouteNetlinkMessage {
    RouteNetlinkMessage::GetLink(LinkMessage {
        index,
        ..LinkMessage::default()
    })
}

/// The request for every address of both families (`RTM_GETADDR` of no
/// family), framed as a dump ([`crate::flags::DUMP`]), as `ip address
/// show` asks it.
#[must_use]
pub fn every_address() -> RouteNetlinkMessage {
    RouteNetlinkMessage::GetAddress(AddressMessage::default())
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use linux_raw_sys::netlink as kernel;

    use super::super::{
        AddressMessage, Framing, LinkMessage, RouteMessage, RouteNetlinkMessage, address,
        address_attribute, link, link_attribute, link_flags, link_type, route, route_attribute,
        xdp,
    };
    use crate::attributes::{Malformed, Writer};
    use crate::{Payload, Readable, family};

    /// The attributes `write` writes, framed.
    fn written(write: impl FnOnce(&mut Writer)) -> Vec<u8> {
        let mut writer = Writer::new();
        write(&mut writer);
        writer.bytes().expect("written").into_vec()
    }

    /// Verifies: archreview-r27 R27-4 (a route's way, a link and an
    /// address read from the kernel's messages, not from `ip`'s words).
    /// Technique: partition of the attributes a message carries. Oracle:
    /// rtnetlink(7)'s `RTA_OIF`, `RTA_GATEWAY`, `IFLA_IFNAME`,
    /// `IFF_LOWER_UP`, `ARPHRD_PPP` and the address's scope.
    #[test]
    fn a_route_s_way_and_a_link_are_read_from_the_kernel_s_messages() {
        let mut message = RouteMessage {
            family: family::INET,
            destination_length: 32,
            attributes: written(|writer| {
                writer
                    .address(
                        route_attribute::DESTINATION,
                        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
                    )
                    .u32(route_attribute::TABLE, 254)
                    .u32(route_attribute::OUTPUT_LINK, 3)
                    .address(
                        route_attribute::GATEWAY,
                        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
                    );
            }),
            ..RouteMessage::default()
        };
        let way = route(&message).expect("a route");
        assert_eq!(
            (way.link, way.gateway),
            (Some(3), Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))))
        );
        message.family = family::INET6;
        message.destination_length = 128;
        message.attributes = written(|writer| {
            writer
                .address(
                    route_attribute::DESTINATION,
                    IpAddr::V6(Ipv6Addr::LOCALHOST),
                )
                .address(route_attribute::GATEWAY, IpAddr::V6(Ipv6Addr::LOCALHOST));
        });
        let way = route(&message).expect("a route");
        assert_eq!(
            (way.link, way.gateway),
            (None, Some(IpAddr::V6(Ipv6Addr::LOCALHOST)))
        );
        let mut session = LinkMessage {
            index: 9,
            flags: link_flags::LOWER_UP,
            link_type: link_type::PPP,
            attributes: written(|writer| {
                writer
                    .u32(link_attribute::MTU, 1492)
                    .string(link_attribute::NAME, "ppp0");
            }),
            ..LinkMessage::default()
        };
        let read = link(&session).expect("a link");
        assert_eq!(
            (read.index, read.name.as_str(), read.carrier, read.framing),
            (9, "ppp0", true, Framing::Ppp)
        );
        session.link_type = link_type::ETHERNET;
        assert_eq!(link(&session).expect("a link").framing, Framing::Ethernet);
        session.link_type = libc::ARPHRD_LOOPBACK;
        assert_eq!(link(&session).expect("a link").framing, Framing::Other);
        // An address's scope: the world's, or the link's or the machine's
        // own.
        let mut held = AddressMessage {
            family: family::INET,
            prefix_length: 24,
            index: 9,
            scope: route_attribute::SCOPE_UNIVERSE,
            attributes: written(|writer| {
                writer.address(
                    address_attribute::LOCAL,
                    IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)),
                );
            }),
            ..AddressMessage::default()
        };
        let global = address(&held).expect("an address");
        assert_eq!(
            (global.link, global.local.to_string(), global.global),
            (9, "192.0.2.7/24".to_owned(), true)
        );
        held.scope = kernel::rt_scope_t::RT_SCOPE_HOST as u8;
        assert!(!address(&held).expect("an address").global);
        held.scope = route_attribute::SCOPE_LINK;
        assert!(!address(&held).expect("an address").global);
    }

    /// Verifies: archreview-r27 R27-4 and the review of 2026-12-24 (the
    /// program on a port read from the kernel, not from `ip`'s words).
    /// Technique: partition of the modes a program runs in. Oracle:
    /// rtnetlink's `IFLA_XDP` as `rtnl_xdp_fill` writes it: each mode's
    /// program by its own id, alone (`XDP_ATTACHED_DRV` or `_SKB`, with
    /// `IFLA_XDP_PROG_ID`) or beside an offloaded one
    /// (`XDP_ATTACHED_MULTI`). An id of another size than four bytes
    /// refuses the link where the message is read.
    #[test]
    fn the_program_a_link_runs_natively_or_generically_is_read_by_its_id() {
        let attached = kernel::IFLA_XDP_ATTACHED as u16;
        let program = kernel::IFLA_XDP_PROG_ID as u16;
        let offloaded = kernel::IFLA_XDP_HW_PROG_ID as u16;
        let message = |said: &[(u16, u32)], mode: u32| LinkMessage {
            attributes: written(|writer| {
                writer.string(link_attribute::NAME, "lan");
                writer.nest(link_attribute::XDP, |nested| {
                    for (kind, id) in said {
                        nested.u32(*kind, *id);
                    }
                    nested.u8(attached, u8::try_from(mode).expect("a mode"));
                });
            }),
            ..LinkMessage::default()
        };
        let with = |said: &[(u16, u32)], mode| link(&message(said, mode)).expect("a link").xdp;
        assert_eq!(
            with(
                &[(xdp::NATIVE_PROGRAM, 42), (program, 42)],
                kernel::XDP_ATTACHED_DRV as u32
            ),
            Some(42)
        );
        // Beside an offloaded one, in the order the kernel writes them:
        // native and generic never run at once (`dev_xdp_attach`).
        let multi = kernel::XDP_ATTACHED_MULTI as u32;
        assert_eq!(
            with(&[(xdp::NATIVE_PROGRAM, 42), (offloaded, 9)], multi),
            Some(42)
        );
        assert_eq!(
            with(&[(xdp::GENERIC_PROGRAM, 7), (offloaded, 9)], multi),
            Some(7)
        );
        assert_eq!(
            with(
                &[(xdp::GENERIC_PROGRAM, 7), (program, 7)],
                kernel::XDP_ATTACHED_SKB as u32
            ),
            Some(7)
        );
        assert_eq!(
            with(
                &[(offloaded, 9), (program, 9)],
                kernel::XDP_ATTACHED_HW as u32
            ),
            None
        );
        assert_eq!(with(&[], kernel::XDP_ATTACHED_NONE as u32), None);
        let bare = LinkMessage {
            attributes: written(|writer| {
                writer.string(link_attribute::NAME, "lan");
            }),
            ..LinkMessage::default()
        };
        assert_eq!(link(&bare).expect("a link").xdp, None);
        // An id cut short is no id: the message is refused, not read as
        // running none.
        let cut = RouteNetlinkMessage::NewLink(LinkMessage {
            attributes: written(|writer| {
                writer.string(link_attribute::NAME, "lan");
                writer.nest(link_attribute::XDP, |nested| {
                    nested.u16(xdp::NATIVE_PROGRAM, 42);
                });
            }),
            ..LinkMessage::default()
        });
        let mut payload = crate::Buffer::new();
        cut.write(&mut payload);
        assert_eq!(
            RouteNetlinkMessage::read(cut.message_type(), &payload),
            Err(Malformed)
        );
    }

    /// Verifies: archreview-r27 R27-4 (the test daemon asks the kernel as
    /// `ip` would, by this layer's requests). Technique: partition of what
    /// is asked -- a link by its name or its index, every address. Oracle:
    /// rtnetlink(7) and `ip`'s requests (`ip link show`, `ip address
    /// show`).
    #[test]
    fn a_link_and_every_address_are_asked_as_ip_asks_them() {
        let RouteNetlinkMessage::GetLink(named) = super::link_named("lan").expect("written") else {
            panic!("a link's request");
        };
        assert_eq!(named.index, 0);
        assert_eq!(
            named.attributes,
            written(|writer| {
                writer.string(link_attribute::NAME, "lan");
            })
        );
        let RouteNetlinkMessage::GetLink(indexed) = super::link_indexed(7) else {
            panic!("a link's request");
        };
        assert_eq!(indexed.index, 7);
        assert_eq!(indexed.attributes, Vec::<u8>::new());
        assert_eq!(
            super::every_address(),
            RouteNetlinkMessage::GetAddress(AddressMessage::default())
        );
    }
}
