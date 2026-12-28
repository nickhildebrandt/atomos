// SPDX-License-Identifier: Apache-2.0

//! A write of the reconciler's, as the message the kernel is asked with: one
//! attribute group a message (research section 4.9: even one `RTM_SETLINK`
//! can apply in part), every route, rule and address it adds marked with
//! atomos's protocol number, and nothing made that already exists
//! (`NLM_F_EXCL`): what another made under the same key is refused, and
//! reported, never taken over. The one write that takes something's place
//! is a route of atomos's own replaced (`NLM_F_REPLACE`), so that a changed
//! router never leaves the table without the route.

use std::net::IpAddr;

use atomos_ip_address::{Family, Prefix};
use atomos_netlink::attributes::{Overlong, Writer};
use atomos_netlink::route::{
    AddressMessage, KernelRoute, KernelRule, LinkMessage, RouteMessage, RouteNetlinkMessage,
    RuleMessage, address_attribute, bond, bridge, inet, link_attribute, link_flags,
    link_information, macvlan, route_attribute, rule_attribute, vlan,
};
use atomos_netlink::{family, flags};
use atomos_network_plan::{BondMode, MacvlanMode};

use crate::kernel::{Action, Made, PROTOCOL};

/// How often a bond checks that each of its members has a link, in
/// milliseconds: what Q-116 settled, for every mode.
const LINK_CHECKED_EVERY: u32 = 100;

/// The table a header holds where the table is larger than a byte: the
/// table then said by its attribute alone (`RT_TABLE_UNSPEC`).
fn header_table(table: u32) -> u8 {
    u8::try_from(table).unwrap_or(0)
}

/// The message and the flags of one write.
///
/// # Errors
///
/// [`Overlong`] where a value -- a link's name -- is longer than an
/// attribute can say.
pub(crate) fn of(action: &Action) -> Result<(RouteNetlinkMessage, u16), Overlong> {
    let made = flags::CREATE | flags::EXCLUSIVE;
    Ok(match action {
        Action::Create { name, made: kind } => {
            (RouteNetlinkMessage::NewLink(created(name, kind)?), made)
        }
        Action::Enslave { link, master } => {
            let mut writer = Writer::new();
            writer.u32(
                link_attribute::MASTER,
                master.as_ref().map_or(0, |master| master.index),
            );
            let message = LinkMessage {
                index: link.index,
                attributes: writer.bytes()?.into_vec(),
                ..LinkMessage::default()
            };
            (RouteNetlinkMessage::SetLink(message), 0)
        }
        Action::Promote(link) => {
            // The one value of the link's IPv4 configuration that is not
            // zero is the one sent (`IFLA_INET_CONF`, nested): the others
            // stay as they are.
            let mut configuration = Writer::new();
            configuration.nest(inet::CONFIGURATION, |values| {
                values.u32(inet::PROMOTE_SECONDARIES, 1);
            });
            let mut by_family = Writer::new();
            by_family.nested(u16::from(family::INET), &configuration);
            let mut writer = Writer::new();
            writer.nested(link_attribute::FAMILY_SPECIFIC, &by_family);
            let message = LinkMessage {
                index: link.index,
                attributes: writer.bytes()?.into_vec(),
                ..LinkMessage::default()
            };
            (RouteNetlinkMessage::SetLink(message), 0)
        }
        Action::SetUp { link, up } => {
            let message = LinkMessage {
                index: link.index,
                flags: if *up { link_flags::UP } else { 0 },
                change: link_flags::UP,
                ..LinkMessage::default()
            };
            (RouteNetlinkMessage::SetLink(message), 0)
        }
        Action::AddAddress { link, local } => (
            RouteNetlinkMessage::NewAddress(address_message(link.index, *local)?),
            made,
        ),
        Action::DeleteAddress { link, local } => (
            RouteNetlinkMessage::DeleteAddress(address_message(link.index, *local)?),
            0,
        ),
        Action::AddRoute(route, _) => (RouteNetlinkMessage::NewRoute(route_message(route)?), made),
        Action::ReplaceRoute(route, _) => (
            RouteNetlinkMessage::NewRoute(route_message(route)?),
            flags::CREATE | flags::REPLACE,
        ),
        Action::DeleteRoute(route) => {
            // Asked by its key, its type and atomos's protocol, of any scope
            // (`RT_SCOPE_NOWHERE`): the kernel takes away the route of that
            // type alone, and none another made.
            let mut message = route_message(route)?;
            message.scope = route_attribute::SCOPE_NOWHERE;
            (RouteNetlinkMessage::DeleteRoute(message), 0)
        }
        Action::AddRule(rule) => (RouteNetlinkMessage::NewRule(rule_message(rule)?), made),
        Action::DeleteRule(rule) => (RouteNetlinkMessage::DeleteRule(rule_message(rule)?), 0),
    })
}

/// A link made: its name, its kind and its kind's data, the link it is on,
/// and no `IFF_UP` -- it is made down, and brought up in phase T5.
fn created(name: &str, made: &Made) -> Result<LinkMessage, Overlong> {
    let (kind, data, parent) = match made {
        Made::Bond { mode } => {
            let mut data = Writer::new();
            data.u8(bond::MODE, bond_mode(*mode))
                .u32(bond::LINK_CHECK_INTERVAL, LINK_CHECKED_EVERY);
            // LACP's own messages every second rather than every thirty, as
            // the keyfiles have it (Q-116).
            if *mode == BondMode::Lacp {
                data.u8(bond::LACP_RATE, bond::LACP_FAST);
            }
            ("bond", Some(data), None)
        }
        Made::Vlan { parent, id } => {
            // Reordered headers: what every other VLAN device looks like to
            // the programs above it (`struct ifla_vlan_flags`: the flags,
            // then the mask of those set).
            let mut flags = vlan::REORDER_HEADER.to_ne_bytes().to_vec();
            flags.extend_from_slice(&vlan::REORDER_HEADER.to_ne_bytes());
            let mut data = Writer::new();
            data.u16(vlan::ID, *id).put(vlan::FLAGS, &flags);
            ("vlan", Some(data), Some(*parent))
        }
        Made::Bridge { vlan_filtering } => {
            let mut data = Writer::new();
            data.u8(bridge::VLAN_FILTERING, u8::from(*vlan_filtering));
            ("bridge", Some(data), None)
        }
        Made::Dummy => ("dummy", None, None),
        Made::Macvlan { parent, mode } => {
            let mut data = Writer::new();
            data.u32(macvlan::MODE, macvlan_mode(*mode));
            ("macvlan", Some(data), Some(*parent))
        }
        Made::Wireguard => ("wireguard", None, None),
    };
    let mut information = Writer::new();
    information.string(link_information::KIND, kind);
    if let Some(data) = data {
        information.nested(link_information::DATA, &data);
    }
    let mut writer = Writer::new();
    writer.string(link_attribute::NAME, name);
    writer.nested(link_attribute::INFORMATION, &information);
    if let Some(parent) = parent {
        writer.u32(link_attribute::LINK, parent);
    }
    Ok(LinkMessage {
        attributes: writer.bytes()?.into_vec(),
        ..LinkMessage::default()
    })
}

/// A bond's mode, in the kernel's words.
fn bond_mode(mode: BondMode) -> u8 {
    match mode {
        BondMode::Lacp => bond::LACP,
        BondMode::ActiveBackup => bond::ACTIVE_BACKUP,
        BondMode::BalanceRr => bond::ROUND_ROBIN,
        BondMode::BalanceXor => bond::XOR,
        BondMode::BalanceTlb => bond::TRANSMIT_BALANCE,
        BondMode::BalanceAlb => bond::ADAPTIVE_BALANCE,
    }
}

/// A macvlan link's mode, in the kernel's words.
fn macvlan_mode(mode: MacvlanMode) -> u32 {
    match mode {
        MacvlanMode::Private => macvlan::PRIVATE,
        MacvlanMode::Vepa => macvlan::VEPA,
        MacvlanMode::Bridge => macvlan::BRIDGE,
    }
}

/// An address family's number.
fn family(family: Family) -> u8 {
    match family {
        Family::Ipv4 => family::INET,
        Family::Ipv6 => family::INET6,
    }
}

/// An address on the link of `index`, marked as atomos's: an IPv4 address
/// with its network's broadcast address, as every other configuration of
/// the address gives it -- but on a network of two (`/31`) or one
/// (`/32`), which has none (RFC 3021); an IPv6 address without duplicate
/// address detection (`IFA_F_NODAD`), as the address the plan gives the
/// machine on a network it is the authority of (RFC 4862, section 5.4: a
/// node may skip it), so that it is never left tentative or failed and
/// unused while the reconciler counts it held.
fn address_message(index: u32, local: Prefix) -> Result<AddressMessage, Overlong> {
    let mut flags = 0;
    let mut writer = Writer::new();
    writer.address(address_attribute::ADDRESS, local.address());
    match local.address() {
        IpAddr::V4(_) => {
            writer.address(address_attribute::LOCAL, local.address());
            // The network's last address, its broadcast (RFC 919), where a
            // /31 or a /32 has none (RFC 3021).
            if let IpAddr::V4(broadcast) = local.last()
                && local.length() <= 30
            {
                writer.address(address_attribute::BROADCAST, IpAddr::V4(broadcast));
            }
        }
        IpAddr::V6(_) => {
            flags = address_attribute::HEADER_NO_DAD;
            writer.u32(address_attribute::FLAGS, address_attribute::NO_DAD);
        }
    }
    writer.u8(address_attribute::PROTOCOL, PROTOCOL);
    Ok(AddressMessage {
        family: family(local.family()),
        prefix_length: local.length(),
        flags,
        index,
        attributes: writer.bytes()?.into_vec(),
        ..AddressMessage::default()
    })
}

/// A route of its type, marked as atomos's: through its router, or on its
/// link alone where it has none.
fn route_message(route: &KernelRoute) -> Result<RouteMessage, Overlong> {
    let mut writer = Writer::new();
    if route.destination.length() > 0 {
        writer.address(route_attribute::DESTINATION, route.destination.address());
    }
    if let Some(gateway) = route.gateway {
        writer.address(route_attribute::GATEWAY, gateway);
    }
    if let Some(link) = route.link {
        writer.u32(route_attribute::OUTPUT_LINK, link);
    }
    writer
        .u32(route_attribute::PRIORITY, route.metric)
        .u32(route_attribute::TABLE, route.table);
    Ok(RouteMessage {
        family: family(route.destination.family()),
        destination_length: route.destination.length(),
        table: header_table(route.table),
        protocol: route.protocol,
        scope: if route.gateway.is_some() {
            route_attribute::SCOPE_UNIVERSE
        } else {
            route_attribute::SCOPE_LINK
        },
        kind: route.kind,
        attributes: writer.bytes()?.into_vec(),
        ..RouteMessage::default()
    })
}

/// A rule that asks a table, marked as atomos's.
fn rule_message(rule: &KernelRule) -> Result<RuleMessage, Overlong> {
    let mut writer = Writer::new();
    writer
        .u32(rule_attribute::PRIORITY, rule.priority)
        .u32(rule_attribute::TABLE, rule.table);
    if let Some(mark) = rule.mark {
        writer
            .u32(rule_attribute::FIREWALL_MARK, mark)
            .u32(rule_attribute::FIREWALL_MASK, u32::MAX);
    }
    if let Some(length) = rule.suppress_prefix_length {
        writer.u32(rule_attribute::SUPPRESS_PREFIX_LENGTH, u32::from(length));
    }
    writer.u8(rule_attribute::PROTOCOL, rule.protocol);
    Ok(RuleMessage {
        family: family(rule.family),
        table: header_table(rule.table),
        action: rule_attribute::TO_TABLE,
        attributes: writer.bytes()?.into_vec(),
        ..RuleMessage::default()
    })
}

#[cfg(test)]
mod tests {
    use std::iter;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use atomos_ip_address::{Family, Prefix};
    use atomos_netlink::attributes::{self, Writer};
    use atomos_netlink::route::{
        AddressMessage, KernelAddress, KernelKind, KernelRoute, KernelRule, LinkMessage, Observed,
        ObservedRule, RouteNetlinkMessage, address_attribute, inet, link_attribute, link_flags,
        route_attribute,
    };
    use atomos_netlink::{Payload, Readable, family, flags};
    use atomos_network_plan::{BondMode, MacvlanMode};

    use super::of;
    use crate::kernel::{Action, Made, PROTOCOL, Subject, UNICAST};

    /// `message`, which reads back from its bytes as it is: what the kernel
    /// is sent is what was built.
    fn wire(message: RouteNetlinkMessage) -> RouteNetlinkMessage {
        let mut bytes = atomos_netlink::Buffer::new();
        message.write(&mut bytes);
        let parsed = RouteNetlinkMessage::read(message.message_type(), &bytes).expect("a message");
        assert_eq!(parsed, message);
        message
    }

    /// What a message says, as a dump's message of the same object would:
    /// a deletion read as the object it deletes.
    fn read(message: RouteNetlinkMessage) -> Observed {
        let as_dumped = match message {
            RouteNetlinkMessage::DeleteAddress(message) => RouteNetlinkMessage::NewAddress(message),
            RouteNetlinkMessage::DeleteRoute(message) => RouteNetlinkMessage::NewRoute(message),
            RouteNetlinkMessage::DeleteRule(message) => RouteNetlinkMessage::NewRule(message),
            other => other,
        };
        atomos_netlink::route::observed(iter::once(&as_dumped))
    }

    /// The write of `action`, which every action has.
    fn written(action: &Action) -> (RouteNetlinkMessage, u16) {
        of(action).expect("written")
    }

    fn subject(index: u32, name: &str) -> Subject {
        Subject {
            index,
            name: name.to_owned(),
        }
    }

    fn prefix(text: &str) -> Prefix {
        text.parse().expect("a prefix")
    }

    #[test]
    fn every_made_link_reads_back_as_its_kind() {
        let mut cases = vec![
            (
                Made::Vlan { parent: 3, id: 20 },
                KernelKind::Vlan { id: 20 },
                Some(3),
            ),
            (
                Made::Bridge {
                    vlan_filtering: true,
                },
                KernelKind::Bridge {
                    vlan_filtering: Some(true),
                },
                None,
            ),
            (Made::Dummy, KernelKind::Dummy, None),
            (Made::Wireguard, KernelKind::Wireguard, None),
        ];
        for mode in [
            BondMode::Lacp,
            BondMode::ActiveBackup,
            BondMode::BalanceRr,
            BondMode::BalanceXor,
            BondMode::BalanceTlb,
            BondMode::BalanceAlb,
        ] {
            cases.push((
                Made::Bond { mode },
                KernelKind::Bond { mode: Some(mode) },
                None,
            ));
        }
        for mode in [MacvlanMode::Private, MacvlanMode::Vepa, MacvlanMode::Bridge] {
            cases.push((
                Made::Macvlan { parent: 4, mode },
                KernelKind::Macvlan { mode: Some(mode) },
                Some(4),
            ));
        }
        for (made, kind, parent) in cases {
            let (message, flags) = written(&Action::Create {
                name: "made0".to_owned(),
                made: made.clone(),
            });
            assert_eq!(flags, flags::CREATE | flags::EXCLUSIVE, "{made}");
            assert!(matches!(message, RouteNetlinkMessage::NewLink(_)), "{made}");
            let observed = read(wire(message));
            let link = &observed.links[0];
            assert_eq!(link.name, "made0");
            assert_eq!(link.kind, kind, "{made}");
            assert_eq!(link.parent, parent, "{made}");
            assert!(!link.up, "{made} is made down");
        }
    }

    #[test]
    fn promotion_sends_its_one_value_and_no_other() {
        // `IFLA_AF_SPEC`, then `AF_INET`, then `IFLA_INET_CONF` (nested),
        // then the one value: `IPV4_DEVCONF_PROMOTE_SECONDARIES` (20) = 1.
        let (message, flags) = written(&Action::Promote(subject(5, "lan_a")));
        assert_eq!(flags, 0);
        // Every nest flagged as holding attributes (`NLA_F_NESTED`), as the
        // kernel's netlink specifications write a nest.
        let mut values = Writer::new();
        values.u32(inet::PROMOTE_SECONDARIES, 1);
        let mut configuration = Writer::new();
        configuration.put(
            inet::CONFIGURATION | attributes::NESTED,
            &values.bytes().expect("written"),
        );
        let mut by_family = Writer::new();
        by_family.put(
            u16::from(family::INET) | attributes::NESTED,
            &configuration.bytes().expect("written"),
        );
        let mut specific = Writer::new();
        specific.put(
            link_attribute::FAMILY_SPECIFIC | attributes::NESTED,
            &by_family.bytes().expect("written"),
        );
        let expected = LinkMessage {
            index: 5,
            attributes: specific.bytes().expect("written").into_vec(),
            ..LinkMessage::default()
        };
        assert_eq!(message, RouteNetlinkMessage::SetLink(expected));
        let bytes = atomos_netlink::Requests::default()
            .framed(&message, 0)
            .bytes()
            .to_vec();
        // The netlink header (16), the link's header (16), then the four
        // nested headers and the value: 4 + 4 + 4 + 4 + 4 bytes.
        let attributes = &bytes[32..];
        assert_eq!(attributes.len(), 20, "{attributes:?}");
        assert_eq!(&attributes[16..], 1_u32.to_ne_bytes());
        assert_eq!(&attributes[12..14], 8_u16.to_ne_bytes());
        assert_eq!(&attributes[14..16], 20_u16.to_ne_bytes());
    }

    #[test]
    fn membership_and_up_are_one_set_link_each() {
        let master = |index| {
            let mut writer = Writer::new();
            writer.u32(link_attribute::MASTER, index);
            writer.bytes().expect("written").into_vec()
        };
        let cases = [
            (
                Action::Enslave {
                    link: subject(5, "lan_a"),
                    master: Some(subject(7, "lan")),
                },
                master(7),
                0,
                0,
            ),
            (
                Action::Enslave {
                    link: subject(5, "lan_a"),
                    master: None,
                },
                master(0),
                0,
                0,
            ),
            (
                Action::SetUp {
                    link: subject(5, "lan_a"),
                    up: true,
                },
                Vec::new(),
                link_flags::UP,
                link_flags::UP,
            ),
            (
                Action::SetUp {
                    link: subject(5, "lan_a"),
                    up: false,
                },
                Vec::new(),
                0,
                link_flags::UP,
            ),
        ];
        for (action, attributes, flags, mask) in cases {
            let (message, request) = written(&action);
            assert_eq!(request, 0, "{action}");
            let expected = LinkMessage {
                index: 5,
                flags,
                change: mask,
                attributes,
                ..LinkMessage::default()
            };
            assert_eq!(
                wire(message),
                RouteNetlinkMessage::SetLink(expected),
                "{action}"
            );
        }
    }

    #[test]
    fn addresses_read_back_marked_as_atomos_s() {
        for (text, broadcast) in [
            ("192.0.2.1/24", Some(Ipv4Addr::new(192, 0, 2, 255))),
            ("198.51.100.0/31", None),
            ("203.0.113.7/32", None),
            ("2001:db8::1/64", None),
        ] {
            let local = prefix(text);
            let (message, flags) = written(&Action::AddAddress {
                link: subject(9, "lan"),
                local,
            });
            assert_eq!(flags, flags::CREATE | flags::EXCLUSIVE);
            let mut expected = AddressMessage {
                family: if local.family() == Family::Ipv4 {
                    family::INET
                } else {
                    family::INET6
                },
                prefix_length: local.length(),
                index: 9,
                ..AddressMessage::default()
            };
            let mut attributes = Writer::new();
            attributes.address(address_attribute::ADDRESS, local.address());
            if local.family() == Family::Ipv4 {
                attributes.address(address_attribute::LOCAL, local.address());
            } else {
                // The plan's IPv6 address, the network's authority's: no
                // duplicate address detection, so never left tentative.
                expected.flags = u8::try_from(address_attribute::NO_DAD).expect("eight bits");
                attributes.u32(address_attribute::FLAGS, address_attribute::NO_DAD);
            }
            if let Some(broadcast) = broadcast {
                attributes.address(address_attribute::BROADCAST, IpAddr::V4(broadcast));
            }
            attributes.u8(address_attribute::PROTOCOL, PROTOCOL);
            expected.attributes = attributes.bytes().expect("written").into_vec();
            assert_eq!(message, RouteNetlinkMessage::NewAddress(expected), "{text}");
            let added = KernelAddress {
                link: 9,
                local,
                protocol: PROTOCOL,
                failed: false,
            };
            assert_eq!(read(wire(message)).addresses, [added]);
            let (message, flags) = written(&Action::DeleteAddress {
                link: subject(9, "lan"),
                local,
            });
            assert_eq!(flags, 0);
            assert!(matches!(message, RouteNetlinkMessage::DeleteAddress(_)));
            assert_eq!(read(wire(message)).addresses, [added]);
        }
    }

    #[test]
    fn routes_read_back_in_every_table() {
        let routes = [
            (
                KernelRoute {
                    table: 1001,
                    destination: Prefix::every(Family::Ipv4),
                    gateway: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 254))),
                    link: Some(4),
                    metric: 100,
                    protocol: PROTOCOL,
                    kind: UNICAST,
                },
                route_attribute::SCOPE_UNIVERSE,
            ),
            (
                KernelRoute {
                    table: 254,
                    destination: prefix("2001:db8:7::/48"),
                    gateway: None,
                    link: Some(6),
                    metric: 1024,
                    protocol: PROTOCOL,
                    kind: UNICAST,
                },
                route_attribute::SCOPE_LINK,
            ),
            (
                KernelRoute {
                    table: 100,
                    destination: prefix("::/0"),
                    gateway: Some(IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1))),
                    link: Some(6),
                    metric: 0,
                    protocol: PROTOCOL,
                    kind: UNICAST,
                },
                route_attribute::SCOPE_UNIVERSE,
            ),
            // A route of the kernel's that leaves by no one link, as one of
            // several ways does: taken away by its key alone.
            (
                KernelRoute {
                    table: 254,
                    destination: prefix("192.0.2.0/24"),
                    gateway: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))),
                    link: None,
                    metric: 5,
                    protocol: PROTOCOL,
                    kind: UNICAST,
                },
                route_attribute::SCOPE_UNIVERSE,
            ),
        ];
        for (route, scope) in routes {
            let (message, flags) = written(&Action::AddRoute(route, subject(4, "wan")));
            assert_eq!(flags, flags::CREATE | flags::EXCLUSIVE);
            // A table larger than a byte is said by its attribute alone.
            let table = if route.table > 255 { 0 } else { route.table };
            assert!(matches!(
                &message,
                RouteNetlinkMessage::NewRoute(message)
                    if message.scope == scope && u32::from(message.table) == table
            ));
            assert_eq!(read(wire(message)).routes, [route]);
            let (message, flags) = written(&Action::ReplaceRoute(route, subject(4, "wan")));
            assert_eq!(
                flags,
                flags::CREATE | flags::REPLACE,
                "in one write, never EXCL"
            );
            assert_eq!(read(wire(message)).routes, [route]);
            let (message, flags) = written(&Action::DeleteRoute(route));
            assert_eq!(flags, 0);
            assert!(matches!(
                &message,
                RouteNetlinkMessage::DeleteRoute(message)
                    if attributes::read(&message.attributes).expect("read").iter().any(
                        |attribute| attribute.kind == route_attribute::TABLE
                            && attribute.u32() == Ok(route.table)
                    )
                        && message.scope == route_attribute::SCOPE_NOWHERE
            ));
            assert_eq!(read(wire(message)).routes, [route]);
        }
    }

    #[test]
    fn a_route_of_another_type_is_taken_away_by_its_type() {
        // A blackhole of atomos's protocol: the kernel takes away a route
        // only when asked with its type, of any scope.
        let route = KernelRoute {
            table: 254,
            destination: prefix("203.0.113.0/24"),
            gateway: None,
            link: None,
            metric: 0,
            protocol: PROTOCOL,
            kind: route_attribute::BLACKHOLE,
        };
        let (message, _) = written(&Action::DeleteRoute(route));
        assert!(matches!(
            &message,
            RouteNetlinkMessage::DeleteRoute(message)
                if message.kind == route_attribute::BLACKHOLE
                    && message.scope == route_attribute::SCOPE_NOWHERE
        ));
        assert_eq!(read(wire(message)).routes, [route]);
    }

    #[test]
    fn rules_read_back_of_both_families() {
        for rule in [
            KernelRule {
                family: Family::Ipv4,
                priority: 1001,
                table: 1001,
                mark: None,
                suppress_prefix_length: Some(0),
                protocol: PROTOCOL,
            },
            KernelRule {
                family: Family::Ipv6,
                priority: 2001,
                table: 100,
                mark: Some(0x10),
                suppress_prefix_length: None,
                protocol: PROTOCOL,
            },
        ] {
            let (message, flags) = written(&Action::AddRule(rule));
            assert_eq!(flags, flags::CREATE | flags::EXCLUSIVE);
            assert!(matches!(message, RouteNetlinkMessage::NewRule(_)));
            assert_eq!(read(wire(message)).rules, [ObservedRule::Marked(rule)]);
            let (message, flags) = written(&Action::DeleteRule(rule));
            assert_eq!(flags, 0);
            assert!(matches!(message, RouteNetlinkMessage::DeleteRule(_)));
            assert_eq!(read(wire(message)).rules, [ObservedRule::Marked(rule)]);
        }
    }
}
