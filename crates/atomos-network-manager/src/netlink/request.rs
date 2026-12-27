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
use atomos_netlink::route::{KernelRoute, KernelRule};
use atomos_network_plan::{BondMode, MacvlanMode};
use netlink_packet_core::{NLM_F_CREATE, NLM_F_EXCL, NLM_F_REPLACE};
use netlink_packet_route::address::{
    AddressAttribute, AddressFlags, AddressHeaderFlags, AddressMessage, AddressProtocol,
};
use netlink_packet_route::link::{
    AfSpecInet, AfSpecUnspec, BondLacpRate, InetDevConf, InfoBond, InfoBridge, InfoData, InfoKind,
    InfoMacVlan, InfoVlan, LinkAttribute, LinkFlags, LinkInfo, LinkMessage, MacVlanMode, VlanFlags,
};
use netlink_packet_route::route::{
    RouteAddress, RouteAttribute, RouteMessage, RouteMetric, RouteProtocol, RouteScope, RouteType,
};
use netlink_packet_route::rule::{RuleAction, RuleAttribute, RuleMessage};
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};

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
pub(crate) fn of(action: &Action) -> (RouteNetlinkMessage, u16) {
    let made = NLM_F_CREATE | NLM_F_EXCL;
    match action {
        Action::Create { name, made: kind } => {
            (RouteNetlinkMessage::NewLink(created(name, kind)), made)
        }
        Action::Enslave { link, master } => {
            let mut message = LinkMessage::default();
            message.header.index = link.index;
            message.attributes.push(LinkAttribute::Controller(
                master.as_ref().map_or(0, |master| master.index),
            ));
            (RouteNetlinkMessage::SetLink(message), 0)
        }
        Action::Promote(link) => {
            // The one value of the link's IPv4 configuration that is not
            // zero is the one sent (`IFLA_INET_CONF`, nested): the others
            // stay as they are.
            let mut conf = InetDevConf::default();
            conf.promote_secondaries = 1;
            let mut message = LinkMessage::default();
            message.header.index = link.index;
            message
                .attributes
                .push(LinkAttribute::AfSpecUnspec(vec![AfSpecUnspec::Inet(vec![
                    AfSpecInet::DevConfRequest(conf),
                ])]));
            (RouteNetlinkMessage::SetLink(message), 0)
        }
        Action::SetUp { link, up } => {
            let mut message = LinkMessage::default();
            message.header.index = link.index;
            message.header.change_mask = LinkFlags::Up;
            if *up {
                message.header.flags = LinkFlags::Up;
            }
            (RouteNetlinkMessage::SetLink(message), 0)
        }
        Action::AddAddress { link, local } => (
            RouteNetlinkMessage::NewAddress(address_message(link.index, *local)),
            made,
        ),
        Action::DeleteAddress { link, local } => (
            RouteNetlinkMessage::DelAddress(address_message(link.index, *local)),
            0,
        ),
        Action::AddRoute(route, _) => (RouteNetlinkMessage::NewRoute(route_message(route)), made),
        Action::ReplaceRoute(route, _) => (
            RouteNetlinkMessage::NewRoute(route_message(route)),
            NLM_F_CREATE | NLM_F_REPLACE,
        ),
        Action::DeleteRoute(route) => {
            // Asked by its key, its type and atomos's protocol, of any scope
            // (`RT_SCOPE_NOWHERE`): the kernel takes away the route of that
            // type alone, and none another made.
            let mut message = route_message(route);
            message.header.scope = RouteScope::NoWhere;
            (RouteNetlinkMessage::DelRoute(message), 0)
        }
        Action::AddRule(rule) => (RouteNetlinkMessage::NewRule(rule_message(rule)), made),
        Action::DeleteRule(rule) => (RouteNetlinkMessage::DelRule(rule_message(rule)), 0),
    }
}

/// A link made: its name, its kind and its kind's data, the link it is on,
/// and no `IFF_UP` -- it is made down, and brought up in phase T5.
fn created(name: &str, made: &Made) -> LinkMessage {
    let mut message = LinkMessage::default();
    message
        .attributes
        .push(LinkAttribute::IfName(name.to_owned()));
    let (kind, data, parent) = match made {
        Made::Bond { mode } => {
            let mut bond = vec![
                InfoBond::Mode(bond_mode(*mode)),
                InfoBond::MiiMon(LINK_CHECKED_EVERY),
            ];
            // LACP's own messages every second rather than every thirty, as
            // the keyfiles have it (Q-116).
            if *mode == BondMode::Lacp {
                bond.push(InfoBond::AdLacpRate(BondLacpRate::Fast));
            }
            (InfoKind::Bond, Some(InfoData::Bond(bond)), None)
        }
        Made::Vlan { parent, id } => (
            InfoKind::Vlan,
            Some(InfoData::Vlan(vec![
                InfoVlan::Id(*id),
                // Reordered headers: what every other VLAN device looks like
                // to the programs above it.
                InfoVlan::Flags((VlanFlags::ReorderHdr, VlanFlags::ReorderHdr)),
            ])),
            Some(*parent),
        ),
        Made::Bridge { vlan_filtering } => (
            InfoKind::Bridge,
            Some(InfoData::Bridge(vec![InfoBridge::VlanFiltering(
                *vlan_filtering,
            )])),
            None,
        ),
        Made::Dummy => (InfoKind::Dummy, None, None),
        Made::Macvlan { parent, mode } => (
            InfoKind::MacVlan,
            Some(InfoData::MacVlan(vec![InfoMacVlan::Mode(macvlan_mode(
                *mode,
            ))])),
            Some(*parent),
        ),
        Made::Wireguard => (InfoKind::Wireguard, None, None),
    };
    let mut info = vec![LinkInfo::Kind(kind)];
    info.extend(data.map(LinkInfo::Data));
    message.attributes.push(LinkAttribute::LinkInfo(info));
    if let Some(parent) = parent {
        message.attributes.push(LinkAttribute::Link(parent));
    }
    message
}

/// A bond's mode, in the kernel's words.
fn bond_mode(mode: BondMode) -> netlink_packet_route::link::BondMode {
    use netlink_packet_route::link::BondMode as Kernel;
    match mode {
        BondMode::Lacp => Kernel::Ieee8023Ad,
        BondMode::ActiveBackup => Kernel::ActiveBackup,
        BondMode::BalanceRr => Kernel::BalanceRr,
        BondMode::BalanceXor => Kernel::BalanceXor,
        BondMode::BalanceTlb => Kernel::BalanceTlb,
        BondMode::BalanceAlb => Kernel::BalanceAlb,
    }
}

/// A macvlan link's mode, in the kernel's words.
fn macvlan_mode(mode: MacvlanMode) -> MacVlanMode {
    match mode {
        MacvlanMode::Private => MacVlanMode::Private,
        MacvlanMode::Vepa => MacVlanMode::Vepa,
        MacvlanMode::Bridge => MacVlanMode::Bridge,
    }
}

/// An address family's number.
fn family(family: Family) -> AddressFamily {
    match family {
        Family::Ipv4 => AddressFamily::Inet,
        Family::Ipv6 => AddressFamily::Inet6,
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
fn address_message(index: u32, local: Prefix) -> AddressMessage {
    let mut message = AddressMessage::default();
    message.header.family = family(local.family());
    message.header.prefix_len = local.length();
    message.header.index = index;
    message
        .attributes
        .push(AddressAttribute::Address(local.address()));
    match local.address() {
        IpAddr::V4(_) => {
            message
                .attributes
                .push(AddressAttribute::Local(local.address()));
            // The network's last address, its broadcast (RFC 919), where a
            // /31 or a /32 has none (RFC 3021).
            if let IpAddr::V4(broadcast) = local.last()
                && local.length() <= 30
            {
                message
                    .attributes
                    .push(AddressAttribute::Broadcast(broadcast));
            }
        }
        IpAddr::V6(_) => {
            message.header.flags = AddressHeaderFlags::Nodad;
            message
                .attributes
                .push(AddressAttribute::Flags(AddressFlags::Nodad));
        }
    }
    message
        .attributes
        .push(AddressAttribute::Protocol(AddressProtocol::from(PROTOCOL)));
    message
}

/// An address as a route attribute holds it.
fn route_address(address: IpAddr) -> RouteAddress {
    match address {
        IpAddr::V4(address) => RouteAddress::Inet(address),
        IpAddr::V6(address) => RouteAddress::Inet6(address),
    }
}

/// A route of its type, marked as atomos's: through its router, or on its
/// link alone where it has none.
fn route_message(route: &KernelRoute) -> RouteMessage {
    let mut message = RouteMessage::default();
    message.header.address_family = family(route.destination.family());
    message.header.destination_prefix_length = route.destination.length();
    message.header.table = header_table(route.table);
    message.header.protocol = RouteProtocol::from(route.protocol);
    message.header.scope = if route.gateway.is_some() {
        RouteScope::Universe
    } else {
        RouteScope::Link
    };
    message.header.kind = RouteType::from(route.kind);
    if route.destination.length() > 0 {
        message
            .attributes
            .push(RouteAttribute::Destination(route_address(
                route.destination.address(),
            )));
    }
    if let Some(gateway) = route.gateway {
        message
            .attributes
            .push(RouteAttribute::Gateway(route_address(gateway)));
    }
    if let Some(link) = route.link {
        message.attributes.push(RouteAttribute::Oif(link));
    }
    message
        .attributes
        .push(RouteAttribute::Priority(route.metric));
    message.attributes.push(RouteAttribute::Table(route.table));
    // The congestion control by its name, which the kernel looks up -- and
    // loads, where it is a module, for a writer that holds `CAP_NET_ADMIN`
    // in the machine's first user namespace -- and refuses, with the route
    // whole, where it has none of the name. Its bytes as they are: every
    // name is one the kernel said or a constant, so none is lost.
    if let Some(congestion) = route.congestion {
        message
            .attributes
            .push(RouteAttribute::Metrics(vec![RouteMetric::CcAlgo(
                String::from_utf8_lossy(congestion.bytes()).into_owned(),
            )]));
    }
    message
}

/// A rule that asks a table, marked as atomos's.
fn rule_message(rule: &KernelRule) -> RuleMessage {
    let mut message = RuleMessage::default();
    message.header.family = family(rule.family);
    message.header.table = header_table(rule.table);
    message.header.action = RuleAction::ToTable;
    message
        .attributes
        .push(RuleAttribute::Priority(rule.priority));
    message.attributes.push(RuleAttribute::Table(rule.table));
    if let Some(mark) = rule.mark {
        message.attributes.push(RuleAttribute::FwMark(mark));
        message.attributes.push(RuleAttribute::FwMask(u32::MAX));
    }
    if let Some(length) = rule.suppress_prefix_length {
        message
            .attributes
            .push(RuleAttribute::SuppressPrefixLen(u32::from(length)));
    }
    message
        .attributes
        .push(RuleAttribute::Protocol(RouteProtocol::from(rule.protocol)));
    message
}

#[cfg(test)]
mod tests {
    use std::iter;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use atomos_ip_address::{Family, Prefix};
    use atomos_netlink::route::{
        Congestion, KernelAddress, KernelKind, KernelRoute, KernelRule, Observed, ObservedRule,
    };
    use atomos_network_plan::{BondMode, MacvlanMode};
    use netlink_packet_core::{
        NLM_F_CREATE, NLM_F_EXCL, NLM_F_REPLACE, NetlinkHeader, NetlinkMessage, NetlinkPayload,
    };
    use netlink_packet_route::address::{
        AddressAttribute, AddressFlags, AddressHeaderFlags, AddressMessage,
    };
    use netlink_packet_route::link::{
        AfSpecInet, AfSpecUnspec, InetDevConf, LinkAttribute, LinkFlags, LinkMessage,
    };
    use netlink_packet_route::route::{RouteAttribute, RouteScope, RouteType};
    use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};

    use super::of;
    use crate::kernel::{Action, Made, PROTOCOL, Subject, UNICAST};

    /// `message`, which reads back from its bytes as it is: what the kernel
    /// is sent is what was built.
    fn wire(message: RouteNetlinkMessage) -> RouteNetlinkMessage {
        let mut packet = NetlinkMessage::new(
            NetlinkHeader::default(),
            NetlinkPayload::InnerMessage(message.clone()),
        );
        packet.finalize();
        let mut bytes = vec![0; packet.buffer_len()];
        packet.serialize(&mut bytes);
        let parsed = NetlinkMessage::<RouteNetlinkMessage>::deserialize(&bytes).expect("a message");
        assert_eq!(parsed, packet);
        message
    }

    /// What a message says, as a dump's message of the same object would:
    /// a deletion read as the object it deletes.
    fn read(message: RouteNetlinkMessage) -> Observed {
        let as_dumped = match message {
            RouteNetlinkMessage::DelAddress(message) => RouteNetlinkMessage::NewAddress(message),
            RouteNetlinkMessage::DelRoute(message) => RouteNetlinkMessage::NewRoute(message),
            RouteNetlinkMessage::DelRule(message) => RouteNetlinkMessage::NewRule(message),
            other => other,
        };
        atomos_netlink::route::observed(iter::once(&as_dumped))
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
            let (message, flags) = of(&Action::Create {
                name: "made0".to_owned(),
                made: made.clone(),
            });
            assert_eq!(flags, NLM_F_CREATE | NLM_F_EXCL, "{made}");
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
        let (message, flags) = of(&Action::Promote(subject(5, "lan_a")));
        assert_eq!(flags, 0);
        let mut conf = InetDevConf::default();
        conf.promote_secondaries = 1;
        let mut expected = LinkMessage::default();
        expected.header.index = 5;
        expected
            .attributes
            .push(LinkAttribute::AfSpecUnspec(vec![AfSpecUnspec::Inet(vec![
                AfSpecInet::DevConfRequest(conf),
            ])]));
        assert_eq!(message, RouteNetlinkMessage::SetLink(expected));
        let mut packet = NetlinkMessage::new(
            NetlinkHeader::default(),
            NetlinkPayload::InnerMessage(message),
        );
        packet.finalize();
        let mut bytes = vec![0; packet.buffer_len()];
        packet.serialize(&mut bytes);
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
        let cases = [
            (
                Action::Enslave {
                    link: subject(5, "lan_a"),
                    master: Some(subject(7, "lan")),
                },
                Some(LinkAttribute::Controller(7)),
                LinkFlags::empty(),
                LinkFlags::empty(),
            ),
            (
                Action::Enslave {
                    link: subject(5, "lan_a"),
                    master: None,
                },
                Some(LinkAttribute::Controller(0)),
                LinkFlags::empty(),
                LinkFlags::empty(),
            ),
            (
                Action::SetUp {
                    link: subject(5, "lan_a"),
                    up: true,
                },
                None,
                LinkFlags::Up,
                LinkFlags::Up,
            ),
            (
                Action::SetUp {
                    link: subject(5, "lan_a"),
                    up: false,
                },
                None,
                LinkFlags::empty(),
                LinkFlags::Up,
            ),
        ];
        for (action, attribute, flags, mask) in cases {
            let (message, request) = of(&action);
            assert_eq!(request, 0, "{action}");
            let mut expected = LinkMessage::default();
            expected.header.index = 5;
            expected.header.flags = flags;
            expected.header.change_mask = mask;
            expected.attributes.extend(attribute);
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
            let (message, flags) = of(&Action::AddAddress {
                link: subject(9, "lan"),
                local,
            });
            assert_eq!(flags, NLM_F_CREATE | NLM_F_EXCL);
            let mut expected = AddressMessage::default();
            expected.header.family = if local.family() == Family::Ipv4 {
                AddressFamily::Inet
            } else {
                AddressFamily::Inet6
            };
            expected.header.prefix_len = local.length();
            expected.header.index = 9;
            expected.attributes = vec![AddressAttribute::Address(local.address())];
            if local.family() == Family::Ipv4 {
                expected
                    .attributes
                    .push(AddressAttribute::Local(local.address()));
            } else {
                // The plan's IPv6 address, the network's authority's: no
                // duplicate address detection, so never left tentative.
                expected.header.flags = AddressHeaderFlags::Nodad;
                expected
                    .attributes
                    .push(AddressAttribute::Flags(AddressFlags::Nodad));
            }
            expected
                .attributes
                .extend(broadcast.map(AddressAttribute::Broadcast));
            expected
                .attributes
                .push(AddressAttribute::Protocol(PROTOCOL.into()));
            assert_eq!(message, RouteNetlinkMessage::NewAddress(expected), "{text}");
            let added = KernelAddress {
                link: 9,
                local,
                protocol: PROTOCOL,
                failed: false,
            };
            assert_eq!(read(wire(message)).addresses, [added]);
            let (message, flags) = of(&Action::DeleteAddress {
                link: subject(9, "lan"),
                local,
            });
            assert_eq!(flags, 0);
            assert!(matches!(message, RouteNetlinkMessage::DelAddress(_)));
            assert_eq!(read(wire(message)).addresses, [added]);
        }
    }

    #[test]
    fn routes_read_back_in_every_table() {
        let routes = [
            (
                // A way out's default, naming its congestion control.
                KernelRoute {
                    table: 1001,
                    destination: Prefix::every(Family::Ipv4),
                    gateway: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 254))),
                    link: Some(4),
                    metric: 100,
                    protocol: PROTOCOL,
                    kind: UNICAST,
                    congestion: Some(Congestion::BBR),
                },
                RouteScope::Universe,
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
                    congestion: None,
                },
                RouteScope::Link,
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
                    congestion: Congestion::named("cubic"),
                },
                RouteScope::Universe,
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
                    congestion: None,
                },
                RouteScope::Universe,
            ),
        ];
        for (route, scope) in routes {
            let (message, flags) = of(&Action::AddRoute(route, subject(4, "wan")));
            assert_eq!(flags, NLM_F_CREATE | NLM_F_EXCL);
            // A table larger than a byte is said by its attribute alone.
            let table = if route.table > 255 { 0 } else { route.table };
            assert!(matches!(
                &message,
                RouteNetlinkMessage::NewRoute(message)
                    if message.header.scope == scope && u32::from(message.header.table) == table
            ));
            assert_eq!(read(wire(message)).routes, [route]);
            let (message, flags) = of(&Action::ReplaceRoute(route, subject(4, "wan")));
            assert_eq!(
                flags,
                NLM_F_CREATE | NLM_F_REPLACE,
                "in one write, never EXCL"
            );
            assert_eq!(read(wire(message)).routes, [route]);
            let (message, flags) = of(&Action::DeleteRoute(route));
            assert_eq!(flags, 0);
            assert!(matches!(
                &message,
                RouteNetlinkMessage::DelRoute(message)
                    if message.attributes.contains(&RouteAttribute::Table(route.table))
                        && message.header.scope == RouteScope::NoWhere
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
            kind: u8::from(RouteType::BlackHole),
            congestion: None,
        };
        let (message, _) = of(&Action::DeleteRoute(route));
        assert!(matches!(
            &message,
            RouteNetlinkMessage::DelRoute(message)
                if message.header.kind == RouteType::BlackHole
                    && message.header.scope == RouteScope::NoWhere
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
            let (message, flags) = of(&Action::AddRule(rule));
            assert_eq!(flags, NLM_F_CREATE | NLM_F_EXCL);
            assert!(matches!(message, RouteNetlinkMessage::NewRule(_)));
            assert_eq!(read(wire(message)).rules, [ObservedRule::Marked(rule)]);
            let (message, flags) = of(&Action::DeleteRule(rule));
            assert_eq!(flags, 0);
            assert!(matches!(message, RouteNetlinkMessage::DelRule(_)));
            assert_eq!(read(wire(message)).rules, [ObservedRule::Marked(rule)]);
        }
    }
}
