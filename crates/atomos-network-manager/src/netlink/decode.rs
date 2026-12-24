// SPDX-License-Identifier: Apache-2.0

//! The kernel's messages, read into what the reconciler compares: a link,
//! an address, a route and a rule as [`crate::kernel`] holds them. What the
//! reconciler compares nothing of -- the kernel's local and broadcast
//! routes, an object of a family it does not write -- is passed over.

use std::net::IpAddr;

use atomos_network_plan::{BondMode, Family, MacvlanMode, Prefix};
use netlink_packet_route::address::{
    AddressAttribute, AddressFlags, AddressHeaderFlags, AddressMessage,
};
use netlink_packet_route::link::{
    AfSpecInet, AfSpecUnspec, InfoBond, InfoBridge, InfoData, InfoKind, InfoMacVlan, InfoVlan,
    LinkAttribute, LinkFlags, LinkInfo, LinkMessage, MacVlanMode,
};
use netlink_packet_route::route::{RouteAddress, RouteAttribute, RouteMessage};
use netlink_packet_route::rule::{RuleAction, RuleAttribute, RuleFlags, RuleMessage};
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};

use crate::kernel::{KernelAddress, KernelKind, KernelLink, KernelRoute, KernelRule, Observed};

/// What the messages of the four dumps -- links, addresses, routes and
/// rules -- say, together: what the kernel has.
pub fn observed<'a>(messages: impl Iterator<Item = &'a RouteNetlinkMessage>) -> Observed {
    let mut observed = Observed::default();
    for message in messages {
        match message {
            RouteNetlinkMessage::NewLink(message) => observed.links.extend(link(message)),
            RouteNetlinkMessage::NewAddress(message) => {
                observed.addresses.extend(address(message));
            }
            RouteNetlinkMessage::NewRoute(message) => observed.routes.extend(route(message)),
            RouteNetlinkMessage::NewRule(message) => observed.rules.extend(rule(message)),
            _ => {}
        }
    }
    observed
}

/// The family of an address family's number, where it is one the
/// reconciler writes.
fn family(family: AddressFamily) -> Option<Family> {
    match family {
        AddressFamily::Inet => Some(Family::Ipv4),
        AddressFamily::Inet6 => Some(Family::Ipv6),
        _ => None,
    }
}

/// A link: every link the kernel has, named.
pub(crate) fn link(message: &LinkMessage) -> Option<KernelLink> {
    let mut name = None;
    let mut master = None;
    let mut parent = None;
    let mut kind = KernelKind::Device;
    let mut promote_secondaries = None;
    let mut carrier = None;
    for attribute in &message.attributes {
        match attribute {
            LinkAttribute::IfName(found) => name = Some(found.clone()),
            LinkAttribute::Controller(index) => master = Some(*index),
            LinkAttribute::Link(index) => parent = Some(*index),
            LinkAttribute::LinkInfo(infos) => kind = kind_of(infos),
            LinkAttribute::Carrier(found) => carrier = Some(*found != 0),
            LinkAttribute::AfSpecUnspec(families) => {
                promote_secondaries = promotes(families).or(promote_secondaries);
            }
            _ => {}
        }
    }
    if message.header.flags.contains(LinkFlags::Loopback) {
        kind = KernelKind::Loopback;
    }
    Some(KernelLink {
        index: message.header.index,
        name: name?,
        kind,
        master: master.filter(|index| *index != 0),
        parent: parent.filter(|index| *index != 0 && *index != message.header.index),
        up: message.header.flags.contains(LinkFlags::Up),
        carrier,
        promote_secondaries,
    })
}

/// Whether a link's IPv4 configuration (`IFLA_INET_CONF`) promotes
/// secondary addresses, where the link has one.
fn promotes(families: &[AfSpecUnspec]) -> Option<bool> {
    families.iter().find_map(|family| match family {
        AfSpecUnspec::Inet(inet) => inet.iter().find_map(|found| match found {
            AfSpecInet::DevConf(conf) => Some(conf.promote_secondaries != 0),
            _ => None,
        }),
        _ => None,
    })
}

/// A link's kind, from its `IFLA_LINKINFO`.
fn kind_of(infos: &[LinkInfo]) -> KernelKind {
    let mut kind = None;
    let mut data = None;
    for info in infos {
        match info {
            LinkInfo::Kind(found) => kind = Some(found),
            LinkInfo::Data(found) => data = Some(found),
            _ => {}
        }
    }
    match (kind, data) {
        (None, _) => KernelKind::Device,
        (Some(InfoKind::Bond), data) => KernelKind::Bond {
            mode: match data {
                Some(InfoData::Bond(bond)) => bond.iter().find_map(|info| match info {
                    InfoBond::Mode(mode) => bond_mode(*mode),
                    _ => None,
                }),
                _ => None,
            },
        },
        (Some(InfoKind::Vlan), data) => KernelKind::Vlan {
            id: match data {
                Some(InfoData::Vlan(vlan)) => vlan
                    .iter()
                    .find_map(|info| match info {
                        InfoVlan::Id(id) => Some(*id),
                        _ => None,
                    })
                    .unwrap_or_default(),
                _ => 0,
            },
        },
        (Some(InfoKind::Bridge), data) => KernelKind::Bridge {
            vlan_filtering: match data {
                Some(InfoData::Bridge(bridge)) => bridge.iter().find_map(|info| match info {
                    InfoBridge::VlanFiltering(filtering) => Some(*filtering),
                    _ => None,
                }),
                _ => None,
            },
        },
        (Some(InfoKind::Dummy), _) => KernelKind::Dummy,
        (Some(InfoKind::MacVlan), data) => KernelKind::Macvlan {
            mode: match data {
                Some(InfoData::MacVlan(macvlan)) => macvlan.iter().find_map(|info| match info {
                    InfoMacVlan::Mode(mode) => macvlan_mode(*mode),
                    _ => None,
                }),
                _ => None,
            },
        },
        (Some(InfoKind::Wireguard), _) => KernelKind::Wireguard,
        (Some(InfoKind::Veth), _) => KernelKind::Veth,
        (Some(other), _) => KernelKind::Other(other.to_string()),
    }
}

/// A bond's mode, in the plan's words.
fn bond_mode(mode: netlink_packet_route::link::BondMode) -> Option<BondMode> {
    use netlink_packet_route::link::BondMode as Kernel;
    match mode {
        Kernel::Ieee8023Ad => Some(BondMode::Lacp),
        Kernel::ActiveBackup => Some(BondMode::ActiveBackup),
        Kernel::BalanceRr => Some(BondMode::BalanceRr),
        Kernel::BalanceXor => Some(BondMode::BalanceXor),
        Kernel::BalanceTlb => Some(BondMode::BalanceTlb),
        Kernel::BalanceAlb => Some(BondMode::BalanceAlb),
        _ => None,
    }
}

/// A macvlan link's mode, in the plan's words.
fn macvlan_mode(mode: MacVlanMode) -> Option<MacvlanMode> {
    match mode {
        MacVlanMode::Private => Some(MacvlanMode::Private),
        MacVlanMode::Vepa => Some(MacvlanMode::Vepa),
        MacVlanMode::Bridge => Some(MacvlanMode::Bridge),
        _ => None,
    }
}

/// An address of either family.
pub(crate) fn address(message: &AddressMessage) -> Option<KernelAddress> {
    family(message.header.family)?;
    let mut address = None;
    let mut local = None;
    let mut protocol = 0;
    // The header's eight bits of flags, which `IFA_FLAGS` says whole where
    // the kernel sends it.
    let mut failed = message.header.flags.contains(AddressHeaderFlags::Dadfailed);
    for attribute in &message.attributes {
        match attribute {
            AddressAttribute::Address(found) => address = Some(*found),
            AddressAttribute::Local(found) => local = Some(*found),
            AddressAttribute::Protocol(found) => protocol = u8::from(*found),
            AddressAttribute::Flags(flags) => failed = flags.contains(AddressFlags::Dadfailed),
            _ => {}
        }
    }
    // `IFA_LOCAL` is the machine's own end where the link has another
    // (`IFA_ADDRESS` the peer's); IPv6 says `IFA_ADDRESS` alone.
    let own = local.or(address)?;
    Some(KernelAddress {
        link: message.header.index,
        local: Prefix::new(own, message.header.prefix_len).ok()?,
        protocol,
        failed,
    })
}

/// An address a route attribute holds, where it is one of an IP family.
fn route_address(address: &RouteAddress) -> Option<IpAddr> {
    match address {
        RouteAddress::Inet(address) => Some(IpAddr::V4(*address)),
        RouteAddress::Inet6(address) => Some(IpAddr::V6(*address)),
        _ => None,
    }
}

/// A route of either family, of every type: the kernel's local and
/// broadcast routes, a blackhole, hold their key as a unicast route does,
/// and one under an intended route's key is a conflict, not a refusal.
pub(crate) fn route(message: &RouteMessage) -> Option<KernelRoute> {
    let family = family(message.header.address_family)?;
    let mut destination = None;
    let mut gateway = None;
    let mut link = None;
    let mut metric = 0;
    let mut table = u32::from(message.header.table);
    for attribute in &message.attributes {
        match attribute {
            RouteAttribute::Destination(found) => destination = route_address(found),
            RouteAttribute::Gateway(found) => gateway = route_address(found),
            RouteAttribute::Oif(index) => link = Some(*index),
            RouteAttribute::Priority(found) => metric = *found,
            RouteAttribute::Table(found) => table = *found,
            _ => {}
        }
    }
    // A default route says no destination: every address of the family.
    let destination = match destination {
        Some(address) => Prefix::new(address, message.header.destination_prefix_length).ok()?,
        None => Prefix::every(family),
    };
    Some(KernelRoute {
        table,
        destination,
        gateway,
        link,
        metric,
        protocol: u8::from(message.header.protocol),
        kind: u8::from(message.header.kind),
    })
}

/// A routing rule of either family that asks a table as the reconciler's
/// rules do: by its mark at most, its whole mark, not inverted. A rule that
/// selects by more -- addresses, links, an inverted mark, a part of a
/// mark -- or does other than ask a table is none the reconciler makes,
/// takes away or is in conflict with; the kernel holds it beside one of
/// atomos's at the same priority.
pub(crate) fn rule(message: &RuleMessage) -> Option<KernelRule> {
    let family = family(message.header.family)?;
    let selects_more = message.header.action != RuleAction::ToTable
        || message.header.flags.contains(RuleFlags::Invert)
        || message.header.src_len != 0
        || message.header.dst_len != 0
        || message.header.tos != 0
        || message.attributes.iter().any(|attribute| {
            matches!(
                attribute,
                RuleAttribute::Source(_)
                    | RuleAttribute::Destination(_)
                    | RuleAttribute::Iifname(_)
                    | RuleAttribute::Oifname(_)
                    | RuleAttribute::Goto(_)
                    | RuleAttribute::UidRange(_)
                    | RuleAttribute::IpProtocol(_)
                    | RuleAttribute::SourcePortRange(_)
                    | RuleAttribute::DestinationPortRange(_)
                    | RuleAttribute::Realm(_)
                    | RuleAttribute::TunId(_)
                    | RuleAttribute::L3MDev(true)
            ) || matches!(attribute, RuleAttribute::FwMask(mask) if *mask != u32::MAX)
        });
    if selects_more {
        return None;
    }
    let mut priority = 0;
    let mut table = u32::from(message.header.table);
    let mut mark = None;
    let mut suppress_prefix_length = None;
    let mut protocol = 0;
    for attribute in &message.attributes {
        match attribute {
            RuleAttribute::Priority(found) => priority = *found,
            RuleAttribute::Table(found) => table = *found,
            RuleAttribute::FwMark(found) => mark = Some(*found),
            // The kernel says -1, every bit set, for a rule that passes
            // over nothing.
            RuleAttribute::SuppressPrefixLen(found) => {
                suppress_prefix_length = u8::try_from(*found).ok();
            }
            RuleAttribute::Protocol(found) => protocol = u8::from(*found),
            _ => {}
        }
    }
    Some(KernelRule {
        family,
        priority,
        table,
        mark,
        suppress_prefix_length,
        protocol,
    })
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use netlink_packet_core::DefaultNla;
    use netlink_packet_route::address::{
        AddressAttribute, AddressFlags, AddressHeaderFlags, AddressMessage,
    };
    use netlink_packet_route::link::{
        AfSpecInet, AfSpecInet6, AfSpecUnspec, BondMode, InetDevConf, InfoBond, InfoBridge,
        InfoData, InfoKind, InfoMacVlan, InfoVlan, LinkAttribute, LinkFlags, LinkInfo, LinkMessage,
        MacVlanMode,
    };
    use netlink_packet_route::route::{
        RouteAddress, RouteAttribute, RouteMessage, RoutePreference, RouteType,
    };
    use netlink_packet_route::rule::{RuleAction, RuleAttribute, RuleFlags, RuleMessage};
    use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};

    use super::{address, link, observed, route, rule};
    use crate::kernel::KernelKind;

    fn named(name: &str, attributes: Vec<LinkAttribute>) -> LinkMessage {
        let mut message = LinkMessage::default();
        message.header.index = 2;
        message
            .attributes
            .push(LinkAttribute::IfName(name.to_owned()));
        message.attributes.extend(attributes);
        message
    }

    fn kind(infos: Vec<LinkInfo>) -> KernelKind {
        link(&named("x", vec![LinkAttribute::LinkInfo(infos)]))
            .expect("a link")
            .kind
    }

    #[test]
    fn a_link_without_a_name_is_passed_over() {
        assert_eq!(link(&LinkMessage::default()), None);
    }

    #[test]
    fn a_card_reads_with_its_flags_and_master() {
        let mut message = named(
            "eth0",
            vec![
                LinkAttribute::Controller(7),
                LinkAttribute::Link(2),
                LinkAttribute::Mtu(1500),
            ],
        );
        message.header.flags = LinkFlags::Up | LinkFlags::LowerUp;
        let card = link(&message).expect("a link");
        assert_eq!(card.kind, KernelKind::Device);
        assert_eq!(card.master, Some(7));
        assert_eq!(card.parent, None, "a link that names itself is on none");
        assert!(card.up);
        assert_eq!(card.promote_secondaries, None, "no IPv4 configuration said");
        let released = link(&named("eth0", vec![LinkAttribute::Controller(0)])).expect("a link");
        assert_eq!(released.master, None, "master 0 is none");
    }

    #[test]
    fn a_link_s_carrier_reads_as_the_kernel_says_it_or_as_unsaid() {
        // Partition: a carrier, none, and nothing said (rtnetlink(7):
        // `IFLA_CARRIER` is a byte, nought for none).
        let carrier = |attributes| link(&named("eth0", attributes)).expect("a link").carrier;
        assert_eq!(carrier(vec![LinkAttribute::Carrier(1)]), Some(true));
        assert_eq!(carrier(vec![LinkAttribute::Carrier(0)]), Some(false));
        assert_eq!(carrier(Vec::new()), None);
    }

    #[test]
    fn the_loopback_is_its_own_kind_whatever_else_it_says() {
        // The kernel's flag decides (`IFF_LOOPBACK`), not a name or a kind.
        let mut message = named("lo", vec![LinkAttribute::Carrier(1)]);
        message.header.flags = LinkFlags::Up | LinkFlags::Loopback;
        assert_eq!(link(&message).expect("a link").kind, KernelKind::Loopback);
        let mut renamed = named("eth0", Vec::new());
        renamed.header.flags = LinkFlags::Loopback;
        assert_eq!(link(&renamed).expect("a link").kind, KernelKind::Loopback);
    }

    #[test]
    fn a_link_s_ipv4_configuration_says_whether_it_promotes() {
        let promoting = |promote_secondaries| {
            let mut conf = InetDevConf::default();
            conf.promote_secondaries = promote_secondaries;
            let families = vec![
                AfSpecUnspec::Inet6(vec![AfSpecInet6::Other(DefaultNla::new(99, Vec::new()))]),
                AfSpecUnspec::Inet(vec![
                    AfSpecInet::Other(DefaultNla::new(99, Vec::new())),
                    AfSpecInet::DevConf(conf),
                ]),
            ];
            link(&named("eth0", vec![LinkAttribute::AfSpecUnspec(families)]))
                .expect("a link")
                .promote_secondaries
        };
        assert_eq!(promoting(1), Some(true));
        assert_eq!(promoting(0), Some(false));
        let silent = vec![AfSpecUnspec::Inet(vec![AfSpecInet::Other(
            DefaultNla::new(99, Vec::new()),
        )])];
        assert_eq!(
            link(&named("eth0", vec![LinkAttribute::AfSpecUnspec(silent)]))
                .expect("a link")
                .promote_secondaries,
            None
        );
    }

    #[test]
    fn kinds_without_their_data_read_as_unsaid() {
        assert_eq!(
            kind(vec![LinkInfo::Kind(InfoKind::Bond)]),
            KernelKind::Bond { mode: None }
        );
        assert_eq!(
            kind(vec![LinkInfo::Kind(InfoKind::Vlan)]),
            KernelKind::Vlan { id: 0 }
        );
        assert_eq!(
            kind(vec![LinkInfo::Kind(InfoKind::Bridge)]),
            KernelKind::Bridge {
                vlan_filtering: None
            }
        );
        assert_eq!(
            kind(vec![LinkInfo::Kind(InfoKind::MacVlan)]),
            KernelKind::Macvlan { mode: None }
        );
        assert_eq!(
            kind(vec![LinkInfo::Data(InfoData::Bond(Vec::new()))]),
            KernelKind::Device
        );
        assert_eq!(kind(vec![LinkInfo::Kind(InfoKind::Veth)]), KernelKind::Veth);
        assert_eq!(
            kind(vec![LinkInfo::Kind(InfoKind::Vxlan)]),
            KernelKind::Other("vxlan".to_owned())
        );
    }

    #[test]
    fn data_the_reconciler_does_not_write_reads_as_unsaid() {
        let bond = |info: Vec<InfoBond>| {
            kind(vec![
                LinkInfo::Kind(InfoKind::Bond),
                LinkInfo::Data(InfoData::Bond(info)),
            ])
        };
        assert_eq!(
            bond(vec![
                InfoBond::MiiMon(100),
                InfoBond::Mode(BondMode::Broadcast)
            ]),
            KernelKind::Bond { mode: None }
        );
        assert_eq!(
            kind(vec![
                LinkInfo::Kind(InfoKind::Vlan),
                LinkInfo::Data(InfoData::Vlan(vec![InfoVlan::Protocol(
                    netlink_packet_route::link::VlanProtocol::Ieee8021Q
                )])),
            ]),
            KernelKind::Vlan { id: 0 }
        );
        assert_eq!(
            kind(vec![
                LinkInfo::Kind(InfoKind::Bridge),
                LinkInfo::Data(InfoData::Bridge(vec![InfoBridge::Priority(1)])),
            ]),
            KernelKind::Bridge {
                vlan_filtering: None
            }
        );
        for mode in [MacVlanMode::Passthrough, MacVlanMode::Source] {
            assert_eq!(
                kind(vec![
                    LinkInfo::Kind(InfoKind::MacVlan),
                    LinkInfo::Data(InfoData::MacVlan(vec![
                        InfoMacVlan::MacAddrCount(0),
                        InfoMacVlan::Mode(mode),
                    ])),
                ]),
                KernelKind::Macvlan { mode: None }
            );
        }
        // Data of another kind than the link's says nothing of it.
        assert_eq!(
            kind(vec![
                LinkInfo::Kind(InfoKind::Bond),
                LinkInfo::Data(InfoData::Bridge(Vec::new())),
            ]),
            KernelKind::Bond { mode: None }
        );
        assert_eq!(
            kind(vec![
                LinkInfo::Kind(InfoKind::Vlan),
                LinkInfo::Data(InfoData::Bridge(Vec::new())),
            ]),
            KernelKind::Vlan { id: 0 }
        );
        assert_eq!(
            kind(vec![
                LinkInfo::Kind(InfoKind::Bridge),
                LinkInfo::Data(InfoData::Bond(Vec::new())),
            ]),
            KernelKind::Bridge {
                vlan_filtering: None
            }
        );
        assert_eq!(
            kind(vec![
                LinkInfo::Kind(InfoKind::MacVlan),
                LinkInfo::Data(InfoData::Bond(Vec::new())),
            ]),
            KernelKind::Macvlan { mode: None }
        );
    }

    #[test]
    fn addresses_read_by_their_own_end() {
        let mut message = AddressMessage::default();
        message.header.family = AddressFamily::Inet;
        message.header.prefix_len = 32;
        message.header.index = 3;
        message
            .attributes
            .push(AddressAttribute::Address(IpAddr::V4(Ipv4Addr::new(
                192, 0, 2, 2,
            ))));
        message
            .attributes
            .push(AddressAttribute::Local(IpAddr::V4(Ipv4Addr::new(
                192, 0, 2, 1,
            ))));
        message
            .attributes
            .push(AddressAttribute::Label("ppp0".to_owned()));
        let read = address(&message).expect("an address");
        assert_eq!(read.local, "192.0.2.1/32".parse().expect("a prefix"));
        assert_eq!(read.protocol, 0, "nobody said who made it");
        assert!(!read.failed);
        message.attributes.clear();
        assert_eq!(address(&message), None, "an address that says none");
        message
            .attributes
            .push(AddressAttribute::Address(IpAddr::V4(Ipv4Addr::new(
                192, 0, 2, 2,
            ))));
        message.header.prefix_len = 33;
        assert_eq!(address(&message), None, "a length no IPv4 prefix has");
        message.header.family = AddressFamily::Packet;
        assert_eq!(
            address(&message),
            None,
            "a family the reconciler writes none of"
        );
    }

    #[test]
    fn an_address_whose_duplicate_detection_failed_reads_as_failed() {
        let mut message = AddressMessage::default();
        message.header.family = AddressFamily::Inet6;
        message.header.prefix_len = 64;
        message
            .attributes
            .push(AddressAttribute::Address(IpAddr::V6(Ipv6Addr::new(
                0x2001, 0xdb8, 0, 0, 0, 0, 0, 1,
            ))));
        message.header.flags = AddressHeaderFlags::Dadfailed;
        assert!(
            address(&message).expect("an address").failed,
            "by the header"
        );
        // `IFA_FLAGS` says the flags whole, the header's eight bits beside.
        message
            .attributes
            .push(AddressAttribute::Flags(AddressFlags::Nodad));
        assert!(!address(&message).expect("an address").failed);
        message.header.flags = AddressHeaderFlags::empty();
        message.attributes.pop();
        message.attributes.push(AddressAttribute::Flags(
            AddressFlags::Dadfailed | AddressFlags::Permanent,
        ));
        assert!(
            address(&message).expect("an address").failed,
            "by IFA_FLAGS"
        );
    }

    #[test]
    fn routes_the_reconciler_writes_none_of_are_passed_over() {
        let mut message = RouteMessage::default();
        message.header.address_family = AddressFamily::Inet6;
        // A route of another type holds its key all the same.
        message.header.kind = RouteType::BlackHole;
        assert_eq!(
            route(&message).map(|route| route.kind),
            Some(u8::from(RouteType::BlackHole)),
            "a blackhole, read with its type"
        );
        message.header.kind = RouteType::Unicast;
        message.header.table = 254;
        message
            .attributes
            .push(RouteAttribute::Preference(RoutePreference::Medium));
        let default = route(&message).expect("a default route");
        assert_eq!(default.destination, "::/0".parse().expect("a prefix"));
        assert_eq!(default.table, 254);
        message.header.destination_prefix_length = 129;
        message
            .attributes
            .push(RouteAttribute::Destination(RouteAddress::Inet6(
                Ipv6Addr::LOCALHOST,
            )));
        assert_eq!(route(&message), None, "a length no IPv6 prefix has");
        message.attributes = vec![RouteAttribute::Destination(RouteAddress::Other(vec![1, 2]))];
        assert_eq!(
            route(&message).map(|route| route.destination),
            Some("::/0".parse().expect("a prefix")),
            "a destination of no IP family says none"
        );
        message.header.address_family = AddressFamily::Mpls;
        assert_eq!(
            route(&message),
            None,
            "a family the reconciler writes none of"
        );
    }

    #[test]
    fn rules_read_as_the_kernel_says_them() {
        let mut message = RuleMessage::default();
        message.header.family = AddressFamily::Inet;
        message.header.action = RuleAction::ToTable;
        message.header.table = 254;
        message.attributes = vec![
            RuleAttribute::SuppressPrefixLen(u32::MAX),
            RuleAttribute::FwMask(u32::MAX),
            RuleAttribute::L3MDev(false),
        ];
        let read = rule(&message).expect("a rule");
        assert_eq!(read.table, 254);
        assert_eq!(read.priority, 0);
        assert_eq!(read.suppress_prefix_length, None, "-1 passes over nothing");
        assert_eq!(read.protocol, 0);
        message.header.family = AddressFamily::Unspec;
        assert_eq!(rule(&message), None);
    }

    #[test]
    fn a_rule_that_selects_by_more_than_a_mark_is_none_of_atomos_s_kind() {
        let plain = || {
            let mut message = RuleMessage::default();
            message.header.family = AddressFamily::Inet;
            message.header.action = RuleAction::ToTable;
            message.attributes = vec![RuleAttribute::Priority(1001), RuleAttribute::Table(1001)];
            message
        };
        assert!(rule(&plain()).is_some());
        let mut changed: Vec<RuleMessage> = Vec::new();
        for header in 0..4 {
            let mut message = plain();
            match header {
                0 => message.header.action = RuleAction::Blackhole,
                1 => message.header.flags = RuleFlags::Invert,
                2 => message.header.src_len = 24,
                _ => message.header.dst_len = 24,
            }
            changed.push(message);
        }
        let mut message = plain();
        message.header.tos = 4;
        changed.push(message);
        for attribute in [
            RuleAttribute::Source(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            RuleAttribute::Destination(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            RuleAttribute::Iifname("lo".to_owned()),
            RuleAttribute::Oifname("lo".to_owned()),
            RuleAttribute::Goto(2000),
            RuleAttribute::TunId(7),
            RuleAttribute::L3MDev(true),
            RuleAttribute::FwMask(0xff),
        ] {
            let mut message = plain();
            message.attributes.push(attribute);
            changed.push(message);
        }
        for message in changed {
            assert_eq!(rule(&message), None, "{message:?}");
        }
    }

    #[test]
    fn the_four_dumps_read_together() {
        let mut address_message = AddressMessage::default();
        address_message.header.family = AddressFamily::Inet6;
        address_message.header.prefix_len = 64;
        address_message
            .attributes
            .push(AddressAttribute::Address(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        let mut route_message = RouteMessage::default();
        route_message.header.address_family = AddressFamily::Inet;
        route_message.header.kind = RouteType::Unicast;
        let mut rule_message = RuleMessage::default();
        rule_message.header.family = AddressFamily::Inet6;
        rule_message.header.action = RuleAction::ToTable;
        let messages = [
            RouteNetlinkMessage::NewLink(named("lo", Vec::new())),
            RouteNetlinkMessage::NewAddress(address_message),
            RouteNetlinkMessage::NewRoute(route_message),
            RouteNetlinkMessage::NewRule(rule_message),
            RouteNetlinkMessage::DelLink(named("gone", Vec::new())),
        ];
        let read = observed(messages.iter());
        assert_eq!(read.links.len(), 1);
        assert_eq!(read.addresses.len(), 1);
        assert_eq!(read.routes.len(), 1);
        assert_eq!(read.rules.len(), 1);
    }
}
