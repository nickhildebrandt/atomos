// SPDX-License-Identifier: Apache-2.0

//! A write of the reconciler's, as the request the kernel is asked with, of
//! the family that asks it ([`Request`]): a route family's message, one
//! attribute group a message (research section 4.9: even one `RTM_SETLINK`
//! can apply in part), every route, rule and address it adds marked with
//! atomos's protocol number, and nothing made that already exists
//! (`NLM_F_EXCL`): what another made under the same key is refused, and
//! reported, never taken over. The one write that takes something's place
//! is a route of atomos's own replaced (`NLM_F_REPLACE`), so that a changed
//! router never leaves the table without the route. A link's offload is
//! ethtool's request, the regulatory domain nl80211's, and the radios' soft
//! block an event written to the kernel's switches.

use std::collections::BTreeMap;
use std::net::IpAddr;

use atomos_ip_address::Prefix;
use atomos_netlink::attributes::Overlong;
use atomos_netlink::ethtool::{self, Device};
use atomos_netlink::generic::Command;
use atomos_netlink::nl80211;
use atomos_netlink::route::{
    add_vlans, address_family, bridge_options, remove_vlans, route_message, rule_message,
    set_bridge, set_bridge_port, set_inet,
};
use atomos_network_plan::{BondMode, Country, MacvlanMode};
use netlink_packet_core::{NLM_F_CREATE, NLM_F_EXCL, NLM_F_REPLACE};
use netlink_packet_route::RouteNetlinkMessage;
use netlink_packet_route::address::{
    AddressAttribute, AddressFlags, AddressHeaderFlags, AddressMessage, AddressProtocol,
};
use netlink_packet_route::link::{
    BondLacpRate, InfoBond, InfoBridge, InfoData, InfoKind, InfoMacVlan, InfoVlan, LinkAttribute,
    LinkFlags, LinkInfo, LinkMessage, MacVlanFlags, MacVlanMode, VlanFlags,
};
use netlink_packet_route::route::RouteScope;

use crate::kernel::{Action, Made, PROTOCOL};
use crate::wifi::rfkill;

/// How often a bond checks that each of its members has a link, in
/// milliseconds: what Q-116 settled, for every mode.
const LINK_CHECKED_EVERY: u32 = 100;

/// A write, as the kernel is asked it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Request {
    /// A message of the route family, with its flags.
    Route(RouteNetlinkMessage, u16),
    /// A request of ethtool's.
    Ethtool(Command),
    /// The regulatory domain asked to be a country's, of nl80211.
    Regulatory {
        /// The country.
        country: Country,
        /// The request.
        command: Command,
    },
    /// An event written to the kernel's radio switches.
    Rfkill([u8; rfkill::EVENT]),
}

/// The request of one write.
///
/// # Errors
///
/// [`Overlong`] for a name longer than an attribute can hold, which no
/// link's name is.
pub(crate) fn of(action: &Action) -> Result<Request, Overlong> {
    let made = NLM_F_CREATE | NLM_F_EXCL;
    let route = |message, flags| Request::Route(message, flags);
    Ok(match action {
        Action::Create { name, made: kind } => {
            route(RouteNetlinkMessage::NewLink(created(name, kind)), made)
        }
        Action::Enslave { link, master } => {
            let mut message = LinkMessage::default();
            message.header.index = link.index;
            message.attributes.push(LinkAttribute::Controller(
                master.as_ref().map_or(0, |master| master.index),
            ));
            route(RouteNetlinkMessage::SetLink(message), 0)
        }
        Action::Configure {
            link,
            setting,
            value,
        } => route(set_inet(link.index, &[(*setting, *value)])?, 0),
        Action::Offload { link, offload, on } => {
            let wanted = BTreeMap::from([(offload.word().to_owned(), *on)]);
            Request::Ethtool(ethtool::set_features(Device::Index(link.index), &wanted)?)
        }
        Action::Filter {
            bridge,
            vlan_filtering,
            link_local_learning,
        } => route(
            set_bridge(bridge.index, *vlan_filtering, *link_local_learning),
            0,
        ),
        Action::Flag { link, flags } => route(set_bridge_port(link.index, flags), 0),
        Action::Vlans { link, vlans, own } => route(add_vlans(link.index, vlans, *own), 0),
        Action::Unvlan { link, vids, own } => route(remove_vlans(link.index, vids, *own), 0),
        Action::Country(country) => {
            // The plan's country, two capital letters: a code nl80211 takes.
            let code = nl80211::Country::new(country.code()).unwrap_or(nl80211::Country::WORLD);
            Request::Regulatory {
                country: *country,
                command: nl80211::set_regulatory_domain(code)?,
            }
        }
        Action::Radios { kind, blocked } => Request::Rfkill(rfkill::switch_all(*kind, *blocked)),
        Action::SetUp { link, up } => {
            let mut message = LinkMessage::default();
            message.header.index = link.index;
            message.header.change_mask = LinkFlags::Up;
            if *up {
                message.header.flags = LinkFlags::Up;
            }
            route(RouteNetlinkMessage::SetLink(message), 0)
        }
        Action::AddAddress { link, local } => route(
            RouteNetlinkMessage::NewAddress(address_message(link.index, *local)),
            made,
        ),
        Action::DeleteAddress { link, local } => route(
            RouteNetlinkMessage::DelAddress(address_message(link.index, *local)),
            0,
        ),
        Action::AddRoute(kernel, _) => {
            route(RouteNetlinkMessage::NewRoute(route_message(kernel)), made)
        }
        Action::ReplaceRoute(kernel, _) => route(
            RouteNetlinkMessage::NewRoute(route_message(kernel)),
            NLM_F_CREATE | NLM_F_REPLACE,
        ),
        Action::DeleteRoute(kernel) => {
            // Asked by its key, its type and atomos's protocol, of any scope
            // (`RT_SCOPE_NOWHERE`): the kernel takes away the route of that
            // type alone, and none another made.
            let mut message = route_message(kernel);
            message.header.scope = RouteScope::NoWhere;
            route(RouteNetlinkMessage::DelRoute(message), 0)
        }
        Action::AddRule(rule) => route(RouteNetlinkMessage::NewRule(rule_message(rule)), made),
        Action::DeleteRule(rule) => route(RouteNetlinkMessage::DelRule(rule_message(rule)), 0),
    })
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
        // No port VLAN a port is given as it joins (`default_pvid` 0): a
        // port of a bridge that filters carries nothing until its VLANs
        // are written, before it is up.
        Made::Bridge {
            vlan_filtering,
            link_local_learning,
        } => (
            InfoKind::Bridge,
            Some(InfoData::Bridge(
                bridge_options(*vlan_filtering, *link_local_learning)
                    .into_iter()
                    .chain([InfoBridge::VlanDefaultPvid(0)])
                    .collect(),
            )),
            None,
        ),
        Made::Dummy => (InfoKind::Dummy, None, None),
        Made::Macvlan { parent, mode } => {
            let mut data = vec![InfoMacVlan::Mode(macvlan_mode(*mode))];
            // The one link of its parent leaves the parent's filter of
            // hardware addresses as it is (`MacvlanMode::Passthru`).
            if *mode == MacvlanMode::Passthru {
                data.push(InfoMacVlan::Flags(MacVlanFlags::NoPromisc));
            }
            (
                InfoKind::MacVlan,
                Some(InfoData::MacVlan(data)),
                Some(*parent),
            )
        }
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
        MacvlanMode::Passthru => MacVlanMode::Passthrough,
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
    message.header.family = address_family(local.family());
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

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::iter;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use atomos_ip_address::{Family, Prefix};
    use atomos_netlink::ethtool::{self, Device};
    use atomos_netlink::nl80211;
    use atomos_netlink::route::{
        BridgePort, Congestion, InetSetting, KernelAddress, KernelKind, KernelRoute, KernelRule,
        Observed, ObservedRule, UNICAST, VlanMembership, port_vlans, set_inet,
    };
    use atomos_network_plan::{BondMode, Country, MacvlanMode};
    use netlink_packet_core::{
        NLM_F_CREATE, NLM_F_EXCL, NLM_F_REPLACE, NetlinkHeader, NetlinkMessage, NetlinkPayload,
    };
    use netlink_packet_route::address::{
        AddressAttribute, AddressFlags, AddressHeaderFlags, AddressMessage,
    };
    use netlink_packet_route::link::{
        InfoBridge, InfoData, InfoMacVlan, LinkAttribute, LinkFlags, LinkInfo, LinkMessage,
        MacVlanFlags,
    };
    use netlink_packet_route::route::{RouteAttribute, RouteScope, RouteType};
    use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};

    use super::{Request, of};
    use crate::intended::Offload;
    use crate::kernel::{Action, Made, PROTOCOL, Subject};
    use crate::wifi::rfkill;

    /// The message and flags of a write of the route family.
    fn routed(action: &Action) -> (RouteNetlinkMessage, u16) {
        match of(action).expect("written") {
            Request::Route(message, flags) => (message, flags),
            other => panic!("{action} is asked of another family: {other:?}"),
        }
    }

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
                    link_local_learning: false,
                },
                KernelKind::Bridge {
                    vlan_filtering: Some(true),
                    link_local_learning: Some(false),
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
        for mode in [
            MacvlanMode::Private,
            MacvlanMode::Vepa,
            MacvlanMode::Bridge,
            MacvlanMode::Passthru,
        ] {
            cases.push((
                Made::Macvlan { parent: 4, mode },
                KernelKind::Macvlan { mode: Some(mode) },
                Some(4),
            ));
        }
        // The one link of its parent leaves the card's filter as it is:
        // `nopromisc` on a `passthru` link alone, which the kernel reads.
        for mode in [MacvlanMode::Bridge, MacvlanMode::Passthru] {
            let (message, _) = routed(&Action::Create {
                name: "made0".to_owned(),
                made: Made::Macvlan { parent: 4, mode },
            });
            let RouteNetlinkMessage::NewLink(link) = wire(message) else {
                panic!("a new link");
            };
            let flagged = link.attributes.iter().any(|attribute| {
                matches!(attribute, LinkAttribute::LinkInfo(info) if info.iter().any(|info| {
                    matches!(info, LinkInfo::Data(InfoData::MacVlan(data))
                        if data.contains(&InfoMacVlan::Flags(MacVlanFlags::NoPromisc)))
                }))
            });
            assert_eq!(flagged, mode == MacvlanMode::Passthru, "{mode:?}");
        }
        for (made, kind, parent) in cases {
            let (message, flags) = routed(&Action::Create {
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

    /// Verifies: REQ-NET-850. Technique: partition. Oracle: specification
    /// (the bridge's `br_changelink`, `br_setport` and `br_afspec`).
    /// A bridge is made with no port VLAN its ports are given as they join
    /// (`IFLA_BR_VLAN_DEFAULT_PVID` 0); its options -- its filtering and its
    /// link-local learning --, a port's flags and a VLAN of a port's or the
    /// bridge's own are each one message of the route family, with no flag,
    /// read back as written.
    #[test]
    fn a_bridge_s_filtering_a_port_s_flags_and_a_vlan_are_each_one_message() {
        let (made, _) = routed(&Action::Create {
            name: "lab".to_owned(),
            made: Made::Bridge {
                vlan_filtering: true,
                link_local_learning: false,
            },
        });
        let RouteNetlinkMessage::NewLink(made) = made else {
            panic!("RTM_NEWLINK");
        };
        assert!(made.attributes.iter().any(|attribute| matches!(
            attribute,
            LinkAttribute::LinkInfo(infos) if infos.iter().any(|info| matches!(
                info,
                LinkInfo::Data(InfoData::Bridge(data))
                    if data.contains(&InfoBridge::VlanDefaultPvid(0))
            ))
        )));
        let (filter, flags) = routed(&Action::Filter {
            bridge: subject(4, "lab"),
            vlan_filtering: true,
            link_local_learning: false,
        });
        assert_eq!(flags, 0);
        let RouteNetlinkMessage::NewLink(mut filter) = wire(filter) else {
            panic!("RTM_NEWLINK");
        };
        assert_eq!(filter.header.index, 4);
        filter
            .attributes
            .push(LinkAttribute::IfName("lab".to_owned()));
        assert_eq!(
            atomos_netlink::route::link(&filter).expect("a link").kind,
            KernelKind::Bridge {
                vlan_filtering: Some(true),
                link_local_learning: Some(false),
            }
        );
        let isolated = BridgePort {
            isolated: Some(true),
            ..BridgePort::default()
        };
        let (flagged, flags) = routed(&Action::Flag {
            link: subject(5, "lab_port"),
            flags: isolated,
        });
        assert_eq!(flags, 0);
        let RouteNetlinkMessage::NewLink(mut flagged) = wire(flagged) else {
            panic!("RTM_NEWLINK");
        };
        flagged
            .attributes
            .push(LinkAttribute::IfName("lab_port".to_owned()));
        assert_eq!(
            atomos_netlink::route::link(&flagged).expect("a link").port,
            Some(isolated)
        );
        let pvid = VlanMembership {
            pvid: true,
            untagged: true,
        };
        let table = BTreeMap::from([(30, pvid), (31, VlanMembership::default())]);
        for own in [false, true] {
            let (vlans, flags) = routed(&Action::Vlans {
                link: subject(5, "lab_port"),
                vlans: table.clone(),
                own,
            });
            assert_eq!(flags, 0);
            let RouteNetlinkMessage::SetLink(message) = wire(vlans) else {
                panic!("RTM_SETLINK");
            };
            let said = port_vlans(&message).expect("read").expect("a port's");
            assert_eq!((said.index, said.vlans), (5, table.clone()));
            let (unvlan, flags) = routed(&Action::Unvlan {
                link: subject(5, "lab_port"),
                vids: BTreeSet::from([1, 30]),
                own,
            });
            assert_eq!(flags, 0);
            let RouteNetlinkMessage::DelLink(message) = wire(unvlan) else {
                panic!("RTM_DELLINK");
            };
            let said = port_vlans(&message).expect("read").expect("a port's");
            assert_eq!(said.vlans.keys().copied().collect::<Vec<_>>(), [1, 30]);
        }
    }

    /// Verifies: REQ-NET-666. Technique: partition. Oracle: specification
    /// (`inet_set_link_af`; ethtool-netlink.rst's `FEATURES_SET`;
    /// nl80211's `NL80211_CMD_REQ_SET_REG`; rfkill.h's
    /// `RFKILL_OP_CHANGE_ALL`).
    /// Each of the writes beside the links is asked of the family that owns
    /// it: an IPv4 setting by the route family, its one value -- nought too
    /// -- by its number in `IFLA_INET_CONF`, with no flag; an offload by
    /// ethtool, by the link's index, the feature by its name; the regulatory
    /// domain by nl80211; a kind of radio's soft block as the event the
    /// kernel's switches read.
    #[test]
    fn each_write_beside_the_links_is_asked_of_its_own_family() {
        let (message, flags) = routed(&Action::Configure {
            link: subject(5, "lan_a"),
            setting: InetSetting::SendRedirects,
            value: 0,
        });
        assert_eq!(flags, 0);
        assert_eq!(
            message,
            set_inet(5, &[(InetSetting::SendRedirects, 0)]).expect("written")
        );
        let offload = of(&Action::Offload {
            link: subject(5, "lan_a"),
            offload: Offload::VlanTagParsing,
            on: false,
        })
        .expect("written");
        let wanted = BTreeMap::from([("rx-vlan-hw-parse".to_owned(), false)]);
        assert_eq!(
            offload,
            Request::Ethtool(ethtool::set_features(Device::Index(5), &wanted).expect("written"))
        );
        let country = Country::try_from("DE".to_owned()).expect("a country");
        assert_eq!(
            of(&Action::Country(country)).expect("written"),
            Request::Regulatory {
                country,
                command: nl80211::set_regulatory_domain(
                    nl80211::Country::new("DE").expect("a code")
                )
                .expect("written")
            }
        );
        assert_eq!(
            of(&Action::Radios {
                kind: rfkill::Kind::Wlan,
                blocked: true
            })
            .expect("written"),
            Request::Rfkill(rfkill::switch_all(rfkill::Kind::Wlan, true))
        );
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
            let (message, request) = routed(&action);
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
            let (message, flags) = routed(&Action::AddAddress {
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
                global: true,
            };
            assert_eq!(read(wire(message)).addresses, [added]);
            let (message, flags) = routed(&Action::DeleteAddress {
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
            let (message, flags) = routed(&Action::AddRoute(route, subject(4, "wan")));
            assert_eq!(flags, NLM_F_CREATE | NLM_F_EXCL);
            // A table larger than a byte is said by its attribute alone.
            let table = if route.table > 255 { 0 } else { route.table };
            assert!(matches!(
                &message,
                RouteNetlinkMessage::NewRoute(message)
                    if message.header.scope == scope && u32::from(message.header.table) == table
            ));
            assert_eq!(read(wire(message)).routes, [route]);
            let (message, flags) = routed(&Action::ReplaceRoute(route, subject(4, "wan")));
            assert_eq!(
                flags,
                NLM_F_CREATE | NLM_F_REPLACE,
                "in one write, never EXCL"
            );
            assert_eq!(read(wire(message)).routes, [route]);
            let (message, flags) = routed(&Action::DeleteRoute(route));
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
        let (message, _) = routed(&Action::DeleteRoute(route));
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
            let (message, flags) = routed(&Action::AddRule(rule));
            assert_eq!(flags, NLM_F_CREATE | NLM_F_EXCL);
            assert!(matches!(message, RouteNetlinkMessage::NewRule(_)));
            assert_eq!(read(wire(message)).rules, [ObservedRule::Marked(rule)]);
            let (message, flags) = routed(&Action::DeleteRule(rule));
            assert_eq!(flags, 0);
            assert!(matches!(message, RouteNetlinkMessage::DelRule(_)));
            assert_eq!(read(wire(message)).rules, [ObservedRule::Marked(rule)]);
        }
    }
}
