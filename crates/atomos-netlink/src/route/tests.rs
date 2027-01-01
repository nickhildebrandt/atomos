// SPDX-License-Identifier: Apache-2.0

//! The route reader's own tests: each kind of message the kernel sends of
//! links, addresses, routes, rules and neighbours read as the kernel
//! writes it, and each request written as the kernel reads it.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use atomos_ip_address::Family;
use atomos_network_plan::MacvlanMode;
use netlink_packet_core::{DefaultNla, Nla as _};
use netlink_packet_route::address::{
    AddressAttribute, AddressFlags, AddressHeaderFlags, AddressMessage,
};
use netlink_packet_route::link::{
    AfSpecBridge, AfSpecInet, AfSpecInet6, AfSpecUnspec, BondMode, BridgeBooleanOptionFlags,
    BridgeBooleanOptions, BridgeFlag, BridgeVlanInfo, BridgeVlanInfoFlags, InetDevConf, InfoBond,
    InfoBridge, InfoBridgePort, InfoData, InfoKind, InfoMacVlan, InfoPortData, InfoPortKind,
    InfoVlan, InfoVxlan, LinkAttribute, LinkExtentMask, LinkFlags, LinkInfo, LinkMessage,
    MacVlanMode, State,
};
use netlink_packet_route::neighbour::{
    NeighbourAddress, NeighbourAttribute, NeighbourMessage, NeighbourState,
};
use netlink_packet_route::route::{
    RouteAddress, RouteAttribute, RouteMessage, RouteMetric, RoutePreference, RouteProtocol,
    RouteRealm, RouteType, RouteVia,
};
use netlink_packet_route::rule::{
    RuleAction, RuleAttribute, RuleFlags, RuleMessage, RulePortRange, RuleUidRange,
};
use netlink_packet_route::{AddressFamily, IpProtocol, RouteNetlinkMessage};
use proptest::prelude::{
    Just, Strategy, TestCaseError, any, prop_assert, prop_assert_eq, prop_oneof, proptest,
};

use super::{
    BridgePort, Congestion, InetSetting, KernelKind, KernelLink, KernelNeighbour, KernelRoute,
    KernelRule, LONGEST_CONGESTION_NAME, Medium, ObservedRule, TUNNELS, UNICAST, VlanMembership,
    WiderRule, add_vlans, add_vxlan, address, bridge_vlans, link, link_in, neighbour, observed,
    port_vlans, remove_link, remove_vlans, route, route_message, rule, set_bridge, set_bridge_port,
    set_inet, set_link_local_learning,
};
use crate::attributes::Malformed;
use crate::{Heard, Requests};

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

/// Verifies: REQ-NETLINK-6. Technique: partition. Oracle: specification.
#[test]
fn a_link_without_a_name_is_passed_over() {
    assert_eq!(link(&LinkMessage::default()), None);
}

/// Verifies: REQ-NETLINK-6. Technique: partition. Oracle: specification.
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
    assert_eq!(card.inet, None, "no IPv4 configuration said");
    assert_eq!(card.permanent_address, None, "no hardware address said");
    let made = link(&named(
        "eth0",
        vec![LinkAttribute::PermAddress(vec![0x52, 0x54, 0, 0, 0, 4])],
    ))
    .expect("a link");
    assert_eq!(
        made.permanent_address.as_deref(),
        Some([0x52, 0x54, 0, 0, 0, 4].as_slice())
    );
    let released = link(&named("eth0", vec![LinkAttribute::Controller(0)])).expect("a link");
    assert_eq!(released.master, None, "master 0 is none");
}

/// Verifies: REQ-NETLINK-6, REQ-NETLINK-9. Technique: partition. Oracle: specification.
/// A link's carrier, operational state and multicast are read as its
/// flags and `IFLA_OPERSTATE` say; a link that says no state is in the
/// state the kernel's documentation gives one nobody set, unknown.
#[test]
fn a_link_reads_with_its_carrier_operational_state_and_kind_of_traffic() {
    let mut message = named(
        "eth0",
        vec![
            LinkAttribute::Carrier(1),
            LinkAttribute::OperState(State::Dormant),
        ],
    );
    message.header.flags = LinkFlags::Up | LinkFlags::LowerUp | LinkFlags::Multicast;
    let card = link(&message).expect("a link");
    assert!(card.carrier && card.multicast);
    assert_eq!(card.state, State::Dormant);
    let mut message = named("lo", Vec::new());
    message.header.flags = LinkFlags::Up | LinkFlags::Loopback | LinkFlags::Multicast;
    let loopback = link(&message).expect("a link");
    assert!(
        !loopback.carrier && !loopback.multicast,
        "a loopback carries no multicast to a network, whatever its flags"
    );
    assert_eq!(loopback.state, State::Unknown, "no state said");
    // A message of the route family says a link where it is a link's.
    let said = link_in(&RouteNetlinkMessage::NewLink(message.clone())).expect("a link");
    assert_eq!(said, loopback);
    assert_eq!(link_in(&RouteNetlinkMessage::DelLink(message)), None);
    assert_eq!(
        link_in(&RouteNetlinkMessage::NewAddress(AddressMessage::default())),
        None
    );
}

/// Verifies: REQ-NETLINK-33. Technique: decision-table. Oracle: specification.
/// The kinds by the names each driver gives its links (`rtnl_link_ops`'
/// `kind`, which `IFLA_INFO_KIND` carries), netdevice(7)'s
/// `IFF_POINTOPOINT`. A link is a tunnel by its kind -- `WireGuard`,
/// each of the encapsulating kinds by its name -- or by its two ends,
/// whatever its kind; a card, a radio, a bridge, a bond, a VLAN, a
/// macvlan link, a wire's end, a dummy and a kind atomos names no tunnel
/// (a team, a VRF) are none.
#[test]
fn a_link_is_a_tunnel_by_its_kind_or_its_two_ends() {
    let link = |kind: KernelKind, two_ends: bool| KernelLink {
        medium: if two_ends {
            Medium::PointToPoint
        } else {
            Medium::Shared
        },
        ..of(kind, true, true, State::Up)
    };
    for kind in [
        KernelKind::Device,
        KernelKind::Loopback,
        KernelKind::Wireless,
        KernelKind::Veth,
        KernelKind::Bond { mode: None },
        KernelKind::Vlan { id: 1 },
        KernelKind::Bridge {
            vlan_filtering: Some(true),
            link_local_learning: None,
        },
        KernelKind::Dummy,
        KernelKind::Macvlan { mode: None },
        KernelKind::Other("team".to_owned()),
        KernelKind::Other("vrf".to_owned()),
    ] {
        assert!(!link(kind.clone(), false).is_tunnel(), "{kind:?}");
        assert!(link(kind.clone(), true).is_tunnel(), "{kind:?} of two ends");
    }
    assert!(link(KernelKind::Wireguard, false).is_tunnel());
    for kind in TUNNELS {
        assert!(
            link(KernelKind::Other(kind.to_owned()), false).is_tunnel(),
            "{kind}"
        );
    }
    // Each name is the kernel's own, as the reader says a kind.
    for (kind, name) in [
        (InfoKind::IpIp, "ipip"),
        (InfoKind::SitTun, "sit"),
        (InfoKind::Ip6Tnl, "ip6tnl"),
        (InfoKind::GreTun, "gre"),
        (InfoKind::GreTap, "gretap"),
        (InfoKind::GreTun6, "ip6gre"),
        (InfoKind::GreTap6, "ip6gretap"),
        (InfoKind::ErSpan, "erspan"),
        (InfoKind::Ip6ErSpan, "ip6erspan"),
        (InfoKind::Vti, "vti"),
        (InfoKind::Vti6, "vti6"),
        (InfoKind::Xfrm, "xfrm"),
        (InfoKind::Vxlan, "vxlan"),
        (InfoKind::Geneve, "geneve"),
        (InfoKind::BareUdp, "bareudp"),
        (InfoKind::Gtp, "gtp"),
        (InfoKind::Amt, "amt"),
        (InfoKind::Tun, "tun"),
    ] {
        assert!(TUNNELS.contains(&name), "{name}");
        assert_eq!(kind.to_string(), name);
    }
    // Its two ends as the kernel says them: `IFF_POINTOPOINT`.
    let mut session = LinkMessage::default();
    session.header.index = 7;
    session.header.flags = LinkFlags::Pointopoint | LinkFlags::Up;
    session.attributes = vec![LinkAttribute::IfName("ppp0".to_owned())];
    let read = super::link(&session).expect("a link");
    assert_eq!(read.medium, Medium::PointToPoint);
    assert!(read.is_tunnel());
    session.header.flags = LinkFlags::Up;
    let read = super::link(&session).expect("a link");
    assert_eq!(read.medium, Medium::Shared);
    assert!(!read.is_tunnel(), "a card");
}

/// A link of `kind`, up where `up` says, its carrier on where `carrier`
/// says, in `state`.
fn of(kind: KernelKind, up: bool, carrier: bool, state: State) -> KernelLink {
    KernelLink {
        index: 2,
        name: "x".to_owned(),
        kind,
        master: None,
        parent: None,
        up,
        carrier,
        state,
        multicast: true,
        medium: Medium::Shared,
        inet: None,
        port: None,
        permanent_address: None,
    }
}

/// Verifies: REQ-NETLINK-9. Technique: decision-table. Oracle: specification.
/// The rule's table, one row for each way a link can be found: a wire's
/// end just up, before the kernel's link watch wrote its state, neither
/// transmits nor stays so -- it is coming up --; once written up it
/// transmits; a dummy link and a `WireGuard` link transmit in the
/// unknown state they keep; a card the kernel says is dormant waits for
/// its supplicant and is not coming up; one down or without its carrier
/// is neither.
#[test]
fn whether_a_link_transmits_is_decided_by_its_state_carrier_and_kind() {
    let rows = [
        (
            of(KernelKind::Veth, true, true, State::Unknown),
            false,
            true,
        ),
        (of(KernelKind::Veth, true, true, State::Down), false, true),
        (of(KernelKind::Veth, true, true, State::Up), true, false),
        (
            of(KernelKind::Veth, true, false, State::Unknown),
            false,
            false,
        ),
        (of(KernelKind::Veth, false, true, State::Up), false, false),
        (
            of(KernelKind::Dummy, true, true, State::Unknown),
            true,
            false,
        ),
        (
            of(KernelKind::Wireguard, true, true, State::Unknown),
            true,
            false,
        ),
        (
            of(KernelKind::Device, true, true, State::Unknown),
            true,
            false,
        ),
        (
            of(KernelKind::Device, true, true, State::Dormant),
            false,
            false,
        ),
        (
            of(KernelKind::Device, true, true, State::Testing),
            false,
            false,
        ),
        (of(KernelKind::Device, true, false, State::Up), false, false),
        (
            of(
                KernelKind::Vlan { id: 7 },
                true,
                true,
                State::LowerLayerDown,
            ),
            false,
            true,
        ),
        (
            of(
                KernelKind::Other("ipvlan".to_owned()),
                true,
                true,
                State::Unknown,
            ),
            true,
            false,
        ),
    ];
    for (found, transmits, coming_up) in rows {
        assert_eq!(found.transmits(), transmits, "{found:?}");
        assert_eq!(found.coming_up(), coming_up, "{found:?}");
    }
}

/// Every kind of link atomos names, and one it does not.
fn any_kind() -> impl Strategy<Value = KernelKind> {
    prop_oneof![
        Just(KernelKind::Device),
        Just(KernelKind::Veth),
        Just(KernelKind::Bond { mode: None }),
        any::<u16>().prop_map(|id| KernelKind::Vlan { id }),
        Just(KernelKind::Bridge {
            vlan_filtering: None,
            link_local_learning: None,
        }),
        Just(KernelKind::Dummy),
        Just(KernelKind::Macvlan { mode: None }),
        Just(KernelKind::Wireguard),
        "[a-z]{1,8}".prop_map(KernelKind::Other),
    ]
}

/// Every operational state the kernel says (`IF_OPER_*`, `if.h`), and
/// one it may add.
fn any_state() -> impl Strategy<Value = State> {
    prop_oneof![
        Just(State::Unknown),
        Just(State::NotPresent),
        Just(State::Down),
        Just(State::LowerLayerDown),
        Just(State::Testing),
        Just(State::Dormant),
        Just(State::Up),
        (7_u8..=u8::MAX).prop_map(State::Other),
    ]
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-NETLINK-9. Technique: property. Oracle: the rule
    /// as REQ-NETLINK-9 states it, restated here: whether a kind keeps
    /// the unknown state is the kind table's, held to real links by
    /// atomos-testkit's `tests/card.rs`, not this property's.
    /// Property: over every kind, state, carrier and flag, a link
    /// transmits exactly where the rule says -- up, its carrier on, its
    /// state `IF_OPER_UP`, or `IF_OPER_UNKNOWN` on a kind that keeps it
    /// (`operstates.rst`: a state no driver set is to be used) -- a link
    /// is never both transmitting and coming up, and a link coming up
    /// is one whose carrier the link watch has yet to turn into a
    /// state: up, its carrier on, not dormant, under test or absent.
    #[test]
    fn a_link_transmits_exactly_where_the_rule_says(
        kind in any_kind(),
        state in any_state(),
        up in any::<bool>(),
        carrier in any::<bool>(),
    ) {
        let found = of(kind.clone(), up, carrier, state);
        let documented = match state {
            State::Up => true,
            State::Unknown => !kind.states_its_operation(),
            _ => false,
        };
        prop_assert_eq!(found.transmits(), up && carrier && documented);
        prop_assert!(!(found.transmits() && found.coming_up()));
        let settled = matches!(
            state,
            State::Up | State::Dormant | State::Testing | State::NotPresent | State::Other(_)
        );
        prop_assert_eq!(
            found.coming_up(),
            up && carrier && !documented && !settled
        );
    }
}

/// Verifies: REQ-NETLINK-6. Technique: partition. Oracle: specification.
#[test]
fn a_link_that_is_down_has_no_carrier_whatever_the_attribute_says() {
    // Partition: up with its lower layer, up without, and down with
    // the attribute on -- the case `IFLA_CARRIER` alone would call a
    // carrier (rtnetlink(7)); the flag `IFF_LOWER_UP` is the one word.
    let carrier = |flags: LinkFlags, attribute: u8| {
        let mut message = named("eth0", vec![LinkAttribute::Carrier(attribute)]);
        message.header.flags = flags;
        link(&message).expect("a link").carrier
    };
    assert!(carrier(LinkFlags::Up | LinkFlags::LowerUp, 1));
    assert!(!carrier(LinkFlags::Up, 0));
    assert!(!carrier(LinkFlags::empty(), 1), "down, the attribute on");
}

/// Verifies: REQ-NETLINK-6. Technique: boundary. Oracle: specification
/// (`inet_set_link_af`, which sets each attribute of `IFLA_INET_CONF`
/// it is given by its number, nought as any other).
/// A request that sets a link's IPv4 settings says each, its value of
/// nought included, by its number in a nested `IFLA_INET_CONF`, in a
/// `RTM_SETLINK` of the link's index, and nothing else.
#[test]
fn the_request_for_a_link_s_ipv4_settings_says_each_by_its_number() {
    let request = set_inet(
        7,
        &[
            (InetSetting::SendRedirects, 0),
            (InetSetting::PromoteSecondaries, 1),
        ],
    )
    .expect("written");
    let RouteNetlinkMessage::SetLink(message) = request else {
        panic!("a link set: {request:?}");
    };
    assert_eq!(message.header.index, 7);
    let [LinkAttribute::AfSpecUnspec(families)] = message.attributes.as_slice() else {
        panic!("one attribute: {:?}", message.attributes);
    };
    let [AfSpecUnspec::Inet(inet)] = families.as_slice() else {
        panic!("the IPv4 family alone: {families:?}");
    };
    let [AfSpecInet::Other(nested)] = inet.as_slice() else {
        panic!("one attribute: {inet:?}");
    };
    assert_eq!(nested.kind(), 1 | 0x8000, "IFLA_INET_CONF, nested");
    let mut value = vec![0; nested.value_len()];
    nested.emit_value(&mut value);
    let said: Vec<(u16, u32)> = crate::attributes::read(&value)
        .expect("attributes")
        .iter()
        .map(|attribute| (attribute.kind, attribute.u32().expect("a word")))
        .collect();
    assert_eq!(said, [(6, 0), (20, 1)]);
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

/// Verifies: REQ-NETLINK-6. Technique: partition. Oracle: specification
/// (`linux/ip.h`'s `IPV4_DEVCONF_*`, and the sysctl's names).
/// A link's IPv4 configuration is read as each setting atomos writes
/// per link, each by its own field of `IFLA_INET_CONF` -- the field the
/// kernel numbers it by, as the request that writes it numbers it --;
/// a link whose IPv4 family says no configuration has none.
#[test]
fn a_link_s_ipv4_configuration_says_each_setting_written_per_link() {
    let mut conf = InetDevConf::default();
    conf.proxy_arp = 1;
    conf.proxy_arp_pvlan = 2;
    conf.accept_redirects = 3;
    conf.secure_redirects = 4;
    conf.send_redirects = 5;
    conf.rp_filter = 6;
    conf.promote_secondaries = 7;
    conf.ignore_routes_with_linkdown = 8;
    conf.forwarding = 99;
    let families = vec![
        AfSpecUnspec::Inet6(vec![AfSpecInet6::Other(DefaultNla::new(99, Vec::new()))]),
        AfSpecUnspec::Inet(vec![
            AfSpecInet::Other(DefaultNla::new(99, Vec::new())),
            AfSpecInet::DevConf(conf),
        ]),
    ];
    let inet = link(&named("eth0", vec![LinkAttribute::AfSpecUnspec(families)]))
        .expect("a link")
        .inet
        .expect("an IPv4 configuration");
    let read: Vec<(u16, &str, u32)> = inet
        .iter()
        .map(|(setting, value)| (setting.number(), setting.word(), *value))
        .collect();
    assert_eq!(
        read,
        [
            (3, "proxy_arp", 1),
            (4, "accept_redirects", 3),
            (5, "secure_redirects", 4),
            (6, "send_redirects", 5),
            (8, "rp_filter", 6),
            (20, "promote_secondaries", 7),
            (25, "proxy_arp_pvlan", 2),
            (29, "ignore_routes_with_linkdown", 8),
        ]
    );
    assert_eq!(InetSetting::ALL.len(), inet.len(), "every setting, once");
    assert_eq!(InetSetting::RpFilter.to_string(), "rp_filter");
    let silent = vec![AfSpecUnspec::Inet(vec![AfSpecInet::Other(
        DefaultNla::new(99, Vec::new()),
    )])];
    assert_eq!(
        link(&named("eth0", vec![LinkAttribute::AfSpecUnspec(silent)]))
            .expect("a link")
            .inet,
        None
    );
}

/// Verifies: REQ-NETLINK-6. Technique: partition. Oracle: specification.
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
            vlan_filtering: None,
            link_local_learning: None,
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

/// Verifies: REQ-NETLINK-6. Technique: partition. Oracle: specification.
#[test]
fn data_the_plan_has_no_word_for_reads_as_unsaid() {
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
            vlan_filtering: None,
            link_local_learning: None,
        }
    );
    assert_eq!(
        kind(vec![
            LinkInfo::Kind(InfoKind::MacVlan),
            LinkInfo::Data(InfoData::MacVlan(vec![InfoMacVlan::Mode(
                MacVlanMode::Passthrough
            )])),
        ]),
        KernelKind::Macvlan {
            mode: Some(MacvlanMode::Passthru)
        },
        "the link of a network untagged on a port of VLANs"
    );
    assert_eq!(
        kind(vec![
            LinkInfo::Kind(InfoKind::MacVlan),
            LinkInfo::Data(InfoData::MacVlan(vec![
                InfoMacVlan::MacAddrCount(0),
                InfoMacVlan::Mode(MacVlanMode::Source),
            ])),
        ]),
        KernelKind::Macvlan { mode: None },
        "a mode the plan has no word for"
    );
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
            vlan_filtering: None,
            link_local_learning: None,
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

/// Verifies: REQ-NETLINK-6. Technique: partition, boundary. Oracle: specification.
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
    assert_eq!(address(&message), None, "a family that is no IP family");
}

/// Verifies: REQ-NETLINK-6. Technique: decision-table. Oracle: specification.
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

/// Verifies: REQ-NETLINK-6. Technique: partition, boundary. Oracle: specification.
#[test]
fn routes_of_every_type_are_read_and_of_no_ip_family_passed_over() {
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
    message.attributes = vec![RouteAttribute::Via(RouteVia::Packet(vec![1, 2]))];
    assert_eq!(
        route(&message).map(|route| route.gateway),
        Some(None),
        "a router of no IP family (`RTA_VIA` of a link layer) says none"
    );
    message.header.address_family = AddressFamily::Mpls;
    assert_eq!(route(&message), None, "a family that is no IP family");
}

/// A route of either family -- a default route among them --, through
/// a router of its own family or the other's (`RTA_VIA`) or on a link,
/// of any type, table, metric and maker, naming a congestion control or
/// none.
fn written_routes() -> impl Strategy<Value = KernelRoute> {
    (
        prop_oneof![
            any::<u32>().prop_map(|bits| IpAddr::V4(Ipv4Addr::from(bits))),
            any::<u128>().prop_map(|bits| IpAddr::V6(Ipv6Addr::from(bits))),
        ],
        0_u8..=128,
        (any::<bool>(), any::<bool>()),
        any::<Option<u32>>(),
        any::<(u32, u32, u8, u8)>(),
        prop_oneof![
            Just(None),
            "[!-~]{1,15}".prop_map(|name| Congestion::named(&name)),
        ],
    )
        .prop_filter_map(
            "a prefix of its family",
            |(
                address,
                length,
                (routed, crossed),
                link,
                (table, metric, protocol, kind),
                congestion,
            )| {
                let family = atomos_ip_address::Family::of(address);
                // A default route says no destination, and is read as
                // every address of its family.
                let destination = if length == 0 {
                    atomos_ip_address::Prefix::every(family)
                } else {
                    atomos_ip_address::Prefix::new(address, length).ok()?
                };
                // A router of the other family, at the same bits as far
                // as they go.
                let router = match (address, crossed) {
                    (IpAddr::V4(address), true) => {
                        IpAddr::V6(Ipv6Addr::from(u128::from(address.to_bits())))
                    }
                    (IpAddr::V6(address), true) => {
                        let low = address.to_bits() & u128::from(u32::MAX);
                        IpAddr::V4(Ipv4Addr::from(u32::try_from(low).unwrap_or_default()))
                    }
                    (address, false) => address,
                };
                Some(KernelRoute {
                    table,
                    destination,
                    gateway: routed.then_some(router),
                    link,
                    metric,
                    protocol,
                    kind,
                    congestion,
                })
            },
        )
}

/// A rule of either family that asks a table, by a whole mark or none,
/// passing over a prefix length or not, of any priority and maker.
fn written_rules() -> impl Strategy<Value = KernelRule> {
    (
        any::<bool>(),
        any::<(u32, u32, u8)>(),
        any::<Option<u32>>(),
        any::<Option<u8>>(),
    )
        .prop_map(
            |(inet, (priority, table, protocol), mark, suppress)| KernelRule {
                family: if inet { Family::Ipv4 } else { Family::Ipv6 },
                priority,
                table,
                mark,
                suppress_prefix_length: suppress,
                protocol,
            },
        )
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-NETLINK-6. Technique: property. Oracle: relation.
    /// A rule written is read back as it was, of the kind that asks a
    /// table by a whole mark at most: the writer and the reader are
    /// each other's inverse.
    #[test]
    fn a_rule_written_is_read_back_as_it_was(written in written_rules()) {
        prop_assert_eq!(
            rule(&super::rule_message(&written)),
            Some(ObservedRule::Marked(written))
        );
    }

    /// Verifies: REQ-NETLINK-6. Technique: property. Oracle: relation.
    /// A route written is read back as it was: the writer and the
    /// reader are each other's inverse.
    #[test]
    fn a_route_written_is_read_back_as_it_was(written in written_routes()) {
        prop_assert_eq!(u8::from(RouteType::Unicast), UNICAST);
        prop_assert_eq!(route(&route_message(&written)), Some(written));
    }
}

/// Verifies: REQ-NETLINK-6. Technique: partition. Oracle: specification
/// (rtnetlink(7): `RTA_METRICS` nests the route's metrics, `RTAX_CC_ALGO`
/// the congestion control's name).
#[test]
fn a_route_s_congestion_control_is_read_from_its_metrics_alone() {
    let mut message = RouteMessage::default();
    message.header.address_family = AddressFamily::Inet;
    assert_eq!(
        route(&message).expect("a route").congestion,
        None,
        "none said"
    );
    // Other metrics, and no congestion control among them.
    message
        .attributes
        .push(RouteAttribute::Metrics(vec![RouteMetric::Mtu(1400)]));
    assert_eq!(route(&message).expect("a route").congestion, None, "an MTU");
    message.attributes = vec![RouteAttribute::Metrics(vec![
        RouteMetric::Mtu(1400),
        RouteMetric::CcAlgo("bbr".to_owned()),
    ])];
    let read = route(&message).expect("a route").congestion;
    assert_eq!(read, Some(Congestion::BBR));
    assert_eq!(
        read.map(|congestion| congestion.to_string()).as_deref(),
        Some("bbr")
    );
    // A name no kernel registers is not one a route holds.
    message.attributes = vec![RouteAttribute::Metrics(vec![RouteMetric::CcAlgo(
        "a-name-of-sixteen".to_owned(),
    )])];
    assert_eq!(route(&message).expect("a route").congestion, None);
}

/// Verifies: REQ-NETLINK-6. Technique: boundary. Oracle: specification
/// (`TCP_CA_NAME_MAX`, 16 bytes with the zero that ends a name).
#[test]
fn a_congestion_control_s_name_is_one_to_fifteen_bytes() {
    assert_eq!(Congestion::named(""), None);
    let longest = "abcdefghijklmno";
    assert_eq!(longest.len(), LONGEST_CONGESTION_NAME);
    assert_eq!(
        Congestion::named(longest).map(|named| named.bytes().to_vec()),
        Some(longest.as_bytes().to_vec())
    );
    assert_eq!(Congestion::named("abcdefghijklmnop"), None);
    assert_eq!(
        Congestion::named("b").map(|named| named.bytes().len()),
        Some(1)
    );
    // Shown as the kernel holds it, any byte that is no printable ASCII
    // escaped, and as itself in a test's report.
    let named = Congestion::named("bbr\u{e9}").expect("a name of five bytes");
    assert_eq!(named.to_string(), "bbr\\xc3\\xa9");
    assert_eq!(format!("{named:?}"), "Congestion(bbr\\xc3\\xa9)");
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-NETLINK-6. Technique: property. Oracle: invariant
    /// (a name held is the name given, byte for byte).
    #[test]
    fn every_name_of_one_to_fifteen_bytes_is_held_as_it_is(name in "[ -~]{1,15}") {
        let held = Congestion::named(&name).expect("a name within the bound");
        prop_assert_eq!(held.bytes(), name.as_bytes());
        prop_assert_eq!(Congestion::named(&name), Some(held));
    }
}

/// Verifies: REQ-NETLINK-6. Technique: partition. Oracle: specification.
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
    let Some(ObservedRule::Marked(read)) = rule(&message) else {
        panic!("a rule that asks a table by no mark");
    };
    assert_eq!(read.table, 254);
    assert_eq!(read.priority, 0);
    assert_eq!(read.suppress_prefix_length, None, "-1 passes over nothing");
    assert_eq!(read.protocol, 0);
    // `fwmark 0/0xffffffff`: the kernel says the mask, and no mark of
    // nought; a rule that says neither selects by no mark.
    assert_eq!(read.mark, Some(0));
    message
        .attributes
        .retain(|attribute| !matches!(attribute, RuleAttribute::FwMask(_)));
    let Some(ObservedRule::Marked(unmarked)) = rule(&message) else {
        panic!("a rule that asks a table by no mark");
    };
    assert_eq!(unmarked.mark, None);
    message.attributes.push(RuleAttribute::FwMark(0x10));
    message.attributes.push(RuleAttribute::FwMask(u32::MAX));
    let Some(ObservedRule::Marked(marked)) = rule(&message) else {
        panic!("a rule that asks a table by a whole mark");
    };
    assert_eq!(marked.mark, Some(0x10));
    message.header.family = AddressFamily::Unspec;
    assert_eq!(rule(&message), None);
}

/// Verifies: REQ-NETLINK-6. Technique: partition. Oracle: specification.
#[test]
fn a_rule_that_selects_by_more_than_a_mark_is_said_as_wider() {
    let plain = || {
        let mut message = RuleMessage::default();
        message.header.family = AddressFamily::Inet;
        message.header.action = RuleAction::ToTable;
        message.attributes = vec![
            RuleAttribute::Priority(1001),
            RuleAttribute::Table(1001),
            RuleAttribute::Protocol(RouteProtocol::Other(167)),
        ];
        message
    };
    assert_eq!(
        rule(&plain()),
        Some(ObservedRule::Marked(KernelRule {
            family: Family::Ipv4,
            priority: 1001,
            table: 1001,
            mark: None,
            suppress_prefix_length: None,
            protocol: 167,
        }))
    );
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
        RuleAttribute::SuppressIfGroup(2),
        RuleAttribute::UidRange(RuleUidRange {
            start: 1000,
            end: 1999,
        }),
        RuleAttribute::IpProtocol(IpProtocol::Tcp),
        RuleAttribute::SourcePortRange(RulePortRange {
            start: 1024,
            end: 2047,
        }),
        RuleAttribute::DestinationPortRange(RulePortRange { start: 53, end: 53 }),
        RuleAttribute::Realm(RouteRealm {
            source: 1,
            destination: 2,
        }),
        // FRA_DSCP (25), which this reader does not know.
        RuleAttribute::Other(DefaultNla::new(25, vec![10])),
    ] {
        let mut message = plain();
        message.attributes.push(attribute);
        changed.push(message);
    }
    for message in changed {
        assert_eq!(
            rule(&message),
            Some(ObservedRule::Wider(WiderRule {
                family: Family::Ipv4,
                priority: 1001,
                protocol: 167,
            })),
            "{message:?}"
        );
    }
}

/// One way a rule selects by more than a whole mark, or does other than
/// ask a table (rtnetlink(7)'s `fib_rule_hdr`, `FRA_*`): in its header,
/// or an attribute of each selector the kernel may say.
fn widening() -> impl Strategy<Value = Widening> {
    prop_oneof![
        1 => prop_oneof![
            Just(RuleAction::Goto),
            Just(RuleAction::Blackhole),
            Just(RuleAction::Unreachable),
            Just(RuleAction::Prohibit),
        ]
        .prop_map(Widening::Action),
        1 => Just(Widening::Inverted),
        1 => (1u8..=128).prop_map(Widening::SourceLength),
        1 => (1u8..=128).prop_map(Widening::DestinationLength),
        1 => (1u8..=255).prop_map(Widening::TypeOfService),
        // Each of the fifteen attributes about as often as each way
        // the header departs.
        15 => prop_oneof![
            any::<u32>().prop_map(|address| RuleAttribute::Source(IpAddr::V4(address.into()))),
            any::<u32>()
                .prop_map(|address| RuleAttribute::Destination(IpAddr::V4(address.into()))),
            "[a-z]{1,8}".prop_map(RuleAttribute::Iifname),
            "[a-z]{1,8}".prop_map(RuleAttribute::Oifname),
            any::<u32>().prop_map(RuleAttribute::Goto),
            any::<u64>().prop_map(RuleAttribute::TunId),
            Just(RuleAttribute::L3MDev(true)),
            (0..u32::MAX).prop_map(RuleAttribute::FwMask),
            any::<u32>().prop_map(RuleAttribute::SuppressIfGroup),
            (any::<u32>(), any::<u32>())
                .prop_map(|(start, end)| RuleAttribute::UidRange(RuleUidRange { start, end })),
            any::<u8>().prop_map(|number| RuleAttribute::IpProtocol(IpProtocol::from(number))),
            (any::<u16>(), any::<u16>()).prop_map(|(start, end)| {
                RuleAttribute::SourcePortRange(RulePortRange { start, end })
            }),
            (any::<u16>(), any::<u16>()).prop_map(|(start, end)| {
                RuleAttribute::DestinationPortRange(RulePortRange { start, end })
            }),
            (any::<u16>(), any::<u16>()).prop_map(|(source, destination)| {
                RuleAttribute::Realm(RouteRealm {
                    source,
                    destination,
                })
            }),
            // Numbers past the last attribute this reader knows
            // (`FRA_DPORT_RANGE`, 24): `FRA_DSCP` and what comes after.
            (25u16..64).prop_map(|kind| RuleAttribute::Other(DefaultNla::new(kind, vec![1]))),
        ]
        .prop_map(Widening::Attribute),
    ]
}

/// How a generated rule departs from the Network Manager's kind.
#[derive(Debug, Clone)]
enum Widening {
    Action(RuleAction),
    Inverted,
    SourceLength(u8),
    DestinationLength(u8),
    TypeOfService(u8),
    Attribute(RuleAttribute),
}

/// What a rule of the Network Manager's kind says, as the kernel says
/// it: its family, priority, table in the header and as an attribute,
/// mark (with its whole mask, or the mask alone for mark 0), the
/// longest prefix it passes over and its maker.
type Marked = (bool, u32, u8, u32, Option<u32>, bool, u32, u8);

fn marked() -> impl Strategy<Value = Marked> {
    (
        any::<bool>(),
        any::<u32>(),
        any::<u8>(),
        any::<u32>(),
        proptest::option::of(any::<u32>()),
        any::<bool>(),
        prop_oneof![Just(u32::MAX), 0u32..=128],
        any::<u8>(),
    )
}

/// The rule message `marked` says, `widening` applied where there is
/// one, its attribute at `place` among the others.
fn rule_message(
    (inet, priority, header_table, table, mark, masked, suppress, maker): Marked,
    widening: Option<Widening>,
    place: proptest::sample::Index,
) -> RuleMessage {
    let mut message = RuleMessage::default();
    message.header.family = if inet {
        AddressFamily::Inet
    } else {
        AddressFamily::Inet6
    };
    message.header.action = RuleAction::ToTable;
    message.header.table = header_table;
    message.attributes = vec![
        RuleAttribute::Priority(priority),
        RuleAttribute::Table(table),
        RuleAttribute::SuppressPrefixLen(suppress),
        RuleAttribute::Protocol(RouteProtocol::from(maker)),
    ];
    if let Some(mark) = mark {
        message.attributes.push(RuleAttribute::FwMark(mark));
    }
    if mark.is_some() || masked {
        message.attributes.push(RuleAttribute::FwMask(u32::MAX));
    }
    match widening {
        None => {}
        Some(Widening::Action(action)) => message.header.action = action,
        Some(Widening::Inverted) => message.header.flags = RuleFlags::Invert,
        Some(Widening::SourceLength(length)) => message.header.src_len = length,
        Some(Widening::DestinationLength(length)) => message.header.dst_len = length,
        Some(Widening::TypeOfService(tos)) => message.header.tos = tos,
        Some(Widening::Attribute(attribute)) => {
            let at = place.index(message.attributes.len() + 1);
            message.attributes.insert(at, attribute);
        }
    }
    message
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-NETLINK-6. Technique: property. Oracle: specification.
    /// Property: every rule of an IP family the kernel says is read,
    /// never missing -- of the Network Manager's kind, with every
    /// selector it has, exactly where it asks a table by a whole mark
    /// at most, and otherwise said to select by more --, with the
    /// family, priority and maker its message says (rtnetlink(7)'s
    /// `fib_rule_hdr`, `FRA_PRIORITY`, `FRA_PROTOCOL`, `FRA_FWMARK` and
    /// `FRA_FWMASK` as `fib_nl_fill_rule` writes them). Half the cases
    /// are of the kind, half depart from it in one way each.
    #[test]
    fn every_rule_the_kernel_holds_is_read_with_its_selectors_or_said_wider(
        said in marked(),
        widening in proptest::option::of(widening()),
        place in any::<proptest::sample::Index>(),
    ) {
        let (inet, priority, _, table, mark, masked, suppress, maker) = said;
        let family = if inet { Family::Ipv4 } else { Family::Ipv6 };
        let message = rule_message(said, widening.clone(), place);
        let Some(read) = rule(&message) else {
            return Err(TestCaseError::fail(format!(
                "a rule of an IP family missing: {message:?}"
            )));
        };
        match (read, widening) {
            (ObservedRule::Marked(read), None) => {
                prop_assert_eq!(read, KernelRule {
                    family,
                    priority,
                    table,
                    mark: mark.or(masked.then_some(0)),
                    suppress_prefix_length: u8::try_from(suppress).ok(),
                    protocol: maker,
                });
            }
            (ObservedRule::Wider(read), Some(_)) => {
                prop_assert_eq!(read, WiderRule { family, priority, protocol: maker });
            }
            (read, widening) => {
                return Err(TestCaseError::fail(format!(
                    "{message:?} departs by {widening:?} and reads as {read:?}"
                )));
            }
        }
        // Read with the other dumps, each rule once.
        let messages = [
            RouteNetlinkMessage::NewRule(message.clone()),
            RouteNetlinkMessage::NewRule(message),
        ];
        prop_assert_eq!(observed(messages.iter()).rules.len(), 2);
    }
}

/// Verifies: REQ-NETLINK-6. Technique: partition. Oracle: specification.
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
    assert_eq!(read.link("lo").map(|link| link.index), Some(2));
    assert_eq!(read.indexed(2).map(|link| link.name.as_str()), Some("lo"));
    assert_eq!(read.link("gone"), None, "a link taken away is none");
    assert_eq!(read.indexed(3), None);
    assert_eq!(read.addresses.len(), 1);
    assert_eq!(read.routes.len(), 1);
    assert_eq!(read.rules.len(), 1);
}

/// Verifies: REQ-NETLINK-6. Technique: partition. Oracle: specification.
#[test]
fn a_neighbour_reads_with_its_link_layer_address_where_it_has_one() {
    // Specification: rtnetlink(7)'s `ndmsg` and `NDA_DST`, `NDA_LLADDR`.
    let mut message = NeighbourMessage::default();
    message.header.family = AddressFamily::Inet6;
    message.header.ifindex = 4;
    message.header.state = NeighbourState::Reachable;
    message.attributes = vec![
        NeighbourAttribute::Destination(NeighbourAddress::Inet6(Ipv6Addr::new(
            0xfe80, 0, 0, 0, 0, 0, 0, 1,
        ))),
        NeighbourAttribute::LinkLayerAddress(vec![2, 0, 0, 0, 0, 1]),
        NeighbourAttribute::Probes(3),
    ];
    assert_eq!(
        neighbour(&message),
        Some(KernelNeighbour {
            link: 4,
            address: "fe80::1".parse().expect("an address"),
            link_layer: Some(vec![2, 0, 0, 0, 0, 1]),
            state: NeighbourState::Reachable,
        })
    );
    // One still being resolved has no link-layer address yet.
    message.header.family = AddressFamily::Inet;
    message.header.state = NeighbourState::Incomplete;
    message.attributes = vec![NeighbourAttribute::Destination(NeighbourAddress::Inet(
        Ipv4Addr::new(192, 0, 2, 1),
    ))];
    let resolving = neighbour(&message).expect("a neighbour");
    assert_eq!(resolving.address, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
    assert_eq!(resolving.link_layer, None);
    assert_eq!(resolving.state, NeighbourState::Incomplete);
}

/// Verifies: REQ-NETLINK-6. Technique: partition. Oracle: specification.
#[test]
fn a_neighbour_of_no_ip_family_or_without_an_address_is_none() {
    let mut message = NeighbourMessage::default();
    message.header.family = AddressFamily::Bridge;
    message.attributes = vec![NeighbourAttribute::LinkLayerAddress(vec![2, 0, 0, 0, 0, 1])];
    assert_eq!(neighbour(&message), None, "a bridge's forwarding entry");
    message.header.family = AddressFamily::Inet;
    assert_eq!(neighbour(&message), None, "no IP address");
    message.attributes = vec![NeighbourAttribute::Destination(NeighbourAddress::Other(
        vec![1, 2],
    ))];
    assert_eq!(neighbour(&message), None, "an address of no IP family");
    // A neighbour message says nothing of the four dumps' objects.
    assert_eq!(
        observed([RouteNetlinkMessage::NewNeighbour(message)].iter()),
        super::Observed::default()
    );
}

/// Verifies: REQ-NETLINK-3, REQ-NETLINK-6. Technique: partition. Oracle: specification.
/// The fuzz target's seeds read as the kernel's answers they stand
/// for, so that its runs start from what the kernel says -- a route's
/// congestion control among them.
#[test]
fn the_fuzzers_seeds_are_read() {
    let seed = |name: &str| {
        let datagram = std::fs::read(format!(
            "{}/../../fuzz/corpus/read_route_netlink/{name}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .expect("a seed");
        // The seeds answer request 1, the first a socket makes.
        let mut answer = Requests::default()
            .framed(RouteNetlinkMessage::GetLink(LinkMessage::default()), 0)
            .answer();
        let mut messages = Vec::new();
        let outcome = answer.read(&datagram, |message| messages.push(message));
        (outcome, observed(messages.iter()))
    };
    let (outcome, links) = seed("links.bin");
    assert_eq!(outcome.expect("read"), Heard::Dumped);
    assert_eq!(links.link("lan_a").map(|link| link.master), Some(Some(7)));
    let (_, addresses) = seed("addresses.bin");
    assert!(addresses.addresses[0].failed);
    let (_, routes) = seed("routes-and-rules.bin");
    assert_eq!((routes.routes.len(), routes.rules.len()), (1, 1));
    // A name of fifteen bytes is held; one of sixteen, more than the
    // kernel's `TCP_CA_NAME_MAX` holds, is none, the route read still.
    let (outcome, named) = seed("routes-naming-congestion.bin");
    assert_eq!(outcome.expect("read"), Heard::Dumped);
    assert_eq!(
        named
            .routes
            .iter()
            .map(|route| (route.destination.to_string(), route.table, route.congestion))
            .collect::<Vec<_>>(),
        [
            (
                "0.0.0.0/0".to_owned(),
                1001,
                Congestion::named("abcdefghijklmno")
            ),
            ("198.51.100.0/24".to_owned(), 1001, None),
        ]
    );
    let (outcome, _) = seed("refused.bin");
    assert_eq!(outcome.expect_err("refused").errno(), Some(17));
}

/// A link that is a port of a bridge, with `data` as its port's.
fn ported(data: Vec<InfoBridgePort>) -> LinkMessage {
    let mut message = LinkMessage::default();
    message.header.index = 5;
    message
        .attributes
        .push(LinkAttribute::IfName("lan_a".to_owned()));
    message.attributes.push(LinkAttribute::LinkInfo(vec![
        LinkInfo::Kind(InfoKind::Veth),
        LinkInfo::PortKind(InfoPortKind::Bridge),
        LinkInfo::PortData(InfoPortData::BridgePort(data)),
    ]));
    message
}

/// Verifies: REQ-NETLINK-26. Technique: partition. Oracle: specification.
/// A port's flags are read where its master is a bridge, each as said;
/// a link of no bridge has none, and a bond's member is no bridge's port.
#[test]
fn a_bridge_port_s_flags_are_read_where_it_is_one() {
    let port = link(&ported(vec![
        InfoBridgePort::Learning(false),
        InfoBridgePort::UnicastFlood(true),
        InfoBridgePort::MulticastFlood(false),
        InfoBridgePort::BroadcastFlood(true),
        InfoBridgePort::Isolated(true),
        InfoBridgePort::Locked(true),
        InfoBridgePort::Mab(false),
        InfoBridgePort::NeighSupress(true),
        InfoBridgePort::MulticastMaxGroups(64),
        InfoBridgePort::FastLeave(true),
        InfoBridgePort::Cost(100),
    ]))
    .expect("a link");
    assert_eq!(
        port.port,
        Some(BridgePort {
            learning: Some(false),
            unicast_flood: Some(true),
            multicast_flood: Some(false),
            broadcast_flood: Some(true),
            isolated: Some(true),
            locked: Some(true),
            mab: Some(false),
            neighbour_suppression: Some(true),
            multicast_groups_most: Some(64),
            fast_leave: Some(true),
        })
    );
    assert_eq!(port.kind, KernelKind::Veth);
    assert_eq!(
        link(&ported(vec![])).expect("a link").port,
        Some(BridgePort::default())
    );
    let mut bonded = ported(vec![]);
    bonded.attributes[1] = LinkAttribute::LinkInfo(vec![LinkInfo::PortKind(InfoPortKind::Bond)]);
    assert_eq!(link(&bonded).expect("a link").port, None);
    let mut data_alone = ported(vec![]);
    data_alone.attributes[1] =
        LinkAttribute::LinkInfo(vec![LinkInfo::PortData(InfoPortData::BridgePort(vec![
            InfoBridgePort::Learning(true),
        ]))]);
    assert_eq!(link(&data_alone).expect("a link").port, None);
}

/// Verifies: REQ-NETLINK-26. Technique: partition. Oracle: specification.
/// Setting a port's flags: `RTM_NEWLINK` of the port with the bridge's
/// port data, the flags said and no other.
#[test]
fn a_bridge_port_s_flags_are_set_by_its_port_data() {
    let flags = BridgePort {
        learning: Some(false),
        isolated: Some(true),
        multicast_groups_most: Some(8),
        ..BridgePort::default()
    };
    let RouteNetlinkMessage::NewLink(message) = set_bridge_port(5, &flags) else {
        panic!("RTM_NEWLINK");
    };
    assert_eq!(message.header.index, 5);
    assert_eq!(
        message.attributes,
        [LinkAttribute::LinkInfo(vec![
            LinkInfo::PortKind(InfoPortKind::Bridge),
            LinkInfo::PortData(InfoPortData::BridgePort(vec![
                InfoBridgePort::Learning(false),
                InfoBridgePort::Isolated(true),
                InfoBridgePort::MulticastMaxGroups(8),
            ])),
        ])]
    );
    // What is set is read back as set.
    let mut back = message.clone();
    back.attributes
        .push(LinkAttribute::IfName("lan_a".to_owned()));
    assert_eq!(link(&back).expect("a link").port, Some(flags));
    let every = BridgePort {
        learning: Some(true),
        unicast_flood: Some(true),
        multicast_flood: Some(true),
        broadcast_flood: Some(true),
        isolated: Some(true),
        locked: Some(true),
        mab: Some(true),
        neighbour_suppression: Some(true),
        multicast_groups_most: Some(1),
        fast_leave: Some(true),
    };
    let RouteNetlinkMessage::NewLink(mut message) = set_bridge_port(5, &every) else {
        panic!("RTM_NEWLINK");
    };
    message
        .attributes
        .push(LinkAttribute::IfName("lan_a".to_owned()));
    assert_eq!(link(&message).expect("a link").port, Some(every));
}

/// A message of the bridge family's dump with `infos`.
fn bridged(infos: &[(BridgeVlanInfoFlags, u16)]) -> LinkMessage {
    let mut message = LinkMessage::default();
    message.header.interface_family = AddressFamily::Bridge;
    message.header.index = 5;
    message.attributes.push(LinkAttribute::AfSpecBridge(
        infos
            .iter()
            .map(|(flags, vid)| {
                AfSpecBridge::VlanInfo(BridgeVlanInfo {
                    flags: *flags,
                    vid: *vid,
                })
            })
            .collect(),
    ));
    message
}

/// Verifies: REQ-NETLINK-26. Technique: partition, boundary. Oracle: specification.
/// A port's VLANs, one by one and in ranges, each with its PVID and
/// untagged flags; a range that does not close, or opens within
/// another, or runs backwards, is refused as malformed.
#[test]
fn a_port_s_vlans_are_read_one_by_one_and_in_ranges() {
    use BridgeVlanInfoFlags as F;
    let vlans = port_vlans(&bridged(&[
        (F::Pvid | F::Untagged, 1),
        (F::RangeBegin, 10),
        (F::RangeEnd, 12),
        (F::Untagged | F::RangeBegin, 20),
        (F::Untagged | F::RangeEnd, 20),
    ]))
    .expect("well formed")
    .expect("a port's");
    assert_eq!(vlans.index, 5);
    let tagged = VlanMembership::default();
    let untagged = VlanMembership {
        pvid: false,
        untagged: true,
    };
    assert_eq!(
        vlans.vlans,
        BTreeMap::from([
            (
                1,
                VlanMembership {
                    pvid: true,
                    untagged: true
                }
            ),
            (10, tagged),
            (11, tagged),
            (12, tagged),
            (20, untagged),
        ])
    );
    for broken in [
        &[(F::RangeBegin, 10)][..],
        &[(F::RangeEnd, 10)],
        &[(F::RangeBegin, 10), (F::RangeBegin, 11), (F::RangeEnd, 12)],
        &[(F::RangeBegin, 10), (F::empty(), 11)],
        &[(F::RangeBegin, 12), (F::RangeEnd, 10)],
    ] {
        assert_eq!(port_vlans(&bridged(broken)), Err(Malformed), "{broken:?}");
    }
    let mut unspec = bridged(&[(F::empty(), 1)]);
    unspec.header.interface_family = AddressFamily::Unspec;
    assert_eq!(
        port_vlans(&unspec),
        Ok(None),
        "no message of the bridge family"
    );
    let mut other = bridged(&[]);
    other
        .attributes
        .push(LinkAttribute::IfName("br0".to_owned()));
    other
        .attributes
        .push(LinkAttribute::AfSpecBridge(vec![AfSpecBridge::Mode(
            netlink_packet_route::link::BridgeMode::Vepa,
        )]));
    assert_eq!(
        port_vlans(&other).map(|port| port.map(|port| port.vlans.len())),
        Ok(Some(0))
    );
}

/// Verifies: REQ-NETLINK-26. Technique: partition. Oracle: specification.
/// The dump of the bridge family asks the VLANs in ranges; a VLAN is
/// added by `RTM_SETLINK` and taken away by `RTM_DELLINK` of the
/// bridge family, to the bridge's own where asked (`BRIDGE_FLAGS_SELF`).
#[test]
fn the_vlans_are_dumped_added_and_taken_away_in_the_bridge_family() {
    let RouteNetlinkMessage::GetLink(dump) = bridge_vlans() else {
        panic!("RTM_GETLINK");
    };
    assert_eq!(dump.header.interface_family, AddressFamily::Bridge);
    assert_eq!(
        dump.attributes,
        [LinkAttribute::ExtMask(vec![
            LinkExtentMask::BrvlanCompressed
        ])]
    );
    let pvid = VlanMembership {
        pvid: true,
        untagged: true,
    };
    let table = BTreeMap::from([(7, pvid), (8, VlanMembership::default())]);
    let RouteNetlinkMessage::SetLink(added) = add_vlans(5, &table, false) else {
        panic!("RTM_SETLINK");
    };
    assert_eq!(
        (added.header.interface_family, added.header.index),
        (AddressFamily::Bridge, 5)
    );
    assert_eq!(
        port_vlans(&added).map(|port| port.map(|port| port.vlans)),
        Ok(Some(table))
    );
    let RouteNetlinkMessage::SetLink(own) =
        add_vlans(3, &BTreeMap::from([(7, VlanMembership::default())]), true)
    else {
        panic!("RTM_SETLINK");
    };
    assert_eq!(
        own.attributes,
        [LinkAttribute::AfSpecBridge(vec![
            AfSpecBridge::Flags(BridgeFlag::LowerDev),
            AfSpecBridge::VlanInfo(BridgeVlanInfo {
                flags: BridgeVlanInfoFlags::empty(),
                vid: 7
            }),
        ])]
    );
    let RouteNetlinkMessage::DelLink(removed) =
        remove_vlans(5, &std::collections::BTreeSet::from([7, 9]), false)
    else {
        panic!("RTM_DELLINK");
    };
    assert_eq!(
        port_vlans(&removed).map(|port| port.map(|port| port.vlans)),
        Ok(Some(BTreeMap::from([
            (7, VlanMembership::default()),
            (9, VlanMembership::default())
        ])))
    );
}

/// Verifies: REQ-NETLINK-26. Technique: partition. Oracle: specification.
/// Decided by: `rtnetlink.h`, the bridge's `br_changelink`. A bridge's learning
/// of link-local sources set alone -- `IFLA_BR_MULTI_BOOLOPT` with
/// `BR_BOOLOPT_NO_LL_LEARN` alone in its mask, no filtering by VLAN said, so
/// that the bridge keeps its own -- and read back as the bridge's kind says it.
#[test]
fn a_bridge_s_link_local_learning_is_set_alone() {
    let no_learning = BridgeBooleanOptionFlags::NoLinkLocalLearn;
    for learning in [false, true] {
        let mut message = LinkMessage::default();
        message.header.index = 4;
        message.attributes = vec![LinkAttribute::LinkInfo(vec![
            LinkInfo::Kind(InfoKind::Bridge),
            LinkInfo::Data(InfoData::Bridge(vec![InfoBridge::MultiBoolOpt(
                BridgeBooleanOptions {
                    value: if learning {
                        BridgeBooleanOptionFlags::empty()
                    } else {
                        no_learning
                    },
                    mask: no_learning,
                },
            )])),
        ])];
        assert_eq!(
            set_link_local_learning(4, learning),
            RouteNetlinkMessage::NewLink(message.clone())
        );
        message
            .attributes
            .push(LinkAttribute::IfName("lab".to_owned()));
        assert_eq!(
            link(&message).expect("a link").kind,
            KernelKind::Bridge {
                vlan_filtering: None,
                link_local_learning: Some(learning),
            }
        );
    }
}

/// Verifies: REQ-NETLINK-26. Technique: partition. Oracle: specification
/// (`rtnetlink.h`, the bridge's `br_changelink`). A bridge's filtering by
/// VLAN set by `RTM_NEWLINK` of the bridge with its kind and
/// `IFLA_BR_VLAN_FILTERING`, read back as the bridge's kind says it; a
/// message of the bridge family's dump is no link, and the VLANs it says
/// are its port's, found by the port's index.
#[test]
fn a_bridge_s_filtering_is_set_by_its_data_and_its_ports_vlans_are_found_by_index() {
    let no_learning = BridgeBooleanOptionFlags::NoLinkLocalLearn;
    for (on, learning) in [(false, false), (true, false), (false, true), (true, true)] {
        let mut message = LinkMessage::default();
        message.header.index = 4;
        message.attributes = vec![LinkAttribute::LinkInfo(vec![
            LinkInfo::Kind(InfoKind::Bridge),
            LinkInfo::Data(InfoData::Bridge(vec![
                InfoBridge::VlanFiltering(on),
                InfoBridge::MultiBoolOpt(BridgeBooleanOptions {
                    value: if learning {
                        BridgeBooleanOptionFlags::empty()
                    } else {
                        no_learning
                    },
                    mask: no_learning,
                }),
            ])),
        ])];
        assert_eq!(
            set_bridge(4, on, learning),
            RouteNetlinkMessage::NewLink(message.clone())
        );
        message
            .attributes
            .push(LinkAttribute::IfName("lab".to_owned()));
        assert_eq!(
            link(&message).expect("a link").kind,
            KernelKind::Bridge {
                vlan_filtering: Some(on),
                link_local_learning: Some(learning),
            }
        );
    }
    // Another boolean option alone says nothing of link-local learning.
    let mut other = LinkMessage::default();
    other.attributes.extend([
        LinkAttribute::IfName("lab".to_owned()),
        LinkAttribute::LinkInfo(vec![
            LinkInfo::Kind(InfoKind::Bridge),
            LinkInfo::Data(InfoData::Bridge(vec![InfoBridge::MultiBoolOpt(
                BridgeBooleanOptions {
                    value: BridgeBooleanOptionFlags::MstEnable,
                    mask: BridgeBooleanOptionFlags::MstEnable,
                },
            )])),
        ]),
    ]);
    assert_eq!(
        link(&other).expect("a link").kind,
        KernelKind::Bridge {
            vlan_filtering: None,
            link_local_learning: None,
        }
    );
    let mut port = bridged(&[(
        BridgeVlanInfoFlags::Pvid | BridgeVlanInfoFlags::Untagged,
        30,
    )]);
    port.attributes
        .push(LinkAttribute::IfName("lab_port".to_owned()));
    assert_eq!(link(&port), None);
    let pvid = VlanMembership {
        pvid: true,
        untagged: true,
    };
    let observed = super::Observed {
        vlans: vec![port_vlans(&port).expect("read").expect("a port's")],
        ..super::Observed::default()
    };
    assert_eq!(observed.vlans_of(5), BTreeMap::from([(30, pvid)]));
    assert_eq!(observed.vlans_of(6), BTreeMap::new());
}

/// Verifies: M3.170 (`sockets-attributed` broken on every image that
/// carries it, its device made and taken away by the test daemon).
/// Technique: partition (the device made; the device taken away).
/// Oracle: rtnetlink(7) and the kernel's `vxlan` attributes
/// (`IFLA_VXLAN_ID`, `IFLA_VXLAN_PORT`, `IFLA_VXLAN_LOCAL`), as
/// `ip link add <name> up type vxlan id <id> dstport <port> local
/// 127.0.0.1` asks them.
#[test]
fn a_vxlan_device_is_asked_as_ip_link_would_ask_it() {
    let RouteNetlinkMessage::NewLink(made) = add_vxlan("atomos-broken", 4242, 4799) else {
        panic!("a new link");
    };
    assert_eq!(made.header.flags, LinkFlags::Up);
    assert_eq!(made.header.change_mask, LinkFlags::Up);
    assert_eq!(
        made.attributes,
        [
            LinkAttribute::IfName("atomos-broken".to_owned()),
            LinkAttribute::LinkInfo(vec![
                LinkInfo::Kind(InfoKind::Vxlan),
                LinkInfo::Data(InfoData::Vxlan(vec![
                    InfoVxlan::Id(4242),
                    InfoVxlan::Port(4799),
                    InfoVxlan::Local(Ipv4Addr::LOCALHOST),
                ])),
            ]),
        ]
    );
    let RouteNetlinkMessage::DelLink(gone) = remove_link("atomos-broken") else {
        panic!("a link taken away");
    };
    assert_eq!(
        gone.attributes,
        [LinkAttribute::IfName("atomos-broken".to_owned())]
    );
}
