// SPDX-License-Identifier: Apache-2.0

//! The route family's messages, written here as the kernel writes them
//! (rtnetlink(7): each kind's header and its attributes), and read by the
//! readers of [`super`]; every number held to the kernel's own headers
//! (linux-raw-sys, where it has the number).

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use atomos_ip_address::Family;
use atomos_network_plan::MacvlanMode;
use linux_raw_sys::net as network;
use linux_raw_sys::netlink as kernel;
use proptest::prelude::{
    Just, Strategy, TestCaseError, any, prop_assert, prop_assert_eq, prop_oneof, proptest,
};
use proptest::sample::Index;

use super::{
    AddressMessage, BridgePort, Congestion, InetSetting, KernelKind, KernelLink, KernelNeighbour,
    KernelRoute, KernelRule, LINK_ANNOUNCEMENTS, LONGEST_CONGESTION_NAME, LinkMessage, Medium,
    NeighbourMessage, NeighbourState, Observed, ObservedRule, OperationalState, RouteMessage,
    RouteNetlinkMessage, RuleMessage, TUNNELS, UNICAST, VlanMembership, WiderRule, add_vlans,
    add_vxlan, address, address_attribute, bond, bond_port, bridge, bridge_port, bridge_specific,
    bridge_vlans, inet, ip_address, link, link_attribute, link_flags, link_in, link_information,
    link_type, macvlan, neighbour, neighbour_attribute, observed, port_vlans, read_link,
    remove_link, remove_vlans, route, route_attribute, route_message, rule, rule_attribute,
    set_bridge, set_bridge_port, set_inet, vlan, vxlan, xdp,
};
use crate::attributes::{Malformed, NESTED, NETWORK_ORDER, Writer, read as read_attributes};
use crate::{CONTROL_DONE, CONTROL_ERROR, Heard, Payload, Readable, Requests, family};

/// `IFLA_CARRIER`, which no reader of atomos reads (a link's carrier is
/// its flag `IFF_LOWER_UP`), written to prove it is passed over.
const CARRIER: u16 = kernel::IFLA_CARRIER as u16;

/// A type no family of the kernel's has, its byte-order flag
/// (`NLA_F_NET_BYTEORDER`) among its bits: an attribute a later kernel may
/// add.
const UNKNOWN: u16 = 0x7ff0;

/// The least type the generated attributes have: above every attribute
/// type of the route family's kinds, which stay below a hundred, so that no
/// reader takes one.
const BEYOND_THE_ROUTE_FAMILY: u16 = 0x1000;

/// The attributes `write` writes.
fn written(write: impl FnOnce(&mut Writer)) -> Vec<u8> {
    let mut writer = Writer::new();
    write(&mut writer);
    writer.bytes().expect("written").into_vec()
}

/// Each attribute of `said`, its type and its value, framed in order.
fn framed(said: &[(u16, Vec<u8>)]) -> Vec<u8> {
    written(|writer| {
        for (kind, value) in said {
            writer.put(*kind, value);
        }
    })
}

/// `message` as the kernel writes it, read back by the family's reader.
fn reread(message: &RouteNetlinkMessage) -> Result<RouteNetlinkMessage, Malformed> {
    let mut payload = crate::Buffer::new();
    message.write(&mut payload);
    RouteNetlinkMessage::read(message.message_type(), &payload)
}

/// A neighbour's state (`NUD_*`) as `ndm_state` holds it.
fn neighbour_state(state: u32) -> u16 {
    u16::try_from(state).expect("a neighbour's state of sixteen bits")
}

/// A link of index 2 named `name`, then what `more` writes.
fn named(name: &str, more: impl FnOnce(&mut Writer)) -> LinkMessage {
    LinkMessage {
        index: 2,
        attributes: written(|writer| {
            writer.string(link_attribute::NAME, name);
            more(writer);
        }),
        ..LinkMessage::default()
    }
}

/// The kind of a link whose information (`IFLA_LINKINFO`) `information`
/// writes.
fn kind(information: impl FnOnce(&mut Writer)) -> KernelKind {
    link(&named("x", |writer| {
        writer.nest(link_attribute::INFORMATION, information);
    }))
    .expect("a link")
    .kind
}

/// The kind of a link whose information says the kind `word` and the data
/// `data` writes.
fn kind_with(word: &str, data: impl FnOnce(&mut Writer)) -> KernelKind {
    kind(|information| {
        information.string(link_information::KIND, word);
        information.nest(link_information::DATA, data);
    })
}

/// Verifies: REQ-NETLINK-6. Technique: partition. Oracle: specification.
#[test]
fn a_link_without_a_name_is_passed_over() {
    assert_eq!(link(&LinkMessage::default()), None);
}

/// Verifies: REQ-NETLINK-6. Technique: partition. Oracle: specification
/// (`IFLA_ADDRESS`: an Ethernet card's six octets; a tunnel's four of
/// IPv4, or none).
#[test]
fn a_link_reads_with_its_hardware_address_where_it_is_ethernet_s() {
    let card = [0x52, 0x54, 0, 0, 3, 1];
    let read = |address: &[u8]| {
        link(&named("x", |writer| {
            writer.put(link_attribute::ADDRESS, address);
        }))
        .expect("a link")
        .hardware
    };
    assert_eq!(read(&card), Some(card));
    assert_eq!(read(&[192, 0, 2, 1]), None, "a tunnel's");
    assert_eq!(link(&named("x", |_| {})).expect("a link").hardware, None);
}

/// Verifies: REQ-NETLINK-6. Technique: partition. Oracle: specification.
#[test]
fn a_card_reads_with_its_flags_and_master() {
    let mut message = named("eth0", |writer| {
        writer
            .u32(link_attribute::MASTER, 7)
            .u32(link_attribute::LINK, 2)
            .u32(link_attribute::MTU, 1500);
    });
    message.flags = link_flags::UP | link_flags::LOWER_UP;
    let card = link(&message).expect("a link");
    assert_eq!(card.kind, KernelKind::Device);
    assert_eq!(card.master, Some(7));
    assert_eq!(card.parent, None, "a link that names itself is on none");
    assert!(card.up);
    assert_eq!(card.inet, None, "no IPv4 configuration said");
    let released = link(&named("eth0", |writer| {
        writer.u32(link_attribute::MASTER, 0);
    }))
    .expect("a link");
    assert_eq!(released.master, None, "master 0 is none");
}

/// Verifies: REQ-NETLINK-6, REQ-NETLINK-9. Technique: partition. Oracle: specification.
/// A link's carrier, operational state and multicast are read as its
/// flags and `IFLA_OPERSTATE` say; a link that says no state is in the
/// state the kernel's documentation gives one nobody set, unknown.
#[test]
fn a_link_reads_with_its_carrier_operational_state_and_kind_of_traffic() {
    let mut message = named("eth0", |writer| {
        writer.u8(CARRIER, 1).u8(
            link_attribute::OPERATIONAL_STATE,
            u8::from(OperationalState::Dormant),
        );
    });
    message.flags = link_flags::UP | link_flags::LOWER_UP | link_flags::MULTICAST;
    let card = link(&message).expect("a link");
    assert!(card.carrier && card.multicast);
    assert_eq!(card.state, OperationalState::Dormant);
    let mut message = named("lo", |_| {});
    message.flags = link_flags::UP | link_flags::LOOPBACK | link_flags::MULTICAST;
    let loopback = link(&message).expect("a link");
    assert!(
        !loopback.carrier && !loopback.multicast,
        "a loopback carries no multicast to a network, whatever its flags"
    );
    assert_eq!(loopback.state, OperationalState::Unknown, "no state said");
    // A message of the route family says a link where it is a link's.
    let said = link_in(&RouteNetlinkMessage::NewLink(message.clone())).expect("a link");
    assert_eq!(said, loopback);
    assert_eq!(link_in(&RouteNetlinkMessage::DeleteLink(message)), None);
    assert_eq!(
        link_in(&RouteNetlinkMessage::NewAddress(AddressMessage::default())),
        None
    );
}

/// A link of `kind`, up where `up` says, its carrier on where `carrier`
/// says, in `state`.
fn of(kind: KernelKind, up: bool, carrier: bool, state: OperationalState) -> KernelLink {
    KernelLink {
        index: 2,
        name: "x".to_owned(),
        hardware: None,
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
        address: None,
        permanent_address: None,
        bond_address: None,
        framing: super::Framing::Ethernet,
        xdp: None,
    }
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
    let link_of = |kind: KernelKind, two_ends: bool| KernelLink {
        medium: if two_ends {
            Medium::PointToPoint
        } else {
            Medium::Shared
        },
        ..of(kind, true, true, OperationalState::Up)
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
        assert!(!link_of(kind.clone(), false).is_tunnel(), "{kind:?}");
        assert!(
            link_of(kind.clone(), true).is_tunnel(),
            "{kind:?} of two ends"
        );
    }
    assert!(link_of(KernelKind::Wireguard, false).is_tunnel());
    // Each kind of the list is read back as itself, a tunnel.
    for name in TUNNELS {
        let read = kind(|writer| {
            writer.string(link_information::KIND, name);
        });
        assert_eq!(read, KernelKind::Other(name.to_owned()), "{name}");
        assert!(link_of(read, false).is_tunnel(), "{name}");
    }
    // Its two ends as the kernel says them: `IFF_POINTOPOINT`.
    let session = |flags: u32| LinkMessage {
        flags,
        ..named("ppp0", |_| {})
    };
    let read = link(&session(link_flags::POINT_TO_POINT | link_flags::UP)).expect("a link");
    assert_eq!(read.medium, Medium::PointToPoint);
    assert!(read.is_tunnel());
    let read = link(&session(link_flags::UP)).expect("a link");
    assert_eq!(read.medium, Medium::Shared);
    assert!(!read.is_tunnel(), "a card");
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
    use OperationalState::{Dormant, Down, LowerLayerDown, Testing, Unknown, Up};
    let rows = [
        (of(KernelKind::Veth, true, true, Unknown), false, true),
        (of(KernelKind::Veth, true, true, Down), false, true),
        (of(KernelKind::Veth, true, true, Up), true, false),
        (of(KernelKind::Veth, true, false, Unknown), false, false),
        (of(KernelKind::Veth, false, true, Up), false, false),
        (of(KernelKind::Dummy, true, true, Unknown), true, false),
        (of(KernelKind::Wireguard, true, true, Unknown), true, false),
        (of(KernelKind::Device, true, true, Unknown), true, false),
        (of(KernelKind::Device, true, true, Dormant), false, false),
        (of(KernelKind::Device, true, true, Testing), false, false),
        (of(KernelKind::Device, true, false, Up), false, false),
        (
            of(KernelKind::Vlan { id: 7 }, true, true, LowerLayerDown),
            false,
            true,
        ),
        (
            of(KernelKind::Other("ipvlan".to_owned()), true, true, Unknown),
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
fn any_state() -> impl Strategy<Value = OperationalState> {
    prop_oneof![
        Just(OperationalState::Unknown),
        Just(OperationalState::NotPresent),
        Just(OperationalState::Down),
        Just(OperationalState::LowerLayerDown),
        Just(OperationalState::Testing),
        Just(OperationalState::Dormant),
        Just(OperationalState::Up),
        (7_u8..=u8::MAX).prop_map(OperationalState::Other),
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
            OperationalState::Up => true,
            OperationalState::Unknown => !kind.states_its_operation(),
            _ => false,
        };
        prop_assert_eq!(found.transmits(), up && carrier && documented);
        prop_assert!(!(found.transmits() && found.coming_up()));
        let settled = matches!(
            state,
            OperationalState::Up
                | OperationalState::Dormant
                | OperationalState::Testing
                | OperationalState::NotPresent
                | OperationalState::Other(_)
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
    let carrier = |flags: u32, attribute: u8| {
        let mut message = named("eth0", |writer| {
            writer.u8(CARRIER, attribute);
        });
        message.flags = flags;
        link(&message).expect("a link").carrier
    };
    assert!(carrier(link_flags::UP | link_flags::LOWER_UP, 1));
    assert!(!carrier(link_flags::UP, 0));
    assert!(!carrier(0, 1), "down, the attribute on");
}

/// Verifies: REQ-NETLINK-6. Technique: partition. Oracle: specification.
#[test]
fn the_loopback_is_its_own_kind_whatever_else_it_says() {
    // The kernel's flag decides (`IFF_LOOPBACK`), not a name or a kind.
    let mut message = named("lo", |writer| {
        writer.u8(CARRIER, 1);
    });
    message.flags = link_flags::UP | link_flags::LOOPBACK;
    assert_eq!(link(&message).expect("a link").kind, KernelKind::Loopback);
    let mut renamed = named("eth0", |_| {});
    renamed.flags = link_flags::LOOPBACK;
    assert_eq!(link(&renamed).expect("a link").kind, KernelKind::Loopback);
}

/// The link `eth0` whose IPv4 configuration (`IFLA_INET_CONF`) is the
/// array `values`, as the kernel says it (`inet_fill_link`), beside an
/// attribute of each family no reader knows.
fn configured(values: &[u32]) -> LinkMessage {
    let configuration: Vec<u8> = values
        .iter()
        .flat_map(|value| value.to_ne_bytes())
        .collect();
    named("eth0", |writer| {
        writer.nest(link_attribute::FAMILY_SPECIFIC, |families| {
            families.nest(u16::from(family::INET6), |version_six| {
                version_six.put(UNKNOWN, &[]);
            });
            families.nest(u16::from(family::INET), |version_four| {
                version_four
                    .put(UNKNOWN, &[])
                    .put(inet::CONFIGURATION, &configuration);
            });
        });
    })
}

/// Verifies: REQ-NETLINK-6. Technique: partition. Oracle: specification
/// (`linux/ip.h`'s `IPV4_DEVCONF_*`, and the sysctl's names).
/// A link's IPv4 configuration is the kernel's array of every
/// `IPV4_DEVCONF_*` value (`inet_fill_link`); it is read as each setting
/// atomos writes per link, each from its own place in the array -- the
/// place the kernel numbers it by, as the request that writes it numbers
/// it --, every value a different one, so that a value read from another
/// place would say otherwise. An array too short for every setting is
/// refused, and a link whose IPv4 family says no configuration has none.
#[test]
fn a_link_s_ipv4_configuration_says_each_setting_written_per_link() {
    let values: Vec<u32> = (1..network::__IPV4_DEVCONF_MAX as u32)
        .map(|number| 100 + number)
        .collect();
    let inet = link(&configured(&values))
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
            (3, "proxy_arp", 103),
            (4, "accept_redirects", 104),
            (5, "secure_redirects", 105),
            (6, "send_redirects", 106),
            (8, "rp_filter", 108),
            (20, "promote_secondaries", 120),
            (25, "proxy_arp_pvlan", 125),
            (29, "ignore_routes_with_linkdown", 129),
        ]
    );
    assert_eq!(InetSetting::ALL.len(), inet.len(), "every setting, once");
    assert_eq!(InetSetting::RpFilter.to_string(), "rp_filter");
    // The array of a kernel that ends before the last setting atomos
    // writes: refused, never read as a configuration without it.
    let short = configured(&values[..28]);
    assert_eq!(read_link(&short), Err(Malformed));
    assert_eq!(link(&short), None);
    let silent = named("eth0", |writer| {
        writer.nest(link_attribute::FAMILY_SPECIFIC, |families| {
            families.nest(u16::from(family::INET), |version_four| {
                version_four.put(UNKNOWN, &[]);
            });
        });
    });
    assert_eq!(link(&silent).expect("a link").inet, None);
}

/// Verifies: REQ-NETLINK-6. Technique: boundary. Oracle: specification
/// (`inet_set_link_af`, which sets each attribute of `IFLA_INET_CONF`
/// it is given by its number, nought as any other).
/// A request that sets a link's IPv4 settings says each, its value of
/// nought included, by its number in `IFLA_INET_CONF`, nested in the
/// link's `IFLA_AF_SPEC` under `AF_INET`, in an `RTM_SETLINK` of the
/// link's index, and nothing else; every nest flagged as holding
/// attributes (`NLA_F_NESTED`).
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
    let RouteNetlinkMessage::SetLink(message) = &request else {
        panic!("a link set: {request:?}");
    };
    assert_eq!((message.family, message.index), (family::UNSPECIFIED, 7));
    assert_eq!((message.flags, message.change), (0, 0));
    let [specific] = read_attributes(&message.attributes).expect("attributes")[..] else {
        panic!("one attribute: {message:?}");
    };
    assert_eq!(specific.kind, link_attribute::FAMILY_SPECIFIC);
    let [version_four] = read_attributes(specific.value).expect("families")[..] else {
        panic!("one family: {specific:?}");
    };
    assert_eq!(version_four.kind, u16::from(family::INET));
    let [configuration] = read_attributes(version_four.value).expect("IPv4's")[..] else {
        panic!("one attribute: {version_four:?}");
    };
    assert_eq!(configuration.kind, inet::CONFIGURATION);
    let said: Vec<(u16, u32)> = read_attributes(configuration.value)
        .expect("values")
        .iter()
        .map(|value| (value.kind, value.u32().expect("a word")))
        .collect();
    assert_eq!(said, [(6, 0), (20, 1)]);
    // Byte for byte: every nest flagged as holding attributes.
    let mut values = Writer::new();
    values
        .u32(inet::SEND_REDIRECTS, 0)
        .u32(inet::PROMOTE_SECONDARIES, 1);
    let mut in_family = Writer::new();
    in_family.put(
        inet::CONFIGURATION | NESTED,
        &values.bytes().expect("written"),
    );
    let mut by_family = Writer::new();
    by_family.put(
        u16::from(family::INET) | NESTED,
        &in_family.bytes().expect("written"),
    );
    let expected = written(|writer| {
        writer.put(
            link_attribute::FAMILY_SPECIFIC | NESTED,
            &by_family.bytes().expect("written"),
        );
    });
    assert_eq!(message.attributes, expected);
}

/// Verifies: REQ-NETLINK-6. Technique: partition. Oracle: specification.
#[test]
fn kinds_without_their_data_read_as_unsaid() {
    let said = |word: &str| {
        kind(|information| {
            information.string(link_information::KIND, word);
        })
    };
    assert_eq!(said("bond"), KernelKind::Bond { mode: None });
    assert_eq!(said("vlan"), KernelKind::Vlan { id: 0 });
    assert_eq!(
        said("bridge"),
        KernelKind::Bridge {
            vlan_filtering: None,
            link_local_learning: None,
        }
    );
    assert_eq!(said("macvlan"), KernelKind::Macvlan { mode: None });
    assert_eq!(
        kind(|information| {
            information.nest(link_information::DATA, |data| {
                data.u8(bond::MODE, bond::LACP);
            });
        }),
        KernelKind::Device,
        "data without its kind"
    );
    assert_eq!(said("veth"), KernelKind::Veth);
    assert_eq!(said("vxlan"), KernelKind::Other("vxlan".to_owned()));
}

/// Verifies: REQ-NETLINK-6. Technique: partition. Oracle: specification.
#[test]
fn data_the_plan_has_no_word_for_reads_as_unsaid() {
    let unfiltered = KernelKind::Bridge {
        vlan_filtering: None,
        link_local_learning: None,
    };
    assert_eq!(
        kind_with("bond", |data| {
            data.u32(bond::LINK_CHECK_INTERVAL, 100)
                .u8(bond::MODE, bond::BROADCAST);
        }),
        KernelKind::Bond { mode: None }
    );
    let tagged = u16::try_from(linux_raw_sys::if_ether::ETH_P_8021Q).expect("an EtherType");
    assert_eq!(
        kind_with("vlan", |data| {
            data.put(kernel::IFLA_VLAN_PROTOCOL as u16, &tagged.to_be_bytes());
        }),
        KernelKind::Vlan { id: 0 }
    );
    assert_eq!(
        kind_with("bridge", |data| {
            data.u16(kernel::IFLA_BR_PRIORITY as u16, 1);
        }),
        unfiltered
    );
    assert_eq!(
        kind_with("macvlan", |data| {
            data.u32(macvlan::MODE, macvlan::PASSTHRU);
        }),
        KernelKind::Macvlan {
            mode: Some(MacvlanMode::Passthru)
        },
        "the link of a network untagged on a port of VLANs"
    );
    assert_eq!(
        kind_with("macvlan", |data| {
            data.u32(kernel::IFLA_MACVLAN_MACADDR_COUNT as u16, 0).u32(
                macvlan::MODE,
                kernel::macvlan_mode::MACVLAN_MODE_SOURCE as u32,
            );
        }),
        KernelKind::Macvlan { mode: None },
        "a mode the plan has no word for"
    );
    // Data of another kind than the link's says nothing of it.
    let bridge_data = |data: &mut Writer| {
        data.u8(bridge::VLAN_FILTERING, 1);
    };
    assert_eq!(
        kind_with("bond", bridge_data),
        KernelKind::Bond { mode: None }
    );
    assert_eq!(kind_with("vlan", bridge_data), KernelKind::Vlan { id: 0 });
    assert_eq!(
        kind_with("bridge", |data| {
            data.u8(bond::MODE, bond::LACP);
        }),
        unfiltered
    );
    assert_eq!(
        kind_with("macvlan", bridge_data),
        KernelKind::Macvlan { mode: None }
    );
}

/// Verifies: REQ-NETLINK-6. Technique: partition, boundary. Oracle: specification.
#[test]
fn addresses_read_by_their_own_end() {
    let peer = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
    let mut message = AddressMessage {
        family: family::INET,
        prefix_length: 32,
        index: 3,
        attributes: written(|writer| {
            writer
                .address(address_attribute::ADDRESS, peer)
                .address(
                    address_attribute::LOCAL,
                    IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
                )
                .string(kernel::IFA_LABEL as u16, "ppp0");
        }),
        ..AddressMessage::default()
    };
    let read = address(&message).expect("an address");
    assert_eq!(read.local, "192.0.2.1/32".parse().expect("a prefix"));
    assert_eq!(read.protocol, 0, "nobody said who made it");
    assert!(!read.failed);
    message.attributes.clear();
    assert_eq!(address(&message), None, "an address that says none");
    message.attributes = written(|writer| {
        writer.address(address_attribute::ADDRESS, peer);
    });
    message.prefix_length = 33;
    assert_eq!(address(&message), None, "a length no IPv4 prefix has");
    message.family = u8::try_from(network::AF_PACKET).expect("a family");
    assert_eq!(address(&message), None, "a family that is no IP family");
}

/// Verifies: REQ-NETLINK-6. Technique: decision-table. Oracle: specification.
#[test]
fn an_address_whose_duplicate_detection_failed_reads_as_failed() {
    let failed = |header: u8, flags: Option<u32>| {
        let message = AddressMessage {
            family: family::INET6,
            prefix_length: 64,
            flags: header,
            attributes: written(|writer| {
                writer.address(
                    address_attribute::ADDRESS,
                    IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
                );
                if let Some(flags) = flags {
                    writer.u32(address_attribute::FLAGS, flags);
                }
            }),
            ..AddressMessage::default()
        };
        address(&message).expect("an address").failed
    };
    let dad_failed =
        u8::try_from(address_attribute::DAD_FAILED).expect("a flag of the header's eight bits");
    assert!(failed(dad_failed, None), "by the header");
    // `IFA_FLAGS` says the flags whole, the header's eight bits beside.
    assert!(!failed(dad_failed, Some(address_attribute::NO_DAD)));
    assert!(
        failed(
            0,
            Some(address_attribute::DAD_FAILED | kernel::IFA_F_PERMANENT)
        ),
        "by IFA_FLAGS"
    );
}

/// Verifies: REQ-NETLINK-6. Technique: partition, boundary. Oracle: specification.
/// A destination of another size than its family's is refused where
/// the message is read, and the public reader says no route of it.
#[test]
fn routes_of_every_type_are_read_and_of_no_ip_family_passed_over() {
    let blackhole = kernel::RTN_BLACKHOLE as u8;
    let mut message = RouteMessage {
        family: family::INET6,
        // A route of another type holds its key all the same.
        kind: blackhole,
        ..RouteMessage::default()
    };
    assert_eq!(
        route(&message).map(|route| route.kind),
        Some(blackhole),
        "a blackhole, read with its type"
    );
    let main = kernel::rt_class_t::RT_TABLE_MAIN as u8;
    message.kind = route_attribute::UNICAST;
    message.table = main;
    message.attributes = written(|writer| {
        writer.u8(kernel::rtattr_type_t::RTA_PREF as u16, 0);
    });
    let default = route(&message).expect("a default route");
    assert_eq!(default.destination, "::/0".parse().expect("a prefix"));
    assert_eq!(default.table, u32::from(main));
    message.destination_length = 129;
    message.attributes.extend(written(|writer| {
        writer.address(
            route_attribute::DESTINATION,
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        );
    }));
    assert_eq!(route(&message), None, "a length no IPv6 prefix has");
    message.attributes = written(|writer| {
        writer.put(route_attribute::DESTINATION, &[1, 2]);
    });
    assert_eq!(
        route(&message),
        None,
        "a destination of no IP family says none"
    );
    // A router of no IP family (`RTA_VIA` of a link layer's, here
    // `AF_PACKET`) says none; one of the other IP family, a router.
    let via = |family: u8, address: &[u8]| {
        let mut value = u16::from(family).to_ne_bytes().to_vec();
        value.extend_from_slice(address);
        written(|writer| {
            writer.put(route_attribute::VIA, &value);
        })
    };
    message.destination_length = 0;
    message.attributes = via(family::PACKET, &[1, 2]);
    assert_eq!(
        route(&message).map(|route| route.gateway),
        Some(None),
        "a router of no IP family says none"
    );
    message.attributes = via(family::INET, &[192, 0, 2, 1]);
    assert_eq!(
        route(&message).map(|route| route.gateway),
        Some(Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)))),
        "a router of the other family"
    );
    message.attributes = via(family::INET, &[192, 0, 2]);
    assert_eq!(route(&message), None, "an address short of its family");
    assert_eq!(
        route_attribute::VIA,
        kernel::rtattr_type_t::RTA_VIA as u16,
        "the kernel's number"
    );
    assert_eq!(
        reread(&RouteNetlinkMessage::NewRoute(message.clone())),
        Err(Malformed),
        "and is refused where it is read"
    );
    message.family = u8::try_from(network::AF_PACKET).expect("a family");
    assert_eq!(route(&message), None, "a family that is no IP family");
}

/// Verifies: REQ-NETLINK-6. Technique: partition. Oracle: specification.
#[test]
fn rules_read_as_the_kernel_says_them() {
    let main = kernel::rt_class_t::RT_TABLE_MAIN as u8;
    let mut message = RuleMessage {
        family: family::INET,
        action: rule_attribute::TO_TABLE,
        table: main,
        attributes: written(|writer| {
            writer
                .u32(rule_attribute::SUPPRESS_PREFIX_LENGTH, u32::MAX)
                .u32(rule_attribute::FIREWALL_MASK, u32::MAX)
                .u8(rule_attribute::LAYER_3_MASTER, 0);
        }),
        ..RuleMessage::default()
    };
    let Some(ObservedRule::Marked(read)) = rule(&message) else {
        panic!("a rule that asks a table by no mark");
    };
    assert_eq!(read.table, u32::from(main));
    assert_eq!(read.priority, 0);
    assert_eq!(read.suppress_prefix_length, None, "-1 passes over nothing");
    assert_eq!(read.protocol, 0);
    // `fwmark 0/0xffffffff`: the kernel says the mask, and no mark of
    // nought; a rule that says neither selects by no mark.
    assert_eq!(read.mark, Some(0));
    message.attributes = written(|writer| {
        writer
            .u32(rule_attribute::SUPPRESS_PREFIX_LENGTH, u32::MAX)
            .u8(rule_attribute::LAYER_3_MASTER, 0);
    });
    let Some(ObservedRule::Marked(unmarked)) = rule(&message) else {
        panic!("a rule that asks a table by no mark");
    };
    assert_eq!(unmarked.mark, None);
    message.attributes.extend(written(|writer| {
        writer
            .u32(rule_attribute::FIREWALL_MARK, 0x10)
            .u32(rule_attribute::FIREWALL_MASK, u32::MAX);
    }));
    let Some(ObservedRule::Marked(marked)) = rule(&message) else {
        panic!("a rule that asks a table by a whole mark");
    };
    assert_eq!(marked.mark, Some(0x10));
    message.family = family::UNSPECIFIED;
    assert_eq!(rule(&message), None);
}

/// The rule of the Network Manager's kind: IPv4, priority and table 1001,
/// made by it (167).
fn plain_rule() -> RuleMessage {
    RuleMessage {
        family: family::INET,
        action: rule_attribute::TO_TABLE,
        attributes: written(|writer| {
            writer
                .u32(rule_attribute::PRIORITY, 1001)
                .u32(rule_attribute::TABLE, 1001)
                .u8(rule_attribute::PROTOCOL, 167);
        }),
        ..RuleMessage::default()
    }
}

/// Each selector a rule may say beyond a whole mark, as the kernel says it
/// (`FRA_*`, `linux/fib_rules.h`), and `FRA_DSCP`, which this reader does
/// not know.
fn selectors() -> Vec<(u16, Vec<u8>)> {
    let localhost = Ipv4Addr::LOCALHOST.octets().to_vec();
    let range = |start: u16, end: u16| [start.to_ne_bytes(), end.to_ne_bytes()].concat();
    let lo = b"lo\0".to_vec();
    vec![
        (kernel::FRA_SRC as u16, localhost.clone()),
        (kernel::FRA_DST as u16, localhost),
        (kernel::FRA_IIFNAME as u16, lo.clone()),
        (kernel::FRA_OIFNAME as u16, lo),
        (kernel::FRA_GOTO as u16, 2000_u32.to_ne_bytes().to_vec()),
        (kernel::FRA_TUN_ID as u16, 7_u64.to_be_bytes().to_vec()),
        (rule_attribute::LAYER_3_MASTER, vec![1]),
        (
            rule_attribute::FIREWALL_MASK,
            0xff_u32.to_ne_bytes().to_vec(),
        ),
        (
            kernel::FRA_SUPPRESS_IFGROUP as u16,
            2_u32.to_ne_bytes().to_vec(),
        ),
        (
            kernel::FRA_UID_RANGE as u16,
            [1000_u32.to_ne_bytes(), 1999_u32.to_ne_bytes()].concat(),
        ),
        (
            kernel::FRA_IP_PROTO as u16,
            vec![u8::try_from(network::IPPROTO_TCP as u32).expect("a protocol's number")],
        ),
        (kernel::FRA_SPORT_RANGE as u16, range(1024, 2047)),
        (kernel::FRA_DPORT_RANGE as u16, range(53, 53)),
        (kernel::FRA_FLOW as u16, range(1, 2)),
        (kernel::FRA_DSCP as u16, vec![10]),
    ]
}

/// Verifies: REQ-NETLINK-6. Technique: partition. Oracle: specification.
#[test]
fn a_rule_that_selects_by_more_than_a_mark_is_said_as_wider() {
    assert_eq!(
        rule(&plain_rule()),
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
    for header in 0..5 {
        let mut message = plain_rule();
        match header {
            0 => message.action = kernel::FR_ACT_BLACKHOLE as u8,
            1 => message.flags = rule_attribute::INVERT,
            2 => message.source_length = 24,
            3 => message.destination_length = 24,
            _ => message.type_of_service = 4,
        }
        changed.push(message);
    }
    for (kind, value) in selectors() {
        let mut message = plain_rule();
        message.attributes.extend(written(|writer| {
            writer.put(kind, &value);
        }));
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

/// An attribute of `kind` holding a 32-bit number, as generated.
fn number_of(kind: u16) -> impl Strategy<Value = (u16, Vec<u8>)> {
    any::<u32>().prop_map(move |number| (kind, number.to_ne_bytes().to_vec()))
}

/// An attribute of `kind` holding a name, with its NUL, as generated.
fn name_of(kind: u16) -> impl Strategy<Value = (u16, Vec<u8>)> {
    "[a-z]{1,8}".prop_map(move |name| (kind, format!("{name}\0").into_bytes()))
}

/// An attribute of `kind` holding two 16-bit numbers -- a range of ports,
/// a realm's two -- or four bytes of an IPv4 address, as generated.
fn four_bytes_of(kind: u16) -> impl Strategy<Value = (u16, Vec<u8>)> {
    any::<[u8; 4]>().prop_map(move |value| (kind, value.to_vec()))
}

/// One way a rule selects by more than a whole mark, or does other than
/// ask a table (rtnetlink(7)'s `fib_rule_hdr`, `FRA_*`): in its header,
/// or an attribute of each selector the kernel may say, as (type, value).
fn widening() -> impl Strategy<Value = Widening> {
    prop_oneof![
        1 => prop_oneof![
            Just(kernel::FR_ACT_GOTO as u8),
            Just(kernel::FR_ACT_BLACKHOLE as u8),
            Just(kernel::FR_ACT_UNREACHABLE as u8),
            Just(kernel::FR_ACT_PROHIBIT as u8),
        ]
        .prop_map(Widening::Action),
        1 => Just(Widening::Inverted),
        1 => (1u8..=128).prop_map(Widening::SourceLength),
        1 => (1u8..=128).prop_map(Widening::DestinationLength),
        1 => (1u8..=255).prop_map(Widening::TypeOfService),
        // Each of the fifteen attributes about as often as each way
        // the header departs.
        15 => prop_oneof![
            four_bytes_of(kernel::FRA_SRC as u16),
            four_bytes_of(kernel::FRA_DST as u16),
            name_of(kernel::FRA_IIFNAME as u16),
            name_of(kernel::FRA_OIFNAME as u16),
            number_of(kernel::FRA_GOTO as u16),
            any::<u64>().prop_map(|id| (kernel::FRA_TUN_ID as u16, id.to_be_bytes().to_vec())),
            Just((rule_attribute::LAYER_3_MASTER, vec![1])),
            (0..u32::MAX).prop_map(|mask| {
                (rule_attribute::FIREWALL_MASK, mask.to_ne_bytes().to_vec())
            }),
            number_of(kernel::FRA_SUPPRESS_IFGROUP as u16),
            any::<[u8; 8]>().prop_map(|range| (kernel::FRA_UID_RANGE as u16, range.to_vec())),
            any::<u8>().prop_map(|number| (kernel::FRA_IP_PROTO as u16, vec![number])),
            four_bytes_of(kernel::FRA_SPORT_RANGE as u16),
            four_bytes_of(kernel::FRA_DPORT_RANGE as u16),
            four_bytes_of(kernel::FRA_FLOW as u16),
            // `FRA_DSCP` and every number after it, which this reader
            // does not know: a selector a newer kernel added.
            ((kernel::FRA_DSCP as u16)..=u16::from(u8::MAX)).prop_map(|kind| (kind, vec![1])),
        ]
        .prop_map(|(kind, value)| Widening::Attribute(kind, value)),
    ]
}

/// How a generated rule departs from the Network Manager's kind.
#[derive(Debug, Clone)]
enum Widening {
    Action(u8),
    Inverted,
    SourceLength(u8),
    DestinationLength(u8),
    TypeOfService(u8),
    Attribute(u16, Vec<u8>),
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
    place: Index,
) -> RuleMessage {
    let mut message = RuleMessage {
        family: if inet { family::INET } else { family::INET6 },
        action: rule_attribute::TO_TABLE,
        table: header_table,
        ..RuleMessage::default()
    };
    let mut said = vec![
        (rule_attribute::PRIORITY, priority.to_ne_bytes().to_vec()),
        (rule_attribute::TABLE, table.to_ne_bytes().to_vec()),
        (
            rule_attribute::SUPPRESS_PREFIX_LENGTH,
            suppress.to_ne_bytes().to_vec(),
        ),
        (rule_attribute::PROTOCOL, vec![maker]),
    ];
    if let Some(mark) = mark {
        said.push((rule_attribute::FIREWALL_MARK, mark.to_ne_bytes().to_vec()));
    }
    if mark.is_some() || masked {
        said.push((
            rule_attribute::FIREWALL_MASK,
            u32::MAX.to_ne_bytes().to_vec(),
        ));
    }
    match widening {
        None => {}
        Some(Widening::Action(action)) => message.action = action,
        Some(Widening::Inverted) => message.flags = rule_attribute::INVERT,
        Some(Widening::SourceLength(length)) => message.source_length = length,
        Some(Widening::DestinationLength(length)) => message.destination_length = length,
        Some(Widening::TypeOfService(tos)) => message.type_of_service = tos,
        Some(Widening::Attribute(kind, value)) => {
            let at = place.index(said.len() + 1);
            said.insert(at, (kind, value));
        }
    }
    message.attributes = framed(&said);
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
        place in any::<Index>(),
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
    let address_message = AddressMessage {
        family: family::INET6,
        prefix_length: 64,
        attributes: written(|writer| {
            writer.address(address_attribute::ADDRESS, IpAddr::V6(Ipv6Addr::LOCALHOST));
        }),
        ..AddressMessage::default()
    };
    let route_message = RouteMessage {
        family: family::INET,
        kind: route_attribute::UNICAST,
        ..RouteMessage::default()
    };
    let rule_message = RuleMessage {
        family: family::INET6,
        action: rule_attribute::TO_TABLE,
        ..RuleMessage::default()
    };
    let messages = [
        RouteNetlinkMessage::NewLink(named("lo", |_| {})),
        RouteNetlinkMessage::NewAddress(address_message),
        RouteNetlinkMessage::NewRoute(route_message),
        RouteNetlinkMessage::NewRule(rule_message),
        RouteNetlinkMessage::DeleteLink(named("gone", |_| {})),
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
    let mut message = NeighbourMessage {
        family: family::INET6,
        index: 4,
        state: neighbour_state(kernel::NUD_REACHABLE),
        attributes: written(|writer| {
            writer
                .address(
                    neighbour_attribute::DESTINATION,
                    IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
                )
                .put(neighbour_attribute::LINK_LAYER_ADDRESS, &[2, 0, 0, 0, 0, 1])
                .u32(kernel::NDA_PROBES as u16, 3);
        }),
        ..NeighbourMessage::default()
    };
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
    message.family = family::INET;
    message.state = neighbour_state(kernel::NUD_INCOMPLETE);
    message.attributes = written(|writer| {
        writer.address(
            neighbour_attribute::DESTINATION,
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        );
    });
    let resolving = neighbour(&message).expect("a neighbour");
    assert_eq!(resolving.address, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
    assert_eq!(resolving.link_layer, None);
    assert_eq!(resolving.state, NeighbourState::Incomplete);
}

/// Verifies: REQ-NETLINK-6. Technique: partition. Oracle: specification.
/// An address of another size than its family's is refused where the
/// message is read, and the public reader says no neighbour of it.
#[test]
fn a_neighbour_of_no_ip_family_or_without_an_address_is_none() {
    let mut message = NeighbourMessage {
        family: family::BRIDGE,
        attributes: written(|writer| {
            writer.put(neighbour_attribute::LINK_LAYER_ADDRESS, &[2, 0, 0, 0, 0, 1]);
        }),
        ..NeighbourMessage::default()
    };
    assert_eq!(neighbour(&message), None, "a bridge's forwarding entry");
    message.family = family::INET;
    assert_eq!(neighbour(&message), None, "no IP address");
    message.attributes = written(|writer| {
        writer.put(neighbour_attribute::DESTINATION, &[1, 2]);
    });
    assert_eq!(neighbour(&message), None, "an address of no IP family");
    assert_eq!(
        reread(&RouteNetlinkMessage::NewNeighbour(message.clone())),
        Err(Malformed),
        "and is refused where it is read"
    );
    // A neighbour message says nothing of the four dumps' objects.
    assert_eq!(
        observed([RouteNetlinkMessage::NewNeighbour(message)].iter()),
        Observed::default()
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
            .framed(&RouteNetlinkMessage::GetLink(LinkMessage::default()), 0)
            .answer();
        let mut messages: Vec<RouteNetlinkMessage> = Vec::new();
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

/// A link of index 5 named `lan_a` whose information (`IFLA_LINKINFO`)
/// `information` writes.
fn informed(information: impl FnOnce(&mut Writer)) -> LinkMessage {
    LinkMessage {
        index: 5,
        attributes: written(|writer| {
            writer
                .string(link_attribute::NAME, "lan_a")
                .nest(link_attribute::INFORMATION, information);
        }),
        ..LinkMessage::default()
    }
}

/// A wire's end that is a port of a bridge, with what `data` writes as its
/// port's data.
fn ported(data: impl FnOnce(&mut Writer)) -> LinkMessage {
    informed(|information| {
        information
            .string(link_information::KIND, "veth")
            .string(link_information::PORT_KIND, "bridge")
            .nest(link_information::PORT_DATA, data);
    })
}

/// Verifies: REQ-NETLINK-26. Technique: partition. Oracle: specification.
/// A port's flags are read where its master is a bridge, each as said;
/// a link of no bridge has none, and a bond's member is no bridge's port.
#[test]
fn a_bridge_port_s_flags_are_read_where_it_is_one() {
    let port = link(&ported(|data| {
        data.u8(bridge_port::LEARNING, 0)
            .u8(bridge_port::UNICAST_FLOOD, 1)
            .u8(bridge_port::MULTICAST_FLOOD, 0)
            .u8(bridge_port::BROADCAST_FLOOD, 1)
            .u8(bridge_port::ISOLATED, 1)
            .u8(bridge_port::LOCKED, 1)
            .u8(bridge_port::MAB, 0)
            .u8(bridge_port::NEIGHBOUR_SUPPRESSION, 1)
            .u32(bridge_port::MULTICAST_GROUPS_MOST, 64)
            .u8(bridge_port::FAST_LEAVE, 1)
            .u32(kernel::IFLA_BRPORT_COST as u16, 100);
    }))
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
        link(&ported(|_| {})).expect("a link").port,
        Some(BridgePort::default())
    );
    let bonded = informed(|information| {
        information.string(link_information::PORT_KIND, "bond");
    });
    assert_eq!(link(&bonded).expect("a link").port, None);
    let data_alone = informed(|information| {
        information.nest(link_information::PORT_DATA, |data| {
            data.u8(bridge_port::LEARNING, 1);
        });
    });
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
    let Ok(RouteNetlinkMessage::NewLink(message)) = set_bridge_port(5, &flags) else {
        panic!("RTM_NEWLINK");
    };
    assert_eq!(message.index, 5);
    assert_eq!(
        message.attributes,
        written(|writer| {
            writer.nest(link_attribute::INFORMATION, |information| {
                information
                    .string(link_information::PORT_KIND, "bridge")
                    .nest(link_information::PORT_DATA, |data| {
                        data.u8(bridge_port::LEARNING, 0)
                            .u8(bridge_port::ISOLATED, 1)
                            .u32(bridge_port::MULTICAST_GROUPS_MOST, 8);
                    });
            });
        })
    );
    let name = written(|writer| {
        writer.string(link_attribute::NAME, "lan_a");
    });
    // What is set is read back as set.
    let mut back = message.clone();
    back.attributes.extend_from_slice(&name);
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
    let Ok(RouteNetlinkMessage::NewLink(mut message)) = set_bridge_port(5, &every) else {
        panic!("RTM_NEWLINK");
    };
    message.attributes.extend_from_slice(&name);
    assert_eq!(link(&message).expect("a link").port, Some(every));
    // A port that says no flag sets none: its data is empty.
    let Ok(RouteNetlinkMessage::NewLink(message)) = set_bridge_port(5, &BridgePort::default())
    else {
        panic!("RTM_NEWLINK");
    };
    assert_eq!(
        message.attributes,
        written(|writer| {
            writer.nest(link_attribute::INFORMATION, |information| {
                information
                    .string(link_information::PORT_KIND, "bridge")
                    .nest(link_information::PORT_DATA, |_| {});
            });
        })
    );
}

/// Verifies: REQ-NETLINK-31, REQ-NETLINK-4, REQ-NETLINK-6. Technique: boundary. Oracle: specification.
/// A kind's data whose value is not of its size -- a bond's mode, a VLAN's
/// id, a bridge's filtering, a macvlan link's mode -- is no link the
/// kernel wrote: the message is malformed, and no link is read of it. An
/// attribute of the information no reader knows is passed over, the kind
/// read beside it; an address of no IP family is none.
#[test]
fn a_kind_s_data_of_another_size_refuses_the_link_and_unknown_information_is_kept() {
    let wrong: [(&str, u16, &[u8]); 4] = [
        ("bond", bond::MODE, &[1, 0]),
        ("vlan", vlan::ID, &[5]),
        ("bridge", bridge::VLAN_FILTERING, &[1, 0]),
        ("macvlan", macvlan::MODE, &[4, 0]),
    ];
    for (word, kind, value) in wrong {
        let message = named("x", |writer| {
            writer.nest(link_attribute::INFORMATION, |information| {
                information.string(link_information::KIND, word).nest(
                    link_information::DATA,
                    |data| {
                        data.put(kind, value);
                    },
                );
            });
        });
        assert_eq!(link(&message), None, "{word}");
        assert_eq!(
            reread(&RouteNetlinkMessage::NewLink(message)),
            Err(Malformed),
            "{word}"
        );
    }
    assert_eq!(
        kind(|information| {
            information
                .put(UNKNOWN, &[1, 2, 3, 4])
                .string(link_information::KIND, "dummy");
        }),
        KernelKind::Dummy
    );
    assert_eq!(ip_address(family::BRIDGE, &[0; 4]), Err(Malformed));
    assert_eq!(ip_address(family::UNSPECIFIED, &[0; 16]), Err(Malformed));
}

/// A message of the bridge family's dump with `infos`, each its flags and
/// its VLAN's id (`struct bridge_vlan_info`).
fn bridged(infos: &[(u16, u16)]) -> LinkMessage {
    LinkMessage {
        family: family::BRIDGE,
        index: 5,
        attributes: written(|writer| {
            writer.nest(link_attribute::FAMILY_SPECIFIC, |specific| {
                for (flags, vid) in infos {
                    specific.put(
                        bridge_specific::VLAN_INFORMATION,
                        &[flags.to_ne_bytes(), vid.to_ne_bytes()].concat(),
                    );
                }
            });
        }),
        ..LinkMessage::default()
    }
}

/// Verifies: REQ-NETLINK-26. Technique: partition, boundary. Oracle: specification.
/// A port's VLANs, one by one and in ranges, each with its PVID and
/// untagged flags; a range that does not close, or opens within
/// another, or runs backwards, is refused as malformed.
#[test]
fn a_port_s_vlans_are_read_one_by_one_and_in_ranges() {
    use super::bridge_specific::{PVID, RANGE_BEGIN, RANGE_END, UNTAGGED};
    let vlans = port_vlans(&bridged(&[
        (PVID | UNTAGGED, 1),
        (RANGE_BEGIN, 10),
        (RANGE_END, 12),
        (UNTAGGED | RANGE_BEGIN, 20),
        (UNTAGGED | RANGE_END, 20),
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
        &[(RANGE_BEGIN, 10)][..],
        &[(RANGE_END, 10)],
        &[(RANGE_BEGIN, 10), (RANGE_BEGIN, 11), (RANGE_END, 12)],
        &[(RANGE_BEGIN, 10), (0, 11)],
        &[(RANGE_BEGIN, 12), (RANGE_END, 10)],
    ] {
        assert_eq!(port_vlans(&bridged(broken)), Err(Malformed), "{broken:?}");
    }
    let mut unspecified = bridged(&[(0, 1)]);
    unspecified.family = family::UNSPECIFIED;
    assert_eq!(
        port_vlans(&unspecified),
        Ok(None),
        "no message of the bridge family"
    );
    // An attribute of the bridge family that is no VLAN's says none.
    let other = LinkMessage {
        attributes: written(|writer| {
            writer.string(link_attribute::NAME, "br0").nest(
                link_attribute::FAMILY_SPECIFIC,
                |specific| {
                    specific.u16(bridge_specific::FLAGS, bridge_specific::SELF);
                },
            );
        }),
        ..bridged(&[])
    };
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
    let Ok(RouteNetlinkMessage::GetLink(dump)) = bridge_vlans() else {
        panic!("RTM_GETLINK");
    };
    assert_eq!(dump.family, family::BRIDGE);
    assert_eq!(
        dump.attributes,
        written(|writer| {
            writer.u32(
                link_attribute::EXTENSION_MASK,
                bridge_specific::VLANS_IN_RANGES,
            );
        })
    );
    let pvid = VlanMembership {
        pvid: true,
        untagged: true,
    };
    let table = BTreeMap::from([(7, pvid), (8, VlanMembership::default())]);
    let Ok(RouteNetlinkMessage::SetLink(added)) = add_vlans(5, &table, false) else {
        panic!("RTM_SETLINK");
    };
    assert_eq!((added.family, added.index), (family::BRIDGE, 5));
    assert_eq!(
        port_vlans(&added).map(|port| port.map(|port| port.vlans)),
        Ok(Some(table))
    );
    let Ok(RouteNetlinkMessage::SetLink(own)) =
        add_vlans(3, &BTreeMap::from([(7, VlanMembership::default())]), true)
    else {
        panic!("RTM_SETLINK");
    };
    assert_eq!(
        own.attributes,
        written(|writer| {
            writer.nest(link_attribute::FAMILY_SPECIFIC, |specific| {
                specific
                    .u16(bridge_specific::FLAGS, bridge_specific::SELF)
                    .put(
                        bridge_specific::VLAN_INFORMATION,
                        &[0_u16.to_ne_bytes(), 7_u16.to_ne_bytes()].concat(),
                    );
            });
        })
    );
    let Ok(RouteNetlinkMessage::DeleteLink(removed)) =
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

/// Verifies: REQ-NETLINK-26. Technique: partition. Oracle: specification
/// (`rtnetlink.h`, the bridge's `br_changelink`). A bridge's filtering by
/// VLAN and its learning of link-local frames set by `RTM_NEWLINK` of the
/// bridge with its kind, `IFLA_BR_VLAN_FILTERING` and
/// `IFLA_BR_MULTI_BOOLOPT`, read back as the bridge's kind says them; a
/// message of the bridge family's dump is no link, and the VLANs it says
/// are its port's, found by the port's index.
#[test]
fn a_bridge_s_filtering_is_set_by_its_data_and_its_ports_vlans_are_found_by_index() {
    let options = |value: u32, mask: u32| [value.to_ne_bytes(), mask.to_ne_bytes()].concat();
    let no_learning = bridge::NO_LINK_LOCAL_LEARNING;
    for (on, learning) in [(false, false), (true, false), (false, true), (true, true)] {
        let attributes = written(|writer| {
            writer.nest(link_attribute::INFORMATION, |information| {
                information.string(link_information::KIND, "bridge").nest(
                    link_information::DATA,
                    |data| {
                        data.u8(bridge::VLAN_FILTERING, u8::from(on)).put(
                            bridge::BOOLEAN_OPTIONS,
                            &options(if learning { 0 } else { no_learning }, no_learning),
                        );
                    },
                );
            });
        });
        assert_eq!(
            set_bridge(4, on, learning),
            Ok(RouteNetlinkMessage::NewLink(LinkMessage {
                index: 4,
                attributes: attributes.clone(),
                ..LinkMessage::default()
            }))
        );
        let named = LinkMessage {
            index: 4,
            attributes: [
                attributes,
                written(|writer| {
                    writer.string(link_attribute::NAME, "lab");
                }),
            ]
            .concat(),
            ..LinkMessage::default()
        };
        assert_eq!(
            link(&named).expect("a link").kind,
            KernelKind::Bridge {
                vlan_filtering: Some(on),
                link_local_learning: Some(learning),
            }
        );
    }
    // Another boolean option alone says nothing of link-local learning; a
    // structure of another size than its eight bytes refuses the link.
    let bridge_of = |value: &[u8]| LinkMessage {
        attributes: written(|writer| {
            writer.string(link_attribute::NAME, "lab").nest(
                link_attribute::INFORMATION,
                |information| {
                    information.string(link_information::KIND, "bridge").nest(
                        link_information::DATA,
                        |data| {
                            data.put(bridge::BOOLEAN_OPTIONS, value);
                        },
                    );
                },
            );
        }),
        ..LinkMessage::default()
    };
    assert_eq!(
        link(&bridge_of(&options(0x2, 0x2))).expect("a link").kind,
        KernelKind::Bridge {
            vlan_filtering: None,
            link_local_learning: None,
        }
    );
    assert_eq!(read_link(&bridge_of(&[0; 4])), Err(Malformed));
    let mut port = bridged(&[(bridge_specific::PVID | bridge_specific::UNTAGGED, 30)]);
    port.attributes.extend(written(|writer| {
        writer.string(link_attribute::NAME, "lab_port");
    }));
    assert_eq!(link(&port), None);
    let pvid = VlanMembership {
        pvid: true,
        untagged: true,
    };
    let observed = Observed {
        vlans: vec![port_vlans(&port).expect("read").expect("a port's")],
        ..Observed::default()
    };
    assert_eq!(observed.vlans_of(5), BTreeMap::from([(30, pvid)]));
    assert_eq!(observed.vlans_of(6), BTreeMap::new());
}

/// Verifies: REQ-NETLINK-31, REQ-NETLINK-6. Technique: exhaustive. Oracle: specification.
/// The kernel's headers decide (`linux/socket.h`, `linux/rtnetlink.h`):
/// the families' numbers and the group of the links' announcements.
#[test]
fn the_families_and_the_links_announcements_are_the_kernel_s() {
    for (ours, theirs) in [
        (family::UNSPECIFIED, network::AF_UNSPEC),
        (family::UNIX, network::AF_UNIX),
        (family::INET, network::AF_INET),
        (family::INET6, network::AF_INET6),
        (family::BRIDGE, network::AF_BRIDGE),
        (family::PACKET, network::AF_PACKET),
    ] {
        assert_eq!(u32::from(ours), theirs, "{theirs}");
    }
    assert_eq!(LINK_ANNOUNCEMENTS, kernel::RTMGRP_LINK);
}

/// Verifies: REQ-NETLINK-31, REQ-NETLINK-6, REQ-NETLINK-26. Technique: exhaustive. Oracle: specification.
/// The kernel's headers decide (`linux/if.h`, `linux/if_link.h`,
/// `linux/if_arp.h`): a link's flags, attributes and information, its
/// XDP programs and link-layer types, and what a dump of the bridge
/// family asks beside a link.
#[test]
fn a_link_s_flags_attributes_and_information_are_the_kernel_s() {
    use network::net_device_flags::{
        IFF_LOOPBACK, IFF_LOWER_UP, IFF_MULTICAST, IFF_POINTOPOINT, IFF_UP,
    };
    for (ours, theirs) in [
        (link_flags::UP, IFF_UP),
        (link_flags::LOOPBACK, IFF_LOOPBACK),
        (link_flags::POINT_TO_POINT, IFF_POINTOPOINT),
        (link_flags::MULTICAST, IFF_MULTICAST),
        (link_flags::LOWER_UP, IFF_LOWER_UP),
    ] {
        assert_eq!(ours, theirs as u32, "{theirs:?}");
    }
    for (ours, theirs) in [
        (link_attribute::ADDRESS, kernel::IFLA_ADDRESS),
        (link_attribute::NAME, kernel::IFLA_IFNAME),
        (link_attribute::MTU, kernel::IFLA_MTU),
        (link_attribute::LINK, kernel::IFLA_LINK),
        (link_attribute::MASTER, kernel::IFLA_MASTER),
        (link_attribute::OPERATIONAL_STATE, kernel::IFLA_OPERSTATE),
        (link_attribute::INFORMATION, kernel::IFLA_LINKINFO),
        (link_attribute::FAMILY_SPECIFIC, kernel::IFLA_AF_SPEC),
        (link_attribute::EXTENSION_MASK, kernel::IFLA_EXT_MASK),
        (link_attribute::PERMANENT_ADDRESS, kernel::IFLA_PERM_ADDRESS),
        (link_attribute::XDP, kernel::IFLA_XDP),
    ] {
        assert_eq!(ours, theirs as u16, "{theirs:?}");
    }
    for (ours, theirs) in [
        (xdp::NATIVE_PROGRAM, kernel::IFLA_XDP_DRV_PROG_ID),
        (xdp::GENERIC_PROGRAM, kernel::IFLA_XDP_SKB_PROG_ID),
    ] {
        assert_eq!(ours, theirs as u16, "{theirs:?}");
    }
    // `linux/if_arp.h`, as the C library's crate says it.
    assert_eq!(link_type::ETHERNET, libc::ARPHRD_ETHER);
    assert_eq!(link_type::PPP, libc::ARPHRD_PPP);
    for (ours, theirs) in [
        (link_information::KIND, kernel::IFLA_INFO_KIND),
        (link_information::DATA, kernel::IFLA_INFO_DATA),
        (link_information::PORT_KIND, kernel::IFLA_INFO_SLAVE_KIND),
        (link_information::PORT_DATA, kernel::IFLA_INFO_SLAVE_DATA),
    ] {
        assert_eq!(ours, theirs as u16, "{theirs:?}");
    }
    assert_eq!(
        bridge_specific::VLANS_IN_RANGES,
        kernel::RTEXT_FILTER_BRVLAN_COMPRESSED
    );
}

/// Verifies: REQ-NETLINK-31, REQ-NETLINK-6, REQ-NETLINK-26. Technique: exhaustive. Oracle: specification.
/// The kernel's headers decide (`linux/if_link.h`, `linux/ip.h`): each
/// kind's data and modes, a bridge port's flags and the IPv4
/// configuration's. `BOND_MODE_*` (`linux/if_bonding.h`), `VETH_INFO_PEER`
/// (`linux/veth.h`), `VLAN_FLAG_REORDER_HDR` (`linux/if_vlan.h`) and the
/// rate of LACP are in neither linux-raw-sys nor the C library's crate:
/// the kernel's own answers hold them (`tests/kernel.rs`).
#[test]
fn each_kind_s_data_and_modes_are_the_kernel_s() {
    for (ours, theirs) in [
        (bond::MODE, kernel::IFLA_BOND_MODE),
        (bond::LINK_CHECK_INTERVAL, kernel::IFLA_BOND_MIIMON),
        (bond::LACP_RATE, kernel::IFLA_BOND_AD_LACP_RATE),
    ] {
        assert_eq!(ours, theirs as u16, "{theirs:?}");
    }
    assert_eq!(
        bond_port::PERMANENT_ADDRESS,
        kernel::IFLA_BOND_SLAVE_PERM_HWADDR as u16
    );
    assert_eq!(vlan::ID, kernel::IFLA_VLAN_ID as u16);
    for (ours, theirs) in [
        (vxlan::ID, kernel::IFLA_VXLAN_ID),
        (vxlan::LOCAL, kernel::IFLA_VXLAN_LOCAL),
        (vxlan::PORT, kernel::IFLA_VXLAN_PORT),
    ] {
        assert_eq!(ours, theirs as u16, "{theirs:?}");
    }
    assert_eq!(vlan::FLAGS, kernel::IFLA_VLAN_FLAGS as u16);
    assert_eq!(
        bridge::VLAN_FILTERING,
        kernel::IFLA_BR_VLAN_FILTERING as u16
    );
    assert_eq!(
        bridge::BOOLEAN_OPTIONS,
        kernel::IFLA_BR_MULTI_BOOLOPT as u16
    );
    for (ours, theirs) in [
        (bridge_port::FAST_LEAVE, kernel::IFLA_BRPORT_FAST_LEAVE),
        (bridge_port::LEARNING, kernel::IFLA_BRPORT_LEARNING),
        (
            bridge_port::UNICAST_FLOOD,
            kernel::IFLA_BRPORT_UNICAST_FLOOD,
        ),
        (
            bridge_port::MULTICAST_FLOOD,
            kernel::IFLA_BRPORT_MCAST_FLOOD,
        ),
        (
            bridge_port::BROADCAST_FLOOD,
            kernel::IFLA_BRPORT_BCAST_FLOOD,
        ),
        (
            bridge_port::NEIGHBOUR_SUPPRESSION,
            kernel::IFLA_BRPORT_NEIGH_SUPPRESS,
        ),
        (bridge_port::ISOLATED, kernel::IFLA_BRPORT_ISOLATED),
        (bridge_port::LOCKED, kernel::IFLA_BRPORT_LOCKED),
        (bridge_port::MAB, kernel::IFLA_BRPORT_MAB),
        (
            bridge_port::MULTICAST_GROUPS_MOST,
            kernel::IFLA_BRPORT_MCAST_MAX_GROUPS,
        ),
    ] {
        assert_eq!(ours, theirs as u16, "{theirs:?}");
    }
    assert_eq!(macvlan::MODE, kernel::IFLA_MACVLAN_MODE as u16);
    for (ours, theirs) in [
        (macvlan::PRIVATE, kernel::macvlan_mode::MACVLAN_MODE_PRIVATE),
        (macvlan::VEPA, kernel::macvlan_mode::MACVLAN_MODE_VEPA),
        (macvlan::BRIDGE, kernel::macvlan_mode::MACVLAN_MODE_BRIDGE),
        (
            macvlan::PASSTHRU,
            kernel::macvlan_mode::MACVLAN_MODE_PASSTHRU,
        ),
    ] {
        assert_eq!(ours, theirs as u32, "{theirs:?}");
    }
    assert_eq!(inet::CONFIGURATION, kernel::IFLA_INET_CONF as u16);
    for (ours, theirs) in [
        (inet::PROXY_ARP, network::IPV4_DEVCONF_PROXY_ARP),
        (
            inet::ACCEPT_REDIRECTS,
            network::IPV4_DEVCONF_ACCEPT_REDIRECTS,
        ),
        (
            inet::SECURE_REDIRECTS,
            network::IPV4_DEVCONF_SECURE_REDIRECTS,
        ),
        (inet::SEND_REDIRECTS, network::IPV4_DEVCONF_SEND_REDIRECTS),
        (inet::RP_FILTER, network::IPV4_DEVCONF_RP_FILTER),
        (
            inet::PROMOTE_SECONDARIES,
            network::IPV4_DEVCONF_PROMOTE_SECONDARIES,
        ),
        (inet::PROXY_ARP_PVLAN, network::IPV4_DEVCONF_PROXY_ARP_PVLAN),
        (
            inet::IGNORE_ROUTES_WITH_LINKDOWN,
            network::IPV4_DEVCONF_IGNORE_ROUTES_WITH_LINKDOWN,
        ),
    ] {
        assert_eq!(ours, theirs as u16, "{theirs:?}");
    }
}

/// Verifies: REQ-NETLINK-31, REQ-NETLINK-6. Technique: exhaustive. Oracle: specification.
/// The kernel's headers decide (`linux/if_addr.h`, `linux/rtnetlink.h`,
/// `linux/fib_rules.h`, `linux/neighbour.h`): the attributes, flags,
/// types, scopes and actions of addresses, routes, rules and neighbours.
#[test]
fn the_addresses_routes_rules_and_neighbours_numbers_are_the_kernel_s() {
    for (ours, theirs) in [
        (address_attribute::ADDRESS, kernel::IFA_ADDRESS),
        (address_attribute::LOCAL, kernel::IFA_LOCAL),
        (address_attribute::BROADCAST, kernel::IFA_BROADCAST),
        (address_attribute::FLAGS, kernel::IFA_FLAGS),
        (address_attribute::PROTOCOL, kernel::IFA_PROTO),
    ] {
        assert_eq!(ours, theirs as u16, "{theirs:?}");
    }
    assert_eq!(address_attribute::NO_DAD, kernel::IFA_F_NODAD);
    assert_eq!(
        u32::from(address_attribute::HEADER_NO_DAD),
        kernel::IFA_F_NODAD
    );
    assert_eq!(address_attribute::DAD_FAILED, kernel::IFA_F_DADFAILED);
    for (ours, theirs) in [
        (route_attribute::DESTINATION, kernel::rtattr_type_t::RTA_DST),
        (route_attribute::SOURCE, kernel::rtattr_type_t::RTA_SRC),
        (route_attribute::INPUT_LINK, kernel::rtattr_type_t::RTA_IIF),
        (route_attribute::MARK, kernel::rtattr_type_t::RTA_MARK),
        (route_attribute::OUTPUT_LINK, kernel::rtattr_type_t::RTA_OIF),
        (route_attribute::GATEWAY, kernel::rtattr_type_t::RTA_GATEWAY),
        (
            route_attribute::PRIORITY,
            kernel::rtattr_type_t::RTA_PRIORITY,
        ),
        (route_attribute::TABLE, kernel::rtattr_type_t::RTA_TABLE),
        (route_attribute::METRICS, kernel::rtattr_type_t::RTA_METRICS),
    ] {
        assert_eq!(ours, theirs as u16, "{theirs:?}");
    }
    assert_eq!(
        route_attribute::CONGESTION_CONTROL,
        kernel::RTAX_CC_ALGO as u16
    );
    assert_eq!(route_attribute::LOOKUP_TABLE, kernel::RTM_F_LOOKUP_TABLE);
    assert_eq!(route_attribute::FIB_MATCH, kernel::RTM_F_FIB_MATCH);
    assert_eq!(UNICAST, kernel::RTN_UNICAST as u8);
    assert_eq!(route_attribute::UNICAST, kernel::RTN_UNICAST as u8);
    assert_eq!(route_attribute::LOCAL, kernel::RTN_LOCAL as u8);
    assert_eq!(route_attribute::BLACKHOLE, kernel::RTN_BLACKHOLE as u8);
    for (ours, theirs) in [
        (
            route_attribute::SCOPE_UNIVERSE,
            kernel::rt_scope_t::RT_SCOPE_UNIVERSE,
        ),
        (
            route_attribute::SCOPE_LINK,
            kernel::rt_scope_t::RT_SCOPE_LINK,
        ),
        (
            route_attribute::SCOPE_NOWHERE,
            kernel::rt_scope_t::RT_SCOPE_NOWHERE,
        ),
    ] {
        assert_eq!(ours, theirs as u8, "{theirs:?}");
    }
    for (ours, theirs) in [
        (rule_attribute::PRIORITY, kernel::FRA_PRIORITY),
        (rule_attribute::FIREWALL_MARK, kernel::FRA_FWMARK),
        (
            rule_attribute::SUPPRESS_PREFIX_LENGTH,
            kernel::FRA_SUPPRESS_PREFIXLEN,
        ),
        (rule_attribute::TABLE, kernel::FRA_TABLE),
        (rule_attribute::FIREWALL_MASK, kernel::FRA_FWMASK),
        (rule_attribute::LAYER_3_MASTER, kernel::FRA_L3MDEV),
        (rule_attribute::PROTOCOL, kernel::FRA_PROTOCOL),
    ] {
        assert_eq!(ours, theirs as u16, "{theirs:?}");
    }
    assert_eq!(rule_attribute::TO_TABLE, kernel::FR_ACT_TO_TBL as u8);
    assert_eq!(rule_attribute::INVERT, kernel::FIB_RULE_INVERT);
    assert_eq!(neighbour_attribute::DESTINATION, kernel::NDA_DST as u16);
    assert_eq!(
        neighbour_attribute::LINK_LAYER_ADDRESS,
        kernel::NDA_LLADDR as u16
    );
}

/// One message of each kind, its header's fields nought and `attributes`
/// its attributes, beside its kind's number (`RTM_*`) and the size of its
/// header as the kernel's struct has it.
fn every_kind(attributes: &[u8]) -> Vec<(RouteNetlinkMessage, u16, usize)> {
    use RouteNetlinkMessage::{
        DeleteAddress, DeleteLink, DeleteNeighbour, DeleteRoute, DeleteRule, GetAddress, GetLink,
        GetNeighbour, GetRoute, GetRule, NewAddress, NewLink, NewNeighbour, NewRoute, NewRule,
        SetLink,
    };
    let link = LinkMessage {
        attributes: attributes.to_vec(),
        ..LinkMessage::default()
    };
    let address = AddressMessage {
        attributes: attributes.to_vec(),
        ..AddressMessage::default()
    };
    let route = RouteMessage {
        attributes: attributes.to_vec(),
        ..RouteMessage::default()
    };
    let neighbour = NeighbourMessage {
        attributes: attributes.to_vec(),
        ..NeighbourMessage::default()
    };
    let rule = RuleMessage {
        attributes: attributes.to_vec(),
        ..RuleMessage::default()
    };
    let link_header = size_of::<kernel::ifinfomsg>();
    let address_header = size_of::<kernel::ifaddrmsg>();
    let route_header = size_of::<kernel::rtmsg>();
    let neighbour_header = size_of::<kernel::ndmsg>();
    let rule_header = size_of::<kernel::fib_rule_hdr>();
    vec![
        (
            NewLink(link.clone()),
            kernel::RTM_NEWLINK as u16,
            link_header,
        ),
        (
            DeleteLink(link.clone()),
            kernel::RTM_DELLINK as u16,
            link_header,
        ),
        (
            GetLink(link.clone()),
            kernel::RTM_GETLINK as u16,
            link_header,
        ),
        (SetLink(link), kernel::RTM_SETLINK as u16, link_header),
        (
            NewAddress(address.clone()),
            kernel::RTM_NEWADDR as u16,
            address_header,
        ),
        (
            DeleteAddress(address.clone()),
            kernel::RTM_DELADDR as u16,
            address_header,
        ),
        (
            GetAddress(address),
            kernel::RTM_GETADDR as u16,
            address_header,
        ),
        (
            NewRoute(route.clone()),
            kernel::RTM_NEWROUTE as u16,
            route_header,
        ),
        (
            DeleteRoute(route.clone()),
            kernel::RTM_DELROUTE as u16,
            route_header,
        ),
        (GetRoute(route), kernel::RTM_GETROUTE as u16, route_header),
        (
            NewNeighbour(neighbour.clone()),
            kernel::RTM_NEWNEIGH as u16,
            neighbour_header,
        ),
        (
            DeleteNeighbour(neighbour.clone()),
            kernel::RTM_DELNEIGH as u16,
            neighbour_header,
        ),
        (
            GetNeighbour(neighbour),
            kernel::RTM_GETNEIGH as u16,
            neighbour_header,
        ),
        (
            NewRule(rule.clone()),
            kernel::RTM_NEWRULE as u16,
            rule_header,
        ),
        (
            DeleteRule(rule.clone()),
            kernel::RTM_DELRULE as u16,
            rule_header,
        ),
        (GetRule(rule), kernel::RTM_GETRULE as u16, rule_header),
    ]
}

/// Verifies: REQ-NETLINK-31, REQ-NETLINK-1. Technique: exhaustive. Oracle: specification.
/// The kernel's header decides (`linux/rtnetlink.h`): each kind of
/// message is framed with its `RTM_*` number, and its header written as
/// long as the kernel's struct of it.
#[test]
fn every_message_kind_is_numbered_and_framed_as_the_kernel_s() {
    for (message, theirs, header) in every_kind(&[]) {
        assert_eq!(message.message_type(), theirs, "{message:?}");
        let mut payload = crate::Buffer::new();
        message.write(&mut payload);
        assert_eq!(payload.len(), header, "{message:?}");
    }
}

/// Attributes of types no reader of the route family takes, of any
/// values, as the kernel frames them.
fn any_attributes() -> impl Strategy<Value = Vec<u8>> {
    proptest::collection::vec(
        (
            BEYOND_THE_ROUTE_FAMILY..NETWORK_ORDER,
            proptest::collection::vec(any::<u8>(), 0..24),
        ),
        0..6,
    )
    .prop_map(|said| framed(&said))
}

/// A link's message, every field of any value.
fn any_link() -> impl Strategy<Value = LinkMessage> {
    (any::<(u8, u16, u32, u32, u32)>(), any_attributes())
        .prop_map(
            |((family, link_type, index, flags, change), attributes)| LinkMessage {
                family,
                link_type,
                index,
                flags,
                change,
                attributes,
            },
        )
        .boxed()
}

/// An address's message, every field of any value.
fn any_address() -> impl Strategy<Value = AddressMessage> {
    (any::<[u8; 4]>(), any::<u32>(), any_attributes())
        .prop_map(
            |([family, prefix_length, flags, scope], index, attributes)| AddressMessage {
                family,
                prefix_length,
                flags,
                scope,
                index,
                attributes,
            },
        )
        .boxed()
}

/// A route's message, every field of any value.
fn any_route() -> impl Strategy<Value = RouteMessage> {
    (any::<[u8; 8]>(), any::<u32>(), any_attributes())
        .prop_map(
            |(
                [
                    family,
                    destination_length,
                    source_length,
                    type_of_service,
                    table,
                    protocol,
                    scope,
                    kind,
                ],
                flags,
                attributes,
            )| RouteMessage {
                family,
                destination_length,
                source_length,
                type_of_service,
                table,
                protocol,
                scope,
                kind,
                flags,
                attributes,
            },
        )
        .boxed()
}

/// A neighbour's message, every field of any value.
fn any_neighbour() -> impl Strategy<Value = NeighbourMessage> {
    (any::<(u8, u32, u16, u8, u8)>(), any_attributes())
        .prop_map(
            |((family, index, state, flags, kind), attributes)| NeighbourMessage {
                family,
                index,
                state,
                flags,
                kind,
                attributes,
            },
        )
        .boxed()
}

/// A routing rule's message, every field of any value.
fn any_rule() -> impl Strategy<Value = RuleMessage> {
    (any::<[u8; 6]>(), any::<u32>(), any_attributes())
        .prop_map(
            |(
                [
                    family,
                    destination_length,
                    source_length,
                    type_of_service,
                    table,
                    action,
                ],
                flags,
                attributes,
            )| RuleMessage {
                family,
                destination_length,
                source_length,
                type_of_service,
                table,
                action,
                flags,
                attributes,
            },
        )
        .boxed()
}

/// A message of every kind, its header's fields and its attributes of any
/// value.
fn any_message() -> impl Strategy<Value = RouteNetlinkMessage> {
    use RouteNetlinkMessage::{
        DeleteAddress, DeleteLink, DeleteNeighbour, DeleteRoute, DeleteRule, GetAddress, GetLink,
        GetNeighbour, GetRoute, GetRule, NewAddress, NewLink, NewNeighbour, NewRoute, NewRule,
        SetLink,
    };
    prop_oneof![
        any_link().prop_map(NewLink),
        any_link().prop_map(DeleteLink),
        any_link().prop_map(GetLink),
        any_link().prop_map(SetLink),
        any_address().prop_map(NewAddress),
        any_address().prop_map(DeleteAddress),
        any_address().prop_map(GetAddress),
        any_route().prop_map(NewRoute),
        any_route().prop_map(DeleteRoute),
        any_route().prop_map(GetRoute),
        any_neighbour().prop_map(NewNeighbour),
        any_neighbour().prop_map(DeleteNeighbour),
        any_neighbour().prop_map(GetNeighbour),
        any_rule().prop_map(NewRule),
        any_rule().prop_map(DeleteRule),
        any_rule().prop_map(GetRule),
    ]
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-NETLINK-31, REQ-NETLINK-1, REQ-NETLINK-6. Technique: property. Oracle: relation.
    /// Property: every kind of message, written as the kernel frames it,
    /// is read back by its type the same -- each field of its header,
    /// its attributes byte for byte.
    #[test]
    fn every_message_kind_written_is_read_back_the_same(message in any_message()) {
        prop_assert_eq!(reread(&message), Ok(message));
    }
}

/// Verifies: REQ-NETLINK-31, REQ-NETLINK-6, REQ-NETLINK-20. Technique: partition. Oracle: specification.
/// An attribute of a type no reader knows -- one a later kernel may add,
/// flagged or nested -- is kept as the kernel wrote it, byte for byte,
/// and is never an error: in a link's message, which reads as its link,
/// and in every other kind.
#[test]
fn unknown_attributes_are_kept_byte_for_byte_and_never_refused() {
    let unknown = written(|writer| {
        writer.put(UNKNOWN, &[1, 2, 3]).nest(UNKNOWN, |inner| {
            inner.u32(UNKNOWN, 7);
        });
    });
    let mut message = named("eth0", |_| {});
    message.attributes.extend_from_slice(&unknown);
    let Ok(RouteNetlinkMessage::NewLink(read)) =
        reread(&RouteNetlinkMessage::NewLink(message.clone()))
    else {
        panic!("RTM_NEWLINK, read");
    };
    assert_eq!(read.attributes, message.attributes);
    assert_eq!(link(&read).map(|found| found.name), Some("eth0".to_owned()));
    for (message, _, _) in every_kind(&unknown) {
        assert_eq!(reread(&message), Ok(message.clone()), "{message:?}");
    }
}

/// Verifies: REQ-NETLINK-4. Technique: boundary. Oracle: specification.
/// A payload shorter than its kind's header by one byte, or empty, is
/// refused; one of the header alone is read.
#[test]
fn a_payload_shorter_than_its_kind_s_header_is_malformed() {
    for (message, theirs, header) in every_kind(&[]) {
        let mut payload = crate::Buffer::new();
        message.write(&mut payload);
        assert_eq!(
            RouteNetlinkMessage::read(theirs, &payload[..header]),
            Ok(message.clone())
        );
        assert_eq!(
            RouteNetlinkMessage::read(theirs, &payload[..header - 1]),
            Err(Malformed),
            "{message:?}"
        );
        assert_eq!(
            RouteNetlinkMessage::read(theirs, &[]),
            Err(Malformed),
            "{message:?}"
        );
    }
}

/// Verifies: REQ-NETLINK-4, REQ-NETLINK-20. Technique: boundary. Oracle: specification.
/// An attribute whose length reaches past its message, or is less than
/// its own header, refuses the message; the whole attribute is read.
#[test]
fn attributes_that_overrun_their_message_are_malformed() {
    let attribute = written(|writer| {
        writer.u32(UNKNOWN, 1);
    });
    let overrun = &attribute[..attribute.len() - 2];
    // Its length cut to three, less than the attribute's header.
    let mut short = attribute.clone();
    short[..2].copy_from_slice(&3_u16.to_ne_bytes());
    for (message, theirs, _) in every_kind(&[]) {
        let mut payload = crate::Buffer::new();
        message.write(&mut payload);
        let whole = [&payload[..], &attribute[..]].concat();
        assert!(
            RouteNetlinkMessage::read(theirs, &whole).is_ok(),
            "{message:?}"
        );
        for broken in [overrun, short.as_slice()] {
            assert_eq!(
                RouteNetlinkMessage::read(theirs, &[&payload[..], broken].concat()),
                Err(Malformed),
                "{message:?}"
            );
        }
    }
    let mut payload = crate::Buffer::new();
    RouteNetlinkMessage::NewLink(LinkMessage::default()).write(&mut payload);
    payload.extend_from_slice(overrun);
    assert_eq!(LinkMessage::read(&payload), Err(Malformed));
}

/// Verifies: REQ-NETLINK-4. Technique: partition. Oracle: specification.
/// A type the route family's reader has no message of -- a control
/// message's, another kind of the family's (`RTM_NEWQDISC`,
/// `RTM_NEWNEXTHOP`), the last number -- is refused, whatever its payload.
#[test]
fn a_message_of_a_type_the_route_family_does_not_read_is_malformed() {
    let mut payload = crate::Buffer::new();
    RouteNetlinkMessage::NewLink(named("eth0", |_| {})).write(&mut payload);
    for unknown in [
        CONTROL_ERROR,
        CONTROL_DONE,
        kernel::RTM_NEWQDISC as u16,
        kernel::RTM_NEWNEXTHOP as u16,
        u16::MAX,
    ] {
        assert_eq!(
            RouteNetlinkMessage::read(unknown, &payload),
            Err(Malformed),
            "{unknown}"
        );
    }
}

/// Verifies: REQ-NETLINK-9. Technique: exhaustive. Oracle: specification.
/// The kernel's header decides (`IF_OPER_*`, `linux/if.h`): each state
/// is its number both ways, and every other number a state of its own,
/// said back as it came.
#[test]
fn an_operational_state_is_its_kernel_number_both_ways() {
    for (ours, theirs) in [
        (OperationalState::Unknown, network::IF_OPER_UNKNOWN),
        (OperationalState::NotPresent, network::IF_OPER_NOTPRESENT),
        (OperationalState::Down, network::IF_OPER_DOWN),
        (
            OperationalState::LowerLayerDown,
            network::IF_OPER_LOWERLAYERDOWN,
        ),
        (OperationalState::Testing, network::IF_OPER_TESTING),
        (OperationalState::Dormant, network::IF_OPER_DORMANT),
        (OperationalState::Up, network::IF_OPER_UP),
    ] {
        assert_eq!(u8::from(ours), theirs as u8, "{theirs:?}");
        assert_eq!(OperationalState::from(theirs as u8), ours, "{theirs:?}");
    }
    for number in 0..=u8::MAX {
        let state = OperationalState::from(number);
        assert_eq!(u8::from(state), number);
        assert_eq!(
            state == OperationalState::Other(number),
            number > network::IF_OPER_UP as u8,
            "{number}"
        );
    }
}

/// Verifies: REQ-NETLINK-6. Technique: exhaustive. Oracle: specification.
/// The kernel's header decides (`NUD_*`, `linux/neighbour.h`): each
/// state is read from its bit, and nought; every other number -- several
/// bits, one a later kernel may add -- is said as it came.
#[test]
fn a_neighbour_s_state_is_read_from_its_kernel_number() {
    let states = [
        (NeighbourState::None, kernel::NUD_NONE),
        (NeighbourState::Incomplete, kernel::NUD_INCOMPLETE),
        (NeighbourState::Reachable, kernel::NUD_REACHABLE),
        (NeighbourState::Stale, kernel::NUD_STALE),
        (NeighbourState::Delay, kernel::NUD_DELAY),
        (NeighbourState::Probe, kernel::NUD_PROBE),
        (NeighbourState::Failed, kernel::NUD_FAILED),
        (NeighbourState::NoArp, kernel::NUD_NOARP),
        (NeighbourState::Permanent, kernel::NUD_PERMANENT),
    ];
    for (ours, theirs) in states {
        assert_eq!(
            NeighbourState::from(neighbour_state(theirs)),
            ours,
            "{theirs}"
        );
    }
    for number in 0..=u16::MAX {
        let is_named = states
            .iter()
            .any(|(_, theirs)| u32::from(number) == *theirs);
        assert_eq!(
            NeighbourState::from(number) == NeighbourState::Other(number),
            !is_named,
            "{number}"
        );
    }
}

/// Verifies: REQ-NETLINK-31 (M3.170: `sockets-attributed` broken on every
/// image that carries it, its device made and taken away by the test
/// daemon). Technique: partition (the device made; the device taken
/// away). Oracle: specification -- rtnetlink(7) and the kernel's `vxlan`
/// attributes (`IFLA_VXLAN_ID`, `IFLA_VXLAN_PORT` in network byte order,
/// `IFLA_VXLAN_LOCAL`), as `ip link add <name> up type vxlan id <id>
/// dstport <port> local 127.0.0.1` asks them.
#[test]
fn a_vxlan_device_is_asked_as_ip_link_would_ask_it() {
    let RouteNetlinkMessage::NewLink(made) =
        add_vxlan("atomos-broken", 4242, 4799).expect("framed")
    else {
        panic!("a new link");
    };
    assert_eq!((made.flags, made.change), (link_flags::UP, link_flags::UP));
    let said = crate::attributes::read(&made.attributes).expect("read");
    assert_eq!(said.len(), 2);
    assert_eq!(said[0].kind, link_attribute::NAME);
    assert_eq!(said[0].string().as_deref(), Ok("atomos-broken"));
    assert_eq!(said[1].kind, link_attribute::INFORMATION);
    let information = crate::attributes::read(said[1].value).expect("read");
    assert_eq!(information[0].kind, link_information::KIND);
    assert_eq!(information[0].string().as_deref(), Ok("vxlan"));
    assert_eq!(information[1].kind, link_information::DATA);
    let data = crate::attributes::read(information[1].value).expect("read");
    let data: Vec<(u16, &[u8])> = data.iter().map(|one| (one.kind, one.value)).collect();
    assert_eq!(
        data,
        [
            (vxlan::ID, &4242_u32.to_ne_bytes()[..]),
            (vxlan::PORT, &4799_u16.to_be_bytes()[..]),
            (vxlan::LOCAL, &[127, 0, 0, 1][..]),
        ]
    );
    let RouteNetlinkMessage::DeleteLink(gone) = remove_link("atomos-broken").expect("framed")
    else {
        panic!("a link taken away");
    };
    let said = crate::attributes::read(&gone.attributes).expect("read");
    assert_eq!(said.len(), 1);
    assert_eq!(said[0].kind, link_attribute::NAME);
    assert_eq!(said[0].string().as_deref(), Ok("atomos-broken"));
    assert_eq!(gone.index, 0, "taken away by its name");
}

/// Verifies: REQ-NETLINK-6, REQ-NETLINK-4. Technique: partition. Oracle: specification.
/// A link's hardware address, the one it came with and the one a bond
/// holds it by (`IFLA_ADDRESS`, `IFLA_PERM_ADDRESS`, and
/// `IFLA_BOND_SLAVE_PERM_HWADDR` in a bond's port's data) are the link's,
/// read by the one reader every program asks; a bond's port data that does
/// not hold together, or an address of no length or longer than
/// `MAX_ADDR_LEN`, refuses the message for every reader alike.
#[test]
fn a_link_s_hardware_addresses_are_read_and_a_bond_port_s_data_held_whole() {
    let card = [0x52, 0x54, 0, 0, 0, 0x0a];
    let came_with = [0x52, 0x54, 0, 0, 0, 0x0b];
    let bonded = |data: Vec<u8>| {
        named("eth6", |writer| {
            writer
                .put(link_attribute::ADDRESS, &card)
                .put(link_attribute::PERMANENT_ADDRESS, &came_with)
                .nest(link_attribute::INFORMATION, |information| {
                    information
                        .string(link_information::KIND, "veth")
                        .string(link_information::PORT_KIND, "bond")
                        .put(link_information::PORT_DATA, &data);
                });
        })
    };
    let port = written(|data| {
        data.u32(kernel::IFLA_BOND_SLAVE_LINK_FAILURE_COUNT as u16, 0)
            .put(bond_port::PERMANENT_ADDRESS, &came_with);
    });
    let read = link(&bonded(port)).expect("a link");
    assert_eq!(
        (
            read.address.as_deref(),
            read.permanent_address.as_deref(),
            read.bond_address.as_deref()
        ),
        (Some(&card[..]), Some(&came_with[..]), Some(&came_with[..]))
    );
    assert_eq!(read.port, None, "a bond's port is no bridge's");
    // A link of no bond, and of no link layer's address: none of them.
    let alone = link(&named("wg0", |_| {})).expect("a link");
    assert_eq!(
        (alone.address, alone.permanent_address, alone.bond_address),
        (None, None, None)
    );
    // A bond's port data that overruns, and addresses of no length or too
    // long, refuse the message as the kernel's answer reads it.
    let refused = [
        bonded(vec![9, 0, 4, 0]),
        bonded(written(|data| {
            data.put(bond_port::PERMANENT_ADDRESS, &[]);
        })),
        bonded(written(|data| {
            data.put(bond_port::PERMANENT_ADDRESS, &[1; 33]);
        })),
        named("eth8", |writer| {
            writer.put(link_attribute::ADDRESS, &[1; 33]);
        }),
        named("eth9", |writer| {
            writer.put(link_attribute::PERMANENT_ADDRESS, &[]);
        }),
    ];
    for message in refused {
        assert_eq!(link(&message), None);
        assert_eq!(
            reread(&RouteNetlinkMessage::NewLink(message)),
            Err(Malformed)
        );
    }
    // The longest address the kernel has is read whole.
    let longest = named("ib0", |writer| {
        writer.put(link_attribute::ADDRESS, &[7; 32]);
    });
    assert_eq!(link(&longest).expect("a link").address, Some(vec![7; 32]));
}

/// A route of either family -- a default route among them --, through a
/// router of its own family or the other's (`RTA_VIA`) or on a link, of any
/// type, table, metric and maker, naming a congestion control or none.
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
                let family = Family::of(address);
                // A default route says no destination, and is read as every
                // address of its family.
                let destination = if length == 0 {
                    atomos_ip_address::Prefix::every(family)
                } else {
                    atomos_ip_address::Prefix::new(address, length).ok()?
                };
                // A router of the other family, at the same bits as far as
                // they go.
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
    /// table by a whole mark at most, from the bytes the kernel is sent:
    /// the writer and the reader are each other's inverse.
    #[test]
    fn a_rule_written_is_read_back_as_it_was(written in written_rules()) {
        let message = RouteNetlinkMessage::NewRule(super::rule_message(&written).expect("written"));
        let RouteNetlinkMessage::NewRule(read) = reread(&message).expect("read") else {
            return Err(TestCaseError::fail("a rule"));
        };
        prop_assert_eq!(rule(&read), Some(ObservedRule::Marked(written)));
    }

    /// Verifies: REQ-NETLINK-6. Technique: property. Oracle: relation.
    /// A route written is read back as it was, from the bytes the kernel
    /// is sent: the writer and the reader are each other's inverse.
    #[test]
    fn a_route_written_is_read_back_as_it_was(written in written_routes()) {
        let message = RouteNetlinkMessage::NewRoute(route_message(&written).expect("written"));
        let RouteNetlinkMessage::NewRoute(read) = reread(&message).expect("read") else {
            return Err(TestCaseError::fail("a route"));
        };
        prop_assert_eq!(route(&read), Some(written));
    }

    /// Verifies: REQ-NETLINK-6. Technique: property. Oracle: invariant (a
    /// name held is the name given, byte for byte).
    #[test]
    fn every_name_of_one_to_fifteen_bytes_is_held_as_it_is(name in "[ -~]{1,15}") {
        let held = Congestion::named(&name).expect("a name within the bound");
        prop_assert_eq!(held.bytes(), name.as_bytes());
        prop_assert_eq!(Congestion::named(&name), Some(held));
    }
}

/// Verifies: REQ-NETLINK-6. Technique: partition. Oracle: specification
/// (rtnetlink(7): `RTA_METRICS` nests the route's metrics, `RTAX_CC_ALGO`
/// the congestion control's name, ended by a zero).
#[test]
fn a_route_s_congestion_control_is_read_from_its_metrics_alone() {
    let mut message = RouteMessage {
        family: family::INET,
        ..RouteMessage::default()
    };
    assert_eq!(
        route(&message).expect("a route").congestion,
        None,
        "none said"
    );
    // Other metrics, and no congestion control among them: `RTAX_MTU`.
    let mtu = kernel::RTAX_MTU as u16;
    message.attributes = written(|writer| {
        writer.nest(route_attribute::METRICS, |metrics| {
            metrics.u32(mtu, 1400);
        });
    });
    assert_eq!(route(&message).expect("a route").congestion, None, "an MTU");
    message.attributes = written(|writer| {
        writer.nest(route_attribute::METRICS, |metrics| {
            metrics
                .u32(mtu, 1400)
                .string(route_attribute::CONGESTION_CONTROL, "bbr");
        });
    });
    let read = route(&message).expect("a route").congestion;
    assert_eq!(read, Some(Congestion::BBR));
    assert_eq!(
        read.map(|congestion| congestion.to_string()).as_deref(),
        Some("bbr")
    );
    // A name no kernel registers is not one a route holds, the route read
    // still.
    message.attributes = written(|writer| {
        writer.nest(route_attribute::METRICS, |metrics| {
            metrics.string(route_attribute::CONGESTION_CONTROL, "a-name-of-sixteen");
        });
    });
    assert_eq!(route(&message).expect("a route").congestion, None);
    // Metrics that do not hold together refuse the message.
    message.attributes = written(|writer| {
        writer.put(route_attribute::METRICS, &[9, 0, 16, 0]);
    });
    assert_eq!(route(&message), None);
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
