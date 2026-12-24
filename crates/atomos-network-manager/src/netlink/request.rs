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
use atomos_netlink::attributes::{Overlong, Writer};
use atomos_netlink::ethtool::{self, Device};
use atomos_netlink::flags;
use atomos_netlink::generic::Command;
use atomos_netlink::nl80211;
use atomos_netlink::route::{
    AddressMessage, LinkMessage, RouteNetlinkMessage, add_vlans, address_attribute, address_family,
    bond, bridge, bridge_options, link_attribute, link_flags, link_information, macvlan,
    remove_vlans, route_attribute, route_message, rule_message, set_bridge, set_bridge_port,
    set_inet, vlan,
};
use atomos_network_plan::{BondMode, Country, MacvlanMode};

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
/// [`Overlong`] where a value -- a link's name -- is longer than an
/// attribute can say.
pub(crate) fn of(action: &Action) -> Result<Request, Overlong> {
    let made = flags::CREATE | flags::EXCLUSIVE;
    let route = |message, flags| Request::Route(message, flags);
    Ok(match action {
        Action::Create { name, made: kind } => {
            route(RouteNetlinkMessage::NewLink(created(name, kind)?), made)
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
            set_bridge(bridge.index, *vlan_filtering, *link_local_learning)?,
            0,
        ),
        Action::Flag { link, flags } => route(set_bridge_port(link.index, flags)?, 0),
        Action::Vlans { link, vlans, own } => route(add_vlans(link.index, vlans, *own)?, 0),
        Action::Unvlan { link, vids, own } => route(remove_vlans(link.index, vids, *own)?, 0),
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
            let message = LinkMessage {
                index: link.index,
                flags: if *up { link_flags::UP } else { 0 },
                change: link_flags::UP,
                ..LinkMessage::default()
            };
            route(RouteNetlinkMessage::SetLink(message), 0)
        }
        Action::AddAddress { link, local } => route(
            RouteNetlinkMessage::NewAddress(address_message(link.index, *local)?),
            made,
        ),
        Action::DeleteAddress { link, local } => route(
            RouteNetlinkMessage::DeleteAddress(address_message(link.index, *local)?),
            0,
        ),
        Action::AddRoute(kernel, _) => {
            route(RouteNetlinkMessage::NewRoute(route_message(kernel)?), made)
        }
        Action::ReplaceRoute(kernel, _) => route(
            RouteNetlinkMessage::NewRoute(route_message(kernel)?),
            flags::CREATE | flags::REPLACE,
        ),
        Action::DeleteRoute(kernel) => {
            // Asked by its key, its type and atomos's protocol, of any scope
            // (`RT_SCOPE_NOWHERE`): the kernel takes away the route of that
            // type alone, and none another made.
            let mut message = route_message(kernel)?;
            message.scope = route_attribute::SCOPE_NOWHERE;
            route(RouteNetlinkMessage::DeleteRoute(message), 0)
        }
        Action::AddRule(rule) => route(RouteNetlinkMessage::NewRule(rule_message(rule)?), made),
        Action::DeleteRule(rule) => route(RouteNetlinkMessage::DeleteRule(rule_message(rule)?), 0),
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
        // No port VLAN a port is given as it joins (`default_pvid` 0): a
        // port of a bridge that filters carries nothing until its VLANs
        // are written, before it is up.
        Made::Bridge {
            vlan_filtering,
            link_local_learning,
        } => {
            let mut data = Writer::new();
            bridge_options(&mut data, *vlan_filtering, *link_local_learning);
            data.u16(bridge::VLAN_DEFAULT_PVID, 0);
            ("bridge", Some(data), None)
        }
        Made::Dummy => ("dummy", None, None),
        Made::Macvlan { parent, mode } => {
            let mut data = Writer::new();
            data.u32(macvlan::MODE, macvlan_mode(*mode));
            // The one link of its parent leaves the parent's filter of
            // hardware addresses as it is (`MacvlanMode::Passthru`).
            if *mode == MacvlanMode::Passthru {
                data.u16(macvlan::FLAGS, macvlan::NO_PROMISCUOUS);
            }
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
        MacvlanMode::Passthru => macvlan::PASSTHRU,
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
        family: address_family(local.family()),
        prefix_length: local.length(),
        flags,
        index,
        attributes: writer.bytes()?.into_vec(),
        ..AddressMessage::default()
    })
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::iter;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use atomos_ip_address::{Family, Prefix};
    use atomos_netlink::attributes::{self, Writer};
    use atomos_netlink::ethtool::{self, Device};
    use atomos_netlink::nl80211;
    use atomos_netlink::route::{
        AddressMessage, BridgePort, Congestion, InetSetting, KernelAddress, KernelKind,
        KernelRoute, KernelRule, LinkMessage, Observed, ObservedRule, RouteNetlinkMessage, UNICAST,
        VlanMembership, address_attribute, bridge, link_attribute, link_flags, link_information,
        macvlan, port_vlans, route_attribute, set_inet,
    };
    use atomos_netlink::{Payload, Readable, family, flags};
    use atomos_network_plan::{BondMode, Country, MacvlanMode};

    use super::{Request, of};
    use crate::intended::Offload;
    use crate::kernel::{Action, Made, PROTOCOL, Subject};
    use crate::wifi::rfkill;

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

    /// The message and flags of a write of the route family.
    fn written(action: &Action) -> (RouteNetlinkMessage, u16) {
        match of(action).expect("written") {
            Request::Route(message, flags) => (message, flags),
            other => panic!("{action} is asked of another family: {other:?}"),
        }
    }

    /// The data of the link `message` makes (`IFLA_INFO_DATA`), its
    /// attributes by kind.
    fn data_of(message: &LinkMessage) -> BTreeMap<u16, Vec<u8>> {
        let made = attributes::by_kind(&message.attributes).expect("attributes");
        let information =
            attributes::by_kind(made[&link_attribute::INFORMATION]).expect("information");
        attributes::by_kind(information[&link_information::DATA])
            .expect("data")
            .into_iter()
            .map(|(kind, value)| (kind, value.to_vec()))
            .collect()
    }

    /// `message` named `name`, as a dump would say the link.
    fn named(message: &LinkMessage, name: &str) -> LinkMessage {
        let mut writer = Writer::new();
        writer.string(link_attribute::NAME, name);
        LinkMessage {
            attributes: [
                message.attributes.as_slice(),
                &writer.bytes().expect("written"),
            ]
            .concat(),
            ..message.clone()
        }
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
            let (message, _) = written(&Action::Create {
                name: "made0".to_owned(),
                made: Made::Macvlan { parent: 4, mode },
            });
            let RouteNetlinkMessage::NewLink(link) = wire(message) else {
                panic!("a new link");
            };
            let flagged = data_of(&link).get(&macvlan::FLAGS).cloned()
                == Some(macvlan::NO_PROMISCUOUS.to_ne_bytes().to_vec());
            assert_eq!(flagged, mode == MacvlanMode::Passthru, "{mode:?}");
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

    /// Verifies: REQ-NET-850. Technique: partition. Oracle: specification
    /// (the bridge's `br_changelink`, `br_setport` and `br_afspec`).
    /// A bridge is made with no port VLAN its ports are given as they join
    /// (`IFLA_BR_VLAN_DEFAULT_PVID` 0); its options -- its filtering and its
    /// link-local learning --, a port's flags and a VLAN of a port's or the
    /// bridge's own are each one message of the route family, with no flag,
    /// read back as written.
    #[test]
    fn a_bridge_s_filtering_a_port_s_flags_and_a_vlan_are_each_one_message() {
        let (made, _) = written(&Action::Create {
            name: "lab".to_owned(),
            made: Made::Bridge {
                vlan_filtering: true,
                link_local_learning: false,
            },
        });
        let RouteNetlinkMessage::NewLink(made) = made else {
            panic!("RTM_NEWLINK");
        };
        assert_eq!(
            data_of(&made).get(&bridge::VLAN_DEFAULT_PVID).cloned(),
            Some(0_u16.to_ne_bytes().to_vec())
        );
        let (filter, flags) = written(&Action::Filter {
            bridge: subject(4, "lab"),
            vlan_filtering: true,
            link_local_learning: false,
        });
        assert_eq!(flags, 0);
        let RouteNetlinkMessage::NewLink(filter) = wire(filter) else {
            panic!("RTM_NEWLINK");
        };
        assert_eq!(filter.index, 4);
        assert_eq!(
            atomos_netlink::route::link(&named(&filter, "lab"))
                .expect("a link")
                .kind,
            KernelKind::Bridge {
                vlan_filtering: Some(true),
                link_local_learning: Some(false),
            }
        );
        let isolated = BridgePort {
            isolated: Some(true),
            ..BridgePort::default()
        };
        let (flagged, flags) = written(&Action::Flag {
            link: subject(5, "lab_port"),
            flags: isolated,
        });
        assert_eq!(flags, 0);
        let RouteNetlinkMessage::NewLink(flagged) = wire(flagged) else {
            panic!("RTM_NEWLINK");
        };
        assert_eq!(
            atomos_netlink::route::link(&named(&flagged, "lab_port"))
                .expect("a link")
                .port,
            Some(isolated)
        );
        let pvid = VlanMembership {
            pvid: true,
            untagged: true,
        };
        let table = BTreeMap::from([(30, pvid), (31, VlanMembership::default())]);
        for own in [false, true] {
            let (vlans, flags) = written(&Action::Vlans {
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
            let (unvlan, flags) = written(&Action::Unvlan {
                link: subject(5, "lab_port"),
                vids: BTreeSet::from([1, 30]),
                own,
            });
            assert_eq!(flags, 0);
            let RouteNetlinkMessage::DeleteLink(message) = wire(unvlan) else {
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
        let (message, flags) = written(&Action::Configure {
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
                global: true,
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
                    congestion: None,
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
                    congestion: Congestion::named("cubic"),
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
                    congestion: None,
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
            congestion: None,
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
