// SPDX-License-Identifier: Apache-2.0

//! The machine's on-link networks, by the one rule every reader of them
//! keeps ([`prefixes`]): what the kernel sends to directly, on a link that
//! is neither a tunnel ([`crate::route::KernelLink::is_tunnel`]) nor the
//! loopback nor one its reader leaves out, from the links and routes the
//! route family's dumps and announcements say ([`Observed`], kept by
//! [`Observed::follow`]). Pure, as the rest of the crate: each reader asks
//! or follows the kernel on its own socket and hands what it read here.

use std::collections::{BTreeMap, BTreeSet};

use atomos_ip_address::{Family, IPV6_LINK_LOCAL, Prefix, cover, number};

use crate::route::{KernelKind, KernelRoute, LOCAL_TABLE, Observed, UNICAST};

/// The machine's on-link networks ([`prefixes`]): those reached by their
/// addresses alone, and IPv6's link-local ones, each with its link.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OnLink {
    /// The networks an address alone names, of both families, as the
    /// fewest prefixes that hold them, in order. No IPv6 link-local
    /// address (`fe80::/10`) is among them: the same one is another
    /// neighbour on each link.
    pub networks: BTreeSet<Prefix>,
    /// IPv6's link-local networks (`fe80::/10`, RFC 4291 section 2.5.6),
    /// each with the link it is on: an address of them is on-link only
    /// with its zone, the link a packet leaves by (RFC 4007 section 6), so
    /// a reader matches the link with the address. As the fewest prefixes
    /// of each link, in order.
    pub zoned: BTreeSet<Zoned>,
}

/// An IPv6 link-local network on one link ([`OnLink::zoned`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Zoned {
    /// The link's index.
    pub link: u32,
    /// The network.
    pub prefix: Prefix,
}

/// The machine's on-link networks ([module](self)): every address the
/// kernel sends to directly, on a link that is neither a tunnel
/// ([`crate::route::KernelLink::is_tunnel`]) nor the loopback nor one of
/// `leaving_out`, by name. It is the one rule every reader of the
/// machine's local networks keeps (the coordinator's ruling of 2026-12-27,
/// coretech-r4 N3-2), first for the apps' local network, which a right of
/// `internet` alone keeps an app from (roadmap M22.157); each reader feeds
/// it from its own route netlink socket, with its own least privilege.
/// `leaving_out` names the links the reader's configuration gives a role
/// that is no local network's: a router's uplink, whose segment is its
/// provider's other customers' too, and a bridge the machine hosts for
/// others (a member's pods, its virtual machines) -- what the kernel
/// sends out of them is no network of the machine's own.
///
/// A network is on-link where a table has a route to it that forwards
/// (`RTN_UNICAST`) out of such a link through no router: the route the
/// kernel makes for the prefix of each address it is given (`proto
/// kernel`), and IPv6's each prefix a router advertises on-link (RFC 4861
/// section 6.3.4, `proto ra`), each as long as it lasts. An address is
/// on-link only where such a route is the one the table takes for it: the
/// longest prefix that holds it, the lowest metric among those as long. So
/// a narrower route of the same table that is not one -- through a router,
/// into a tunnel (a VPN's network inside the LAN's), out of a link left
/// out, a blackhole -- takes its addresses out again, and so does one as
/// long with a lower metric; one as long at the same metric takes nothing.
/// An IPv6 link-local address is looked up on its own link alone (RFC
/// 4007 section 6; the kernel's lookup of it is strict to the link): of
/// it, only a route out of the same link takes addresses out, and what is
/// on-link is said with its link ([`OnLink::zoned`]).
///
/// A route that names a router (`RTA_GATEWAY`, or an `RTA_VIA` of an IP
/// family) is never on-link, and an address is on-link only by its route:
/// one made without its prefix's route (`IFA_F_NOPREFIXROUTE`) is on-link
/// only where a route says so. A route of no bits -- every address out of
/// one link -- is a way out, never a network on the link. A route through
/// several next hops (`RTA_MULTIPATH`) names no link of its own here and is
/// none either; one through a next-hop object of the kernel's (`RTA_NH_ID`)
/// is read by the link and router the kernel's dump writes beside it
/// (`net.ipv4.nexthop_compat_mode`, on by default), and is none where it
/// writes neither. The table of the machine's own addresses
/// ([`LOCAL_TABLE`]) is no table of networks.
///
/// Every other table counts, whichever routing rule asks it: which table
/// the kernel asks is a question of each packet (its mark, its user, its
/// ports), not of an address. So a network that a rule ahead of the main
/// table sends elsewhere first -- a VPN that takes every packet into its
/// tunnel -- is still on-link here: the set errs towards holding more,
/// which keeps an app of `internet` alone from more, never from less.
#[must_use]
pub fn prefixes(observed: &Observed, leaving_out: &[&str]) -> OnLink {
    // The links a network is on: neither the loopback nor a tunnel nor
    // one left out.
    let shared: BTreeSet<u32> = observed
        .links
        .iter()
        .filter(|link| {
            link.kind != KernelKind::Loopback
                && !link.is_tunnel()
                && !leaving_out.contains(&link.name.as_str())
        })
        .map(|link| link.index)
        .collect();
    let (direct, elsewhere): (Vec<&KernelRoute>, Vec<&KernelRoute>) = observed
        .routes
        .iter()
        .filter(|route| route.table != LOCAL_TABLE)
        .partition(|route| {
            route.kind == UNICAST
                && route.gateway.is_none()
                && route.destination.length() > 0
                && route.link.is_some_and(|index| shared.contains(&index))
        });
    // The routes that take addresses elsewhere, of each table and family,
    // in the order of their networks' first addresses: those inside one
    // network are a run of them, found by halving.
    let mut others: BTreeMap<(u32, Family), Vec<&KernelRoute>> = BTreeMap::new();
    for route in elsewhere {
        others
            .entry((route.table, route.destination.family()))
            .or_default()
            .push(route);
    }
    for routes in others.values_mut() {
        routes.sort_unstable_by_key(|route| range(route.destination).0);
    }
    let zone = range(IPV6_LINK_LOCAL);
    let mut held: BTreeMap<Family, Vec<(u128, u128)>> = BTreeMap::new();
    let mut zoned: BTreeMap<u32, Vec<(u128, u128)>> = BTreeMap::new();
    for route in direct {
        let family = route.destination.family();
        let (first, last) = range(route.destination);
        let routes = others
            .get(&(route.table, family))
            .map_or(&[][..], Vec::as_slice);
        let from = routes.partition_point(|other| range(other.destination).0 < first);
        let inside = routes[from..]
            .iter()
            .copied()
            .take_while(|other| range(other.destination).0 <= last);
        // By address alone: every route of the table takes, and no
        // link-local address stays.
        if !IPV6_LINK_LOCAL.covers(route.destination) {
            let ranges = held.entry(family).or_default();
            for (start, end) in kept(route, inside.clone()) {
                if family == Family::Ipv4 || end < zone.0 || start > zone.1 {
                    ranges.push((start, end));
                    continue;
                }
                if start < zone.0 {
                    ranges.push((start, zone.0 - 1));
                }
                if end > zone.1 {
                    ranges.push((zone.1 + 1, end));
                }
            }
        }
        // On its own link: only that link's routes take.
        if IPV6_LINK_LOCAL.overlaps(route.destination) {
            let link = route.link.unwrap_or_default();
            let ranges = zoned.entry(link).or_default();
            let mine = inside.filter(|other| other.link == route.link);
            for (start, end) in kept(route, mine) {
                ranges.push((start.max(zone.0), end.min(zone.1)));
            }
        }
    }
    OnLink {
        networks: held
            .into_iter()
            .flat_map(|(family, ranges)| cover(family, ranges))
            .collect(),
        zoned: zoned
            .into_iter()
            .flat_map(|(link, ranges)| {
                cover(Family::Ipv6, ranges)
                    .into_iter()
                    .map(move |prefix| Zoned { link, prefix })
            })
            .collect(),
    }
}

/// What of `route`'s network stays on-link beside `others` -- routes that
/// are not on-link, of its table and family, inside its network, in the
/// order of their first addresses --, as ranges of first and last
/// addresses: one walk, in which what lies before each route that takes
/// addresses, and is not taken yet, stays.
fn kept<'a>(
    route: &KernelRoute,
    others: impl Iterator<Item = &'a KernelRoute>,
) -> Vec<(u128, u128)> {
    let (first, last) = range(route.destination);
    let mut ranges = Vec::new();
    let mut next = Some(first);
    for other in others {
        let length = other.destination.length();
        let preferred = length > route.destination.length()
            || (length == route.destination.length() && other.metric < route.metric);
        if !preferred {
            continue;
        }
        let Some(at) = next else { break };
        let (taken, taken_last) = range(other.destination);
        if taken > at {
            ranges.push((at, taken - 1));
        }
        if taken_last >= at {
            next = taken_last.checked_add(1);
        }
    }
    if let Some(at) = next.filter(|&at| at <= last) {
        ranges.push((at, last));
    }
    ranges
}

/// The first and last address of `prefix`'s network, as numbers.
fn range(prefix: Prefix) -> (u128, u128) {
    (number(prefix.network().address()), number(prefix.last()))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use atomos_ip_address::{Prefix, number};
    use netlink_packet_route::RouteNetlinkMessage;
    use netlink_packet_route::link::{
        InfoKind, LinkAttribute, LinkFlags, LinkMessage, State as OperationalState,
    };
    use proptest::prelude::{Strategy, any, prop_assert, prop_assert_eq, proptest};

    use super::{OnLink, Zoned, prefixes};
    use crate::route::{
        KernelKind, KernelLink, KernelRoute, LOCAL_TABLE, Medium, Observed, TUNNELS, UNICAST,
        route, route_message,
    };

    /// The links of the on-link tests, by index, each named `link` and its
    /// index: the loopback (1), a wire (2), a radio (3), a bridge (4), a
    /// VLAN device (5), a macvlan link (6), a wire's end (7), a dummy (8),
    /// a `WireGuard` link (9), a GRE tunnel of two ends (10), a VXLAN link
    /// that carries Ethernet's frames and sets no such flag (11) and a PPP
    /// session (12).
    fn links() -> Vec<KernelLink> {
        [
            (KernelKind::Loopback, false),
            (KernelKind::Device, false),
            (KernelKind::Wireless, false),
            (
                KernelKind::Bridge {
                    vlan_filtering: None,
                },
                false,
            ),
            (KernelKind::Vlan { id: 7 }, false),
            (KernelKind::Macvlan { mode: None }, false),
            (KernelKind::Veth, false),
            (KernelKind::Dummy, false),
            (KernelKind::Wireguard, true),
            (KernelKind::Other("gre".to_owned()), true),
            (KernelKind::Other("vxlan".to_owned()), false),
            (KernelKind::Other("ppp".to_owned()), true),
        ]
        .into_iter()
        .zip(1_u32..)
        .map(|((kind, two_ends), index)| link_of(kind, two_ends, index))
        .collect()
    }

    /// The link `link<index>` of `kind`, up, its carrier on, of two ends
    /// where `two_ends` says.
    fn link_of(kind: KernelKind, two_ends: bool, index: u32) -> KernelLink {
        KernelLink {
            index,
            name: format!("link{index}"),
            medium: if two_ends {
                Medium::PointToPoint
            } else {
                Medium::Shared
            },
            kind,
            master: None,
            parent: None,
            up: true,
            carrier: true,
            state: OperationalState::Up,
            multicast: true,
            inet: None,
            port: None,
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
        let link = |kind: KernelKind, two_ends: bool| link_of(kind, two_ends, 2);
        for kind in [
            KernelKind::Device,
            KernelKind::Loopback,
            KernelKind::Wireless,
            KernelKind::Veth,
            KernelKind::Bond { mode: None },
            KernelKind::Vlan { id: 1 },
            KernelKind::Bridge {
                vlan_filtering: Some(true),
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
        let read = crate::route::link(&session).expect("a link");
        assert_eq!(read.medium, Medium::PointToPoint);
        assert!(read.is_tunnel());
        session.header.flags = LinkFlags::Up;
        let read = crate::route::link(&session).expect("a link");
        assert_eq!(read.medium, Medium::Shared);
        assert!(!read.is_tunnel(), "a card");
    }

    /// A unicast route of the main table to `destination`, out of `link`,
    /// through `gateway` where there is one, of `metric`.
    fn to(destination: &str, link: u32, gateway: Option<&str>, metric: u32) -> KernelRoute {
        KernelRoute {
            table: 254,
            destination: destination.parse().expect("a prefix"),
            gateway: gateway.map(|gateway| gateway.parse().expect("an address")),
            link: Some(link),
            metric,
            protocol: 2,
            kind: UNICAST,
            congestion: None,
        }
    }

    /// The prefixes `texts` say.
    fn said(texts: &[&str]) -> BTreeSet<Prefix> {
        texts
            .iter()
            .map(|text| text.parse().expect("a prefix"))
            .collect()
    }

    /// The link-local networks `pairs` say, each of its link.
    fn zoned(pairs: &[(u32, &str)]) -> BTreeSet<Zoned> {
        pairs
            .iter()
            .map(|(link, text)| Zoned {
                link: *link,
                prefix: text.parse().expect("a prefix"),
            })
            .collect()
    }

    /// What `routes` over [`links`] are on-link, none left out.
    fn of(routes: Vec<KernelRoute>) -> OnLink {
        let observed = Observed {
            links: links(),
            routes,
            ..Observed::default()
        };
        prefixes(&observed, &[])
    }

    /// Verifies: REQ-NETLINK-33. Technique: partition, boundary. Oracle: specification.
    /// Partitions: the kinds of link and both families; boundaries: a /32
    /// and a /128, a route of no bits (rtnetlink(7): a route without
    /// `RTA_GATEWAY` or `RTA_VIA` is on the link; RFC 4861 section 6.3.4).
    /// Every network routed through no router out of a card, a radio, a
    /// bridge, a VLAN, a macvlan link, a wire's end or a dummy is on-link,
    /// public addresses and the carrier's shared space among them, and a
    /// link-local one with its link; none out of the loopback, a tunnel or
    /// a session of two ends, none through a router or of a type that does
    /// not forward, none of the table of the machine's own addresses or of
    /// a route through several hops, none out of a link the kernel does not
    /// have, and no default route.
    #[test]
    fn the_on_link_prefixes_are_those_routed_through_no_router_on_a_network_s_link() {
        let mut routes = vec![
            to("::1/128", 1, None, 256),
            to("192.0.2.0/24", 2, None, 100),
            to("2001:db8:1::/64", 2, None, 100),
            to("fe80::/64", 2, None, 256),
            to("fe80::/64", 3, None, 256),
            to("fe80::/64", 10, None, 256),
            to("198.51.100.0/24", 3, None, 600),
            to("198.51.100.77/32", 3, None, 600),
            to("10.1.0.0/16", 4, None, 0),
            to("100.64.0.0/10", 5, None, 0),
            to("2001:db8:6::7/128", 6, None, 0),
            to("172.31.0.0/24", 7, None, 0),
            to("10.250.0.0/24", 8, None, 0),
            to("10.9.0.0/24", 9, None, 0),
            to("172.20.0.0/30", 10, None, 0),
            to("10.200.0.0/24", 11, None, 0),
            to("203.0.113.1/32", 12, None, 0),
            to("0.0.0.0/0", 2, Some("192.0.2.1"), 100),
            to("0.0.0.0/0", 2, None, 0),
            to("::/0", 2, None, 0),
            to("::/0", 12, None, 0),
            to("8.8.8.0/24", 2, Some("192.0.2.1"), 0),
            to("2001:db8:9::/48", 2, Some("fe80::1"), 0),
            to("198.18.0.0/24", 99, None, 0),
            KernelRoute {
                table: LOCAL_TABLE,
                ..to("203.0.113.0/24", 2, None, 0)
            },
            KernelRoute {
                kind: 6,
                ..to("10.66.0.0/16", 2, None, 0)
            },
            KernelRoute {
                link: None,
                ..to("10.77.0.0/16", 2, None, 0)
            },
        ];
        // An IPv4 network through an IPv6 neighbour (`RTA_VIA`) names its
        // router, as the reader reads the message.
        let via =
            route(&route_message(&to("10.88.0.0/16", 2, Some("fe80::2"), 0))).expect("a route");
        assert_eq!(via.gateway, Some("fe80::2".parse().expect("an address")));
        routes.push(via);
        assert_eq!(
            of(routes),
            OnLink {
                networks: said(&[
                    "10.1.0.0/16",
                    "10.250.0.0/24",
                    "100.64.0.0/10",
                    "172.31.0.0/24",
                    "192.0.2.0/24",
                    "198.51.100.0/24",
                    "2001:db8:1::/64",
                    "2001:db8:6::7/128",
                ]),
                zoned: zoned(&[(2, "fe80::/64"), (3, "fe80::/64")]),
            }
        );
    }

    /// Verifies: REQ-NETLINK-33. Technique: partition. Oracle: specification.
    /// Partitions: a link left out by name, of each role a reader leaves
    /// out -- a router's uplink (a card), a bridge hosted for others --,
    /// against one kept. Nothing out of a link left out is on-link, its
    /// link-local network neither, and a narrower route out of one takes
    /// its addresses out of a network on-link elsewhere; left out of
    /// nothing, the same links are on-link.
    #[test]
    fn a_link_left_out_holds_no_on_link_network() {
        let observed = Observed {
            links: links(),
            routes: vec![
                to("203.0.113.0/24", 2, None, 0),
                to("fe80::/64", 2, None, 256),
                to("10.42.0.0/24", 4, None, 0),
                to("192.168.1.0/24", 3, None, 0),
                to("192.168.1.128/25", 2, None, 0),
                to("fe80::/64", 3, None, 256),
            ],
            ..Observed::default()
        };
        assert_eq!(
            prefixes(&observed, &["link2", "link4"]),
            OnLink {
                networks: said(&["192.168.1.0/25"]),
                zoned: zoned(&[(3, "fe80::/64")]),
            }
        );
        assert_eq!(
            prefixes(&observed, &[]),
            OnLink {
                networks: said(&["10.42.0.0/24", "192.168.1.0/24", "203.0.113.0/24"]),
                zoned: zoned(&[(2, "fe80::/64"), (3, "fe80::/64")]),
            }
        );
    }

    /// Verifies: REQ-NETLINK-33. Technique: boundary, partition. Oracle: specification.
    /// The kernel's lookup: the longest prefix, then the lowest metric. A
    /// narrower network of the same table that goes through a router, into
    /// a tunnel or nowhere takes its addresses out of the on-link network
    /// it lies in -- a VPN's network inside the LAN's --, and so does a
    /// network as long through a router at a lower metric; one of another
    /// table, or as long at a higher metric, takes nothing, and a narrower
    /// on-link network inside one taken out is on-link again. A network
    /// that ends at the family's last address keeps what lies before a
    /// route that ends there too.
    #[test]
    fn a_narrower_route_elsewhere_takes_its_addresses_out() {
        let networks = |routes| of(routes).networks;
        let lan = to("192.168.0.0/16", 2, None, 100);
        assert_eq!(
            networks(vec![lan, to("192.168.50.0/24", 9, None, 50)]),
            said(&[
                "192.168.0.0/19",
                "192.168.32.0/20",
                "192.168.48.0/23",
                "192.168.51.0/24",
                "192.168.52.0/22",
                "192.168.56.0/21",
                "192.168.64.0/18",
                "192.168.128.0/17",
            ])
        );
        assert_eq!(
            networks(vec![
                lan,
                to("192.168.0.0/17", 2, Some("192.168.200.1"), 0),
                to("192.168.1.0/24", 3, None, 0),
            ]),
            said(&["192.168.1.0/24", "192.168.128.0/17"])
        );
        assert_eq!(
            networks(vec![lan, to("192.168.0.0/16", 2, Some("10.0.0.1"), 50)]),
            BTreeSet::new(),
            "a way through a router preferred"
        );
        assert_eq!(
            networks(vec![
                lan,
                to("192.168.0.0/16", 2, Some("10.0.0.1"), 500),
                KernelRoute {
                    table: 100,
                    ..to("192.168.7.0/24", 9, None, 0)
                },
            ]),
            said(&["192.168.0.0/16"]),
            "a way less preferred, and another table's"
        );
        assert_eq!(
            networks(vec![
                to("2001:db8::/32", 2, None, 0),
                KernelRoute {
                    kind: 6,
                    ..to("2001:db8:8000::/33", 2, None, 0)
                },
            ]),
            said(&["2001:db8::/33"])
        );
        assert_eq!(
            networks(vec![
                to("ffff::/16", 2, None, 0),
                to("ffff:ff00::/24", 2, Some("ffff::1"), 0),
                to("ffff:ffff::/32", 2, Some("ffff::1"), 0),
            ]),
            said(&[
                "ffff::/17",
                "ffff:8000::/18",
                "ffff:c000::/19",
                "ffff:e000::/20",
                "ffff:f000::/21",
                "ffff:f800::/22",
                "ffff:fc00::/23",
                "ffff:fe00::/24",
            ]),
            "up to the family's last address"
        );
    }

    /// Verifies: REQ-NETLINK-33. Technique: boundary, partition. Oracle: specification.
    /// An IPv6 link-local address is looked up on its own link alone (RFC
    /// 4007 section 6): of a link-local network only a route out of its
    /// own link takes addresses, a tunnel's own takes none of a LAN's, and
    /// what is on-link of it comes with its link, never by its address
    /// alone. A network wider than `fe80::/10` is on-link by address
    /// outside it and with its link inside it, whichever of its edges a
    /// route elsewhere takes.
    #[test]
    fn a_link_local_network_is_on_link_with_its_link_alone() {
        assert_eq!(
            of(vec![
                to("fe80::/64", 2, None, 1024),
                to("fe80::/64", 9, None, 256),
                to("fe80::/80", 10, None, 0),
            ]),
            OnLink {
                networks: BTreeSet::new(),
                zoned: zoned(&[(2, "fe80::/64")]),
            },
            "a tunnel's link-local network takes none of the LAN's"
        );
        assert_eq!(
            of(vec![
                to("fe80::/64", 2, None, 256),
                to("fe80::8000:0:0:0/65", 2, Some("fe80::1"), 0),
            ])
            .zoned,
            zoned(&[(2, "fe80::/65")]),
            "a link-local route of the same link takes its addresses"
        );
        assert_eq!(
            of(vec![to("fe00::/7", 2, None, 0)]),
            OnLink {
                networks: said(&["fe00::/9", "fec0::/10", "ff00::/8"]),
                zoned: zoned(&[(2, "fe80::/10")]),
            },
            "a network round the link-local one"
        );
        assert_eq!(
            of(vec![
                to("fe00::/7", 2, None, 0),
                to("fe00::/9", 2, Some("fe80::1"), 0),
                to("ff00::/8", 2, Some("fe80::1"), 0),
            ]),
            OnLink {
                networks: said(&["fec0::/10"]),
                zoned: zoned(&[(2, "fe80::/10")]),
            },
            "what stays starts at the link-local network"
        );
        assert_eq!(
            of(vec![
                to("fe00::/7", 2, None, 0),
                to("fec0::/10", 2, Some("fe80::1"), 0),
                to("ff00::/8", 2, Some("fe80::1"), 0),
            ]),
            OnLink {
                networks: said(&["fe00::/9"]),
                zoned: zoned(&[(2, "fe80::/10")]),
            },
            "what stays ends with the link-local network"
        );
    }

    /// Verifies: REQ-NETLINK-33, REQ-NETLINK-34. Technique: state-transition. Oracle: specification.
    /// The prefixes follow the kernel's announcements ([`Observed::follow`]):
    /// a network added to a link joins them, one taken away leaves them, a
    /// link brought down takes its networks with it -- a guest network left -- and
    /// brought up again, the routes the kernel makes again bring them
    /// back; a link gone takes its networks with it.
    #[test]
    fn a_prefix_removed_or_added_leaves_or_joins_the_set() {
        let mut card = LinkMessage::default();
        card.header.index = 2;
        card.header.flags = LinkFlags::Up;
        card.attributes = vec![LinkAttribute::IfName("eth0".to_owned())];
        let mut radio = card.clone();
        radio.header.index = 3;
        radio.attributes = vec![LinkAttribute::IfName("wlan0".to_owned())];
        let mut down = radio.clone();
        down.header.flags = LinkFlags::empty();
        let new = |route: KernelRoute| RouteNetlinkMessage::NewRoute(route_message(&route));
        let lan = to("192.0.2.0/24", 2, None, 0);
        let six = to("2001:db8::/64", 2, None, 0);
        let guest = to("198.51.100.0/24", 3, None, 600);
        let mut observed = Observed::default();
        let mut follow = |messages: &[RouteNetlinkMessage]| {
            for message in messages {
                observed.follow(message);
            }
            prefixes(&observed, &[]).networks
        };
        assert_eq!(
            follow(&[
                RouteNetlinkMessage::NewLink(card.clone()),
                RouteNetlinkMessage::NewLink(radio.clone()),
                new(lan),
                new(guest),
            ]),
            said(&["192.0.2.0/24", "198.51.100.0/24"])
        );
        assert_eq!(
            follow(&[new(six)]),
            said(&["192.0.2.0/24", "198.51.100.0/24", "2001:db8::/64"]),
            "added"
        );
        assert_eq!(
            follow(&[RouteNetlinkMessage::NewLink(down)]),
            said(&["192.0.2.0/24", "2001:db8::/64"]),
            "the guest network left"
        );
        assert_eq!(
            follow(&[RouteNetlinkMessage::NewLink(radio), new(guest)]),
            said(&["192.0.2.0/24", "198.51.100.0/24", "2001:db8::/64"]),
            "back"
        );
        assert_eq!(
            follow(&[RouteNetlinkMessage::DelRoute(route_message(&lan))]),
            said(&["198.51.100.0/24", "2001:db8::/64"]),
            "removed"
        );
        assert_eq!(
            follow(&[RouteNetlinkMessage::DelLink(card)]),
            said(&["198.51.100.0/24"]),
            "its link gone"
        );
    }

    /// The routes of the on-link property: networks of IPv4's `10/8`,
    /// IPv6's `fd00::/16` and its link-local `fe80::/16`, so that they nest
    /// and overlap, out of any link of [`links`] or one that is not there,
    /// through a router or not, of the main table, another or the
    /// machine's own, a low metric, and a type that forwards or a
    /// blackhole.
    fn tabled_routes() -> impl Strategy<Value = KernelRoute> {
        (
            0_u8..3,
            any::<u32>(),
            8_u8..=32,
            (0_u32..=13, any::<bool>(), 0_u32..3, 0_u32..3, any::<bool>()),
        )
            .prop_map(
                |(space, bits, length, (link, routed, table, metric, forwards))| {
                    let (address, length) = match space {
                        0 => (IpAddr::V4(Ipv4Addr::from(0x0a00_0000 | bits >> 8)), length),
                        1 => (six(0xfd00, bits), length + 8),
                        _ => (six(0xfe80, bits), length + 8),
                    };
                    KernelRoute {
                        table: [254, 100, LOCAL_TABLE][usize::try_from(table).expect("small")],
                        destination: atomos_ip_address::Prefix::new(address, length)
                            .expect("a length of its family")
                            .network(),
                        gateway: routed.then_some(address),
                        link: Some(link),
                        metric,
                        protocol: 2,
                        kind: if forwards { UNICAST } else { 6 },
                        congestion: None,
                    }
                },
            )
    }

    /// The IPv6 address of the 16 bits `first` and then `bits`.
    fn six(first: u16, bits: u32) -> IpAddr {
        IpAddr::V6(Ipv6Addr::from(
            u128::from(first) << 112 | u128::from(bits) << 80,
        ))
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-NETLINK-33. Technique: property. Oracle: the
        /// kernel's lookup of a table, written out: an address is on-link
        /// by itself exactly where it is no link-local one and some table
        /// but the machine's own takes, for it, a route that forwards
        /// through no router out of a link of a network not left out --
        /// the longest prefix holding it, the lowest metric among those as
        /// long --, and a link-local address on a link exactly where such a
        /// route is the one a table takes among that link's routes alone;
        /// of every route's first and last address, those just outside it,
        /// and any other; and the prefixes said are disjoint, as the fewest
        /// that hold them are.
        #[test]
        fn an_address_is_on_link_where_the_route_its_table_takes_is_direct(
            routes in proptest::collection::vec(tabled_routes(), 0..24),
            probes in proptest::collection::vec(any::<u32>(), 0..16),
            out in proptest::collection::btree_set(2_u32..=8, 0..3),
        ) {
            let observed = Observed { links: links(), routes, ..Observed::default() };
            let names: Vec<String> = out.iter().map(|index| format!("link{index}")).collect();
            let leaving_out: Vec<&str> = names.iter().map(String::as_str).collect();
            let said = prefixes(&observed, &leaving_out);
            let direct = |route: &KernelRoute| {
                route.kind == UNICAST
                    && route.gateway.is_none()
                    && route
                        .link
                        .is_some_and(|link| (2..=8).contains(&link) && !out.contains(&link))
            };
            let taken = |address: IpAddr, on: Option<u32>| {
                [254_u32, 100].into_iter().any(|table| {
                    let holding: Vec<&KernelRoute> = observed
                        .routes
                        .iter()
                        .filter(|route| route.table == table && route.destination.contains(address))
                        .filter(|route| on.is_none_or(|link| route.link == Some(link)))
                        .collect();
                    let longest = holding.iter().map(|route| route.destination.length()).max();
                    let least = holding
                        .iter()
                        .filter(|route| Some(route.destination.length()) == longest)
                        .map(|route| route.metric)
                        .min();
                    holding.iter().any(|route| {
                        Some(route.destination.length()) == longest
                            && Some(route.metric) == least
                            && direct(route)
                    })
                })
            };
            let mut addresses: Vec<IpAddr> = observed
                .routes
                .iter()
                .flat_map(|route| {
                    let family = route.destination.family();
                    let (first, last) = (
                        number(route.destination.network().address()),
                        number(route.destination.last()),
                    );
                    [
                        first.checked_sub(1),
                        Some(first),
                        Some(last),
                        last.checked_add(1).filter(|&next| next <= family.last()),
                    ]
                    .into_iter()
                    .flatten()
                    .map(move |at| family.address(at))
                })
                .collect();
            addresses.extend(probes.iter().flat_map(|bits| {
                [
                    IpAddr::V4(Ipv4Addr::from(0x0a00_0000 | bits >> 8)),
                    six(0xfd00, *bits),
                    six(0xfe80, *bits),
                ]
            }));
            for address in addresses {
                let local = atomos_ip_address::IPV6_LINK_LOCAL.contains(address);
                prop_assert_eq!(
                    said.networks.iter().any(|prefix| prefix.contains(address)),
                    !local && taken(address, None),
                    "{} in {:?}", address, said
                );
                for link in 1..=13 {
                    prop_assert_eq!(
                        said.zoned
                            .iter()
                            .any(|zoned| zoned.link == link && zoned.prefix.contains(address)),
                        local && taken(address, Some(link)),
                        "{} on {} in {:?}", address, link, said
                    );
                }
            }
            let all: Vec<Prefix> = said.networks.iter().copied().collect();
            for (at, prefix) in all.iter().enumerate() {
                for other in all.iter().skip(at + 1) {
                    prop_assert!(!prefix.overlaps(*other), "{} and {}", prefix, other);
                }
            }
            let zones: Vec<Zoned> = said.zoned.iter().copied().collect();
            for (at, one) in zones.iter().enumerate() {
                for other in zones.iter().skip(at + 1) {
                    prop_assert!(
                        one.link != other.link || !one.prefix.overlaps(other.prefix),
                        "{:?} and {:?}", one, other
                    );
                }
            }
        }
    }
}
