// SPDX-License-Identifier: Apache-2.0

//! What the kernel has, followed by its announcements ([`Observed::follow`]):
//! the one follower of the route family's links, addresses, routes and
//! rules, so that a reader that hears the kernel -- the machine's on-link
//! networks' among them ([`crate::on_link`]) -- keeps what a dump would
//! read now without dumping again (the coordinator's ruling of 2026-12-27,
//! coretech-r4 N3-2: no reader writes a follower of its own). Pure, as the
//! rest of the crate: the reader hears on its own socket and hands each
//! message here, and dumps again after an overrun (`ENOBUFS`), which lost
//! messages.

use atomos_ip_address::Family;

use crate::route::{KernelRoute, Observed, RouteNetlinkMessage, address, link, route, rule};

impl Observed {
    /// `message` -- an announcement of the kernel's, or a message of a dump
    /// -- applied, so that what is kept is what the kernel has once it
    /// sent it (rtnetlink(7)):
    ///
    /// - a link, an address, a route or a rule said anew (`RTM_NEW*`)
    ///   stands in place of the one it is to the kernel, or beside the
    ///   others where there was none; one taken away (`RTM_DEL*`) goes;
    /// - a link taken away takes its addresses and its routes with it;
    /// - a link brought down (`RTM_NEWLINK` without `IFF_UP`) takes its
    ///   routes of both families with it, in every table: the kernel
    ///   flushes IPv4's without a word (`fib_sync_down_dev`), and IPv6's
    ///   with one each only while `net.ipv6.route.skip_notify_on_dev_down`
    ///   is 0. Its addresses stay, as IPv4's do; what IPv6 takes of its
    ///   own is announced (`RTM_DELADDR`), and so is each route the kernel
    ///   makes again once the link is up.
    ///
    /// A route is the kernel's one by its table, its network and its
    /// metric, and of IPv6 also by its link and its router: IPv4 keeps one
    /// route of a key (`ip route replace` puts another in its place), IPv6
    /// one of each next hop. Neither the type of service of an IPv4 route
    /// nor an alias appended to one (`ip route append`, which the kernel
    /// takes only where the first one's link is down) is kept apart. An
    /// address is the kernel's one by its link and its address with its
    /// prefix's length. A message of no IP family, and one of anything else
    /// (a neighbour, a bridge's VLANs), is passed over.
    pub fn follow(&mut self, message: &RouteNetlinkMessage) {
        match message {
            RouteNetlinkMessage::NewLink(said) => {
                if let Some(said) = link(said) {
                    let index = said.index;
                    if !said.up {
                        self.routes.retain(|route| route.link != Some(index));
                    }
                    self.links.retain(|held| held.index != index);
                    self.links.push(said);
                }
            }
            RouteNetlinkMessage::DeleteLink(said) => {
                let index = said.index;
                self.links.retain(|held| held.index != index);
                self.addresses.retain(|held| held.link != index);
                self.routes.retain(|held| held.link != Some(index));
            }
            RouteNetlinkMessage::NewAddress(said) => {
                if let Some(said) = address(said) {
                    self.addresses
                        .retain(|held| (held.link, held.local) != (said.link, said.local));
                    self.addresses.push(said);
                }
            }
            RouteNetlinkMessage::DeleteAddress(said) => {
                if let Some(said) = address(said) {
                    self.addresses
                        .retain(|held| (held.link, held.local) != (said.link, said.local));
                }
            }
            RouteNetlinkMessage::NewRoute(said) => {
                if let Some(said) = route(said) {
                    self.routes.retain(|held| !one(held, &said));
                    self.routes.push(said);
                }
            }
            RouteNetlinkMessage::DeleteRoute(said) => {
                if let Some(said) = route(said) {
                    self.routes.retain(|held| !one(held, &said));
                }
            }
            RouteNetlinkMessage::NewRule(said) => {
                if let Some(said) = rule(said) {
                    self.rules.retain(|held| *held != said);
                    self.rules.push(said);
                }
            }
            RouteNetlinkMessage::DeleteRule(said) => {
                if let Some(said) = rule(said) {
                    self.rules.retain(|held| *held != said);
                }
            }
            _ => {}
        }
    }
}

/// Whether `held` and `said` are one route to the kernel
/// ([`Observed::follow`]).
fn one(held: &KernelRoute, said: &KernelRoute) -> bool {
    held.table == said.table
        && held.destination == said.destination
        && held.metric == said.metric
        && (said.destination.family() == Family::Ipv4
            || (held.link == said.link && held.gateway == said.gateway))
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use atomos_ip_address::Family;

    use crate::attributes::Writer;
    use crate::family;
    use crate::route::{
        AddressMessage, KernelRoute, KernelRule, LinkMessage, NeighbourMessage, Observed,
        ObservedRule, RouteMessage, RouteNetlinkMessage, RuleMessage, UNICAST, address_attribute,
        link_attribute, link_flags, observed,
    };

    /// `AF_MPLS` (`linux/socket.h`): a family that is no IP family.
    const MPLS: u8 = 28;

    /// The attributes `write` writes.
    fn written(write: impl FnOnce(&mut Writer)) -> Vec<u8> {
        let mut writer = Writer::new();
        write(&mut writer);
        writer.bytes().expect("written").into_vec()
    }

    /// `route`'s message, as the one writer writes it.
    fn route_message(route: &KernelRoute) -> RouteMessage {
        crate::route::route_message(route).expect("written")
    }

    /// `rule`'s message, as the one writer writes it.
    fn rule_message(rule: &KernelRule) -> RuleMessage {
        crate::route::rule_message(rule).expect("written")
    }

    /// The link of `index`, named, up or down.
    fn link(index: u32, name: &str, up: bool) -> LinkMessage {
        LinkMessage {
            index,
            flags: if up { link_flags::UP } else { 0 },
            attributes: written(|writer| {
                writer.string(link_attribute::NAME, name);
            }),
            ..LinkMessage::default()
        }
    }

    /// The address `text` (with its prefix's length) on the link `index`.
    fn address(index: u32, text: &str) -> AddressMessage {
        let (address, length) = text.split_once('/').expect("an address and a length");
        let address: IpAddr = address.parse().expect("an address");
        AddressMessage {
            family: if address.is_ipv4() {
                family::INET
            } else {
                family::INET6
            },
            prefix_length: length.parse().expect("a length"),
            index,
            attributes: written(|writer| {
                writer.address(address_attribute::ADDRESS, address);
            }),
            ..AddressMessage::default()
        }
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

    /// The rule of IPv4 asking `table`.
    fn asking(table: u32) -> KernelRule {
        KernelRule {
            family: Family::Ipv4,
            priority: 100,
            table,
            mark: None,
            suppress_prefix_length: None,
            protocol: 167,
        }
    }

    /// `observed` having followed `messages`.
    fn followed(mut observed: Observed, messages: &[RouteNetlinkMessage]) -> Observed {
        for message in messages {
            observed.follow(message);
        }
        observed
    }

    /// The routes `observed` keeps, by their networks and links, in order.
    fn routes(observed: &Observed) -> Vec<(String, Option<u32>)> {
        let mut routes: Vec<(String, Option<u32>)> = observed
            .routes
            .iter()
            .map(|route| (route.destination.to_string(), route.link))
            .collect();
        routes.sort();
        routes
    }

    /// The networks and links `pairs` say, in order.
    fn kept(pairs: &[(&str, u32)]) -> Vec<(String, Option<u32>)> {
        let mut kept: Vec<(String, Option<u32>)> = pairs
            .iter()
            .map(|(network, link)| ((*network).to_owned(), Some(*link)))
            .collect();
        kept.sort();
        kept
    }

    /// The messages of a dump of two links -- a card (2) and a radio (3)
    /// --, their addresses, their networks, a way out through a router and
    /// a rule.
    fn dumped() -> Vec<RouteNetlinkMessage> {
        vec![
            RouteNetlinkMessage::NewLink(link(2, "eth0", true)),
            RouteNetlinkMessage::NewLink(link(3, "wlan0", true)),
            RouteNetlinkMessage::NewAddress(address(2, "192.0.2.10/24")),
            RouteNetlinkMessage::NewAddress(address(3, "198.51.100.20/24")),
            RouteNetlinkMessage::NewAddress(address(3, "2001:db8:3::20/64")),
            RouteNetlinkMessage::NewRoute(route_message(&to("192.0.2.0/24", 2, None, 0))),
            RouteNetlinkMessage::NewRoute(route_message(&to("198.51.100.0/24", 3, None, 600))),
            RouteNetlinkMessage::NewRoute(route_message(&to("2001:db8:3::/64", 3, None, 600))),
            RouteNetlinkMessage::NewRoute(route_message(&to("fe80::/64", 2, None, 256))),
            RouteNetlinkMessage::NewRoute(route_message(&to("fe80::/64", 3, None, 256))),
            RouteNetlinkMessage::NewRoute(route_message(&to(
                "0.0.0.0/0",
                3,
                Some("198.51.100.1"),
                600,
            ))),
            RouteNetlinkMessage::NewRule(rule_message(&asking(100))),
        ]
    }

    /// Verifies: REQ-NETLINK-34. Technique: state-transition. Oracle: specification.
    /// rtnetlink(7) and the kernel's flush of a link brought down
    /// (`fib_sync_down_dev`, `rt6_sync_down_dev`): followed from nothing, a
    /// dump's messages keep what the dump reads; a link brought down takes
    /// its routes of both families and keeps its addresses, and brought up
    /// again keeps the routes the kernel announces anew; a link taken away
    /// takes its addresses and routes; what is said anew stands in place of
    /// what it is to the kernel.
    #[test]
    fn a_link_brought_down_or_taken_away_takes_its_routes() {
        let dump = dumped();
        let mut kernel = followed(Observed::default(), &dump);
        assert_eq!(kernel, observed(dump.iter()), "as a dump reads");
        kernel.follow(&RouteNetlinkMessage::NewLink(link(3, "wlan0", false)));
        assert_eq!(
            routes(&kernel),
            kept(&[("192.0.2.0/24", 2), ("fe80::/64", 2)]),
            "the radio's routes gone, of both families"
        );
        assert_eq!(kernel.addresses.len(), 3, "the addresses kept");
        assert!(!kernel.indexed(3).expect("the radio").up);
        kernel = followed(
            kernel,
            &[
                RouteNetlinkMessage::NewLink(link(3, "wlan0", true)),
                RouteNetlinkMessage::NewRoute(route_message(&to("198.51.100.0/24", 3, None, 600))),
            ],
        );
        assert_eq!(
            routes(&kernel),
            kept(&[
                ("192.0.2.0/24", 2),
                ("198.51.100.0/24", 3),
                ("fe80::/64", 2)
            ]),
            "back, with what the kernel made again"
        );
        assert_eq!(kernel.links.len(), 2, "one link of each index");
        kernel.follow(&RouteNetlinkMessage::DeleteLink(link(2, "eth0", true)));
        assert_eq!(routes(&kernel), kept(&[("198.51.100.0/24", 3)]));
        assert_eq!(
            kernel
                .addresses
                .iter()
                .map(|address| address.link)
                .collect::<Vec<u32>>(),
            vec![3, 3],
            "the card's address gone with it"
        );
        assert_eq!(kernel.links.len(), 1);
    }

    /// Verifies: REQ-NETLINK-34. Technique: state-transition, partition. Oracle: specification.
    /// rtnetlink(7) and the kernel's keys: an IPv4 route is one by its
    /// table, network and metric, so a route said anew of the same key
    /// stands in place of the one there (`ip route replace`), and one of
    /// another metric beside it; an IPv6 route is one also by its link and
    /// router, so a link-local network of two links is two routes, and
    /// taking one away leaves the other; an address and a rule said twice
    /// are one, and each taken away goes; a message of no IP family, or of
    /// a neighbour, changes nothing.
    #[test]
    fn what_is_said_anew_stands_in_place_of_what_it_is_to_the_kernel() {
        let mut kernel = followed(Observed::default(), &dumped());
        let before = kernel.clone();
        kernel = followed(
            kernel,
            &[
                RouteNetlinkMessage::NewRoute(route_message(&to(
                    "0.0.0.0/0",
                    2,
                    Some("192.0.2.1"),
                    600,
                ))),
                RouteNetlinkMessage::NewRoute(route_message(&to(
                    "0.0.0.0/0",
                    3,
                    Some("198.51.100.1"),
                    100,
                ))),
            ],
        );
        let ways: Vec<(Option<u32>, u32)> = kernel
            .routes
            .iter()
            .filter(|route| route.destination.length() == 0)
            .map(|route| (route.link, route.metric))
            .collect();
        assert_eq!(
            ways,
            vec![(Some(2), 600), (Some(3), 100)],
            "replaced, and beside"
        );
        kernel.follow(&RouteNetlinkMessage::DeleteRoute(route_message(&to(
            "fe80::/64",
            3,
            None,
            256,
        ))));
        assert_eq!(
            kernel
                .routes
                .iter()
                .filter(|route| route.destination.to_string() == "fe80::/64")
                .map(|route| route.link)
                .collect::<Vec<Option<u32>>>(),
            vec![Some(2)],
            "the other link's kept"
        );
        let mut again = followed(
            before.clone(),
            &[
                RouteNetlinkMessage::NewAddress(address(2, "192.0.2.10/24")),
                RouteNetlinkMessage::NewRule(rule_message(&asking(100))),
            ],
        );
        assert_eq!(again.addresses.len(), before.addresses.len(), "one address");
        assert_eq!(again.rules.len(), 1, "one rule");
        again = followed(
            again,
            &[
                RouteNetlinkMessage::DeleteAddress(address(3, "2001:db8:3::20/64")),
                RouteNetlinkMessage::DeleteRule(rule_message(&asking(100))),
            ],
        );
        assert_eq!(again.addresses.len(), 2);
        assert_eq!(again.rules, Vec::<ObservedRule>::new());
        // Of no IP family, unnamed, or of a neighbour: nothing changes.
        let foreign_route = RouteMessage {
            family: MPLS,
            ..RouteMessage::default()
        };
        let foreign_address = AddressMessage {
            family: MPLS,
            ..AddressMessage::default()
        };
        let foreign_rule = RuleMessage {
            family: MPLS,
            ..RuleMessage::default()
        };
        let unchanged = followed(
            before.clone(),
            &[
                RouteNetlinkMessage::NewLink(LinkMessage::default()),
                RouteNetlinkMessage::NewAddress(foreign_address.clone()),
                RouteNetlinkMessage::DeleteAddress(foreign_address),
                RouteNetlinkMessage::NewRoute(foreign_route.clone()),
                RouteNetlinkMessage::DeleteRoute(foreign_route),
                RouteNetlinkMessage::NewRule(foreign_rule.clone()),
                RouteNetlinkMessage::DeleteRule(foreign_rule),
                RouteNetlinkMessage::NewNeighbour(NeighbourMessage::default()),
            ],
        );
        assert_eq!(unchanged, before);
    }
}
