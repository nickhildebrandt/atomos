// SPDX-License-Identifier: Apache-2.0

//! The intended state of a plan and of what the machine learnt: every link
//! after the links it is on or in, a learnt network's address and routes
//! only while it holds a lease and in a table of the link's own -- never
//! `main` (`TunnelVision`, decision 0137) --, its default only where it is
//! a way out, each route's metric as the kernel holds it, and which links
//! carry a network the machine serves.

mod common;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use atomos_netlink::route::Congestion;
use atomos_network_manager::intended::{
    Facts, IntendedRoute, IntendedRule, LEARNT_TABLES, Lease, LeaseRoute, RULE_LEARNT,
    WAY_OUT_CONGESTION, intended,
};
use atomos_network_manager::kernel::MAIN;
use atomos_network_plan::{
    Addressing, Family, Link, LinkKind, OrderedPlan, Place, Plan, Prefix, Route, Rule, WayOut,
};

use common::{gateway, leased, name, prefix};

#[test]
fn every_link_of_a_plan_in_its_order_comes_after_the_links_it_is_on_or_in() {
    // The program reads a plan in the order its links are made in, and
    // intends them in that order.
    let wanted = intended(&gateway(), &Facts::default());
    let at = |link: &str| {
        wanted
            .links
            .iter()
            .position(|found| found.name.word() == link)
            .unwrap_or_else(|| panic!("{link} is intended"))
    };
    for (upper, lower) in [
        ("lan_a", "lan"),
        ("lan_b", "lan"),
        ("iot", "lan"),
        ("probe", "uplink"),
        ("lab_port", "lab"),
    ] {
        assert!(at(lower) < at(upper), "{upper} before {lower}");
    }
    assert_eq!(wanted.links.len(), gateway().links.len());
    let vpn = &wanted.links[at("vpn")];
    assert_eq!(vpn.up, None, "a tunnel's IFF_UP is its writer's");
    assert_eq!(vpn.parent(), None);
    assert_eq!(wanted.links[at("probe")].parent(), Some(&name("uplink")));
}

#[test]
fn a_link_carries_a_served_network_where_one_is_on_it_or_above_it() {
    let wanted = intended(&gateway(), &Facts::default());
    let mut served: Vec<&str> = wanted
        .links
        .iter()
        .filter(|link| link.served)
        .map(|link| link.name.word())
        .collect();
    // The LAN and its VLAN on the bond, its cards; the lab's bridge and its
    // port; the tunnel. The uplink learns its address, and the probe and
    // the dummy carry no network.
    served.sort_unstable();
    assert_eq!(
        served,
        ["iot", "lab", "lab_port", "lan", "lan_a", "lan_b", "vpn"]
    );
    assert!(!wanted.contained);
    let contained = intended(
        &gateway(),
        &Facts {
            contained: true,
            ..Facts::default()
        },
    );
    assert!(contained.contained);
}

#[test]
fn links_in_a_cycle_are_no_plan_to_intend() {
    // A plan the reader refuses, built by hand: each link the other's
    // member. No order makes it, and only a plan in order is intended --
    // refused, each link named, nothing of it made.
    let plan = Plan {
        links: vec![
            Link {
                name: name("one"),
                kind: LinkKind::Ethernet,
                master: Some(name("two")),
            },
            Link {
                name: name("two"),
                kind: LinkKind::Ethernet,
                master: Some(name("one")),
            },
        ],
        ..Plan::default()
    };
    assert_eq!(
        plan.ordered().expect_err("a cycle").to_string(),
        "the network plan's links go round: one is a member of two, two is a member of one. The \
         kernel makes no such link"
    );
}

#[test]
fn a_learnt_network_s_lease_gives_its_address_and_its_way_out() {
    let wanted = intended(&gateway(), &leased());
    assert!(wanted.addresses.iter().any(|address| {
        address.link == name("uplink") && address.local == prefix("203.0.113.10/24")
    }));
    assert!(wanted.routes.contains(&IntendedRoute {
        destination: Prefix::every(Family::Ipv4),
        gateway: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))),
        link: name("uplink"),
        table: 1001,
        metric: 100,
        congestion: None,
    }));
    // No lease: neither.
    let without = intended(&gateway(), &Facts::default());
    assert_eq!(without.addresses.len() + 1, wanted.addresses.len());
    assert_eq!(without.routes.len() + 1, wanted.routes.len());
}

#[test]
fn a_lease_without_a_router_or_place_or_on_a_fixed_network_is_read_as_it_is() {
    let mut plan = gateway().into_plan();
    let mut facts = leased();
    // A way out with no place: a table of the network's own, never `main`,
    // asked by a rule after `main`'s; of no metric -- an IPv6 router's of
    // 1024, as the kernel holds it.
    plan.networks
        .iter_mut()
        .filter(|network| network.name == name("uplink"))
        .for_each(|network| network.way_out = Some(WayOut { place: None }));
    facts.leases.insert(
        name("uplink"),
        Lease {
            local: prefix("2001:db8:1::10/64"),
            router: Some(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 1))),
            routes: Vec::new(),
        },
    );
    let plan = plan.ordered().expect("an order");
    let wanted = intended(&plan, &facts);
    assert!(wanted.routes.contains(&IntendedRoute {
        destination: Prefix::every(Family::Ipv6),
        gateway: Some(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 1))),
        link: name("uplink"),
        table: LEARNT_TABLES,
        metric: 1024,
        congestion: None,
    }));
    assert!(wanted.rules.contains(&IntendedRule {
        family: Family::Ipv6,
        priority: RULE_LEARNT,
        table: LEARNT_TABLES,
        mark: None,
        suppress_prefix_length: None,
    }));
    assert!(wanted.routes.iter().all(|route| {
        route.table != MAIN
            || plan
                .routes
                .iter()
                .any(|planned| planned.destination == route.destination)
    }));
    // A lease with no router: its address alone, and no rule.
    facts.leases.insert(
        name("uplink"),
        Lease {
            local: prefix("203.0.113.10/24"),
            router: None,
            routes: Vec::new(),
        },
    );
    // And a lease on a network the plan fixes: none of it.
    facts.leases.insert(
        name("lan"),
        Lease {
            local: prefix("192.168.99.1/24"),
            router: None,
            routes: Vec::new(),
        },
    );
    let wanted = intended(&plan, &facts);
    assert!(
        !wanted
            .routes
            .iter()
            .any(|route| route.destination.length() == 0)
    );
    assert_eq!(wanted.rules.len(), plan.rules.len());
    assert!(
        !wanted
            .addresses
            .iter()
            .any(|address| address.local == prefix("192.168.99.1/24"))
    );
    assert!(
        wanted
            .addresses
            .iter()
            .any(|address| address.local == prefix("203.0.113.10/24"))
    );
}

/// Verifies: REQ-NET-811. Technique: partition (a learnt and a fixed way
/// out's default, the route to a router off the lease's network, a route a
/// lease names, a way out's subnet, a default by a link of no way out; the
/// kernel with BBR and without). Oracle: specification (roadmap M5.26: BBR
/// on the ways out to the internet only, a way out's default routes; none
/// the kernel would refuse).
#[test]
fn a_way_out_s_default_routes_name_bbr_where_the_kernel_has_it_and_no_other_route_does() {
    let mut plan = gateway().into_plan();
    for network in &mut plan.networks {
        // A fixed way out of its own place, whose default the plan declares.
        if network.name == name("iot") {
            network.way_out = Some(WayOut {
                place: Some(Place {
                    metric: 200,
                    table: 1002,
                }),
            });
        }
    }
    let router = |last| Some(IpAddr::V4(Ipv4Addr::new(192, 168, 20, last)));
    plan.routes.extend([
        Route {
            destination: prefix("0.0.0.0/0"),
            gateway: router(254),
            link: name("iot"),
            table: 1002,
            metric: 200,
        },
        Route {
            destination: prefix("172.16.0.0/12"),
            gateway: router(253),
            link: name("iot"),
            table: 1002,
            metric: 200,
        },
        // A default by a link that carries no way out.
        Route {
            destination: prefix("0.0.0.0/0"),
            gateway: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 10, 254))),
            link: name("lan"),
            table: 1500,
            metric: 0,
        },
    ]);
    let plan = plan.ordered().expect("an order");
    let mut facts = leased();
    // A router off the lease's network, reached by a route to it first,
    // and a route the lease names.
    facts.leases.insert(
        name("uplink"),
        Lease {
            local: prefix("203.0.113.10/24"),
            router: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))),
            routes: vec![LeaseRoute {
                destination: prefix("10.20.0.0/16"),
                gateway: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))),
            }],
        },
    );
    facts.congestion_controls = ["reno", "cubic", "bbr"]
        .into_iter()
        .filter_map(Congestion::named)
        .collect();
    let wanted = intended(&plan, &facts);
    let named: Vec<(&str, String)> = wanted
        .routes
        .iter()
        .filter(|route| route.congestion == Some(Congestion::BBR))
        .map(|route| (route.link.word(), route.destination.to_string()))
        .collect();
    assert_eq!(
        named,
        [
            ("iot", "0.0.0.0/0".to_owned()),
            ("uplink", "0.0.0.0/0".to_owned())
        ],
        "{:?}",
        wanted.routes
    );
    assert_eq!(WAY_OUT_CONGESTION, Congestion::BBR);
    // Every other route is there, naming none: the route to the router,
    // the lease's, the fixed way out's subnets, the default of no way out.
    for (link, destination) in [
        ("uplink", "198.51.100.1/32"),
        ("uplink", "10.20.0.0/16"),
        ("iot", "172.16.0.0/12"),
        ("lan", "0.0.0.0/0"),
    ] {
        assert!(
            wanted.routes.iter().any(|route| route.link == name(link)
                && route.destination == prefix(destination)
                && route.congestion.is_none()),
            "{link} {destination}"
        );
    }
    // A kernel without BBR: the same routes, none naming it.
    facts.congestion_controls.remove(&Congestion::BBR);
    let without = intended(&plan, &facts);
    assert!(
        without
            .routes
            .iter()
            .all(|route| route.congestion.is_none())
    );
    let unnamed = |routes: &[IntendedRoute]| {
        routes
            .iter()
            .map(|route| IntendedRoute {
                congestion: None,
                ..route.clone()
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(unnamed(&without.routes), unnamed(&wanted.routes));
}

/// Verifies: REQ-NET-811. Technique: partition (a learnt way out of no
/// place of its own, the one way out of a machine). Oracle: specification
/// (its default is in the learnt network's own table, against
/// `TunnelVision`, and names BBR as a way out's default does).
#[test]
fn a_way_out_of_no_place_of_its_own_names_bbr_in_its_learnt_table() {
    let mut plan = gateway().into_plan();
    for network in &mut plan.networks {
        if network.way_out.is_some() {
            network.way_out = Some(WayOut { place: None });
        }
    }
    let plan = plan.ordered().expect("an order");
    let mut facts = leased();
    facts.congestion_controls = [Congestion::BBR].into();
    let defaults: Vec<(u32, Option<Congestion>)> = intended(&plan, &facts)
        .routes
        .iter()
        .filter(|route| route.destination == prefix("0.0.0.0/0"))
        .map(|route| (route.table, route.congestion))
        .collect();
    assert_eq!(defaults, [(LEARNT_TABLES, Some(Congestion::BBR))]);
}

#[test]
fn a_lease_s_classless_routes_stay_in_its_way_out_s_table() {
    let mut facts = leased();
    facts.leases.insert(
        name("uplink"),
        Lease {
            local: prefix("203.0.113.10/24"),
            router: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))),
            routes: vec![
                LeaseRoute {
                    destination: prefix("198.18.0.0/15"),
                    gateway: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2))),
                },
                LeaseRoute {
                    destination: prefix("203.0.114.0/24"),
                    gateway: None,
                },
            ],
        },
    );
    let wanted = intended(&gateway(), &facts);
    let learnt: Vec<&IntendedRoute> = wanted
        .routes
        .iter()
        .filter(|route| route.link == name("uplink"))
        .collect();
    // The default and both of the lease's: in the place's table, of its
    // metric; a rule of its own the place's rules make needless.
    assert_eq!(learnt.len(), 3);
    assert!(
        learnt
            .iter()
            .all(|route| route.table == 1001 && route.metric == 100)
    );
    assert!(learnt.iter().any(|route| {
        route.destination == prefix("198.18.0.0/15")
            && route.gateway == Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2)))
    }));
    assert!(
        learnt
            .iter()
            .any(|route| route.destination == prefix("203.0.114.0/24") && route.gateway.is_none())
    );
    assert_eq!(wanted.rules.len(), gateway().rules.len());
}

#[test]
fn a_learnt_network_that_is_no_way_out_gets_no_default_but_its_routes() {
    let mut plan = gateway().into_plan();
    plan.networks
        .iter_mut()
        .filter(|network| network.name == name("uplink"))
        .for_each(|network| network.way_out = None);
    let mut facts = leased();
    let plan = plan.ordered().expect("an order");
    let wanted = intended(&plan, &facts);
    // A router and no route of the lease's: the address alone.
    assert!(
        !wanted
            .routes
            .iter()
            .any(|route| route.link == name("uplink"))
    );
    assert_eq!(wanted.rules.len(), plan.rules.len());
    facts.leases.insert(
        name("uplink"),
        Lease {
            local: prefix("203.0.113.10/24"),
            router: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))),
            routes: vec![LeaseRoute {
                destination: prefix("10.20.0.0/16"),
                gateway: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))),
            }],
        },
    );
    let wanted = intended(&plan, &facts);
    let learnt: Vec<&IntendedRoute> = wanted
        .routes
        .iter()
        .filter(|route| route.link == name("uplink"))
        .collect();
    assert_eq!(
        learnt,
        [&IntendedRoute {
            destination: prefix("10.20.0.0/16"),
            gateway: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))),
            link: name("uplink"),
            table: LEARNT_TABLES,
            metric: 0,
            congestion: None,
        }]
    );
    assert!(wanted.rules.contains(&IntendedRule {
        family: Family::Ipv4,
        priority: RULE_LEARNT,
        table: LEARNT_TABLES,
        mark: None,
        suppress_prefix_length: None,
    }));
}

#[test]
fn a_router_off_the_lease_s_network_is_reached_by_a_route_to_it_first() {
    let mut facts = leased();
    facts.leases.insert(
        name("uplink"),
        Lease {
            local: prefix("203.0.113.10/32"),
            router: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))),
            routes: Vec::new(),
        },
    );
    let wanted = intended(&gateway(), &facts);
    let learnt: Vec<&IntendedRoute> = wanted
        .routes
        .iter()
        .filter(|route| route.link == name("uplink"))
        .collect();
    assert_eq!(learnt.len(), 2);
    assert_eq!(learnt[0].destination, prefix("198.51.100.1/32"));
    assert_eq!(learnt[0].gateway, None);
    assert_eq!(learnt[1].destination, Prefix::every(Family::Ipv4));
    assert_eq!(
        learnt[1].gateway,
        Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)))
    );
}

#[test]
fn each_learnt_network_without_a_place_has_a_table_and_a_rule_of_its_own() {
    let mut plan = gateway().into_plan();
    for network in &mut plan.networks {
        if network.name == name("lab") || network.name == name("uplink") {
            network.addressing = Addressing::Learnt;
            network.way_out = None;
        }
    }
    // Apart, as two networks' routes overlapping would be refused.
    let route = |through: [u8; 4]| LeaseRoute {
        destination: Prefix::new(IpAddr::V4(Ipv4Addr::new(10, through[0], 0, 0)), 16)
            .expect("a prefix"),
        gateway: Some(IpAddr::V4(Ipv4Addr::from(through))),
    };
    let facts = Facts {
        contained: false,
        served: std::collections::BTreeMap::new(),
        leases: [
            (
                name("uplink"),
                Lease {
                    local: prefix("203.0.113.10/24"),
                    router: None,
                    routes: vec![route([203, 0, 113, 1])],
                },
            ),
            (
                name("lab"),
                Lease {
                    local: prefix("198.51.100.10/24"),
                    router: None,
                    routes: vec![route([198, 51, 100, 1])],
                },
            ),
        ]
        .into_iter()
        .collect(),
        ..Facts::default()
    };
    let plan = plan.ordered().expect("an order");
    let wanted = intended(&plan, &facts);
    // The uplink third among the plan's networks, the lab fourth: the
    // first and the second learnt network.
    for (link, index) in [("uplink", 0), ("lab", 1)] {
        assert!(
            wanted
                .routes
                .iter()
                .any(|route| route.link == name(link) && route.table == LEARNT_TABLES + index)
        );
        assert!(wanted.rules.iter().any(
            |rule| rule.priority == RULE_LEARNT + index && rule.table == LEARNT_TABLES + index
        ));
    }
}

#[test]
fn one_route_to_a_destination_stands_the_first() {
    // Two routes to one destination in one table at one metric are one to
    // the kernel, which each would replace with itself on every pass.
    let through = |last: u8| Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, last)));
    let mut facts = leased();
    facts.leases.insert(
        name("uplink"),
        Lease {
            local: prefix("203.0.113.10/32"),
            router: through(1),
            routes: vec![
                // The route to the router the intended state makes itself.
                LeaseRoute {
                    destination: prefix("198.51.100.1/32"),
                    gateway: None,
                },
                // Over nothing of another table's: the uplink's place is
                // asked before `main`, whose `10.10.0.0/16` a route over
                // `10.0.0.0/8` would take.
                LeaseRoute {
                    destination: prefix("172.16.0.0/12"),
                    gateway: through(2),
                },
                LeaseRoute {
                    destination: prefix("172.16.0.0/12"),
                    gateway: through(3),
                },
            ],
        },
    );
    let wanted = intended(&gateway(), &facts);
    let learnt: Vec<(Prefix, Option<IpAddr>)> = wanted
        .routes
        .iter()
        .filter(|route| route.link == name("uplink"))
        .map(|route| (route.destination, route.gateway))
        .collect();
    assert_eq!(
        learnt,
        [
            (prefix("198.51.100.1/32"), None),
            (Prefix::every(Family::Ipv4), through(1)),
            (prefix("172.16.0.0/12"), through(2)),
        ]
    );
}

/// The gateway with its tunnel a split one, the second way out: the
/// tunnel's subnet `10.20.0.0/16` in its place's table, 1,002, asked by
/// its neighbours' rule at `asked`; and the lab a network that learns its
/// address and is no way out, the second learnt network -- table 2,001,
/// asked at 32,801.
fn split_tunnel(asked: u32) -> OrderedPlan {
    let mut plan = gateway().into_plan();
    for network in &mut plan.networks {
        if network.name == name("vpn") {
            network.way_out = Some(WayOut {
                place: Some(Place {
                    metric: 200,
                    table: 1002,
                }),
            });
        }
        if network.name == name("lab") {
            network.addressing = Addressing::Learnt;
        }
    }
    plan.routes.push(Route {
        destination: prefix("10.20.0.0/16"),
        gateway: None,
        link: name("vpn"),
        table: 1002,
        metric: 200,
    });
    plan.rules.extend([
        Rule {
            family: Family::Ipv4,
            priority: asked,
            table: 1002,
            mark: None,
            suppress_prefix_length: Some(0),
        },
        // Its marked rule asks it for what the firewall marked alone.
        Rule {
            family: Family::Ipv4,
            priority: 1,
            table: 1002,
            mark: Some(1002),
            suppress_prefix_length: None,
        },
    ]);
    plan.ordered().expect("an order")
}

/// What the lab's server names by option 121 (RFC 3442), each of its
/// routes through 192.168.77.1: the bytes `08 0a`, `10 0a 14`, `18 0a 14
/// 1e`, `10 0a 1e` and `18 c0 a8 58`, each followed by the router's four.
fn hostile_lease(named: &[&str]) -> Facts {
    let mut facts = leased();
    facts.leases.insert(
        name("lab"),
        Lease {
            local: prefix("192.168.77.10/24"),
            router: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 77, 1))),
            routes: named
                .iter()
                .map(|destination| LeaseRoute {
                    destination: prefix(destination),
                    gateway: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 77, 1))),
                })
                .collect(),
        },
    );
    facts
}

/// The destinations of the routes intended on `link` beside `main`'s.
fn routed_by(wanted: &atomos_network_manager::intended::Intended, link: &str) -> Vec<Prefix> {
    wanted
        .routes
        .iter()
        .filter(|route| route.link == name(link) && route.table != MAIN)
        .map(|route| route.destination)
        .collect()
}

#[test]
fn a_hostile_option_121_never_outranks_a_split_tunnel_s_subnet() {
    // TunnelVision for a split tunnel: the lab's table is asked at 32,801,
    // before the tunnel's place at 33,002, so that any route it held over
    // the tunnel's subnet would answer first -- wider (`10.0.0.0/8`, private,
    // which the lease's policy lets a network that is no way out name), the
    // same, or a piece of it. All three are refused; the routes beside the
    // tunnel's stand, as does the plan's own `10.10.0.0/16` in `main`.
    let named = [
        "10.0.0.0/8",
        "10.20.0.0/16",
        "10.20.30.0/24",
        "10.30.0.0/16",
        "192.168.88.0/24",
    ];
    let wanted = intended(&split_tunnel(33_002), &hostile_lease(&named));
    assert_eq!(
        routed_by(&wanted, "lab"),
        [prefix("10.30.0.0/16"), prefix("192.168.88.0/24")]
    );
    assert_eq!(routed_by(&wanted, "vpn"), [prefix("10.20.0.0/16")]);
    assert!(wanted.rules.contains(&IntendedRule {
        family: Family::Ipv4,
        priority: RULE_LEARNT + 1,
        table: LEARNT_TABLES + 1,
        mark: None,
        suppress_prefix_length: None,
    }));
    // A lease that names nothing else has no table to ask, and no rule.
    let wanted = intended(&split_tunnel(33_002), &hostile_lease(&["10.20.30.0/24"]));
    assert_eq!(routed_by(&wanted, "lab"), [] as [Prefix; 0]);
    assert!(
        !wanted
            .rules
            .iter()
            .any(|rule| rule.table == LEARNT_TABLES + 1)
    );
}

#[test]
fn a_lease_s_route_asked_after_another_table_stands_beside_it() {
    // The tunnel's table asked before the lab's: its subnet answers first
    // whatever the lab's server names, and the lease's routes stand -- as a
    // route over `main`'s `10.10.0.0/16` does, `main` asked before both.
    let named = ["10.0.0.0/8", "10.20.30.0/24"];
    let wanted = intended(&split_tunnel(32_000), &hostile_lease(&named));
    assert_eq!(
        routed_by(&wanted, "lab"),
        [prefix("10.0.0.0/8"), prefix("10.20.30.0/24")]
    );
    // And a table no rule asks takes nothing from anyone, nor is anything
    // of it taken: the uplink's place asked by no rule at all.
    let mut plan = split_tunnel(33_002).into_plan();
    plan.rules.retain(|rule| rule.table != 1001);
    let mut facts = hostile_lease(&["10.20.30.0/24", "10.40.0.0/16"]);
    facts.leases.insert(
        name("uplink"),
        Lease {
            local: prefix("203.0.113.10/24"),
            router: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))),
            routes: vec![LeaseRoute {
                destination: prefix("10.20.0.0/16"),
                gateway: None,
            }],
        },
    );
    let plan = plan.ordered().expect("an order");
    let wanted = intended(&plan, &facts);
    assert_eq!(routed_by(&wanted, "lab"), [prefix("10.40.0.0/16")]);
    assert!(routed_by(&wanted, "uplink").contains(&prefix("10.20.0.0/16")));
}

#[test]
fn of_two_leases_routes_over_one_subnet_the_one_asked_first_yields() {
    // Two networks that are no way out, each server naming a route over the
    // other's: the uplink's table, asked first, gives way, whichever lease
    // came first -- one network's server never carves up another's.
    let mut plan = gateway().into_plan();
    for network in &mut plan.networks {
        if network.name == name("lab") || network.name == name("uplink") {
            network.addressing = Addressing::Learnt;
            network.way_out = None;
        }
    }
    let lease = |local: &str, named: &str| Lease {
        local: prefix(local),
        router: None,
        routes: vec![LeaseRoute {
            destination: prefix(named),
            gateway: None,
        }],
    };
    let facts = Facts {
        contained: false,
        served: std::collections::BTreeMap::new(),
        leases: [
            (name("uplink"), lease("203.0.113.10/24", "10.5.0.0/16")),
            (name("lab"), lease("198.51.100.10/24", "10.5.1.0/24")),
        ]
        .into_iter()
        .collect(),
        ..Facts::default()
    };
    let plan = plan.ordered().expect("an order");
    let wanted = intended(&plan, &facts);
    assert_eq!(routed_by(&wanted, "uplink"), [] as [Prefix; 0]);
    assert_eq!(routed_by(&wanted, "lab"), [prefix("10.5.1.0/24")]);
}
