// SPDX-License-Identifier: Apache-2.0

//! The intended state of a plan and of what the machine learnt: every link
//! after the links it is on or in, a learnt network's address and routes
//! only while it holds a lease and in a table of the link's own -- never
//! `main` (`TunnelVision`, decision 0137) --, its default only where it is
//! a way out, each route's metric as the kernel holds it, and which links
//! carry a network the machine serves; and layer U (roadmap M21.31) --
//! property tests over the plan, the persons' profiles and the facts, with
//! research section 4.9's layer rules as the oracle: the plan's part of the
//! intended state is the same whatever the profiles, a machine nobody sits
//! at takes nothing of them, and one where persons sit brings up exactly
//! the cards the plan does not declare, each of the kind the kernel says.

mod common;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use atomos_ip_address::{Family, Prefix};
use atomos_netlink::route::{Congestion, InetSetting};
use atomos_network_manager::intended::{
    Card, Facts, IntendedLink, IntendedOffload, IntendedRoute, IntendedRule, IntendedSetting,
    Lease, LeaseRoute, Offload, intended, offloads, settings,
};
use atomos_network_manager::kernel::MAIN;
use atomos_network_manager::profile::layer::{Change, Key, Layer};
use atomos_network_manager::profile::{Kind, Owner, Profile, Wired, Wlan};
use atomos_network_manager::wifi::security::Proven;
use atomos_network_plan::{
    Addressing, CongestionControl, InterfaceName, LEARNT_AT_MOST, LEARNT_TABLES, Link, LinkKind,
    OrderedPlan, Place, Plan, RULE_LEARNT, Route, Rule, WayOut,
};
use proptest::prelude::{prop_assert, prop_assert_eq, proptest};
use proptest::strategy::Strategy;

use common::persons::laptop;
use common::{gateway, leased, name, prefix, wired_card, wireless_card};

#[test]
fn every_link_of_a_plan_in_its_order_comes_after_the_links_it_is_on_or_in() {
    // The program reads a plan in the order its links are made in, and
    // intends them in that order.
    let wanted = intended(&gateway(), &Layer::default(), &Facts::default());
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
    let wanted = intended(&gateway(), &Layer::default(), &Facts::default());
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
        &Layer::default(),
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
                kind: common::wired(1),
                master: Some(name("two")),
            },
            Link {
                name: name("two"),
                kind: common::wired(2),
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
    let wanted = intended(&gateway(), &Layer::default(), &leased());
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
    let without = intended(&gateway(), &Layer::default(), &Facts::default());
    assert_eq!(without.addresses.len() + 1, wanted.addresses.len());
    assert_eq!(without.routes.len() + 1, wanted.routes.len());
}

#[test]
fn a_lease_without_a_router_or_place_or_on_a_fixed_network_is_read_as_it_is() {
    let mut plan = gateway().into_plan();
    let mut facts = leased();
    // A way out with no place: a table of the network's own, never `main`,
    // asked by a rule after `main`'s and after every learnt network's that
    // is no way out; of no metric -- an IPv6 router's of 1024, as the
    // kernel holds it.
    plan.networks
        .iter_mut()
        .filter(|network| network.name == name("uplink"))
        .for_each(|network| {
            network.way_out = Some(WayOut {
                place: None,
                congestion: None,
            });
        });
    facts.leases.insert(
        name("uplink"),
        Lease {
            local: prefix("2001:db8:1::10/64"),
            router: Some(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 1))),
            routes: Vec::new(),
        },
    );
    let plan = plan.ordered().expect("an order");
    let wanted = intended(&plan, &Layer::default(), &facts);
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
        priority: RULE_LEARNT + LEARNT_AT_MOST,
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
    let wanted = intended(&plan, &Layer::default(), &facts);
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

/// The gateway's plan with a fixed way out of its own place beside its
/// learnt one, whose default the plan declares, a route by it that is no
/// default, and a default by a link of no way out; each way out naming
/// `congestion`.
fn ways_out_naming(congestion: Option<CongestionControl>) -> OrderedPlan {
    let mut plan = gateway().into_plan();
    for network in &mut plan.networks {
        if network.name == name("iot") {
            network.way_out = Some(WayOut {
                place: Some(Place {
                    metric: 200,
                    table: 1002,
                }),
                congestion,
            });
        }
        if let Some(way_out) = &mut network.way_out {
            way_out.congestion = congestion;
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
    plan.ordered().expect("an order")
}

/// The gateway's facts with the uplink's lease naming a router off the
/// lease's network, reached by a route to it first, and a route.
fn leased_off_network() -> Facts {
    let mut facts = leased();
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
    facts
}

/// Verifies: REQ-NET-811. Technique: partition (a learnt and a fixed way
/// out's default, the route to a router off the lease's network, a route a
/// lease names, a way out's subnet, a default by a link of no way out).
/// Oracle: specification (roadmap M5.26: BBR on the ways out to the
/// internet only, a way out's default routes; the plan's word, never a
/// list read of the kernel).
#[test]
fn a_way_out_s_default_routes_name_the_plan_s_congestion_control_and_no_other_route_does() {
    let plan = ways_out_naming(Some(CongestionControl::Bbr));
    let wanted = intended(&plan, &Layer::default(), &leased_off_network());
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
}

/// Verifies: REQ-NET-811. Technique: partition (the plan naming BBR on its
/// ways out and naming none; a contained machine, whose kernel is its
/// host's). Oracle: specification (roadmap M5.26: the plan's word, the
/// image's kernel carrying the module; none where the plan names none).
#[test]
fn a_plan_that_names_none_or_a_contained_machine_keeps_the_kernel_s_default() {
    let facts = leased_off_network();
    let named = intended(
        &ways_out_naming(Some(CongestionControl::Bbr)),
        &Layer::default(),
        &facts,
    );
    // A plan that names none: the same routes, none naming one.
    let without = intended(&ways_out_naming(None), &Layer::default(), &facts);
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
    assert_ne!(named.routes, without.routes);
    assert_eq!(unnamed(&without.routes), unnamed(&named.routes));
    // A contained machine, of its host's kernel: the same routes, none
    // naming one, though its plan names BBR.
    let contained = intended(
        &ways_out_naming(Some(CongestionControl::Bbr)),
        &Layer::default(),
        &Facts {
            contained: true,
            ..facts
        },
    );
    assert_eq!(contained.routes, without.routes);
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
            network.way_out = Some(WayOut {
                place: None,
                congestion: Some(CongestionControl::Bbr),
            });
        }
    }
    let plan = plan.ordered().expect("an order");
    let facts = leased();
    let defaults: Vec<(u32, Option<Congestion>)> = intended(&plan, &Layer::default(), &facts)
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
    let wanted = intended(&gateway(), &Layer::default(), &facts);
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
    let wanted = intended(&plan, &Layer::default(), &facts);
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
    let wanted = intended(&plan, &Layer::default(), &facts);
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

/// Verifies: REQ-NET-874. Technique: partition (a machine's one way out of
/// no place first among the plan's learnt networks -- `iot` before
/// `uplink` and `lab`, two learnt networks that are no way out -- the order
/// develop asked them in).
/// Oracle: decision 0137 section 5 (a network that is no way out is asked
/// before every way out's whole table), the study leasewayout's F2: under
/// develop's order the way out's default answered every destination first,
/// and the lab's lease route never.
#[test]
fn every_network_that_is_no_way_out_is_asked_before_the_one_way_out_whatever_its_name() {
    let mut plan = gateway().into_plan();
    for network in &mut plan.networks {
        if network.name == name("iot") {
            network.addressing = Addressing::Learnt;
            network.way_out = Some(WayOut {
                place: None,
                congestion: None,
            });
        } else if network.name == name("lab") || network.name == name("uplink") {
            network.addressing = Addressing::Learnt;
            network.way_out = None;
        }
    }
    let via = |text: &str| Some(IpAddr::V4(text.parse().expect("an address")));
    let facts = Facts {
        leases: [
            (
                name("iot"),
                Lease {
                    local: prefix("203.0.113.10/24"),
                    router: via("203.0.113.1"),
                    routes: Vec::new(),
                },
            ),
            (
                name("lab"),
                Lease {
                    local: prefix("10.9.0.10/24"),
                    router: via("10.9.0.1"),
                    routes: vec![LeaseRoute {
                        destination: prefix("10.20.0.0/16"),
                        gateway: via("10.9.0.1"),
                    }],
                },
            ),
            (
                name("uplink"),
                Lease {
                    local: prefix("172.20.0.10/24"),
                    router: via("172.20.0.1"),
                    routes: vec![LeaseRoute {
                        destination: prefix("172.21.0.0/16"),
                        gateway: via("172.20.0.1"),
                    }],
                },
            ),
        ]
        .into_iter()
        .collect(),
        ..Facts::default()
    };
    let plan = plan.ordered().expect("an order");
    let wanted = intended(&plan, &Layer::default(), &facts);
    let asking = |table: u32| {
        wanted
            .rules
            .iter()
            .find(|rule| rule.table == table && rule.mark.is_none())
            .map(|rule| rule.priority)
    };
    // The way out first by name, its default in the first learnt table.
    assert!(wanted.routes.iter().any(|route| {
        route.link == name("iot")
            && route.table == LEARNT_TABLES
            && route.destination == prefix("0.0.0.0/0")
    }));
    let way_out = asking(LEARNT_TABLES).expect("the way out's table is asked");
    assert_eq!(way_out, RULE_LEARNT + LEARNT_AT_MOST);
    // The plan's order -- lan, iot, uplink, lab, vpn -- is the learnt
    // networks' places: iot the first, uplink the second, lab the third.
    for (network, index) in [("uplink", 1), ("lab", 2)] {
        assert!(
            wanted.routes.iter().any(|route| {
                route.link == name(network) && route.table == LEARNT_TABLES + index
            })
        );
        let asked = asking(LEARNT_TABLES + index).expect("its table is asked");
        assert_eq!(asked, RULE_LEARNT + index, "{network}");
        assert!(
            asked < way_out,
            "{network} asked after the way out's default"
        );
    }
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
    let wanted = intended(&gateway(), &Layer::default(), &facts);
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
        cards: std::collections::BTreeMap::new(),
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
    let wanted = intended(&plan, &Layer::default(), &facts);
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
    let wanted = intended(&gateway(), &Layer::default(), &facts);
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
                congestion: None,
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
    let wanted = intended(
        &split_tunnel(33_002),
        &Layer::default(),
        &hostile_lease(&named),
    );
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
    let wanted = intended(
        &split_tunnel(33_002),
        &Layer::default(),
        &hostile_lease(&["10.20.30.0/24"]),
    );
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
    let wanted = intended(
        &split_tunnel(32_000),
        &Layer::default(),
        &hostile_lease(&named),
    );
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
    let wanted = intended(&plan, &Layer::default(), &facts);
    assert_eq!(routed_by(&wanted, "lab"), [prefix("10.40.0.0/16")]);
    assert!(routed_by(&wanted, "uplink").contains(&prefix("10.20.0.0/16")));
}

/// Verifies: REQ-NET-845 (attack-r7-1 item 4; decision 0137 §6 as amended 2026-12-30)
/// -- a tunnel's prefixes in a table of its own, asked by its rule before
/// `main` as `atomos-settings` writes it (table 3,000, rule 31,000): every
/// route a lease names stands beside it, however specific -- its halves, a
/// host route into it, a wider one, the same prefix -- since the tunnel's
/// table is asked before any lease's and answers first, as the ruling
/// wants; nothing a provider sends is thrown away. Technique: boundary
/// (each relation of a lease's route to the tunnel's prefix). Oracle:
/// specification (rules asked in order, `outranks`).
#[test]
fn every_lease_route_stands_beside_a_tunnel_s_table_asked_before_main() {
    let mut plan = gateway().into_plan();
    for network in &mut plan.networks {
        if network.name == name("lab") {
            network.addressing = Addressing::Learnt;
        }
    }
    plan.routes.push(Route {
        destination: prefix("10.20.0.0/16"),
        gateway: None,
        link: name("vpn"),
        table: 3000,
        metric: 0,
    });
    let tunnel = Rule {
        family: Family::Ipv4,
        priority: 31_000,
        table: 3000,
        mark: None,
        suppress_prefix_length: None,
    };
    plan.rules.push(tunnel);
    let plan = plan.ordered().expect("an order");
    let named = [
        "10.20.0.0/17",
        "10.20.128.0/17",
        "10.20.30.40/32",
        "10.20.0.0/16",
        "10.0.0.0/8",
    ];
    let wanted = intended(&plan, &Layer::default(), &hostile_lease(&named));
    assert_eq!(routed_by(&wanted, "lab"), named.map(prefix));
    assert_eq!(routed_by(&wanted, "vpn"), [prefix("10.20.0.0/16")]);
    let lease = wanted
        .rules
        .iter()
        .find(|rule| rule.table == LEARNT_TABLES + 1)
        .expect("the lab's table is asked");
    assert!(
        wanted
            .rules
            .iter()
            .any(|rule| rule.table == 3000 && rule.priority == 31_000)
    );
    assert!(tunnel.priority < 32_766 && tunnel.priority < lease.priority);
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
        cards: std::collections::BTreeMap::new(),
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
    let wanted = intended(&plan, &Layer::default(), &facts);
    assert_eq!(routed_by(&wanted, "uplink"), [] as [Prefix; 0]);
    assert_eq!(routed_by(&wanted, "lab"), [prefix("10.5.1.0/24")]);
}

/// The names a card of the property tests has: two the gateway declares,
/// two the laptop declares, three neither does.
const NAMES: [&str; 7] = ["lan_a", "uplink", "eth0", "wlan0", "enx0", "enx1", "wlp2s0"];

/// A profile of the property tests: a wireless network, or a wired one on
/// the card `NAMES[card]`.
fn drawn_profile(number: usize, wireless: bool, card: usize) -> Profile {
    Profile {
        name: format!("Network {number}"),
        owner: Owner::User(1000),
        autoconnect: true,
        kind: if wireless {
            Kind::Wlan(Wlan {
                ssid: "686f6d65".to_owned(),
                hidden: false,
                proven: Proven::Secret,
                frequencies: Vec::new(),
                passphrase: None,
            })
        } else {
            Kind::Wired(Wired {
                card: name(NAMES[card % NAMES.len()]),
            })
        },
    }
}

/// A layer the property tests draw: whether persons sit, its profiles, and
/// the links they are joined on -- made without T0, so that what the
/// intended state does with a layer nobody held to the plan is tested too.
fn layer() -> impl Strategy<Value = Layer> {
    (
        proptest::bool::ANY,
        proptest::collection::vec((proptest::bool::ANY, 0..NAMES.len()), 0..4),
        proptest::collection::vec((0..4usize, 0..NAMES.len()), 0..4),
    )
        .prop_map(|(seated, profiles, joins)| {
            let profiles: Vec<Profile> = profiles
                .into_iter()
                .enumerate()
                .map(|(number, (wireless, card))| drawn_profile(number, wireless, card))
                .collect();
            let keys: Vec<Key> = profiles.iter().map(Profile::key).collect();
            let mut layer = Layer::new(seated, profiles);
            for (profile, link) in joins {
                if let Some(key) = keys.get(profile) {
                    layer.apply(Change::Join {
                        key: key.clone(),
                        link: name(NAMES[link]),
                    });
                }
            }
            layer
        })
}

/// The plan and the facts the property tests draw: the gateway's plan with
/// its lease or none, a laptop's plan (persons' machine, a wireless network
/// declared), or a plan of no link; and cards of `NAMES` -- declared ones
/// among them, which no reader of the kernel's would say, so that the
/// intended state is tested without it --, each with a carrier or not.
fn planned() -> impl Strategy<Value = (OrderedPlan, Facts)> {
    (
        0..4usize,
        proptest::collection::btree_map(
            0..NAMES.len(),
            (proptest::bool::ANY, proptest::bool::ANY),
            0..NAMES.len(),
        ),
    )
        .prop_map(|(which, cards)| {
            let (plan, facts) = match which {
                0 => (gateway(), Facts::default()),
                1 => (gateway(), leased()),
                2 => (laptop(), Facts::default()),
                _ => (
                    Plan {
                        machine: "bare".to_owned(),
                        ..Plan::default()
                    }
                    .ordered()
                    .expect("an order"),
                    Facts::default(),
                ),
            };
            let cards = cards
                .into_iter()
                .map(|(card, (wireless, carrier))| {
                    (
                        name(NAMES[card]),
                        Card {
                            wireless,
                            carrier,
                            permanent: None,
                        },
                    )
                })
                .collect();
            (plan, Facts { cards, ..facts })
        })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    #[test]
    fn the_plan_s_part_of_the_intended_state_is_the_same_whatever_the_profiles(
        layer in layer(),
        (plan, facts) in planned(),
    ) {
        let without = intended(&plan, &Layer::default(), &facts);
        let with = intended(&plan, &layer, &facts);
        let declared = |link: &InterfaceName| plan.links.iter().any(|known| known.name == *link);
        let planned: Vec<_> = with.links.iter().filter(|link| declared(&link.name)).collect();
        prop_assert_eq!(planned, without.links.iter().collect::<Vec<_>>());
        prop_assert_eq!(&with.addresses, &without.addresses);
        prop_assert_eq!(&with.routes, &without.routes);
        prop_assert_eq!(&with.rules, &without.rules);
        prop_assert_eq!(with.contained, without.contained);
        if !layer.seated() {
            prop_assert_eq!(&with, &without);
        }
    }

    #[test]
    fn where_persons_sit_exactly_the_undeclared_cards_are_brought_up(
        layer in layer(),
        (plan, facts) in planned(),
    ) {
        let with = intended(&plan, &layer, &facts);
        let declared = |link: &InterfaceName| plan.links.iter().any(|known| known.name == *link);
        let added: Vec<_> = with.links.iter().filter(|link| !declared(&link.name)).collect();
        let cards: Vec<&InterfaceName> = if layer.seated() {
            facts.cards.keys().filter(|card| !declared(card)).collect()
        } else {
            Vec::new()
        };
        prop_assert_eq!(added.iter().map(|link| &link.name).collect::<Vec<_>>(), cards);
        // Research section 4.8's rule, as the kernel says each card: a
        // radio is a wireless link, every other card a wired one, whatever
        // is joined on it.
        for link in added {
            prop_assert_eq!(link.up, Some(true));
            prop_assert!(link.master.is_none() && !link.served);
            let radio = facts.cards[&link.name].wireless;
            prop_assert!(
                if radio {
                    matches!(link.kind, LinkKind::Wireless { .. })
                } else {
                    matches!(link.kind, LinkKind::Ethernet { .. })
                },
                "{:?}",
                link.kind
            );
        }
    }
}

#[test]
fn the_properties_see_a_card_of_the_plan_s_taken_by_a_profile() {
    // The properties' own check: the layer joins a wireless profile on the
    // plan's card `uplink` without T0, and the fact names the card; the
    // intended state keeps the plan's kind and adds no second link.
    let mut layer = Layer::new(true, [drawn_profile(0, true, 0)]);
    layer.apply(Change::Join {
        key: drawn_profile(0, true, 0).key(),
        link: name("uplink"),
    });
    let facts = Facts {
        cards: [
            (name("uplink"), wired_card(true)),
            (name("enx0"), wired_card(false)),
        ]
        .into(),
        ..Facts::default()
    };
    let wanted = intended(&gateway(), &layer, &facts);
    let uplinks: Vec<_> = wanted
        .links
        .iter()
        .filter(|link| link.name == name("uplink"))
        .collect();
    assert_eq!(uplinks.len(), 1);
    assert_eq!(uplinks[0].kind, common::wired(3));
    assert!(wanted.links.iter().any(|link| link.name == name("enx0")));
}

#[test]
fn a_card_is_intended_of_the_kind_the_kernel_says_whatever_is_joined_on_it() {
    // Partition of the cards the plan does not declare, where persons sit:
    // a radio with nothing joined, and a wired card a wireless profile is
    // joined on (made without T0); the oracle is research section 4.8's
    // rule -- the kind is the card's, as the kernel says it.
    let mut layer = Layer::new(true, [drawn_profile(0, true, 0)]);
    layer.apply(Change::Join {
        key: drawn_profile(0, true, 0).key(),
        link: name("enx0"),
    });
    let facts = Facts {
        cards: [
            (name("wlp2s0"), wireless_card(false)),
            (name("enx0"), wired_card(true)),
        ]
        .into(),
        ..Facts::default()
    };
    let wanted = intended(&laptop(), &layer, &facts);
    let kind_of = |card: &str| {
        wanted
            .links
            .iter()
            .find(|link| link.name == name(card))
            .map(|link| link.kind.clone())
    };
    assert!(matches!(kind_of("wlp2s0"), Some(LinkKind::Wireless { .. })));
    assert!(matches!(kind_of("enx0"), Some(LinkKind::Ethernet { .. })));
}

/// The values of the IPv4 settings `wanted` holds of the link `link`, by
/// setting.
fn settings_of(
    wanted: &atomos_network_manager::intended::Intended,
    link: &str,
) -> Vec<(InetSetting, u32)> {
    wanted
        .settings
        .iter()
        .filter(|setting| setting.link.word() == link)
        .map(|IntendedSetting { setting, value, .. }| (*setting, *value))
        .collect()
}

/// Verifies: REQ-NET-666 (research atomos-network-manager, section 4.5's
/// ownership table: each link's sysctls the reconciler's alone; Q-272;
/// Q-132). Technique: partition. Oracle: specification.
/// Every intended link -- a card, a bond, a VLAN device, a bridge, a
/// dummy, a tunnel, a person's card -- has every IPv4 setting once: the
/// wire a tunnel is beside answers ARP for it, a way out with a place of
/// its own passes its routes over while its cable is out, every link
/// promotes a secondary address, and redirects, the kernel's reverse-path
/// filter and private-VLAN ARP are off on each.
#[test]
fn every_intended_link_has_every_ipv4_setting_once_by_its_class() {
    let mut plan = gateway().into_plan();
    for link in &mut plan.links {
        if let LinkKind::Wireguard { beside, .. } = &mut link.kind {
            *beside = Some(name("iot"));
        }
    }
    let plan = plan.ordered().expect("an order");
    let layer = Layer::new(true, []);
    let facts = Facts {
        cards: [(name("wlan0"), wireless_card(false))]
            .into_iter()
            .collect(),
        ..leased()
    };
    let wanted = intended(&plan, &layer, &facts);
    let classes = [
        ("uplink", 0, 1),
        ("iot", 1, 0),
        ("lan", 0, 0),
        ("lan_a", 0, 0),
        ("lab", 0, 0),
        ("loop", 0, 0),
        ("vpn", 0, 0),
        ("wlan0", 0, 0),
    ];
    assert_eq!(
        wanted.settings.len(),
        wanted.links.len() * InetSetting::ALL.len()
    );
    for (link, proxy_arp, linkdown) in classes {
        assert_eq!(
            settings_of(&wanted, link),
            InetSetting::ALL
                .into_iter()
                .map(|setting| (
                    setting,
                    match setting {
                        InetSetting::ProxyArp => proxy_arp,
                        InetSetting::IgnoreRoutesWithLinkdown => linkdown,
                        InetSetting::PromoteSecondaries => 1,
                        _ => 0,
                    }
                ))
                .collect::<Vec<_>>(),
            "{link}"
        );
    }
}

/// Verifies: REQ-NET-666 (research section 4.5: offloads per class;
/// measurement 0372; decision 0086). Technique: partition. Oracle:
/// specification.
/// Every intended link has coalescing of forwarded datagrams off; a wired
/// card the plan declares has the VLAN tag left in the frame besides; a
/// link the reconciler makes, and a card a person joins, have it as the
/// kernel gives it.
#[test]
fn every_intended_link_has_its_offloads_by_its_class() {
    let layer = Layer::new(true, []);
    let facts = Facts {
        cards: [(name("eth9"), wired_card(true))].into_iter().collect(),
        ..leased()
    };
    let wanted = intended(&gateway(), &layer, &facts);
    let of = |link: &str| -> Vec<(Offload, bool)> {
        wanted
            .offloads
            .iter()
            .filter(|offload| offload.link.word() == link)
            .map(|IntendedOffload { offload, on, .. }| (*offload, *on))
            .collect()
    };
    let coalescing = vec![
        (Offload::GroList, false),
        (Offload::UdpGroForwarding, false),
    ];
    let mut wired = coalescing.clone();
    wired.push((Offload::VlanTagParsing, false));
    for card in common::CARDS {
        assert_eq!(of(card), wired, "{card}");
    }
    for made in ["lan", "iot", "lab", "loop", "vpn", "eth9"] {
        assert_eq!(of(made), coalescing, "{made}");
    }
    assert_eq!(
        wanted.offloads.len(),
        wanted.links.len() * 2 + common::CARDS.len()
    );
    assert_eq!(Offload::GroList.to_string(), "rx-gro-list");
    assert_eq!(
        Offload::UdpGroForwarding.to_string(),
        "rx-udp-gro-forwarding"
    );
    assert_eq!(Offload::VlanTagParsing.to_string(), "rx-vlan-hw-parse");
}

/// The gateway's plan in other shapes, as the property draws it: its
/// tunnel beside any of its links -- a bond's card, a VLAN device's
/// parent -- or none; each network a way out with a place of its own, one
/// without, or none, so that several ways out are with or without places;
/// and some of its links undeclared, as a person's cards are. The links
/// intended are the gateway's, with a person's wired and wireless card.
fn shaped() -> impl Strategy<Value = (Plan, Vec<IntendedLink>)> {
    let base = gateway().into_plan();
    let facts = Facts {
        cards: [
            (name("eth9"), wired_card(true)),
            (name("wlan0"), wireless_card(false)),
        ]
        .into_iter()
        .collect(),
        ..Facts::default()
    };
    let links = intended(&gateway(), &Layer::new(true, []), &facts).links;
    (
        proptest::option::of(0..base.links.len()),
        proptest::collection::vec(0..3_u8, base.networks.len()),
        proptest::collection::vec(proptest::bool::ANY, base.links.len()),
    )
        .prop_map(move |(beside, ways, declared)| {
            let mut plan = base.clone();
            let besides = beside.map(|link| plan.links[link].name.clone());
            for link in &mut plan.links {
                if let LinkKind::Wireguard { beside, .. } = &mut link.kind {
                    beside.clone_from(&besides);
                }
            }
            for (number, (network, way)) in plan.networks.iter_mut().zip(ways).enumerate() {
                network.way_out = match way {
                    0 => None,
                    1 => Some(WayOut {
                        place: None,
                        congestion: None,
                    }),
                    _ => Some(WayOut {
                        place: Some(Place {
                            metric: 100,
                            table: 1000 + u32::try_from(number).expect("a few networks"),
                        }),
                        congestion: None,
                    }),
                };
            }
            let mut kept = declared.into_iter();
            plan.links.retain(|_| kept.next().unwrap_or(true));
            (plan, links.clone())
        })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-NET-666 (research section 4.5's ownership table;
    /// Q-272; Q-132; decision 0086; measurement 0372). Technique: property.
    /// Oracle: specification.
    /// In any plan shape, each intended link has every IPv4 setting once,
    /// in the kernel's order: `proxy_arp` on exactly where a tunnel is
    /// beside it, `ignore_routes_with_linkdown` on exactly where a network
    /// on it is a way out with a place, `promote_secondaries` on, the rest
    /// off; and both coalescing offloads off, with the VLAN tag left in
    /// the frame exactly on a wired link the plan declares.
    #[test]
    fn each_link_s_settings_and_offloads_follow_its_class_in_any_plan_shape(
        (plan, links) in shaped(),
    ) {
        let settings = settings(&plan, &links);
        let offloads = offloads(&plan, &links);
        let besides: Vec<&InterfaceName> = plan
            .links
            .iter()
            .filter_map(|link| match &link.kind {
                LinkKind::Wireguard { beside, .. } => beside.as_ref(),
                _ => None,
            })
            .collect();
        let mut wired = 0;
        for link in &links {
            let proxy_arp = u32::from(besides.contains(&&link.name));
            let linkdown = u32::from(plan.networks.iter().any(|network| {
                network.link == link.name
                    && network.way_out.is_some_and(|way_out| way_out.place.is_some())
            }));
            let wanted: Vec<(InetSetting, u32)> = InetSetting::ALL
                .into_iter()
                .map(|setting| {
                    let value = match setting {
                        InetSetting::ProxyArp => proxy_arp,
                        InetSetting::IgnoreRoutesWithLinkdown => linkdown,
                        InetSetting::PromoteSecondaries => 1,
                        _ => 0,
                    };
                    (setting, value)
                })
                .collect();
            let its: Vec<(InetSetting, u32)> = settings
                .iter()
                .filter(|setting| setting.link == link.name)
                .map(|setting| (setting.setting, setting.value))
                .collect();
            prop_assert_eq!(its, wanted, "{}", link.name);
            let port = matches!(link.kind, LinkKind::Ethernet { .. })
                && plan.links.iter().any(|declared| declared.name == link.name);
            wired += usize::from(port);
            let mut off = vec![(Offload::GroList, false), (Offload::UdpGroForwarding, false)];
            if port {
                off.push((Offload::VlanTagParsing, false));
            }
            let its: Vec<(Offload, bool)> = offloads
                .iter()
                .filter(|offload| offload.link == link.name)
                .map(|offload| (offload.offload, offload.on))
                .collect();
            prop_assert_eq!(its, off, "{}", link.name);
        }
        prop_assert_eq!(settings.len(), links.len() * InetSetting::ALL.len());
        prop_assert_eq!(offloads.len(), links.len() * 2 + wired);
    }
}
