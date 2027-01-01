// SPDX-License-Identifier: Apache-2.0

//! Where a tunnel's routes are (attack-r7-1, `TunnelVision`, CVE-2024-3661):
//! every prefix a tunnel carries a route of a table of the tunnel's own,
//! asked by a rule of its own before `main` -- written once, from the
//! prefixes the configuration lists, into the keyfile NetworkManager reads
//! and into the plan the atomos Network Manager reads, which say the same.
//!
//! The kernel's side of it -- that a rule asked earlier answers before any
//! route of a table asked later, however specific -- is shown in network
//! namespaces of the tests' own (`crates/atomos-network-manager/tests/tunnelled.rs`).

mod common;

use std::fmt::Write as _;

use atomos_desktop_entry::keyfile::{self, KeyFile};
use atomos_ip_address::{Family, Prefix};
use atomos_network_plan::{
    LEARNT_AT_MOST, LEARNT_TABLES, Plan, RULE_ASIDE, RULE_LEARNT, RULE_TUNNELS, Route, Rule,
    TUNNEL_TABLES, TUNNELS_AT_MOST,
};
use atomos_settings::{Address, Declared, File, Peer, Settings, Tunnel, Unbound, plan, profiles};
use proptest::prelude::{Strategy, prop_assert, prop_assert_eq, proptest};

use common::machines::{
    LAPTOP, PHONE, declared, joined, linked, nth, planned, prefix, settings, tunnelled,
};

/// Where the keyfiles go.
const KEYFILES: &str = "etc/NetworkManager/system-connections";

/// The kernel's rule that asks `main`.
const RULE_MAIN: u32 = 32_766;

/// The tables a tunnel's may never be: `main`, `local` and `default`; the
/// ways out's places' (`ROUTE_TABLES`, 1,000, and a byte); the learnt
/// networks' (`LEARNT_TABLES`, 2,000, and `LEARNT_AT_MOST`).
fn foreign(table: u32) -> bool {
    matches!(table, 0 | 253..=255 | 1_000..=1_255)
        || (LEARNT_TABLES..LEARNT_TABLES + LEARNT_AT_MOST).contains(&table)
}

/// The keyfile of the tunnel `interface` among `files`.
fn keyfile_of<'a>(files: &'a [File], interface: &str) -> &'a File {
    let path = format!("{KEYFILES}/{interface}.nmconnection");
    files
        .iter()
        .find(|file| file.path == path)
        .unwrap_or_else(|| panic!("no {path} among {files:?}"))
}

/// What a tunnel's keyfile says of its routing, as the key file reader
/// atomos has reads it back: its routes in their order, its table, its
/// rule, and whether its peers' routes are made.
#[derive(Debug, PartialEq, Eq)]
struct Said {
    routes: Vec<String>,
    table: Option<String>,
    rules: Vec<String>,
    peer_routes: Option<String>,
}

fn said(keyfile: &str) -> Said {
    let file: KeyFile =
        keyfile::read(keyfile).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let string = |group: &str, key: &str| {
        file.string(group, key)
            .unwrap_or_else(|error| panic!("{group}.{key}: {}", atomos_error::said(&error)))
    };
    let numbered = |prefix: &str| {
        (1..)
            .map_while(|number| string("ipv4", &format!("{prefix}{number}")))
            .collect::<Vec<_>>()
    };
    Said {
        routes: numbered("route"),
        table: string("ipv4", "route-table"),
        rules: numbered("routing-rule"),
        peer_routes: string("wireguard", "peer-routes"),
    }
}

/// What the plan says of the tunnel `interface`'s routing, in the
/// keyfile's words: its routes on its link, the one table they are in, and
/// the rules that ask it.
fn planned_as_said(made: &Plan, interface: &str) -> Said {
    let routes: Vec<&Route> = made
        .routes
        .iter()
        .filter(|route| route.link.word() == interface)
        .collect();
    let table = routes.first().map(|route| route.table);
    assert!(
        routes.iter().all(|route| Some(route.table) == table
            && route.gateway.is_none()
            && route.metric == 0),
        "{routes:?}"
    );
    Said {
        routes: routes
            .iter()
            .map(|route| route.destination.to_string())
            .collect(),
        table: table.map(|table| table.to_string()),
        rules: made
            .rules
            .iter()
            .filter(|rule| Some(rule.table) == table)
            .map(|rule| {
                format!(
                    "priority {} from 0.0.0.0/0 table {}",
                    rule.priority, rule.table
                )
            })
            .collect(),
        peer_routes: Some("false".to_owned()),
    }
}

/// Verifies: REQ-NET-845 (attack-r7-1 items 2-4) -- each kind of tunnel (a network of its
/// own, one beside a wire, a link between sites) has every prefix it
/// carries a route of a table of its own, its rule asked before `main`, and
/// no route of its peers'. Technique: partition over the three kinds.
/// Oracle: specification (the ruling, and the configuration's prefixes).
#[test]
fn every_kind_of_tunnel_routes_what_it_carries_by_a_table_of_its_own_before_main() {
    for (case, declared, interface, address, carried) in [
        (
            "a network of its own",
            tunnelled(),
            "vpn",
            "10.99.0.1/24",
            vec!["10.99.0.0/24"],
        ),
        (
            "beside a wire",
            joined(),
            "private-wg",
            "192.168.10.1/32",
            vec!["192.168.10.201/32"],
        ),
        (
            "a link between sites",
            linked(),
            "ber-ham",
            "192.168.10.1/32",
            vec!["192.168.20.0/24", "192.168.30.0/24"],
        ),
    ] {
        let files = profiles(&declared, &settings("gw01")).expect("bound");
        let tunnel = &keyfile_of(&files, interface).contents;
        let routes =
            carried
                .iter()
                .enumerate()
                .fold(String::new(), |mut routes, (number, route)| {
                    writeln!(routes, "route{}={route}", number + 1).expect("a string takes it");
                    routes
                });
        let ipv4 = format!(
            "\n[ipv4]\nmethod=manual\naddress1={address}\n{routes}route-table=3000\n\
             routing-rule1=priority 31000 from 0.0.0.0/0 table 3000\n\n[ipv6]\nmethod=disabled\n"
        );
        assert!(tunnel.contains(&ipv4), "{case}: {ipv4:?} in:\n{tunnel}");
        assert!(
            tunnel.contains("\n[wireguard]\nlisten-port=")
                && tunnel.contains("\npeer-routes=false\n"),
            "{case}: no peer's routes:\n{tunnel}"
        );
        let made = planned(&declared, &settings("gw01"));
        let theirs: Vec<(String, u32, u32)> = made
            .routes
            .iter()
            .filter(|route| route.link.word() == interface)
            .map(|route| (route.destination.to_string(), route.table, route.metric))
            .collect();
        let wanted: Vec<(String, u32, u32)> = carried
            .iter()
            .map(|route| ((*route).to_owned(), 3000, 0))
            .collect();
        assert_eq!(theirs, wanted, "{case}");
        assert!(
            made.rules.contains(&Rule {
                family: Family::Ipv4,
                priority: 31_000,
                table: 3000,
                mark: None,
                suppress_prefix_length: None,
            }),
            "{case}: {:?}",
            made.rules
        );
    }
}

/// A machine of three tunnels, each kind once: a link between sites, a
/// network of its own, and the private network joined beside its wire.
fn three() -> Vec<Declared> {
    let mut networks = joined();
    networks.extend(
        tunnelled()
            .into_iter()
            .chain(linked())
            .filter(|network| matches!(network.address, Address::Tunnel(_))),
    );
    networks
}

/// Verifies: REQ-NET-845 (attack-r7-1 item 2) -- several tunnels each have a table and a
/// rule of their own, numbered in the order of their interfaces' names
/// whatever order the image declares them in (§13). Technique: boundary
/// (one and three tunnels) and metamorphic (the declaration reversed).
/// Oracle: specification.
#[test]
fn several_tunnels_each_have_a_table_and_a_rule_in_the_order_of_their_names() {
    let mut declared = three();
    let made = planned(&declared, &settings("gw01"));
    let files = profiles(&declared, &settings("gw01")).expect("bound");
    for (place, interface) in ["ber-ham", "private-wg", "vpn"].iter().enumerate() {
        let place = u32::try_from(place).expect("small");
        let said = said(&keyfile_of(&files, interface).contents);
        assert_eq!(
            (said.table.clone(), said.rules.clone()),
            (
                Some((TUNNEL_TABLES + place).to_string()),
                vec![format!(
                    "priority {} from 0.0.0.0/0 table {}",
                    RULE_TUNNELS + place,
                    TUNNEL_TABLES + place
                )]
            ),
            "{interface}"
        );
        assert_eq!(said, planned_as_said(&made, interface), "{interface}");
    }
    declared.reverse();
    assert_eq!(planned(&declared, &settings("gw01")), made);
    let reversed = profiles(&declared, &settings("gw01")).expect("bound");
    for interface in ["ber-ham", "private-wg", "vpn"] {
        assert_eq!(
            keyfile_of(&reversed, interface),
            keyfile_of(&files, interface)
        );
    }
}

/// A tunnel network of its own, `name`, carrying `carries`.
fn own(name: &str, carries: Vec<Prefix>) -> Declared {
    Declared {
        name: name.to_owned(),
        address: Address::Tunnel(Tunnel {
            interface: name.to_owned(),
            address: "10.99.0.1/32".to_owned(),
            port: 51_820,
            entry: format!("wireguard_{name}"),
            peers: vec![Peer::device(PHONE, "10.99.0.2")],
            to: None,
            carries,
        }),
        vlan: None,
        way_out: false,
        place: None,
        gateway: None,
        wlan: None,
        joined: None,
        range: None,
    }
}

/// Verifies: REQ-NET-845 (attack-r7-1 item 2) -- the thousandth tunnel's rule is the
/// last asked before `main`, and one more is refused by both writers,
/// naming it. Technique: boundary value (999, 1,000, the largest index).
/// Oracle: specification (`RULE_TUNNELS` + 999 < 32,766).
#[test]
fn a_tunnel_past_the_thousandth_is_refused_naming_it() {
    let tunnel = Tunnel {
        interface: "t".to_owned(),
        address: "10.99.0.1/32".to_owned(),
        port: 51_820,
        entry: "wireguard_t".to_owned(),
        peers: Vec::new(),
        to: None,
        carries: Vec::new(),
    };
    let at_most = usize::try_from(TUNNELS_AT_MOST).expect("a count");
    let last = tunnel.routing(at_most - 1).expect("the last");
    assert_eq!((last.table, last.priority), (3_999, 31_999));
    assert!(last.priority < RULE_MAIN);
    for past in [at_most, usize::MAX] {
        assert_eq!(tunnel.routing(past), Err(Unbound::Untabled("t".to_owned())));
    }
    let many: Vec<Declared> = (0..=at_most)
        .map(|index| own(&format!("t{index:04}"), Vec::new()))
        .collect();
    let refused = Unbound::Untabled("t1000".to_owned());
    // No socket bound: tunnels are on none.
    let unwired = Settings::read("hostname: gw01\n").expect("settings");
    assert_eq!(profiles(&many, &unwired), Err(refused.clone()));
    assert_eq!(plan(&many, &[], &unwired, None), Err(refused.clone()));
    assert!(
        refused
            .to_string()
            .contains("the tunnel t1000 is past the machine's thousandth"),
        "{}",
        atomos_error::said(&refused)
    );
}

/// A machine of the gateway's networks, the way out given a place or none,
/// and `count` tunnel networks of their own, each carrying a prefix or two,
/// under names in any order.
fn gateways() -> impl Strategy<Value = Vec<Declared>> {
    (
        proptest::option::of(1u32..=3),
        proptest::collection::btree_set("[a-z]{1,6}", 1..12),
        proptest::bool::ANY,
    )
        .prop_map(|(place, names, beside)| {
            let mut networks = declared();
            networks[2].place = place.map(nth);
            if beside {
                networks = joined();
                networks[2].place = place.map(nth);
            }
            for (index, name) in names.iter().enumerate() {
                let index = u8::try_from(index).expect("few");
                let mut carries = vec![prefix(&format!("10.{index}.0.0/24"))];
                if index % 2 == 0 {
                    carries.push(prefix(&format!("172.16.{index}.0/24")));
                }
                networks.push(own(&format!("t{name}"), carries));
            }
            networks
        })
        .prop_shuffle()
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-NET-845 (attack-r7-1 item 2) -- for any set of tunnels and ways
    /// out, every tunnel's rule is asked after the claims' breakers' rule
    /// and before `main` and every table a lease's route can be in, and no
    /// two tables or rules collide, nor a tunnel's table with any other's.
    /// Technique: property. Oracle: the constants' ranges.
    #[test]
    fn every_tunnel_s_rule_is_asked_before_every_table_a_lease_can_be_in(
        declared in gateways(),
    ) {
        let made = planned(&declared, &settings("gw01"));
        let tunnels: Vec<&Rule> = made
            .rules
            .iter()
            .filter(|rule| rule.table >= TUNNEL_TABLES)
            .collect();
        let count = declared
            .iter()
            .map(|network| {
                usize::from(matches!(network.address, Address::Tunnel(_)))
                    + usize::from(network.joined.is_some())
            })
            .sum::<usize>();
        prop_assert_eq!(tunnels.len(), count);
        for rule in &tunnels {
            prop_assert!(rule.priority > 1 && rule.priority < RULE_MAIN, "{:?}", rule);
            // Before the first rule that asks a table a DHCP lease's route
            // can be in, other than `main`: a learnt network's that is no
            // way out, on NetworkManager's path (`RULE_ASIDE`); in the atomos
            // Network Manager after `main` (`RULE_LEARNT`); a way out's
            // place's later still (33,000 on).
            prop_assert!(rule.priority < RULE_ASIDE && RULE_ASIDE < RULE_LEARNT);
            prop_assert!(!foreign(rule.table), "{:?}", rule);
            prop_assert!(
                made.rules
                    .iter()
                    .filter(|other| other.table < TUNNEL_TABLES)
                    .all(|other| other.priority > rule.priority),
                "{:?} after another's: {:?}",
                rule,
                made.rules
            );
            prop_assert_eq!((rule.mark, rule.suppress_prefix_length), (None, None));
        }
        let mut tables: Vec<u32> = tunnels.iter().map(|rule| rule.table).collect();
        let mut priorities: Vec<u32> = made.rules.iter().map(|rule| rule.priority).collect();
        tables.sort_unstable();
        tables.dedup();
        priorities.sort_unstable();
        priorities.dedup();
        prop_assert_eq!(tables.len(), count);
        prop_assert_eq!(priorities.len(), made.rules.len());
        // Every route of a tunnel's table is on that tunnel's link, and no
        // other link's route is in it.
        for route in &made.routes {
            let ruled = tunnels.iter().any(|rule| rule.table == route.table);
            let on_a_tunnel = route.link.word().starts_with('t')
                || route.link.word() == "private-wg";
            prop_assert_eq!(ruled, on_a_tunnel, "{:?}", route);
        }
    }

    /// Verifies: REQ-NET-845, REQ-NET-846 (attack-r7-1 items 3 and 4), by
    /// differential -- the keyfile NetworkManager reads, read back by the
    /// key file reader atomos has, and the plan the atomos Network Manager
    /// reads say the same routes,
    /// table and rule of every tunnel, from the one list. Technique:
    /// differential, over the property's machines. Oracle: the plan.
    #[test]
    fn the_keyfile_and_the_plan_say_the_same_routing_of_every_tunnel(
        declared in gateways(),
    ) {
        let made = planned(&declared, &settings("gw01"));
        let files = profiles(&declared, &settings("gw01")).expect("bound");
        for network in &declared {
            let own = match &network.address {
                Address::Tunnel(tunnel) => Some(tunnel),
                _ => None,
            };
            for tunnel in own.into_iter().chain(network.joined.as_ref()) {
                let theirs = said(&keyfile_of(&files, &tunnel.interface).contents);
                prop_assert_eq!(
                    &theirs.routes,
                    &tunnel.carries.iter().map(ToString::to_string).collect::<Vec<_>>()
                );
                prop_assert_eq!(theirs, planned_as_said(&made, &tunnel.interface));
            }
        }
    }
}

/// Verifies: REQ-NET-846 (attack-r7-1's addendum) -- a tunnel's routes are the
/// configuration's, never its peers': a peer allowed to send from a prefix
/// the configuration does not route gets no route of it, and what the
/// configuration lists is routed with no peer at all. Technique:
/// metamorphic (the peers changed, the routing the same). Oracle: the
/// configuration's list.
#[test]
fn a_tunnel_s_routes_are_the_configuration_s_whoever_its_peers_are() {
    let base = linked();
    let mut wider = linked();
    let mut none = linked();
    for (networks, peers) in [
        (
            &mut wider,
            vec![Peer {
                public: LAPTOP.to_owned(),
                allowed: vec![
                    "192.168.20.0/24".to_owned(),
                    "192.168.30.0/24".to_owned(),
                    "203.0.113.0/24".to_owned(),
                ],
                endpoint: Some("198.51.100.20:51820".to_owned()),
                keepalive: true,
                preshared: None,
            }],
        ),
        (&mut none, Vec::new()),
    ] {
        for network in networks.iter_mut() {
            if let Address::Tunnel(tunnel) = &mut network.address {
                tunnel.peers.clone_from(&peers);
            }
        }
    }
    let routes = |declared: &[Declared]| {
        let made = planned(declared, &settings("gw01"));
        let files = profiles(declared, &settings("gw01")).expect("bound");
        (
            said(&keyfile_of(&files, "ber-ham").contents).routes,
            planned_as_said(&made, "ber-ham").routes,
        )
    };
    let carried = (
        vec!["192.168.20.0/24".to_owned(), "192.168.30.0/24".to_owned()],
        vec!["192.168.20.0/24".to_owned(), "192.168.30.0/24".to_owned()],
    );
    assert_eq!(routes(&base), carried);
    assert_eq!(
        routes(&wider),
        carried,
        "the peer's extra prefix has no route"
    );
    assert_eq!(routes(&none), carried, "routed with no peer written");
}
