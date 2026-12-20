// SPDX-License-Identifier: Apache-2.0

//! The intended state of a plan and of what the machine learnt: every link
//! after the links it is on or in, a learnt network's address and default
//! route only while it holds a lease, each route's metric as the kernel
//! holds it, and which links carry a network the machine serves.

mod common;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use atomos_network_manager::intended::{Facts, IntendedRoute, Lease, intended};
use atomos_network_manager::kernel::MAIN;
use atomos_network_plan::{Family, Link, LinkKind, Plan, Prefix};

use common::{gateway, leased, name, prefix};

#[test]
fn every_link_comes_after_the_links_it_is_on_or_in() {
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
fn links_in_a_cycle_are_all_intended_all_the_same() {
    // A plan the reader refuses: built by hand, its links still come out,
    // each once.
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
    let wanted = intended(&plan, &Facts::default());
    assert_eq!(
        wanted
            .links
            .iter()
            .map(|link| link.name.word())
            .collect::<Vec<_>>(),
        ["one", "two"]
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
    }));
    // No lease: neither.
    let without = intended(&gateway(), &Facts::default());
    assert_eq!(without.addresses.len() + 1, wanted.addresses.len());
    assert_eq!(without.routes.len() + 1, wanted.routes.len());
}

#[test]
fn a_lease_without_a_router_or_place_or_on_a_fixed_network_is_read_as_it_is() {
    let mut plan = gateway();
    let mut facts = leased();
    // A way out with no place: the main table, of no metric -- an IPv6
    // router's of 1024, as the kernel holds it.
    plan.networks
        .iter_mut()
        .filter(|network| network.name == name("uplink"))
        .for_each(|network| network.way_out = Some(atomos_network_plan::WayOut { place: None }));
    facts.leases.insert(
        name("uplink"),
        Lease {
            local: prefix("2001:db8:1::10/64"),
            router: Some(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 1))),
        },
    );
    let wanted = intended(&plan, &facts);
    assert!(wanted.routes.contains(&IntendedRoute {
        destination: Prefix::every(Family::Ipv6),
        gateway: Some(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 1))),
        link: name("uplink"),
        table: MAIN,
        metric: 1024,
    }));
    // A lease with no router: its address alone.
    facts.leases.insert(
        name("uplink"),
        Lease {
            local: prefix("203.0.113.10/24"),
            router: None,
        },
    );
    // And a lease on a network the plan fixes: none of it.
    facts.leases.insert(
        name("lan"),
        Lease {
            local: prefix("192.168.99.1/24"),
            router: None,
        },
    );
    let wanted = intended(&plan, &facts);
    assert!(
        !wanted
            .routes
            .iter()
            .any(|route| route.destination.length() == 0)
    );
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
