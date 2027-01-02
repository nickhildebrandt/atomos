// SPDX-License-Identifier: Apache-2.0

//! The reconciler against a kernel of the tests' own: a gateway's plan
//! made from nothing in one pass, the next pass writing nothing; each link
//! up only once it is protected; nothing of another's touched, nothing
//! pruned before the first full pass, no declared link made again; a
//! refusal blocking its link; a changed route replaced in one write; an
//! address another node holds a conflict; a delete answered "not there"
//! looked for again; every link's IPv4 settings written before it is up; a
//! virtual wire's end a card only in a container; and, over arbitrary
//! states the kernel starts in, every pass converging and the next writing
//! nothing.

mod common;

use std::net::{IpAddr, Ipv4Addr};

use atomos_ip_address::{Family, Prefix};
use atomos_netlink::route::{
    InetSetting, KernelAddress, KernelKind, KernelRoute, KernelRule, Observed, ObservedRule,
    UNICAST, WiderRule,
};
use atomos_network_manager::departure::Held;
use atomos_network_manager::intended::{Facts, IntendedRoute, intended};
use atomos_network_manager::kernel::{Action, MAIN, PROTOCOL};
use atomos_network_manager::profile::layer::Layer;
use atomos_network_manager::reconciler::{Asked, Conflict, Missing, Reconciler, compare};
use atomos_network_plan::{Link, LinkKind};
use proptest::prelude::{any, prop_assert, prop_assert_eq, proptest};

use common::{CARDS, Fake, KERNEL, asked_at, converged, gateway, leased, name, prefix, wanted};

/// The protocol number of a route an administrator added (`RTPROT_STATIC`).
const STATIC: u8 = 4;

/// The type of a route that drops what it matches (`RTN_BLACKHOLE`).
const BLACKHOLE: u8 = 6;

#[test]
fn a_gateway_converges_in_one_pass_and_the_next_writes_nothing() {
    let (mut fake, mut reconciler) = converged();
    assert!(reconciler.adopted());
    let wanted = wanted();
    let comparison = compare(
        &wanted,
        &fake.held,
        &fake.devices,
        true,
        (&Held::new(), &Asked::new()),
    );
    assert!(comparison.settled(), "{comparison:?}");
    let again = reconciler.pass(&mut fake, &wanted).expect("a pass");
    assert!(again.converged);
    assert_eq!(again.applied, Vec::new());
    let held = &fake.held;
    let lan = held.link("lan").expect("the bond");
    assert_eq!(
        lan.kind,
        KernelKind::Bond {
            mode: Some(atomos_network_plan::BondMode::Lacp)
        }
    );
    for member in ["lan_a", "lan_b"] {
        let member = held.link(member).expect("a member");
        assert_eq!(member.master, Some(lan.index));
        assert!(member.up);
    }
    let iot = held.link("iot").expect("the VLAN device");
    assert_eq!(iot.parent, Some(lan.index));
    assert!(
        held.link("vpn").is_some_and(|vpn| !vpn.up),
        "the tunnel waits for its writer"
    );
    let uplink = held.link("uplink").expect("the uplink");
    assert!(held.addresses.contains(&KernelAddress {
        link: uplink.index,
        local: prefix("203.0.113.10/24"),
        protocol: PROTOCOL,
        failed: false,
    }));
    assert!(held.routes.contains(&KernelRoute {
        table: 1001,
        destination: Prefix::every(Family::Ipv4),
        gateway: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))),
        link: Some(uplink.index),
        metric: 100,
        protocol: PROTOCOL,
        kind: UNICAST,
        congestion: None,
    }));
    assert!(
        held.routes
            .iter()
            .any(|route| route.destination == prefix("2001:db8:9::/48") && route.metric == 1024),
        "an IPv6 route of no metric has the kernel's 1024"
    );
    assert!(
        !held
            .routes
            .iter()
            .any(|route| route.destination == prefix("10.10.0.0/16")),
        "the tunnel's route waits for the tunnel"
    );
    assert_eq!(held.rules.len(), 1);
}

#[test]
fn every_link_is_brought_up_only_once_it_is_protected() {
    let mut fake = Fake::with_cards(&CARDS);
    // A card the firmware brought up: it goes down before the bond takes
    // it.
    fake.held.links[1].up = true;
    let pass = Reconciler::new()
        .pass(&mut fake, &wanted())
        .expect("a pass");
    assert!(pass.converged, "{pass:?}");
    assert!(
        asked_at(&fake, "setting lan_a down") < asked_at(&fake, "making lan_a a member of lan")
    );
    for (link, before) in [
        ("lab_port", "making lab_port a member of lab"),
        ("lan", "adding the address 192.168.10.1/24 to lan"),
        ("iot", "adding the address 192.168.20.1/24 to iot"),
        ("lab", "adding the address 2001:db8:5::1/64 to lab"),
        ("uplink", "adding the address 203.0.113.10/24 to uplink"),
    ] {
        assert!(
            asked_at(&fake, before) < asked_at(&fake, &format!("setting {link} up")),
            "{link} up before {before}"
        );
    }
    assert!(
        asked_at(&fake, "setting lan up")
            < asked_at(
                &fake,
                "adding the route to 198.51.100.0/24 in table 254 by lan"
            )
    );
    assert!(
        asked_at(&fake, "setting uplink up")
            < asked_at(
                &fake,
                "adding the route to 0.0.0.0/0 in table 1001 by uplink"
            )
    );
    // A bond opens the cards it takes: never up before they are in it.
    assert!(
        !fake
            .asked
            .iter()
            .any(|action| action.to_string() == "setting lan_b up")
    );
    // No write was refused on the way: each came when it could be taken.
    assert_eq!(pass.failed.len(), 0);
}

#[test]
fn what_atomos_did_not_make_is_never_touched() {
    let mut fake = Fake::with_cards(&CARDS);
    let docker = fake.add("docker0", KernelKind::Other("bridge0".to_owned()), None);
    let foreign_address = KernelAddress {
        link: docker,
        local: prefix("172.17.0.1/16"),
        protocol: 0,
        failed: false,
    };
    let foreign_route = KernelRoute {
        table: MAIN,
        destination: prefix("172.18.0.0/16"),
        gateway: None,
        link: Some(docker),
        metric: 0,
        protocol: STATIC,
        kind: UNICAST,
        congestion: None,
    };
    let foreign_rule = ObservedRule::Marked(KernelRule {
        family: Family::Ipv6,
        priority: 500,
        table: 500,
        mark: Some(7),
        suppress_prefix_length: None,
        protocol: 0,
    });
    fake.held.addresses.push(foreign_address);
    fake.held.routes.push(foreign_route);
    fake.held.rules.push(foreign_rule);
    let mut reconciler = Reconciler::new();
    for _ in 0..3 {
        let pass = reconciler.pass(&mut fake, &wanted()).expect("a pass");
        assert!(pass.converged);
    }
    assert!(fake.held.link("docker0").is_some());
    assert!(fake.held.addresses.contains(&foreign_address));
    assert!(fake.held.routes.contains(&foreign_route));
    assert!(fake.held.rules.contains(&foreign_rule));
    assert!(
        !fake
            .asked
            .iter()
            .any(|action| action.to_string().contains("docker0")),
        "{:?}",
        fake.asked
    );
}

#[test]
fn a_declared_link_keeps_its_index_across_passes_and_restarts() {
    let (mut fake, mut reconciler) = converged();
    let before = fake.indices();
    let mut plan = gateway().into_plan();
    plan.addresses
        .retain(|address| address.link.word() != "iot");
    let plan = plan.ordered().expect("an order");
    let pass = reconciler
        .pass(&mut fake, &intended(&plan, &Layer::default(), &leased()))
        .expect("a pass");
    assert!(pass.converged);
    assert_eq!(
        pass.applied
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        ["taking the address 192.168.20.1/24 away from iot"]
    );
    // A reconciler started again adopts what the kernel has.
    let mut restarted = Reconciler::new();
    let pass = restarted.pass(&mut fake, &wanted()).expect("a pass");
    assert!(pass.converged);
    assert!(
        !pass
            .applied
            .iter()
            .any(|action| matches!(action, Action::Create { .. })),
        "{:?}",
        pass.applied
    );
    assert_eq!(fake.indices(), before);
}

#[test]
fn nothing_is_pruned_before_the_first_full_pass() {
    let mut fake = Fake::with_cards(&CARDS);
    fake.refusing
        .insert("adding the rule of priority 1001".to_owned());
    let stale_route = KernelRoute {
        table: 1002,
        destination: Prefix::every(Family::Ipv6),
        gateway: None,
        link: Some(1),
        metric: 1024,
        protocol: PROTOCOL,
        kind: UNICAST,
        congestion: None,
    };
    let stale_rule = ObservedRule::Marked(KernelRule {
        family: Family::Ipv4,
        priority: 2002,
        table: 1002,
        mark: None,
        suppress_prefix_length: None,
        protocol: PROTOCOL,
    });
    let stale_address = KernelAddress {
        link: 1,
        local: prefix("10.0.0.9/32"),
        protocol: PROTOCOL,
        failed: false,
    };
    fake.held.routes.push(stale_route);
    fake.held.rules.push(stale_rule);
    fake.held.addresses.push(stale_address);
    let mut reconciler = Reconciler::new();
    let pass = reconciler.pass(&mut fake, &wanted()).expect("a pass");
    assert!(!pass.converged);
    assert!(!reconciler.adopted());
    assert_eq!(pass.failed.len(), 1);
    assert!(fake.held.routes.contains(&stale_route));
    assert!(fake.held.rules.contains(&stale_rule));
    assert!(fake.held.addresses.contains(&stale_address));
    // The rule taken at last: the plan is whole, and what is stale goes.
    fake.refusing.clear();
    let pass = reconciler.pass(&mut fake, &wanted()).expect("a pass");
    assert!(pass.converged, "{pass:?}");
    assert!(reconciler.adopted());
    assert!(!fake.held.routes.contains(&stale_route));
    assert!(!fake.held.rules.contains(&stale_rule));
    assert!(!fake.held.addresses.contains(&stale_address));
}

#[test]
fn a_refused_write_blocks_its_link_for_the_pass() {
    let mut fake = Fake::with_cards(&CARDS);
    fake.refusing
        .insert("adding the address 192.168.10.1/24 to lan".to_owned());
    let mut reconciler = Reconciler::new();
    let pass = reconciler.pass(&mut fake, &wanted()).expect("a pass");
    assert!(!pass.converged);
    assert!(!reconciler.adopted());
    assert_eq!(pass.failed.len(), 1);
    let (action, error) = &pass.failed[0];
    assert_eq!(
        action.to_string(),
        "adding the address 192.168.10.1/24 to lan"
    );
    assert_eq!(
        atomos_error::said(error),
        "the kernel refused adding an address to lan: Input/output error (os error 5)"
    );
    assert!(
        fake.held.link("lan").is_some_and(|lan| !lan.up),
        "never up unprotected"
    );
    assert_eq!(
        fake.asked
            .iter()
            .filter(|action| action.to_string() == "adding the address 192.168.10.1/24 to lan")
            .count(),
        1,
        "a refused write is asked once a pass"
    );
    fake.refusing.clear();
    let pass = reconciler.pass(&mut fake, &wanted()).expect("a pass");
    assert!(pass.converged);
}

#[test]
fn a_refused_rule_is_asked_once_a_pass() {
    let mut fake = Fake::with_cards(&CARDS);
    fake.refusing
        .insert("adding the rule of priority 1001".to_owned());
    let pass = Reconciler::new()
        .pass(&mut fake, &wanted())
        .expect("a pass");
    assert!(!pass.converged);
    assert_eq!(pass.failed.len(), 1);
    assert!(fake.held.link("lan").is_some_and(|lan| lan.up));
}

#[test]
fn a_wireless_link_is_a_radio_and_a_wired_one_no_radio() {
    // Partition of the plan's cards by the kernel's kind: a wireless link
    // on a radio and on a wired card, a wired link on a radio. The oracle
    // is the plan's word against the kernel's (decision 0245: a card's
    // kind is the kernel's).
    let mut plan = gateway().into_plan();
    for (card, last) in [("wlan0", 9), ("wlan1", 10)] {
        plan.links.push(Link {
            name: name(card),
            kind: LinkKind::Wireless {
                card: atomos_network_plan::Card::PermanentAddress {
                    address: [0x52, 0x54, 0, 0, 0, last].into(),
                    found: atomos_network_plan::Found::Pci,
                },
            },
            master: None,
        });
    }
    let plan = plan.ordered().expect("an order");
    let mut fake = Fake::with_cards(&CARDS);
    fake.add("wlan0", KernelKind::Wireless, None);
    fake.add("wlan1", KernelKind::Device, None);
    fake.held
        .links
        .iter_mut()
        .filter(|link| link.name == "lan_b")
        .for_each(|link| link.kind = KernelKind::Wireless);
    let pass = Reconciler::new()
        .pass(&mut fake, &intended(&plan, &Layer::default(), &leased()))
        .expect("a pass");
    let mut conflicts: Vec<_> = pass
        .conflicts
        .iter()
        .filter_map(|conflict| match conflict {
            Conflict::Kind { name, found } => Some((name.as_str(), found.clone())),
            _ => None,
        })
        .collect();
    conflicts.sort_by_key(|(name, _)| *name);
    assert_eq!(
        conflicts,
        [
            ("lan_b", KernelKind::Wireless),
            ("wlan1", KernelKind::Device)
        ]
    );
}

#[test]
fn a_link_of_another_kind_under_a_declared_name_is_left_as_it_is() {
    let mut fake = Fake::with_cards(&CARDS);
    let iot = fake.add("iot", KernelKind::Dummy, None);
    let lab = fake.add("lab", KernelKind::Bond { mode: None }, None);
    let mut reconciler = Reconciler::new();
    let pass = reconciler.pass(&mut fake, &wanted()).expect("a pass");
    assert!(!pass.converged);
    assert_eq!(
        pass.conflicts,
        [
            // In the order of the links: the bridge, on nothing, before the
            // VLAN device on the bond.
            Conflict::Kind {
                name: "lab".to_owned(),
                found: KernelKind::Bond { mode: None },
            },
            Conflict::Kind {
                name: "iot".to_owned(),
                found: KernelKind::Dummy,
            },
        ]
    );
    assert_eq!(fake.indices()["iot"], iot);
    assert_eq!(fake.indices()["lab"], lab);
    assert!(
        !fake
            .held
            .addresses
            .iter()
            .any(|address| address.link == iot)
    );
    let port = fake.held.link("lab_port").expect("the port");
    assert!(
        port.master.is_none() && !port.up,
        "a port waits for its bridge, down"
    );
    assert_eq!(
        pass.waiting
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        [
            "lab_port for its master lab",
            "the address 192.168.20.1/24 for its link iot",
            "the address 2001:db8:5::1/64 for its link lab",
            "the route to 2001:db8:9::/48 for its link lab",
        ]
    );
}

#[test]
fn a_card_known_by_its_slot_and_not_there_is_missing_under_no_other_name() {
    // Requirement: decision 0338 item 4 -- a card the plan knows by its
    // slot is looked for by its name alone: no permanent address names it
    // under another, so it is missing, never renamed. Technique: partition
    // by the card's identity (the address's is the test below). Oracle:
    // the decision's words.
    let mut plan = gateway().into_plan();
    for link in &mut plan.links {
        if link.name == name("uplink") {
            link.kind = LinkKind::Ethernet {
                card: atomos_network_plan::Card::of("pci-0000:00:05.0", |_| {
                    Some(atomos_network_plan::Found::Pci)
                })
                .expect("a slot"),
            };
        }
    }
    let plan = plan.ordered().expect("an order");
    let mut fake = Fake::with_cards(&["lan_a", "lan_b", "lab_port"]);
    let pass = Reconciler::new()
        .pass(&mut fake, &intended(&plan, &Layer::default(), &leased()))
        .expect("a pass");
    assert_eq!(
        pass.missing,
        [Missing {
            name: name("uplink"),
            served: false,
            card: atomos_network_plan::Card::of("pci-0000:00:05.0", |_| {
                Some(atomos_network_plan::Found::Pci)
            })
            .expect("its identity"),
            renamed: Vec::new(),
        }]
    );
}

#[test]
fn a_link_on_a_link_that_is_not_there_waits_for_it() {
    let mut fake = Fake::with_cards(&["lan_a", "lan_b", "lab_port"]);
    fake.add("lan", KernelKind::Dummy, None);
    let pass = Reconciler::new()
        .pass(&mut fake, &wanted())
        .expect("a pass");
    assert!(!pass.converged);
    assert!(fake.held.link("iot").is_none() && fake.held.link("probe").is_none());
    for waiting in ["iot for the link lan it is on", "lan_a for its master lan"] {
        assert!(
            pass.waiting
                .iter()
                .any(|found| found.to_string() == waiting),
            "{waiting}: {:?}",
            pass.waiting
        );
    }
    // What is on a card not there is not there either.
    assert_eq!(
        pass.missing,
        [Missing {
            name: name("uplink"),
            served: false,
            card: atomos_network_plan::Card::of("52:54:00:00:00:03", |_| {
                Some(atomos_network_plan::Found::Pci)
            })
            .expect("its identity"),
            renamed: Vec::new(),
        }]
    );
    assert_eq!(
        pass.absent,
        [
            "probe for the link uplink it is on",
            "an address for its link uplink",
            "a route for its link uplink",
        ]
    );
}

#[test]
fn an_address_on_a_link_gone_between_two_dumps_is_passed_over() {
    let (fake, _) = converged();
    let mut observed = fake.held.clone();
    observed.addresses.push(KernelAddress {
        link: 999,
        local: prefix("10.0.0.1/32"),
        protocol: PROTOCOL,
        failed: false,
    });
    let comparison = compare(
        &wanted(),
        &observed,
        &fake.devices,
        true,
        (&Held::new(), &Asked::new()),
    );
    assert!(comparison.settled(), "{comparison:?}");
}

#[test]
fn a_vlan_device_on_another_link_is_a_conflict() {
    let mut fake = Fake::with_cards(&CARDS);
    let uplink = fake.indices()["uplink"];
    fake.add("iot", KernelKind::Vlan { id: 20 }, Some(uplink));
    fake.add("probe", KernelKind::Macvlan { mode: None }, Some(uplink));
    let pass = Reconciler::new()
        .pass(&mut fake, &wanted())
        .expect("a pass");
    assert_eq!(
        pass.conflicts,
        [Conflict::Kind {
            name: "iot".to_owned(),
            found: KernelKind::Vlan { id: 20 },
        }]
    );
}

#[test]
fn a_route_or_rule_another_made_is_a_conflict_never_taken_over() {
    let mut fake = Fake::with_cards(&CARDS);
    let lan_a = fake.indices()["lan_a"];
    let static_route = KernelRoute {
        table: MAIN,
        destination: prefix("198.51.100.0/24"),
        gateway: None,
        link: Some(lan_a),
        metric: 10,
        protocol: STATIC,
        kind: UNICAST,
        congestion: None,
    };
    let rule = KernelRule {
        family: Family::Ipv4,
        priority: 1001,
        table: 1001,
        mark: None,
        suppress_prefix_length: Some(0),
        protocol: 0,
    };
    fake.held.routes.push(static_route);
    fake.held.rules.push(ObservedRule::Marked(rule));
    let mut reconciler = Reconciler::new();
    let pass = reconciler.pass(&mut fake, &wanted()).expect("a pass");
    assert!(!pass.converged);
    assert_eq!(
        pass.conflicts,
        [Conflict::Route(static_route), Conflict::Rule(rule)]
    );
    assert!(fake.held.routes.contains(&static_route));
    assert!(fake.held.rules.contains(&ObservedRule::Marked(rule)));
}

/// Verifies: REQ-NETLINK-6. Technique: partition. Oracle: specification.
/// A rule that selects by more than a mark is no rule of the Network
/// Manager's kind, whoever made it and whatever its priority: the reconciler
/// neither takes it away, nor holds it in conflict with an intended rule at
/// its priority, nor leaves that rule unmade; the kernel holds both.
#[test]
fn a_rule_that_selects_by_more_is_left_beside_atomos_s_own() {
    let mut fake = Fake::with_cards(&CARDS);
    let wider = [
        // Of atomos's own protocol, which pruning would take away were it
        // of the kind; and of another's, at an intended rule's priority.
        ObservedRule::Wider(WiderRule {
            family: Family::Ipv4,
            priority: 3001,
            protocol: PROTOCOL,
        }),
        ObservedRule::Wider(WiderRule {
            family: Family::Ipv4,
            priority: 1001,
            protocol: 0,
        }),
    ];
    fake.held.rules.extend(wider);
    let mut reconciler = Reconciler::new();
    for _ in 0..2 {
        let pass = reconciler.pass(&mut fake, &wanted()).expect("a pass");
        assert!(pass.converged, "{pass:?}");
        assert_eq!(pass.conflicts, []);
    }
    assert!(reconciler.adopted());
    for rule in wider {
        assert!(fake.held.rules.contains(&rule), "{rule:?}");
    }
    assert!(
        fake.held.rules.iter().any(|rule| matches!(
            rule,
            ObservedRule::Marked(KernelRule {
                priority: 1001,
                protocol: PROTOCOL,
                ..
            })
        )),
        "{:?}",
        fake.held.rules
    );
}

#[test]
fn a_changed_router_replaces_atomos_s_route_at_once() {
    let (mut fake, _) = converged();
    let mut facts = leased();
    for lease in facts.leases.values_mut() {
        lease.router = Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2)));
    }
    // A reconciler that has not converged yet replaces its own route under
    // the key of one intended all the same -- in one write, so that the
    // table is never without a default route.
    let changed = intended(&gateway(), &Layer::default(), &facts);
    let mut refusing = fake.clone();
    let pass = Reconciler::new().pass(&mut fake, &changed).expect("a pass");
    assert!(pass.converged);
    assert_eq!(
        pass.applied
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        ["replacing the route to 0.0.0.0/0 in table 1001 by uplink"]
    );
    assert!(fake.held.routes.iter().any(|route| route.table == 1001
        && route.gateway == Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2)))));
    // Refused, the old route stays: the way out is kept by the router it
    // had.
    refusing
        .refusing
        .insert("replacing the route to 0.0.0.0/0 in table 1001 by uplink".to_owned());
    let pass = Reconciler::new()
        .pass(&mut refusing, &changed)
        .expect("a pass");
    assert!(!pass.converged);
    assert!(
        refusing
            .asked
            .iter()
            .all(|action| !matches!(action, Action::DeleteRoute(_))),
        "{:?}",
        refusing.asked
    );
    assert!(refusing.held.routes.iter().any(|route| route.table == 1001
        && route.gateway == Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)))));
}

#[test]
fn an_address_another_node_holds_too_is_a_conflict() {
    let (mut fake, mut reconciler) = converged();
    let lan = fake.indices()["lan"];
    let held = fake
        .held
        .addresses
        .iter_mut()
        .find(|address| address.link == lan)
        .expect("the LAN's address");
    // Duplicate address detection found another node holding it: the
    // kernel keeps it, and never uses it.
    held.failed = true;
    let failed = *held;
    let pass = reconciler.pass(&mut fake, &wanted()).expect("a pass");
    assert!(!pass.converged, "{pass:?}");
    assert_eq!(pass.conflicts, [Conflict::Duplicate(failed)]);
    assert_eq!(pass.applied, Vec::new(), "left as it is");
    assert_eq!(
        Conflict::Duplicate(failed).to_string(),
        format!(
            "the address 192.168.10.1/24 on the link of index {lan} is held by another node of \
             its network too, as duplicate address detection found, and is not used; it is left \
             as it is"
        )
    );
}

#[test]
fn a_route_the_kernel_lists_after_its_delete_found_none_is_refused() {
    let (mut fake, mut reconciler) = converged();
    // A blackhole of atomos's that the kernel lists at every look, and
    // whose delete it answers as of one not there.
    let blackhole = KernelRoute {
        table: 1003,
        destination: prefix("192.0.2.0/24"),
        gateway: None,
        link: None,
        metric: 0,
        protocol: PROTOCOL,
        kind: BLACKHOLE,
        congestion: None,
    };
    fake.stubborn.push(blackhole);
    let pass = reconciler.pass(&mut fake, &wanted()).expect("a pass");
    assert!(!pass.converged, "{pass:?}");
    assert_eq!(
        pass.failed
            .iter()
            .map(|(action, error)| (action.clone(), error.gone()))
            .collect::<Vec<_>>(),
        [(Action::DeleteRoute(blackhole), true)]
    );
    // Asked twice: once answered "not there", then looked for again.
    assert_eq!(
        fake.asked
            .iter()
            .filter(|action| **action == Action::DeleteRoute(blackhole))
            .count(),
        2
    );
}

#[test]
fn every_link_of_the_plan_has_its_ipv4_settings_before_it_is_up() {
    let (fake, _) = converged();
    let intended = wanted();
    assert_ne!(intended.settings, Vec::new());
    for setting in &intended.settings {
        assert_eq!(
            fake.held
                .link(setting.link.word())
                .and_then(|link| link.inet.as_ref())
                .and_then(|inet| inet.get(&setting.setting)),
            Some(&setting.value),
            "{setting:?}"
        );
    }
    // The loopback, which the plan does not declare, is left as it is.
    assert_eq!(
        fake.held
            .link("lo")
            .and_then(|link| link.inet.as_ref())
            .and_then(|inet| inet.get(&InetSetting::PromoteSecondaries)),
        Some(&0)
    );
    // Set before its addresses come, and before it is up.
    let promoted = asked_at(
        &fake,
        "setting the IPv4 setting promote_secondaries of lan to 1",
    );
    assert!(promoted < asked_at(&fake, "adding the address 192.168.10.1/24 to lan"));
    assert!(promoted < asked_at(&fake, "setting lan up"));
    // A link with no IPv4 configuration is told nothing.
    let mut fake = Fake::with_cards(&CARDS);
    for link in &mut fake.held.links {
        link.inet = None;
    }
    Reconciler::new()
        .pass(&mut fake, &wanted())
        .expect("a pass");
    let told = fake
        .asked
        .iter()
        .filter(|action| matches!(action, Action::Configure { .. }))
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    assert!(
        told.iter().all(|words| CARDS
            .iter()
            .all(|card| !words.contains(&format!(" {card} ")))),
        "{told:?}"
    );
}

#[test]
fn a_virtual_wire_s_end_is_a_card_only_in_a_container() {
    let veth = || {
        let mut fake = Fake::with_cards(&[]);
        for card in CARDS {
            fake.add(card, KernelKind::Veth, None);
        }
        fake
    };
    let mut fake = veth();
    let pass = Reconciler::new()
        .pass(&mut fake, &wanted())
        .expect("a pass");
    assert!(!pass.converged);
    assert!(pass.conflicts.contains(&Conflict::Kind {
        name: "lan_a".to_owned(),
        found: KernelKind::Veth,
    }));
    let mut fake = veth();
    let contained = intended(
        &gateway(),
        &Layer::default(),
        &Facts {
            contained: true,
            ..leased()
        },
    );
    let pass = Reconciler::new()
        .pass(&mut fake, &contained)
        .expect("a pass");
    assert!(pass.converged, "{pass:?}");
}

/// Verifies: REQ-NET-12. Technique: state-transition. Oracle: specification.
///
/// A reconciler started anew with no model kept, its learnt network's
/// lease awaited from the network's engine: its first converged pass
/// adopts and prunes, but keeps the address and the default route the last
/// lease made; once the engine tells that the lease is gone, the next pass
/// takes them away, and where it tells the lease, nothing is written.
#[test]
fn a_restart_that_kept_nothing_keeps_a_lease_s_objects_until_its_engine_tells_it() {
    let (mut fake, _) = converged();
    let awaited = Facts {
        awaited: [name("uplink")].into_iter().collect(),
        ..Facts::default()
    };
    let waiting = intended(&gateway(), &Layer::default(), &awaited);
    assert_eq!(waiting.held.len(), 1, "{:?}", waiting.held);
    assert_eq!(waiting.held[0].link, name("uplink"));
    let mut restarted = Reconciler::new();
    let pass = restarted.pass(&mut fake, &waiting).expect("a pass");
    assert!(pass.converged, "{pass:?}");
    assert!(restarted.adopted(), "the first full pass adopted");
    assert_eq!(
        pass.applied,
        Vec::new(),
        "nothing of the last lease's taken"
    );
    let held_address = |fake: &common::Fake| {
        fake.held
            .addresses
            .iter()
            .any(|address| address.local == prefix("203.0.113.10/24"))
    };
    let held_default = |fake: &common::Fake| {
        fake.held
            .routes
            .iter()
            .any(|route| route.destination == prefix("0.0.0.0/0") && route.table == 1001)
    };
    assert!(held_address(&fake) && held_default(&fake));
    // The engine tells the lease: it is intended, and nothing is written.
    let told = restarted
        .pass(
            &mut fake,
            &intended(&gateway(), &Layer::default(), &leased()),
        )
        .expect("a pass");
    assert_eq!(told.applied, Vec::new());
    // The engine tells there is none: the last lease's objects go.
    let gone = restarted
        .pass(
            &mut fake,
            &intended(&gateway(), &Layer::default(), &Facts::default()),
        )
        .expect("a pass");
    let mut words = gone
        .applied
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    words.sort();
    assert_eq!(
        words,
        [
            "taking away the route to 0.0.0.0/0 in table 1001",
            "taking the address 203.0.113.10/24 away from uplink"
        ]
    );
    assert!(!held_address(&fake) && !held_default(&fake));
}

/// Verifies: REQ-NET-12. Technique: partition. Oracle: specification.
///
/// A network is held only while its lease is awaited and unknown: a lease
/// known, or a network not awaited, holds nothing.
#[test]
fn only_an_awaited_network_without_a_lease_holds_its_last_lease() {
    let awaited = Facts {
        awaited: [name("uplink")].into_iter().collect(),
        ..leased()
    };
    assert_eq!(
        intended(&gateway(), &Layer::default(), &awaited).held,
        Vec::new()
    );
    assert_eq!(
        intended(&gateway(), &Layer::default(), &Facts::default()).held,
        Vec::new()
    );
}

#[test]
fn a_lost_lease_takes_its_address_and_route_once_adopted() {
    let (mut fake, mut reconciler) = converged();
    let pass = reconciler
        .pass(
            &mut fake,
            &intended(&gateway(), &Layer::default(), &Facts::default()),
        )
        .expect("a pass");
    assert!(pass.converged);
    let mut words = pass
        .applied
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    words.sort();
    assert_eq!(
        words,
        [
            "taking away the route to 0.0.0.0/0 in table 1001",
            "taking the address 203.0.113.10/24 away from uplink"
        ]
    );
    assert!(
        !fake
            .held
            .routes
            .iter()
            .any(|route| route.destination == prefix("203.0.113.0/24")),
        "the kernel's route of the address went with it"
    );
    assert!(
        fake.held
            .routes
            .iter()
            .all(|route| route.protocol == PROTOCOL || route.protocol == KERNEL)
    );
}

#[test]
fn a_member_leaves_its_master_and_a_tunnel_s_writer_brings_it_up() {
    let (mut fake, mut reconciler) = converged();
    let vpn = fake.indices()["vpn"];
    // The writer of the tunnel's keys and peers brings it up: the
    // reconciler leaves its `IFF_UP` as it is, and adds its route.
    fake.held
        .links
        .iter_mut()
        .filter(|link| link.index == vpn)
        .for_each(|link| link.up = true);
    let mut plan = gateway().into_plan();
    plan.links
        .iter_mut()
        .filter(|link| link.name.word() == "lab_port")
        .for_each(|link| link.master = None);
    let plan = plan.ordered().expect("an order");
    let pass = reconciler
        .pass(&mut fake, &intended(&plan, &Layer::default(), &leased()))
        .expect("a pass");
    assert!(pass.converged);
    assert_eq!(
        pass.applied
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        [
            "taking lab_port out of its master",
            "adding the route to 10.10.0.0/16 in table 254 by vpn"
        ]
    );
    // Taken down again by its writer, the tunnel's route goes with it, and
    // the reconciler neither brings it up nor waits.
    fake.held
        .links
        .iter_mut()
        .filter(|link| link.index == vpn)
        .for_each(|link| link.up = false);
    fake.held.routes.retain(|route| route.link != Some(vpn));
    let pass = reconciler
        .pass(&mut fake, &intended(&plan, &Layer::default(), &leased()))
        .expect("a pass");
    assert!(pass.converged);
    assert_eq!(pass.applied, Vec::new());
}

#[test]
fn a_port_whose_bridge_is_not_there_waits_down_and_joins_it_down() {
    let mut fake = Fake::with_cards(&CARDS);
    let port = fake.indices()["lab_port"];
    fake.held
        .links
        .iter_mut()
        .filter(|link| link.index == port)
        .for_each(|link| link.up = true);
    // The bridge's name taken by a link of another kind: the port waits,
    // and waits down.
    fake.add("lab", KernelKind::Dummy, None);
    let pass = Reconciler::new()
        .pass(&mut fake, &wanted())
        .expect("a pass");
    assert!(!pass.converged);
    assert!(
        fake.held
            .link("lab_port")
            .is_some_and(|port| !port.up && port.master.is_none())
    );
    assert!(
        pass.applied
            .iter()
            .any(|action| action.to_string() == "setting lab_port down")
    );
}

#[test]
fn an_unreadable_kernel_ends_the_pass_with_its_error() {
    let mut fake = Fake::with_cards(&CARDS);
    fake.unreadable = true;
    let error = Reconciler::new()
        .pass(&mut fake, &wanted())
        .expect_err("an unreadable kernel");
    assert_eq!(
        atomos_error::said(&error),
        "the netlink socket failed: Input/output error (os error 5)"
    );
}

#[test]
fn a_kernel_that_holds_no_write_is_given_up_after_its_rounds() {
    let mut fake = Fake::with_cards(&CARDS);
    fake.forgetful = true;
    let pass = Reconciler::new()
        .pass(&mut fake, &wanted())
        .expect("a pass");
    assert!(!pass.converged);
    let first_round = compare(
        &wanted(),
        &fake.held,
        &fake.devices,
        false,
        (&Held::new(), &Asked::new()),
    )
    .actions
    .len();
    assert_eq!(fake.asked.len(), 16 * first_round);
}

#[test]
fn the_journal_says_each_write_and_conflict_in_words() {
    let route = KernelRoute {
        table: MAIN,
        destination: prefix("198.51.100.0/24"),
        gateway: None,
        link: Some(2),
        metric: 10,
        protocol: STATIC,
        kind: UNICAST,
        congestion: None,
    };
    let rule = KernelRule {
        family: Family::Ipv6,
        priority: 1001,
        table: 1001,
        mark: None,
        suppress_prefix_length: None,
        protocol: 0,
    };
    assert_eq!(
        Conflict::Kind {
            name: "iot".to_owned(),
            found: KernelKind::Dummy,
        }
        .to_string(),
        "the link iot is declared, and the kernel has a link of that name of another kind or on \
         another link (Dummy); it is left as it is, never made again"
    );
    assert_eq!(
        Conflict::Route(route).to_string(),
        "the route to 198.51.100.0/24 in table 254 of metric 10 is intended, and another made \
         one under the same key (protocol 4); it is left as it is"
    );
    assert_eq!(
        Conflict::Rule(rule).to_string(),
        "the IPv6 rule of priority 1001 is intended, and another made one like it (protocol 0); \
         it is left as it is"
    );
    assert_eq!(
        Action::DeleteRule(rule).to_string(),
        "taking away the rule of priority 1001"
    );
}

#[test]
fn what_is_gone_already_is_as_good_as_taken_away() {
    let (mut fake, mut reconciler) = converged();
    fake.ghosts.push(KernelRoute {
        table: 1003,
        destination: prefix("192.0.2.0/24"),
        gateway: None,
        link: Some(1),
        metric: 0,
        protocol: PROTOCOL,
        kind: UNICAST,
        congestion: None,
    });
    let pass = reconciler.pass(&mut fake, &wanted()).expect("a pass");
    assert!(pass.converged, "{pass:?}");
    assert_eq!(pass.failed.len(), 0);
    assert_eq!(pass.applied, Vec::new());
    assert!(
        fake.asked
            .iter()
            .any(|action| action.to_string()
                == "taking away the route to 192.0.2.0/24 in table 1003")
    );
}

#[test]
fn an_ipv6_address_at_another_length_is_atomos_s_to_replace_and_another_s_to_leave() {
    let (mut fake, mut reconciler) = converged();
    let mut plan = gateway().into_plan();
    plan.addresses
        .iter_mut()
        .filter(|address| address.link.word() == "lab")
        .for_each(|address| address.local = prefix("2001:db8:5::1/56"));
    let plan = plan.ordered().expect("an order");
    let pass = reconciler
        .pass(&mut fake, &intended(&plan, &Layer::default(), &leased()))
        .expect("a pass");
    assert!(pass.converged, "{pass:?}");
    assert_eq!(
        pass.applied
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        [
            "taking the address 2001:db8:5::1/64 away from lab",
            "adding the address 2001:db8:5::1/56 to lab"
        ]
    );
    // Held at /56 by another: a conflict, left as it is.
    let lab = fake.indices()["lab"];
    fake.held
        .addresses
        .iter_mut()
        .filter(|address| address.link == lab)
        .for_each(|address| address.protocol = 0);
    let pass = reconciler.pass(&mut fake, &wanted()).expect("a pass");
    assert!(!pass.converged);
    assert_eq!(
        pass.conflicts,
        [Conflict::Address(KernelAddress {
            link: lab,
            local: prefix("2001:db8:5::1/56"),
            protocol: 0,
            failed: false,
        })]
    );
    assert_eq!(
        pass.conflicts[0].to_string(),
        format!(
            "the address 2001:db8:5::1 is intended at another length on the link of index {lab}, \
             which holds it as another added it (protocol 0); it is left as it is"
        )
    );
}

#[test]
fn a_route_by_a_session_s_link_is_not_there_and_its_own_is_kept() {
    let (mut fake, mut reconciler) = converged();
    let mut wanted = wanted();
    let route = IntendedRoute {
        destination: Prefix::every(Family::Ipv4),
        gateway: None,
        link: common::name("dsl"),
        table: 1004,
        metric: 0,
        congestion: None,
    };
    wanted.routes.push(route.clone());
    // One of atomos's under its key, by the session's link while it was up.
    let held = KernelRoute {
        table: 1004,
        destination: route.destination,
        gateway: None,
        link: Some(1),
        metric: 0,
        protocol: PROTOCOL,
        kind: UNICAST,
        congestion: None,
    };
    fake.held.routes.push(held);
    let pass = reconciler.pass(&mut fake, &wanted).expect("a pass");
    assert!(pass.converged, "{pass:?}");
    assert_eq!(pass.absent, ["a route for the session link dsl"]);
    assert!(fake.held.routes.contains(&held));
}

/// The gateway's kernel some of the way to its plan: the whole of it, with
/// the links `kept` says not taken away -- and every link on them, every
/// address and route by them --, the addresses, routes and rules it says
/// not taken away, and each link up or down as `up` says. A link down holds
/// no route, as the kernel's IPv4 routes go with their link's `IFF_UP`.
fn partway(kept: &[bool], up: &[bool]) -> Fake {
    let (mut fake, _) = converged();
    let held = &mut fake.held;
    let cards = |name: &str| CARDS.contains(&name) || name == "lo";
    let mut gone: Vec<u32> = held
        .links
        .iter()
        .zip(kept)
        .filter(|(link, keep)| !**keep && !cards(&link.name))
        .map(|(link, _)| link.index)
        .collect();
    // The links on a link taken away go with it.
    while let Some(on) = held
        .links
        .iter()
        .find(|link| {
            !gone.contains(&link.index) && link.parent.is_some_and(|parent| gone.contains(&parent))
        })
        .map(|link| link.index)
    {
        gone.push(on);
    }
    held.links.retain(|link| !gone.contains(&link.index));
    for (link, up) in held.links.iter_mut().zip(up.iter().cycle()) {
        if link.master.is_some_and(|master| gone.contains(&master)) {
            link.master = None;
        }
        link.up = *up;
    }
    let mut keeping = kept.iter().rev().cycle();
    let mut keep = || *keeping.next().unwrap_or(&true);
    let Observed {
        links,
        addresses,
        routes,
        rules,
        vlans,
    } = held;
    vlans.retain(|port| !gone.contains(&port.index));
    addresses.retain(|address| !gone.contains(&address.link) && keep());
    routes.retain(|route| {
        let by_up = links
            .iter()
            .any(|link| Some(link.index) == route.link && link.up);
        let addressed = route.protocol != KERNEL
            || addresses.iter().any(|address| {
                Some(address.link) == route.link && address.local.network() == route.destination
            });
        by_up && addressed && keep()
    });
    rules.retain(|_| keep());
    fake.asked.clear();
    fake
}

/// Whether, the writes `asked` made again one by one on `kernel`, each
/// link brought up is in the master the plan puts it in (research section
/// 4.9, invariant S).
fn protected_at_every_step(mut kernel: Fake, asked: &[Action]) -> bool {
    let plan = gateway();
    asked.iter().all(|action| {
        let _taken = atomos_network_manager::kernel::Kernel::apply(&mut kernel, action);
        let Action::SetUp { link, up: true } = action else {
            return true;
        };
        let master = plan
            .links
            .iter()
            .find(|declared| declared.name.word() == link.name)
            .and_then(|declared| declared.master.as_ref());
        master.is_none_or(|master| {
            kernel.held.link(&link.name).and_then(|found| found.master)
                == kernel.held.link(master.word()).map(|found| found.index)
        })
    })
}

proptest! {
    // Each case makes two passes of some forty writes at most; a hundred
    // cases cover the gateway's fourteen links taken away or not, and its
    // objects, many times over.
    #![proptest_config(atomos_testkit::properties::with_cases(100))]

    #[test]
    fn from_any_state_a_pass_converges_and_the_next_writes_nothing(
        kept in proptest::collection::vec(any::<bool>(), 24),
        up in proptest::collection::vec(any::<bool>(), 14),
        stale in any::<bool>(),
    ) {
        let mut fake = partway(&kept, &up);
        if stale {
            fake.held.rules.push(ObservedRule::Marked(KernelRule {
                family: Family::Ipv6,
                priority: 3000,
                table: 3000,
                mark: None,
                suppress_prefix_length: None,
                protocol: PROTOCOL,
            }));
        }
        let before = fake.indices();
        let started = fake.clone();
        let mut reconciler = Reconciler::new();
        let pass = reconciler.pass(&mut fake, &wanted()).expect("a pass");
        prop_assert!(pass.converged, "{:?}", pass);
        prop_assert_eq!(pass.failed.len(), 0, "{:?}", pass);
        // At every step, no member is brought up outside its master.
        prop_assert!(protected_at_every_step(started, &fake.asked));
        let stale_left = fake.held.rules.iter().any(|rule| {
            matches!(rule, ObservedRule::Marked(KernelRule { priority: 3000, .. }))
        });
        prop_assert!(!stale_left, "{:?}", fake.held.rules);
        for (name, index) in before {
            prop_assert_eq!(fake.indices()[&name], index, "{} made again", name);
        }
        let again = reconciler.pass(&mut fake, &wanted()).expect("a pass");
        prop_assert!(again.converged);
        prop_assert_eq!(again.applied, Vec::new());
        prop_assert!(compare(&wanted(), &fake.held, &fake.devices, true, (&Held::new(), &Asked::new())).settled());
    }
}
