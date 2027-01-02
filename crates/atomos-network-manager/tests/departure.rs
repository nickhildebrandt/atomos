// SPDX-License-Identifier: Apache-2.0

//! A change behind atomos's back is said once and never written back (the
//! owner's decisions D-20261223-0423-2 and D-20261223-0659-5): the
//! reconciler against a kernel of the tests' own, which another changes
//! between passes as an administrator's `ip` would.
//!
//! State transitions, each held to the count of the reconciler's writes
//! (the tests' kernel's log of what it was asked), never to the journal's
//! words alone: planned, written, held; changed by another, departed --
//! said once, zero writes over further announcements and retries --; and
//! written again only as another object (a card plugged in again, a lease
//! at another router) or by a reconciler started again. Over arbitrary
//! sequences of another's changes after convergence, no object held is
//! written, and each departure begins once and ends once. And what
//! departed is said in words of its own, by partition.

mod common;

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

use atomos_catalogue::Severity;
use atomos_ip_address::{Family, Prefix};
use atomos_netlink::route::{
    Congestion, InetSetting, KernelKind, KernelRoute, ObservedRule, UNICAST,
};
use atomos_network_manager::departure::{
    Departed, Departure, Ending, Held, Incarnation, Planned, Record, Waiting,
};
use atomos_network_manager::intended::{
    Facts, Intended, IntendedAddress, IntendedRadio, IntendedRoute, IntendedSetting, Lease,
    intended,
};
use atomos_network_manager::kernel::{Action, MAIN, Worded};
use atomos_network_manager::profile::layer::Layer;
use atomos_network_manager::reconciler::{Asked, Finding, Holding, Pass, Reconciler, compare};
use atomos_network_manager::wifi::rfkill::Kind;
use atomos_status::{Deviation, Subject, SubjectKind, Timestamp, Value};
use proptest::prelude::{prop_assert, prop_assert_eq, proptest};

use common::{CARDS, Fake, KERNEL, converged, gateway, leased, name, prefix, wanted};

/// The protocol number of what an administrator added (`RTPROT_STATIC`).
const STATIC: u8 = 4;

/// Another sets the link `name` down, as `ip link set down` does: the
/// kernel takes the routes by it and its IPv6 addresses with it.
fn set_down(fake: &mut Fake, name: &str) {
    let index = fake.indices()[name];
    if let Some(link) = fake.held.links.iter_mut().find(|link| link.index == index) {
        link.up = false;
    }
    fake.held.routes.retain(|route| route.link != Some(index));
    fake.held
        .addresses
        .retain(|address| !(address.link == index && address.local.family() == Family::Ipv6));
    // And announces it (`RTM_NEWLINK` without `IFF_UP`).
    fake.announced.push(index);
}

/// Another sets the link `name` up, as `ip link set up` does: the routes
/// the kernel took stay away.
fn set_up(fake: &mut Fake, name: &str) {
    let index = fake.indices()[name];
    if let Some(link) = fake.held.links.iter_mut().find(|link| link.index == index) {
        link.up = true;
    }
}

/// Another takes the address `local` away from `name`, and the kernel its
/// subnet's route with it -- and, where it was the link's last IPv4
/// address, every IPv4 route by the link.
fn delete_address(fake: &mut Fake, name: &str, local: &str) {
    let (index, local) = (fake.indices()[name], prefix(local));
    fake.held
        .addresses
        .retain(|address| !(address.link == index && address.local == local));
    fake.held.routes.retain(|route| {
        !(route.protocol == KERNEL
            && route.link == Some(index)
            && route.destination == local.network())
    });
    fake.flushed(index);
}

/// Every rule made again by an administrator, under `RTPROT_STATIC`.
fn remade_rules(fake: &mut Fake) {
    for rule in &mut fake.held.rules {
        if let ObservedRule::Marked(rule) = rule {
            rule.protocol = STATIC;
        }
    }
}

/// A pass of `reconciler` on `fake`, told first what `fake` announced
/// down since the last, as the service's loop tells it.
fn looked(fake: &mut Fake, reconciler: &mut Reconciler, intended: &Intended) -> Pass {
    reconciler.heard(std::mem::take(&mut fake.announced));
    reconciler.pass(fake, intended).expect("a pass")
}

/// The words of each of `waiting`.
fn words(waiting: &[Waiting]) -> Vec<&str> {
    waiting.iter().map(|waits| waits.words.as_str()).collect()
}

/// Another takes the route to `destination` away.
fn delete_route(fake: &mut Fake, destination: &str) {
    let destination = prefix(destination);
    fake.held
        .routes
        .retain(|route| route.destination != destination);
}

/// The route to 198.51.100.0/24 by the LAN's router, as the plan has it,
/// made by `protocol`.
fn lan_route(fake: &Fake, protocol: u8) -> KernelRoute {
    KernelRoute {
        table: MAIN,
        destination: prefix("198.51.100.0/24"),
        gateway: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 10, 254))),
        link: Some(fake.indices()["lan"]),
        metric: 10,
        protocol,
        kind: UNICAST,
        congestion: None,
    }
}

/// The objects each departure began at, in words.
fn roots(departures: &[Record]) -> Vec<String> {
    departures
        .iter()
        .map(|departure| departure.root.0.whole().to_string())
        .collect()
}

/// `passes` passes more -- the kernel's announcements and the retries a
/// pass that did not converge would make --, each writing nothing and
/// saying nothing new.
fn quiet(fake: &mut Fake, reconciler: &mut Reconciler, passes: usize) {
    for _ in 0..passes {
        let asked = fake.asked.len();
        let pass = looked(fake, reconciler, &wanted());
        assert!(pass.converged, "{pass:?}");
        assert_eq!(fake.asked.len(), asked, "{:?}", &fake.asked[asked..]);
        assert!(pass.begun.is_empty(), "{:?}", pass.begun);
        assert!(pass.ended.is_empty(), "{:?}", pass.ended);
    }
}

/// One pass after another's change: it writes nothing, and converges.
fn after_change(fake: &mut Fake, reconciler: &mut Reconciler) -> Pass {
    after_change_to(fake, reconciler, &wanted())
}

#[test]
fn an_address_taken_away_by_hand_is_said_once_with_the_routes_it_took_and_never_added_back() {
    let (mut fake, mut reconciler) = converged();
    delete_address(&mut fake, "lan", "192.168.10.1/24");
    let pass = after_change(&mut fake, &mut reconciler);
    // The LAN's last IPv4 address: the kernel took the route by its router
    // with it, which is one departure with it (Q-338).
    assert_eq!(roots(&pass.begun), ["the address 192.168.10.1/24 on lan"]);
    assert_eq!(
        pass.begun[0].whole().to_string(),
        "the address 192.168.10.1/24 on lan departs from the plan by another's hand, and is left \
         as it is until the service starts again: the address 192.168.10.1/24 on lan is to be \
         there, and is gone; the route to 198.51.100.0/24 in table 254 of metric 10 by lan \
         through 192.168.10.254 is to be there, and is gone"
    );
    assert_eq!(pass.departures, pass.begun);
    quiet(&mut fake, &mut reconciler, 5);
    // The service started again writes the plan whole: a restart brings
    // the plan back (D-20261223-0659-5).
    let mut restarted = Reconciler::new();
    let pass = restarted.pass(&mut fake, &wanted()).expect("a pass");
    assert!(pass.converged);
    assert_eq!(pass.departures, Vec::new());
    assert_eq!(
        pass.applied
            .iter()
            .map(|one| one.whole().to_string())
            .collect::<Vec<_>>(),
        [
            "adding the address 192.168.10.1/24 to lan",
            "adding the route to 198.51.100.0/24 in table 254 by lan",
        ]
    );
}

#[test]
fn a_link_set_down_by_hand_is_one_departure_that_names_the_routes_it_took() {
    let (mut fake, mut reconciler) = converged();
    set_down(&mut fake, "lan");
    let pass = after_change(&mut fake, &mut reconciler);
    assert_eq!(roots(&pass.begun), ["the link lan"]);
    let departure = &pass.begun[0];
    assert_eq!(
        departure
            .departed
            .iter()
            .map(|one| one.whole().to_string())
            .collect::<Vec<_>>(),
        ["the link lan is to be up, and is down"]
    );
    assert_eq!(
        words(&departure.taken),
        ["the route to 198.51.100.0/24 for its link lan"]
    );
    assert_eq!(
        departure.whole().to_string(),
        "the link lan departs from the plan by another's hand, and is left as it is until the \
         service starts again: the link lan is to be up, and is down; waiting with it: the route \
         to 198.51.100.0/24 for its link lan"
    );
    assert!(pass.waiting.is_empty(), "{:?}", pass.waiting);
    quiet(&mut fake, &mut reconciler, 3);
    // Set up again by hand: the link is as planned, and the route the
    // kernel took with its down is the plan's to write again, as on a link
    // made anew -- written once, and the departure ends.
    set_up(&mut fake, "lan");
    let pass = looked(&mut fake, &mut reconciler, &wanted());
    assert!(pass.converged, "{pass:?}");
    assert_eq!(
        pass.applied
            .iter()
            .map(|one| one.whole().to_string())
            .collect::<Vec<_>>(),
        ["adding the route to 198.51.100.0/24 in table 254 by lan"]
    );
    assert_eq!(pass.begun, Vec::new());
    assert_eq!(pass.departures, Vec::new());
    assert_eq!(pass.ended.len(), 1);
    assert_eq!(pass.ended[0].ending, Ending::Matched);
    assert_eq!(
        pass.ended[0].whole().to_string(),
        "the link lan no longer departs from the plan: the kernel holds it as planned again"
    );
    quiet(&mut fake, &mut reconciler, 2);
}

#[test]
fn a_tunnel_its_writer_takes_down_and_up_again_gets_its_route_written_again() {
    // The tunnel's `IFF_UP` is its writer's: its route waits for it, is
    // written once it is up, and again once it is up after a down.
    let (mut fake, mut reconciler) = converged();
    let route = ["adding the route to 10.10.0.0/16 in table 254 by vpn"];
    for _ in 0..2 {
        set_up(&mut fake, "vpn");
        let pass = looked(&mut fake, &mut reconciler, &wanted());
        assert!(pass.converged, "{pass:?}");
        assert_eq!(
            pass.applied
                .iter()
                .map(|one| one.whole().to_string())
                .collect::<Vec<_>>(),
            route
        );
        assert_eq!(pass.departures, Vec::new());
        set_down(&mut fake, "vpn");
        let pass = after_change(&mut fake, &mut reconciler);
        assert_eq!(pass.departures, Vec::new());
        assert_eq!(pass.begun, Vec::new());
    }
}

#[test]
fn a_bond_taken_away_by_hand_is_never_made_again_and_takes_what_is_on_it() {
    let (mut fake, mut reconciler) = converged();
    // `ip link delete lan`: the VLAN device on it goes with it, its cards
    // are released down -- one brought up again by hand --, and the
    // addresses and routes of both go.
    let lan = fake.indices()["lan"];
    taken_away(&mut fake, lan);
    set_up(&mut fake, "lan_b");
    let pass = after_change(&mut fake, &mut reconciler);
    assert_eq!(roots(&pass.begun), ["the link lan"]);
    // The card left up outside its master is no departure of its own: it
    // is the bond's, and is not taken down.
    assert_eq!(
        pass.begun[0]
            .departed
            .iter()
            .map(|one| one.whole().to_string())
            .collect::<Vec<_>>(),
        [
            "the link lan is to be there, and is gone",
            "the link lan_b is to be down until its master lan is there, and is up",
        ]
    );
    let taken: BTreeSet<&str> = words(&pass.begun[0].taken).into_iter().collect();
    assert_eq!(
        taken,
        BTreeSet::from([
            "lan_a for its master lan",
            "lan_b for its master lan",
            "iot for the link lan it is on",
            "the address 192.168.10.1/24 for its link lan",
            "the address 192.168.20.1/24 for its link iot",
            "the route to 198.51.100.0/24 for its link lan",
        ])
    );
    assert!(pass.waiting.is_empty(), "{:?}", pass.waiting);
    quiet(&mut fake, &mut reconciler, 3);
    assert_eq!(fake.held.link("lan"), None, "never made again");
    assert!(fake.held.link("lan_b").is_some_and(|card| card.up));
    // Made again by hand, the bond is another kernel object: the plan is
    // written to it, and the departure ends as of a link gone.
    fake.add(
        "lan",
        KernelKind::Bond {
            mode: Some(atomos_network_plan::BondMode::Lacp),
        },
        None,
    );
    let pass = looked(&mut fake, &mut reconciler, &wanted());
    assert!(pass.converged, "{pass:?}");
    assert_eq!(pass.ended[0].ending, Ending::Gone);
    assert_eq!(
        pass.ended[0].whole().to_string(),
        "the link lan no longer departs from the plan: the kernel object it was held on is gone, \
         and what takes its place is written as planned"
    );
    let applied: Vec<String> = pass
        .applied
        .iter()
        .map(|one| one.whole().to_string())
        .collect();
    for written in [
        "making lan_a a member of lan",
        "making the VLAN device of id 20 iot",
        "adding the address 192.168.10.1/24 to lan",
    ] {
        assert!(
            applied.iter().any(|done| done == written),
            "{written}: {applied:?}"
        );
    }
}

#[test]
fn a_route_and_a_rule_taken_away_by_hand_are_departures_of_their_own() {
    let (mut fake, mut reconciler) = converged();
    delete_route(&mut fake, "2001:db8:9::/48");
    fake.held.rules.clear();
    let pass = after_change(&mut fake, &mut reconciler);
    assert_eq!(
        roots(&pass.begun),
        [
            "the route to 2001:db8:9::/48 in table 254 of metric 1024 by lab",
            "the IPv4 rule of priority 1001",
        ]
    );
    quiet(&mut fake, &mut reconciler, 3);
    let pass = Reconciler::new()
        .pass(&mut fake, &wanted())
        .expect("a pass");
    assert!(pass.converged);
    let applied: Vec<String> = pass
        .applied
        .iter()
        .map(|one| one.whole().to_string())
        .collect();
    assert_eq!(
        applied,
        [
            "adding the route to 2001:db8:9::/48 in table 254 by lab",
            "adding the rule of priority 1001",
        ]
    );
}

#[test]
fn a_route_another_put_in_the_place_of_one_held_is_a_departure_never_a_replacement() {
    let (mut fake, mut reconciler) = converged();
    let ours = lan_route(&fake, atomos_network_manager::kernel::PROTOCOL);
    fake.held.routes.retain(|route| *route != ours);
    // `ip route replace 198.51.100.0/24 via 192.168.10.253 metric 10`.
    fake.held.routes.push(KernelRoute {
        gateway: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 10, 253))),
        protocol: STATIC,
        ..ours
    });
    let pass = after_change(&mut fake, &mut reconciler);
    assert!(pass.conflicts.is_empty(), "{:?}", pass.conflicts);
    assert_eq!(
        pass.begun[0].departed[0].whole().to_string(),
        "the route to 198.51.100.0/24 in table 254 of metric 10 by lan through 192.168.10.254 is \
         to be there, and is made by another (protocol 4)"
    );
    quiet(&mut fake, &mut reconciler, 2);
}

#[test]
fn links_changed_by_hand_are_left_as_they_are_and_the_model_says_so() {
    let (mut fake, mut reconciler) = converged();
    let lan = fake.indices()["lan"];
    // `ip link set lan_a nomaster`, a member set up outside its master,
    // and `promote_secondaries` turned off on the bridge.
    for link in &mut fake.held.links {
        match link.name.as_str() {
            "lan_a" => link.master = None,
            "lab" => {
                link.inet
                    .get_or_insert_with(Default::default)
                    .insert(InetSetting::PromoteSecondaries, 0);
            }
            _ => {}
        }
    }
    let pass = after_change(&mut fake, &mut reconciler);
    let words: BTreeSet<String> = pass
        .departures
        .iter()
        .flat_map(|departure| &departure.departed)
        .map(|one| one.whole().to_string())
        .collect();
    assert_eq!(
        words,
        BTreeSet::from([
            "the link lan_a is to be a member of lan, and is in no master".to_owned(),
            "the IPv4 setting promote_secondaries of lab is to be 1, and is 0".to_owned(),
        ])
    );
    let wanted = wanted();
    let holdings = compare(
        &wanted,
        &fake.held,
        &fake.devices,
        true,
        (reconciler.held(), reconciler.asked()),
    )
    .holdings;
    let holding = |link: &str| {
        let at = wanted
            .links
            .iter()
            .position(|planned| planned.name.word() == link)
            .expect("a link of the plan");
        holdings[at]
    };
    assert_eq!(holding("lan_a"), Holding::Departed);
    // The bridge's setting departs, and the bridge is held all the same.
    assert_eq!(holding("lab"), Holding::Held);
    assert_eq!(holding("lan"), Holding::Held);
    // The member put back in its master by hand: its departure ends, the
    // bridge's stays.
    for link in &mut fake.held.links {
        if link.name == "lan_a" {
            link.master = Some(lan);
        }
    }
    let pass = after_change(&mut fake, &mut reconciler);
    assert_eq!(pass.ended.len(), 1, "{pass:?}");
    assert_eq!(
        roots(&pass.departures),
        ["the IPv4 setting promote_secondaries of lab"]
    );
}

#[test]
fn a_card_plugged_in_again_is_another_and_written_as_planned() {
    let (mut fake, mut reconciler) = converged();
    set_down(&mut fake, "uplink");
    let pass = after_change(&mut fake, &mut reconciler);
    assert_eq!(roots(&pass.begun), ["the link uplink"]);
    // The card taken off its bus: the macvlan link on it goes, and so do
    // its addresses. Not there, it is the hardware's, not another's.
    let uplink = fake.indices()["uplink"];
    let probe = fake.indices()["probe"];
    fake.held
        .links
        .retain(|link| link.index != uplink && link.index != probe);
    fake.held.addresses.retain(|address| address.link != uplink);
    let pass = after_change(&mut fake, &mut reconciler);
    assert_eq!(pass.ended.len(), 1);
    assert_eq!(pass.ended[0].ending, Ending::Gone);
    assert_eq!(pass.departures, Vec::new());
    assert_eq!(pass.missing.len(), 1);
    // Found again, with another index: written whole.
    fake.add("uplink", KernelKind::Device, None);
    let pass = looked(&mut fake, &mut reconciler, &wanted());
    assert!(pass.converged, "{pass:?}");
    assert_eq!(pass.begun, Vec::new());
    let applied: Vec<String> = pass
        .applied
        .iter()
        .map(|one| one.whole().to_string())
        .collect();
    for written in [
        "making the macvlan link probe",
        "setting uplink up",
        "adding the address 203.0.113.10/24 to uplink",
        "adding the route to 0.0.0.0/0 in table 1001 by uplink",
    ] {
        assert!(
            applied.iter().any(|done| done == written),
            "{written}: {applied:?}"
        );
    }
}

#[test]
fn a_new_intent_is_written_beside_a_departure_and_ends_it() {
    let (mut fake, mut reconciler) = converged();
    delete_route(&mut fake, "0.0.0.0/0");
    let pass = after_change(&mut fake, &mut reconciler);
    assert_eq!(
        roots(&pass.begun),
        ["the route to 0.0.0.0/0 in table 1001 of metric 100 by uplink through 203.0.113.1"]
    );
    // The lease renewed at another router: another route, written.
    let renewed = Facts {
        leases: [(
            name("uplink"),
            Lease {
                local: prefix("203.0.113.10/24"),
                router: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2))),
                routes: Vec::new(),
            },
        )]
        .into_iter()
        .collect(),
        ..leased()
    };
    let pass = reconciler
        .pass(
            &mut fake,
            &intended(&gateway(), &Layer::default(), &renewed),
        )
        .expect("a pass");
    assert!(pass.converged);
    assert_eq!(
        pass.applied
            .iter()
            .map(|one| one.whole().to_string())
            .collect::<Vec<_>>(),
        ["adding the route to 0.0.0.0/0 in table 1001 by uplink"]
    );
    assert_eq!(pass.ended[0].ending, Ending::Unplanned);
    assert_eq!(
        pass.ended[0].whole().to_string(),
        "the route to 0.0.0.0/0 in table 1001 of metric 100 by uplink through 203.0.113.1 no \
         longer departs from the plan: the plan no longer holds it"
    );
    assert_eq!(pass.departures, Vec::new());
}

#[test]
fn a_lease_lost_and_learnt_again_is_written_never_taken_for_a_departure() {
    let (mut fake, mut reconciler) = converged();
    let leased = prefix("203.0.113.10/24");
    let planned = Planned::Address(
        wanted()
            .addresses
            .into_iter()
            .find(|address| address.local == leased)
            .expect("the lease's address"),
    );
    assert_eq!(
        planned.whole().to_string(),
        "the address 203.0.113.10/24 on uplink"
    );
    assert!(reconciler.held().contains_key(&planned));
    // The lease lost: its address is taken away as the plan no longer
    // holds it, and its record goes with it -- a lease of the same address
    // learnt again is written, not taken for a departure.
    let pass = reconciler
        .pass(
            &mut fake,
            &intended(&gateway(), &Layer::default(), &Facts::default()),
        )
        .expect("a pass");
    assert!(pass.converged);
    assert_eq!(reconciler.held().get(&planned), None);
    let pass = looked(&mut fake, &mut reconciler, &wanted());
    assert!(pass.converged);
    assert_eq!(pass.departures, Vec::new());
    assert!(
        pass.applied
            .iter()
            .any(|action| action.whole().to_string()
                == "adding the address 203.0.113.10/24 to uplink"),
        "{:?}",
        pass.applied
    );
}

#[test]
fn what_another_put_in_the_place_of_an_address_a_route_or_a_rule_held_is_a_departure() {
    let (mut fake, mut reconciler) = converged();
    let lab = fake.indices()["lab"];
    let wanted_address = prefix("2001:db8:5::1/64");
    // The bridge's IPv6 address at another length, by another.
    for address in &mut fake.held.addresses {
        if address.link == lab && address.local == wanted_address {
            address.local = prefix("2001:db8:5::1/80");
            address.protocol = 0;
        }
    }
    // The rule made again by an administrator.
    remade_rules(&mut fake);
    // The LAN's route replaced by a blackhole of atomos's own number.
    let ours = lan_route(&fake, atomos_network_manager::kernel::PROTOCOL);
    fake.held.routes.retain(|route| *route != ours);
    fake.held.routes.push(KernelRoute {
        gateway: None,
        link: None,
        kind: 6,
        ..ours
    });
    let pass = after_change(&mut fake, &mut reconciler);
    assert!(pass.conflicts.is_empty(), "{:?}", pass.conflicts);
    let words: Vec<String> = pass
        .departures
        .iter()
        .flat_map(|departure| &departure.departed)
        .map(|one| one.whole().to_string())
        .collect();
    assert_eq!(
        words,
        [
            "the address 2001:db8:5::1/64 on lab is to be there, and is held at the length 80 as \
             another added it (protocol 0)",
            "the route to 198.51.100.0/24 in table 254 of metric 10 by lan through \
             192.168.10.254 is to be there, and is replaced by one through no router by no link \
             of type 6",
            "the IPv4 rule of priority 1001 is to be there, and is made by another (protocol 4)",
        ]
    );
    quiet(&mut fake, &mut reconciler, 2);
}

#[test]
fn what_atomos_s_own_number_marks_changed_by_hand_is_a_departure_too() {
    let (mut fake, mut reconciler) = converged();
    let lab = fake.indices()["lab"];
    let wanted_address = prefix("2001:db8:5::1/64");
    for address in &mut fake.held.addresses {
        if address.link == lab && address.local == wanted_address {
            address.local = prefix("2001:db8:5::1/96");
        }
    }
    let ours = lan_route(&fake, atomos_network_manager::kernel::PROTOCOL);
    fake.held.routes.retain(|route| *route != ours);
    fake.held.routes.push(KernelRoute {
        gateway: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 10, 253))),
        ..ours
    });
    // The dummy put in the bridge by hand.
    for link in &mut fake.held.links {
        if link.name == "loop" {
            link.master = Some(lab);
        }
    }
    let pass = after_change(&mut fake, &mut reconciler);
    let words: BTreeSet<String> = pass
        .departures
        .iter()
        .flat_map(|departure| &departure.departed)
        .map(|one| one.whole().to_string())
        .collect();
    assert_eq!(
        words,
        BTreeSet::from(
            [
                "the address 2001:db8:5::1/64 on lab is to be there, and is held at the length 96",
                "the route to 198.51.100.0/24 in table 254 of metric 10 by lan through \
                 192.168.10.254 is to be there, and is replaced by one through 192.168.10.253 by \
                 lan of type 1",
                "the link loop is to be in no master, and is a member of lab",
            ]
            .map(str::to_owned)
        )
    );
    assert!(
        fake.held
            .link("loop")
            .is_some_and(|found| found.master == Some(lab))
    );
    quiet(&mut fake, &mut reconciler, 2);
}

#[test]
fn a_lease_renewed_at_another_address_keeps_the_routes_the_pass_s_own_writes_took() {
    let (mut fake, mut reconciler) = converged();
    let renewed = Facts {
        leases: [(
            name("uplink"),
            Lease {
                local: prefix("203.0.113.11/24"),
                router: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))),
                routes: Vec::new(),
            },
        )]
        .into_iter()
        .collect(),
        ..leased()
    };
    // The address the plan no longer holds goes before the new one comes:
    // the kernel takes the way out's route with the link's last IPv4
    // address, and the pass that took it writes it again -- its own
    // write's doing, no departure.
    let pass = reconciler
        .pass(
            &mut fake,
            &intended(&gateway(), &Layer::default(), &renewed),
        )
        .expect("a pass");
    assert!(pass.converged, "{pass:?}");
    assert_eq!(pass.departures, Vec::new());
    assert_eq!(
        pass.applied
            .iter()
            .map(|one| one.whole().to_string())
            .collect::<Vec<_>>(),
        [
            "taking the address 203.0.113.10/24 away from uplink",
            "adding the address 203.0.113.11/24 to uplink",
            "adding the route to 0.0.0.0/0 in table 1001 by uplink",
        ]
    );
}

#[test]
fn a_later_change_of_what_already_departed_is_a_departure_said_of_its_own() {
    let (mut fake, mut reconciler) = converged();
    set_down(&mut fake, "lan");
    let pass = after_change(&mut fake, &mut reconciler);
    assert_eq!(roots(&pass.begun), ["the link lan"]);
    delete_address(&mut fake, "lan", "192.168.10.1/24");
    let pass = after_change(&mut fake, &mut reconciler);
    assert_eq!(roots(&pass.begun), ["the address 192.168.10.1/24 on lan"]);
    assert_eq!(
        roots(&pass.departures),
        ["the link lan", "the address 192.168.10.1/24 on lan"]
    );
}

#[test]
fn a_departure_begun_before_its_link_s_down_stays_one_after_the_link_is_up_again() {
    let (mut fake, mut reconciler) = converged();
    delete_route(&mut fake, "198.51.100.0/24");
    let pass = after_change(&mut fake, &mut reconciler);
    let route = "the route to 198.51.100.0/24 in table 254 of metric 10 by lan through \
                 192.168.10.254";
    assert_eq!(roots(&pass.begun), [route]);
    // Its link set down: the route waits for it now, and stays its own
    // departure, not named again with the link's.
    set_down(&mut fake, "lan");
    let pass = after_change(&mut fake, &mut reconciler);
    assert_eq!(roots(&pass.begun), ["the link lan"]);
    assert_eq!(pass.ended, Vec::new());
    assert_eq!(roots(&pass.departures), ["the link lan", route]);
    assert_eq!(pass.departures[0].taken, Vec::new());
    // Set up again: the link's departure ends; the route had departed
    // before the down, by another's hand, and is not written -- it stays
    // a departure (the coordinator's ruling of 2026-12-24).
    set_up(&mut fake, "lan");
    let pass = after_change(&mut fake, &mut reconciler);
    assert_eq!(pass.begun, Vec::new());
    assert_eq!(
        roots(
            &pass
                .ended
                .iter()
                .map(|ended| ended.departure.clone())
                .collect::<Vec<_>>()
        ),
        ["the link lan"]
    );
    assert_eq!(pass.ended[0].ending, Ending::Matched);
    assert_eq!(roots(&pass.departures), [route]);
    quiet(&mut fake, &mut reconciler, 2);
}

#[test]
fn a_link_set_down_and_up_again_before_a_pass_gets_what_its_down_took_written_again() {
    // Both announced before the pass looks: no pass ever finds the link
    // down, and what the kernel took with the down is written all the
    // same -- the result is the slow bounce's, whatever the timing.
    let (mut fake, mut reconciler) = converged();
    set_down(&mut fake, "lab");
    set_up(&mut fake, "lab");
    let pass = looked(&mut fake, &mut reconciler, &wanted());
    assert!(pass.converged, "{pass:?}");
    assert_eq!(
        pass.applied
            .iter()
            .map(|one| one.whole().to_string())
            .collect::<Vec<_>>(),
        [
            "adding the address 2001:db8:5::1/64 to lab",
            "adding the route to 2001:db8:9::/48 in table 254 by lab",
        ]
    );
    assert_eq!(pass.begun, Vec::new());
    assert_eq!(pass.departures, Vec::new());
    quiet(&mut fake, &mut reconciler, 2);
    // Without the announcement -- an overrun lost it --, the same bounce
    // leaves what it took as departures, never written.
    set_down(&mut fake, "lab");
    set_up(&mut fake, "lab");
    fake.announced.clear();
    let pass = after_change(&mut fake, &mut reconciler);
    assert_eq!(roots(&pass.begun), ["the address 2001:db8:5::1/64 on lab"]);
    assert_eq!(
        pass.begun[0]
            .departed
            .iter()
            .map(|one| one.whole().to_string())
            .collect::<Vec<_>>(),
        [
            "the address 2001:db8:5::1/64 on lab is to be there, and is gone",
            "the route to 2001:db8:9::/48 in table 254 of metric 1024 by lab is to be there, and \
             is gone",
        ]
    );
}

#[test]
fn a_bond_made_again_by_hand_as_a_bridge_is_a_departure_never_a_conflict() {
    let (mut fake, mut reconciler) = converged();
    let lan = fake.indices()["lan"];
    taken_away(&mut fake, lan);
    fake.add(
        "lan",
        KernelKind::Bridge {
            vlan_filtering: Some(false),
            link_local_learning: Some(true),
        },
        None,
    );
    let pass = after_change(&mut fake, &mut reconciler);
    assert_eq!(pass.conflicts, Vec::new());
    assert_eq!(
        pass.begun[0].departed[0].whole().to_string(),
        "the link lan is to be there, and is made again as another (Bridge { vlan_filtering: \
         Some(false), link_local_learning: Some(true) })"
    );
    quiet(&mut fake, &mut reconciler, 2);
}

/// Another's change of the converged gateway, by its number.
fn change(fake: &mut Fake, which: u8) {
    let links = ["lan", "iot", "uplink", "probe", "lab", "loop"];
    let link = links[usize::from(which) % links.len()];
    // A link another took away is changed no more.
    let Some(index) = fake.indices().get(link).copied() else {
        return;
    };
    match which / 6 % 10 {
        0 => set_down(fake, link),
        // Down and up again before a pass looks.
        8 => {
            set_down(fake, link);
            set_up(fake, link);
        }
        1 => set_up(fake, link),
        2 => {
            fake.held.addresses.retain(|address| address.link != index);
            fake.flushed(index);
        }
        3 => fake.held.rules.clear(),
        4 => fake.held.routes.retain(|route| route.link != Some(index)),
        5 => {
            for found in &mut fake.held.links {
                if found.index == index {
                    found
                        .inet
                        .get_or_insert_with(Default::default)
                        .insert(InetSetting::PromoteSecondaries, 0);
                }
            }
        }
        // `ip link delete`, but of a card, which is the hardware's: what is
        // on the link goes with it, and its members are released down.
        6 if link != "uplink" => taken_away(fake, index),
        7 => {
            let member = if index % 2 == 0 { "lan_a" } else { "lab_port" };
            for found in &mut fake.held.links {
                if found.name == member {
                    found.master = None;
                }
            }
        }
        9 => remade_rules(fake),
        _ => {}
    }
}

/// The indices of the links the fake kernel holds down.
fn downs(fake: &Fake) -> BTreeSet<u32> {
    fake.held
        .links
        .iter()
        .filter(|link| !link.up)
        .map(|link| link.index)
        .collect()
}

/// Whether `action` writes again what the kernel takes from a link set
/// down -- a route by it, an IPv6 address on it --, on a link of `risen`.
fn rewritten(action: &Action, risen: &BTreeSet<u32>) -> bool {
    match action {
        Action::AddAddress { link, local } => {
            local.family() == Family::Ipv6 && risen.contains(&link.index)
        }
        Action::AddRoute(route, _) => route.link.is_some_and(|link| risen.contains(&link)),
        _ => false,
    }
}

/// Another takes the link of `index` away, as `ip link delete` does: the
/// links on it go with it, its members are released down, and the
/// addresses and routes of every link gone go too.
fn taken_away(fake: &mut Fake, index: u32) {
    let gone: Vec<u32> = fake
        .held
        .links
        .iter()
        .filter(|link| link.index == index || link.parent == Some(index))
        .map(|link| link.index)
        .collect();
    fake.held.links.retain(|link| !gone.contains(&link.index));
    for link in &mut fake.held.links {
        if link.master.is_some_and(|master| gone.contains(&master)) {
            link.master = None;
            link.up = false;
            fake.announced.push(link.index);
        }
    }
    fake.held
        .addresses
        .retain(|address| !gone.contains(&address.link));
    fake.held
        .routes
        .retain(|route| !route.link.is_some_and(|link| gone.contains(&link)));
}

proptest! {
    // Each case is a converged gateway and up to a dozen of another's
    // changes, each a pass: a hundred cases cover every change of every
    // link many times over.
    #![proptest_config(atomos_testkit::properties::with_cases(100))]

    #[test]
    fn whatever_another_changes_only_what_a_down_took_is_written_again_and_each_departure_is_said_once(
        changes in proptest::collection::vec(0u8..60, 1..12),
    ) {
        let (mut fake, mut reconciler) = converged();
        let mut open: BTreeSet<String> = BTreeSet::new();
        let mut down: BTreeSet<u32> = BTreeSet::new();
        for which in changes {
            change(&mut fake, which);
            // A link announced down and up now -- found down by a pass or
            // not --: what the kernel took with its down is written again,
            // and nothing else is ever written.
            down.extend(fake.announced.iter().copied());
            let risen: BTreeSet<u32> = fake
                .held
                .links
                .iter()
                .filter(|link| link.up && down.contains(&link.index))
                .map(|link| link.index)
                .collect();
            let pass = looked(&mut fake, &mut reconciler, &wanted());
            prop_assert!(pass.converged, "{:?}", pass);
            for action in &pass.applied {
                prop_assert!(rewritten(action, &risen), "{} written", action);
            }
            let still = downs(&fake);
            down.retain(|index| still.contains(index));
            for begun in &pass.begun {
                // Begun once: never while it is open.
                prop_assert!(open.insert(begun.root.0.whole().to_string()), "{} begun twice", begun.root.0);
            }
            for ended in &pass.ended {
                prop_assert!(open.remove(&ended.departure.root.0.whole().to_string()));
            }
            let roots: BTreeSet<String> = roots(&pass.departures).into_iter().collect();
            prop_assert_eq!(&roots, &open);
        }
        // A start writes the plan whole again -- but for a rule another
        // made in the place of the planned one, which is another's and a
        // conflict, as it is at every start.
        let foreign = fake
            .held
            .rules
            .iter()
            .any(|rule| matches!(rule, ObservedRule::Marked(rule) if rule.protocol == STATIC));
        let pass = Reconciler::new().pass(&mut fake, &wanted()).expect("a pass");
        prop_assert_eq!(pass.converged, !foreign);
        prop_assert_eq!(pass.conflicts.len(), usize::from(foreign));
        prop_assert!(pass.departures.is_empty());
        prop_assert_eq!(
            compare(&wanted(), &fake.held, &fake.devices, true, (&Held::new(), &Asked::new())).settled(),
            !foreign
        );
    }
}

#[test]
fn every_object_of_the_plan_is_planned() {
    let wanted = wanted();
    let every = Planned::every(&wanted);
    assert_eq!(
        every.len(),
        wanted.links.len()
            + wanted.addresses.len()
            + wanted.routes.len()
            + wanted.rules.len()
            + wanted.settings.len()
            + wanted.offloads.len()
            + usize::from(wanted.country.is_some())
            + wanted.radios.len()
            + wanted.filtering.len()
            + wanted.ports.len()
            + wanted.vlans.len()
    );
    assert!(
        every
            .iter()
            .any(|planned| planned.link() == Some(&name("vpn")))
    );
    let rule = Planned::Rule(wanted.rules[0]);
    assert_eq!(rule.to_string(), "the IPv4 rule of priority 1001");
}

/// The gateway's intended state with its plan naming BBR on its way out:
/// the way out's default names it (roadmap M5.26).
fn with_bbr() -> Intended {
    let mut plan = gateway().into_plan();
    for way_out in plan
        .networks
        .iter_mut()
        .filter_map(|network| network.way_out.as_mut())
    {
        way_out.congestion = Some(atomos_network_plan::CongestionControl::Bbr);
    }
    let plan = plan.ordered().expect("an order");
    intended(&plan, &Layer::default(), &leased())
}

/// The way out's default route as the fake holds it.
fn way_out_default(fake: &Fake) -> KernelRoute {
    *fake
        .held
        .routes
        .iter()
        .find(|route| route.table == 1001 && route.destination.length() == 0)
        .expect("the way out's default")
}

/// Verifies: REQ-NET-811. Technique: state transition. Oracle: specification
/// (D-20261223-0659-5: written until held, then a change by hand said and
/// never written back; a route of atomos's under the key replaced in one
/// write, never taken away first).
#[test]
fn a_way_out_s_congestion_control_is_written_until_held_and_a_change_by_hand_is_said() {
    // A kernel the plan was made on without a congestion control, and a
    // reconciler started anew on it once the plan names BBR: the default
    // is atomos's own under the key, replaced in one write -- the write's
    // words saying what it changes.
    let (mut fake, _) = converged();
    assert_eq!(way_out_default(&fake).congestion, None);
    let wanted_bbr = with_bbr();
    let mut reconciler = Reconciler::new();
    let asked = fake.asked.len();
    let pass = looked(&mut fake, &mut reconciler, &wanted_bbr);
    assert!(pass.converged, "{pass:?}");
    assert_eq!(
        fake.asked[asked..]
            .iter()
            .map(|one| one.whole().to_string())
            .collect::<Vec<_>>(),
        [
            "replacing the route to 0.0.0.0/0 in table 1001 by uplink with the congestion control \
             bbr"
        ]
    );
    let held = way_out_default(&fake);
    assert_eq!(
        held.congestion.map(|named| named.to_string()).as_deref(),
        Some("bbr")
    );
    assert!(matches!(
        fake.asked.last(),
        Some(Action::ReplaceRoute(route, _)) if *route == held
    ));
    // Held: the next pass writes nothing.
    let asked = fake.asked.len();
    let pass = looked(&mut fake, &mut reconciler, &wanted_bbr);
    assert!(pass.converged && pass.begun.is_empty(), "{pass:?}");
    assert_eq!(fake.asked.len(), asked);
    // `ip route change default ... table 1001 proto <atomos's> congctl
    // cubic` (`ip` names its own protocol, `boot`, where none is given, and
    // a route of another's protocol is a conflict, said apart): said once
    // as a departure, nothing written, and nothing on the passes after.
    let cubic = Congestion::named("cubic");
    fake.held.routes.retain(|route| *route != held);
    fake.held.routes.push(KernelRoute {
        congestion: cubic,
        ..held
    });
    let pass = after_change_to(&mut fake, &mut reconciler, &wanted_bbr);
    assert_eq!(
        pass.begun
            .iter()
            .flat_map(|departure| &departure.departed)
            .map(|one| one.whole().to_string())
            .collect::<Vec<_>>(),
        [
            "the route to 0.0.0.0/0 in table 1001 of metric 100 by uplink through 203.0.113.1 \
             with the congestion control bbr is to be there, and is replaced by one through \
             203.0.113.1 by uplink of type 1 with the congestion control cubic"
        ]
    );
    for _ in 0..2 {
        let pass = after_change_to(&mut fake, &mut reconciler, &wanted_bbr);
        assert!(pass.begun.is_empty() && pass.ended.is_empty(), "{pass:?}");
    }
    // Put back by hand: the departure ends, nothing written.
    fake.held.routes.retain(|route| route.congestion != cubic);
    fake.held.routes.push(held);
    let pass = after_change_to(&mut fake, &mut reconciler, &wanted_bbr);
    assert_eq!(pass.ended.len(), 1, "{pass:?}");
    // `ip route change default ... table 1001 proto <atomos's>` with no
    // `congctl`: the route names none, the kernel's default -- said so, and
    // nothing written.
    fake.held.routes.retain(|route| *route != held);
    fake.held.routes.push(KernelRoute {
        congestion: None,
        ..held
    });
    let asked = fake.asked.len();
    let pass = after_change_to(&mut fake, &mut reconciler, &wanted_bbr);
    assert_eq!(
        pass.begun
            .iter()
            .flat_map(|departure| &departure.departed)
            .map(|one| one.whole().to_string())
            .collect::<Vec<_>>(),
        [
            "the route to 0.0.0.0/0 in table 1001 of metric 100 by uplink through 203.0.113.1 \
             with the congestion control bbr is to be there, and is replaced by one through \
             203.0.113.1 by uplink of type 1 with the kernel's congestion control"
        ]
    );
    assert_eq!(fake.asked.len(), asked);
}

/// Verifies: REQ-NET-811. Technique: state transition (a congestion
/// control the kernel cannot load: refused with it and taken without, as
/// a route added and as one replaced; refused both ways). Oracle: specification (the coordinator's ruling of
/// 2026-12-30 on the review's finding 1: the default route written without
/// `congctl`, the refusal told apart by its errno and by a second write
/// that succeeds, said; refused both ways, a refused write as any other).
#[test]
fn a_congestion_control_the_kernel_cannot_load_leaves_a_way_out_its_default_route() {
    let wanted_bbr = with_bbr();
    let defaults = |asked: &[Action]| {
        asked
            .iter()
            .map(|one| one.whole().to_string())
            .filter(|words| words.contains("0.0.0.0/0 in table 1001"))
            .collect::<Vec<_>>()
    };
    // Refused with it, taken without: the way out has its default, the
    // finding says the control and the kernel's words, and the next pass
    // writes nothing and asks the control no more.
    let mut fake = Fake::with_cards(&CARDS);
    fake.unloadable.insert(Congestion::BBR);
    let mut reconciler = Reconciler::new();
    let pass = looked(&mut fake, &mut reconciler, &wanted_bbr);
    assert!(pass.converged && pass.failed.is_empty(), "{pass:?}");
    assert_eq!(
        defaults(&fake.asked),
        [
            "adding the route to 0.0.0.0/0 in table 1001 by uplink with the congestion control \
             bbr",
            "adding the route to 0.0.0.0/0 in table 1001 by uplink",
        ]
    );
    assert_eq!(way_out_default(&fake).congestion, None);
    let found: Vec<String> = pass
        .findings
        .iter()
        .filter(|finding| matches!(finding, Finding::Congestion { .. }))
        .map(ToString::to_string)
        .collect();
    assert_eq!(found.len(), 1, "{:?}", pass.findings);
    assert!(
        found[0].starts_with("the kernel refuses the congestion control bbr on a route (")
            && found[0].contains("Unknown tcp congestion algorithm")
            && found[0].ends_with(
                "): the routes that name it are written with the kernel's default instead"
            ),
        "{found:?}"
    );
    let asked = fake.asked.len();
    let pass = after_change_to(&mut fake, &mut reconciler, &wanted_bbr);
    assert!(pass.findings.iter().any(|finding| matches!(
        finding,
        Finding::Congestion { control, .. } if *control == Congestion::BBR
    )));
    assert_eq!(fake.asked.len(), asked);
    // A default the kernel holds already without it, of atomos's: the
    // replacement that names it refused, the same replacement without it
    // taken -- the route as it was.
    let (mut fake, _) = converged();
    fake.unloadable.insert(Congestion::BBR);
    let before = way_out_default(&fake);
    let asked = fake.asked.len();
    let mut reconciler = Reconciler::new();
    let pass = looked(&mut fake, &mut reconciler, &wanted_bbr);
    assert!(pass.converged && pass.failed.is_empty(), "{pass:?}");
    assert_eq!(
        defaults(&fake.asked[asked..]),
        [
            "replacing the route to 0.0.0.0/0 in table 1001 by uplink with the congestion \
             control bbr",
            "replacing the route to 0.0.0.0/0 in table 1001 by uplink",
        ]
    );
    assert_eq!(way_out_default(&fake), before);
    // Refused both ways: a refused write as any other, the control's own
    // refusal said, nothing found of the control, and no default.
    let mut fake = Fake::with_cards(&CARDS);
    fake.unloadable.insert(Congestion::BBR);
    fake.refusing
        .insert("adding the route to 0.0.0.0/0 in table 1001 by uplink".to_owned());
    let mut reconciler = Reconciler::new();
    let pass = looked(&mut fake, &mut reconciler, &wanted_bbr);
    assert!(!pass.converged, "{pass:?}");
    assert_eq!(
        pass.failed
            .iter()
            .map(|(action, error)| (action.whole().to_string(), error.invalid()))
            .collect::<Vec<_>>(),
        [(
            "adding the route to 0.0.0.0/0 in table 1001 by uplink with the congestion control bbr"
                .to_owned(),
            true
        )]
    );
    assert!(
        !pass
            .findings
            .iter()
            .any(|finding| matches!(finding, Finding::Congestion { .. }))
    );
    assert!(
        !fake
            .held
            .routes
            .iter()
            .any(|route| route.table == 1001 && route.destination.length() == 0)
    );
}

/// One pass after another's change, towards `wanted`: it writes nothing,
/// and converges.
fn after_change_to(fake: &mut Fake, reconciler: &mut Reconciler, wanted: &Intended) -> Pass {
    let asked = fake.asked.len();
    let pass = looked(fake, reconciler, wanted);
    assert!(pass.converged, "{pass:?}");
    assert_eq!(fake.asked.len(), asked, "{:?}", &fake.asked[asked..]);
    pass
}

#[test]
fn every_radio_s_block_and_a_link_to_be_down_are_said_in_words() {
    // Partition: a block of every kind with no kind apart, one, two and
    // three; a link to be down in no master.
    let every = |apart: &[Kind]| {
        Planned::Radio(IntendedRadio {
            kind: Kind::All,
            blocked: true,
            apart: apart.to_vec(),
        })
        .to_string()
    };
    assert_eq!(every(&[]), "the soft block of every radio");
    assert_eq!(
        every(&[Kind::Wlan]),
        "the soft block of every radio but the Wi-Fi radios"
    );
    assert_eq!(
        every(&[Kind::Wlan, Kind::Bluetooth]),
        "the soft block of every radio but the Wi-Fi and the Bluetooth radios"
    );
    assert_eq!(
        every(&[Kind::Wlan, Kind::Bluetooth, Kind::Wwan]),
        "the soft block of every radio but the Wi-Fi, the Bluetooth and the mobile broadband \
         radios"
    );
    assert_eq!(
        Departure::State {
            up: false,
            until: None
        }
        .to_string(),
        "is to be down, and is up"
    );
}

/// Verifies: CONTRIBUTING §11e (a deviation has one type,
/// `atomos_status::Deviation`; the coordinator's ruling of 2026-12-28).
/// Technique: equivalence partitioning. Oracle: specification.
/// What departed is made the machine's one type of deviation, of the
/// network: named as the object is said, what it is to be and what it is
/// in words -- nothing where it is gone --, since when it is seen, medium.
#[test]
fn what_departed_is_the_machine_s_one_type_of_deviation() {
    let since = Timestamp::from_second(1_798_293_720).expect("a moment");
    let setting = Departed {
        planned: Planned::Setting(IntendedSetting {
            link: name("uplink"),
            setting: InetSetting::AcceptRedirects,
            value: 0,
        }),
        incarnation: Incarnation::default(),
        on: Some(name("uplink")),
        departure: Departure::Setting {
            wanted: 0,
            found: 1,
        },
    };
    assert_eq!(
        setting.deviation(since),
        Deviation {
            subject: Subject {
                kind: SubjectKind::Network,
                name: "the IPv4 setting accept_redirects of uplink".to_owned(),
            },
            wanted: Some(Value::Name("0".to_owned())),
            is: Some(Value::Name("1".to_owned())),
            since,
            origin: None,
            severity: Severity::Medium,
        }
    );
    let gone = Departed {
        departure: Departure::Gone,
        ..setting
    };
    let deviation = gone.deviation(since);
    assert_eq!(deviation.wanted, Some(Value::Name("there".to_owned())));
    assert_eq!(deviation.is, None);
}

/// Verifies: REQ-OBSERVE-394 (the deviation's part, coretech-r148's
/// finding 1 as left to leasequiet). Technique: equivalence partitioning,
/// with a breaker. Oracle: specification -- a departed address learnt on
/// another's network, and a route another replaced through its own router,
/// are each the machine's deviation named by their kind and their link,
/// with neither the address, the route's destination nor either router in
/// any of its words; their whole words, which the reconciler keeps, name
/// them all -- the breaker: what the deviation said before.
#[test]
fn a_departed_address_or_route_is_a_deviation_that_names_no_address() {
    let since = Timestamp::from_second(1_798_293_720).expect("a moment");
    let local = Prefix::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)), 24).expect("a prefix");
    let address = Departed {
        planned: Planned::Address(IntendedAddress {
            link: name("uplink"),
            local,
        }),
        incarnation: Incarnation::default(),
        on: Some(name("uplink")),
        departure: Departure::Gone,
    };
    let route = Departed {
        planned: Planned::Route(IntendedRoute {
            destination: Prefix::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 0)), 24)
                .expect("a prefix"),
            gateway: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))),
            link: name("uplink"),
            table: 1001,
            metric: 100,
            congestion: None,
        }),
        incarnation: Incarnation::default(),
        on: Some(name("uplink")),
        departure: Departure::Replaced {
            gateway: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 254))),
            link: Some("uplink".to_owned()),
            kind: UNICAST,
            congestion: None,
            controlled: false,
        },
    };
    let addresses = [
        "203.0.113.10",
        "198.51.100.0",
        "203.0.113.1",
        "203.0.113.254",
    ];
    let named = |value: &Option<Value>| match value {
        Some(Value::Name(name)) => name.clone(),
        None => String::new(),
        Some(other) => panic!("no name: {other:?}"),
    };
    let address_deviation = address.deviation(since);
    assert_eq!(address_deviation.subject.name, "an address on uplink");
    let route_deviation = route.deviation(since);
    assert_eq!(
        route_deviation.subject.name,
        "a route in table 1001 of metric 100 by uplink"
    );
    assert_eq!(
        named(&route_deviation.is),
        format!("replaced by one through a router by uplink of type {UNICAST}")
    );
    for deviation in [&address_deviation, &route_deviation] {
        assert_eq!(deviation.subject.kind, SubjectKind::Network);
        let said = format!(
            "{} {} {}",
            deviation.subject.name,
            named(&deviation.wanted),
            named(&deviation.is)
        );
        for one in addresses {
            assert!(!said.contains(one), "{one} in {said}");
        }
    }
    // Their text, too, names none of them.
    for departed in [&address, &route] {
        let said = departed.to_string();
        assert!(addresses.iter().all(|one| !said.contains(one)), "{said}");
    }
    // The breaker: their whole words, what the deviation was named by
    // before, name the address, the destination and both routers.
    let whole = format!("{} {}", address.whole(), route.whole());
    for one in addresses {
        assert!(whole.contains(one), "{one} not in {whole}");
    }
}
