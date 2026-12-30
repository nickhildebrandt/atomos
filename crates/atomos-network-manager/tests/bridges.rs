// SPDX-License-Identifier: Apache-2.0

//! A switch's bridge as the reconciler writes it (research
//! atomos-network-manager, sections 4.5 and 4.9, T3; roadmap M21.3 and
//! M5.42; REQ-NET-850): the bridge's filtering by VLAN, its own VLANs, and
//! each port's flags and VLANs, written once the port is the bridge's
//! member and before it is up; a second pass and a reconciler started anew
//! writing nothing, every index kept; a port's VLAN or flag another
//! changed said once and left (D-20261223-0659-5); a port whose protection
//! the kernel refuses never brought up; and, over arbitrary states the
//! kernel starts in, every port brought up only once it holds its
//! protection -- against the tests' own kernel, and against the kernel the
//! tests run on, read back by `bridge` and `ip`, the oracles.

mod common;

use std::collections::BTreeMap;

use atomos_netlink::route::{BridgePort, KernelKind, PortVlans, VlanMembership};
use atomos_network_manager::departure::Held;
use atomos_network_manager::intended::{Facts, Intended, IntendedVlans, intended};
use atomos_network_manager::kernel::{Action, Devices, Kernel, Subject};
use atomos_network_manager::model::{Enforcement, Kind, Object, objects};
use atomos_network_manager::profile::layer::Layer;
use atomos_network_manager::reconciler::{Asked, Reconciler, compare};
use atomos_network_plan::{
    Address, Addressing, Link, LinkKind, Network, OrderedPlan, Plan, Port, PortFlag, VlanId, Vlans,
    read,
};
use proptest::prelude::{any, prop_assert, prop_assert_eq, proptest};

use common::{
    Fake, JOINED, asked_at, bridge_says, guarded_kernel, ip, name, namespaced, prefix, ran, shown,
};

/// The write that sets the switch's bridge as planned: filtering by VLAN,
/// learning no link-local source.
const SET: &str = "setting the bridge sw's VLAN filtering on and its link-local learning off";

/// The switch's cards, each a port of its bridge.
const PORTS: [&str; 3] = ["p1", "p2", "p3"];

/// A VLAN that is a port's own: its untagged frames are of it, and leave
/// it untagged.
const UNTAGGED: VlanMembership = VlanMembership {
    pvid: true,
    untagged: true,
};

/// A VLAN a port carries tagged.
const TAGGED: VlanMembership = VlanMembership {
    pvid: false,
    untagged: false,
};

fn vlan(id: u16) -> VlanId {
    VlanId::try_from(id).expect("a VLAN id")
}

/// A switch's plan: three cards, ports of the bridge `sw`, which filters by
/// VLAN, learns no link-local source -- as a bridge of IEEE 802.1X ports
/// does -- and is itself a member of VLAN 10 untagged and 20 tagged, the
/// office's address on it. `p1` is VLAN 10's, carries 20 and 30 tagged and
/// is isolated; `p2` is VLAN 20's, locked, learning its sources as locked
/// (MAB) and floods nothing, joining 64 multicast groups at most; `p3` the
/// plan sets nothing of: no VLAN, the flags it joined with. Where not
/// `filtering`, the same switch filtering by no VLAN, and carrying none.
fn switch_plan(filtering: bool) -> OrderedPlan {
    let card = |text: &str, last: u8| Link {
        name: name(text),
        kind: common::wired(last),
        master: Some(name("sw")),
    };
    let mut plan = Plan {
        machine: "sw01".to_owned(),
        networks: vec![Network {
            name: name("office"),
            link: name("sw"),
            addressing: Addressing::Fixed,
            way_out: None,
            resolvers: Vec::new(),
        }],
        links: vec![
            card("p1", 11),
            card("p2", 12),
            card("p3", 13),
            Link {
                name: name("sw"),
                kind: LinkKind::Bridge {
                    vlan_filtering: true,
                    link_local_learning: false,
                    vlans: Vlans {
                        untagged: Some(vlan(10)),
                        tagged: vec![vlan(20)],
                    },
                    ports: vec![
                        Port {
                            link: name("p1"),
                            vlans: Vlans {
                                untagged: Some(vlan(10)),
                                tagged: vec![vlan(20), vlan(30)],
                            },
                            on: PortFlag::JOINED
                                .into_iter()
                                .chain([PortFlag::Isolated])
                                .collect(),
                            multicast_groups_most: 0,
                        },
                        Port {
                            link: name("p2"),
                            vlans: Vlans {
                                untagged: Some(vlan(20)),
                                tagged: Vec::new(),
                            },
                            on: [PortFlag::Learning, PortFlag::Locked, PortFlag::Mab].into(),
                            multicast_groups_most: 64,
                        },
                    ],
                },
                master: None,
            },
        ],
        addresses: vec![Address {
            link: name("sw"),
            local: prefix("192.168.30.1/24"),
        }],
        ..Plan::default()
    };
    if !filtering {
        for link in &mut plan.links {
            if let LinkKind::Bridge {
                vlan_filtering,
                vlans,
                ports,
                ..
            } = &mut link.kind
            {
                *vlan_filtering = false;
                *vlans = Vlans::default();
                for port in ports {
                    port.vlans = Vlans::default();
                }
            }
        }
    }
    read(plan.json().as_bytes())
        .and_then(Plan::ordered)
        .expect("a plan that holds together")
}

/// The switch's intended state; `contained`, on a machine whose cards are
/// the ends of virtual wire pairs, as the tests' namespaces have them.
fn wanted(contained: bool) -> Intended {
    intended(
        &switch_plan(true),
        &Layer::default(),
        &Facts {
            contained,
            ..Facts::default()
        },
    )
}

/// Each port's and the bridge's own VLANs as the plan has them, as the
/// kernel says them (IEEE 802.1Q: the port VLAN untagged, the rest tagged).
fn tables() -> [(&'static str, BTreeMap<u16, VlanMembership>); 4] {
    [
        (
            "p1",
            BTreeMap::from([(10, UNTAGGED), (20, TAGGED), (30, TAGGED)]),
        ),
        ("p2", BTreeMap::from([(20, UNTAGGED)])),
        ("p3", BTreeMap::new()),
        ("sw", BTreeMap::from([(10, UNTAGGED), (20, TAGGED)])),
    ]
}

/// Each port's flags as the plan has them, as the kernel says them.
fn flags() -> [(&'static str, BridgePort); 3] {
    [
        (
            "p1",
            BridgePort {
                isolated: Some(true),
                ..JOINED
            },
        ),
        (
            "p2",
            BridgePort {
                learning: Some(true),
                unicast_flood: Some(false),
                multicast_flood: Some(false),
                broadcast_flood: Some(false),
                locked: Some(true),
                mab: Some(true),
                multicast_groups_most: Some(64),
                ..JOINED
            },
        ),
        ("p3", JOINED),
    ]
}

/// Where in what `fake` was asked the first write of the kind `of` about
/// the link `link` is.
fn written_at(fake: &Fake, link: &str, of: fn(&Action) -> Option<&Subject>) -> Option<usize> {
    fake.asked
        .iter()
        .position(|action| of(action).is_some_and(|subject| subject.name == link))
}

/// The port a write of a port's flags is about.
fn flags_written(action: &Action) -> Option<&Subject> {
    match action {
        Action::Flag { link, .. } => Some(link),
        _ => None,
    }
}

/// The link a write of VLANs is about.
fn tabled(action: &Action) -> Option<&Subject> {
    match action {
        Action::Vlans { link, .. } => Some(link),
        _ => None,
    }
}

/// Verifies: REQ-NET-850, REQ-NET-664. Technique: state-transition. Oracle:
/// specification (research section 4.9, T3 (c): a port's flags and VLANs
/// once it is a member and before it is up; IEEE 802.1Q for the tables).
/// From cards alone, one pass makes the bridge filtering by VLAN with its
/// own VLANs, and each port a member, its flags and VLANs as planned before
/// it is up; a port the plan sets nothing of carries no VLAN and keeps the
/// flags it joined with, with nothing written. A second pass and a
/// reconciler started anew write nothing, and every link keeps its index.
#[test]
fn a_switch_s_ports_are_protected_before_they_are_up_and_nothing_is_written_again() {
    let mut fake = Fake::with_cards(&PORTS);
    let mut reconciler = Reconciler::new();
    let pass = reconciler.pass(&mut fake, &wanted(false)).expect("a pass");
    assert!(pass.converged, "{pass:?}");
    assert_eq!(pass.failed.len(), 0);
    let bridge = fake.held.link("sw").expect("the bridge");
    assert_eq!(
        bridge.kind,
        KernelKind::Bridge {
            vlan_filtering: Some(true),
            link_local_learning: Some(false),
        }
    );
    for (link, table) in tables() {
        let index = fake.indices()[link];
        assert_eq!(fake.held.vlans_of(index), table, "{link}");
        let up = asked_at(&fake, &format!("setting {link} up"));
        if table.is_empty() {
            assert_eq!(written_at(&fake, link, tabled), None, "{link}");
        } else {
            assert!(
                written_at(&fake, link, tabled).expect("its VLANs") < up,
                "{link}"
            );
        }
    }
    for (link, port) in flags() {
        assert_eq!(
            fake.held.link(link).and_then(|found| found.port),
            Some(port)
        );
        let up = asked_at(&fake, &format!("setting {link} up"));
        assert!(asked_at(&fake, &format!("making {link} a member of sw")) < up);
        if port == JOINED {
            assert_eq!(written_at(&fake, link, flags_written), None, "{link}");
        } else {
            assert!(
                written_at(&fake, link, flags_written).expect("its flags") < up,
                "{link}"
            );
        }
    }
    let indices = fake.indices();
    fake.asked.clear();
    let again = reconciler.pass(&mut fake, &wanted(false)).expect("a pass");
    assert!(again.converged, "{again:?}");
    assert_eq!(again.applied, Vec::new());
    let anew = Reconciler::new()
        .pass(&mut fake, &wanted(false))
        .expect("a pass");
    assert!(anew.converged, "{anew:?}");
    assert_eq!(anew.applied, Vec::new());
    assert_eq!(fake.indices(), indices);
}

/// Verifies: REQ-NET-850. Technique: state-transition. Oracle:
/// specification (research section 4.5: the reconciler the one writer; a
/// bridge another made is set, never made again).
/// A bridge another made, filtering by no VLAN and giving its ports VLAN 1
/// as they join: adopted, its filtering turned on before its ports are up,
/// and VLAN 1 taken from each port before the VLANs it is to carry are
/// written; a bridge that is not to filter keeps no VLAN of the plan's.
#[test]
fn a_bridge_another_made_is_set_as_planned_its_ports_tightened_first() {
    let mut fake = Fake::with_cards(&PORTS);
    let sw = fake.add(
        "sw",
        KernelKind::Bridge {
            vlan_filtering: Some(false),
            link_local_learning: Some(true),
        },
        None,
    );
    for port in PORTS {
        let index = fake.indices()[port];
        if let Some(found) = fake.held.links.iter_mut().find(|link| link.index == index) {
            found.master = Some(sw);
            found.port = Some(JOINED);
        }
        fake.held.vlans.push(PortVlans {
            index,
            vlans: BTreeMap::from([(1, UNTAGGED)]),
        });
    }
    let pass = Reconciler::new()
        .pass(&mut fake, &wanted(false))
        .expect("a pass");
    assert!(pass.converged, "{pass:?}");
    assert_eq!(fake.indices()["sw"], sw, "never made again");
    let filtered = asked_at(&fake, SET);
    for (link, table) in tables().into_iter().take(PORTS.len()) {
        let up = asked_at(&fake, &format!("setting {link} up"));
        let taken = asked_at(&fake, &format!("taking the port {link} out of the VLAN 1"));
        assert!(filtered < up && taken < up, "{link}");
        if !table.is_empty() {
            assert!(taken < written_at(&fake, link, tabled).expect("its VLANs"));
        }
        assert_eq!(fake.held.vlans_of(fake.indices()[link]), table, "{link}");
    }
    // Not to filter: the filtering turned off, and no VLAN derived or
    // written.
    let plain = intended(&switch_plan(false), &Layer::default(), &Facts::default());
    assert!(plain.filtering.iter().all(|bridge| !bridge.vlan_filtering));
    assert_eq!(plain.vlans, Vec::new());
    let mut fake = Fake::with_cards(&PORTS);
    let pass = Reconciler::new().pass(&mut fake, &plain).expect("a pass");
    assert!(pass.converged, "{pass:?}");
    assert_eq!(
        fake.held.link("sw").map(|bridge| bridge.kind.clone()),
        Some(KernelKind::Bridge {
            vlan_filtering: Some(false),
            link_local_learning: Some(false),
        })
    );
    assert!(fake.held.vlans.iter().all(|port| port.vlans.is_empty()));
    // A kernel that says nothing of the bridge's options, nor of one port's
    // flags: nothing to compare them with, and nothing written of them; the
    // rest of the switch as planned.
    let mut fake = Fake::with_cards(&PORTS);
    let sw = fake.add(
        "sw",
        KernelKind::Bridge {
            vlan_filtering: None,
            link_local_learning: None,
        },
        None,
    );
    for port in PORTS {
        let index = fake.indices()[port];
        if let Some(found) = fake.held.links.iter_mut().find(|link| link.index == index) {
            found.master = Some(sw);
            found.port = (port != "p3").then_some(JOINED);
        }
    }
    let pass = Reconciler::new()
        .pass(&mut fake, &wanted(false))
        .expect("a pass");
    assert_eq!(pass.failed.len(), 0, "{pass:?}");
    assert!(!fake.asked.iter().any(|action| action.to_string() == SET));
    assert_eq!(written_at(&fake, "p3", flags_written), None);
    for link in ["p1", "p2"] {
        let up = asked_at(&fake, &format!("setting {link} up"));
        let flagged = written_at(&fake, link, flags_written).expect("its flags");
        assert!(flagged < up, "{link}");
    }
}

/// Verifies: REQ-NET-850, REQ-NET-667. Technique: state-transition.
/// Oracle: specification (D-20261223-0659-5: a change by hand is allowed,
/// said, never written back; a start writes the plan).
/// A port's VLAN made its own by another -- `bridge vlan add dev p1 vid 30
/// pvid untagged` -- and its isolation turned off -- `ip link set dev p1
/// type bridge_slave isolated off` --, another port's VLAN taken away,
/// the bridge's own VLAN 10 left tagged and its learning of link-local
/// sources turned on, after the kernel held each as planned: each a
/// departure said once as it begins, in words, over two passes, and
/// nothing written; the model's links say each; a reconciler started anew
/// writes the plan again.
#[test]
fn a_port_s_vlan_or_flag_changed_behind_the_reconciler_is_said_once_and_left() {
    let mut fake = Fake::with_cards(&PORTS);
    let mut reconciler = Reconciler::new();
    let pass = reconciler.pass(&mut fake, &wanted(false)).expect("a pass");
    assert!(pass.converged, "{pass:?}");
    let [p1, p2, sw] = changed_behind(&mut fake);
    fake.asked.clear();
    for round in 0..2 {
        let pass = reconciler.pass(&mut fake, &wanted(false)).expect("a pass");
        assert!(pass.converged, "{pass:?}");
        assert_eq!(pass.applied, Vec::new());
        let mut departed: Vec<String> = pass
            .departures
            .iter()
            .flat_map(|departure| &departure.departed)
            .map(ToString::to_string)
            .collect();
        departed.sort();
        assert_eq!(
            departed,
            [
                "the VLAN filtering and link-local learning of the bridge sw is to be \
                 no_linklocal_learn on, and is no_linklocal_learn off",
                "the VLANs of the port p1 of the bridge sw is to be 10 untagged and 20, 30 \
                 tagged, and is 10 leaving it untagged, not its port VLAN, 20 tagged, 30 \
                 untagged",
                "the VLANs of the port p2 of the bridge sw is to be 20 untagged, and is no VLAN",
                "the flags of the port p1 of the bridge sw is to be isolated on, and is \
                 isolated off",
                "the own VLANs of the bridge sw is to be 10 untagged and 20 tagged, and is 10 \
                 its port VLAN, leaving it tagged, 20 tagged",
            ]
        );
        assert_eq!(pass.begun.len(), if round == 0 { 5 } else { 0 });
    }
    assert_eq!(fake.asked, Vec::new());
    // The model says each on its link: the bridge's own, and its port's.
    assert_eq!(
        departures_in_model(&mut fake, &reconciler, "sw"),
        [
            "the VLAN filtering and link-local learning of the bridge sw is to be \
             no_linklocal_learn on, and is no_linklocal_learn off",
            "the own VLANs of the bridge sw is to be 10 untagged and 20 tagged, and is 10 its \
             port VLAN, leaving it tagged, 20 tagged",
        ]
    );
    assert_eq!(departures_in_model(&mut fake, &reconciler, "p1").len(), 2);
    let anew = Reconciler::new()
        .pass(&mut fake, &wanted(false))
        .expect("a pass");
    assert!(anew.converged, "{anew:?}");
    assert_eq!(fake.held.vlans_of(p1), tables()[0].1);
    assert_eq!(fake.held.vlans_of(p2), tables()[1].1);
    assert_eq!(fake.held.vlans_of(sw), tables()[3].1);
    assert_eq!(
        fake.held.link("p1").and_then(|link| link.port),
        Some(flags()[0].1)
    );
}

/// The switch `fake` holds as planned, changed behind the reconciler: the
/// port VLAN of `p1` moved and its isolation off, `p2`'s VLAN taken away,
/// the bridge's own VLAN 10 left tagged and its link-local learning on.
/// The indices of `p1`, `p2` and the bridge.
fn changed_behind(fake: &mut Fake) -> [u32; 3] {
    let [p1, p2, sw] = ["p1", "p2", "sw"].map(|link| fake.indices()[link]);
    // The kernel moves the port VLAN; VLAN 10 keeps leaving untagged.
    for port in &mut fake.held.vlans {
        if port.index == p2 {
            port.vlans.clear();
        }
        if port.index == sw {
            port.vlans = BTreeMap::from([
                (
                    10,
                    VlanMembership {
                        pvid: true,
                        untagged: false,
                    },
                ),
                (20, TAGGED),
            ]);
        }
        if port.index == p1 {
            port.vlans = BTreeMap::from([
                (
                    10,
                    VlanMembership {
                        pvid: false,
                        untagged: true,
                    },
                ),
                (20, TAGGED),
                (30, UNTAGGED),
            ]);
        }
    }
    if let Some(port) = fake
        .held
        .links
        .iter_mut()
        .find(|link| link.index == p1)
        .and_then(|link| link.port.as_mut())
    {
        port.isolated = Some(false);
    }
    if let Some(bridge) = fake.held.links.iter_mut().find(|link| link.index == sw) {
        bridge.kind = KernelKind::Bridge {
            vlan_filtering: Some(true),
            link_local_learning: Some(true),
        };
    }
    [p1, p2, sw]
}

/// The departures the model's link `name` says, in order, as `fake` holds
/// the switch after `reconciler`'s passes.
fn departures_in_model(fake: &mut Fake, reconciler: &Reconciler, name: &str) -> Vec<String> {
    let observed = fake.observe().expect("the kernel");
    let objects = objects(
        &switch_plan(true),
        (&wanted(false), &observed, &Devices::default(), reconciler),
        &Facts::default(),
        &Enforcement::default(),
    );
    let Some(Object::Link(link)) = objects.get(&(Kind::Link, name.to_owned())) else {
        return Vec::new();
    };
    let mut departures = link.departures.clone();
    departures.sort();
    departures
}

/// Verifies: REQ-NET-850. Technique: exhaustive. Oracle: specification
/// (IEEE 802.1Q; `bridge vlan`'s `pvid` and `untagged`).
/// Every membership of a VLAN a write asks for is said in its words: as the
/// port's VLAN or not, leaving it tagged or not.
#[test]
fn every_membership_a_vlan_write_asks_for_is_said_in_words() {
    let action = Action::Vlans {
        link: Subject {
            index: 3,
            name: "p1".to_owned(),
        },
        vlans: BTreeMap::from([
            (10, UNTAGGED),
            (20, TAGGED),
            (
                30,
                VlanMembership {
                    pvid: true,
                    untagged: false,
                },
            ),
            (
                40,
                VlanMembership {
                    pvid: false,
                    untagged: true,
                },
            ),
        ]),
        own: false,
    };
    assert_eq!(
        action.to_string(),
        "making the port p1 a member of the VLAN 10 untagged, its port VLAN, 20 tagged, 30, its \
         port VLAN, leaving it tagged, 40 untagged, not its port VLAN"
    );
}

/// Verifies: REQ-NET-850, REQ-NET-671. Technique: state-transition, fault
/// injection. Oracle: specification (research section 4.9: no link is up
/// before its protection, invariant S).
/// A port whose flags, or whose VLANs, the kernel refuses is never brought
/// up in the pass, and the pass does not converge; the other ports come
/// up as planned.
#[test]
fn a_port_whose_flags_or_vlans_are_refused_is_never_brought_up() {
    let wanted = wanted(false);
    let p1 = wanted
        .ports
        .iter()
        .find(|port| port.link.word() == "p1")
        .expect("p1's flags");
    let table = wanted
        .vlans
        .iter()
        .find(|vlans| vlans.link.word() == "p1")
        .expect("p1's VLANs");
    let subject = Subject {
        index: 2,
        name: "p1".to_owned(),
    };
    for refused in [
        Action::Flag {
            link: subject.clone(),
            flags: p1.flags(),
        },
        Action::Vlans {
            link: subject.clone(),
            vlans: table.table(),
            own: false,
        },
    ] {
        let mut fake = Fake::with_cards(&PORTS);
        fake.refusing.insert(refused.to_string());
        let pass = Reconciler::new().pass(&mut fake, &wanted).expect("a pass");
        assert!(!pass.converged, "{refused}");
        assert_eq!(pass.failed.len(), 1, "{refused}");
        assert!(
            !fake
                .asked
                .iter()
                .any(|action| action.to_string() == "setting p1 up"),
            "{refused}"
        );
        for port in ["p2", "p3"] {
            asked_at(&fake, &format!("setting {port} up"));
        }
    }
}

/// Verifies: REQ-NET-850, REQ-NET-671. Technique: state-transition, fault
/// injection. Oracle: specification (research section 4.9: no link is up
/// before its protection).
/// A bridge another made that filters by no VLAN, whose filtering the
/// kernel refuses to turn on -- as a switch's driver may --: none of its
/// ports is written on or brought up in the pass, which does not converge;
/// a port joins it down, and VLAN 1, which such a bridge gives a port as it
/// joins, is never carried up.
#[test]
fn the_ports_of_a_bridge_whose_filtering_is_refused_are_never_brought_up() {
    let mut fake = Fake::with_cards(&PORTS);
    fake.add(
        "sw",
        KernelKind::Bridge {
            vlan_filtering: Some(false),
            link_local_learning: Some(true),
        },
        None,
    );
    fake.refusing.insert(SET.to_owned());
    let mut reconciler = Reconciler::new();
    for _ in 0..2 {
        let pass = reconciler.pass(&mut fake, &wanted(false)).expect("a pass");
        assert!(!pass.converged, "{pass:?}");
        assert_eq!(pass.failed.len(), 1, "{:?}", pass.failed);
    }
    for port in PORTS {
        let found = fake.held.link(port).expect("the card");
        assert!(!found.up, "{port} up on a bridge that does not filter");
        assert!(written_at(&fake, port, flags_written).is_none(), "{port}");
        assert!(written_at(&fake, port, tabled).is_none(), "{port}");
    }
    // Taken at last: each port tightened -- VLAN 1 taken away -- before it
    // is up.
    fake.refusing.clear();
    let pass = reconciler.pass(&mut fake, &wanted(false)).expect("a pass");
    assert!(pass.converged, "{pass:?}");
    for (link, table) in tables().into_iter().take(PORTS.len()) {
        let up = asked_at(&fake, &format!("setting {link} up"));
        assert!(
            asked_at(&fake, &format!("taking the port {link} out of the VLAN 1")) < up,
            "{link}"
        );
        assert_eq!(fake.held.vlans_of(fake.indices()[link]), table, "{link}");
    }
}

/// Whether, the writes `asked` made again one by one on `kernel`, each port
/// of the switch joins its bridge down, and is brought up only where its
/// bridge filters as planned and it holds its flags and VLANs as `wanted`
/// has them (research section 4.9, T3 before T5).
fn ports_protected_at_every_step(mut kernel: Fake, asked: &[Action], wanted: &Intended) -> bool {
    asked.iter().all(|action| {
        // A port joins its bridge down: it forwards nothing with the flags
        // it joins with.
        if let Action::Enslave {
            link,
            master: Some(_),
        } = action
            && kernel.held.link(&link.name).is_some_and(|found| found.up)
        {
            return false;
        }
        let _taken = Kernel::apply(&mut kernel, action);
        let Action::SetUp { link, up: true } = action else {
            return true;
        };
        let Some(port) = wanted
            .ports
            .iter()
            .find(|port| port.link.word() == link.name)
        else {
            return true;
        };
        let found = kernel.held.link(&link.name);
        let filtering = wanted.filtering.iter().all(|bridge| {
            kernel
                .held
                .link(bridge.bridge.word())
                .map(|found| found.kind.clone())
                == Some(KernelKind::Bridge {
                    vlan_filtering: Some(bridge.vlan_filtering),
                    link_local_learning: Some(bridge.link_local_learning),
                })
        });
        let table = wanted
            .vlans
            .iter()
            .find(|vlans| vlans.link == port.link)
            .map_or_else(BTreeMap::new, IntendedVlans::table);
        filtering
            && found.and_then(|found| found.port) == Some(port.flags())
            && found.map(|found| kernel.held.vlans_of(found.index)) == Some(table)
    })
}

/// Verifies: REQ-NET-850. Technique: state-transition. Oracle:
/// specification (research section 4.9, T3 before T5).
/// The oracle of the property below is a breaker's: the writes of a pass
/// from cards alone hold it; with a port's up moved before its flags, or
/// before its VLANs, it fails.
#[test]
fn the_order_s_oracle_fails_a_port_brought_up_before_its_protection() {
    let wanted = wanted(false);
    let mut fake = Fake::with_cards(&PORTS);
    let started = fake.clone();
    Reconciler::new().pass(&mut fake, &wanted).expect("a pass");
    let asked = fake.asked.clone();
    assert!(ports_protected_at_every_step(
        started.clone(),
        &asked,
        &wanted
    ));
    for (link, of) in [
        ("p1", flags_written as fn(&Action) -> Option<&Subject>),
        ("p1", tabled),
        ("p2", tabled),
    ] {
        let mut early = asked.clone();
        let protection = written_at(&fake, link, of).expect("its protection");
        let up = asked_at(&fake, &format!("setting {link} up"));
        let raised = early.remove(up);
        early.insert(protection, raised);
        assert!(
            !ports_protected_at_every_step(started.clone(), &early, &wanted),
            "{link} up before its protection"
        );
    }
}

/// A switch's kernel some of the way to its plan: the bridge there or
/// not, filtering or not, learning link-local sources or not, up or not; each port in it or not, up or not,
/// with the flags `flags` says -- a bit a flag, MAB only where the port is
/// locked and learns, as the kernel holds it -- and the VLANs `tables` says
/// for each port and the bridge, one port VLAN at most.
fn switch_partway(
    bridge: (bool, bool, bool, bool),
    ports: &[(bool, bool, u16)],
    tables: &[Vec<(u16, bool, bool)>],
) -> Fake {
    let (made, filtering, learning, up) = bridge;
    let mut fake = Fake::with_cards(&PORTS);
    let sw = made.then(|| {
        fake.add(
            "sw",
            KernelKind::Bridge {
                vlan_filtering: Some(filtering),
                link_local_learning: Some(learning),
            },
            None,
        )
    });
    let table = |index: u32, said: &[(u16, bool, bool)]| {
        let mut vlans = BTreeMap::new();
        let mut owned = false;
        for (vid, pvid, untagged) in said {
            let pvid = *pvid && !owned;
            owned |= pvid;
            vlans.insert(
                *vid,
                VlanMembership {
                    pvid,
                    untagged: *untagged,
                },
            );
        }
        PortVlans { index, vlans }
    };
    let mut held = Vec::new();
    for (place, (port, (member, raised, bits))) in PORTS.iter().zip(ports).enumerate() {
        let index = fake.indices()[*port];
        let bit = |at: u16| Some(bits & (1 << at) != 0);
        let mut flags = BridgePort {
            learning: bit(0),
            unicast_flood: bit(1),
            multicast_flood: bit(2),
            broadcast_flood: bit(3),
            isolated: bit(4),
            locked: bit(5),
            mab: bit(6),
            neighbour_suppression: bit(7),
            multicast_groups_most: Some(u32::from(bits >> 9)),
            fast_leave: bit(8),
        };
        if flags.locked != Some(true) || flags.learning != Some(true) {
            flags.mab = Some(false);
        }
        let member = sw.filter(|_| *member);
        if let Some(found) = fake.held.links.iter_mut().find(|link| link.index == index) {
            found.master = member;
            found.port = member.map(|_| flags);
            found.up = *raised;
        }
        if member.is_some() {
            held.push(table(index, &tables[place]));
        }
    }
    if let Some(sw) = sw {
        held.push(table(sw, &tables[PORTS.len()]));
        if let Some(found) = fake.held.links.iter_mut().find(|link| link.index == sw) {
            found.up = up;
        }
    }
    fake.held.vlans = held;
    fake
}

proptest! {
    // Each case makes two passes of some thirty writes at most; a hundred
    // cases cover the bridge and its three ports in and out, up and down,
    // with any flags and tables, many times over.
    #![proptest_config(atomos_testkit::properties::with_cases(100))]

    /// Verifies: REQ-NET-850, REQ-NET-664. Technique: property. Oracle:
    /// invariant (research section 4.9, invariant S: no port up before
    /// its protection; a converged kernel written nothing more).
    #[test]
    fn from_any_state_the_switch_converges_with_every_port_protected_before_it_is_up(
        bridge in (any::<bool>(), any::<bool>(), any::<bool>(), any::<bool>()),
        ports in proptest::collection::vec((any::<bool>(), any::<bool>(), any::<u16>()), 3),
        held in proptest::collection::vec(
            proptest::collection::vec((1u16..=40, any::<bool>(), any::<bool>()), 0..6),
            4,
        ),
    ) {
        let wanted = wanted(false);
        let mut fake = switch_partway(bridge, &ports, &held);
        let before = fake.indices();
        let started = fake.clone();
        let mut reconciler = Reconciler::new();
        let pass = reconciler.pass(&mut fake, &wanted).expect("a pass");
        prop_assert!(pass.converged, "{:?}", pass);
        prop_assert_eq!(pass.failed.len(), 0, "{:?}", pass);
        prop_assert!(ports_protected_at_every_step(started, &fake.asked, &wanted));
        for (name, index) in before {
            prop_assert_eq!(fake.indices()[&name], index, "{} made again", name);
        }
        for (link, table) in tables() {
            prop_assert_eq!(fake.held.vlans_of(fake.indices()[link]), table, "{}", link);
        }
        let again = reconciler.pass(&mut fake, &wanted).expect("a pass");
        prop_assert!(again.converged);
        prop_assert_eq!(again.applied, Vec::new());
        prop_assert!(
            compare(&wanted, &fake.held, &fake.devices, true, (&Held::new(), &Asked::new()))
                .settled()
        );
    }
}

/// Each link's index by its name, as `ip -json link show` says them.
fn indices() -> BTreeMap<String, u64> {
    shown(&["link", "show"])
        .iter()
        .map(|link| {
            (
                link["ifname"].as_str().expect("a name").to_owned(),
                link["ifindex"].as_u64().expect("an index"),
            )
        })
        .collect()
}

/// The value of `key` among the bridge's port data `ip -json -details`
/// says of `link`.
fn slave_data(link: &str, key: &str) -> atomos_json::Value {
    shown(&["link", "show", "dev", link])[0]["linkinfo"]["info_slave_data"][key].clone()
}

/// Verifies: REQ-NET-850, REQ-NET-664, REQ-NET-667. Technique: scenario,
/// state-transition. Oracle: observation (`bridge -json vlan show`, `ip
/// -json -details link show`).
/// On the kernel the tests run on, in a namespace of the test's own, from
/// three cards alone: the bridge filtering by VLAN, its own VLANs and each
/// port's, and each port's flags, as `bridge` and `ip` read them, each
/// written before its port is up; a second pass and a reconciler started
/// anew write nothing, and every link keeps its index; a port's VLAN and
/// flag changed by hand are said and never written back.
#[test]
fn a_switch_is_made_on_the_kernel_as_bridge_and_ip_read_it() {
    namespaced(
        "a_switch_is_made_on_the_kernel_as_bridge_and_ip_read_it",
        || {
            ip(&["link", "set", "lo", "up"]);
            for card in PORTS {
                let peer = format!("{card}_peer");
                ip(&["link", "add", card, "type", "veth", "peer", "name", &peer]);
                ip(&["link", "set", &peer, "up"]);
            }
            let wanted = wanted(true);
            let mut kernel = guarded_kernel();
            let mut reconciler = Reconciler::new();
            let pass = reconciler.pass(&mut kernel, &wanted).expect("a pass");
            assert!(pass.converged, "{pass:?}");
            let at = |words: &str| {
                pass.applied
                    .iter()
                    .position(|action| action.to_string() == words)
                    .unwrap_or_else(|| panic!("never asked: {words}"))
            };
            for (link, table) in tables() {
                assert_eq!(bridge_says(link), table, "{link}");
                let up = at(&format!("setting {link} up"));
                let written = pass
                    .applied
                    .iter()
                    .position(|action| tabled(action).is_some_and(|subject| subject.name == link));
                if !table.is_empty() {
                    assert!(written.expect("its VLANs") < up, "{link}");
                }
            }
            let options = shown(&["link", "show", "dev", "sw"])[0]["linkinfo"]["info_data"].clone();
            assert_eq!(options["vlan_filtering"].as_u64(), Some(1));
            assert_eq!(options["no_linklocal_learn"].as_u64(), Some(1));
            for (link, isolated, locked, mab, flood) in [
                ("p1", true, false, false, true),
                ("p2", false, true, true, false),
                ("p3", false, false, false, true),
            ] {
                assert_eq!(
                    slave_data(link, "isolated").as_bool(),
                    Some(isolated),
                    "{link}"
                );
                assert_eq!(slave_data(link, "locked").as_bool(), Some(locked), "{link}");
                assert_eq!(slave_data(link, "mab").as_bool(), Some(mab), "{link}");
                assert_eq!(slave_data(link, "flood").as_bool(), Some(flood), "{link}");
                assert_eq!(slave_data(link, "learning").as_bool(), Some(true), "{link}");
            }
            let before = indices();
            let again = reconciler.pass(&mut kernel, &wanted).expect("a pass");
            assert!(again.converged, "{again:?}");
            assert_eq!(again.applied, Vec::new());
            let anew = Reconciler::new()
                .pass(&mut kernel, &wanted)
                .expect("a pass");
            assert!(anew.converged, "{anew:?}");
            assert_eq!(anew.applied, Vec::new());
            assert_eq!(indices(), before);
            changed_by_hand(&mut reconciler, &mut kernel, &wanted);
        },
    );
}

/// On the kernel the tests run on, the switch `reconciler` holds changed
/// by hand -- p1's port VLAN moved, p1 no longer isolated, the bridge
/// learning link-local sources again --: each a departure said over two
/// passes, and nothing written back.
fn changed_by_hand(reconciler: &mut Reconciler, kernel: &mut dyn Kernel, wanted: &Intended) {
    ran(
        "bridge",
        &["vlan", "add", "dev", "p1", "vid", "30", "pvid", "untagged"],
    );
    ip(&[
        "link",
        "set",
        "dev",
        "p1",
        "type",
        "bridge_slave",
        "isolated",
        "off",
    ]);
    ip(&[
        "link",
        "set",
        "dev",
        "sw",
        "type",
        "bridge",
        "no_linklocal_learn",
        "0",
    ]);
    for _ in 0..2 {
        let pass = reconciler.pass(kernel, wanted).expect("a pass");
        assert!(pass.converged, "{pass:?}");
        assert_eq!(pass.applied, Vec::new());
        let mut departed: Vec<String> = pass
            .departures
            .iter()
            .flat_map(|departure| &departure.departed)
            .map(|departed| departed.planned.to_string())
            .collect();
        departed.sort();
        assert_eq!(
            departed,
            [
                "the VLAN filtering and link-local learning of the bridge sw",
                "the VLANs of the port p1 of the bridge sw",
                "the flags of the port p1 of the bridge sw",
            ]
        );
    }
    assert_eq!(bridge_says("p1").get(&30), Some(&UNTAGGED));
    assert_eq!(slave_data("p1", "isolated").as_bool(), Some(false));
    let options = shown(&["link", "show", "dev", "sw"])[0]["linkinfo"]["info_data"].clone();
    assert_eq!(options["no_linklocal_learn"].as_u64(), Some(0));
}
