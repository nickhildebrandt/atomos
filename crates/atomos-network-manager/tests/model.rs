// SPDX-License-Identifier: Apache-2.0

//! The model: its kinds and keys by their words; every object a
//! transaction leaves it with, computed from the plan, the intended state,
//! what the kernel has, the facts and the enforcement -- each link's state
//! as the reconciler compares it, each network configured or not, the
//! layers' objects as they were given --; a generation per transaction that
//! changed anything, its changes whole objects and the keys taken away, in
//! the order of their keys; what each object keeps of the transactions
//! that changed it, and the model of the transactions, both bounded; and
//! the model as JSON and back.

mod common;

use std::collections::{BTreeMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr};

use atomos_json::json;
use atomos_netlink::route::{
    InetSetting, KernelAddress, KernelKind, KernelLink, KernelRoute, Observed, OperationalState,
    UNICAST,
};
use atomos_network_manager::hosting::reply::{Neighbour, NeighbourKey};
use atomos_network_manager::intended::{Facts, Hardware, LeaseRoute, Served, intended};
use atomos_network_manager::kernel::{Devices, Kernel, MAIN};
use atomos_network_manager::model::{
    CAUSES, Cause, CauseKind, Causes, Change, Delta, Enforced, Enforcement, EnforcementObject,
    Entry, HISTORY, Key, Kind, LearntRouteObject, LeaseObject, LeaseRouteObject, LinkObject,
    LinkState, Model, NeighbourObject, NetworkAddressing, NetworkObject, Object, RadioObject,
    ServedLeaseObject, Transaction, Uncaused, Unkind, configured, enforcement_key,
    learnt_route_key, neighbour_key, objects, served_key,
};
use atomos_network_manager::profile::layer::{Change as LayerChange, Layer};
use atomos_network_manager::reconciler::Reconciler;
use atomos_network_manager::wifi::rfkill::{Event, Kind as Radio, Operation};
use atomos_network_plan::{Addressing, Link, LinkKind, Network};

use common::{
    CARDS, Fake, converged, feature_bit, features, gateway, leased, made_configuration, name,
    named, prefix,
};

#[test]
fn a_kind_is_named_by_its_word_and_read_back() {
    let words = Kind::ALL.map(Kind::word);
    assert_eq!(
        words,
        [
            "network",
            "link",
            "lease",
            "servedLease",
            "enforcement",
            "learntRoute",
            "neighbour",
            "radio"
        ]
    );
    for kind in Kind::ALL {
        assert_eq!(kind.word().parse::<Kind>(), Ok(kind));
        // serde names it by the same word.
        assert_eq!(
            atomos_json::to_value(kind).expect("json"),
            json!(kind.word())
        );
    }
    let unkind = "links".parse::<Kind>().expect_err("no kind");
    assert_eq!(unkind, Unkind("links".to_owned()));
    assert_eq!(
        unkind.to_string(),
        "\"links\" names no kind of the model's objects"
    );
}

#[test]
fn an_object_s_key_is_of_its_parts() {
    assert_eq!(
        served_key("lan", Ipv4Addr::new(192, 168, 10, 50)),
        "lan/192.168.10.50"
    );
    assert_eq!(
        enforcement_key("respond.quarantined", prefix("192.168.10.66/32")),
        "respond.quarantined/192.168.10.66/32"
    );
    assert_eq!(
        learnt_route_key("uplink", prefix("10.5.0.0/16"), 100),
        "uplink/10.5.0.0/16/100"
    );
}

#[test]
fn a_cause_says_what_and_by_whom() {
    let said = [
        (CauseKind::Start, "the start"),
        (CauseKind::Kernel, "the kernel's announcement"),
        (CauseKind::Retry, "a retry"),
        (CauseKind::Fact, "a fact"),
        (CauseKind::Request, "a request"),
        (CauseKind::Expiry, "an expiry"),
        (CauseKind::HoldDown, "a hold-down's end"),
    ];
    for (kind, words) in said {
        assert_eq!(Cause::of(kind).to_string(), words);
        assert_eq!(Cause::of(kind).from, None);
    }
    let cause = Cause::from(CauseKind::Fact, "atomos-kea-leases");
    assert_eq!(cause.from.as_deref(), Some("atomos-kea-leases"));
    assert_eq!(cause.to_string(), "a fact of atomos-kea-leases");
    assert_eq!(
        atomos_json::to_value(&cause).expect("json"),
        json!({ "kind": "fact", "from": "atomos-kea-leases" })
    );
}

/// Verifies: REQ-OBSERVE-287. Technique: partition, boundary. Oracle:
/// specification.
///
/// A transaction's causes are one at least, each once, in the order of
/// their kinds and who made them, said one after another; a kept model
/// whose transaction names none does not read.
#[test]
fn a_transaction_s_causes_are_one_at_least_each_once_in_order() {
    assert_eq!(Causes::of(Vec::new()), None);
    let causes = Causes::of([
        Cause::from(CauseKind::Request, "atomos-respond"),
        Cause::of(CauseKind::Expiry),
        Cause::from(CauseKind::Fact, "atomos-kea-leases"),
        Cause::from(CauseKind::Request, "atomos-respond"),
    ])
    .expect("causes");
    assert_eq!(
        causes.iter().cloned().collect::<Vec<_>>(),
        [
            Cause::from(CauseKind::Fact, "atomos-kea-leases"),
            Cause::from(CauseKind::Request, "atomos-respond"),
            Cause::of(CauseKind::Expiry),
        ]
    );
    assert_eq!(
        causes.to_string(),
        "a fact of atomos-kea-leases, a request of atomos-respond and an expiry"
    );
    let two =
        Causes::of([Cause::of(CauseKind::Kernel), Cause::of(CauseKind::Start)]).expect("causes");
    assert_eq!(two.to_string(), "the start and the kernel's announcement");
    let one = Causes::from(Cause::of(CauseKind::Retry));
    assert_eq!(one.to_string(), "a retry");
    assert_eq!(
        atomos_json::to_value(&causes).expect("json"),
        json!([
            { "kind": "fact", "from": "atomos-kea-leases" },
            { "kind": "request", "from": "atomos-respond" },
            { "kind": "expiry", "from": null },
        ])
    );
    assert_eq!(
        atomos_json::from_value::<Causes>(json!([{ "kind": "retry", "from": null }])).ok(),
        Some(one)
    );
    let uncaused = atomos_json::from_value::<Transaction>(json!({
        "generation": 1,
        "at": 7,
        "causes": [],
        "outcome": "taken",
    }));
    assert!(uncaused.is_err_and(|error| error.to_string().contains(&Uncaused.to_string())));
}

/// The gateway, made whole on the tests' kernel, and what the kernel then
/// has.
fn held() -> Observed {
    let mut fake = Fake::with_cards(&CARDS);
    let mut reconciler = Reconciler::new();
    let pass = reconciler
        .pass(
            &mut fake,
            &intended(&gateway(), &Layer::default(), &leased()),
        )
        .expect("a pass");
    assert!(pass.converged, "{pass:?}");
    fake.observe().expect("the kernel")
}

/// The objects of the gateway's plan and its lease over `observed`, with
/// `facts` and `enforcement`.
fn objects_of(
    observed: &Observed,
    facts: &Facts,
    enforcement: &Enforcement,
) -> BTreeMap<Key, Object> {
    let plan = gateway();
    objects(
        &plan,
        (
            &intended(&plan, &Layer::default(), facts),
            observed,
            &Devices::default(),
            &Reconciler::new(),
        ),
        facts,
        enforcement,
    )
}

/// The link object of `name` in `objects`.
fn link<'a>(objects: &'a BTreeMap<Key, Object>, name: &str) -> &'a LinkObject {
    match objects.get(&(Kind::Link, name.to_owned())) {
        Some(Object::Link(link)) => link,
        other => panic!("no link {name}: {other:?}"),
    }
}

/// The network object of `name` in `objects`.
fn network<'a>(objects: &'a BTreeMap<Key, Object>, name: &str) -> &'a NetworkObject {
    match objects.get(&(Kind::Network, name.to_owned())) {
        Some(Object::Network(network)) => network,
        other => panic!("no network {name}: {other:?}"),
    }
}

/// The index the kernel gave the link of `name`.
fn index(observed: &Observed, name: &str) -> u32 {
    observed.link(name).expect("the link").index
}

#[test]
fn a_kernel_that_holds_the_plan_holds_every_link_and_configures_every_network() {
    let observed = held();
    let objects = objects_of(&observed, &leased(), &Enforcement::default());
    for declared in gateway().into_plan().links {
        assert_eq!(
            link(&objects, declared.name.word()).state,
            LinkState::Held,
            "{}",
            declared.name
        );
    }
    assert_eq!(
        *link(&objects, "lan"),
        LinkObject {
            name: "lan".to_owned(),
            index: Some(index(&observed, "lan")),
            kind: "bond".to_owned(),
            managed: true,
            up: true,
            carrier: Some(false),
            master: None,
            parent: None,
            state: LinkState::Held,
            addresses: vec!["192.168.10.1/24".to_owned()],
            departures: Vec::new(),
        }
    );
    assert_eq!(
        *link(&objects, "lan_a"),
        LinkObject {
            name: "lan_a".to_owned(),
            index: Some(index(&observed, "lan_a")),
            kind: "ethernet".to_owned(),
            managed: true,
            up: true,
            carrier: Some(false),
            master: Some("lan".to_owned()),
            parent: None,
            state: LinkState::Held,
            addresses: Vec::new(),
            departures: Vec::new(),
        }
    );
    let words: BTreeMap<&str, &str> = ["iot", "lab", "probe", "loop", "vpn"]
        .into_iter()
        .map(|name| (name, link(&objects, name).kind.as_str()))
        .collect();
    assert_eq!(
        words,
        BTreeMap::from([
            ("iot", "vlan"),
            ("lab", "bridge"),
            ("probe", "macvlan"),
            ("loop", "dummy"),
            ("vpn", "wireguard"),
        ])
    );
    assert_eq!(
        *network(&objects, "lan"),
        NetworkObject {
            name: "lan".to_owned(),
            link: "lan".to_owned(),
            addressing: NetworkAddressing::Fixed,
            way_out: false,
            configured: true,
            addresses: vec!["192.168.10.1/24".to_owned()],
        }
    );
    assert_eq!(
        *network(&objects, "uplink"),
        NetworkObject {
            name: "uplink".to_owned(),
            link: "uplink".to_owned(),
            addressing: NetworkAddressing::Learnt,
            way_out: true,
            configured: true,
            addresses: vec!["203.0.113.10/24".to_owned()],
        }
    );
    for planned in gateway().into_plan().networks {
        assert!(network(&objects, planned.name.word()).configured);
    }
    assert_eq!(
        objects.get(&(Kind::Lease, "uplink".to_owned())),
        Some(&Object::Lease(LeaseObject {
            network: "uplink".to_owned(),
            address: "203.0.113.10/24".to_owned(),
            router: Some("203.0.113.1".to_owned()),
            routes: Vec::new(),
        }))
    );
}

#[test]
fn the_loopback_is_the_kernel_s_own_foreign_and_only_read() {
    let objects = objects_of(&held(), &leased(), &Enforcement::default());
    // Said as what the kernel's flag makes it (`IFF_LOOPBACK`).
    assert_eq!(
        *link(&objects, "lo"),
        LinkObject {
            name: "lo".to_owned(),
            index: Some(1),
            kind: "loopback".to_owned(),
            managed: false,
            up: false,
            carrier: Some(false),
            master: None,
            parent: None,
            state: LinkState::Foreign,
            addresses: Vec::new(),
            departures: Vec::new(),
        }
    );
}

#[test]
fn a_learnt_network_without_its_lease_is_not_configured() {
    let observed = held();
    let objects = objects_of(&observed, &Facts::default(), &Enforcement::default());
    assert_eq!(
        *network(&objects, "uplink"),
        NetworkObject {
            name: "uplink".to_owned(),
            link: "uplink".to_owned(),
            addressing: NetworkAddressing::Learnt,
            way_out: true,
            configured: false,
            // Nothing intended on it: the address the kernel still has is
            // no longer one the network is configured with.
            addresses: Vec::new(),
        }
    );
    assert!(!objects.contains_key(&(Kind::Lease, "uplink".to_owned())));
}

#[test]
fn a_link_s_state_is_how_the_kernel_holds_it() {
    let mut observed = held();
    // The bridge's port's card gone, the dummy deleted, the VLAN another
    // kind, the uplink down.
    observed
        .links
        .retain(|link| link.name != "lab_port" && link.name != "loop");
    for found in &mut observed.links {
        match found.name.as_str() {
            "iot" => found.kind = KernelKind::Dummy,
            "uplink" => found.up = false,
            _ => {}
        }
    }
    let objects = objects_of(&observed, &leased(), &Enforcement::default());
    let states: BTreeMap<&str, LinkState> = ["lab_port", "loop", "iot", "uplink", "lan"]
        .into_iter()
        .map(|name| (name, link(&objects, name).state))
        .collect();
    assert_eq!(
        states,
        BTreeMap::from([
            ("lab_port", LinkState::Missing),
            ("loop", LinkState::Absent),
            ("iot", LinkState::Conflict),
            ("uplink", LinkState::Settling),
            ("lan", LinkState::Held),
        ])
    );
    assert_eq!(
        *link(&objects, "loop"),
        LinkObject {
            name: "loop".to_owned(),
            index: None,
            kind: "dummy".to_owned(),
            managed: true,
            up: false,
            carrier: None,
            master: None,
            parent: None,
            state: LinkState::Absent,
            addresses: Vec::new(),
            departures: Vec::new(),
        }
    );
    // A network on a link not held is not configured, its addresses there
    // or not.
    assert!(!network(&objects, "iot").configured);
    assert!(!network(&objects, "uplink").configured);
    assert_eq!(network(&objects, "uplink").addresses, ["203.0.113.10/24"]);
    assert!(network(&objects, "lan").configured);
    assert!(
        network(&objects, "lab").configured,
        "its port is no part of it"
    );
}

/// A link of the kernel's the plan does not declare.
fn foreign(index: u32, name: &str, kind: KernelKind, master: Option<u32>) -> KernelLink {
    KernelLink {
        index,
        name: name.to_owned(),
        hardware: None,
        kind,
        master,
        parent: None,
        up: true,
        carrier: true,
        state: OperationalState::Up,
        multicast: true,
        medium: atomos_netlink::route::Medium::Shared,
        inet: None,
        port: None,
        address: None,
        permanent_address: None,
        bond_address: None,
        framing: atomos_netlink::route::Framing::Ethernet,
        xdp: None,
    }
}

#[test]
fn a_link_the_plan_does_not_declare_is_foreign_and_said_as_the_kernel_says_it() {
    let mut observed = held();
    let kinds = [
        ("veth0", KernelKind::Veth, "veth"),
        ("bond9", KernelKind::Bond { mode: None }, "bond"),
        ("vlan9", KernelKind::Vlan { id: 9 }, "vlan"),
        (
            "docker0",
            KernelKind::Bridge {
                vlan_filtering: None,
                link_local_learning: None,
            },
            "bridge",
        ),
        ("dummy9", KernelKind::Dummy, "dummy"),
        ("mac9", KernelKind::Macvlan { mode: None }, "macvlan"),
        ("wg9", KernelKind::Wireguard, "wireguard"),
        ("tun9", KernelKind::Other("ipip".to_owned()), "ipip"),
        ("enx9", KernelKind::Device, "device"),
        ("wlan9", KernelKind::Wireless, "wireless"),
    ];
    for (offset, (name, kind, _)) in (100..).zip(&kinds) {
        // Each in the bridge, the bridge itself in a master the kernel
        // does not have.
        let master = if *name == "docker0" { 999 } else { 103 };
        observed
            .links
            .push(foreign(offset, name, kind.clone(), Some(master)));
    }
    observed.addresses.extend([
        KernelAddress {
            link: 103,
            local: prefix("172.17.0.1/16"),
            protocol: 0,
            failed: false,
            global: true,
        },
        KernelAddress {
            link: 103,
            local: prefix("fd00:17::1/64"),
            protocol: 0,
            failed: true,
            global: true,
        },
        KernelAddress {
            link: 103,
            local: prefix("172.16.0.1/16"),
            protocol: 0,
            failed: false,
            global: true,
        },
    ]);
    let objects = objects_of(&observed, &leased(), &Enforcement::default());
    for (name, _, word) in &kinds {
        assert_eq!(link(&objects, name).kind, *word, "{name}");
        assert_eq!(link(&objects, name).state, LinkState::Foreign);
        assert!(!link(&objects, name).managed);
    }
    assert_eq!(
        *link(&objects, "veth0"),
        LinkObject {
            name: "veth0".to_owned(),
            index: Some(100),
            kind: "veth".to_owned(),
            managed: false,
            up: true,
            carrier: Some(true),
            master: Some("docker0".to_owned()),
            parent: None,
            state: LinkState::Foreign,
            addresses: Vec::new(),
            departures: Vec::new(),
        }
    );
    // A master the kernel does not have is none; a failed address is not
    // held; the rest in their order.
    assert_eq!(link(&objects, "docker0").master, None);
    assert_eq!(
        link(&objects, "docker0").addresses,
        ["172.16.0.1/16", "172.17.0.1/16"]
    );
}

/// Verifies: M21.35. Technique: partition. Oracle: specification.
#[test]
fn a_vlan_s_and_a_macvlan_link_s_parent_is_said_and_no_other_link_s() {
    // Partition: a declared VLAN and macvlan link (the plan's parent), a
    // declared bond and card (none), a foreign VLAN (the kernel's parent,
    // by its index), a foreign macvlan link on a link the kernel does not
    // have (none), and a foreign pair's end, whose `IFLA_LINK` names its
    // other end, not a parent (none).
    let mut observed = held();
    let lan_b = index(&observed, "lan_b");
    let mut vlan = foreign(100, "vlan9", KernelKind::Vlan { id: 9 }, None);
    vlan.parent = Some(lan_b);
    let mut macvlan = foreign(101, "mac9", KernelKind::Macvlan { mode: None }, None);
    macvlan.parent = Some(999);
    let mut pair = foreign(102, "veth0", KernelKind::Veth, None);
    pair.parent = Some(lan_b);
    observed.links.extend([vlan, macvlan, pair]);
    let objects = objects_of(&observed, &leased(), &Enforcement::default());
    let parents: BTreeMap<&str, Option<&str>> =
        ["iot", "probe", "lan", "lan_a", "vlan9", "mac9", "veth0"]
            .into_iter()
            .map(|name| (name, link(&objects, name).parent.as_deref()))
            .collect();
    assert_eq!(
        parents,
        BTreeMap::from([
            ("iot", Some("lan")),
            ("probe", Some("uplink")),
            ("lan", None),
            ("lan_a", None),
            ("vlan9", Some("lan_b")),
            ("mac9", None),
            ("veth0", None),
        ])
    );
}

/// `observed` with the carrier of each link named in `carriers` as given.
fn with_carriers(mut observed: Observed, carriers: &[(&str, bool)]) -> Observed {
    for found in &mut observed.links {
        if let Some((_, carrier)) = carriers.iter().find(|(name, _)| *name == found.name) {
            found.carrier = *carrier;
        }
    }
    observed
}

/// Verifies: M21.35, REQ-NETLINK-6. Technique: partition. Oracle: specification.
#[test]
fn a_link_s_carrier_is_the_kernel_s_whatever_its_state_up_and_addresses() {
    // Partition (rtnetlink(7), `IFF_LOWER_UP`): a carrier and none -- on
    // a declared link held, one down, one the kernel does not have, and a
    // foreign one.
    let mut observed = with_carriers(
        held(),
        &[
            ("lan_a", true),
            ("uplink", false),
            ("lab_port", true),
            ("loop", false),
        ],
    );
    observed.links.retain(|link| link.name != "iot");
    for found in &mut observed.links {
        if found.name == "loop" {
            // A dummy held down: the kernel sets no carrier for a link
            // that is down, and up and carrier stay two facts.
            found.up = false;
        }
    }
    observed
        .links
        .push(foreign(100, "veth0", KernelKind::Veth, None));
    observed.links.last_mut().expect("the foreign link").carrier = false;
    let objects = objects_of(&observed, &leased(), &Enforcement::default());
    let carriers: BTreeMap<&str, (Option<bool>, bool)> =
        ["lan_a", "uplink", "lab_port", "loop", "iot", "veth0"]
            .into_iter()
            .map(|name| {
                (
                    name,
                    (link(&objects, name).carrier, link(&objects, name).up),
                )
            })
            .collect();
    assert_eq!(
        carriers,
        BTreeMap::from([
            ("lan_a", (Some(true), true)),
            ("uplink", (Some(false), true)),
            ("lab_port", (Some(true), true)),
            ("loop", (Some(false), false)),
            // Not in the kernel: no carrier to say.
            ("iot", (None, false)),
            ("veth0", (Some(false), true)),
        ])
    );
    // Without its carrier the uplink keeps its addresses, its state and its
    // network configured: the carrier is said beside them, never read from
    // them, nor they from it.
    assert_eq!(link(&objects, "uplink").state, LinkState::Held);
    assert_eq!(link(&objects, "uplink").addresses, ["203.0.113.10/24"]);
    assert!(network(&objects, "uplink").configured);
    // The interface's form: `carrier: ?bool`, null where none is said.
    let written =
        |name: &str| atomos_json::to_value(link(&objects, name)).expect("json")["carrier"].clone();
    assert_eq!(
        [written("lan_a"), written("uplink"), written("iot")],
        [json!(true), json!(false), json!(null)]
    );
}

/// Verifies: M21.35. Technique: state-transition. Oracle: specification.
#[test]
fn a_carrier_lost_and_regained_is_a_generation_each_with_the_link_whole() {
    // States: a carrier, none; events: the kernel says it lost, regained,
    // and the same again. Each change is one generation whose one change is
    // the link's whole object (decision 0136); saying the same again is
    // none.
    let mut model = Model::default();
    let carried = with_carriers(held(), &[("uplink", true)]);
    let first = objects_of(&carried, &leased(), &Enforcement::default());
    model
        .commit(&first, Cause::of(CauseKind::Start), 10, "first")
        .expect("a delta");
    let uplink = (Kind::Link, "uplink".to_owned());
    for (generation, carrier, at) in [(2, false, 11), (3, true, 12)] {
        let objects = objects_of(
            &with_carriers(held(), &[("uplink", carrier)]),
            &leased(),
            &Enforcement::default(),
        );
        let delta = model
            .commit(&objects, Cause::of(CauseKind::Kernel), at, "carrier")
            .expect("a delta");
        let Some(Object::Link(before)) = first.get(&uplink) else {
            panic!("no uplink in {first:?}");
        };
        assert_eq!(
            delta,
            Delta {
                generation,
                changes: vec![Change {
                    key: uplink.clone(),
                    object: Some(Object::Link(LinkObject {
                        carrier: Some(carrier),
                        ..before.clone()
                    })),
                }],
            }
        );
        assert_eq!(
            model
                .commit(&objects, Cause::of(CauseKind::Kernel), at, "again")
                .map(|delta| delta.generation),
            None,
            "nothing changed"
        );
    }
    assert_eq!(model.entries[&uplink].changed, [1, 2, 3]);
}

#[test]
fn a_wireless_card_is_said_by_the_plan_s_word() {
    let mut plan = gateway().into_plan();
    plan.links.push(Link {
        name: name("wlan0"),
        kind: LinkKind::Wireless {
            card: "52:54:00:00:00:09".parse().expect("a card"),
        },
        master: None,
    });
    let plan = plan.ordered().expect("an order");
    let observed = held();
    let objects = objects(
        &plan,
        (
            &intended(&plan, &Layer::default(), &leased()),
            &observed,
            &Devices::default(),
            &Reconciler::new(),
        ),
        &leased(),
        &Enforcement::default(),
    );
    assert_eq!(link(&objects, "wlan0").kind, "wireless");
    assert_eq!(link(&objects, "wlan0").state, LinkState::Missing);
}

#[test]
fn a_session_s_network_is_configured_once_its_link_is_up_and_addressed() {
    let mut plan = gateway().into_plan();
    plan.networks.push(Network {
        name: name("dsl"),
        link: name("dsl"),
        addressing: Addressing::Session,
        way_out: None,
        resolvers: Vec::new(),
    });
    let plan = plan.ordered().expect("an order");
    let session = |observed: &Observed| {
        let objects = objects(
            &plan,
            (
                &intended(&plan, &Layer::default(), &leased()),
                observed,
                &Devices::default(),
                &Reconciler::new(),
            ),
            &leased(),
            &Enforcement::default(),
        );
        network(&objects, "dsl").clone()
    };
    let mut observed = held();
    let not_there = session(&observed);
    assert_eq!(not_there.addressing, NetworkAddressing::Session);
    assert!(!not_there.configured);
    observed.links.push(foreign(
        200,
        "dsl",
        KernelKind::Other("ppp".to_owned()),
        None,
    ));
    assert!(!session(&observed).configured, "up, and no address yet");
    observed.addresses.push(KernelAddress {
        link: 200,
        local: prefix("100.64.0.2/32"),
        protocol: 0,
        failed: false,
        global: true,
    });
    let addressed = session(&observed);
    assert!(addressed.configured);
    // Its address is the session's, not one the plan intends.
    assert_eq!(addressed.addresses, Vec::<String>::new());
    observed.links.last_mut().expect("the session").up = false;
    assert!(!session(&observed).configured, "addressed, and down");
}

#[test]
fn the_layers_objects_are_as_they_were_given() {
    let mut facts = leased();
    facts.served.insert(
        (name("lan"), Ipv4Addr::new(192, 168, 10, 50)),
        Served {
            hardware: Hardware([2, 0, 0, 0, 0, 1]),
            hostname: Some("printer".to_owned()),
            expires: 1_800_003_600,
        },
    );
    facts
        .leases
        .get_mut(&name("uplink"))
        .expect("the lease")
        .router = None;
    let switch_port = NeighbourKey {
        chassis_subtype: "macAddress".to_owned(),
        chassis_identifier: "02000000000a".to_owned(),
        port_subtype: "interfaceName".to_owned(),
        port_identifier: "73777037".to_owned(),
    };
    facts.neighbours.insert(
        (name("uplink"), switch_port.clone()),
        Neighbour {
            key: switch_port.clone(),
            chassis: "02:00:00:00:00:0a".to_owned(),
            port: "swp7".to_owned(),
            time_to_live: 120,
            port_description: Some("to the gateway".to_owned()),
            system_name: Some("switch".to_owned()),
            system_description: None,
            capabilities: Some(vec!["bridge".to_owned()]),
            management_addresses: vec!["192.0.2.2".to_owned()],
        },
    );
    let mut enforcement = Enforcement::default();
    enforcement.elements.insert(
        ("respond.quarantined".to_owned(), prefix("192.168.10.66/32")),
        Enforced {
            expires: Some(1_800_000_600),
            cause: "a scan".to_owned(),
            requester: "atomos-respond".to_owned(),
        },
    );
    let objects = objects_of(&held(), &facts, &enforcement);
    assert_eq!(
        objects.get(&(Kind::ServedLease, "lan/192.168.10.50".to_owned())),
        Some(&Object::ServedLease(ServedLeaseObject {
            network: "lan".to_owned(),
            address: "192.168.10.50".to_owned(),
            hardware: "02:00:00:00:00:01".to_owned(),
            hostname: Some("printer".to_owned()),
            expires: 1_800_003_600,
        }))
    );
    assert_eq!(
        objects.get(&(
            Kind::Enforcement,
            "respond.quarantined/192.168.10.66/32".to_owned()
        )),
        Some(&Object::Enforcement(EnforcementObject {
            set: "respond.quarantined".to_owned(),
            element: "192.168.10.66/32".to_owned(),
            expires: Some(1_800_000_600),
            cause: "a scan".to_owned(),
            requester: "atomos-respond".to_owned(),
        }))
    );
    assert_eq!(
        objects.get(&(Kind::Lease, "uplink".to_owned())),
        Some(&Object::Lease(LeaseObject {
            network: "uplink".to_owned(),
            address: "203.0.113.10/24".to_owned(),
            router: None,
            routes: Vec::new(),
        }))
    );
    assert_eq!(
        objects.get(&(
            Kind::Neighbour,
            neighbour_key(&name("uplink"), &switch_port)
        )),
        Some(&Object::Neighbour(NeighbourObject {
            link: "uplink".to_owned(),
            chassis_subtype: "macAddress".to_owned(),
            chassis_identifier: "02000000000a".to_owned(),
            port_subtype: "interfaceName".to_owned(),
            port_identifier: "73777037".to_owned(),
            chassis: "02:00:00:00:00:0a".to_owned(),
            port: "swp7".to_owned(),
            time_to_live: 120,
            port_description: Some("to the gateway".to_owned()),
            system_name: Some("switch".to_owned()),
            system_description: None,
            capabilities: Some(vec!["bridge".to_owned()]),
            management_addresses: vec!["192.0.2.2".to_owned()],
        }))
    );
    // Every object under the key of its own kind.
    for ((kind, _), object) in &objects {
        assert_eq!(object.kind(), *kind);
    }
}

/// The gateway's lease with the routes it names (option 121): one by a
/// router of the uplink's, one on the link itself.
fn lease_naming_routes() -> Facts {
    let mut facts = leased();
    facts
        .leases
        .get_mut(&name("uplink"))
        .expect("the lease")
        .routes = vec![
        LeaseRoute {
            destination: prefix("10.5.0.0/16"),
            gateway: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2))),
        },
        LeaseRoute {
            destination: prefix("198.18.0.0/15"),
            gateway: None,
        },
    ];
    facts
}

/// The learnt routes of `objects`, by their keys.
fn learnt_routes_of(objects: &BTreeMap<Key, Object>) -> BTreeMap<&str, &LearntRouteObject> {
    objects
        .iter()
        .filter_map(|((_, key), object)| match object {
            Object::LearntRoute(route) => Some((key.as_str(), route)),
            _ => None,
        })
        .collect()
}

#[test]
fn a_lease_says_the_routes_it_names() {
    let facts = lease_naming_routes();
    let objects = objects_of(&held(), &facts, &Enforcement::default());
    assert_eq!(
        objects.get(&(Kind::Lease, "uplink".to_owned())),
        Some(&Object::Lease(LeaseObject {
            network: "uplink".to_owned(),
            address: "203.0.113.10/24".to_owned(),
            router: Some("203.0.113.1".to_owned()),
            routes: vec![
                LeaseRouteObject {
                    destination: "10.5.0.0/16".to_owned(),
                    gateway: Some("203.0.113.2".to_owned()),
                },
                LeaseRouteObject {
                    destination: "198.18.0.0/15".to_owned(),
                    gateway: None,
                },
            ],
        }))
    );
}

#[test]
fn a_learnt_table_s_routes_are_what_the_kernel_holds_never_what_is_intended() {
    let facts = lease_naming_routes();
    let plan = gateway();
    let mut fake = Fake::with_cards(&CARDS);
    let pass = Reconciler::new()
        .pass(&mut fake, &intended(&plan, &Layer::default(), &facts))
        .expect("a pass");
    assert!(pass.converged, "{pass:?}");
    let mut observed = fake.observe().expect("the kernel");
    let uplink = index(&observed, "uplink");
    let route = |destination: &str, gateway: Option<&str>| LearntRouteObject {
        network: "uplink".to_owned(),
        table: 1001,
        destination: destination.to_owned(),
        gateway: gateway.map(str::to_owned),
        link: Some("uplink".to_owned()),
        metric: 100,
    };
    // The uplink's own table: the way out by its router, and the two the
    // lease names, as the kernel holds them.
    let objects = objects_of(&observed, &facts, &Enforcement::default());
    assert_eq!(
        learnt_routes_of(&objects),
        BTreeMap::from([
            (
                "uplink/0.0.0.0/0/100",
                &route("0.0.0.0/0", Some("203.0.113.1"))
            ),
            (
                "uplink/10.5.0.0/16/100",
                &route("10.5.0.0/16", Some("203.0.113.2"))
            ),
            ("uplink/198.18.0.0/15/100", &route("198.18.0.0/15", None)),
        ])
    );
    // One the kernel lost is gone though it is still intended; one the
    // kernel holds there unasked is there, and one on a link the kernel no
    // longer names is said without one. Another table's routes, the main
    // one's, are no learnt network's.
    observed
        .routes
        .retain(|held| held.destination != prefix("10.5.0.0/16"));
    observed.routes.extend([
        KernelRoute {
            table: 1001,
            destination: prefix("192.0.2.0/24"),
            gateway: None,
            link: Some(uplink),
            metric: 7,
            protocol: 4,
            kind: UNICAST,
            congestion: None,
        },
        KernelRoute {
            table: 1001,
            destination: prefix("192.0.2.128/25"),
            gateway: None,
            link: Some(9_999),
            metric: 7,
            protocol: 4,
            kind: UNICAST,
            congestion: None,
        },
        KernelRoute {
            table: MAIN,
            destination: prefix("192.0.2.64/26"),
            gateway: None,
            link: Some(uplink),
            metric: 7,
            protocol: 4,
            kind: UNICAST,
            congestion: None,
        },
    ]);
    let objects = objects_of(&observed, &facts, &Enforcement::default());
    let said = learnt_routes_of(&objects);
    assert_eq!(
        said.keys().copied().collect::<Vec<_>>(),
        [
            "uplink/0.0.0.0/0/100",
            "uplink/192.0.2.0/24/7",
            "uplink/192.0.2.128/25/7",
            "uplink/198.18.0.0/15/100",
        ]
    );
    assert_eq!(
        said["uplink/192.0.2.0/24/7"],
        &LearntRouteObject {
            metric: 7,
            ..route("192.0.2.0/24", None)
        }
    );
    assert_eq!(said["uplink/192.0.2.128/25/7"].link, None);
    // Without the lease, nothing intended there: what the kernel still
    // holds in the table is still said.
    let objects = objects_of(&observed, &Facts::default(), &Enforcement::default());
    assert_eq!(learnt_routes_of(&objects).len(), 4);
}

#[test]
fn a_learnt_route_the_kernel_changes_is_a_generation() {
    let facts = lease_naming_routes();
    let mut observed = held();
    let mut model = Model::default();
    let start = Cause::of(CauseKind::Start);
    let first = objects_of(&observed, &facts, &Enforcement::default());
    model.commit(&first, start, 10, "first").expect("a delta");
    let way_out = (Kind::LearntRoute, "uplink/0.0.0.0/0/100".to_owned());
    assert_eq!(model.entries[&way_out].changed, [1]);
    // The kernel's way out goes by another router: that route, changed,
    // is the generation's one change.
    for route in &mut observed.routes {
        if route.table == 1001 && route.destination == prefix("0.0.0.0/0") {
            route.gateway = Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)));
        }
    }
    let second = objects_of(&observed, &facts, &Enforcement::default());
    let delta = model
        .commit(&second, Cause::of(CauseKind::Kernel), 11, "second")
        .expect("a delta");
    assert_eq!(delta.generation, 2);
    assert_eq!(
        delta.changes,
        [Change {
            key: way_out.clone(),
            object: second.get(&way_out).cloned(),
        }]
    );
    assert!(
        matches!(
            &delta.changes[0].object,
            Some(Object::LearntRoute(route))
                if route.gateway.as_deref() == Some("203.0.113.9")
        ),
        "{delta:?}"
    );
    // Gone from the kernel: the key taken away, at the next generation.
    observed
        .routes
        .retain(|route| !(route.table == 1001 && route.destination == prefix("0.0.0.0/0")));
    let third = objects_of(&observed, &facts, &Enforcement::default());
    let delta = model
        .commit(&third, Cause::of(CauseKind::Kernel), 12, "third")
        .expect("a delta");
    assert_eq!(
        delta,
        Delta {
            generation: 3,
            changes: vec![Change {
                key: way_out.clone(),
                object: None,
            }],
        }
    );
    assert!(!model.entries.contains_key(&way_out));
}

/// A network object of `name`, configured or not.
fn net(name: &str, configured: bool) -> Object {
    Object::Network(NetworkObject {
        name: name.to_owned(),
        link: name.to_owned(),
        addressing: NetworkAddressing::Fixed,
        way_out: false,
        configured,
        addresses: Vec::new(),
    })
}

/// `objects` by their keys.
fn keyed(objects: &[(Kind, &str, Object)]) -> BTreeMap<Key, Object> {
    objects
        .iter()
        .map(|(kind, key, object)| ((*kind, (*key).to_owned()), object.clone()))
        .collect()
}

#[test]
fn a_commit_that_changes_something_is_a_generation_and_one_that_does_not_is_none() {
    let mut model = Model::default();
    let start = Cause::of(CauseKind::Start);
    let first = keyed(&[(Kind::Network, "lan", net("lan", false))]);
    assert_eq!(
        model.commit(&first, start.clone(), 10, "first"),
        Some(Delta {
            generation: 1,
            changes: vec![Change {
                key: (Kind::Network, "lan".to_owned()),
                object: Some(net("lan", false)),
            }],
        })
    );
    assert_eq!(
        model.commit(&first, Cause::of(CauseKind::Kernel), 11, "again"),
        None,
        "nothing changed"
    );
    assert_eq!(model.generation, 1);
    assert_eq!(
        model.history,
        VecDeque::from([Transaction {
            generation: 1,
            at: 10,
            causes: start.into(),
            outcome: "first".to_owned(),
        }])
    );
    // The network configured, and a link added: one generation, both.
    let link = Object::Link(LinkObject {
        name: "lan".to_owned(),
        index: Some(4),
        kind: "bond".to_owned(),
        managed: true,
        up: true,
        carrier: None,
        master: None,
        parent: None,
        state: LinkState::Held,
        addresses: Vec::new(),
        departures: Vec::new(),
    });
    let second = keyed(&[
        (Kind::Network, "lan", net("lan", true)),
        (Kind::Link, "lan", link.clone()),
    ]);
    let delta = model
        .commit(&second, Cause::of(CauseKind::Kernel), 12, "second")
        .expect("a delta");
    assert_eq!(delta.generation, 2);
    assert_eq!(delta.changes.len(), 2);
    let lan = (Kind::Network, "lan".to_owned());
    assert_eq!(model.entries[&lan].changed, [1, 2]);
    assert_eq!(model.entries[&lan].generation(), 2);
    assert_eq!(model.entries[&(Kind::Link, "lan".to_owned())].changed, [2]);
    // The network taken away, an enforcement element added: the change of
    // the key taken away first, by the keys' order.
    let element = Object::Enforcement(EnforcementObject {
        set: "s".to_owned(),
        element: "192.0.2.1/32".to_owned(),
        expires: None,
        cause: "c".to_owned(),
        requester: "r".to_owned(),
    });
    let third = keyed(&[
        (Kind::Link, "lan", link),
        (Kind::Enforcement, "s/192.0.2.1/32", element.clone()),
    ]);
    let delta = model
        .commit(&third, Cause::of(CauseKind::Request), 13, "third")
        .expect("a delta");
    assert_eq!(
        delta,
        Delta {
            generation: 3,
            changes: vec![
                Change {
                    key: lan.clone(),
                    object: None,
                },
                Change {
                    key: (Kind::Enforcement, "s/192.0.2.1/32".to_owned()),
                    object: Some(element),
                },
            ],
        }
    );
    assert!(!model.entries.contains_key(&lan));
    assert!(
        model.explained(&lan).is_empty(),
        "gone, nothing explains it"
    );
    assert_eq!(
        model
            .explained(&(Kind::Link, "lan".to_owned()))
            .iter()
            .map(|transaction| transaction.outcome.as_str())
            .collect::<Vec<_>>(),
        ["second"]
    );
}

#[test]
fn an_object_keeps_its_last_causes_and_the_model_its_last_transactions() {
    let mut model = Model::default();
    let lan = (Kind::Network, "lan".to_owned());
    let count = u64::try_from(HISTORY).expect("a count") + 1;
    for generation in 1..=count {
        let configured = generation % 2 == 0;
        let objects = keyed(&[(Kind::Network, "lan", net("lan", configured))]);
        let delta = model
            .commit(
                &objects,
                Cause::of(CauseKind::Kernel),
                generation,
                &generation.to_string(),
            )
            .expect("a delta");
        assert_eq!(delta.generation, generation);
    }
    let causes = u64::try_from(CAUSES).expect("a count");
    assert_eq!(
        model.entries[&lan].changed,
        ((count - causes + 1)..=count).collect::<Vec<_>>()
    );
    assert_eq!(model.history.len(), HISTORY);
    assert_eq!(model.history.front().map(|first| first.generation), Some(2));
    assert_eq!(
        model
            .explained(&lan)
            .iter()
            .map(|transaction| transaction.generation)
            .collect::<Vec<_>>(),
        model.entries[&lan].changed
    );
}

#[test]
fn an_entry_never_changed_is_of_generation_zero() {
    let entry = Entry {
        object: net("lan", true),
        changed: Vec::new(),
    };
    assert_eq!(entry.generation(), 0);
}

#[test]
fn whether_a_network_is_configured_is_read_off_its_object() {
    let entries: BTreeMap<Key, Entry> = [
        ((Kind::Network, "lan"), net("lan", true)),
        ((Kind::Network, "iot"), net("iot", false)),
        // An object under a key not of its kind says nothing.
        (
            (Kind::Network, "odd"),
            Object::Lease(LeaseObject {
                network: "odd".to_owned(),
                address: "192.0.2.2/24".to_owned(),
                router: None,
                routes: Vec::new(),
            }),
        ),
    ]
    .into_iter()
    .map(|((kind, key), object)| {
        (
            (kind, key.to_owned()),
            Entry {
                object,
                changed: vec![1],
            },
        )
    })
    .collect();
    assert_eq!(configured(&entries, "lan"), Some(true));
    assert_eq!(configured(&entries, "iot"), Some(false));
    assert_eq!(configured(&entries, "odd"), None);
    assert_eq!(configured(&entries, "vpn"), None);
}

#[test]
fn the_model_is_json_and_back() {
    let mut model = Model::default();
    model.commit(
        &keyed(&[
            (Kind::Network, "lan", net("lan", true)),
            (
                Kind::Lease,
                "uplink",
                Object::Lease(LeaseObject {
                    network: "uplink".to_owned(),
                    address: "203.0.113.10/24".to_owned(),
                    router: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)).to_string()),
                    routes: Vec::new(),
                }),
            ),
        ]),
        Cause::from(CauseKind::Fact, "engine"),
        7,
        "taken",
    );
    let written = atomos_json::to_value(&model).expect("json");
    assert_eq!(
        written,
        json!({
            "generation": 1,
            "lineage": "",
            "entries": [
                [["network", "lan"], {
                    "object": { "network": {
                        "name": "lan",
                        "link": "lan",
                        "addressing": "fixed",
                        "wayOut": false,
                        "configured": true,
                        "addresses": [],
                    }},
                    "changed": [1],
                }],
                [["lease", "uplink"], {
                    "object": { "lease": {
                        "network": "uplink",
                        "address": "203.0.113.10/24",
                        "router": "203.0.113.1",
                        "routes": [],
                    }},
                    "changed": [1],
                }],
            ],
            "history": [{
                "generation": 1,
                "at": 7,
                "causes": [{ "kind": "fact", "from": "engine" }],
                "outcome": "taken",
            }],
        })
    );
    let read: Model = atomos_json::from_value(written).expect("the model");
    assert_eq!(read, model);
    // Entries are a list; an object of them is no model.
    assert!(
        atomos_json::from_value::<Model>(json!({
            "generation": 0,
            "entries": {},
            "history": [],
        }))
        .is_err()
    );
}

#[test]
fn a_route_another_took_away_is_a_departure_on_a_link_that_stays_usable() {
    // The coordinator's ruling of 2026-12-24: a link whose own state is
    // held stays usable -- its network configured, nothing waiting on it
    // -- though a route by it departed.
    let mut fake = Fake::with_cards(&CARDS);
    let plan = gateway();
    let wanted = intended(&plan, &Layer::default(), &leased());
    let mut reconciler = Reconciler::new();
    assert!(
        reconciler
            .pass(&mut fake, &wanted)
            .expect("a pass")
            .converged
    );
    let lan = fake.held.link("lan").expect("the bond").index;
    fake.held
        .routes
        .retain(|route| !(route.link == Some(lan) && route.metric == 10));
    let pass = reconciler.pass(&mut fake, &wanted).expect("a pass");
    assert_eq!(pass.applied, Vec::new());
    assert_eq!(pass.waiting, Vec::new());
    let observed = fake.observe().expect("the kernel");
    let objects = objects(
        &plan,
        (&wanted, &observed, &Devices::default(), &reconciler),
        &leased(),
        &Enforcement::default(),
    );
    assert_eq!(link(&objects, "lan").state, LinkState::Departed);
    assert_eq!(
        link(&objects, "lan").departures,
        [
            "the route to 198.51.100.0/24 in table 254 of metric 10 by lan through 192.168.10.254 \
             is to be there, and is gone"
        ]
    );
    assert!(network(&objects, "lan").configured);
    assert!(network(&objects, "iot").configured);
}

#[test]
fn a_link_another_changed_is_departed_and_says_what_departed() {
    let mut fake = Fake::with_cards(&CARDS);
    let plan = gateway();
    let wanted = intended(&plan, &Layer::default(), &leased());
    let mut reconciler = Reconciler::new();
    let pass = reconciler.pass(&mut fake, &wanted).expect("a pass");
    assert!(pass.converged, "{pass:?}");
    // Another takes the LAN's address away -- the kernel its routes with
    // it --, sets the bridge down, and takes the rule away.
    let lan = fake.held.link("lan").expect("the bond").index;
    fake.held.addresses.retain(|address| address.link != lan);
    fake.flushed(lan);
    fake.held.rules.clear();
    let lab = fake.held.link("lab").expect("the bridge").index;
    for link in &mut fake.held.links {
        if link.index == lab {
            link.up = false;
        }
    }
    fake.held.routes.retain(|route| route.link != Some(lab));
    let pass = reconciler.pass(&mut fake, &wanted).expect("a pass");
    assert_eq!(pass.applied, Vec::new());
    let observed = fake.observe().expect("the kernel");
    let objects = objects(
        &plan,
        (&wanted, &observed, &Devices::default(), &reconciler),
        &leased(),
        &Enforcement::default(),
    );
    assert_eq!(
        *link(&objects, "lan"),
        LinkObject {
            name: "lan".to_owned(),
            index: Some(lan),
            kind: "bond".to_owned(),
            managed: true,
            up: true,
            carrier: Some(false),
            master: None,
            parent: None,
            state: LinkState::Departed,
            addresses: Vec::new(),
            departures: vec![
                "the address 192.168.10.1/24 on lan is to be there, and is gone".to_owned(),
                "the route to 198.51.100.0/24 in table 254 of metric 10 by lan through \
                 192.168.10.254 is to be there, and is gone"
                    .to_owned(),
            ],
        }
    );
    assert_eq!(link(&objects, "lab").state, LinkState::Departed);
    assert_eq!(
        link(&objects, "lab").departures,
        ["the link lab is to be up, and is down"]
    );
    // A route is said on its link, as the LAN's is; a rule is on no link,
    // and said in the journal alone: the three are every link's.
    assert!(
        reconciler
            .departures()
            .iter()
            .any(|departure| departure.root.0.to_string() == "the IPv4 rule of priority 1001"),
        "{:?}",
        reconciler.departures()
    );
    assert_eq!(
        objects
            .values()
            .map(|object| match object {
                Object::Link(link) => link.departures.len(),
                _ => 0,
            })
            .sum::<usize>(),
        3
    );
    // A network whose address departed is not configured; the rest is
    // held.
    assert!(!network(&objects, "lan").configured);
    assert_eq!(link(&objects, "iot").state, LinkState::Held);
    assert_eq!(link(&objects, "iot").departures, Vec::<String>::new());
    assert_eq!(
        atomos_json::to_value(link(&objects, "lab")).expect("JSON")["state"],
        "departed"
    );
}

/// Verifies: REQ-NET-666 (roadmap M21.31: airplane mode is a request;
/// decision 0136). Technique: partition. Oracle: specification.
/// Each kind of radio the kernel's switches say is an object of the model,
/// by the kernel's word for it: whether software blocks every one of them
/// -- none where some are and some not --, whether the hardware blocks
/// one, and what the layers ask of them, a kind's own word over the word
/// of every kind. A machine without switches has no radio object.
#[test]
fn each_kind_of_radio_is_an_object_with_its_blocks_and_the_layer_s_word() {
    let plan = gateway();
    let mut layer = Layer::default();
    for (kind, blocked) in [(Radio::All, true), (Radio::Wlan, false)] {
        layer.apply(LayerChange::Block { kind, blocked });
    }
    let mut devices = Devices::default();
    for (index, kind, soft, hard) in [
        (1, Radio::Wlan, false, false),
        (2, Radio::Bluetooth, true, false),
        (3, Radio::Bluetooth, false, true),
        (4, Radio::Wwan, true, true),
    ] {
        devices.radios.heard(&Event {
            index,
            kind,
            operation: Operation::Add,
            soft,
            hard,
        });
    }
    let radios = |devices: &Devices| -> Vec<(Key, Object)> {
        objects(
            &plan,
            (
                &intended(&plan, &layer, &leased()),
                &Observed::default(),
                devices,
                &Reconciler::new(),
            ),
            &leased(),
            &Enforcement::default(),
        )
        .into_iter()
        .filter(|((kind, _), _)| *kind == Kind::Radio)
        .collect()
    };
    let radio = |kind: &str, soft_blocked, hard_blocked, intended| {
        (
            (Kind::Radio, kind.to_owned()),
            Object::Radio(RadioObject {
                kind: kind.to_owned(),
                soft_blocked,
                hard_blocked,
                intended,
                departures: Vec::new(),
            }),
        )
    };
    assert_eq!(
        radios(&devices),
        [
            radio("bluetooth", None, true, Some(true)),
            radio("wlan", Some(false), false, Some(false)),
            radio("wwan", Some(true), true, Some(true)),
        ]
    );
    assert_eq!(radios(&Devices::default()), []);
}

/// Verifies: REQ-NET-666 (D-20261223-0659-5). Technique: state-transition.
/// Oracle: specification.
/// What another changes of a link's IPv4 setting or offload after the
/// kernel held it is said on the link's object; what another changes of a
/// kind of radio's soft block, on that radio's.
#[test]
fn a_setting_an_offload_and_a_block_another_changes_are_said_on_their_objects() {
    let (mut fake, mut reconciler) = converged();
    let plan = gateway();
    let mut layer = Layer::default();
    layer.apply(LayerChange::Block {
        kind: Radio::Wlan,
        blocked: true,
    });
    let wanted = intended(&plan, &layer, &leased());
    let uplink = fake.indices()["uplink"];
    fake.devices
        .features
        .insert(uplink, features(uplink, "uplink", false, &[]));
    let switch = |soft, operation| Event {
        index: 1,
        kind: Radio::Wlan,
        operation,
        soft,
        hard: false,
    };
    fake.devices.radios.heard(&switch(false, Operation::Add));
    for _ in 0..2 {
        let pass = reconciler.pass(&mut fake, &wanted).expect("a pass");
        assert!(pass.converged, "{pass:?}");
    }
    // `sysctl net.ipv4.conf.uplink.accept_redirects=1`, `ethtool -K uplink
    // rx-gro-list on`, `rfkill unblock wlan`.
    for link in &mut fake.held.links {
        if link.index == uplink {
            link.inet
                .get_or_insert_with(made_configuration)
                .insert(InetSetting::AcceptRedirects, 1);
        }
    }
    let turned = fake
        .devices
        .features
        .get_mut(&uplink)
        .expect("the uplink's features");
    for set in [&mut turned.wanted, &mut turned.active] {
        set.bits
            .insert(feature_bit("rx-gro-list"), named("rx-gro-list", true));
    }
    fake.devices.radios.heard(&switch(false, Operation::Change));
    let pass = reconciler.pass(&mut fake, &wanted).expect("a pass");
    assert_eq!(pass.applied, Vec::new());
    let observed = fake.observe().expect("the kernel");
    let objects = objects(
        &plan,
        (&wanted, &observed, &fake.devices, &reconciler),
        &leased(),
        &Enforcement::default(),
    );
    let mut departures = link(&objects, "uplink").departures.clone();
    departures.sort();
    assert_eq!(
        departures,
        [
            "the IPv4 setting accept_redirects of uplink is to be 0, and is 1",
            "the offload rx-gro-list of uplink is to be off, and is on",
        ]
    );
    let wlan = &objects[&(Kind::Radio, "wlan".to_owned())];
    assert_eq!(wlan.kind(), Kind::Radio);
    let Object::Radio(wlan) = wlan else {
        panic!("a radio: {wlan:?}");
    };
    assert_eq!(
        wlan.departures,
        ["the soft block of the Wi-Fi radios is to be on, and is off"]
    );
}

/// Verifies: REQ-NET-666 (roadmap M21.31: airplane mode is a request).
/// Technique: state-transition. Oracle: specification.
/// Airplane mode with Wi-Fi let go, which another breaks by letting the
/// Bluetooth radios go: the departure is said on the Bluetooth radio's
/// object alone, never on Wi-Fi's, which that block leaves apart; each
/// object says the word of its own kind.
#[test]
fn a_block_of_every_kind_departs_on_the_kinds_it_does_not_leave_apart() {
    let plan = gateway();
    let mut layer = Layer::default();
    for (kind, blocked) in [(Radio::All, true), (Radio::Wlan, false)] {
        layer.apply(LayerChange::Block { kind, blocked });
    }
    let wanted = intended(&plan, &layer, &leased());
    let mut fake = Fake::with_cards(&CARDS);
    for (index, kind) in [(1, Radio::Wlan), (2, Radio::Bluetooth)] {
        fake.devices.radios.heard(&Event {
            index,
            kind,
            operation: Operation::Add,
            soft: false,
            hard: false,
        });
    }
    let mut reconciler = Reconciler::new();
    for _ in 0..2 {
        let pass = reconciler.pass(&mut fake, &wanted).expect("a pass");
        assert!(pass.converged, "{pass:?}");
    }
    // `rfkill unblock bluetooth`.
    fake.devices.radios.heard(&Event {
        index: 2,
        kind: Radio::Bluetooth,
        operation: Operation::Change,
        soft: false,
        hard: false,
    });
    let pass = reconciler.pass(&mut fake, &wanted).expect("a pass");
    assert_eq!(pass.applied, Vec::new());
    let observed = fake.observe().expect("the kernel");
    let objects = objects(
        &plan,
        (&wanted, &observed, &fake.devices, &reconciler),
        &leased(),
        &Enforcement::default(),
    );
    let radio = |kind: &str| match &objects[&(Kind::Radio, kind.to_owned())] {
        Object::Radio(radio) => radio.clone(),
        other => panic!("a radio: {other:?}"),
    };
    assert_eq!(radio("wlan").departures, Vec::<String>::new());
    assert_eq!(radio("wlan").intended, Some(false));
    assert_eq!(
        radio("bluetooth").departures,
        ["the soft block of every radio but the Wi-Fi radios is to be on, and is off"]
    );
    assert_eq!(radio("bluetooth").intended, Some(true));
}
