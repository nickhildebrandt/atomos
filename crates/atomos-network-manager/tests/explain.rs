// SPDX-License-Identifier: Apache-2.0

//! Why the model holds what it holds (roadmap M21.23): every object's
//! layer, the chain of what it is made from, each with the transactions
//! that made it; and what the firewall does with a packet, by the image's
//! ruleset and the model's enforcement -- each fate with the rule that
//! decides it, the rules it passed and what it holds for.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use atomos_network_manager::explain::packet::{
    self, Fate, Packet, Rule, State, Unexplained, Verdict,
};
use atomos_network_manager::explain::{Origin, made_from, origin, provenance};
use atomos_network_manager::model::{
    Cause, CauseKind, EnforcementObject, Key, Kind, LearntRouteObject, LeaseObject, LinkObject,
    LinkState, Model, NeighbourObject, NetworkAddressing, NetworkObject, Object, RadioObject,
    ServedLeaseObject,
};
use atomos_network_manager::scope::{ACCOUNTS, enforced_sets};

use common::name;

/// A link of the plan's, or the kernel's where `managed` is not, holding
/// `addresses`.
fn link_holding(name: &str, managed: bool, addresses: &[&str]) -> LinkObject {
    LinkObject {
        name: name.to_owned(),
        index: Some(2),
        kind: "ethernet".to_owned(),
        managed,
        up: true,
        carrier: Some(true),
        master: None,
        parent: None,
        state: if managed {
            LinkState::Held
        } else {
            LinkState::Foreign
        },
        addresses: addresses
            .iter()
            .map(|address| (*address).to_owned())
            .collect(),
        departures: Vec::new(),
    }
}

/// A network of the plan on `link`.
fn planned_network(name: &str, link: &str, addressing: NetworkAddressing) -> Object {
    Object::Network(NetworkObject {
        name: name.to_owned(),
        link: link.to_owned(),
        addressing,
        way_out: addressing == NetworkAddressing::Learnt,
        configured: true,
        addresses: Vec::new(),
    })
}

/// An element of `set` holding `element`.
fn set_element(set: &str, element: &str) -> (Key, Object) {
    (
        (Kind::Enforcement, format!("{set}/{element}")),
        Object::Enforcement(EnforcementObject {
            set: set.to_owned(),
            element: element.to_owned(),
            expires: None,
            cause: "an alert".to_owned(),
            requester: "atomos-respond".to_owned(),
        }),
    )
}

/// What a gateway's plan makes: the lan on `lan` (a VLAN on the bond
/// `bond0`), the uplink on `wan`, the loopback.
fn made_by_the_plan() -> Vec<(Key, Object)> {
    let mut lan = link_holding("lan", true, &["192.168.10.1/24"]);
    "vlan".clone_into(&mut lan.kind);
    lan.parent = Some("bond0".to_owned());
    let mut bond = link_holding("bond0", true, &[]);
    "bond".clone_into(&mut bond.kind);
    let mut member = link_holding("eth1", true, &[]);
    member.master = Some("bond0".to_owned());
    vec![
        ((Kind::Link, "lan".to_owned()), Object::Link(lan)),
        ((Kind::Link, "bond0".to_owned()), Object::Link(bond)),
        ((Kind::Link, "eth1".to_owned()), Object::Link(member)),
        (
            (Kind::Link, "wan".to_owned()),
            Object::Link(link_holding("wan", true, &["203.0.113.10/24"])),
        ),
        (
            (Kind::Link, "lo".to_owned()),
            Object::Link(link_holding("lo", false, &["127.0.0.1/8"])),
        ),
        (
            (Kind::Network, "lan".to_owned()),
            planned_network("lan", "lan", NetworkAddressing::Fixed),
        ),
        (
            (Kind::Network, "uplink".to_owned()),
            planned_network("uplink", "wan", NetworkAddressing::Learnt),
        ),
    ]
}

/// A gateway's model: what its plan makes ([`made_by_the_plan`]), the uplink learnt
/// on `wan`, its lease and the default route of its table, a client's
/// served lease, a neighbour heard on `wan`, the quarantine of
/// `quarantined`; each kind committed in a transaction of its own cause.
fn gateway(quarantined: &[&str]) -> Model {
    let lease = (
        (Kind::Lease, "uplink".to_owned()),
        Object::Lease(LeaseObject {
            network: "uplink".to_owned(),
            address: "203.0.113.10/24".to_owned(),
            router: Some("203.0.113.1".to_owned()),
            routes: Vec::new(),
        }),
    );
    let route = (
        (Kind::LearntRoute, "uplink/0.0.0.0/0/100".to_owned()),
        Object::LearntRoute(LearntRouteObject {
            network: "uplink".to_owned(),
            table: 1001,
            destination: "0.0.0.0/0".to_owned(),
            gateway: Some("203.0.113.1".to_owned()),
            link: Some("wan".to_owned()),
            metric: 100,
        }),
    );
    let served = (
        (Kind::ServedLease, "lan/192.168.10.50".to_owned()),
        Object::ServedLease(ServedLeaseObject {
            network: "lan".to_owned(),
            address: "192.168.10.50".to_owned(),
            hardware: "02:00:00:00:00:01".to_owned(),
            hostname: Some("printer".to_owned()),
            expires: 1_800_000_000,
        }),
    );
    let neighbour = (
        (
            Kind::Neighbour,
            "wan/macAddress/020000000002/interfaceName/7067".to_owned(),
        ),
        Object::Neighbour(NeighbourObject {
            link: "wan".to_owned(),
            chassis_subtype: "macAddress".to_owned(),
            chassis_identifier: "020000000002".to_owned(),
            port_subtype: "interfaceName".to_owned(),
            port_identifier: "7067".to_owned(),
            chassis: "02:00:00:00:00:02".to_owned(),
            port: "pg".to_owned(),
            time_to_live: 120,
            port_description: None,
            system_name: Some("modem".to_owned()),
            system_description: None,
            capabilities: None,
            management_addresses: Vec::new(),
        }),
    );
    let mut model = Model {
        lineage: common::lineage(1),
        ..Model::default()
    };
    let mut held: BTreeMap<Key, Object> = made_by_the_plan().into_iter().collect();
    let commit = |model: &mut Model, held: &BTreeMap<Key, Object>, cause: Cause| {
        model.commit(held, cause, 1_700_000_000, "taken");
    };
    commit(&mut model, &held, Cause::of(CauseKind::Start));
    held.extend([lease, route, neighbour.clone()]);
    commit(
        &mut model,
        &held,
        Cause::from(CauseKind::Fact, "the engine of wan"),
    );
    held.extend([served]);
    commit(
        &mut model,
        &held,
        Cause::from(CauseKind::Fact, "atomos-kea-leases"),
    );
    held.extend(
        quarantined
            .iter()
            .map(|one| set_element("respond.quarantined", one)),
    );
    commit(
        &mut model,
        &held,
        Cause::from(CauseKind::Request, "atomos-respond"),
    );
    model
}

/// Every kind readable.
fn everything(_: Kind) -> bool {
    true
}

/// Verifies: REQ-NET-703. Technique: partition. Oracle: specification.
///
/// One object of each kind: the layer research section 4.6 puts it in --
/// the plan's networks and links, the kernel's foreign links and learnt
/// routes, the facts, the requests.
#[test]
fn each_kind_comes_from_its_layer() {
    let model = gateway(&["192.168.10.60/32"]);
    let origin_of = |kind: Kind, key: &str| {
        origin(
            &model
                .entries
                .get(&(kind, key.to_owned()))
                .expect("held")
                .object,
        )
    };
    assert_eq!(origin_of(Kind::Network, "lan"), Origin::Plan);
    assert_eq!(origin_of(Kind::Link, "wan"), Origin::Plan);
    assert_eq!(origin_of(Kind::Link, "lo"), Origin::Kernel);
    assert_eq!(
        origin_of(Kind::LearntRoute, "uplink/0.0.0.0/0/100"),
        Origin::Kernel
    );
    assert_eq!(origin_of(Kind::Lease, "uplink"), Origin::Fact);
    assert_eq!(
        origin_of(Kind::ServedLease, "lan/192.168.10.50"),
        Origin::Fact
    );
    assert_eq!(
        origin_of(
            Kind::Neighbour,
            "wan/macAddress/020000000002/interfaceName/7067"
        ),
        Origin::Fact
    );
    assert_eq!(
        origin_of(Kind::Enforcement, "respond.quarantined/192.168.10.60/32"),
        Origin::Request
    );
}

/// Verifies: REQ-NET-703. Technique: partition. Oracle: specification.
///
/// The chain of each kind, nearest first, each object once: a route of the
/// uplink's table from its lease and the link it leaves by, the lease from
/// its network, the network from its link and its lease (once), the link
/// from what nothing makes; a VLAN on a bond from the bond; a member from
/// its bond; an element from nothing.
#[test]
fn an_object_s_provenance_is_the_chain_it_is_made_from() {
    let model = gateway(&["192.168.10.60/32"]);
    let key = |kind: Kind, key: &str| (kind, key.to_owned());
    let chain = |of: Key| provenance(&model, &of, everything);
    assert_eq!(
        chain(key(Kind::LearntRoute, "uplink/0.0.0.0/0/100")),
        [
            key(Kind::Lease, "uplink"),
            key(Kind::Link, "wan"),
            key(Kind::Network, "uplink"),
        ]
    );
    assert_eq!(
        chain(key(Kind::Network, "uplink")),
        [key(Kind::Link, "wan"), key(Kind::Lease, "uplink")]
    );
    assert_eq!(
        chain(key(Kind::ServedLease, "lan/192.168.10.50")),
        [
            key(Kind::Network, "lan"),
            key(Kind::Link, "lan"),
            key(Kind::Link, "bond0"),
        ]
    );
    assert_eq!(chain(key(Kind::Link, "eth1")), [key(Kind::Link, "bond0")]);
    assert_eq!(
        chain(key(
            Kind::Neighbour,
            "wan/macAddress/020000000002/interfaceName/7067"
        )),
        [key(Kind::Link, "wan")]
    );
    assert_eq!(
        chain(key(
            Kind::Enforcement,
            "respond.quarantined/192.168.10.60/32"
        )),
        []
    );
    // What the model does not hold has no chain.
    assert_eq!(chain(key(Kind::Lease, "lab")), []);
    // A caller sees the kinds it reads alone, the chain through others
    // followed all the same.
    assert_eq!(
        provenance(
            &model,
            &key(Kind::LearntRoute, "uplink/0.0.0.0/0/100"),
            |kind| kind == Kind::Network
        ),
        [key(Kind::Network, "uplink")]
    );
}

/// Verifies: REQ-NET-703. Technique: boundary. Oracle: specification.
///
/// A network that learns its address is made from its lease, which the
/// model need not hold; one of the plan's addresses from its link alone.
#[test]
fn a_learnt_network_is_made_from_its_lease_and_a_fixed_one_is_not() {
    assert_eq!(
        made_from(&planned_network("uplink", "wan", NetworkAddressing::Learnt)),
        [
            (Kind::Link, "wan".to_owned()),
            (Kind::Lease, "uplink".to_owned())
        ]
    );
    assert_eq!(
        made_from(&planned_network("lan", "lan", NetworkAddressing::Fixed)),
        [(Kind::Link, "lan".to_owned())]
    );
    assert_eq!(
        made_from(&planned_network("dsl", "ppp0", NetworkAddressing::Session)),
        [(Kind::Link, "ppp0".to_owned())]
    );
}

/// Verifies: REQ-NET-703. Technique: partition. Oracle: specification.
///
/// The radios of a kind are what the kernel's switches say, read back at
/// every look, and made from no other object: whatever a layer asks of
/// their block.
#[test]
fn the_radios_of_a_kind_come_from_the_kernel_and_from_no_other_object() {
    let radios = Object::Radio(RadioObject {
        kind: "wlan".to_owned(),
        soft_blocked: Some(true),
        hard_blocked: false,
        intended: Some(true),
        departures: Vec::new(),
    });
    assert_eq!(origin(&radios), Origin::Kernel);
    assert_eq!(made_from(&radios), Vec::<Key>::new());
}

/// The ruleset of the tests' gateway, as the `firewall` module writes its
/// kind: what the lan's administrators reach, the responder's quarantine, a
/// threat feed's set, a port behind a limit its table includes, a port the
/// SYN proxy answers, a test of what a packet carries, what the machine
/// may not send.
const RULESET: &str = "flush ruleset

table inet atomos {
\tset respond.quarantined {
\t\ttype ipv4_addr
\t\tflags interval
\t}
\tset threats {
\t\ttype ipv4_addr
\t\tflags interval
\t}
\tinclude \"/etc/atomos/handshakes.nft\"
\tchain input {
\t\ttype filter hook input priority filter; policy drop;
\t\tct state established,related accept\t# what the machine answered
\t\tip saddr @respond.quarantined drop\t# a client the responder quarantined
\t\tiifname \"lan\" tcp dport 22 accept\t# the administrators, from the lan
\t\tiifname \"wan\" tcp dport 443 limit name \"handshakes\" drop\t# past the proxy's limit
\t\tiifname \"wan\" tcp dport 443 accept\t# the web server
\t\tiifname \"wan\" tcp dport 8443 synproxy mss 1460 wscale 7 timestamp sack-perm\t# the proxied port
\t\tiifname \"wan\" udp dport 4789 @th,64,32 0x1000000 drop\t# a tunnel's frames
\t}
\tchain forward {
\t\ttype filter hook forward priority filter; policy drop;
\t\tip daddr @threats drop\t# what a threat feed lists
\t\tiifname \"lan\" oifname \"wan\" accept\t# the lan to the internet
\t}
\tchain output {
\t\ttype filter hook output priority filter; policy accept;
\t\toifname \"wan\" tcp dport 25 drop\t# no mail from the machine
\t}
}

include \"/usr/share/atomos-feeds/countries.nft\"
";

/// The limit the ruleset's table includes.
const HANDSHAKES: &str = "limit handshakes {\n\trate over 100/second\n}\n";

/// A machine's root holding `ruleset` and the declarations it includes.
fn root(ruleset: &str) -> atomos_testkit::shallow::Directory {
    // Shallow (§5d rule 31): the ruleset is read by its path under it.
    let root = atomos_testkit::shallow::directory("explain").expect("a directory");
    let place = |path: &str, text: &str| {
        let file = root.path().join(path);
        std::fs::create_dir_all(file.parent().expect("a directory")).expect("made");
        std::fs::write(file, text).expect("written");
    };
    place("etc/nftables.conf", ruleset);
    place("etc/atomos/handshakes.nft", HANDSHAKES);
    root
}

/// A new TCP connection from `source` to `destination`'s `port`, arriving
/// on `input` -- or, with none, sent by the machine.
fn tcp(input: Option<&str>, (source, destination): (&str, &str), port: u16) -> Packet {
    Packet {
        input: input.map(name),
        output: None,
        protocol: 6,
        source: source.parse().expect("an address"),
        destination: destination.parse().expect("an address"),
        source_port: Some(40_000),
        destination_port: Some(port),
        icmp_type: None,
        flags: Some(0b10),
        state: State::New,
    }
}

/// The fates of `packet` by the tests' ruleset under `root`, against
/// `model`.
fn fates_of(root: &Path, packet: &Packet, model: &Model) -> Result<Vec<Fate>, Unexplained> {
    let loaded = packet::load(root)?;
    packet::fates(&loaded, packet, model, &enforced_sets(ACCOUNTS))
}

/// The rule of the tests' ruleset at `line` of `chain`, with its text and
/// comment.
fn rule(chain: &str, line: usize, text: &str, comment: &str) -> Rule {
    Rule {
        table: "atomos".to_owned(),
        chain: chain.to_owned(),
        line: Some(line),
        text: Some(text.to_owned()),
        comment: Some(comment.to_owned()),
    }
}

/// The policy of `chain`.
fn policy(chain: &str) -> Rule {
    Rule {
        table: "atomos".to_owned(),
        chain: chain.to_owned(),
        line: None,
        text: None,
        comment: None,
    }
}

/// Verifies: REQ-NET-703. Technique: partition. Oracle: specification.
///
/// What arrives for the machine: an administrator's SSH from the lan is
/// accepted by the rule that says so, the only way -- the quarantine,
/// which the model fills, holds none of the lan's, so it is no
/// assumption --; the same from the internet meets the input chain's
/// policy.
#[test]
fn a_packet_for_the_machine_meets_the_rule_that_decides_it() {
    let root = root(RULESET);
    let model = gateway(&[]);
    let from_the_lan = tcp(Some("lan"), ("192.168.10.50", "192.168.10.1"), 22);
    assert_eq!(
        fates_of(root.path(), &from_the_lan, &model).expect("explained"),
        [Fate {
            verdict: Verdict::Accepted,
            decided_by: None,
            accepted_by: vec![rule(
                "input",
                17,
                "iifname \"lan\" tcp dport 22 accept",
                "the administrators, from the lan"
            )],
            assuming: Vec::new(),
        }]
    );
    let from_the_internet = tcp(Some("wan"), ("198.51.100.7", "203.0.113.10"), 22);
    assert_eq!(
        fates_of(root.path(), &from_the_internet, &model).expect("explained"),
        [Fate {
            verdict: Verdict::Dropped,
            decided_by: Some(policy("input")),
            accepted_by: Vec::new(),
            assuming: Vec::new(),
        }]
    );
}

/// Verifies: REQ-NET-703. Technique: partition. Oracle: specification.
///
/// A packet's state is the tracker's: one of a connection the machine
/// answered, or one related to it, is accepted by the rule that says so;
/// an invalid one is not, and meets the policy; a new one without ports
/// -- an echo request -- meets the policy as well.
#[test]
fn a_packet_s_state_is_what_the_tracker_s_rule_reads() {
    let root = root(RULESET);
    let model = gateway(&[]);
    let answered = rule(
        "input",
        15,
        "ct state established,related accept",
        "what the machine answered",
    );
    let from_the_internet = |state| Packet {
        state,
        ..tcp(Some("wan"), ("198.51.100.7", "203.0.113.10"), 22)
    };
    for state in [State::Established, State::Related] {
        assert_eq!(
            fates_of(root.path(), &from_the_internet(state), &model).expect("explained"),
            [Fate {
                verdict: Verdict::Accepted,
                decided_by: None,
                accepted_by: vec![answered.clone()],
                assuming: Vec::new(),
            }],
            "{state:?}"
        );
    }
    let dropped = [Fate {
        verdict: Verdict::Dropped,
        decided_by: Some(policy("input")),
        accepted_by: Vec::new(),
        assuming: Vec::new(),
    }];
    assert_eq!(
        fates_of(root.path(), &from_the_internet(State::Invalid), &model).expect("explained"),
        dropped
    );
    let echo = Packet {
        protocol: 1,
        source_port: None,
        destination_port: None,
        icmp_type: Some(8),
        flags: None,
        ..from_the_internet(State::New)
    };
    assert_eq!(
        fates_of(root.path(), &echo, &model).expect("explained"),
        dropped
    );
}

/// Verifies: REQ-NET-703. Technique: partition. Oracle: specification.
///
/// A file two tables include is read for each of them: a ruleset whose
/// second table includes the limit too reads and decides as one with the
/// first alone.
#[test]
fn a_file_two_tables_include_serves_both() {
    let twice =
        format!("{RULESET}\ntable inet other {{\n\tinclude \"/etc/atomos/handshakes.nft\"\n}}\n");
    let packet = tcp(Some("lan"), ("192.168.10.50", "192.168.10.1"), 22);
    let model = gateway(&[]);
    assert_eq!(
        fates_of(root(&twice).path(), &packet, &model).expect("explained"),
        fates_of(root(RULESET).path(), &packet, &model).expect("explained")
    );
}

/// Verifies: REQ-NET-703. Technique: state transition. Oracle:
/// specification.
///
/// The model's enforcement decides the quarantine's set: once it holds the
/// client, its SSH is dropped at the quarantine's rule, and only there.
#[test]
fn the_model_s_enforcement_decides_a_set_it_fills() {
    let root = root(RULESET);
    let packet = tcp(Some("lan"), ("192.168.10.50", "192.168.10.1"), 22);
    let quarantined = gateway(&["192.168.10.48/29"]);
    assert_eq!(
        fates_of(root.path(), &packet, &quarantined).expect("explained"),
        [Fate {
            verdict: Verdict::Dropped,
            decided_by: Some(rule(
                "input",
                16,
                "ip saddr @respond.quarantined drop",
                "a client the responder quarantined"
            )),
            accepted_by: Vec::new(),
            assuming: Vec::new(),
        }]
    );
    // Another client's quarantine is no fate of this one's.
    let other = gateway(&["192.168.10.60/32"]);
    assert_eq!(
        fates_of(root.path(), &packet, &other).expect("explained")[0].verdict,
        Verdict::Accepted
    );
}

/// Verifies: REQ-NET-703. Technique: partition. Oracle: specification.
///
/// A packet crossing the machine: the threat feed's set, which the model
/// does not fill, is followed both ways, each fate saying what it
/// assumes; the interface it leaves by, unsaid, is every one, each fate
/// saying the ones it holds for.
#[test]
fn what_the_model_does_not_know_is_said_beside_each_fate() {
    let root = root(RULESET);
    let model = gateway(&[]);
    let packet = tcp(Some("lan"), ("192.168.10.50", "198.51.100.7"), 443);
    let fates = fates_of(root.path(), &packet, &model).expect("explained");
    // The set is filled at run time: taken as unbounded, and said so.
    let taken = "the set threats, filled at run time and taken as able to hold any value,";
    let listed = format!("{taken} holds its ip daddr");
    let unlisted = format!("{taken} does not hold its ip daddr");
    assert!(fates.contains(&Fate {
        verdict: Verdict::Dropped,
        decided_by: Some(rule(
            "forward",
            25,
            "ip daddr @threats drop",
            "what a threat feed lists"
        )),
        accepted_by: Vec::new(),
        assuming: vec![listed],
    }));
    let accepted: Vec<&Fate> = fates
        .iter()
        .filter(|fate| fate.verdict == Verdict::Accepted)
        .collect();
    assert_eq!(
        accepted,
        [&Fate {
            verdict: Verdict::Accepted,
            decided_by: None,
            accepted_by: vec![rule(
                "forward",
                26,
                "iifname \"lan\" oifname \"wan\" accept",
                "the lan to the internet"
            )],
            assuming: vec![
                unlisted.clone(),
                "the interface it leaves by: wan".to_owned()
            ],
        }]
    );
    // Said to leave by the wan, it is no question which.
    let leaving = Packet {
        output: Some(name("wan")),
        ..packet
    };
    let fates = fates_of(root.path(), &leaving, &model).expect("explained");
    assert!(fates.contains(&Fate {
        verdict: Verdict::Accepted,
        decided_by: None,
        accepted_by: vec![rule(
            "forward",
            26,
            "iifname \"lan\" oifname \"wan\" accept",
            "the lan to the internet"
        )],
        assuming: vec![unlisted],
    }));
}

/// Verifies: REQ-NET-703. Technique: partition. Oracle: specification.
///
/// A limit the ruleset declares in a file its table includes -- read from
/// that file -- is over or within: two fates, each saying which.
#[test]
fn a_limit_s_both_ways_are_fates() {
    let root = root(RULESET);
    let model = gateway(&[]);
    let packet = tcp(Some("wan"), ("198.51.100.7", "203.0.113.10"), 443);
    let fates = fates_of(root.path(), &packet, &model).expect("explained");
    assert_eq!(
        fates,
        [
            Fate {
                verdict: Verdict::Dropped,
                decided_by: Some(rule(
                    "input",
                    18,
                    "iifname \"wan\" tcp dport 443 limit name \"handshakes\" drop",
                    "past the proxy's limit"
                )),
                accepted_by: Vec::new(),
                assuming: vec!["the limit of the rule at line 18 matches".to_owned()],
            },
            Fate {
                verdict: Verdict::Accepted,
                decided_by: None,
                accepted_by: vec![rule(
                    "input",
                    19,
                    "iifname \"wan\" tcp dport 443 accept",
                    "the web server"
                )],
                assuming: vec!["the limit of the rule at line 18 does not match".to_owned()],
            },
        ]
    );
}

/// Verifies: REQ-NET-703. Technique: partition. Oracle: specification.
///
/// A handshake's first segment to the proxied port is the SYN proxy's; a
/// tunnel's frame is dropped where what it carries meets the rule's test,
/// and meets the policy where it does not -- each fate saying which.
#[test]
fn the_syn_proxy_and_what_a_packet_carries_are_fates_of_their_own() {
    let root = root(RULESET);
    let model = gateway(&[]);
    let proxied = tcp(Some("wan"), ("198.51.100.7", "203.0.113.10"), 8443);
    assert_eq!(
        fates_of(root.path(), &proxied, &model).expect("explained"),
        [Fate {
            verdict: Verdict::Proxied,
            decided_by: Some(rule(
                "input",
                20,
                "iifname \"wan\" tcp dport 8443 synproxy mss 1460 wscale 7 timestamp sack-perm",
                "the proxied port"
            )),
            accepted_by: Vec::new(),
            assuming: Vec::new(),
        }]
    );
    let tunnel = Packet {
        protocol: 17,
        flags: None,
        ..tcp(Some("wan"), ("198.51.100.7", "203.0.113.10"), 4789)
    };
    assert_eq!(
        fates_of(root.path(), &tunnel, &model).expect("explained"),
        [
            Fate {
                verdict: Verdict::Dropped,
                decided_by: Some(rule(
                    "input",
                    21,
                    "iifname \"wan\" udp dport 4789 @th,64,32 0x1000000 drop",
                    "a tunnel's frames"
                )),
                accepted_by: Vec::new(),
                assuming: vec!["what it carries meets the test of the rule at line 21".to_owned()],
            },
            Fate {
                verdict: Verdict::Dropped,
                decided_by: Some(policy("input")),
                accepted_by: Vec::new(),
                assuming: vec![
                    "what it carries does not meet the test of the rule at line 21".to_owned()
                ],
            },
        ]
    );
}

/// The ruleset of a port counted once per connection, as the `firewall`
/// module writes a TCP opening's ceiling: the rest of a connection refused
/// dropped, its first packet after the handshake counted against its
/// sender and refused with a reset over the ceiling.
const COUNTED: &str = "flush ruleset

table inet atomos {
\tset ssh.lan {
\t\ttype ipv4_addr
\t\tsize 65535
\t\tflags dynamic,timeout
\t\ttimeout 10m
\t}
\tchain input {
\t\ttype filter hook input priority filter; policy drop;
\t\tiifname \"lan\" tcp dport 22 ct mark & 0x80000000 == 0x80000000 drop\t# the rest of a connection refused
\t\tiifname \"lan\" tcp dport 22 ct state established ct direction original ct expiration > 1m ct mark & 0x40000000 == 0x00000000 ct mark set ct mark | 0x40000000 update @ssh.lan { ip saddr limit rate over 30/minute burst 5 packets } ct mark set ct mark | 0x80000000 reject with tcp reset\t# attempts from one client
\t\tct state established,related accept\t# what the machine answered
\t}
}
";

/// Verifies: REQ-NET-703. Technique: partition. Oracle: specification.
///
/// A packet of an established connection to a port counted once per
/// connection: refused with a reset where its connection was not counted
/// yet, has time left past the handshake's and is over its sender's
/// ceiling -- said by the rule, and by what its connection's mark and time
/// left are --, and dropped where an earlier packet refused the connection.
#[test]
fn a_connection_over_its_sender_s_ceiling_is_refused_with_a_reset_said_by_its_mark() {
    let root = root(COUNTED);
    let model = gateway(&[]);
    let packet = Packet {
        flags: Some(0b1_0000),
        state: State::Established,
        ..tcp(Some("lan"), ("192.168.10.50", "192.168.10.1"), 22)
    };
    let fates = fates_of(root.path(), &packet, &model).expect("explained");
    let counted = rule(
        "input",
        13,
        "iifname \"lan\" tcp dport 22 ct state established ct direction original ct expiration > \
         1m ct mark & 0x40000000 == 0x00000000 ct mark set ct mark | 0x40000000 update @ssh.lan { \
         ip saddr limit rate over 30/minute burst 5 packets } ct mark set ct mark | 0x80000000 \
         reject with tcp reset",
        "attempts from one client",
    );
    let reset = fates
        .iter()
        .find(|fate| fate.verdict == Verdict::Reset)
        .unwrap_or_else(|| panic!("a fate refused with a reset: {fates:#?}"));
    assert_eq!(reset.decided_by.as_ref(), Some(&counted), "{fates:#?}");
    for said in [
        "its connection's mark, as earlier packets left it, has the bit 0x80000000 clear",
        "its connection's mark, as earlier packets left it, has the bit 0x40000000 clear",
        "the time its connection has left meets the test of the rule at line 13",
        "the limit of the rule at line 13 matches",
    ] {
        assert!(
            reset.assuming.iter().any(|assumed| assumed == said),
            "{said}: {fates:#?}"
        );
    }
    let refused = rule(
        "input",
        12,
        "iifname \"lan\" tcp dport 22 ct mark & 0x80000000 == 0x80000000 drop",
        "the rest of a connection refused",
    );
    assert!(
        fates.iter().any(|fate| {
            fate.verdict == Verdict::Dropped
                && fate.decided_by.as_ref() == Some(&refused)
                && fate.assuming.iter().any(|assumed| {
                    assumed
                        == "its connection's mark, as earlier packets left it, has the bit \
                            0x80000000 set"
                })
        }),
        "{fates:#?}"
    );
    // Not counted again, or with no more than a handshake's time left: on
    // to what the machine answered.
    assert!(
        fates.iter().any(|fate| {
            fate.verdict == Verdict::Accepted
                && fate.assuming.iter().any(|assumed| {
                    assumed
                        == "the time its connection has left does not meet the test of the rule \
                            at line 13"
                })
        }),
        "{fates:#?}"
    );
}

/// Verifies: REQ-NET-703. Technique: partition. Oracle: specification.
///
/// What the machine sends itself meets the output chain: mail to the
/// internet is dropped at its rule; anything else is accepted by the
/// chain's policy.
#[test]
fn a_packet_the_machine_sends_meets_the_output_chain() {
    let root = root(RULESET);
    let model = gateway(&[]);
    let mail = Packet {
        output: Some(name("wan")),
        ..tcp(None, ("203.0.113.10", "198.51.100.25"), 25)
    };
    assert_eq!(
        fates_of(root.path(), &mail, &model).expect("explained"),
        [Fate {
            verdict: Verdict::Dropped,
            decided_by: Some(rule(
                "output",
                30,
                "oifname \"wan\" tcp dport 25 drop",
                "no mail from the machine"
            )),
            accepted_by: Vec::new(),
            assuming: Vec::new(),
        }]
    );
    let web = Packet {
        output: Some(name("wan")),
        ..tcp(None, ("203.0.113.10", "198.51.100.25"), 443)
    };
    assert_eq!(
        fates_of(root.path(), &web, &model).expect("explained"),
        [Fate {
            verdict: Verdict::Accepted,
            decided_by: None,
            accepted_by: Vec::new(),
            assuming: Vec::new(),
        }]
    );
}

/// Verifies: REQ-NET-703. Technique: error guessing. Oracle:
/// specification.
///
/// Where nothing can be said, why: no ruleset in the image, a ruleset that
/// does not read, a file its table includes that is not there, a packet to
/// the machine said to leave by an interface.
#[test]
fn what_cannot_be_explained_says_why() {
    let model = gateway(&[]);
    let packet = tcp(Some("lan"), ("192.168.10.50", "192.168.10.1"), 22);
    let empty = atomos_testkit::shallow::directory("explain").expect("a directory");
    assert_eq!(
        atomos_error::said(&packet::load(empty.path()).expect_err("no ruleset")),
        format!(
            "the image carries no ruleset at {}",
            empty.path().join("etc/nftables.conf").display()
        )
    );
    let broken = root("table inet atomos {\n\tchain input {\n");
    assert!(matches!(
        packet::load(broken.path()),
        Err(Unexplained::Unreadable(_))
    ));
    let unincluded = root(RULESET);
    std::fs::remove_file(unincluded.path().join("etc/atomos/handshakes.nft")).expect("removed");
    assert!(matches!(
        packet::load(unincluded.path()),
        Err(Unexplained::Unread { .. })
    ));
    let root = root(RULESET);
    let addressed = Packet {
        output: Some(name("wan")),
        ..packet
    };
    assert_eq!(
        atomos_error::said(&fates_of(root.path(), &addressed, &model).expect_err("refused")),
        "a packet to 192.168.10.1 is the machine's to take in, and leaves by no interface"
    );
}

/// Verifies: REQ-NET-703. Technique: partition. Oracle: specification.
///
/// What the destination is to the machine, by the addresses its links
/// hold: its own on the link it came by, its own on another, one of the
/// loopback's prefix, a link's broadcast -- its own or another's --, the
/// limited broadcast and a group -- each the machine's, the
/// policy deciding what the lan's SSH rule does not accept -- and a
/// remote one, which crosses it.
#[test]
fn the_destination_is_judged_by_the_addresses_the_links_hold() {
    let root = root(RULESET);
    let model = gateway(&[]);
    let to = |destination: &str| {
        let packet = Packet {
            destination_port: Some(23),
            ..tcp(Some("lan"), ("192.168.10.50", destination), 23)
        };
        fates_of(root.path(), &packet, &model).expect("explained")
    };
    let dropped_by_input = [Fate {
        verdict: Verdict::Dropped,
        decided_by: Some(policy("input")),
        accepted_by: Vec::new(),
        assuming: Vec::new(),
    }];
    for destination in [
        "192.168.10.1",
        "203.0.113.10",
        "127.0.0.2",
        "192.168.10.255",
        "203.0.113.255",
        "255.255.255.255",
        "224.0.0.251",
    ] {
        assert_eq!(to(destination), dropped_by_input, "{destination}");
    }
    assert!(
        to("198.51.100.7").iter().all(|fate| fate
            .decided_by
            .as_ref()
            .is_none_or(|rule| rule.chain == "forward")),
        "crossing"
    );
}

/// Verifies: REQ-NET-703. Technique: exhaustive. Oracle: specification.
///
/// The sets the enforcement fills are those the scope table's rows ask
/// for elements of -- the responder's two --, and none without a row.
#[test]
fn the_enforced_sets_are_the_scope_table_s() {
    assert_eq!(
        enforced_sets(ACCOUNTS),
        BTreeSet::from(["respond.destinations", "respond.quarantined"])
    );
    assert_eq!(enforced_sets(&[]), BTreeSet::new());
}

/// Verifies: REQ-NET-703. Technique: exhaustive. Oracle: specification.
///
/// Each state by its word, and an unsaid one is a new connection's.
#[test]
fn a_packet_s_state_is_one_of_the_tracker_s() {
    let words: Vec<&str> = State::ALL.iter().map(|state| state.word()).collect();
    assert_eq!(words, ["new", "established", "related", "invalid"]);
}

/// A fate as the differential compares it: its verdict, the rule that
/// decided it, the rules that accepted it, what it assumes.
type Compared = (Verdict, Option<String>, Vec<String>, Vec<String>);

/// The fates as the differential compares them: by what the rules say, not
/// the lines they are on.
fn compared(fates: Vec<Fate>) -> Vec<Compared> {
    let said = |rule: &Rule| {
        format!(
            "{} {} {:?}",
            rule.chain,
            rule.text.as_deref().unwrap_or("policy"),
            rule.comment
        )
    };
    fates
        .into_iter()
        .map(|fate| {
            (
                fate.verdict,
                fate.decided_by.as_ref().map(said),
                fate.accepted_by.iter().map(said).collect(),
                fate.assuming,
            )
        })
        .collect()
}

/// The tests' ruleset with the quarantine's set fixed to `elements`, as a
/// ruleset that is the whole of it declares one: constant, filled by its
/// own text.
fn fixed(elements: &[String]) -> String {
    let declared = if elements.is_empty() {
        "\t\ttype ipv4_addr\n\t\tflags constant, interval\n".to_owned()
    } else {
        format!(
            "\t\ttype ipv4_addr\n\t\tflags constant, interval\n\t\telements = {{ {} }}\n",
            elements.join(", ")
        )
    };
    RULESET.replacen(
        "\tset respond.quarantined {\n\t\ttype ipv4_addr\n\t\tflags interval\n",
        &format!("\tset respond.quarantined {{\n{declared}"),
        1,
    )
}

proptest::proptest! {
    // Each case reads and evaluates the ruleset twice, once with the set
    // fixed in its text: half the tier's default keeps the file's run
    // short while its three ports, 64 hosts and up to six prefixes still
    // meet held, unheld and overlapping elements many times over.
    #![proptest_config(atomos_testkit::properties::with_cases(128))]

    /// Verifies: REQ-NET-703. Technique: differential. Oracle: the
    /// evaluation of the same ruleset with the set fixed in its text.
    ///
    /// For any quarantine and any client's packet, the fates the model's
    /// enforcement decides are those of the ruleset that holds the same
    /// elements itself -- two ways of knowing a set, one answer.
    #[test]
    fn the_model_s_elements_decide_as_the_ruleset_s_own_would(
        elements in proptest::collection::btree_set((0..64_u8, 29..=32_u8), 0..6),
        host in 0..64_u8,
        port in proptest::sample::select(vec![22_u16, 23, 443]),
    ) {
        let written: Vec<String> = elements
            .iter()
            .map(|(host, length)| {
                let prefix: atomos_ip_address::Prefix =
                    format!("192.168.10.{host}/{length}").parse().expect("a prefix");
                prefix.network().to_string()
            })
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let quarantined: Vec<&str> = written.iter().map(String::as_str).collect();
        let model = gateway(&quarantined);
        let packet = tcp(Some("lan"), (&format!("192.168.10.{host}"), "192.168.10.1"), port);
        let by_the_model = fates_of(root(RULESET).path(), &packet, &model).expect("explained");
        let own = root(&fixed(&written));
        let loaded = packet::load(own.path()).expect("loaded");
        let by_the_ruleset = packet::fates(&loaded, &packet, &model, &BTreeSet::new())
            .expect("explained");
        proptest::prop_assert_eq!(compared(by_the_model), compared(by_the_ruleset));
    }
}

/// A member of a cluster's ruleset, as the `firewall` module writes its
/// kind: its own pods' addresses in a set k3s's unit fills by a file the
/// ruleset includes after its table by a pattern, a pod's interface held
/// to them, and the pods' way to the internet.
const MEMBER: &str = "flush ruleset

table inet atomos {
\tset pods_own {
\t\ttype ipv4_addr
\t\tflags interval
\t}
\tchain early {
\t\ttype filter hook prerouting priority raw; policy accept;
\t\tiifname \"veth*\" ip saddr != @pods_own counter drop\t# a pod sending as another's
\t}
\tchain forward {
\t\ttype filter hook forward priority filter; policy drop;
\t\tiifname \"veth*\" oifname \"wan\" accept\t# the pods to the internet
\t}
}

include \"/run/atomos-k3s-pods/*.nft\"
";

/// Where k3s's unit writes the member's pods' own addresses
/// (`atomos_node::pods::DIRECTORY`), which [`MEMBER`] includes.
const PODS: &str = "run/atomos-k3s-pods";

/// The file of the member's pods' own `subnet` as atomos-node writes it
/// (`atomos_node::pods::file`, whose tests hold its text).
fn pods_file(subnet: &str) -> String {
    format!(
        "# Written by atomos-node: the addresses this member's own pods send\n\
         # from (decision 0148), as flannel says them.\n\
         flush set inet atomos pods_own\n\
         add element inet atomos pods_own {{ {subnet} }}\n"
    )
}

/// A member's root holding [`MEMBER`] and, in the pods' directory, each of
/// `files` by its name and text.
fn member(files: &[(&str, &str)]) -> atomos_testkit::shallow::Directory {
    let root = root(MEMBER);
    let directory = root.path().join(PODS);
    for (name, text) in files {
        std::fs::create_dir_all(&directory).expect("made");
        std::fs::write(directory.join(name), text).expect("written");
    }
    root
}

/// A new connection from a pod of `source`, arriving on its interface and
/// leaving by the wan for the internet.
fn from_a_pod(source: &str) -> Packet {
    Packet {
        output: Some(name("wan")),
        ..tcp(Some("veth1"), (source, "198.51.100.7"), 443)
    }
}

/// Verifies: REQ-NET-703. Technique: state transition (before k3s's first
/// start, once it wrote the member's subnet, written again), partition (a
/// pod of the member's, another member's). Oracle: specification (nft(8):
/// a pattern included is every file it matches, in their sorted order; the
/// file atomos-node writes and loads).
///
/// A pod's packet on a member of a cluster: before k3s wrote the member's
/// own pods' addresses, both ways, each saying what it assumes of the set;
/// once written, the file the ruleset includes decides -- the member's own
/// pod reaches the internet, another member's address is dropped where a
/// pod is held to its own, neither assuming anything of the set.
#[test]
fn a_pod_s_packet_is_explained_by_the_pods_file_the_ruleset_includes() {
    let model = gateway(&[]);
    let held = rule(
        "early",
        10,
        "iifname \"veth*\" ip saddr != @pods_own counter drop",
        "a pod sending as another's",
    );
    let out = rule(
        "forward",
        14,
        "iifname \"veth*\" oifname \"wan\" accept",
        "the pods to the internet",
    );
    let dropped = Fate {
        verdict: Verdict::Dropped,
        decided_by: Some(held),
        accepted_by: Vec::new(),
        assuming: Vec::new(),
    };
    let accepted = Fate {
        verdict: Verdict::Accepted,
        decided_by: None,
        accepted_by: vec![out],
        assuming: Vec::new(),
    };
    // No file yet: the set is run time's, followed both ways.
    let unwritten = member(&[]);
    let taken = "the set pods_own, filled at run time and taken as able to hold any value,";
    assert_eq!(
        fates_of(unwritten.path(), &from_a_pod("10.42.2.7"), &model).expect("explained"),
        [
            Fate {
                assuming: vec![format!("{taken} does not hold its ip saddr")],
                ..dropped.clone()
            },
            Fate {
                assuming: vec![format!("{taken} holds its ip saddr")],
                ..accepted.clone()
            },
        ]
    );
    // Written: the member's own pod goes out, another member's is dropped.
    let written = member(&[("own.nft", &pods_file("10.42.2.0/24"))]);
    assert_eq!(
        fates_of(written.path(), &from_a_pod("10.42.2.7"), &model).expect("explained"),
        std::slice::from_ref(&accepted)
    );
    let other_member_s = fates_of(written.path(), &from_a_pod("10.42.9.7"), &model);
    assert_eq!(
        other_member_s.as_ref().expect("explained"),
        std::slice::from_ref(&dropped)
    );
    // As the service answers it, its keys sorted: how the claim
    // networks:pods_explained finds a first fate that assumes nothing and
    // the rule that decides it.
    let answer = atomos_json::json!({ "fates": other_member_s.expect("explained") }).to_string();
    assert!(
        answer.starts_with(
            "{\"fates\":[{\"acceptedBy\":[],\"assuming\":[],\"decidedBy\":{\"chain\":"
        ),
        "{answer}"
    );
    // Every file of the pattern in its sorted order, the last flush
    // standing; none that begins with a dot, none of another ending.
    let several = member(&[
        (
            "a.nft",
            "add element inet atomos pods_own { 10.42.9.0/24 }\n",
        ),
        ("own.nft", &pods_file("10.42.2.0/24")),
        (
            ".own.nft",
            "add element inet atomos pods_own { 10.42.9.0/24 }\n",
        ),
        (
            "own.nft.new",
            "add element inet atomos pods_own { 10.42.9.0/24 }\n",
        ),
    ]);
    // A directory its name matches, passed over.
    std::fs::create_dir(several.path().join(PODS).join("b.nft")).expect("made");
    assert_eq!(
        fates_of(several.path(), &from_a_pod("10.42.9.7"), &model).expect("explained"),
        [dropped]
    );
    let after = member(&[
        ("own.nft", &pods_file("10.42.2.0/24")),
        (
            "z.nft",
            "add element inet atomos pods_own { 10.42.9.0/24 }\n",
        ),
    ]);
    assert_eq!(
        fates_of(after.path(), &from_a_pod("10.42.9.7"), &model).expect("explained"),
        [accepted]
    );
}

/// Verifies: REQ-NET-703. Technique: partition. Oracle: specification.
///
/// What the pods' files cannot tell, said: a file that does not read, by
/// its path; a directory that cannot be listed and a file that cannot be
/// read, by theirs; a pattern of another form than atomos writes.
#[test]
fn a_pods_file_that_does_not_read_or_a_pattern_of_another_form_says_why() {
    let broken = member(&[(
        "own.nft",
        "add element inet atomos nowhere { 10.42.2.0/24 }\n",
    )]);
    let said = atomos_error::said(&packet::load(broken.path()).expect_err("refused"));
    assert!(
        said.starts_with(&format!(
            "{}, which the ruleset includes after its tables, does not read: line 1: the set \
             nowhere of the table atomos where a set the ruleset declares belongs",
            broken.path().join("run/atomos-k3s-pods/own.nft").display()
        )),
        "{said}"
    );
    // A directory that is none, and a file of the pattern that is not
    // there to read: each said by its path.
    let flat = member(&[]);
    std::fs::create_dir_all(flat.path().join("run")).expect("made");
    std::fs::write(flat.path().join(PODS), "").expect("written");
    let gone = member(&[]);
    std::fs::create_dir_all(gone.path().join(PODS)).expect("made");
    std::os::unix::fs::symlink("nowhere", gone.path().join(PODS).join("own.nft")).expect("linked");
    for (unread, path) in [(&flat, PODS.to_owned()), (&gone, format!("{PODS}/own.nft"))] {
        let said = atomos_error::said(&packet::load(unread.path()).expect_err("refused"));
        assert!(
            said.starts_with(&format!(
                "{} cannot be read: ",
                unread.path().join(&path).display()
            )),
            "{said}"
        );
    }
    for pattern in [
        "/run/atomos-k3s-pods/[ab].nft",
        "/run/*/own.nft",
        "/run/x/own*",
    ] {
        let other = root(&MEMBER.replacen("/run/atomos-k3s-pods/*.nft", pattern, 1));
        assert_eq!(
            atomos_error::said(&packet::load(other.path()).expect_err("refused")),
            format!("the ruleset includes {pattern}, a pattern the explanation does not expand"),
            "{pattern}"
        );
    }
}

/// The member's ruleset with its pods' set fixed to `subnet`, as a ruleset
/// that is the whole of it declares one: constant, filled by its own text.
fn member_fixed(subnet: &str) -> String {
    MEMBER.replacen(
        "\t\ttype ipv4_addr\n\t\tflags interval\n",
        &format!(
            "\t\ttype ipv4_addr\n\t\tflags constant, interval\n\t\telements = {{ {subnet} }}\n"
        ),
        1,
    )
}

proptest::proptest! {
    // Each case writes a member's root and evaluates the ruleset twice: a
    // hundred and twenty-eight keep the run short while the subnet's 256
    // own octets, 13 lengths and every pod's source meet the set's edges,
    // within it and outside it, many times over.
    #![proptest_config(atomos_testkit::properties::with_cases(128))]

    /// Verifies: REQ-NET-703. Technique: differential. Oracle: the
    /// evaluation of the same ruleset with the set fixed in its text.
    ///
    /// For any subnet a member's pods are given and any pod's source, the
    /// fates the pods' file decides are those of the ruleset that holds
    /// the subnet itself.
    #[test]
    fn the_pods_file_decides_as_the_ruleset_s_own_set_would(
        own in 0..=255_u8,
        length in 16..=28_u8,
        third in 0..=255_u8,
        fourth in 1..=254_u8,
    ) {
        let subnet: atomos_ip_address::Prefix =
            format!("10.42.{own}.0/{length}").parse().expect("a subnet");
        let subnet = subnet.network().to_string();
        let model = gateway(&[]);
        let packet = from_a_pod(&format!("10.42.{third}.{fourth}"));
        let by_the_file = fates_of(
            member(&[("own.nft", &pods_file(&subnet))]).path(),
            &packet,
            &model,
        )
        .expect("explained");
        let own = root(&member_fixed(&subnet));
        let loaded = packet::load(own.path()).expect("loaded");
        let by_the_ruleset = packet::fates(&loaded, &packet, &model, &BTreeSet::new())
            .expect("explained");
        proptest::prop_assert_eq!(compared(by_the_file), compared(by_the_ruleset));
    }
}
