// SPDX-License-Identifier: Apache-2.0

//! A plan written by the one writer and read by the one reader: a gateway's
//! whole plan read back as it was written, and each way a plan can fail to
//! hold together refused, naming what does not.

use std::net::{IpAddr, Ipv4Addr};

use atomos_ip_address::Family;
use atomos_network_plan::{
    Address, Addressing, Authentication, BondMode, Card, CongestionControl, Country, Error,
    InterfaceName, Link, LinkKind, MacvlanMode, Network, Peer, Place, Plan, Port, PortFlag,
    Renewal, Route, Rule, Secret, SecretReference, Session, Span, Veto, VlanId, Vlans, Vrrp,
    VrrpGroup, WAY_OUT_CONGESTION, WORLD, WayOut, Wlan, Work, read,
};
use proptest::prelude::{any, proptest};

fn name(text: &str) -> InterfaceName {
    InterfaceName::try_from(text.to_owned()).expect("a link's name")
}

fn vlan(id: u16) -> VlanId {
    VlanId::try_from(id).expect("a VLAN id")
}

fn entry(text: &str) -> SecretReference {
    SecretReference::try_from(text.to_owned()).expect("an entry's name")
}

fn link(text: &str, kind: LinkKind) -> Link {
    Link {
        name: name(text),
        kind,
        master: None,
    }
}

/// A wired card in the PCI slot `slot` (`pci-0000:00:<slot>.0`).
fn wired(slot: u8) -> LinkKind {
    LinkKind::Ethernet {
        card: card(&format!("pci-0000:00:{slot:02x}.0")),
    }
}

fn card(written: &str) -> Card {
    written.parse().expect("a card")
}

fn network(text: &str, link: &str, addressing: Addressing) -> Network {
    Network {
        name: name(text),
        link: name(link),
        addressing,
        way_out: None,
    }
}

/// The gateway's links: two sockets in a bond carrying the LAN and a VLAN
/// on it, a VLAN of the provider's on a third socket, a fourth socket, a
/// guest card, a bridge with a port, a dummy, a macvlan and a `WireGuard`
/// link.
fn links() -> Vec<Link> {
    let mut members = [link("lan_a", wired(0x10)), link("lan_b", wired(0x11))];
    for member in &mut members {
        member.master = Some(name("lan"));
    }
    let mut port = link("lab_port", wired(0x12));
    port.master = Some(name("lab"));
    vec![
        members[0].clone(),
        members[1].clone(),
        link(
            "lan",
            LinkKind::Bond {
                mode: BondMode::Lacp,
            },
        ),
        link(
            "iot",
            LinkKind::Vlan {
                parent: name("lan"),
                id: VlanId::try_from(20).expect("an id"),
            },
        ),
        link("dsl_port", wired(0x13)),
        link(
            "dsl_vlan",
            LinkKind::Vlan {
                parent: name("dsl_port"),
                id: VlanId::try_from(7).expect("an id"),
            },
        ),
        link("cable", wired(0x14)),
        link(
            "guest",
            LinkKind::Wireless {
                card: card("a4:bb:6d:00:1f:01"),
            },
        ),
        link(
            "lab",
            LinkKind::Bridge {
                vlan_filtering: true,
                link_local_learning: false,
                vlans: Vlans {
                    untagged: None,
                    tagged: vec![vlan(30)],
                },
                ports: vec![Port {
                    link: name("lab_port"),
                    vlans: Vlans {
                        untagged: Some(vlan(30)),
                        tagged: vec![vlan(31)],
                    },
                    on: [PortFlag::Learning, PortFlag::Isolated].into(),
                    multicast_groups_most: 64,
                }],
            },
        ),
        port,
        link("loop", LinkKind::Dummy),
        link(
            "probe",
            LinkKind::Macvlan {
                parent: name("cable"),
                mode: MacvlanMode::Private,
            },
        ),
        link(
            "vpn",
            LinkKind::Wireguard {
                port: 51820,
                key: entry("vpn_key"),
                peers: vec![Peer {
                    public: "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=".to_owned(),
                    allowed: vec!["10.9.0.2/32".parse().expect("a prefix")],
                    endpoint: Some("peer.example.net:51820".to_owned()),
                    keepalive: Some(25),
                }],
                beside: None,
            },
        ),
        link(
            "lan-wg",
            LinkKind::Wireguard {
                port: 51821,
                key: entry("lan_wg_key"),
                peers: Vec::new(),
                beside: Some(name("lan")),
            },
        ),
    ]
}

/// A gateway with a little of everything a plan holds: two sockets in a
/// bond carrying the LAN and a VLAN on it, a PPPoE way out over a VLAN of
/// the provider's on a third socket, a DHCP way out in second place, a
/// guest WLAN on its card, a bridge with a port, a dummy, a macvlan, a
/// `WireGuard` network of its own, and a VRRP group.
fn gateway() -> Plan {
    let mut dsl = network("dsl", "dsl", Addressing::Session);
    dsl.way_out = Some(WayOut {
        place: Some(Place {
            metric: 100,
            table: 1001,
        }),
        congestion: Some(WAY_OUT_CONGESTION),
    });
    let mut cable = network("cable", "cable", Addressing::Learnt);
    cable.way_out = Some(WayOut {
        place: Some(Place {
            metric: 200,
            table: 1002,
        }),
        congestion: None,
    });
    let lan = network("lan", "lan", Addressing::Fixed);
    Plan {
        machine: "gw01".to_owned(),
        networks: vec![
            lan,
            network("iot", "iot", Addressing::Fixed),
            dsl,
            cable,
            network("guest", "guest", Addressing::Learnt),
            network("lab", "lab", Addressing::Fixed),
            network("vpn", "vpn", Addressing::Fixed),
        ],
        links: links(),
        addresses: vec![
            Address {
                link: name("lan"),
                local: "192.168.10.1/24".parse().expect("a prefix"),
            },
            Address {
                link: name("iot"),
                local: "192.168.20.1/24".parse().expect("a prefix"),
            },
            Address {
                link: name("lab"),
                local: "2001:db8:5::1/64".parse().expect("a prefix"),
            },
            Address {
                link: name("vpn"),
                local: "10.9.0.1/24".parse().expect("a prefix"),
            },
        ],
        routes: vec![
            Route {
                destination: "0.0.0.0/0".parse().expect("a prefix"),
                gateway: None,
                link: name("dsl"),
                table: 1001,
                metric: 100,
            },
            Route {
                destination: "198.51.100.0/24".parse().expect("a prefix"),
                gateway: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 10, 254))),
                link: name("lan"),
                table: 254,
                metric: 0,
            },
        ],
        rules: gateway_rules(),
        sessions: vec![Session {
            network: name("dsl"),
            over: name("dsl_vlan"),
            username: "dsl-customer-0001".to_owned(),
            authentication: Authentication::Chap,
            password: entry("dsl_password"),
            renewal: Renewal::Within(Span::new(1380, 60).expect("a span")),
        }],
        wlans: vec![Wlan {
            network: name("guest"),
            link: name("guest"),
            ssid: "Office Guests".to_owned(),
            passphrase: entry("guest_passphrase"),
        }],
        vrrp: Some(Vrrp {
            priority: 200,
            partner: 100,
            interval: 100,
            preemption_delay: 10,
            groups: vec![VrrpGroup {
                link: name("lan"),
                id: 10,
                addresses: vec!["192.168.10.254/24".parse().expect("a prefix")],
            }],
        }),
        vetoes: vetoes(),
        country: Some(Country::try_from("DE".to_owned()).expect("a country")),
    }
}

/// A gateway's rules, both asking its first way out's table: one taking
/// every route of it but its default, and one for what carries the way
/// out's mark.
fn gateway_rules() -> Vec<Rule> {
    vec![
        Rule {
            family: Family::Ipv4,
            priority: 1001,
            table: 1001,
            mark: None,
            suppress_prefix_length: Some(0),
        },
        Rule {
            family: Family::Ipv4,
            priority: 2001,
            table: 1001,
            mark: Some(1001),
            suppress_prefix_length: None,
        },
    ]
}

/// A gateway's vetoes: a pool's snapshot and the updater's receiver.
fn vetoes() -> Vec<Veto> {
    vec![
        Veto {
            work: Work::Backup,
            unit: "atomos-backup-snapshot-data.service".to_owned(),
        },
        Veto {
            work: Work::Update,
            unit: "atomos-update-receive@.service".to_owned(),
        },
    ]
}

#[test]
fn a_gateway_s_plan_is_read_as_it_was_written() {
    let plan = gateway();
    let written = plan.json();
    assert!(written.ends_with("}\n"), "{written}");
    assert!(written.contains("\"addressing\": \"session\""), "{written}");
    assert!(written.contains("\"192.168.10.1/24\""), "{written}");
    // The first way out's congestion control by the kernel's name of it,
    // the second keeping the kernel's default.
    assert!(written.contains("\"congestion\": \"bbr\""), "{written}");
    assert!(written.contains("\"congestion\": null"), "{written}");
    let back = read(written.as_bytes()).expect("the plan holds together");
    assert_eq!(back, plan);
    // Every way a session proves itself, every bond and macvlan mode and an
    // empty plan, read back too.
    for authentication in [Authentication::Chap, Authentication::ChapAndPap] {
        let mut other = gateway();
        other.sessions[0].authentication = authentication;
        assert_eq!(read(other.json().as_bytes()).expect("a plan"), other);
    }
    // Every renewal, as its word: the standard, the provider's cut alone,
    // and a span of the day across midnight.
    for (renewal, word) in [
        (Renewal::Learnt, "\"renewal\": \"learnt\""),
        (Renewal::Never, "\"renewal\": \"never\""),
        (
            Renewal::Within(Span::new(1380, 60).expect("a span")),
            "\"renewal\": \"23:00-01:00\"",
        ),
    ] {
        let mut other = gateway();
        other.sessions[0].renewal = renewal;
        let written = other.json();
        assert!(written.contains(word), "{written}");
        assert_eq!(read(written.as_bytes()).expect("a plan"), other);
    }
    for mode in [
        BondMode::ActiveBackup,
        BondMode::BalanceRr,
        BondMode::BalanceXor,
        BondMode::BalanceTlb,
        BondMode::BalanceAlb,
    ] {
        let mut other = gateway();
        other.links[2].kind = LinkKind::Bond { mode };
        assert_eq!(read(other.json().as_bytes()).expect("a plan"), other);
    }
    for mode in [MacvlanMode::Vepa, MacvlanMode::Bridge] {
        let mut other = gateway();
        other.links[11].kind = LinkKind::Macvlan {
            parent: name("cable"),
            mode,
        };
        assert_eq!(read(other.json().as_bytes()).expect("a plan"), other);
    }
    assert_eq!(
        read(Plan::default().json().as_bytes()).expect("a plan"),
        Plan::default()
    );
}

/// REQ: A-7, M4.29 and Q-547's answer -- the two sets of methods there
/// are, and every other word refused naming the decision that refuses it.
/// Technique: partition over the words (the standard, the acknowledged
/// weakening, the method Q-547 removed, the methods M4.29 never admits, a
/// word of nothing). Oracle: the decisions' texts, never the current output.
#[test]
fn a_session_s_methods_are_chap_or_chap_and_pap_and_every_other_word_is_refused() {
    use atomos_network_plan::{PAP_ACKNOWLEDGEMENT, Refused};
    // The two sets, by the words they are written as, and read back.
    for (word, set, pap) in [
        ("chap", Authentication::Chap, false),
        ("pap", Authentication::ChapAndPap, true),
    ] {
        assert_eq!(Authentication::from_word(word), Ok(set));
        assert_eq!(set.word(), word);
        assert_eq!(set.to_string(), word);
        assert_eq!(set.admits_pap(), pap, "{word}");
        let json = atomos_json::to_string(&set).expect("a word");
        assert_eq!(json, format!("\"{word}\""));
        assert_eq!(
            atomos_json::from_str::<Authentication>(&json).expect("a set"),
            set
        );
    }
    // The standard is CHAP alone (A-7).
    assert_eq!(Authentication::default(), Authentication::Chap);
    assert_eq!(PAP_ACKNOWLEDGEMENT, "pppoe-password-in-the-clear");
    // MS-CHAPv2 by Q-547's answer; MS-CHAPv1 and EAP by M4.29; and what
    // names no method -- each saying what to write instead.
    for (word, refusal, decision) in [
        (
            "ms_chap_v2",
            Refused::NotAdmitted("ms_chap_v2".to_owned()),
            "Q-547's answer",
        ),
        (
            "ms_chap",
            Refused::NeverAdmitted("ms_chap".to_owned()),
            "M4.29",
        ),
        (
            "ms_chap_v1",
            Refused::NeverAdmitted("ms_chap_v1".to_owned()),
            "M4.29",
        ),
        ("eap", Refused::NeverAdmitted("eap".to_owned()), "M4.29"),
        (
            "eap_md5",
            Refused::NeverAdmitted("eap_md5".to_owned()),
            "M4.29",
        ),
    ] {
        assert_eq!(Authentication::from_word(word), Err(refusal.clone()));
        let said = refusal.to_string();
        assert!(said.starts_with(&format!("`{word}` ")), "{said}");
        assert!(said.contains(decision), "{said}");
        assert!(said.contains(PAP_ACKNOWLEDGEMENT), "{said}");
        let read = atomos_error::said(
            &atomos_json::from_str::<Authentication>(&format!("\"{word}\"")).expect_err("refused"),
        );
        assert!(read.contains(&said), "{read}");
    }
    // A word that names no method is not repeated, as it may be anything
    // typed (decision 0126), and is told what to write as every other
    // refusal is: never `chap`, the standard a configuration does not
    // write (decision 0082).
    assert_eq!(Authentication::from_word("chap_md5"), Err(Refused::Unknown));
    let said = Refused::Unknown.to_string();
    assert!(said.contains("names no method"), "{said}");
    assert!(said.contains(PAP_ACKNOWLEDGEMENT), "{said}");
    let read = atomos_error::said(
        &atomos_json::from_str::<Authentication>("\"chap_md5\"").expect_err("refused"),
    );
    assert!(read.contains(&said), "{read}");
    assert!(!read.contains("chap_md5"), "{read}");
    assert!(!read.contains("`chap`"), "{read}");
}

#[test]
fn bytes_that_are_no_plan_are_refused_as_malformed() {
    for bad in [
        &b""[..],
        b"{",
        b"[]",
        b"{\"machine\": \"gw01\"}",
        b"\xff\xfe",
    ] {
        let refused = read(bad).expect_err("no plan");
        assert!(matches!(refused, Error::Malformed(_)), "{refused:?}");
        assert_eq!(
            refused.to_string(),
            "the network plan is not one: it is no JSON of a plan's form"
        );
    }
    // A field the plan has no place for, and a value out of its type's
    // bounds, are malformed too: the reader takes nothing it was not made
    // for.
    let unknown = gateway()
        .json()
        .replacen("\"machine\"", "\"extra\": 1, \"machine\"", 1);
    assert!(matches!(read(unknown.as_bytes()), Err(Error::Malformed(_))));
    let untagged = gateway().json().replacen("\"id\": 20", "\"id\": 4095", 1);
    assert!(matches!(
        read(untagged.as_bytes()),
        Err(Error::Malformed(_))
    ));
    let unnamed = gateway().json().replacen("\"loop\"", "\"lo:op\"", 1);
    assert!(matches!(read(unnamed.as_bytes()), Err(Error::Malformed(_))));
    // A congestion control the plan has no word for: CUBIC is the kernel's
    // default, which a way out keeps by naming none, and a name of no
    // control is none.
    for word in ["\"cubic\"", "\"BBR\"", "\"\""] {
        let unknown = gateway().json().replacen(
            "\"congestion\": \"bbr\"",
            &format!("\"congestion\": {word}"),
            1,
        );
        assert!(
            matches!(read(unknown.as_bytes()), Err(Error::Malformed(_))),
            "{word}"
        );
    }
}

/// Verifies: REQ-NET-811. Technique: partition. Oracle: specification.
/// A way out's congestion control is the kernel's name of it and the
/// module that registers it, which the kernel loads as a route names it
/// (`request_module("tcp_%s")`), over every congestion control a plan may
/// name: the kernel's names (`net/ipv4/tcp_bbr.c`, `.name = "bbr"`, its
/// module `tcp_bbr`) and measurement 0397.
#[test]
fn a_congestion_control_is_the_kernel_s_name_and_the_module_that_registers_it() {
    assert_eq!(CongestionControl::ALL, [CongestionControl::Bbr]);
    for control in CongestionControl::ALL {
        assert_eq!(control.module(), format!("tcp_{}", control.word()));
        let json = atomos_json::to_string(&control).expect("a word");
        assert_eq!(json, format!("\"{}\"", control.word()));
        assert_eq!(
            atomos_json::from_str::<CongestionControl>(&json).expect("a control"),
            control
        );
    }
    assert_eq!(WAY_OUT_CONGESTION.word(), "bbr");
    assert_eq!(WAY_OUT_CONGESTION.module(), "tcp_bbr");
}

/// What a broken plan is refused with: the whole sentence.
fn refused(change: impl FnOnce(&mut Plan)) -> String {
    let mut plan = gateway();
    change(&mut plan);
    read(plan.json().as_bytes())
        .expect_err("a plan that does not hold together")
        .to_string()
}

#[test]
fn a_link_declared_twice_or_on_a_link_nothing_declares_is_refused() {
    assert_eq!(
        refused(|plan| plan.links.push(link("loop", LinkKind::Dummy))),
        "the network plan declares the link loop twice"
    );
    assert_eq!(
        refused(|plan| plan.links[3].kind = LinkKind::Vlan {
            parent: name("nowhere"),
            id: VlanId::try_from(20).expect("an id"),
        }),
        "the link iot names nowhere, which the network plan does not declare"
    );
    assert_eq!(
        refused(|plan| plan.links[0].master = Some(name("nowhere"))),
        "the link lan_a names nowhere, which the network plan does not declare"
    );
}

#[test]
fn a_card_is_known_by_its_identity_and_two_names_for_one_card_are_refused() {
    // Requirement: decision 0338 item 4 (netcardevents' decision 1) -- the
    // plan says how the hardware knows each card, by its slot or its
    // permanent address, and refuses one card under two names. Technique:
    // round trip, then one breaker. Oracle: udev's and the settings'
    // written forms, read back as written.
    let written = gateway().json();
    assert!(
        written.contains("\"path\": \"pci-0000:00:10.0\""),
        "{written}"
    );
    assert!(
        written.contains("\"permanent_address\": \"a4:bb:6d:00:1f:01\""),
        "{written}"
    );
    // One card under two names is two links the hardware makes one of: by
    // either form.
    assert_eq!(
        refused(|plan| plan.links[1].kind = wired(0x10)),
        "the network plan declares the card pci-0000:00:10.0 twice"
    );
    assert_eq!(
        refused(|plan| plan.links[0].kind = LinkKind::Ethernet {
            card: card("a4:bb:6d:00:1f:01"),
        }),
        "the network plan declares the card a4:bb:6d:00:1f:01 twice"
    );
    // A card of neither form is no plan's.
    let unidentified = gateway()
        .json()
        .replacen("pci-0000:00:10.0", "pci-0000:00:20.0", 1);
    assert!(matches!(
        read(unidentified.as_bytes()),
        Err(Error::Malformed(_))
    ));
    let uppercase = gateway()
        .json()
        .replacen("a4:bb:6d:00:1f:01", "A4:BB:6D:00:1F:01", 1);
    assert!(matches!(
        read(uppercase.as_bytes()),
        Err(Error::Malformed(_))
    ));
}

#[test]
fn a_link_on_a_link_that_carries_no_frames_is_refused() {
    assert_eq!(
        refused(|plan| plan.links[3].kind = LinkKind::Vlan {
            parent: name("vpn"),
            id: VlanId::try_from(20).expect("an id"),
        }),
        "the link iot names vpn, which is a WireGuard link: it has to be a link that carries \
         frames"
    );
    assert_eq!(
        refused(|plan| plan.links[11].kind = LinkKind::Macvlan {
            parent: name("loop"),
            mode: MacvlanMode::Bridge,
        }),
        "the link probe names loop, which is a dummy link: it has to be a link that carries \
         frames"
    );
}

#[test]
fn a_member_of_the_wrong_kind_or_of_no_bond_or_bridge_is_refused() {
    let member = "it has to be a wired card in a bond; a link that forwards frames in a bridge";
    assert_eq!(
        refused(|plan| plan.links[3].master = Some(name("lan"))),
        format!("the member iot of lan names iot, which is a VLAN device: {member}")
    );
    assert_eq!(
        refused(|plan| plan.links[7].master = Some(name("lab"))),
        format!("the member guest of lab names guest, which is a wireless card: {member}")
    );
    assert_eq!(
        refused(|plan| plan.links[0].master = Some(name("cable"))),
        "the link lan_a names cable, which is a wired card: it has to be a bond or a bridge"
    );
    // A bridge takes a bond, a VLAN, a dummy and a macvlan as its ports.
    for port in [2, 3, 10, 11] {
        let mut plan = gateway();
        plan.links[port].master = Some(name("lab"));
        if port == 2 {
            plan.vrrp = None;
        }
        read(plan.json().as_bytes()).expect("a bridge's port");
    }
}

/// The gateway's plan refused for what `change` does to its bridge `lab`:
/// whether it filters by VLAN, its own VLANs and its ports.
fn bridge_refused(change: impl FnOnce(&mut bool, &mut Vlans, &mut Vec<Port>)) -> String {
    refused(|plan| {
        let LinkKind::Bridge {
            vlan_filtering,
            vlans,
            ports,
            ..
        } = &mut plan.links[8].kind
        else {
            panic!("the gateway's ninth link is its bridge");
        };
        change(vlan_filtering, vlans, ports);
    })
}

#[test]
fn a_bridge_s_port_is_one_of_its_members_and_set_once() {
    // Requirement: the reconciler writes each port of a bridge before it is
    // up (research section 4.9, T3): a port the plan sets is a member of
    // that bridge, set once. Technique: partition (a member, a link of no
    // master, a link of another master, one undeclared, one twice);
    // oracle: research section 4.5.
    assert_eq!(
        bridge_refused(|_, _, ports| ports[0].link = name("cable")),
        "the bridge lab names cable, which is a link that is not its member: it has to be a \
         member of the bridge, whose master it is"
    );
    assert_eq!(
        bridge_refused(|_, _, ports| ports[0].link = name("lan_a")),
        "the bridge lab names lan_a, which is a link that is not its member: it has to be a \
         member of the bridge, whose master it is"
    );
    assert_eq!(
        bridge_refused(|_, _, ports| ports[0].link = name("nowhere")),
        "the bridge lab names nowhere, which the network plan does not declare"
    );
    assert_eq!(
        bridge_refused(|_, _, ports| ports.push(ports[0].clone())),
        "the network plan declares the port lab_port of the bridge lab twice"
    );
    // A member the plan sets nothing of is a port as it joined.
    let mut plan = gateway();
    if let LinkKind::Bridge { ports, .. } = &mut plan.links[8].kind {
        ports.clear();
    }
    assert_eq!(read(plan.json().as_bytes()).expect("a plan"), plan);
    assert_eq!(
        Port::joined(name("lab_port")).on,
        [
            PortFlag::Learning,
            PortFlag::UnicastFlood,
            PortFlag::MulticastFlood,
            PortFlag::BroadcastFlood
        ]
        .into()
    );
}

#[test]
fn a_port_s_vlans_are_said_untagged_first_then_tagged_in_order() {
    // Requirement: IEEE 802.1Q -- a port's VLANs are its one port VLAN id,
    // untagged, and those it carries tagged; the reconciler's departures
    // say them so. Technique: partition (none, untagged alone, tagged
    // alone, both); oracle: the words of `Vlans`'s documentation.
    let said = |untagged: Option<u16>, tagged: &[u16]| {
        Vlans {
            untagged: untagged.map(vlan),
            tagged: tagged.iter().copied().map(vlan).collect(),
        }
        .to_string()
    };
    assert_eq!(said(None, &[]), "no VLAN");
    assert_eq!(said(Some(30), &[]), "30 untagged");
    assert_eq!(said(None, &[10, 20]), "10, 20 tagged");
    assert_eq!(said(Some(30), &[10]), "30 untagged and 10 tagged");
}

#[test]
fn a_port_s_vlans_are_each_once_untagged_or_tagged_and_only_where_the_bridge_filters() {
    // Requirement: IEEE 802.1Q -- a port has one port VLAN id, untagged,
    // and carries each VLAN once, tagged or untagged; a bridge that does
    // not filter by VLAN keeps no table to write. Technique: partition and
    // boundary (no VLAN on a bridge without filtering, one VLAN on it);
    // oracle: IEEE 802.1Q, the kernel's `br_vlan_add`.
    assert_eq!(
        bridge_refused(|_, _, ports| ports[0].vlans.tagged.push(vlan(30))),
        "the port lab_port of the bridge lab: a VLAN is untagged or tagged on a port, never both"
    );
    assert_eq!(
        bridge_refused(|_, _, ports| ports[0].vlans.tagged.push(vlan(31))),
        "the network plan declares the VLAN 31 of the port lab_port of the bridge lab twice"
    );
    assert_eq!(
        bridge_refused(|_, vlans, _| vlans.tagged.push(vlan(30))),
        "the network plan declares the VLAN 30 of the bridge lab twice"
    );
    assert_eq!(
        bridge_refused(|_, vlans, _| vlans.untagged = Some(vlan(30))),
        "the bridge lab: a VLAN is untagged or tagged on a port, never both"
    );
    assert_eq!(
        bridge_refused(|filtering, vlans, ports| {
            *filtering = false;
            *vlans = Vlans::default();
            ports[0].vlans.tagged.clear();
        }),
        "the port lab_port of the bridge lab: a bridge that does not filter by VLAN keeps no \
         VLANs of a port"
    );
    assert_eq!(
        bridge_refused(|filtering, _, ports| {
            *filtering = false;
            ports[0].vlans = Vlans::default();
        }),
        "the bridge lab: a bridge that does not filter by VLAN keeps no VLANs of a port"
    );
    // Without filtering and without VLANs: a plan.
    let mut plan = gateway();
    if let LinkKind::Bridge {
        vlan_filtering,
        vlans,
        ports,
        ..
    } = &mut plan.links[8].kind
    {
        *vlan_filtering = false;
        *vlans = Vlans::default();
        ports[0].vlans = Vlans::default();
    }
    assert_eq!(read(plan.json().as_bytes()).expect("a plan"), plan);
    assert_eq!(Vlans::default().to_string(), "no VLAN");
    assert_eq!(
        Vlans {
            untagged: Some(vlan(30)),
            tagged: vec![vlan(31), vlan(40)],
        }
        .to_string(),
        "30 untagged and 31, 40 tagged"
    );
    assert_eq!(
        Vlans {
            untagged: None,
            tagged: vec![vlan(31)],
        }
        .to_string(),
        "31 tagged"
    );
}

#[test]
fn a_port_learns_sources_as_locked_only_where_it_is_locked_and_learns() {
    // Requirement: the kernel refuses `mab` on a port that is not locked or
    // does not learn (`br_setport`); the plan is refused before anything is
    // written. Technique: combinatorial over locked and learning with mab
    // on; oracle: the kernel's `br_setport`.
    let why = "the port lab_port of the bridge lab: a port that learns sources as locked (mab) \
               is locked, and learns";
    for (locked, learning) in [(false, false), (true, false), (false, true), (true, true)] {
        let mut plan = gateway();
        if let LinkKind::Bridge { ports, .. } = &mut plan.links[8].kind {
            let on = &mut ports[0].on;
            on.insert(PortFlag::Mab);
            if locked {
                on.insert(PortFlag::Locked);
            }
            if !learning {
                on.remove(&PortFlag::Learning);
            }
        }
        let read_back = read(plan.json().as_bytes());
        if locked && learning {
            assert_eq!(read_back.expect("a plan"), plan);
        } else {
            assert_eq!(read_back.expect_err("refused").to_string(), why);
        }
    }
    assert_eq!(
        PortFlag::ALL.map(PortFlag::word),
        [
            "learning",
            "flood",
            "mcast_flood",
            "bcast_flood",
            "isolated",
            "locked",
            "mab",
            "neigh_suppress",
            "fastleave"
        ]
    );
    assert_eq!(PortFlag::Isolated.to_string(), "isolated");
}

#[test]
fn a_link_twice_beneath_another_is_no_cycle() {
    // Two VLAN devices on one card, both ports of one bridge: the card is
    // beneath the bridge twice over.
    let mut plan = gateway();
    for (vlan, id) in [("cable_10", 10), ("cable_11", 11)] {
        let mut port = link(
            vlan,
            LinkKind::Vlan {
                parent: name("cable"),
                id: VlanId::try_from(id).expect("an id"),
            },
        );
        port.master = Some(name("lab"));
        plan.links.push(port);
    }
    assert_eq!(read(plan.json().as_bytes()).expect("a plan"), plan);
}

#[test]
fn links_below_themselves_are_refused_as_a_cycle() {
    assert_eq!(
        refused(|plan| plan.links[3].kind = LinkKind::Vlan {
            parent: name("iot"),
            id: VlanId::try_from(20).expect("an id"),
        }),
        "the network plan's links go round: iot is on iot. The kernel makes no such link"
    );
    // Three links each the other's parent: every one named.
    let mut plan = gateway();
    plan.links.extend([
        link(
            "one",
            LinkKind::Vlan {
                parent: name("three"),
                id: VlanId::try_from(1).expect("an id"),
            },
        ),
        link(
            "two",
            LinkKind::Vlan {
                parent: name("one"),
                id: VlanId::try_from(2).expect("an id"),
            },
        ),
        link(
            "three",
            LinkKind::Macvlan {
                parent: name("two"),
                mode: MacvlanMode::Vepa,
            },
        ),
    ]);
    let error = read(plan.json().as_bytes()).expect_err("three links round");
    assert!(matches!(error, Error::Cycle { .. }));
    assert_eq!(
        error.to_string(),
        "the network plan's links go round: one is on three, three is on two, two is on one. The \
         kernel makes no such link"
    );
    // A VLAN device in the bridge it is on.
    assert_eq!(
        refused(|plan| {
            let mut tagged = link(
                "tagged",
                LinkKind::Vlan {
                    parent: name("lab"),
                    id: VlanId::try_from(30).expect("an id"),
                },
            );
            tagged.master = Some(name("lab"));
            plan.links.push(tagged);
        }),
        "the network plan's links go round: lab has the member tagged, tagged is on lab. The \
         kernel makes no such link"
    );
}

/// Verifies: REQ-NET-666 (Q-017, Q-132: a tunnel beside a wire is
/// answered for on it). Technique: partition. Oracle: specification.
/// A tunnel beside a wire names a link of the plan that carries frames.
#[test]
fn a_tunnel_beside_no_wire_is_refused() {
    let beside = |wire: &str| {
        let wire = name(wire);
        move |plan: &mut Plan| {
            if let LinkKind::Wireguard { beside, .. } = &mut plan.links[13].kind {
                *beside = Some(wire.clone());
            }
        }
    };
    assert_eq!(
        refused(beside("nowhere")),
        "the link lan-wg names nowhere, which the network plan does not declare"
    );
    assert_eq!(
        refused(beside("loop")),
        "the link lan-wg names loop, which is a dummy link: it has to be a wire, a link that \
         carries frames"
    );
    assert_eq!(
        refused(beside("vpn")),
        "the link lan-wg names vpn, which is a WireGuard link: it has to be a wire, a link that \
         carries frames"
    );
}

/// Verifies: REQ-NET-666 (Q-067: the regulatory domain by its
/// country). Technique: boundary. Oracle: specification (ISO 3166-1
/// alpha-2).
/// A country is two capital letters; the world's `00`, a lower-case code
/// and a third letter are none.
#[test]
fn a_country_is_two_capital_letters() {
    let with = |code: &str| {
        gateway().json().replacen(
            "\"country\": \"DE\"",
            &format!("\"country\": \"{code}\""),
            1,
        )
    };
    assert_eq!(
        read(with("SE").as_bytes())
            .expect("a plan")
            .country
            .map(|country| country.to_string()),
        Some("SE".to_owned())
    );
    for code in ["00", "de", "DEU", "D", ""] {
        assert!(
            matches!(read(with(code).as_bytes()), Err(Error::Malformed(_))),
            "{code:?}"
        );
    }
    assert_eq!(
        Country::try_from("de".to_owned())
            .expect_err("no code")
            .to_string(),
        "\"de\" is no country's code: a country is named by two capital letters (ISO 3166-1 \
         alpha-2)"
    );
    let unsaid = gateway().json().replacen(",\n  \"country\": \"DE\"", "", 1);
    assert_eq!(read(unsaid.as_bytes()).expect("a plan").country, None);
    // The configuration's word for a machine's domain: the world's is no
    // country, a country's its own, anything else none of either.
    assert_eq!(Country::of_domain(WORLD), Ok(None));
    assert_eq!(
        Country::of_domain("SE").map(|country| country.map(|country| country.to_string())),
        Ok(Some("SE".to_owned()))
    );
    assert!(Country::of_domain("se").is_err());
}

#[test]
fn two_peers_of_one_key_are_refused() {
    assert_eq!(
        refused(|plan| {
            if let LinkKind::Wireguard { peers, .. } = &mut plan.links[12].kind {
                peers.push(peers[0].clone());
            }
        }),
        "the network plan declares the peer xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg= of the \
         link vpn twice"
    );
}

#[test]
fn a_network_twice_or_on_no_link_of_its_own_is_refused() {
    assert_eq!(
        refused(|plan| plan
            .networks
            .push(network("lan", "loop", Addressing::Fixed))),
        "the network plan declares the network lan twice"
    );
    assert_eq!(
        refused(|plan| plan
            .networks
            .push(network("more", "lan", Addressing::Fixed))),
        "the network plan declares the link lan as a network's twice"
    );
    assert_eq!(
        refused(|plan| plan.networks[1].link = name("nowhere")),
        "the network iot names nowhere, which the network plan does not declare"
    );
    assert_eq!(
        refused(|plan| plan.networks[2].link = name("loop")),
        "the network dsl names loop, which is a dummy link: it has to be the session's own \
         link, which the plan declares no link of that name beside"
    );
    assert_eq!(
        refused(|plan| plan.sessions.clear()),
        "the network dsl names a session for dsl, which the network plan does not declare"
    );
    assert_eq!(
        refused(|plan| plan.networks[3].way_out = Some(WayOut {
            place: Some(Place {
                metric: 1,
                table: 0,
            }),
            congestion: None,
        })),
        "the network cable: table 0 is no table (RT_TABLE_UNSPEC)"
    );
}

/// Verifies: REQ-NET-872. Technique: boundary. Oracle: specification.
/// A plan of forty-four learnt networks is read, and one of more is refused,
/// naming the forty-fifth: each learnt network's rules are asked before `main`
/// or the ways out's places, for so many and no more (`LEARNT_AT_MOST`).
/// Inputs: the bound's two sides, the gateway's own learnt networks counted in.
/// Decided by: the constant.
#[test]
fn a_plan_of_more_than_forty_four_learnt_networks_is_refused() {
    let learnt = |count: usize| {
        let mut plan = gateway();
        let had = plan
            .networks
            .iter()
            .filter(|network| network.addressing == Addressing::Learnt)
            .count();
        for at in had..count {
            let named = format!("learnt{at}");
            plan.links.push(link(&named, LinkKind::Dummy));
            plan.networks
                .push(network(&named, &named, Addressing::Learnt));
        }
        plan
    };
    let most = usize::try_from(atomos_network_plan::LEARNT_AT_MOST).expect("a count");
    assert!(read(learnt(most).json().as_bytes()).is_ok());
    assert_eq!(
        read(learnt(most + 1).json().as_bytes())
            .expect_err("one too many")
            .to_string(),
        format!(
            "the network learnt{most}: it is past the machine's forty-fourth learnt network: \
             forty-four have a table and rules of their own, asked before main or the ways \
             out's places, and no more"
        )
    );
}

#[test]
fn an_address_twice_on_a_link_or_on_no_link_is_refused() {
    assert_eq!(
        refused(|plan| plan.addresses[0].link = name("nowhere")),
        "the address 192.168.10.1/24 on nowhere names nowhere, which the network plan does not \
         declare"
    );
    assert_eq!(
        refused(|plan| {
            let mut again = plan.addresses[0].clone();
            again.local = "192.168.10.1/32".parse().expect("a prefix");
            plan.addresses.push(again);
        }),
        "the network plan declares the address 192.168.10.1/32 on lan twice"
    );
}

#[test]
fn a_tunnel_s_end_may_be_its_wire_s_address() {
    let mut plan = gateway();
    plan.addresses.push(Address {
        link: name("vpn"),
        local: "192.168.10.1/32".parse().expect("a prefix"),
    });
    assert_eq!(read(plan.json().as_bytes()).expect("a plan"), plan);
}

#[test]
fn a_route_or_a_rule_that_cannot_be_is_refused() {
    assert_eq!(
        refused(|plan| plan.routes[1].link = name("nowhere")),
        "the route to 198.51.100.0/24 in table 254 names nowhere, which the network plan does \
         not declare"
    );
    assert_eq!(
        refused(|plan| plan.routes[1].gateway = Some("2001:db8::1".parse().expect("an address"))),
        "the route to 198.51.100.0/24 in table 254: its router is of another family than its \
         destination"
    );
    assert_eq!(
        refused(|plan| plan.routes[1].table = 0),
        "the route to 198.51.100.0/24 in table 0: table 0 is no table (RT_TABLE_UNSPEC)"
    );
    // An IPv6 route of no metric is held at 1024: two routes the kernel
    // holds as one.
    assert_eq!(
        refused(|plan| {
            for metric in [0, 1024] {
                plan.routes.push(Route {
                    destination: "::/0".parse().expect("a prefix"),
                    gateway: None,
                    link: name("lab"),
                    table: 254,
                    metric,
                });
            }
        }),
        "the network plan declares the route to ::/0 in table 254 twice"
    );
    assert_eq!(
        refused(|plan| plan.routes.push(plan.routes[1].clone())),
        "the network plan declares the route to 198.51.100.0/24 in table 254 twice"
    );
    assert_eq!(
        refused(|plan| plan.rules[0].table = 0),
        "the IPv4 rule of priority 1001: table 0 is no table (RT_TABLE_UNSPEC)"
    );
    assert_eq!(
        refused(|plan| plan.rules[0].suppress_prefix_length = Some(129)),
        "the IPv4 rule of priority 1001: it passes over prefixes longer than any address"
    );
    assert_eq!(
        refused(|plan| plan.rules.push(plan.rules[1])),
        "the network plan declares the IPv4 rule of priority 2001 twice"
    );
}

#[test]
fn a_session_twice_for_no_session_or_over_no_wire_is_refused() {
    assert_eq!(
        refused(|plan| plan.sessions.push(plan.sessions[0].clone())),
        "the network plan declares the session of dsl twice"
    );
    assert_eq!(
        refused(|plan| {
            let mut other = plan.sessions[0].clone();
            other.network = name("lan");
            plan.sessions.push(other);
        }),
        "the session of lan names a network lan that is a session, which the network plan does \
         not declare"
    );
    assert_eq!(
        refused(|plan| plan.sessions[0].over = name("nowhere")),
        "the session of dsl names nowhere, which the network plan does not declare"
    );
    assert_eq!(
        refused(|plan| plan.sessions[0].over = name("guest")),
        "the session of dsl names guest, which is a wireless card: it has to be a wired card, a \
         bond or a VLAN device"
    );
}

#[test]
fn a_wireless_network_that_cannot_be_joined_is_refused() {
    assert_eq!(
        refused(|plan| plan.wlans.push(plan.wlans[0].clone())),
        "the network plan declares the wireless network guest twice"
    );
    assert_eq!(
        refused(|plan| plan.wlans[0].network = name("nowhere")),
        "the wireless network nowhere names nowhere, which the network plan does not declare"
    );
    assert_eq!(
        refused(|plan| plan.wlans[0].link = name("nowhere")),
        "the wireless network guest names nowhere, which the network plan does not declare"
    );
    assert_eq!(
        refused(|plan| plan.wlans[0].link = name("cable")),
        "the wireless network guest names cable, which is a wired card: it has to be a wireless \
         card"
    );
    for ssid in [String::new(), "x".repeat(33)] {
        assert_eq!(
            refused(|plan| plan.wlans[0].ssid = ssid),
            "the wireless network guest: an SSID is 1 to 32 bytes (IEEE 802.11)"
        );
    }
}

/// The plan's membership of a router pair, which the gateway has.
fn member(plan: &mut Plan) -> &mut Vrrp {
    plan.vrrp.as_mut().expect("a member of a pair")
}

/// The plan's VRRP groups.
fn groups(plan: &mut Plan) -> &mut Vec<VrrpGroup> {
    &mut member(plan).groups
}

/// The gateway's second group: id 11 on lan, with an address of its own.
fn second(plan: &mut Plan) -> VrrpGroup {
    VrrpGroup {
        id: 11,
        addresses: vec!["192.168.10.253/24".parse().expect("a prefix")],
        ..groups(plan)[0].clone()
    }
}

/// Verifies: REQ-NET-859. Technique: boundary (the priorities 1 and 255,
/// the partner's 1 and the member's own, the intervals 0 and 4096, no
/// group). Oracle: specification (RFC 9568 sections 5.2.4 and 5.2.7;
/// decision 0151: priorities 2 to 254 and distinct, held once for all of a
/// member's groups).
#[test]
fn a_member_s_numbers_out_of_its_protocol_s_are_refused() {
    let said = |why: &str| format!("the machine's VRRP membership: {why}");
    for priority in [1, 255] {
        assert_eq!(
            refused(|plan| member(plan).priority = priority),
            said(
                "a member's priority is 2 to 254: 0 is an active router's leaving, 1 an \
                 ineligible member's (decision 0151), 255 the owner of the addresses (RFC 9568, \
                 section 5.2.4)"
            ),
            "{priority}"
        );
    }
    for partner in [1, 200] {
        assert_eq!(
            refused(|plan| member(plan).partner = partner),
            said(
                "a partner's priority is 2 to 254 and not the member's own: the two members' \
                 priorities are distinct (decision 0151)"
            ),
            "{partner}"
        );
    }
    for interval in [0, 4_096] {
        assert_eq!(
            refused(|plan| member(plan).interval = interval),
            said("an interval is 1 to 4095 centiseconds (RFC 9568, section 5.2.7)"),
            "{interval}"
        );
    }
    assert_eq!(
        refused(|plan| groups(plan).clear()),
        said("a member is a member of one group at least")
    );
    for (priority, partner, interval) in [(2, 254, 1), (254, 2, 4_095)] {
        let mut plan = gateway();
        member(&mut plan).priority = priority;
        member(&mut plan).partner = partner;
        member(&mut plan).interval = interval;
        assert!(
            read(plan.json().as_bytes()).is_ok(),
            "{priority} {interval}"
        );
    }
    let mut plan = gateway();
    plan.vrrp = None;
    assert!(read(plan.json().as_bytes()).is_ok(), "no member");
}

/// Verifies: REQ-NET-859. Technique: boundary (an id of nought),
/// partition (an id twice on one link and on two). Oracle: specification
/// (RFC 9568 section 5.2.4; decision 0151: an id once among a member's
/// groups, one refusal for it wherever the other is).
#[test]
fn a_vrrp_group_out_of_its_protocol_s_numbers_is_refused() {
    assert_eq!(
        refused(|plan| groups(plan)[0].link = name("nowhere")),
        "the VRRP group 10 on nowhere names nowhere, which the network plan does not declare"
    );
    let once = "a virtual router's id is once among a member's groups, which move together and \
                each name a virtual MAC address of their own (decision 0151)";
    assert_eq!(
        refused(|plan| {
            let mut again = second(plan);
            again.id = 10;
            groups(plan).push(again);
        }),
        format!("the VRRP group 10 on lan: {once}")
    );
    assert_eq!(
        refused(|plan| {
            let mut elsewhere = second(plan);
            elsewhere.id = 10;
            elsewhere.link = name("iot");
            groups(plan).push(elsewhere);
        }),
        format!("the VRRP group 10 on iot: {once}")
    );
    assert_eq!(
        refused(|plan| groups(plan)[0].id = 0),
        "the VRRP group 0 on lan: a virtual router's id is 1 to 255"
    );
    assert_eq!(
        refused(|plan| groups(plan)[0].addresses.clear()),
        "the VRRP group 10 on lan: a group holds one address at least"
    );
    let mut plan = gateway();
    let two = second(&mut plan);
    groups(&mut plan).push(two);
    assert!(read(plan.json().as_bytes()).is_ok(), "two groups");
}

/// Verifies: REQ-NET-859. Technique: partition (a virtual address that is
/// the machine's own, one held twice in a group and across two). Oracle:
/// specification (decision 0151: a virtual address is held by one group,
/// once, and is no member's own on its link).
#[test]
fn a_virtual_address_is_held_once_and_is_none_of_the_machine_s_own() {
    assert_eq!(
        refused(|plan| groups(plan)[0]
            .addresses
            .push("192.168.10.1/24".parse().expect("a prefix"))),
        "the virtual address 192.168.10.1/24 of the VRRP group 10 on lan: a virtual address is \
         none of the machine's own on its link: the active member would hold it twice, and the \
         backup one its partner holds"
    );
    assert_eq!(
        refused(|plan| groups(plan)[0]
            .addresses
            .push("192.168.10.254/32".parse().expect("a prefix"))),
        "the virtual address 192.168.10.254/32 of the VRRP group 10 on lan: a virtual address \
         belongs to one virtual router, once"
    );
    assert_eq!(
        refused(|plan| {
            let mut again = second(plan);
            again.addresses = groups(plan)[0].addresses.clone();
            groups(plan).push(again);
        }),
        "the virtual address 192.168.10.254/24 of the VRRP group 11 on lan: a virtual address \
         belongs to one virtual router, once"
    );
}

/// Verifies: M21.33 -- a renewal the plan's reader takes is `learnt`,
/// `never` or a span of the day, and a veto names a service systemd takes,
/// each once. Technique: partition (a word of no renewal, an empty span, a
/// timer, no suffix, a unit twice). Oracle: specification (the renewal's
/// words; systemd.unit(5)'s names).
#[test]
fn a_renewal_of_no_word_and_a_veto_of_no_service_or_twice_are_refused() {
    for word in ["\"03:00-03:00\"", "\"3-5\"", "\"Never\""] {
        let written = gateway().json().replacen("\"23:00-01:00\"", word, 1);
        assert!(
            matches!(read(written.as_bytes()), Err(Error::Malformed(_))),
            "{word}"
        );
    }
    for unit in ["atomos-backup-snapshot-data.timer", "atomos-backup"] {
        assert_eq!(
            refused(|plan| unit.clone_into(&mut plan.vetoes[0].unit)),
            format!(
                "the veto of {unit}: a veto's unit is a service's name systemd takes, \
                 `<name>.service`"
            )
        );
    }
    assert_eq!(
        refused(|plan| plan.vetoes.push(plan.vetoes[1].clone())),
        "the network plan declares the veto of atomos-update-receive@.service twice"
    );
}

#[test]
fn every_kind_of_link_is_said_by_its_kind() {
    // Each kind, as the parent of a VLAN that cannot be on it or the
    // master of a card that cannot be in it.
    let master = |kind: &str| {
        refused(|plan| {
            plan.links[0].master = Some(name(kind));
        })
    };
    assert!(master("guest").contains("which is a wireless card"));
    assert!(master("iot").contains("which is a VLAN device"));
    assert!(master("probe").contains("which is a macvlan link"));
    assert!(master("vpn").contains("which is a WireGuard link"));
    assert!(refused(|plan| plan.wlans[0].link = name("lab")).contains("which is a bridge"));
    assert!(refused(|plan| plan.wlans[0].link = name("lan")).contains("which is a bond"));
}

proptest! {
    // A hundred cases: each is a whole plan written and read.
    #![proptest_config(atomos_testkit::properties::with_cases(100))]

    #[test]
    fn whatever_a_plan_s_numbers_it_reads_back_as_written(
        metric in any::<u32>(),
        table in 1u32..,
        priority in 2u8..=254,
        interval in 1u16..=4_095,
        preemption_delay in any::<u16>(),
        id in 1u8..,
        vlan in 1u16..=4094,
        suppress in 0u8..=128,
        multicast_groups in any::<u32>(),
        learning in any::<bool>(),
    ) {
        let mut plan = gateway();
        if let Some(way_out) = &mut plan.networks[3].way_out {
            way_out.place = Some(Place { metric, table });
        }
        member(&mut plan).priority = priority;
        member(&mut plan).partner = if priority == 2 { 254 } else { priority - 1 };
        member(&mut plan).interval = interval;
        member(&mut plan).preemption_delay = preemption_delay;
        groups(&mut plan)[0].id = id;
        plan.links[3].kind = LinkKind::Vlan {
            parent: name("lan"),
            id: VlanId::try_from(vlan).expect("an id"),
        };
        plan.rules[0].suppress_prefix_length = Some(suppress);
        if let LinkKind::Bridge {
            ports,
            link_local_learning,
            ..
        } = &mut plan.links[8].kind
        {
            ports[0].multicast_groups_most = multicast_groups;
            *link_local_learning = learning;
        }
        assert_eq!(read(plan.json().as_bytes()).expect("a plan"), plan);
    }
}

/// A plan of these links and nothing else.
fn of_links(links: Vec<Link>) -> Plan {
    Plan {
        machine: "router".to_owned(),
        links,
        ..Plan::default()
    }
}

#[test]
fn a_vlan_on_a_bond_in_a_bridge_is_made_as_the_kernel_needs_it() {
    // Declared the wrong way up: the VLAN device in the bridge first, the
    // bond's cards before the bond. The kernel needs the bridge and the
    // bond before what is put in them, and the bond before the VLAN device
    // on it; among the links that can be made at once, as declared.
    let mut tagged = link(
        "tagged",
        LinkKind::Vlan {
            parent: name("bond"),
            id: VlanId::try_from(10).expect("an id"),
        },
    );
    tagged.master = Some(name("bridge"));
    let mut cards = [link("eth_a", wired(0x10)), link("eth_b", wired(0x11))];
    for card in &mut cards {
        card.master = Some(name("bond"));
    }
    let [eth_a, eth_b] = cards;
    let plan = of_links(vec![
        tagged,
        eth_a,
        eth_b,
        link(
            "bond",
            LinkKind::Bond {
                mode: BondMode::ActiveBackup,
            },
        ),
        link(
            "bridge",
            LinkKind::Bridge {
                vlan_filtering: false,
                link_local_learning: true,
                vlans: Vlans::default(),
                ports: Vec::new(),
            },
        ),
    ]);
    let read_back = read(plan.json().as_bytes()).expect("a plan that holds together");
    let ordered = read_back.ordered().expect("an order");
    let names: Vec<String> = ordered
        .links
        .iter()
        .map(|link| link.name.to_string())
        .collect();
    assert_eq!(names, ["bond", "bridge", "tagged", "eth_a", "eth_b"]);
    // Nothing else of the plan moves.
    assert_eq!(ordered.links.len(), plan.links.len());
    assert_eq!(ordered.machine, plan.machine);
    // Taken out to be changed, it is the plan in that order, and ordered
    // again it is the same.
    let taken = ordered.clone().into_plan();
    assert_eq!(taken.links, ordered.links);
    assert_eq!(taken.ordered().expect("an order"), ordered);
}

#[test]
fn links_that_each_wait_for_another_to_be_made_are_named_every_one() {
    // A card in a master that is a VLAN device on the card: each waits for
    // the other. No plan read is so, since a master is a bond or a bridge;
    // a plan made by hand is refused all the same, every link named.
    let mut card = link("card", wired(0x10));
    card.master = Some(name("tagged"));
    let plan = of_links(vec![
        link(
            "tagged",
            LinkKind::Vlan {
                parent: name("card"),
                id: VlanId::try_from(5).expect("an id"),
            },
        ),
        card,
    ]);
    let error = plan.ordered().expect_err("a cycle");
    assert!(matches!(error, Error::Cycle { .. }));
    assert_eq!(
        error.to_string(),
        "the network plan's links go round: tagged is on card, card is a member of tagged. The \
         kernel makes no such link"
    );
}

/// Verifies: REQ-NET-809. Technique: equivalence partitioning over every kind of link. Oracle: specification.
///
/// The links whose neighbours the machine hears are its wired cards, in
/// the order the plan declares them -- a card on its own, a bond's members
/// and a bridge's port alike --, and no link of any other kind: neither the
/// bond, the bridge, the VLAN devices, the wireless card, the dummy, the
/// macvlan link nor the `WireGuard` link.
#[test]
fn neighbours_are_heard_on_every_wired_card_and_on_nothing_else() {
    let plan = of_links(links());
    let heard: Vec<&str> = plan.neighbours_heard().map(InterfaceName::word).collect();
    assert_eq!(heard, ["lan_a", "lan_b", "dsl_port", "cable", "lab_port"]);
    assert_eq!(of_links(Vec::new()).neighbours_heard().count(), 0);
}

/// Verifies: REQ-VAULT-138. Technique: partition -- a session's network, a
/// wireless one, a `WireGuard` link's, one that needs no secret, and one
/// the plan does not declare. Oracle: specification (decision 0032 as
/// amended 2026-12-31: the keyring answers a network's secret by the plan
/// alone).
///
/// A network's secret is what brings it up: a session's password, a
/// wireless network's passphrase, its `WireGuard` link's private key -- each
/// with its own entry --, and none where it needs none or is not declared.
#[test]
fn a_network_s_secret_is_what_brings_it_up_and_its_entry() {
    let plan = gateway();
    let secret = |network: &str| {
        plan.secret(&name(network))
            .map(|(secret, entry)| (secret, entry.word().to_owned()))
    };
    assert_eq!(
        secret("dsl"),
        Some((Secret::Password, "dsl_password".to_owned()))
    );
    assert_eq!(
        secret("guest"),
        Some((Secret::Passphrase, "guest_passphrase".to_owned()))
    );
    assert_eq!(
        secret("vpn"),
        Some((Secret::PrivateKey, "vpn_key".to_owned()))
    );
    for needs_none in ["lan", "cable", "lab", "iot"] {
        assert_eq!(secret(needs_none), None, "{needs_none}");
    }
    // Declared on no network: a link's name, and none of the plan's.
    assert_eq!(secret("lan-wg"), None);
    assert_eq!(secret("nowhere"), None);
    let words: Vec<&str> = Secret::ALL.iter().map(|secret| secret.word()).collect();
    assert_eq!(words, ["password", "passphrase", "private key"]);
}

/// A plan of `networks`, each with the secret of its kind --
/// 0 a session's, 1 a wireless network's, 2 a `WireGuard` link's, 3 none --
/// in an entry named for it.
fn of_secrets(networks: &[(String, u8)]) -> Plan {
    let mut plan = of_links(Vec::new());
    for (slot, (network, kind)) in (1_u8..).zip(networks) {
        let wire = format!("{network}-w");
        plan.networks
            .push(self::network(network, network, Addressing::Fixed));
        match kind {
            0 => {
                plan.links.push(link(&wire, wired(slot)));
                plan.sessions.push(Session {
                    network: name(network),
                    over: name(&wire),
                    username: "account".to_owned(),
                    authentication: Authentication::Chap,
                    password: entry(&format!("{network}_secret")),
                    renewal: Renewal::Never,
                });
            }
            1 => {
                plan.links.push(link(
                    network,
                    LinkKind::Wireless {
                        card: card(&format!("pci-0000:00:{slot:02x}.0")),
                    },
                ));
                plan.wlans.push(Wlan {
                    network: name(network),
                    link: name(network),
                    ssid: network.clone(),
                    passphrase: entry(&format!("{network}_secret")),
                });
            }
            2 => plan.links.push(link(
                network,
                LinkKind::Wireguard {
                    port: 51820,
                    key: entry(&format!("{network}_secret")),
                    peers: Vec::new(),
                    beside: None,
                },
            )),
            _ => plan.links.push(link(network, LinkKind::Dummy)),
        }
    }
    plan
}

proptest! {
    // 256 cases: each is a plan held in memory and asked once per network,
    // cheap enough to meet every kind of secret beside every other often.
    #![proptest_config(atomos_testkit::properties::with_cases(256))]

    /// Verifies: REQ-VAULT-138. Technique: property. Oracle: specification
    /// (decision 0032 as amended 2026-12-31: the keyring answers a network's
    /// secret alone).
    ///
    /// Whatever networks a plan holds and whatever secret each needs, a
    /// network's secret is its own entry -- never another network's -- and
    /// one the plan does not declare has none.
    #[test]
    fn a_network_s_secret_is_never_another_network_s(
        networks in proptest::collection::btree_map("[a-z]{1,8}", 0u8..4, 1..8),
        stranger in "[a-z]{1,8}",
    ) {
        let networks: Vec<(String, u8)> = networks.into_iter().collect();
        let plan = of_secrets(&networks);
        for (network, kind) in &networks {
            let secret = plan.secret(&name(network));
            let expected = match kind {
                0 => Some(Secret::Password),
                1 => Some(Secret::Passphrase),
                2 => Some(Secret::PrivateKey),
                _ => None,
            };
            assert_eq!(secret.map(|(secret, _)| secret), expected, "{network}");
            if let Some((_, entry)) = secret {
                assert_eq!(entry.word(), format!("{network}_secret"));
            }
        }
        if !networks.iter().any(|(network, _)| *network == stranger) {
            assert_eq!(plan.secret(&name(&stranger)), None);
        }
    }
}
