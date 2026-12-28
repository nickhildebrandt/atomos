// SPDX-License-Identifier: Apache-2.0

//! The network plan a machine's networks become (roadmap M21.1): the same
//! machines the profiles are made for, each plan held to its golden copy,
//! read back by the plan's one reader, refused where the profiles refuse,
//! and the same in every order its inputs come in.
//!
//! A changed plan is a reviewed diff: `ATOMOS_BLESS=1 cargo test -p
//! atomos-settings --test plan` writes the copies under
//! `tests/golden/plan/` again, and `git diff` is what to read before
//! committing them.

mod common;

use std::path::Path;

use atomos_ip_address::Family;
use atomos_network_plan::Authentication;
use atomos_network_plan::{
    Addressing, BondMode, CongestionControl, Country, InterfaceName, LinkKind, MacvlanMode, Plan,
    Renewal, Rule, Span, Veto, WORLD, WayOut, Work, read,
};
use atomos_settings::{Address, Declared, Mode, Settings, Unbound, plan, profiles};
use proptest::prelude::{Just, Strategy, prop_assert_eq, proptest};

use common::machines::{
    AWKWARD_SSIDS, LAPTOP, PHONE, bonded, declared, dialled, fixed, joined, joining, linked, nth,
    planned, settings, slotted, tunnelled, uplink, wlan,
};

/// A network of the gateway that is no way out, untagged on a socket of
/// its own.
fn plain(name: &str, address: Address) -> Declared {
    Declared {
        name: name.to_owned(),
        address,
        vlan: None,
        way_out: false,
        place: None,
        gateway: None,
        resolvers: Vec::new(),
        wlan: None,
        joined: None,
    }
}

/// A gateway with a little of every wiring at once: its private network on
/// a bond with the guests tagged on it, five ways out -- a fixed one in
/// first place, a `PPPoE` one in second over VLAN 7 of a bond that carries
/// only the session, a learnt one in third, a `PPPoE` one in fourth on a
/// socket of its own and a fixed one in fifth -- two wireless networks, and
/// a `WireGuard` network of its own.
fn several() -> (Vec<Declared>, Settings) {
    let mut networks = tunnelled();
    networks[2] = Declared {
        address: Address::Manual("198.51.100.20/24".to_owned()),
        place: Some(nth(1)),
        gateway: Some("198.51.100.1".to_owned()),
        resolvers: vec!["9.9.9.9".to_owned()],
        wlan: None,
        ..networks[2].clone()
    };
    let mut external = uplink(Authentication::Chap)[2].clone();
    external.place = Some(nth(2));
    let backup = Declared {
        name: "backup".to_owned(),
        address: Address::Pppoe {
            username: "backup@provider".to_owned(),
            authentication: Authentication::Chap,
            entry: "backup".to_owned(),
            renewal: Renewal::Within(Span::new(1380, 60).expect("a span")),
        },
        way_out: true,
        place: Some(nth(4)),
        ..plain("backup", Address::Dhcp)
    };
    let spare = Declared {
        way_out: true,
        place: Some(nth(5)),
        gateway: Some("203.0.113.1".to_owned()),
        ..plain("spare", Address::Manual("203.0.113.20/24".to_owned()))
    };
    let cable = Declared {
        way_out: true,
        place: Some(nth(3)),
        ..plain("cable", Address::Dhcp)
    };
    let lab = Declared {
        wlan: Some(wlan("Lab")),
        ..plain("lab", Address::Dhcp)
    };
    let attic = Declared {
        wlan: Some(wlan("Attic")),
        ..plain("attic", Address::Dhcp)
    };
    networks.extend([external, cable, backup, spare, lab, attic]);
    let untagged = [
        ("private", "trunk"),
        ("office", "a4:bb:6d:00:1f:09"),
        ("cable", "a4:bb:6d:00:1f:0a"),
        ("backup", "a4:bb:6d:00:1f:0c"),
        ("spare", "a4:bb:6d:00:1f:0d"),
        ("lab", "a4:bb:6d:00:1f:0e"),
        ("attic", "a4:bb:6d:00:1f:0f"),
    ]
    .map(|(network, socket)| {
        format!("  - network: {network}\n    socket: {socket}\n    tagged: false\n")
    })
    .concat();
    let settings = Settings::read(&format!(
        "hostname: gw01\nbonds:\n  - name: trunk\n    sockets: [a4:bb:6d:00:1f:03, \
         a4:bb:6d:00:1f:02]\n  - name: modem\n    mode: active-backup\n    sockets: \
         [a4:bb:6d:00:1f:08, a4:bb:6d:00:1f:0b]\nnetworks:\n{untagged}  - network: guests\n    \
         socket: trunk\n    tagged: true\n  - network: external\n    socket: modem\n    \
         tagged: true\n"
    ))
    .expect("settings");
    settings.check_with(&networks).expect("the socket rule");
    (networks, settings)
}

/// Every machine the profiles' tests bind, and `several`, by the name of
/// its golden copy.
fn machines() -> Vec<(&'static str, Vec<Declared>, Settings)> {
    let mut placed = fixed();
    placed[2].place = Some(nth(2));
    let (rich, wired) = several();
    vec![
        ("gateway", declared(), settings("gw01")),
        ("fixed", fixed(), settings("gw01")),
        ("placed", placed, settings("gw01")),
        ("bonded", declared(), bonded("gw01")),
        ("slotted", declared(), slotted("gw01")),
        (
            "uplink-untagged",
            uplink(Authentication::Chap),
            dialled("untagged"),
        ),
        (
            "uplink-tagged",
            uplink(Authentication::Chap),
            dialled("tagged"),
        ),
        (
            "uplink-bonded",
            uplink(Authentication::Chap),
            dialled("bonded"),
        ),
        (
            "uplink-bonded-untagged",
            uplink(Authentication::ChapAndPap),
            dialled("bonded untagged"),
        ),
        ("tunnelled", tunnelled(), settings("gw01")),
        ("joined", joined(), settings("gw01")),
        ("linked", linked(), settings("gw01")),
        ("several", rich, wired),
    ]
}

#[test]
fn every_machine_s_plan_is_its_golden_copy() {
    for (case, declared, settings) in machines() {
        atomos_testkit::golden::held(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/golden/plan")
                .join(format!("{case}.json")),
            planned(&declared, &settings).json(),
        );
    }
}

/// Verifies: REQ-NET-666 (Q-067, Q-518: the regulatory domain from the
/// machine's country). Technique: equivalence partitioning. Oracle:
/// specification.
/// The country the configuration derives is the plan's: the gateway in
/// Germany names DE, and its golden copy says so; the world's domain, which
/// the configuration says as `00`, is no country, and a plan of it names
/// none; a code of neither is refused.
#[test]
fn a_machine_s_country_is_its_plan_s_and_the_world_s_is_none() {
    let germany = Country::of_domain("DE").expect("a country's code");
    assert_eq!(
        germany.map(|country| country.code().to_owned()),
        Some("DE".to_owned())
    );
    let made = plan(&declared(), &[], &settings("gw01"), germany)
        .unwrap_or_else(|error| panic!("bound: {}", atomos_error::said(&error)));
    atomos_testkit::golden::held(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/plan/countried.json"),
        made.json(),
    );
    assert_eq!(made.country, germany);
    let back = read(made.json().as_bytes())
        .unwrap_or_else(|error| panic!("read back: {}", atomos_error::said(&error)));
    assert_eq!(back, made);
    assert_eq!(Country::of_domain(WORLD), Ok(None));
    assert_eq!(planned(&declared(), &settings("gw01")).country, None);
    assert!(Country::of_domain("de").is_err());
}

#[test]
fn every_machine_s_plan_reads_back_as_it_was_written() {
    for (case, declared, settings) in machines() {
        let made = planned(&declared, &settings);
        let back = read(made.json().as_bytes())
            .unwrap_or_else(|error| panic!("{case}: {}", atomos_error::said(&error)));
        assert_eq!(back, made, "{case}");
    }
}

#[test]
fn networks_that_come_to_one_link_s_name_are_refused_at_the_build() {
    // Two networks each on a bond of its own, whose names the bonds'
    // members are named after shorten to one.
    let mut networks = declared();
    networks[0].name = "networkalpha-1".to_owned();
    networks[1].name = "networkalpha-2".to_owned();
    let settings = Settings::read(
        "hostname: gw01\nbonds:\n  - name: one\n    sockets: [a4:bb:6d:00:1f:02, \
         a4:bb:6d:00:1f:03]\n  - name: two\n    sockets: [a4:bb:6d:00:1f:04, \
         a4:bb:6d:00:1f:05]\nnetworks:\n  - network: networkalpha-1\n    socket: one\n    \
         tagged: false\n  - network: networkalpha-2\n    socket: two\n    tagged: false\n  - \
         network: office\n    socket: a4:bb:6d:00:1f:09\n    tagged: false\n",
    )
    .expect("settings");
    let refused = plan(&networks, &[], &settings, None).expect_err("one name twice");
    assert_eq!(
        atomos_error::said(&refused),
        "the networks make a network plan the Network Manager would refuse: the network plan \
         declares the link networkalpha-_0 twice"
    );
}

#[test]
fn networks_above_ports_that_come_to_one_port_s_name_are_refused_at_the_build() {
    // Two networks each untagged beside a VLAN on a socket of its own: each
    // socket is named as its network's port, and the names shorten to one.
    let mut networks = declared();
    networks[0].name = "networkalpha-1".to_owned();
    networks.extend([
        plain("networkalpha-2", Address::Dhcp),
        Declared {
            vlan: Some(30),
            ..plain("voice", Address::Dhcp)
        },
    ]);
    let settings = Settings::read(
        "hostname: gw01\nnetworks:\n  - network: networkalpha-1\n    socket: \
         a4:bb:6d:00:1f:02\n    tagged: false\n  - network: guests\n    socket: \
         a4:bb:6d:00:1f:02\n    tagged: true\n  - network: networkalpha-2\n    socket: \
         a4:bb:6d:00:1f:0a\n    tagged: false\n  - network: voice\n    socket: \
         a4:bb:6d:00:1f:0a\n    tagged: true\n  - network: office\n    socket: \
         a4:bb:6d:00:1f:09\n    tagged: false\n",
    )
    .expect("settings");
    let refused = plan(&networks, &[], &settings, None).expect_err("one name twice");
    assert_eq!(
        atomos_error::said(&refused),
        "the networks make a network plan the Network Manager would refuse: the network plan \
         declares the link networkalp_port twice"
    );
}

#[test]
fn a_socket_is_its_network_s_card_and_a_tagged_network_a_vlan_on_it() {
    let made = planned(&declared(), &settings("gw01"));
    assert_eq!(made.machine, "gw01");
    let links: Vec<(&str, &LinkKind)> = made
        .links
        .iter()
        .map(|link| (link.name.word(), &link.kind))
        .collect();
    assert_eq!(links.len(), 4, "{links:?}");
    assert_eq!(links[0], ("guests", &vlan("private_port", 40)));
    assert_eq!(links[1], ("office", &wireless("a4:bb:6d:00:1f:09")));
    // The socket carries `guests` tagged as well: `private` is a link of its
    // own above it, which the kernel hands none of the VLAN's frames
    // (measurement 0487), and the socket is named as its port.
    assert_eq!(links[2], ("private", &above("private_port")));
    assert_eq!(links[3], ("private_port", &wired("a4:bb:6d:00:1f:02")));
    let networks: Vec<(&str, &str, Addressing, Option<WayOut>)> = made
        .networks
        .iter()
        .map(|network| {
            (
                network.name.word(),
                network.link.word(),
                network.addressing,
                network.way_out,
            )
        })
        .collect();
    assert_eq!(
        networks,
        [
            ("guests", "guests", Addressing::Fixed, None),
            (
                "office",
                "office",
                Addressing::Learnt,
                Some(WayOut {
                    place: None,
                    congestion: Some(CongestionControl::Bbr),
                })
            ),
            ("private", "private", Addressing::Fixed, None),
        ]
    );
    let addresses: Vec<String> = made
        .addresses
        .iter()
        .map(|address| format!("{} {}", address.link, address.local))
        .collect();
    assert_eq!(
        addresses,
        ["guests 192.168.40.1/24", "private 192.168.10.1/24"]
    );
    assert_eq!(made.wlans.len(), 1);
    assert_eq!(made.wlans[0].network.word(), "office");
    assert_eq!(made.wlans[0].link.word(), "office");
    assert_eq!(made.wlans[0].ssid, "Office 5GHz");
    assert_eq!(made.wlans[0].passphrase.word(), "office-wlan");
    // A learnt way out's default route is its lease's, and a network this
    // machine runs has none.
    assert!(made.routes.is_empty(), "{:?}", made.routes);
    assert!(made.rules.is_empty(), "{:?}", made.rules);
    assert!(made.sessions.is_empty() && made.vrrp.is_none());
}

/// The `passthru` macvlan link of a network untagged on `parent`, a port
/// that carries a VLAN as well.
fn above(parent: &str) -> LinkKind {
    LinkKind::Macvlan {
        parent: parent.to_owned().try_into().expect("a link's name"),
        mode: MacvlanMode::Passthru,
    }
}

/// A wired card the settings name `socket`: its identity, as the plan
/// carries it.
fn wired(socket: &str) -> LinkKind {
    LinkKind::Ethernet {
        card: socket.parse().expect("a card's identity"),
    }
}

/// A wireless card the settings name `socket`.
fn wireless(socket: &str) -> LinkKind {
    LinkKind::Wireless {
        card: socket.parse().expect("a card's identity"),
    }
}

/// A VLAN device of `id` on `parent`.
fn vlan(parent: &str, id: u16) -> LinkKind {
    LinkKind::Vlan {
        parent: parent.to_owned().try_into().expect("a link's name"),
        id: id.try_into().expect("an id"),
    }
}

#[test]
fn a_bond_s_members_are_named_after_it_and_carry_nothing_of_their_own() {
    // Each card known by its identity as the settings name it: by its
    // address, or by its slot (netcardevents' decision 1).
    for (settings, [first, second, office]) in [
        (
            bonded("gw01"),
            [
                "a4:bb:6d:00:1f:02",
                "a4:bb:6d:00:1f:03",
                "a4:bb:6d:00:1f:09",
            ],
        ),
        (
            slotted("gw01"),
            ["pci-0000:03:00.0", "pci-0000:03:00.1", "pci-0000:04:00.0"],
        ),
    ] {
        let made = planned(&declared(), &settings);
        let links: Vec<(&str, &LinkKind, Option<&str>)> = made
            .links
            .iter()
            .map(|link| {
                (
                    link.name.word(),
                    &link.kind,
                    link.master.as_ref().map(InterfaceName::word),
                )
            })
            .collect();
        assert_eq!(
            links,
            [
                ("guests", &vlan("private_port", 40), None),
                ("office", &wireless(office), None),
                ("private", &above("private_port"), None),
                (
                    "private_port",
                    &LinkKind::Bond {
                        mode: BondMode::Lacp
                    },
                    None
                ),
                ("private_port_0", &wired(first), Some("private_port")),
                ("private_port_1", &wired(second), Some("private_port")),
            ]
        );
        assert!(
            made.addresses
                .iter()
                .all(|address| !address.link.word().starts_with("private_")),
            "{:?}",
            made.addresses
        );
    }
    // Every mode as the plan says it, and a member's name shortened as a
    // session's port is.
    for (mode, said) in Mode::ALL.into_iter().zip([
        BondMode::Lacp,
        BondMode::ActiveBackup,
        BondMode::BalanceRr,
        BondMode::BalanceXor,
        BondMode::BalanceTlb,
        BondMode::BalanceAlb,
    ]) {
        let mut wiring = bonded("gw01");
        wiring.bonds[0].mode = mode;
        let made = planned(&declared(), &wiring);
        assert_eq!(
            made.links[3].kind,
            LinkKind::Bond { mode: said },
            "{mode:?}"
        );
    }
    let (long, wiring) = renamed("private", "a_very_long_net", declared(), bonded("gw01"));
    let made = planned(&long, &wiring);
    let names: Vec<&str> = made.links.iter().map(|link| link.name.word()).collect();
    assert_eq!(
        names,
        [
            "a_very_lon_po_0",
            "a_very_lon_po_1",
            "a_very_lon_port",
            "a_very_long_net",
            "guests",
            "office"
        ]
    );
}

/// `declared` and `settings` with the network `from` called `to` in both.
fn renamed(
    from: &str,
    to: &str,
    mut declared: Vec<Declared>,
    mut settings: Settings,
) -> (Vec<Declared>, Settings) {
    for network in &mut declared {
        if network.name == from {
            to.clone_into(&mut network.name);
        }
    }
    for wiring in &mut settings.networks {
        if wiring.network == from {
            to.clone_into(&mut wiring.network);
        }
    }
    (declared, settings)
}

#[test]
fn a_pppoe_session_is_dialled_over_its_port_its_vlan_device_or_its_bond() {
    // The session's own link has the network's name, and no link of the
    // plan's beside it; what it runs over is the profiles' device.
    for (how, over, under) in [
        ("untagged", "external_port", None),
        ("tagged", "external_vlan", Some("external_port")),
        ("bonded", "external_vlan", Some("external_port")),
        ("bonded untagged", "external_port", None),
    ] {
        let made = planned(&uplink(Authentication::Chap), &dialled(how));
        assert_eq!(made.sessions.len(), 1, "{how}");
        let session = &made.sessions[0];
        assert_eq!(session.network.word(), "external", "{how}");
        assert_eq!(session.over.word(), over, "{how}");
        assert_eq!(session.username, "isp-user@provider", "{how}");
        assert_eq!(session.authentication, Authentication::Chap, "{how}");
        assert_eq!(session.password.word(), "isp", "{how}");
        let external = made
            .networks
            .iter()
            .find(|network| network.name.word() == "external")
            .expect("the network");
        assert_eq!(external.link.word(), "external", "{how}");
        assert_eq!(external.addressing, Addressing::Session, "{how}");
        assert_eq!(
            external.way_out,
            Some(WayOut {
                place: None,
                congestion: Some(CongestionControl::Bbr),
            }),
            "{how}"
        );
        assert!(
            made.links.iter().all(|link| link.name.word() != "external"),
            "{how}: {:?}",
            made.links
        );
        if let Some(under) = under {
            let device = made
                .links
                .iter()
                .find(|link| link.name.word() == over)
                .expect("the VLAN device");
            assert_eq!(device.kind, vlan(under, 7), "{how}");
        }
    }
    // A socket that carries only the session is named after it, a card or
    // a bond with its members.
    let made = planned(&uplink(Authentication::Chap), &dialled("tagged"));
    assert!(
        made.links
            .iter()
            .any(|link| link.name.word() == "external_port"
                && link.kind == wired("a4:bb:6d:00:1f:09"))
    );
    let made = planned(&uplink(Authentication::Chap), &dialled("bonded"));
    let names: Vec<&str> = made.links.iter().map(|link| link.name.word()).collect();
    assert_eq!(
        names,
        [
            "external_port",
            "external_port_0",
            "external_port_1",
            "external_vlan",
            "guests",
            "private",
            "private_port"
        ]
    );
    assert_eq!(
        made.links[0].kind,
        LinkKind::Bond {
            mode: BondMode::ActiveBackup
        }
    );
    // Each set of methods, as the plan says it: the one definition, handed
    // on as it is (A-7, Q-547's answer).
    for methods in [Authentication::Chap, Authentication::ChapAndPap] {
        let made = planned(&uplink(methods), &dialled("untagged"));
        assert_eq!(made.sessions[0].authentication, methods, "{methods}");
    }
}

#[test]
fn a_fixed_way_out_leaves_through_its_router_in_the_main_table() {
    let made = planned(&fixed(), &settings("gw01"));
    let office = &made.networks[1];
    assert_eq!(office.name.word(), "office");
    assert_eq!(office.addressing, Addressing::Fixed);
    assert_eq!(
        office.way_out,
        Some(WayOut {
            place: None,
            congestion: Some(CongestionControl::Bbr),
        })
    );
    let resolvers: Vec<String> = office.resolvers.iter().map(ToString::to_string).collect();
    assert_eq!(resolvers, ["9.9.9.9", "149.112.112.112"]);
    assert_eq!(made.routes.len(), 1, "{:?}", made.routes);
    let route = &made.routes[0];
    assert_eq!(route.destination.to_string(), "0.0.0.0/0");
    assert_eq!(
        route.gateway.map(|gateway| gateway.to_string()).as_deref(),
        Some("198.51.100.1")
    );
    assert_eq!(route.link.word(), "office");
    assert_eq!((route.table, route.metric), (254, 0));
    assert!(made.rules.is_empty(), "{:?}", made.rules);

    // A router of another family: everything of its family.
    let mut six = fixed();
    six[2].address = Address::Manual("2001:db8::20/64".to_owned());
    six[2].gateway = Some("2001:db8::1".to_owned());
    let made = planned(&six, &settings("gw01"));
    assert_eq!(made.routes[0].destination.to_string(), "::/0");
    assert_eq!(made.routes[0].destination.family(), Family::Ipv6);

    // A router beside a network this machine runs, or a learnt one, routes
    // nothing by default: the first is no way out, the second's routes
    // are its lease's.
    let mut beside = fixed();
    beside[0].gateway = Some("192.168.10.254".to_owned());
    beside[2].address = Address::Dhcp;
    let made = planned(&beside, &settings("gw01"));
    assert!(made.routes.is_empty(), "{:?}", made.routes);
    assert!(made.networks[1].resolvers.is_empty(), "told theirs");
}

#[test]
fn one_of_several_ways_out_has_its_table_its_metric_and_its_three_rules() {
    let mut networks = fixed();
    networks[2].place = Some(nth(2));
    // A place on a network that is no way out is nobody's.
    networks[0].place = Some(nth(2));
    let made = planned(&networks, &settings("gw01"));
    assert_eq!(
        made.networks[1].way_out,
        Some(WayOut {
            place: Some(atomos_network_plan::Place {
                metric: 200,
                table: 1002
            }),
            congestion: Some(CongestionControl::Bbr),
        })
    );
    assert_eq!(made.networks[2].way_out, None);
    assert_eq!(
        made.rules,
        [
            Rule {
                family: Family::Ipv4,
                priority: 33_002,
                table: 1002,
                mark: None,
                suppress_prefix_length: Some(0),
            },
            Rule {
                family: Family::Ipv4,
                priority: 34_002,
                table: 1002,
                mark: Some(1002),
                suppress_prefix_length: None,
            },
            Rule {
                family: Family::Ipv4,
                priority: 35_002,
                table: 1002,
                mark: None,
                suppress_prefix_length: None,
            },
        ]
    );
    assert_eq!(made.routes.len(), 1);
    assert_eq!((made.routes[0].table, made.routes[0].metric), (1002, 200));
}

#[test]
fn a_wireguard_network_is_its_tunnel_and_a_joined_one_a_tunnel_beside_the_wire() {
    let made = planned(&tunnelled(), &settings("gw01"));
    let vpn = made
        .links
        .iter()
        .find(|link| link.name.word() == "vpn")
        .expect("the tunnel");
    let LinkKind::Wireguard {
        port,
        key,
        peers,
        beside,
    } = &vpn.kind
    else {
        panic!("no tunnel: {vpn:?}");
    };
    assert_eq!((*port, key.word()), (51821, "wireguard_vpn"));
    assert_eq!(beside, &None, "a network of its own is beside no wire");
    let peers: Vec<(&str, String, bool, Option<u16>)> = peers
        .iter()
        .map(|peer| {
            (
                peer.public.as_str(),
                peer.allowed.iter().map(ToString::to_string).collect(),
                peer.endpoint.is_none(),
                peer.keepalive,
            )
        })
        .collect();
    assert_eq!(
        peers,
        [
            (PHONE, "10.99.0.2/32".to_owned(), true, None),
            (LAPTOP, "10.99.0.3/32".to_owned(), true, None),
        ]
    );
    let network = made
        .networks
        .iter()
        .find(|network| network.name.word() == "vpn")
        .expect("the network");
    assert_eq!(
        (network.link.word(), network.addressing),
        ("vpn", Addressing::Fixed)
    );
    assert!(
        made.addresses
            .iter()
            .any(|address| address.link.word() == "vpn"
                && address.local.to_string() == "10.99.0.1/24")
    );

    // Beside the wire: a link with the machine's address alone, and no
    // network of its own.
    let made = planned(&joined(), &settings("gw01"));
    assert!(
        made.networks
            .iter()
            .all(|network| network.link.word() != "private-wg")
    );
    assert!(
        made.addresses
            .iter()
            .any(|address| address.link.word() == "private-wg"
                && address.local.to_string() == "192.168.10.1/32")
    );
    // And the wire it is beside named, which answers ARP for its peers.
    let wire = made
        .networks
        .iter()
        .find(|network| network.name.word() == "private")
        .map(|network| network.link.clone())
        .expect("the wire's network");
    let beside = made.links.iter().find_map(|link| match &link.kind {
        LinkKind::Wireguard { beside, .. } if link.name.word() == "private-wg" => beside.clone(),
        _ => None,
    });
    assert_eq!(beside, Some(wire));

    // A link between sites: its other end dialled, the way kept open.
    let made = planned(&linked(), &settings("gw01"));
    let link = made
        .links
        .iter()
        .find(|link| link.name.word() == "ber-ham")
        .expect("the link");
    let LinkKind::Wireguard { peers, beside, .. } = &link.kind else {
        panic!("no tunnel: {link:?}");
    };
    assert_eq!(beside, &None, "a link between sites is a tunnel of its own");
    assert_eq!(peers[0].endpoint.as_deref(), Some("198.51.100.20:51820"));
    assert_eq!(peers[0].keepalive, Some(25));
    assert_eq!(peers[0].allowed.len(), 2);
}

/// Verifies: M21.33 (Q-588's Q2) -- a session is renewed as its network
/// declares: learnt, the standard, `never`, or within a span of the day.
/// Technique: partition over the three renewals. Oracle: specification (the
/// declaration, carried whole into the plan's session).
#[test]
fn a_session_is_renewed_as_its_network_declares() {
    for renewal in [
        Renewal::Learnt,
        Renewal::Never,
        Renewal::Within(Span::new(180, 300).expect("a span")),
    ] {
        let mut networks = uplink(Authentication::Chap);
        if let Address::Pppoe {
            renewal: declared, ..
        } = &mut networks[2].address
        {
            *declared = renewal;
        }
        let made = planned(&networks, &dialled("tagged"));
        assert_eq!(
            made.sessions
                .iter()
                .map(|session| session.renewal)
                .collect::<Vec<_>>(),
            [renewal]
        );
    }
}

/// Verifies: M21.33 (research pppoe-experience section 4.2) -- the units
/// whose run defers a renewal are the plan's as the image gives them, each
/// once, in the order of their names whatever the order given, and a unit
/// given twice is refused at the build. Technique: partition (none, several
/// out of order, one twice). Oracle: specification (the plan's reader).
#[test]
fn the_plan_holds_the_image_s_vetoes_each_once_in_the_order_of_their_units() {
    let veto = |work: Work, unit: &str| Veto {
        work,
        unit: unit.to_owned(),
    };
    let given = [
        veto(Work::Update, "atomos-update-receive@.service"),
        veto(Work::Backup, "atomos-backup-snapshot-data.service"),
        veto(Work::Backup, "atomos-backup-pull-files.service"),
    ];
    let networks = uplink(Authentication::Chap);
    let settings = dialled("tagged");
    assert_eq!(planned(&networks, &settings).vetoes, [] as [Veto; 0]);
    let made = plan(&networks, &given, &settings, None)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        made.vetoes,
        [given[2].clone(), given[1].clone(), given[0].clone()]
    );
    assert_eq!(read(made.json().as_bytes()).ok(), Some(made));
    let twice = [given[1].clone(), given[1].clone()];
    let refused = plan(&networks, &twice, &settings, None).expect_err("a unit twice");
    assert!(
        atomos_error::said(&refused).contains("atomos-backup-snapshot-data.service"),
        "{}",
        atomos_error::said(&refused)
    );
}

#[test]
fn an_ssid_is_held_as_it_is_broadcast() {
    for (ssid, _) in AWKWARD_SSIDS {
        let made = planned(&joining(ssid), &settings("gw01"));
        assert_eq!(made.wlans[0].ssid, ssid);
    }
}

/// What `plan` refuses `declared` with, bound by `settings`, which the
/// profiles refuse it with too: the whole sentence.
fn refused_as_profiles_refuse(declared: &[Declared], settings: &Settings) -> String {
    let refused = plan(declared, &[], settings, None).expect_err("refused");
    let theirs = profiles(declared, settings).expect_err("refused by the profiles");
    assert_eq!(refused, theirs);
    refused.to_string()
}

#[test]
fn a_binding_the_profiles_refuse_the_plan_refuses_with_the_same_words() {
    let mut fewer = declared();
    fewer.retain(|network| network.name != "office");
    assert_eq!(
        refused_as_profiles_refuse(&fewer, &settings("gw01")),
        "the settings bind office, and this image declares no network of that name"
    );
    let mut unnamed = settings("gw01");
    unnamed.hostname = None;
    assert_eq!(
        refused_as_profiles_refuse(&declared(), &unnamed),
        "the settings name no machine, and a network is bound for one by its name: name it, or \
         give a class's device its image's name before binding it"
    );
    let mut more = declared();
    more.push(Declared {
        name: "lab".to_owned(),
        ..declared()[2].clone()
    });
    assert_eq!(
        refused_as_profiles_refuse(&more, &settings("gw01")),
        "the network lab is declared and the settings do not say which socket it is on: every \
         network has to be bound, or the machine comes up without it"
    );
    let mut idless = declared();
    idless[1].vlan = None;
    assert_eq!(
        refused_as_profiles_refuse(&idless, &settings("gw01")),
        "guests arrives tagged on its socket, and declares no VLAN id: add `vlan:` to it, or bind \
         it untagged"
    );
    let mut wireless = declared();
    wireless[1].wlan = Some(wlan("Guests"));
    assert_eq!(
        refused_as_profiles_refuse(&wireless, &settings("gw01")),
        "guests is a wireless network, which no socket carries tagged: bind it untagged"
    );
    let mut bonded_wireless = declared();
    bonded_wireless[0].wlan = Some(wlan("Private"));
    assert_eq!(
        refused_as_profiles_refuse(&bonded_wireless, &bonded("gw01")),
        "private is a wireless network, which no bond of sockets carries: bind it to its card"
    );
    let mut pppoe = declared();
    pppoe[2].address = uplink(Authentication::Chap)[2].address.clone();
    assert_eq!(
        refused_as_profiles_refuse(&pppoe, &settings("gw01")),
        "office is a PPPoE network, which runs over a socket or a bond, not a wireless card"
    );
    let mut wired = settings("gw01");
    wired.networks.push(atomos_settings::Wiring {
        network: "vpn".to_owned(),
        socket: "a4:bb:6d:00:1f:0a".to_owned(),
        tagged: false,
    });
    assert_eq!(
        refused_as_profiles_refuse(&tunnelled(), &wired),
        "vpn is a WireGuard network of its own, which no socket carries: leave it out of the \
         settings"
    );
}

/// What `plan` refuses `declared` with, which the profiles take: the whole
/// sentence.
fn unplannable(declared: &[Declared], settings: &Settings) -> String {
    profiles(declared, settings).expect("the profiles take it");
    plan(declared, &[], settings, None)
        .expect_err("refused")
        .to_string()
}

/// What `plan` refuses `declared` with, where the profiles refuse it too:
/// an entry's name the vault cannot hold, which the keyring's table of the
/// secrets refuses, and its writer with it (decision 0432 point 2).
fn unlisted(declared: &[Declared], settings: &Settings) -> String {
    let refused = profiles(declared, settings).expect_err("the profiles refuse it");
    assert!(
        matches!(&refused, Unbound::Unlisted { why } if why.ends_with("an entry's name last")),
        "{refused:?}"
    );
    plan(declared, &[], settings, None)
        .expect_err("refused")
        .to_string()
}

#[test]
fn a_value_the_plan_cannot_hold_is_refused_naming_the_network_and_the_value() {
    let prefix = "an address with its prefix length, as `192.0.2.1/24` or `2001:db8::1/64`";
    let address = "an address, as `192.0.2.1` or `2001:db8::1`";
    let entry = "the name of a vault entry: 1 to 64 characters of a-z, 0-9, underscore and hyphen";
    let mut bare = declared();
    bare[0].address = Address::Manual("192.168.10.1".to_owned());
    assert_eq!(
        unplannable(&bare, &settings("gw01")),
        format!("the network private gives \"192.168.10.1\" where its network plan needs {prefix}")
    );
    let mut resolver = fixed();
    resolver[2].resolvers.push("dns.quad9.net".to_owned());
    assert_eq!(
        unplannable(&resolver, &settings("gw01")),
        format!(
            "the network office gives \"dns.quad9.net\" where its network plan needs {address}"
        )
    );
    let mut router = fixed();
    router[2].gateway = Some("198.51.100.1/24".to_owned());
    assert_eq!(
        unplannable(&router, &settings("gw01")),
        format!(
            "the network office gives \"198.51.100.1/24\" where its network plan needs {address}"
        )
    );
    let mut untagged = declared();
    untagged[1].vlan = Some(4095);
    assert_eq!(
        unplannable(&untagged, &settings("gw01")),
        "the network guests gives \"4095\" where its network plan needs a VLAN id, 1 to 4094 \
         (IEEE 802.1Q reserves 0 and 4095)"
    );
    let (long, wiring) = renamed("private", "a_long_network_1", declared(), settings("gw01"));
    assert_eq!(
        unplannable(&long, &wiring),
        "the network a_long_network_1 gives \"a_long_network_1\" where its network plan needs a \
         link's name: 1 to 15 bytes, none of them a slash, a colon, white space or a zero, and \
         neither `.` nor `..` (the kernel's dev_valid_name)"
    );
    let mut password = uplink(Authentication::Chap);
    if let Address::Pppoe { entry, .. } = &mut password[2].address {
        "ISP Password".clone_into(entry);
    }
    assert_eq!(
        unlisted(&password, &dialled("untagged")),
        format!("the network external gives \"ISP Password\" where its network plan needs {entry}")
    );
    let mut passphrase = declared();
    if let Some(wlan) = &mut passphrase[2].wlan {
        "Office WLAN".clone_into(&mut wlan.entry);
    }
    assert_eq!(
        unlisted(&passphrase, &settings("gw01")),
        format!("the network office gives \"Office WLAN\" where its network plan needs {entry}")
    );
    let tunnel = |change: fn(&mut atomos_settings::Tunnel)| {
        let mut networks = tunnelled();
        if let Address::Tunnel(tunnel) = &mut networks[3].address {
            change(tunnel);
        }
        networks
    };
    assert_eq!(
        unlisted(
            &tunnel(|tunnel| "wireguard vpn".clone_into(&mut tunnel.entry)),
            &settings("gw01")
        ),
        format!("the network vpn gives \"wireguard vpn\" where its network plan needs {entry}")
    );
    let tunnel =
        |change: fn(&mut atomos_settings::Tunnel)| unplannable(&tunnel(change), &settings("gw01"));
    assert_eq!(
        tunnel(|tunnel| "10.99.0.1".clone_into(&mut tunnel.address)),
        format!("the network vpn gives \"10.99.0.1\" where its network plan needs {prefix}")
    );
    assert_eq!(
        tunnel(|tunnel| "10.99.0.2/33".clone_into(&mut tunnel.peers[0].allowed[0])),
        format!("the network vpn gives \"10.99.0.2/33\" where its network plan needs {prefix}")
    );
    assert!(
        tunnel(|tunnel| "vpn:0".clone_into(&mut tunnel.interface)).starts_with(
            "the network vpn gives \"vpn:0\" where its network plan needs a link's name"
        ),
    );
}

/// A machine of [`machines`] by its case's name, its networks and their
/// bindings each in an order of their own, and its plan made in the order
/// it was written in.
fn shuffled() -> impl Strategy<Value = (&'static str, Vec<Declared>, Settings, Plan)> {
    let machines = machines();
    (0..machines.len()).prop_flat_map(move |index| {
        let (case, declared, settings) = machines[index].clone();
        let made = planned(&declared, &settings);
        let bindings = settings.networks.clone();
        (
            Just(declared).prop_shuffle(),
            Just(bindings).prop_shuffle(),
            Just(settings),
            Just(made),
        )
            .prop_map(move |(declared, bindings, mut settings, made)| {
                settings.networks = bindings;
                (case, declared, settings, made)
            })
    })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn a_plan_is_the_same_in_every_order_of_its_networks_and_their_bindings(
        (case, declared, settings, made) in shuffled(),
    ) {
        prop_assert_eq!(planned(&declared, &settings), made, "{}", case);
    }

    #[test]
    fn every_plan_made_reads_back_as_itself(
        (case, declared, settings, _) in shuffled(),
    ) {
        let made = planned(&declared, &settings);
        let back = read(made.json().as_bytes())
            .unwrap_or_else(|error| panic!("{case}: {}", atomos_error::said(&error)));
        prop_assert_eq!(back, made, "{}", case);
    }
}

#[test]
fn the_preview_s_files_are_the_plan_and_a_link_file_naming_each_card_and_no_keyfile() {
    // Requirement: decision 0338 item 2 -- under the preview the binding
    // writes the network plan, everyone's to read, in place of the
    // keyfiles, and a `.link` file per card that gives it the plan's name.
    // Technique: exhaustive over the fixture machines. Oracle: the plan's
    // own golden copy (the file is its JSON whole), and udev's `.link`
    // grammar (systemd.link(5): `[Match]` by `Path=` or
    // `PermanentMACAddress=`, `[Link]` `Name=`).
    for (case, declared, settings) in machines() {
        let made = planned(&declared, &settings);
        let files = atomos_settings::plan_files(&declared, &[], &settings, None)
            .unwrap_or_else(|error| panic!("{case}: {}", atomos_error::said(&error)));
        let cards: Vec<(String, String)> = made
            .links
            .iter()
            .filter_map(|link| match &link.kind {
                LinkKind::Ethernet { card } | LinkKind::Wireless { card } => {
                    Some((link.name.word().to_owned(), card.to_string()))
                }
                _ => None,
            })
            .collect();
        let mut expected: Vec<String> = cards
            .iter()
            .map(|(name, _)| format!("etc/systemd/network/10-atomos-{name}.link"))
            .chain(["etc/atomos/network-plan.json".to_owned()])
            .collect();
        expected.sort();
        assert_eq!(
            files
                .iter()
                .map(|file| file.path.clone())
                .collect::<Vec<_>>(),
            expected,
            "{case}"
        );
        for file in &files {
            assert_eq!(file.mode, 0o644, "{case}: {}", file.path);
        }
        let plan = files
            .iter()
            .find(|file| file.path == "etc/atomos/network-plan.json")
            .expect("the plan");
        assert_eq!(plan.contents, made.json(), "{case}");
        for (name, card) in &cards {
            let link = files
                .iter()
                .find(|file| file.path.ends_with(&format!("-{name}.link")))
                .expect("its link file");
            let matched = if card.starts_with("pci-") {
                format!("\n[Match]\nPath={card}\n")
            } else {
                format!("\n[Match]\nPermanentMACAddress={card}\n")
            };
            assert!(
                link.contents.contains(&matched),
                "{case}: {}",
                link.contents
            );
            // Its name, and the card's VLAN offload off, which hands the XDP
            // ingress program every VLAN's frame with its tag (decision 0086).
            assert!(
                link.contents.ends_with(&format!(
                    "\n[Link]\nName={name}\nReceiveVLANCTAGHardwareAcceleration=false\n"
                )),
                "{case}: {}",
                link.contents
            );
        }
    }
}

#[test]
fn a_socket_that_names_no_card_is_refused_by_the_plan_and_by_the_keyfiles() {
    // Requirement: decision 0338 item 4 -- a card is known by its permanent
    // address or its path, one definition for both subsystems; a socket the
    // settings' own check would refuse, handed past it, is refused by each
    // writer, naming the network and what it needs. Technique: partition
    // -- no identity. Oracle: the refusal's words, A_SOCKET among them.
    let mut unchecked = settings("gw01");
    let office = unchecked
        .networks
        .iter_mut()
        .find(|wiring| wiring.network == "office")
        .expect("the office's wiring");
    office.socket = "wlan0".to_owned();
    let said = format!(
        "the network office gives \"wlan0\" where its network plan needs {}",
        atomos_network_plan::A_SOCKET
    );
    let refused = plan(&declared(), &[], &unchecked, None).expect_err("no card");
    assert_eq!(refused.to_string(), said);
    let refused = profiles(&declared(), &unchecked).expect_err("no card");
    assert_eq!(refused.to_string(), said);
}
