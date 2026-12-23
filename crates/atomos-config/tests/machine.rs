// SPDX-License-Identifier: Apache-2.0

//! A configuration built for one machine whose wiring is known (Q-034,
//! Q-052): what it carries once bound, and the one thing that refuses it.

mod common;

use std::fmt::Write as _;

use atomos_config::machine::{Machine, Profile};
use atomos_config::schema::Config;
use atomos_test_world::claim::Argv;

use common::projects::{machine, on};

/// The machine `name` of a project of kiosks on the office's network, as
/// many as `instances` says: one, named so, or a class, whose devices'
/// names the installer settles.
fn kiosk_of(name: &str, instances: &str) -> Config {
    let project = format!(
        "name: lobby\nnetworks:\n  - name: office\n    internet: exposed\nmachines:\n  - name: \
         {name}\n    instances: {instances}\n"
    );
    machine(&project, name, "networks:\n  - network: office\n").expect("assembles")
}

/// The machine `gw`, its file `source` in a project of `blocks`.
fn wired_on(blocks: &str, source: &str) -> Config {
    on(blocks, source).unwrap_or_else(|error| panic!("assembles:\n{}", atomos_error::said(&error)))
}

fn wiring(hostname: &str) -> Machine {
    Machine {
        hostname: hostname.to_owned(),
        profiles: vec![Profile {
            path: "etc/NetworkManager/system-connections/office.nmconnection".to_owned(),
            mode: 0o600,
            contents: "[connection]\nid=office\n".to_owned(),
        }],
        bound: vec!["office".to_owned()],
        tagged: Vec::new(),
        bonds: Vec::new(),
        sockets: Vec::new(),
    }
}

/// Requirement: M8.46 (Q-466: what a configuration uses is derived from
/// what it contains) -- a machine that joins a wireless network, which
/// names the `wifi` category it needs, uses Wi-Fi; one on a wire alone does
/// not. Technique: partition by the network's medium. Oracle: the study
/// hardwarefitness §4.2 ("Wireless: a joined wireless network").
#[test]
fn a_machine_that_joins_a_wireless_network_uses_wi_fi() {
    let blocks = "networks:\n  - name: shop\n    internet: none\n    wifi:\n      ssid: Shop \
                  Floor\n      passphrase: vault:shop-wifi\nsites:\n  - name: shop\n    \
                  timezone: Europe/Vienna\n";
    let source = "networks:\n  - network: shop\n    socket: 3c:22:fb:5a:10:01\nhardware: \
                  [wifi]\nvault:\n  unlock: passphrase\n";
    let joined = atomos_config::requirements::uses(&wired_on(blocks, source));
    assert!(joined.wireless, "{joined:?}");
    let wired = atomos_config::requirements::uses(&kiosk_of("kiosk01", "one"));
    assert!(!wired.wireless, "{wired:?}");
}

#[test]
fn a_configuration_bound_to_its_machine_carries_its_profiles_and_its_name() {
    let mut config = kiosk_of("kiosk01", "one");
    assert!(
        atomos_config::unbuilt::derive(&config)
            .iter()
            .any(|unbuilt| unbuilt.about == "networks"),
        "unbound, no network comes up, and that is said"
    );
    config.bind(wiring("kiosk01")).expect("bound");
    assert_eq!(config.machine, Some(wiring("kiosk01")));
    assert_eq!(config.host_name(), "kiosk01");
    assert!(
        atomos_config::unbuilt::derive(&config)
            .iter()
            .all(|unbuilt| unbuilt.about != "networks"),
        "bound, it is built"
    );
}

#[test]
fn the_settings_name_the_machine_when_the_configuration_does_not() {
    let mut config = kiosk_of("lobby", "one");
    config.bind(wiring("hall2")).expect("bound");
    assert_eq!(config.host_name(), "hall2");
    // And what is claimed of the running machine is the name it was given,
    // not the build's.
    let claims = atomos_config::expectations::derive(&config);
    let file = claims
        .iter()
        .find(|claim| claim.id == "system:hostname/file")
        .expect("a hostname claim");
    assert_eq!(
        file.check,
        atomos_test_world::claim::Check::FileEquals {
            path: "/etc/hostname".to_owned(),
            content: "hall2".to_owned(),
        }
    );
}

#[test]
fn a_machine_with_two_names_is_refused() {
    // A class's device is named by the class, its digits from its machine
    // ID at boot (Q-273): settings that call it otherwise give it a second
    // name.
    let mut config = kiosk_of("kiosk", "many");
    let two = config.bind(wiring("kiosk02")).expect_err("two names");
    assert!(two.to_string().contains("kiosk02") && two.to_string().contains("kiosk-????????"));
    assert!(config.machine.is_none(), "nothing half bound");
}

#[test]
fn a_network_bound_untagged_claims_no_tag_and_one_bound_tagged_its_own() {
    let blocks = "domain: home.arpa\nnetworks:\n  - name: private\n    range: 192.168.10.0/24\n    \
                  vlan: 10\n    dhcp: 192.168.10.100-192.168.10.200\n";
    let source = "vault:\n  unlock: passphrase\nnetworks:\n  - network: private\n    role: \
                  provider\n";
    let claimed = |tagged: Option<Vec<String>>| {
        let mut config = wired_on(blocks, source);
        if let Some(tagged) = tagged {
            let mut bound = wiring("gw");
            bound.tagged = tagged;
            config.bind(bound).expect("bound");
        }
        let claims = atomos_config::expectations::derive(&config);
        let has = |id: &str| claims.iter().any(|claim| claim.id == id);
        // A flood with a tag within the VLAN's is claimed withstood where
        // the network arrives tagged, as its tag is claimed.
        let tagged = has("networks:vlan/private");
        assert_eq!(has("ingress:dhcp_flood_double_tagged/private"), tagged);
        assert!(has("ingress:dhcp_flood/private"));
        tagged
    };
    assert!(
        claimed(None),
        "unbound, the network's id is what is claimed"
    );
    assert!(
        !claimed(Some(Vec::new())),
        "untagged, the socket carries no tag"
    );
    assert!(claimed(Some(vec!["private".to_owned()])), "tagged, it does");
}

#[test]
fn a_network_on_a_bond_claims_the_bond_in_its_mode_with_every_socket_up() {
    let blocks = "networks:\n  - name: uplink\n    internet: exposed\n";
    let source = "networks:\n  - network: uplink\n";
    let claims = |mode: &str| {
        let mut config = wired_on(blocks, source);
        let mut bound = wiring("gw");
        bound.bonds = vec![atomos_config::machine::Bonded {
            network: "uplink".to_owned(),
            mode: mode.to_owned(),
            sockets: vec![
                "52:54:00:00:00:01".to_owned(),
                "52:54:00:00:00:02".to_owned(),
            ],
        }];
        config.bind(bound).expect("bound");
        atomos_config::expectations::derive(&config)
            .into_iter()
            .filter(|claim| claim.id.ends_with("/uplink"))
            .map(|claim| (claim.id, format!("{:?}", claim.check)))
            .collect::<Vec<_>>()
    };
    let claim = |mode: &str| {
        claims(mode)
            .into_iter()
            .find(|(id, _)| id == "networks:bonded/uplink")
            .map(|(_, check)| check)
    };
    let lacp = claim("802.3ad").expect("a claim");
    assert!(
        lacp.contains("IEEE 802.3ad Dynamic link aggregation"),
        "{lacp}"
    );
    assert!(lacp.contains("-eq 2"), "both sockets: {lacp}");
    let aggregated = claims("802.3ad")
        .into_iter()
        .find(|(id, _)| id == "networks:aggregated/uplink")
        .map(|(_, check)| check)
        .expect("and a claim about the switch");
    assert!(
        aggregated.contains("Number of ports: 2") && aggregated.contains("Partner Mac Address"),
        "{aggregated}"
    );
    for (mode, says) in [
        ("active-backup", "fault-tolerance (active-backup)"),
        ("balance-rr", "load balancing (round-robin)"),
        ("balance-xor", "load balancing (xor)"),
        ("balance-tlb", "transmit load balancing"),
        ("balance-alb", "adaptive load balancing"),
    ] {
        let other = claim(mode).expect("a claim");
        assert!(other.contains(says), "{mode}: {other}");
        assert!(
            !claims(mode)
                .iter()
                .any(|(id, _)| id.starts_with("networks:aggregated/")),
            "{mode} agrees nothing with a switch"
        );
    }
    // A session dialled over the bond: the bond is the network's port.
    let dialled = "networks:\n  - network: uplink\n    pppoe:\n      username: isp\n      \
                   password: vault:isp\nvault:\n  unlock: passphrase\n";
    let mut config = wired_on(blocks, dialled);
    let mut bound = wiring("gw");
    bound.bonds = vec![atomos_config::machine::Bonded {
        network: "uplink".to_owned(),
        mode: "active-backup".to_owned(),
        sockets: vec!["52:54:00:00:00:01".to_owned()],
    }];
    config.bind(bound).expect("bound");
    let check = atomos_config::expectations::derive(&config)
        .into_iter()
        .find(|claim| claim.id == "networks:bonded/uplink")
        .map(|claim| format!("{:?}", claim.check))
        .expect("a claim");
    assert!(check.contains("/proc/net/bonding/uplink_port"), "{check}");
    let mut unbonded = wired_on(blocks, source);
    unbonded.bind(wiring("gw")).expect("bound");
    assert!(
        !atomos_config::expectations::derive(&unbonded)
            .iter()
            .any(|claim| claim.id.starts_with("networks:bonded/")),
        "a socket is no bond"
    );
}

#[test]
fn a_socket_named_in_the_configuration_is_claimed_as_the_network_s_device() {
    // Untagged, the device of the network's name is the socket -- by its
    // address or by the slot, as udev names it -- or, where the socket
    // carries a tagged network as well, the network is a link above it and
    // the socket is its port, `<network>_port` (measurement 0487); tagged,
    // the kernel has a VLAN device of that name with that id (Q-119).
    let blocks = "networks:\n  - name: lan\n    internet: none\n  - name: guests\n    vlan: 20\n    \
                  internet: none\n  - name: wan\n    internet: exposed\n";
    let source = "networks:\n  - network: lan\n    socket: pci-0000:03:00.0\n    tagged: false\n  \
                  - network: guests\n    socket: pci-0000:03:00.0\n    tagged: true\n  - network: \
                  wan\n    socket: a4:bb:6d:00:1f:01\n    tagged: false\n";
    let config = wired_on(blocks, source);
    let claims = atomos_config::expectations::derive(&config);
    let claim = |id: &str| {
        claims
            .iter()
            .find(|claim| claim.id == id)
            .unwrap_or_else(|| panic!("no {id}"))
    };
    assert_eq!(
        claim("networks:on_port/lan").check,
        atomos_test_world::claim::Check::CommandOutputContains {
            argv: Argv::new(
                "udevadm".to_owned(),
                vec![
                    "info".to_owned(),
                    "--query=property".to_owned(),
                    "--property=ID_PATH".to_owned(),
                    "/sys/class/net/lan_port".to_owned()
                ]
            ),
            needle: "ID_PATH=pci-0000:03:00.0\n".to_owned(),
        }
    );
    assert_eq!(
        claim("networks:on_port/lan").origin.field(),
        "networks.socket"
    );
    assert_eq!(
        claim("networks:on_port/wan").check,
        atomos_test_world::claim::Check::FileContains {
            path: "/sys/class/net/wan/address".to_owned(),
            needle: "a4:bb:6d:00:1f:01\n".to_owned(),
        }
    );
    assert_eq!(
        claim("networks:tagged/guests").check,
        atomos_test_world::claim::Check::FileContains {
            path: "/proc/net/vlan/config".to_owned(),
            needle: "guests         | 20  | ".to_owned(),
        }
    );
    assert_eq!(claim("networks:tagged/guests").origin.line(), Some(7));
    assert!(
        !claims
            .iter()
            .any(|claim| claim.id == "networks:on_port/guests"),
        "a tagged network is no socket"
    );
}

#[test]
fn a_wlan_on_a_radio_it_names_is_claimed_on_that_radio_without_a_tag() {
    // A radio carries its one network untagged and says nothing of tags,
    // which leaves the claim that the device of the network's name is the
    // radio the file names.
    let blocks = "networks:\n  - name: shop\n    internet: none\n    wifi:\n      ssid: Shop \
                  Floor\n      passphrase: vault:shop-wifi\nsites:\n  - name: shop\n    \
                  timezone: Europe/Vienna\n";
    let source = "networks:\n  - network: shop\n    socket: 3c:22:fb:5a:10:01\nhardware: \
                  [wifi]\nvault:\n  unlock: passphrase\n";
    let config = wired_on(blocks, source);
    let claims = atomos_config::expectations::derive(&config);
    let on_port = claims
        .iter()
        .find(|claim| claim.id == "networks:on_port/shop")
        .expect("the radio claimed");
    assert_eq!(
        on_port.check,
        atomos_test_world::claim::Check::FileContains {
            path: "/sys/class/net/shop/address".to_owned(),
            needle: "3c:22:fb:5a:10:01\n".to_owned(),
        }
    );
    assert!(
        !claims
            .iter()
            .any(|claim| claim.id.starts_with("networks:tagged/")),
        "no tag"
    );
}

#[test]
fn a_session_s_claims_are_about_what_it_runs_over_and_the_session_itself() {
    // Q-112, Q-121: the device of the network's name is the session's; the
    // socket and the VLAN device under it have names of their own, are up,
    // and carry no address.
    use atomos_test_world::claim::{Addressed, Check, LinkLayer};
    let blocks = "networks:\n  - name: external\n    internet: exposed\n    vlan: 7\n";
    let source = "networks:\n  - network: external\n    pppoe:\n      username: isp\n      \
                  password: vault:isp\n    socket: a4:bb:6d:00:1f:09\n    tagged: true\nvault:\n  \
                  unlock: passphrase\n";
    let config = wired_on(blocks, source);
    let claims = atomos_config::expectations::derive(&config);
    let claim = |id: &str| {
        claims
            .iter()
            .find(|claim| claim.id == id)
            .unwrap_or_else(|| panic!("no {id}"))
    };
    assert_eq!(
        claim("networks:tagged/external").check,
        Check::FileContains {
            path: "/proc/net/vlan/config".to_owned(),
            needle: "external_vlan  | 7  | ".to_owned(),
        }
    );
    assert!(matches!(
        &claim("networks:vlan/external").check,
        Check::CommandOutputContains { argv, .. } if argv.ends_with(&["external_vlan".to_owned()])
    ));
    // The line carries the session and nothing anybody could speak to: its
    // carrier up and no address; the session's own link a PPP one, with a
    // public address (Q-112, Q-121).
    assert_eq!(
        claim("networks:pppoe_runs_over/external").check,
        Check::LinkHeld {
            interface: "external_vlan".to_owned(),
            layer: LinkLayer::Carrier,
            address: Addressed::Nothing,
        }
    );
    assert_eq!(
        claim("networks:pppoe_session/external").check,
        Check::LinkHeld {
            interface: "external".to_owned(),
            layer: LinkLayer::Session,
            address: Addressed::Global,
        }
    );

    // Untagged, it runs over the socket, which is claimed by its address.
    let untagged = source.replace("tagged: true", "tagged: false");
    let config = wired_on(blocks, &untagged);
    let claims = atomos_config::expectations::derive(&config);
    let on_port = claims
        .iter()
        .find(|claim| claim.id == "networks:on_port/external")
        .expect("the socket");
    assert_eq!(
        on_port.check,
        Check::FileContains {
            path: "/sys/class/net/external_port/address".to_owned(),
            needle: "a4:bb:6d:00:1f:09\n".to_owned(),
        }
    );
}

#[test]
fn a_session_bound_by_its_settings_is_claimed_over_what_they_bound_it_to() {
    // The same claim where the settings file says the socket, rather than the
    // configuration: tagged there, the session runs over its VLAN device; not
    // bound at all, nothing says what it runs over yet.
    use atomos_test_world::claim::Check;
    let blocks = "networks:\n  - name: external\n    internet: exposed\n    vlan: 7\n";
    let source = "networks:\n  - network: external\n    pppoe:\n      username: isp\n      \
                  password: vault:isp\nvault:\n  unlock: passphrase\n";
    let mut config = wired_on(blocks, source);
    let over = |config: &Config| {
        atomos_config::expectations::derive(config)
            .into_iter()
            .find(|claim| claim.id == "networks:pppoe_runs_over/external")
            .map(|claim| match claim.check {
                Check::LinkHeld { interface, .. } => interface,
                other => panic!("{other:?}"),
            })
    };
    assert_eq!(over(&config), None, "unbound, nothing runs the session");
    config
        .bind(Machine {
            hostname: "gw01".to_owned(),
            profiles: Vec::new(),
            bound: vec!["external".to_owned()],
            tagged: vec!["external".to_owned()],
            bonds: Vec::new(),
            sockets: Vec::new(),
        })
        .expect("bound");
    assert_eq!(
        over(&config).as_deref(),
        Some("external_vlan"),
        "bound tagged"
    );
}

#[test]
fn a_bond_in_the_configuration_points_its_claims_at_its_own_lines() {
    let blocks = "networks:\n  - name: uplink\n    internet: exposed\n";
    let source = "networks:\n  - network: uplink\n    socket: trunk\n    tagged: false\nbonds:\n  \
                  - name: trunk\n    mode: lacp\n    sockets: [pci-0000:03:00.0, pci-0000:03:00.1]\n";
    let mut config = wired_on(blocks, source);
    let mut bound = wiring("gw");
    bound.bonds = vec![atomos_config::machine::Bonded {
        network: "uplink".to_owned(),
        mode: "802.3ad".to_owned(),
        sockets: vec![
            "52:54:00:00:00:01".to_owned(),
            "52:54:00:00:00:02".to_owned(),
        ],
    }];
    config.bind(bound).expect("bound");
    let claims = atomos_config::expectations::derive(&config);
    let origin = |id: &str| {
        let claim = claims
            .iter()
            .find(|claim| claim.id == id)
            .unwrap_or_else(|| panic!("no {id}"));
        (claim.origin.field().to_owned(), claim.origin.line())
    };
    assert_eq!(
        origin("networks:bonded/uplink"),
        ("bonds.mode".to_owned(), Some(7))
    );
    assert_eq!(
        origin("networks:aggregated/uplink"),
        ("bonds.sockets".to_owned(), Some(8))
    );
}

/// Verifies: REQ-UPDATE-247. Technique: decision-table. Oracle: specification.
#[test]
fn the_networks_checked_at_boot_are_those_updated_on_that_the_machine_binds_to_a_card() {
    // `lan` and `dmz` bound to their cards, `external` a PPPoE session on
    // its own, `guests` bound to nothing; versions pushed from all but
    // `dmz`: `lan` alone is checked -- a session no card carries under its
    // name, a network bound to no card, one no administrator reaches the
    // machine on, each left out.
    let blocks = "networks:\n  - name: external\n    internet: exposed\n  - name: lan\n    \
                  internet: none\n  - name: dmz\n    internet: none\n  - name: guests\n    \
                  internet: none\n";
    let source = "networks:\n  - network: external\n    pppoe:\n      username: isp\n      \
                  password: vault:isp\n    socket: a4:bb:6d:00:1f:09\n    tagged: false\n  - \
                  network: lan\n    socket: pci-0000:00:11.0\n    tagged: false\n  - network: \
                  dmz\n    socket: pci-0000:00:12.0\n    tagged: false\n  - network: guests\n\
                  vault:\n  unlock: passphrase\n";
    let mut config = wired_on(blocks, source);
    let hostname = config.host_name().to_owned();
    let card = |network: &str, socket: &str| (network.to_owned(), socket.to_owned());
    config
        .bind(Machine {
            hostname,
            profiles: Vec::new(),
            bound: vec!["external".to_owned(), "lan".to_owned(), "dmz".to_owned()],
            tagged: Vec::new(),
            bonds: Vec::new(),
            sockets: vec![
                card("external", "a4:bb:6d:00:1f:09"),
                card("lan", "pci-0000:00:11.0"),
                card("dmz", "pci-0000:00:12.0"),
            ],
        })
        .expect("bound");
    assert_eq!(
        config.checked_at_boot(),
        Vec::<&str>::new(),
        "none updated on"
    );
    config.updates = atomos_config::project::image(
        "gw.atomos.yaml",
        "updates: { reachable_from: [external, lan, guests] }\n",
    )
    .expect("it reads")
    .updates;
    assert_eq!(config.checked_at_boot(), ["lan"]);
    // And `dmz`, which an administrator reaches the machine on, though no
    // version is pushed over it.
    config.ssh = atomos_config::project::image(
        "gw.atomos.yaml",
        "ssh:\n  reachable_from: [dmz]\n  users:\n    - user: root\n      keys: [generate]\n",
    )
    .expect("it reads")
    .ssh;
    assert_eq!(config.checked_at_boot(), ["lan", "dmz"]);
    // Unbound, nothing: an image an installer binds.
    config.machine = None;
    assert_eq!(config.checked_at_boot(), Vec::<&str>::new());
}

#[test]
fn the_cards_a_machine_s_settings_bond_are_counted_where_the_ingress_program_judges() {
    // Requirement: a bond the settings file declares, which validating the
    // configuration alone cannot see, is counted card by card once the
    // machine is bound, and the build refused where the program's table of
    // interfaces has no room (decision 0086; archreview-r39 R39-10).
    // Technique: boundary (128 and 129 networks tagged on a bond of two
    // cards: 256 and 258 places); oracle: specification -- the table's 256
    // entries.
    let bound_on_a_bond = |count: u16| {
        let blocks = (1..=count).fold(String::new(), |mut text, number| {
            write!(
                text,
                "  - name: n{number}\n    vlan: {number}\n    internet: none\n"
            )
            .expect("a string takes what is written");
            text
        });
        let source = (1..=count).fold(String::new(), |mut text, number| {
            writeln!(text, "  - network: n{number}").expect("a string takes what is written");
            text
        });
        let mut config = wired_on(
            &format!("networks:\n{blocks}"),
            &format!("networks:\n{source}"),
        );
        let names: Vec<String> = (1..=count).map(|number| format!("n{number}")).collect();
        config
            .bind(Machine {
                bound: names.clone(),
                tagged: names[1..].to_vec(),
                bonds: vec![atomos_config::machine::Bonded {
                    network: "n1".to_owned(),
                    mode: "802.3ad".to_owned(),
                    sockets: vec![
                        "52:54:00:00:00:01".to_owned(),
                        "52:54:00:00:00:02".to_owned(),
                    ],
                }],
                sockets: names
                    .iter()
                    .map(|name| (name.clone(), "trunk".to_owned()))
                    .collect(),
                ..wiring("gw")
            })
            .expect("bound");
        config
    };
    let fitting = bound_on_a_bond(128);
    assert!(
        atomos_config::ingress::attachments(&fitting)
            .iter()
            .all(|attachment| attachment.sockets.len() == 2)
    );
    if let Err(error) = atomos_config::ingress::room("gw.atomos.yaml", &fitting) {
        panic!("256 places fit:\n{}", atomos_error::said(&error));
    }
    let Err(atomos_config::error::Error::Contradiction(refused)) =
        atomos_config::ingress::room("gw.atomos.yaml", &bound_on_a_bond(129))
    else {
        panic!("129 networks on two cards are refused");
    };
    assert!(
        refused.problem.contains(" at 258 places "),
        "{}",
        refused.problem
    );
    assert_eq!(
        refused.primary.note,
        "\"n129\": its places run past the 256 the table holds"
    );
}
