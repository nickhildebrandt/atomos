// SPDX-License-Identifier: Apache-2.0

//! A configuration built for one machine whose wiring is known (Q-034,
//! Q-052): what it carries once bound, and the one thing that refuses it.

mod common;

use std::fmt::Write as _;

use atomos_config::machine::{Machine, Profile};
use atomos_config::schema::Config;

use common::projects::{machine, named, on};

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
        atomos_config::expectations::Check::FileEquals {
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
        atomos_config::expectations::Check::CommandOutputContains {
            argv: vec![
                "udevadm".to_owned(),
                "info".to_owned(),
                "--query=property".to_owned(),
                "--property=ID_PATH".to_owned(),
                "/sys/class/net/lan_port".to_owned()
            ],
            needle: "ID_PATH=pci-0000:03:00.0\n".to_owned(),
        }
    );
    assert_eq!(
        claim("networks:on_port/lan").origin.field(),
        "networks.socket"
    );
    assert_eq!(
        claim("networks:on_port/wan").check,
        atomos_config::expectations::Check::FileContains {
            path: "/sys/class/net/wan/address".to_owned(),
            needle: "a4:bb:6d:00:1f:01\n".to_owned(),
        }
    );
    assert_eq!(
        claim("networks:tagged/guests").check,
        atomos_config::expectations::Check::FileContains {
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
        atomos_config::expectations::Check::FileContains {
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
    use atomos_config::expectations::Check;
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
    let shell = |id: &str| match &claim(id).check {
        Check::CommandSucceeds { argv } => argv[2].clone(),
        other => panic!("{id}: {other:?}"),
    };
    let over = shell("networks:pppoe_runs_over/external");
    assert!(
        over.contains("dev 'external_vlan' | grep -q LOWER_UP"),
        "{over}"
    );
    assert!(
        over.contains("! ip -o address show dev 'external_vlan'"),
        "{over}"
    );
    let session = shell("networks:pppoe_session/external");
    assert!(
        session.contains("dev 'external' | grep -q 'link/ppp'"),
        "{session}"
    );
    assert!(
        session.contains("scope global | grep -q ' inet '"),
        "{session}"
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
    use atomos_config::expectations::Check;
    let blocks = "networks:\n  - name: external\n    internet: exposed\n    vlan: 7\n";
    let source = "networks:\n  - network: external\n    pppoe:\n      username: isp\n      \
                  password: vault:isp\nvault:\n  unlock: passphrase\n";
    let mut config = wired_on(blocks, source);
    let over = |config: &Config| {
        atomos_config::expectations::derive(config)
            .into_iter()
            .find(|claim| claim.id == "networks:pppoe_runs_over/external")
            .map(|claim| match claim.check {
                Check::CommandSucceeds { argv } => argv[2].clone(),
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
    let over = over(&config).expect("bound tagged");
    assert!(over.contains("dev 'external_vlan'"), "{over}");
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

/// Verifies: REQ-OBSERVE-394. Technique: partition. Oracle:
/// specification -- the one list of network programs names each unit once,
/// the unit of every subsystem that owns a machine's links among them, each
/// with who writes its lines.
#[test]
fn every_subsystem_s_program_is_in_the_one_list_of_network_programs() {
    use atomos_config::machine::Subsystem;
    use atomos_config::withheld::{Author, NETWORK_PROGRAMS};

    let units: std::collections::BTreeSet<&str> = NETWORK_PROGRAMS
        .iter()
        .map(|program| program.unit)
        .collect();
    assert_eq!(units.len(), NETWORK_PROGRAMS.len(), "{NETWORK_PROGRAMS:?}");
    let identifiers: std::collections::BTreeSet<&str> = NETWORK_PROGRAMS
        .iter()
        .map(|program| program.identifier)
        .collect();
    assert_eq!(
        identifiers.len(),
        NETWORK_PROGRAMS.len(),
        "{NETWORK_PROGRAMS:?}"
    );
    for subsystem in [Subsystem::NetworkManager, Subsystem::AtomosNetworkManager] {
        assert!(units.contains(subsystem.unit()), "{subsystem:?}");
    }
    let author = |unit: &str| {
        NETWORK_PROGRAMS
            .iter()
            .find(|program| program.unit == unit)
            .map(|program| program.author)
    };
    assert_eq!(author("NetworkManager.service"), Some(Author::Another));
    assert_eq!(author("wpa_supplicant.service"), Some(Author::Another));
    assert_eq!(
        author("atomos-network-manager.service"),
        Some(Author::Atomos)
    );
}

/// What a machine that learns networks withholds of the programs that
/// manage them in another's words: each one's unit and the name it says
/// its lines as.
const LEARNT: [(&str, &str); 2] = [
    ("NetworkManager.service", "NetworkManager"),
    ("wpa_supplicant.service", "wpa_supplicant"),
];

/// A club's project: its own network `lan`, which `gw` provides, and the
/// provider's network `wan`, which no machine of the project runs.
const CLUB: &str = "name: club\ndomain: home.arpa\nsites:\n  - name: club\n    timezone: \
                    Europe/Vienna\nnetworks:\n  - name: lan\n    range: 192.168.1.0/24\n    \
                    vlan: 10\n  - name: wan\n    internet: exposed\nmachines:\n  - name: gw\n    \
                    instances: one\n  - name: desk\n    instances: one\n  - name: roam\n    \
                    instances: one\n";

/// The club's router: `lan` provided, its way out handed it on `wan`.
const GW: &str = "networks:\n  - network: lan\n    role: provider\n  - network: wan\n    role: \
                  consumer\n    address: dhcp\nvault:\n  unlock: passphrase\ndns:\n  upstream: \
                  [9.9.9.9, 149.112.112.112]\n";

/// The club's desk, handed its address by the club's router.
const DESK: &str = "networks:\n  - network: lan\n    role: consumer\n";

/// The club's roaming machine, handed its address on the provider's network.
const ROAM: &str = "networks:\n  - network: wan\n    role: consumer\n    address: dhcp\n";

/// What `config` withholds of the programs that manage networks, as
/// [`LEARNT`] says them -- and, asserted, the kernel's lines below a
/// warning and the firewall's lines withheld on exactly the machines that
/// learn networks.
fn withheld(config: &Config) -> Vec<(&'static str, &'static str)> {
    assert_eq!(
        atomos_config::withheld::kernel(config),
        config.learns_networks()
    );
    assert_eq!(
        atomos_config::withheld::firewall(config),
        if config.learns_networks() {
            ["atomos-forged", "atomos-blocked", "atomos-in-the-clear"].as_slice()
        } else {
            [].as_slice()
        }
    );
    atomos_config::withheld::of(config)
        .into_iter()
        .map(|program| (program.unit, program.identifier))
        .collect()
}

/// Verifies: REQ-OBSERVE-394. Technique: partition. Oracle: specification
/// -- a network a machine provides that is a `WireGuard` tunnel alone makes
/// it no router, which would learn nothing by its way out on a wire: the
/// club's roaming machine as the hub of the access `vpn`, handed its way
/// out on the provider's network, learns there as it does without one, and
/// withholds what a learning machine does (leasequiet's interdiff review 2,
/// finding 1). Its pair is the club's router, which provides a network on a
/// wire and learns nothing: a row of the test below,
/// `a_machine_that_learns_networks_withholds_its_network_programs_in_another_s_words`.
#[test]
fn the_hub_of_a_wireguard_tunnel_alone_learns_where_it_is_handed_its_way_out() {
    // The access's one peer, its key written: the device's own file, so no
    // address need say where the hub is reached; the hub's own key is the
    // vault's, and it answers names on `vpn`, as the router does on `lan`.
    let vpn = common::wireguard::VPN.replacen(
        "key: generate",
        "key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
        1,
    );
    assert_ne!(vpn, common::wireguard::VPN);
    let tunnelled = CLUB.replacen("machines:\n", &format!("{vpn}machines:\n"), 1);
    let hub = format!(
        "{ROAM}  - network: vpn\n    role: provider\nvault:\n  unlock: passphrase\ndns:\n  \
         upstream: [9.9.9.9, 149.112.112.112]\n"
    );
    let every = atomos_config::recommended::every(&tunnelled, &[GW, DESK, &hub])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let hub = named(&every, "roam");
    let vpn = hub
        .networks
        .iter()
        .find(|network| network.name.value == "vpn")
        .expect("the hub is on vpn");
    assert!(hub.is_tunnel(vpn) && hub.provides_a_network());
    assert!(!hub.provided_in_the_project("wan"));
    assert_eq!(
        hub.learnt_network()
            .map(|network| network.name.value.as_str()),
        Some("wan")
    );
    assert!(hub.learns_networks());
    assert_eq!(withheld(hub), LEARNT);
}

/// Verifies: REQ-OBSERVE-394. Technique: partition, decision-table.
/// Oracle: specification -- a machine learns networks where an address is
/// handed to it, by a network's DHCP or a provider's session, on a network
/// no machine of the project runs, or where a person joins networks from a
/// desktop session; there the programs that manage them in another's words
/// are withheld, and nowhere else -- never on a router, a machine that
/// provides a network other than a `WireGuard` tunnel alone, by a way out on
/// a wire, which keeps what the project configured (the coordinator's
/// ruling of 2027-01-01 on leasequiet's review, decision 2 (b)), though by
/// a WLAN it joins it learns (ruling 2, 17:56). The decision's four
/// conditions -- a desktop session, an address not written, a network the
/// project runs, a network the machine provides -- each with its pair of
/// rows that differ in it alone and in the outcome: the desktop by the
/// fixed machine with and without one; the address by the kiosk and the
/// fixed machine, neither on a network the project runs; the network the
/// project runs by the desk and the roaming machine, both handed their
/// address; the network it provides by the router and the roaming machine,
/// both handed their address on the provider's network; and the air a
/// router's way out comes by, by the router and the travel router, whose
/// way out is a WLAN it joins (the coordinator's ruling 2 of 2027-01-01,
/// 17:56).
#[test]
fn a_machine_that_learns_networks_withholds_its_network_programs_in_another_s_words() {
    let learnt = LEARNT;
    // Handed by the office's DHCP, which no machine of the project runs, as
    // a kiosk's address is.
    let kiosk = kiosk_of("kiosk01", "one");
    assert!(kiosk.learns_networks());
    assert_eq!(withheld(&kiosk), learnt);
    // Every address written: nothing learnt, nothing withheld.
    let project = "networks:\n  - name: lab\n    internet: none\n    range: 10.1.0.0/24\n";
    let fixed = "networks:\n  - network: lab\n    address: 10.1.0.5\n";
    let written = wired_on(project, fixed);
    assert!(!written.learns_networks());
    assert_eq!(withheld(&written), []);
    // The same machine with a desktop session: a person joins networks
    // nobody named.
    let desktop = wired_on(
        project,
        &format!(
            "{fixed}users:\n  - name: ada\n    service: false\n    shell: /bin/bash\ndesktop:\n  \
             users: [ada]\n"
        ),
    );
    assert!(desktop.has_a_desktop() && desktop.learns_networks());
    assert_eq!(withheld(&desktop), learnt);
    // A desk handed its address by the project's own router learns
    // nothing; a machine handed its address on the provider's network,
    // which no machine of the project runs, does; the router, handed its
    // way out there too, does not: it provides the project's network.
    let (club, gw, desk, roam) = (CLUB, GW, DESK, ROAM);
    let every = atomos_config::recommended::every(club, &[gw, desk, roam])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let (router, served, roaming) = (
        named(&every, "gw"),
        named(&every, "desk"),
        named(&every, "roam"),
    );
    assert!(served.provided_in_the_project("lan") && !served.learns_networks());
    assert_eq!(withheld(served), []);
    assert!(!roaming.provided_in_the_project("wan") && roaming.learns_networks());
    assert_eq!(withheld(roaming), learnt);
    assert!(router.provides_a_network() && !router.provided_in_the_project("wan"));
    assert!(router.learnt_network().is_none() && !router.learns_networks());
    assert_eq!(withheld(router), []);
    // The same router, its way out a WLAN it joins, a travel router's: it
    // learns where it is carried.
    let aired = club.replace(
        "    internet: exposed\n",
        "    internet: exposed\n    wifi:\n      ssid: Harbour Cafe\n      passphrase: \
         vault:harbour\n",
    );
    // Every machine that joins the WLAN says it has a wireless card, and
    // the roaming one how the vault its passphrase is kept in opens.
    let aerial = |machine: &str| format!("hardware: [wifi]\n{machine}");
    let travelling = atomos_config::recommended::every(
        &aired,
        &[
            &aerial(gw),
            desk,
            &aerial(&format!("{roam}vault:\n  unlock: passphrase\n")),
        ],
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let travel = named(&travelling, "gw");
    assert!(travel.provides_a_network() && !travel.provided_in_the_project("wan"));
    assert_eq!(
        travel
            .learnt_network()
            .map(|network| network.name.value.as_str()),
        Some("wan")
    );
    assert!(travel.learns_networks());
    assert_eq!(withheld(travel), learnt);
}
