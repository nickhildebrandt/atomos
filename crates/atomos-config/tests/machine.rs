// SPDX-License-Identifier: Apache-2.0

//! A configuration built for one machine whose wiring is known (Q-034,
//! Q-052): what it carries once bound, and the one thing that refuses it.

use atomos_config::machine::{Machine, Profile};

const KIOSK: &str = "schema: 2\nname: lobby\nsystem:\n  hostname: kiosk01\nnetworks:\n  - name: \
                     office\n    role: consumer\n    address: dhcp\n    public: true\n";

fn machine(hostname: &str) -> Machine {
    Machine {
        hostname: hostname.to_owned(),
        profiles: vec![Profile {
            path: "etc/NetworkManager/system-connections/office.nmconnection".to_owned(),
            mode: 0o600,
            contents: "[connection]\nid=office\n".to_owned(),
        }],
        tagged: Vec::new(),
        bonds: Vec::new(),
    }
}

#[test]
fn a_configuration_bound_to_its_machine_carries_its_profiles_and_its_name() {
    let mut config = atomos_config::parse("kiosk.yaml", KIOSK).expect("parses");
    assert!(
        atomos_config::unbuilt::derive(&config)
            .iter()
            .any(|unbuilt| unbuilt.about == "networks"),
        "unbound, no network comes up, and that is said"
    );
    config.bind(machine("kiosk01")).expect("bound");
    assert_eq!(config.machine, Some(machine("kiosk01")));
    assert_eq!(config.hostname_or_default(), "kiosk01");
    assert!(
        atomos_config::unbuilt::derive(&config)
            .iter()
            .all(|unbuilt| unbuilt.about != "networks"),
        "bound, it is built"
    );
}

#[test]
fn the_settings_name_the_machine_when_the_configuration_does_not() {
    let mut config = atomos_config::parse(
        "kiosk.yaml",
        &KIOSK.replace("system:\n  hostname: kiosk01\n", ""),
    )
    .expect("parses");
    config.bind(machine("hall2")).expect("bound");
    assert_eq!(config.hostname_or_default(), "hall2");
}

#[test]
fn a_machine_with_two_names_is_refused() {
    let mut config = atomos_config::parse("kiosk.yaml", KIOSK).expect("parses");
    let two = config.bind(machine("kiosk02")).expect_err("two names");
    assert!(two.to_string().contains("kiosk02") && two.to_string().contains("kiosk01"));
    assert!(config.machine.is_none(), "nothing half bound");
}

#[test]
fn a_network_bound_untagged_claims_no_tag_and_one_bound_tagged_its_own() {
    let source = "schema: 2\nname: gw\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\nnetworks:\n  \
                  - name: private\n    role: provider\n    vlan: 10\n    address: \
                  192.168.10.1/24\n";
    let claimed = |tagged: Option<Vec<String>>| {
        let mut config = atomos_config::parse("gw.yaml", source).expect("parses");
        if let Some(tagged) = tagged {
            let mut bound = machine("gw");
            bound.tagged = tagged;
            config.bind(bound).expect("bound");
        }
        atomos_config::expectations::derive(&config)
            .iter()
            .any(|claim| claim.id == "networks:vlan/private")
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
    let source = "schema: 2\nname: gw\nnetworks:\n  - name: uplink\n    role: consumer\n    \
                  address: dhcp\n    public: true\n";
    let claims = |mode: &str| {
        let mut config = atomos_config::parse("gw.yaml", source).expect("parses");
        let mut bound = machine("gw");
        bound.bonds = vec![atomos_config::machine::Bonded {
            network: "uplink".to_owned(),
            mode: mode.to_owned(),
            ports: 2,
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
    let mut unbonded = atomos_config::parse("gw.yaml", source).expect("parses");
    unbonded.bind(machine("gw")).expect("bound");
    assert!(
        !atomos_config::expectations::derive(&unbonded)
            .iter()
            .any(|claim| claim.id.starts_with("networks:bonded/")),
        "a socket is no bond"
    );
}
