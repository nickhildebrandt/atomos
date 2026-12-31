// SPDX-License-Identifier: Apache-2.0

//! What a machine is told of the project's others: the clock it asks,
//! the machines on the networks it runs, and the root it trusts.

use super::{DESK, KIOSK, OFFICE, ROUTER, SERVER, office, office_of};

#[test]
fn a_machine_asks_the_clock_of_the_machine_that_runs_its_network_first() {
    // Q-243, Q-263: the router serves NTS on lan, under its name there, and
    // every other machine on lan asks it first -- by that name, which the
    // certificate is for.
    let machines = office(&[
        ("gw", ROUTER),
        ("files", SERVER),
        ("desk", DESK),
        ("kiosk", KIOSK),
    ])
    .expect("the office assembles");
    for machine in &machines[1..] {
        assert_eq!(
            atomos_config::schema::time::routers(machine),
            ["gw.lan.office.example.com"],
            "{}",
            machine.name.value
        );
        let claims = atomos_config::expectations::derive(machine);
        let asked = claims
            .iter()
            .find(|claim| claim.id == "time:router/lan")
            .expect("claimed");
        assert!(asked.origin.in_project(), "{asked:?}");
        // In the time service's file, as none of them serves time
        // (decision 0207).
        assert!(
            matches!(&asked.check, atomos_config::expectations::Check::FileContains { path, needle }
                if path == "/etc/atomos/time.yaml"
                    && needle == "\n  - name: gw.lan.office.example.com\n    nearby: true\n"),
            "{asked:?}"
        );
        // And the clock is followed through it, on a network it is on.
        assert!(
            claims.iter().any(|claim| claim.id == "time:synchronised"),
            "{}",
            machine.name.value
        );
    }
    // The router itself asks nobody of its own.
    assert_eq!(
        atomos_config::schema::time::routers(&machines[0]),
        Vec::<&str>::new()
    );
    // And a router with no way out keeps no clock to serve: one that
    // follows nothing is one no client selects.
    // (and, with no way out, asks no resolver either: Q-268).
    let inward = ROUTER
        .replace("  - network: uplink\n    role: consumer\n", "")
        .replace("dns:\n  upstream: [9.9.9.9, 149.112.112.112]\n", "");
    let inward = office(&[
        ("gw", &inward),
        ("files", SERVER),
        ("desk", DESK),
        ("kiosk", KIOSK),
    ])
    .expect("the office assembles");
    assert_eq!(
        atomos_config::schema::time::routers(&inward[2]),
        Vec::<&str>::new()
    );
}

#[test]
fn the_machine_that_runs_a_network_is_told_of_the_others_on_it() {
    let machines = office(&[
        ("gw", ROUTER),
        ("files", SERVER),
        ("desk", DESK),
        ("kiosk", KIOSK),
    ])
    .expect("the office assembles");
    let lan = &machines[0].networks[0];
    let told: Vec<(&str, Option<&str>)> = lan
        .neighbours
        .iter()
        .map(|neighbour| (neighbour.name.as_str(), neighbour.address()))
        .collect();
    // The class is not among them: any number of machines is no name.
    assert_eq!(told, [("files", Some("192.168.10.5")), ("desk", None)]);
    // Derived from where each is entered in the project file.
    assert_eq!(lan.neighbours[0].entered.line, 17);
    // Only the provider is told; nobody else runs a resolver to answer.
    assert!(machines[1..].iter().all(|machine| {
        machine
            .networks
            .iter()
            .all(|network| network.neighbours.is_empty())
    }));

    // Each name of a machine with an address of its own is asked from the
    // network, and the decision says what was derived.
    let claims = atomos_config::expectations::derive(&machines[0]);
    let asked: Vec<&str> = claims
        .iter()
        .filter(|claim| claim.id.starts_with("networks:answers/"))
        .map(|claim| claim.id.as_str())
        .collect();
    assert_eq!(
        asked,
        [
            "networks:answers/lan/files",
            "networks:answers/lan/files.office.example.com",
        ]
    );
    let files = claims
        .iter()
        .find(|claim| claim.id == "networks:answers/lan/files")
        .expect("the server's name");
    assert_eq!(
        (
            files.origin.file(),
            files.origin.field(),
            files.origin.line()
        ),
        (
            "atomos.project.yaml: ".to_owned(),
            "machines.name",
            Some(17)
        )
    );
    let decided = atomos_config::decisions::derive(&machines[0]);
    let names = decided
        .iter()
        .find(|decision| decision.about == "names")
        .expect("the names decided");
    assert_eq!(
        names.decided,
        "on lan: files as 192.168.10.5; desk as its lease"
    );
    assert!(!names.because.contains("  "), "{}", names.because);
}

#[test]
fn every_machine_of_a_project_trusts_its_root_where_a_clock_is_of_the_internal_ca() {
    let mut machines = office(&[
        ("gw", ROUTER),
        ("files", SERVER),
        ("desk", DESK),
        ("kiosk", KIOSK),
    ])
    .expect("the office assembles");
    // Every one, the class among them, and the router itself -- for the
    // router's clock, served over NTS from the CA (Q-263).
    for machine in &machines {
        let trust = machine.trust.as_ref().expect("trusted");
        assert_eq!(trust.for_servers, ["gw"], "{}", machine.name.value);
        assert_eq!(trust.entered.line, 15);
    }

    // No root made: said, and nothing claimed of it.
    let desk = &mut machines[2];
    let warned: Vec<String> = atomos_config::caveats::derive(desk)
        .iter()
        .filter(|warning| warning.id() == "instance-root-not-made")
        .map(|warning| warning.text.clone())
        .collect();
    assert_eq!(warned.len(), 1);
    assert!(
        warned[0].contains("the clock and the resolver of gw are served")
            && !warned[0].contains("  "),
        "{}",
        warned[0]
    );
    let claimed = |config: &atomos_config::schema::Config| -> Vec<String> {
        atomos_config::expectations::derive(config)
            .into_iter()
            .filter(|claim| claim.id.starts_with("trust:"))
            .map(|claim| String::from(claim.id))
            .collect()
    };
    assert_eq!(claimed(desk), Vec::<String>::new());
    let decided = |config: &atomos_config::schema::Config| {
        atomos_config::decisions::derive(config)
            .into_iter()
            .find(|decision| decision.about == "trust")
            .expect("the trust decided")
    };
    assert!(decided(desk).decided.contains("not made"));

    // Made: put in, and asked.
    let root = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";
    desk.trust.as_mut().expect("trusted").root = Some(root.to_owned());
    assert_eq!(
        claimed(desk),
        [
            "trust:root_installed",
            "trust:root_trusted",
            "trust:root_lasts"
        ]
    );
    assert!(
        atomos_config::caveats::derive(desk)
            .iter()
            .all(|warning| warning.id() != "instance-root-not-made")
    );
    let trusted = decided(desk);
    assert!(
        trusted.decided.contains("the instance's root") && !trusted.because.contains("  "),
        "{trusted:?}"
    );

    // No machine that serves a network -- which, with a domain, serves it
    // NTS from the CA (Q-263): nothing to trust.
    // `lan` is then somebody else's, which the project says the internet
    // is not on; its names and its addresses are that provider's, not the
    // project's to write.
    let none = office_of(
        &OFFICE.replace(
            "    subdomain: lan\n    dhcp: 192.168.10.100-192.168.10.200\n",
            "    internet: none\n",
        ),
        &[
            (
                "gw",
                "networks:\n  - network: lan\n    role: consumer\n  - network: uplink\n    \
                 role: consumer\n",
            ),
            ("files", SERVER),
            ("desk", DESK),
            ("kiosk", KIOSK),
        ],
    );
    assert!(
        none.expect("assembles")
            .iter()
            .all(|machine| machine.trust.is_none())
    );
}
