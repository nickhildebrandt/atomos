// SPDX-License-Identifier: Apache-2.0

//! The name a machine asks of the network another machine runs.

use super::{DESK, KIOSK, ROUTER, SERVER, office, routed};

#[test]
fn a_machine_on_two_of_a_router_s_networks_asks_its_name_of_it_once() {
    // dnsmasq gives a name to one lease, the last asked for: the desk's name
    // is answered with its address on whichever of the two that is.
    let machines = routed(
        "networks:\n  - network: lan\n    role: consumer\n    address: dhcp\n    way_out: true\n  \
         - network: guests\n    role: consumer\n    address: dhcp\n",
    )
    .expect("assembles");
    let named: Vec<(String, String)> = atomos_config::expectations::derive(&machines[1])
        .into_iter()
        .filter(|claim| claim.id.starts_with("networks:named/"))
        .map(|claim| {
            let atomos_config::expectations::Check::CommandSucceeds { argv } = claim.check else {
                panic!("a command: {:?}", claim.check);
            };
            (claim.id, argv.last().cloned().unwrap_or_default())
        })
        .collect();
    assert_eq!(named.len(), 1, "{named:?}");
    assert_eq!(named[0].0, "networks:named/lan");
    assert!(
        named[0].1.contains("echo 'nameserver 192.168.10.1' > ")
            && named[0].1.contains("for d in 'lan' 'guests';"),
        "{named:?}"
    );
}

#[test]
fn a_machine_asks_its_own_name_of_the_network_another_runs() {
    let machines = office(&[
        ("gw", ROUTER),
        ("files", SERVER),
        ("desk", DESK),
        ("kiosk", KIOSK),
    ])
    .expect("the office assembles");
    // Every machine on `lan` but the router, which answers it -- a class's
    // device by the lease its own name is on -- and `uplink` is nobody's in
    // the project.
    let named: Vec<(&str, Vec<String>)> = machines
        .iter()
        .map(|machine| {
            (
                machine.name.value.as_str(),
                atomos_config::expectations::derive(machine)
                    .into_iter()
                    .filter(|claim| claim.id.starts_with("networks:named/"))
                    .map(|claim| claim.id)
                    .collect(),
            )
        })
        .collect();
    assert_eq!(
        named,
        [
            ("gw", vec![]),
            ("files", vec!["networks:named/lan".to_owned()]),
            ("desk", vec!["networks:named/lan".to_owned()]),
            ("kiosk", vec!["networks:named/lan".to_owned()]),
        ]
    );
    let claim = atomos_config::expectations::derive(&machines[2])
        .into_iter()
        .find(|claim| claim.id == "networks:named/lan")
        .expect("the desk's claim");
    // Said of the router's entry, which answers it.
    assert_eq!(
        (
            claim.origin.file(),
            claim.origin.field.as_str(),
            claim.origin.line
        ),
        (
            "atomos.project.yaml: ".to_owned(),
            "machines.name",
            Some(15)
        )
    );
    let atomos_config::expectations::Check::CommandSucceeds { argv } = &claim.check else {
        panic!("a command: {:?}", claim.check);
    };
    // Asked of the router's address on `lan`, the network's resolver.
    let asked = argv.last().expect("a script");
    assert!(
        asked.contains("echo 'nameserver 192.168.10.1' > ")
            && asked.contains("ahostsv4 'desk.office.example.com'")
            && asked.contains("for d in 'lan';"),
        "{argv:?}"
    );
    // A class's device asks by the name it made itself at boot.
    let kiosk = atomos_config::expectations::derive(&machines[3])
        .into_iter()
        .find(|claim| claim.id == "networks:named/lan")
        .expect("the kiosk's claim");
    let atomos_config::expectations::Check::CommandSucceeds { argv } = &kiosk.check else {
        panic!("a command: {:?}", kiosk.check);
    };
    assert!(
        argv.last()
            .is_some_and(|asked| asked.contains("ahostsv4 \"$(hostname)\" |")),
        "{argv:?}"
    );
}
