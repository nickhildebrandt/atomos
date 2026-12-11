// SPDX-License-Identifier: Apache-2.0

//! A class of machines: its devices named by their machine ids and told
//! apart, and what its file may not say.

use atomos_config::project;

use super::{DESK, KIOSK, ROUTER, SERVER, office};

#[test]
fn a_class_s_devices_are_named_by_their_machine_ids() {
    let machines = office(&[
        ("gw", ROUTER),
        ("files", SERVER),
        ("desk", DESK),
        ("kiosk", KIOSK),
    ])
    .expect("the office assembles");
    let kiosk = &machines[3];
    // Written with a mark for each digit its devices fill at boot (Q-273),
    // from its entry's `instances`.
    assert_eq!(kiosk.hostname_or_default(), "kiosk-????????");
    assert_eq!(kiosk.device_of(), Some("kiosk"));
    assert_eq!(machines[2].device_of(), None);
    let named = kiosk
        .from_the_project
        .iter()
        .find(|owned| owned.field == "system.hostname")
        .expect("the project's");
    assert_eq!((named.written, named.at.line), ("machines.instances", 22));
    // Claimed as the device has it: the class's name and its ID's digits.
    let asked: Vec<(String, String)> = atomos_config::expectations::derive(kiosk)
        .into_iter()
        .filter(|claim| claim.id.starts_with("system:hostname/") || claim.id == "system:fqdn")
        .map(|claim| {
            let atomos_config::expectations::Check::CommandSucceeds { argv } = claim.check else {
                panic!("a command: {:?}", claim.check);
            };
            (claim.id, argv.last().cloned().unwrap_or_default())
        })
        .collect();
    let device = "\"kiosk-$(cut -c1-8 /etc/machine-id)";
    assert_eq!(
        asked,
        [
            (
                "system:hostname/file".to_owned(),
                format!("test \"$(cat /etc/hostname)\" = {device}\"")
            ),
            (
                "system:hostname/live".to_owned(),
                format!("test \"$(hostname)\" = {device}\"")
            ),
            (
                "system:fqdn".to_owned(),
                format!("test \"$(hostname -f)\" = {device}.office.example.com\"")
            ),
        ]
    );
}

#[test]
fn a_class_s_file_is_refused_a_card_s_hardware_address() {
    let card = "networks:\n  - network: lan\n    role: consumer\n    port: \"52:54:00:00:36:01\"\n    \
                tagged: false\n";
    let refused = office(&[
        ("gw", ROUTER),
        ("files", SERVER),
        ("desk", DESK),
        ("kiosk", card),
    ])
    .expect_err("one device's card");
    assert!(
        refused
            .to_string()
            .contains("a card's hardware address on a class"),
        "{refused}"
    );
    // A slot every device of the class has.
    office(&[
        ("gw", ROUTER),
        ("files", SERVER),
        ("desk", DESK),
        (
            "kiosk",
            &card.replace("\"52:54:00:00:36:01\"", "pci-0000:00:10.0"),
        ),
    ])
    .expect("a slot");
}

#[test]
fn a_class_s_device_claims_to_be_told_apart_from_another_of_its_class() {
    let machines = office(&[
        ("gw", ROUTER),
        ("files", SERVER),
        ("desk", DESK),
        ("kiosk", KIOSK),
    ])
    .expect("the office assembles");
    let apart =
        |machine: &atomos_config::schema::Config| -> Vec<atomos_config::expectations::Expectation> {
            atomos_config::expectations::derive(machine)
                .into_iter()
                .filter(|claim| claim.id.starts_with("networks:apart/"))
                .collect()
        };
    // On the network the router runs, asked from it, said of the line that
    // makes the kiosk a class.
    let kiosk = apart(&machines[3]);
    assert_eq!(kiosk.len(), 1);
    assert_eq!(kiosk[0].id, "networks:apart/lan");
    assert_eq!(
        (kiosk[0].origin.field.as_str(), kiosk[0].origin.line),
        ("machines.instances", Some(22))
    );
    assert_eq!(
        kiosk[0].check,
        atomos_config::expectations::Check::Apart {
            network: "lan".to_owned()
        }
    );
    // A single machine is one: there is no other to be told apart from.
    assert_eq!(apart(&machines[2]), Vec::new());
    // Nor a device on a network nobody of the project runs, which the test
    // stands for itself, handing its one address to whoever asks.
    let out = office(&[
        ("gw", ROUTER),
        ("files", SERVER),
        ("desk", DESK),
        (
            "kiosk",
            "networks:\n  - network: lan\n    role: consumer\n  - network: uplink\n    role: consumer\n",
        ),
    ])
    .expect("the office assembles");
    assert_eq!(apart(&out[3]), Vec::new());
}

#[test]
fn a_class_s_name_leaves_room_for_its_devices_digits() {
    let name = "k".repeat(55);
    let source = format!(
        "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\nmachines:\n  - \
         name: {name}\n    instances: many\n"
    );
    let refused = project::read("atomos.project.yaml", &source).expect_err("too long");
    assert!(
        refused.to_string().contains("eight digits of its own"),
        "{refused}"
    );
    // As a single machine's, it is a name.
    project::read(
        "atomos.project.yaml",
        &source.replace("instances: many", "instances: one"),
    )
    .expect("a single machine's name of 55");
}
