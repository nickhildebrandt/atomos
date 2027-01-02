// SPDX-License-Identifier: Apache-2.0

//! A class of machines: its devices named by their machine ids and told
//! apart, and what its file may not say -- nothing one device makes for
//! itself, each refusal of rule 4 a test of its own.

use atomos_config::error::Error;
use atomos_config::project;

use super::{DESK, KIOSK, ROUTER, SERVER, TUNNEL_END, office};
use crate::common::projects::machine;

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
    assert_eq!(kiosk.host_name(), "kiosk-????????");
    assert_eq!(kiosk.device_of(), Some("kiosk"));
    assert_eq!(machines[2].device_of(), None);
    let named = kiosk
        .from_the_project
        .iter()
        .find(|owned| owned.field == "hostname")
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
    let card = "networks:\n  - network: lan\n    role: consumer\n    socket: \"52:54:00:00:36:01\"\n    \
                tagged: false\n";
    let refused = office(&[
        ("gw", ROUTER),
        ("files", SERVER),
        ("desk", DESK),
        ("kiosk", card),
    ])
    .expect_err("one device's card");
    // Requirement: a class's refused hardware address names the slot first,
    // and how to read it on a device of the class (round 15, rule 4; the
    // benchgate measurement of 2026-12-22, whose first remedy named the
    // address a class refuses). Technique: an example of the refused
    // partition. Oracle: the rule -- a class binds by the PCI slot, as udev
    // writes `ID_PATH`.
    let said = refused.to_string();
    let slot = said
        .find("the PCI slot its card is in")
        .unwrap_or(usize::MAX);
    let address = said.find("hardware address").unwrap_or(0);
    assert!(
        slot < address,
        "the slot is not named first: {}",
        atomos_error::said(&refused)
    );
    assert!(
        said.contains("`pci-0000:00:10.0`")
            && said.contains(
                "udevadm info --query=property --property=ID_PATH /sys/class/net/<interface>"
            ),
        "{}",
        atomos_error::said(&refused)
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

/// Round 15, rule 4 as the oracle, its second partition: a bond's socket is
/// a card as a network's is, so a hardware address among a class's bond's
/// sockets is one device's card and refused at that line, as `bonds.sockets`.
#[test]
fn a_class_s_bond_is_refused_a_card_s_hardware_address() {
    let bonded = |sockets: &str| {
        format!(
            "networks:\n  - network: lan\n    role: consumer\n    socket: bond0\n    tagged: \
             false\nbonds:\n  - name: bond0\n    mode: active-backup\n    sockets: [{sockets}]\n"
        )
    };
    let refused = super::refused(office(&[
        ("gw", ROUTER),
        ("files", SERVER),
        ("desk", DESK),
        ("kiosk", &bonded("pci-0000:00:10.0, \"52:54:00:00:36:02\"")),
    ]));
    assert_eq!(
        (
            refused.field.as_str(),
            refused.problem.as_str(),
            refused.found.as_str(),
            refused.location.line
        ),
        (
            "bonds.sockets",
            "a class's socket is the PCI slot its card is in, never a card's hardware address",
            "\"52:54:00:00:36:02\"",
            9
        )
    );
    // Slots every device of the class has.
    office(&[
        ("gw", ROUTER),
        ("files", SERVER),
        ("desk", DESK),
        ("kiosk", &bonded("pci-0000:00:10.0, pci-0000:00:11.0")),
    ])
    .expect("slots");
}

/// Verifies: REQ-NET-888. Technique: partition. Oracle: specification.
///
/// Round 15, rule 4, its third partition: a record of where a card a socket
/// names by its hardware address was found is of one device's card, which
/// only a socket by address needs -- refused in a class's file at the
/// record's line, as `adapters.adapter`, even where every socket is a slot;
/// the same file without the record assembles.
#[test]
fn a_class_s_file_is_refused_a_record_of_a_card_by_its_address() {
    let slotted = "networks:\n  - network: lan\n    role: consumer\n    socket: \
                   pci-0000:00:10.0\n    tagged: false\n";
    let recorded =
        format!("{slotted}adapters:\n  - adapter: \"52:54:00:00:36:01\"\n    bus: pci\n");
    let refused = super::refused(office(&[
        ("gw", ROUTER),
        ("files", SERVER),
        ("desk", DESK),
        ("kiosk", &recorded),
    ]));
    assert_eq!(
        (
            refused.field.as_str(),
            refused.found.as_str(),
            refused.location.line
        ),
        ("adapters.adapter", "\"52:54:00:00:36:01\"", 7)
    );
    office(&[
        ("gw", ROUTER),
        ("files", SERVER),
        ("desk", DESK),
        ("kiosk", slotted),
    ])
    .expect("a slot, and no record");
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
        (kiosk[0].origin.field(), kiosk[0].origin.line()),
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
        "{}",
        atomos_error::said(&refused)
    );
    // As a single machine's, it is a name.
    project::read(
        "atomos.project.yaml",
        &source.replace("instances: many", "instances: one"),
    )
    .expect("a single machine's name of 55");
}

/// A project of a router that ends a tunnel, `vpn`, and a class of kiosks on
/// a wireless network whose passphrase every device shares, backing up to
/// the project's one target: what a class's image may carry, and what it is
/// refused (round 15, a single machine or a class, rule 4).
const SHARED: &str = "\
name: office
domain: office.example.com
sites:
  - name: berlin
    timezone: Europe/Berlin
    country: DE
networks:
  - name: uplink
    internet: exposed
  - name: vpn
    range: 10.99.0.0/24
    wireguard:
      port: 51821
      peers:
        - name: sensor-hall
          address: 10.99.0.2
          key: generate
  - name: air
    internet: outbound
    wifi:
      ssid: OfficeAir
      passphrase: vault:office-air
machines:
  - name: gw
    instances: one
  - name: kiosk
    instances: many
";

/// The machine `name` of `shared` -- [`SHARED`] or one written after it --
/// read from `source`, beside its router `gw`, the end of `vpn`'s tunnel.
fn of_shared(
    shared: &str,
    name: &str,
    source: &str,
) -> Result<atomos_config::schema::Config, Error> {
    let project = project::read(project::FILE, shared)?;
    let files: Vec<(&str, &str)> = project
        .machines
        .iter()
        .map(|entry| {
            let named = entry.name.value.host_name();
            (named, if named == name { source } else { TUNNEL_END })
        })
        .collect();
    Ok(atomos_config::recommended::by_name(shared, &files)?
        .into_iter()
        .find(|config| config.name.value == name)
        .unwrap_or_else(|| panic!("no machine called {name:?}")))
}

/// A kiosk of [`SHARED`]: on the wireless network, with an encrypted pool
/// its vault opens at boot for -- and `rest` after.
fn kiosk(rest: &str) -> String {
    format!(
        "hardware: [wifi]\nnetworks:\n  - network: air\n    role: consumer\nvault:\n  unlock: \
         passphrase\npools:\n  - name: data\n    disks: 1\n    encrypted: true\n    datasets:\n      - name: srv\n        path: /srv\n{rest}"
    )
}

#[test]
fn a_class_s_vault_holds_only_what_every_device_shares() {
    // Rule 4: the passphrase of the network every device joins -- nothing
    // one device makes for itself. A class is pulled by no backup hub: its
    // devices have no fixed address one could reach them at (Q-454).
    let class = of_shared(SHARED, "kiosk", &kiosk("")).expect("a class that shares");
    let fields: Vec<(&str, String)> = class
        .references()
        .into_iter()
        .map(|reference| (reference.field.path(), reference.entry.into_owned()))
        .collect();
    assert_eq!(
        fields,
        [("networks.wifi.passphrase", "office-air".to_owned()),]
    );
    // No tunnel's key, no link's and no backup's, which the build would
    // derive.
    assert!(class.wireguard.is_empty() && class.links.is_empty() && class.backup.is_none());
}

#[test]
fn a_class_is_refused_an_entry_the_build_keeps_for_one_machine() {
    // The entries atomos keeps itself: a machine's issuing intermediate, a
    // tunnel end's key, the SSH host authority. Their names have an
    // underscore, which no reference may name -- in the project's lines a
    // class takes as much as anywhere.
    for entry in ["ca_issuing_gw", "wireguard_vpn", "ssh_host_authority"] {
        let Err(Error::Invalid(refused)) = of_shared(
            &SHARED.replace("vault:office-air", &format!("vault:{entry}")),
            "kiosk",
            &kiosk(""),
        ) else {
            panic!("{entry} taken");
        };
        assert_eq!(refused.path, project::FILE, "{entry}");
        assert_eq!(refused.problem, "not a usable entry name", "{entry}");
    }
}

#[test]
fn a_class_is_refused_a_tunnel_s_key() {
    // Rule 4 by rule 1: a tunnel's key is its end's, and its end is the
    // network's provider -- which a class never is.
    let ending = "networks:\n  - network: vpn\n    role: provider\n  - network: uplink\n    role: \
                  consumer\ndns:\n  upstream: [9.9.9.9]\nvault:\n  unlock: passphrase\n";
    // Its file the only one that provides `vpn`: refused for the class's
    // role, before any other machine's is weighed.
    let refused = super::refused(machine(SHARED, "kiosk", ending));
    assert_eq!(refused.field, "networks.role");
    assert!(refused.problem.contains("class"), "{}", refused.problem);
}

#[test]
fn a_class_s_file_is_refused_a_host_name_of_its_own() {
    // Rule 4: a class's host name is each device's, its class's and its
    // machine ID's, made at boot -- never one the build writes.
    let Err(Error::Parse {
        path,
        location,
        message,
        ..
    }) = of_shared(SHARED, "kiosk", &kiosk("hostname: kiosk01\n"))
    else {
        panic!("a host name in a class's file");
    };
    assert_eq!(path, "kiosk.atomos.yaml");
    assert_eq!(location.map(|at| at.line), Some(14));
    assert!(message.contains("unknown field `hostname`"), "{message}");
    let class = of_shared(SHARED, "kiosk", &kiosk("")).expect("named by the project");
    assert_eq!(class.host_name(), "kiosk-????????");
}
