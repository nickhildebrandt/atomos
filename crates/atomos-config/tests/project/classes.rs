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
    assert_eq!(kiosk.hostname_or_default(), "kiosk-????????");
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
    assert!(
        refused
            .to_string()
            .contains("a card's hardware address on a class"),
        "{}",
        atomos_journal::said(&refused)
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
        "{}",
        atomos_journal::said(&refused)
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
backups:
  - name: nas
    url: sftp://restic@192.0.2.10/srv/restic
    host_key: ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleOnlyNotAKeyAtAll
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
    let mut files = Vec::new();
    for entry in &project.machines {
        let text = if entry.name.value == name {
            source
        } else {
            TUNNEL_END
        };
        files.push((entry, entry.file(), project::machine(&entry.file(), text)?));
    }
    Ok(project::assemble_every(&project, project::FILE, files)?
        .into_iter()
        .find_map(|(entry, _, config)| (entry.name.value == name).then_some(config))
        .unwrap_or_else(|| panic!("no machine called {name:?}")))
}

/// A kiosk of [`SHARED`]: on the wireless network, with a pool its vault
/// opens at boot for, backed up -- and `rest` after.
fn kiosk(rest: &str) -> String {
    format!(
        "hardware: [wifi]\nnetworks:\n  - network: air\n    role: consumer\nvault:\n  unlock: \
         passphrase\npools:\n  - name: data\n    disks: 1\n    mirrored: \
         false\n    datasets:\n      - name: srv\n        path: /srv\nbackup:\n  to: \
         nas\n  login_key: vault:backup-ssh\n  repository_key: vault:backup-repository\n{rest}"
    )
}

#[test]
fn a_class_s_vault_holds_only_what_every_device_shares() {
    // Rule 4: the passphrase of the network every device joins, and the
    // backup's credentials, with which each device keeps a repository of its
    // own (rule 5) -- nothing one device makes for itself.
    let class = of_shared(SHARED, "kiosk", &kiosk("")).expect("a class that shares");
    let fields: Vec<(&str, String)> = class
        .references()
        .into_iter()
        .map(|reference| (reference.field, reference.entry.into_owned()))
        .collect();
    assert_eq!(
        fields,
        [
            ("networks.wifi.passphrase", "office-air".to_owned()),
            ("backup.login_key", "backup-ssh".to_owned()),
            ("backup.repository_key", "backup-repository".to_owned()),
        ]
    );
    // No tunnel's key and no link's, which the build would derive.
    assert!(class.wireguard.is_empty() && class.links.is_empty());
}

#[test]
fn a_class_is_refused_an_entry_the_build_keeps_for_one_machine() {
    // The entries atomos keeps itself are each one machine's: the CA's key,
    // a tunnel end's key, a machine's vault's passphrase. Their names have an
    // underscore, which no reference may name -- in a class's file, or in the
    // project's lines it takes.
    for entry in ["ca_root", "wireguard_vpn", "passphrase_kiosk"] {
        let source = kiosk("").replace("vault:backup-ssh", &format!("vault:{entry}"));
        let refused = super::refused(of_shared(SHARED, "kiosk", &source));
        assert_eq!(
            (refused.field.as_str(), refused.problem.as_str()),
            ("backup.login_key", "not a usable entry name"),
            "{entry}"
        );
    }
    let refused = super::refused(of_shared(
        &SHARED.replace("vault:office-air", "vault:wireguard_vpn"),
        "kiosk",
        &kiosk(""),
    ));
    assert_eq!(refused.field, "networks.wifi.passphrase");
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
    }) = of_shared(SHARED, "kiosk", &kiosk("hostname: kiosk01\n"))
    else {
        panic!("a host name in a class's file");
    };
    assert_eq!(path, "kiosk.atomos.yaml");
    assert_eq!(location.map(|at| at.line), Some(18));
    assert!(message.contains("unknown field `hostname`"), "{message}");
    let class = of_shared(SHARED, "kiosk", &kiosk("")).expect("named by the project");
    assert_eq!(class.hostname_or_default(), "kiosk-????????");
}
