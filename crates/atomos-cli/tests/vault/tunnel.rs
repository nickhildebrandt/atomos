// SPDX-License-Identifier: Apache-2.0

//! A project's tunnel: its server key made into the project's vault, and
//! the devices it lets in kept there and taken out again by `atomos vpn`.

use std::path::Path;

use crate::as_its_bench;
use crate::common::vault::project_of_gw;
use crate::common::{self, PHRASE, built_until_it_stops, run};

pub(super) fn a_project_s_tunnel_takes_its_server_key_from_the_project_s_vault() {
    // The access is the network's, declared in the project; its end is the
    // network's provider, whose server key the build makes into the
    // project's vault and whose public half it writes beside it.
    let at = project_of_gw("project-tunnel");
    std::fs::remove_file(at.join("gw.atomos.yaml")).expect("no single file here");
    std::fs::write(
        at.join("atomos.project.yaml"),
        "name: office\ndomain: office.example.com\nsites:\n  - name: berlin\n    timezone: \
         Europe/Berlin\nnetworks:\n  - name: uplink\n    internet: exposed\n  - name: vpn\n    \
         range: 10.99.0.0/24\n    vpn:\n      peers:\n        - name: sensor-hall\n          \
         tunnel: split\n          address: 10.99.0.2\n          key: \
         AwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISI=\nmachines:\n  - name: gw\n    instances: one\n",
    )
    .expect("a project");
    std::fs::write(
        at.join("gw.atomos.yaml"),
        "networks:\n  - network: vpn\n    role: provider\n  - network: uplink\n    role: consumer\n    \
         address: dhcp\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: \
         passphrase\n",
    )
    .expect("a machine");
    let (ok, said) = run(
        &at,
        &["admin", "init", "ada", "--mail", "ada@example.org"],
        &[PHRASE, PHRASE],
    );
    assert!(ok, "{said}");
    atomos_config::recommended::write(&at).expect("its choices written");
    as_its_bench(&at);
    // Its way out is the settings', as its build is given them (Q-119).
    let settings = common::fixtures::settings_binding_slots(&at, "gw", &["uplink"]);
    // Before its key is made, the router names a secret the build makes --
    // and the root its clock's NTS is served with (Q-263) -- and the
    // sensor's preshared key, which no build makes: refused, naming the
    // command that keeps it (decision 0066).
    let (ok, said) = run(
        &at,
        &["validate", ".", "--settings", settings.as_str()],
        &[],
    );
    assert!(
        !ok && said.contains("wireguard_preshared_vpn_sensor-hall")
            && said.contains("atomos vpn add sensor-hall --network vpn"),
        "{said}"
    );
    // Kept as the device's side is given it, and the access's server key
    // made with it, which the device's configuration names.
    let (ok, said) = run(
        &at,
        &[
            "vpn",
            "add",
            "sensor-hall",
            "--network",
            "vpn",
            "--key",
            "AwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISI=",
        ],
        &[PHRASE],
    );
    assert!(
        ok && said.contains("Make wireguard_vpn") && said.contains("PresharedKey = "),
        "{said}"
    );
    assert!(at.join("atomos.project.keys/wireguard-vpn.pub").is_file());
    let (ok, said) = run(
        &at,
        &["validate", ".", "--settings", settings.as_str()],
        &[],
    );
    assert!(
        ok && said.contains("ca_issuing_gw (for networks.role)"),
        "{said}"
    );
    let said = built_until_it_stops(&at, "gw.atomos.yaml");
    assert!(said.contains("Make ca_root, ca_issuing_gw"), "{said}");
    let (ok, said) = run(
        &at,
        &[
            "validate",
            ".",
            "--expectations",
            "--settings",
            settings.as_str(),
        ],
        &[],
    );
    assert!(ok, "{said}");
    // The tunnel's key, the sensor's preshared key, the CA's root, and the
    // receiver's key (decision 0098).
    assert!(said.contains("4 named, all in the vault"), "{said}");
    assert!(said.contains("vault:holds/wireguard_vpn"), "{said}");
    assert!(
        said.contains("vault:holds/wireguard_preshared_vpn_sensor-hall"),
        "{said}"
    );
    assert!(
        said.contains("networks.vpn.peers.address:16") && said.contains("networks.name:10"),
        "{said}"
    );
    assert!(!said.contains("vault-entry-unused"), "{said}");
    a_second_device_is_let_in_and_taken_out_again(&at);
}

/// A second device of the project of [`a_project_s_tunnel_takes_its_server_key_from_the_project_s_vault`]
/// at `at`, let in from the command line with what it sends through the
/// tunnel -- refused full, which the router routes nowhere, before anything
/// is asked; rehearsed and let in split -- and taken out again: the
/// project's file as the sensor alone left it.
fn a_second_device_is_let_in_and_taken_out_again(at: &Path) {
    let project = at.join("atomos.project.yaml");
    let before = std::fs::read_to_string(&project).expect("the project");
    let phone = [
        "vpn",
        "add",
        "phone",
        "--network",
        "vpn",
        "--address",
        "10.99.0.3",
        "--key",
        "BAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiM=",
        "--tunnel",
    ];
    let (ok, said) = run(at, &[&phone[..], &["full"][..]].concat(), &[]);
    assert!(
        !ok && said.contains("nothing routes it from \"vpn\" to uplink"),
        "{said}"
    );
    assert_eq!(
        std::fs::read_to_string(&project).expect("the project"),
        before
    );
    // Rehearsed where nobody types: its passphrase's file named, as its run
    // would need it, and never read (CLI-060).
    let (_held, phrase) = common::passphrase_file(PHRASE);
    let phrase = phrase.to_str().expect("a path of text");
    let rehearsal = ["split", "--dry-run", "--passphrase-file", phrase];
    let (ok, said) = run(at, &[&phone[..], &rehearsal[..]].concat(), &[]);
    assert!(
        ok && said.contains("Device not let in: a dry run"),
        "{said}"
    );
    let (ok, said) = run(at, &[&phone[..], &["split"][..]].concat(), &[PHRASE]);
    assert!(
        ok && said.contains("Device written into the project"),
        "{said}"
    );
    let written = std::fs::read_to_string(&project).expect("the project");
    assert!(
        written.contains("phone") && written.contains("10.99.0.3"),
        "{written}"
    );
    let (ok, said) = run(
        at,
        &["vpn", "remove", "phone", "--network", "vpn"],
        &[PHRASE],
    );
    assert!(
        ok && said.contains("Device removed") && said.contains("wireguard_preshared_vpn_phone"),
        "{said}"
    );
    assert_eq!(
        std::fs::read_to_string(&project).expect("the project"),
        before
    );
}
