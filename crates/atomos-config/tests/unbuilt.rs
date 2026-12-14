// SPDX-License-Identifier: Apache-2.0

//! What a configuration says and nothing builds yet is said (§6a).
//!
//! The list is the configuration's, not the build's: a part is named when the
//! file declares it, and not otherwise, so that a build that says "not built
//! yet" is saying something about this machine.

use atomos_config::read;
use atomos_config::unbuilt::derive;

mod common;

/// What a machine built from `source` says it does not build, by what each
/// part is about.
fn unbuilt(source: &str) -> Vec<&'static str> {
    derive(&read("gw.yaml", source).expect("it parses"))
        .into_iter()
        .map(|part| part.about)
        .collect()
}

#[test]
fn a_configuration_that_declares_none_of_it_hears_nothing() {
    assert_eq!(unbuilt("name: gw\n"), Vec::<&str>::new());
}

#[test]
fn each_unbuilt_part_is_named_when_it_is_declared() {
    let example = common::configurations()
        .into_iter()
        .find_map(|(at, config)| (at == "office/gateway.atomos.yaml").then_some(config))
        .expect("the example");
    assert_eq!(
        derive(&example)
            .into_iter()
            .map(|part| part.about)
            .collect::<Vec<_>>(),
        ["networks", "vault: references", "ssh: host key"]
    );

    let installer = "name: gw\noutputs: [uki, live_installer]\n";
    assert_eq!(unbuilt(installer), ["outputs: live_installer"]);
}

#[test]
fn what_is_missing_of_storage_is_an_encrypted_pool_whose_vault_a_tpm_opens() {
    // A machine creates its pools at its first start (Q-370), which is
    // built, on every target; an encrypted pool's keys are the vault's,
    // which a TPM opens only once the installer seals it (M8.4).
    let pool = |encrypted: bool| {
        format!(
            "storage:\n  pools:\n    - name: data\n      disks: 1\n      mirrored: false\n      \
             encrypted: {encrypted}\n      subvolumes:\n        - name: work\n          \
             path: /srv/work\n"
        )
    };
    let said = |rest: &str| {
        derive(&read("gw.yaml", &format!("name: gw\n{rest}")).expect("parses"))
            .into_iter()
            .find(|part| part.about == "storage")
            .map(|part| part.instead)
    };
    // A TPM is an installation's alone.
    let instead = said(&format!("{}vault:\n  unlock: tpm\n", pool(true))).expect("named");
    assert!(instead.contains("a TPM opens"), "{instead}");
    assert!(instead.contains("first start"), "{instead}");
    let vm = "target: vm\nvm:\n  pools:\n    - pool: data\n      size: 1GiB\n";
    for rest in [
        format!("{}vault:\n  unlock: passphrase\n", pool(true)),
        format!("{}vault:\n  unlock: hypervisor\n{vm}", pool(true)),
        format!("{}{vm}", pool(false)),
        String::new(),
    ] {
        assert_eq!(said(&rest), None, "{rest}");
    }
}

#[test]
fn a_secret_is_missing_only_where_nothing_opens_the_vault_at_boot() {
    // A vault opened at boot answers NetworkManager for the secrets the
    // networks name (decision 0032); a TPM's is sealed by the installer.
    let with = |unlock: &str| {
        unbuilt(&format!(
            "name: gw\nnetworks:\n  - name: external\n    role: consumer\n    address: \
             pppoe\n    pppoe:\n      username: isp\n      password: vault:isp\n    \
             internet: exposed\nvault:\n  unlock: {unlock}\n"
        ))
    };
    // The network is bound to no socket, which is said either way.
    assert_eq!(with("passphrase"), ["networks"]);
    assert_eq!(with("tpm"), ["networks", "vault: references"]);
}

#[test]
fn a_tpm_s_vault_keeps_the_root_of_a_served_clock_and_says_it_is_plain_ntp_until_then() {
    // A machine that serves a network, with nothing else in its vault: the
    // CA's root its clock is certified from is the vault's whether a TPM
    // opens it or not, so the vault is not one opened for nothing -- and,
    // not opened at boot yet, the clock is served over plain NTP (Q-263).
    let source = "name: gw\ndomain: home.arpa\ntarget: installation\nnetworks:\n  - name: lan\n    \
                  role: provider\n    vlan: 10\n    address: 192.168.10.1/24\nvault:\n  unlock: \
                  tpm\n";
    let config =
        read("gw.yaml", source).unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    assert_eq!(
        config
            .references()
            .iter()
            .map(|reference| reference.entry.as_ref())
            .collect::<Vec<_>>(),
        ["ca_root"]
    );
    assert_eq!(atomos_config::schema::time::served_names(&config), None);
    let vault = derive(&config)
        .into_iter()
        .find(|part| part.about == "vault: references")
        .expect("said");
    assert!(vault.instead.contains("plain NTP"), "{}", vault.instead);
}

#[test]
fn a_host_key_is_kept_only_where_the_vault_opens_at_boot() {
    // SSH and a pool: the key is kept in the vault's runtime half, which the
    // keyring that opens the vault keeps (Q-128). Where a TPM opens it, nothing
    // does yet, and the machine makes a new key at every boot.
    let with = |machine: &str| {
        unbuilt(&format!(
            "name: gw\nnetworks:\n  - name: lan\n    role: consumer\n    address: \
             dhcp\nusers:\n  - name: ada\nssh:\n  reachable_from: [lan]\n  users:\n    - user: \
             ada\n      keys:\n        - ssh-ed25519 \
             AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse ada@laptop\nstorage:\n  pools:\n    - \
             name: data\n      disks: 1\n      mirrored: \
             false\n      subvolumes:\n        - name: home\n          path: \
             /srv/home\n{machine}"
        ))
    };
    let virtual_machine = "target: vm\nvm:\n  pools:\n    - pool: data\n      size: 1GiB\n";
    // The network is bound to no socket, which is said either way; the
    // pool, plain, is the machine's to create, which is built.
    assert_eq!(
        with(&format!("{virtual_machine}vault:\n  unlock: hypervisor\n")),
        ["networks"]
    );
    assert_eq!(
        with(&format!("{virtual_machine}vault:\n  unlock: passphrase\n")),
        ["networks"]
    );
    // A TPM is an installation's.
    assert_eq!(
        with("vault:\n  unlock: tpm\n"),
        ["networks", "ssh: host key"]
    );
}

#[test]
fn an_encrypted_pool_is_claimed_from_the_line_that_says_so() {
    let source = "name: gw\nstorage:\n  pools:\n    - name: data\n      disks: 2\n      \
                  encrypted: true\n      subvolumes:\n        - name: work\n          \
                  path: /srv/work\nvault:\n  unlock: passphrase\n";
    let config = read("gw.yaml", source).expect("it parses");
    let claim = atomos_config::expectations::derive(&config)
        .into_iter()
        .find(|claim| claim.id == "storage:encrypted/data")
        .expect("claimed");
    assert_eq!(claim.origin.line, Some(6));
}
