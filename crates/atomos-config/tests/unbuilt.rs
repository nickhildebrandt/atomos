// SPDX-License-Identifier: Apache-2.0

//! What a configuration says and nothing builds yet is said (§6a).
//!
//! The list is the configuration's, not the build's: a part is named when the
//! file declares it, and not otherwise, so that a build that says "not built
//! yet" is saying something about this machine.

mod common;

use atomos_config::unbuilt::derive;

use common::projects::{alone, on};

/// What the machine `gw`, its file `source` in a project of `blocks`, says
/// it does not build, by what each part is about.
fn unbuilt_on(blocks: &str, source: &str) -> Vec<&'static str> {
    derive(
        &on(blocks, source)
            .unwrap_or_else(|error| panic!("it assembles:\n{}", atomos_journal::said(&error))),
    )
    .into_iter()
    .map(|part| part.about)
    .collect()
}

/// What the machine `gw`, its file `source` alone, says it does not build.
fn unbuilt(source: &str) -> Vec<&'static str> {
    unbuilt_on("", source)
}

#[test]
fn a_configuration_that_declares_none_of_it_hears_nothing() {
    assert_eq!(unbuilt(""), Vec::<&str>::new());
}

#[test]
fn each_unbuilt_part_is_named_when_it_is_declared() {
    let example = common::configurations()
        .into_iter()
        .find_map(|(at, config)| (at == "office/gw01.atomos.yaml").then_some(config))
        .expect("the example");
    assert_eq!(
        derive(&example)
            .into_iter()
            .map(|part| part.about)
            .collect::<Vec<_>>(),
        [
            "networks",
            "vault: references",
            "ssh: host key",
            "journal: sealing"
        ]
    );

    let installer = "outputs: [uki, live_installer]\n";
    assert_eq!(unbuilt(installer), ["outputs: live_installer"]);
}

#[test]
fn what_is_missing_of_storage_is_an_encrypted_pool_whose_vault_a_tpm_opens() {
    // A machine creates its pools at its first start (Q-370), which is
    // built, on every target; an encrypted pool's keys are the vault's,
    // which a TPM opens only once the installer seals it (M8.4).
    let pool = |encrypted: bool| {
        format!(
            "pools:\n  - name: data\n    disks: 1\n    mirrored: false\n    \
             encrypted: {encrypted}\n    datasets:\n      - name: work\n        \
             path: /srv/work\n"
        )
    };
    let said = |rest: &str| {
        derive(&alone(rest).expect("assembles"))
            .into_iter()
            .find(|part| part.about == "storage")
            .map(|part| part.instead)
    };
    // A TPM is an installation's alone.
    let instead = said(&format!("{}vault:\n  unlock: tpm\n", pool(true))).expect("named");
    assert!(instead.contains("a TPM opens"), "{instead}");
    assert!(instead.contains("first start"), "{instead}");
    let sized = |encrypted: bool| {
        pool(encrypted).replace("mirrored: false\n", "mirrored: false\n    capacity: 1GiB\n")
    };
    let vm = "target: vm\n";
    for rest in [
        format!("{}vault:\n  unlock: passphrase\n", pool(true)),
        format!("{}vault:\n  unlock: hypervisor\n{vm}", sized(true)),
        format!("{}{vm}", sized(false)),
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
        unbuilt_on(
            "networks:\n  - name: external\n    internet: exposed\n",
            &format!(
                "networks:\n  - network: external\n    pppoe:\n      username: isp\n      \
                 password: vault:isp\nvault:\n  unlock: {unlock}\n"
            ),
        )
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
    let source = "target: installation\nnetworks:\n  - network: lan\n    role: provider\nvault:\n  \
                  unlock: tpm\n";
    let config = on(
        "domain: home.arpa\nnetworks:\n  - name: lan\n    range: 192.168.10.0/24\n    vlan: 10\n",
        source,
    )
    .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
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
        let size = if machine.starts_with("target: vm") {
            "    capacity: 1GiB\n"
        } else {
            ""
        };
        unbuilt_on(
            "networks:\n  - name: lan\n    internet: none\n",
            &format!(
                "networks:\n  - network: lan\nusers:\n  - name: ada\nssh:\n  reachable_from: [lan]\n  users:\n    - user: \
             ada\n      keys:\n        - ssh-ed25519 \
             AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse ada@laptop\npools:\n  - \
             name: data\n    disks: 1\n    mirrored: \
             false\n{size}    datasets:\n      - name: home\n        path: \
             /srv/home\n{machine}"
            ),
        )
    };
    let virtual_machine = "target: vm\n";
    // The network is bound to no socket, which is said either way; the
    // pool, plain, is the machine's to create, which is built. Its journal
    // is kept unsealed either way: the project admits nobody to escrow its
    // verification key to (Q-439).
    assert_eq!(
        with(&format!("{virtual_machine}vault:\n  unlock: hypervisor\n")),
        ["networks", "journal: sealing"]
    );
    assert_eq!(
        with(&format!("{virtual_machine}vault:\n  unlock: passphrase\n")),
        ["networks", "journal: sealing"]
    );
    // A TPM is an installation's.
    assert_eq!(
        with("vault:\n  unlock: tpm\n"),
        ["networks", "ssh: host key", "journal: sealing"]
    );
}

#[test]
fn an_encrypted_pool_is_claimed_from_the_line_that_says_so() {
    let source = "pools:\n  - name: data\n    disks: 2\n    encrypted: true\n    datasets:\n      \
                  - name: work\n        path: /srv/work\nvault:\n  unlock: passphrase\n";
    let config = alone(source).expect("it assembles");
    let claim = atomos_config::expectations::derive(&config)
        .into_iter()
        .find(|claim| claim.id == "storage:encrypted/data")
        .expect("claimed");
    assert_eq!(claim.origin.line, Some(4));
}

#[test]
fn a_machine_pushed_to_with_no_vault_has_no_receiver_and_says_so() {
    // Decision 0098: the receiver answers with the key the project made for
    // the machine, which a vault gives it at boot. A project that admits an
    // administrator pushes to its single machines on the networks it runs;
    // one with no vault runs no receiver, and says so -- one with a vault
    // that opens at boot, or one updated by stick alone, says nothing of
    // it. A class runs none either, its devices sharing one key, and says
    // so as well.
    let pushed = |file: &str, class: bool| {
        let mut config = desk_of_an_office(class);
        // As the machine's file says it, which reads alone: a project that
        // admits an administrator references the receiver's key in the
        // vault, and is told how versions reach the machine.
        let read = atomos_config::project::machine("desk.atomos.yaml", file).expect("it reads");
        config.updates = read.updates;
        config.vault = read.vault;
        config.published = Some(atomos_config::schema::update::Published {
            project: "office".to_owned(),
            at: atomos_config::error::Location { line: 3, column: 1 },
            administrators: Vec::new(),
            recovery: None,
            brake: atomos_brake::limits::Limits::default(),
        });
        // Its network bound to no socket is said too, of every machine
        // whose installer would say it: not what is asked here.
        derive(&config)
            .into_iter()
            .filter(|part| part.about != "networks")
            .collect::<Vec<_>>()
    };
    // On the project's own network, which the router provides.
    let said = pushed("", false);
    assert_eq!(
        said.iter().map(|part| part.about).collect::<Vec<_>>(),
        ["administrators: pushed versions"]
    );
    assert_eq!(said[0].entry.id, "unbuilt-receiver");
    assert!(
        said[0].instead.contains("no receiver runs"),
        "{}",
        said[0].instead
    );
    for said_nothing in [
        "updates:\n  reachable_from: []\n",
        "vault:\n  unlock: passphrase\n",
    ] {
        assert_eq!(pushed(said_nothing, false), Vec::new(), "{said_nothing}");
    }
    // One a TPM opens is said as every reference into it is.
    assert_eq!(
        pushed("vault:\n  unlock: tpm\n", false)
            .iter()
            .map(|part| part.about)
            .collect::<Vec<_>>(),
        ["vault: references"]
    );
    // A class, its vault opened at boot all the same: no receiver, said
    // with its devices' ways -- and nothing of it where it says it takes
    // its versions by stick alone.
    let said = pushed("vault:\n  unlock: passphrase\n", true);
    assert_eq!(
        said.iter().map(|part| part.about).collect::<Vec<_>>(),
        ["administrators: pushed versions, on a class"]
    );
    assert_eq!(said[0].entry.id, "unbuilt-receiver");
    for way in ["installer stick", "Management Server", "M18.32"] {
        assert!(said[0].instead.contains(way), "{way}: {}", said[0].instead);
    }
    assert_eq!(pushed("updates:\n  reachable_from: []\n", true), Vec::new());
}

#[test]
fn how_versions_reach_a_machine_no_administrator_signs_for_is_refused() {
    // Decision 0098: `updates` says how versions reach a machine, and a
    // project that admits no administrator pushes none -- the field does
    // nothing, however it is written.
    for written in [
        "updates:\n  reachable_from: [lan]\n",
        "updates:\n  reachable_from: []\n",
    ] {
        let Err(atomos_config::error::Error::Contradiction(refused)) = alone(written) else {
            panic!("{written}: accepted");
        };
        assert!(
            refused
                .problem
                .starts_with("the machine is told how versions reach it, and none does"),
            "{}",
            refused.problem
        );
        assert_eq!(
            (
                refused.primary.field.as_str(),
                refused.primary.note.as_str()
            ),
            ("updates", "says how versions reach the machine")
        );
    }
}

#[test]
fn a_class_names_no_network_for_a_receiver_it_does_not_run() {
    // Decision 0098, the review of 2026-12-16: a class's devices would
    // share one key, so it runs no receiver, and a network named for one
    // would open nothing.
    let mut config = desk_of_an_office(true);
    // Nothing derived of a receiver a class does not run.
    config.published = Some(atomos_config::schema::update::Published {
        project: "office".to_owned(),
        at: atomos_config::error::Location { line: 3, column: 1 },
        administrators: Vec::new(),
        recovery: None,
        brake: atomos_brake::limits::Limits::default(),
    });
    assert!(
        !atomos_config::decisions::derive(&config)
            .iter()
            .any(|decision| decision.about == "pushed from")
    );
    config.updates =
        atomos_config::project::machine("desk.atomos.yaml", "updates:\n  reachable_from: [lan]\n")
            .expect("it reads")
            .updates;
    let Err(atomos_config::error::Error::Contradiction(refused)) =
        config.validate("desk.atomos.yaml")
    else {
        panic!("a class's receiver named a network");
    };
    assert_eq!(refused.primary.field, "updates.reachable_from");
    assert!(
        refused.problem.contains("a class runs none"),
        "{}",
        refused.problem
    );
    assert!(
        refused.remedy.contains("installer stick"),
        "{}",
        refused.remedy
    );
}

/// The desk of an office whose router provides the staff's network, `lan`,
/// the desk on it: a single machine, or a class where `class`.
fn desk_of_an_office(class: bool) -> atomos_config::schema::Config {
    let source = format!(
        "domain: home.arpa\nnetworks:\n  - name: lan\n    range: 192.168.10.0/24\n    vlan: \
         10\n    dhcp: 192.168.10.100-192.168.10.200\nname: office\nmachines:\n  - name: gw\n    instances: one\n  - name: desk\n    \
         instances: {}\n",
        if class { "many" } else { "one" }
    );
    let project =
        atomos_config::project::read(atomos_config::project::FILE, &source).expect("it reads");
    let files = [
        "networks:\n  - network: lan\n    role: provider\nvault:\n  unlock: passphrase\n",
        "networks:\n  - network: lan\n",
    ];
    let read = project
        .machines
        .iter()
        .zip(files)
        .map(|(entry, text)| {
            let machine = atomos_config::project::machine(&entry.file(), text).expect("it reads");
            (entry, entry.file(), machine)
        })
        .collect();
    atomos_config::project::assemble_every(&project, atomos_config::project::FILE, read)
        .unwrap_or_else(|error| panic!("it assembles:\n{}", atomos_journal::said(&error)))
        .into_iter()
        .find_map(|(entry, _, config)| (entry.name.value == "desk").then_some(config))
        .expect("the desk")
}
