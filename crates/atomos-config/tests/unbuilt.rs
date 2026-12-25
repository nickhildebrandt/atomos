// SPDX-License-Identifier: Apache-2.0

//! What a configuration says and nothing builds yet is said (§6a).
//!
//! The list is the configuration's, not the build's: a part is named when the
//! file declares it, and not otherwise, so that a build that says "not built
//! yet" is saying something about this machine.

mod common;

use std::fmt::Write as _;

use atomos_config::unbuilt::derive;

use common::projects::{alone, on};

/// What the machine `gw`, its file `source` in a project of `blocks`, says
/// it does not build, by what each part is about.
fn unbuilt_on(blocks: &str, source: &str) -> Vec<&'static str> {
    derive(
        &on(blocks, source)
            .unwrap_or_else(|error| panic!("it assembles:\n{}", atomos_error::said(&error))),
    )
    .into_iter()
    .map(|part| part.about)
    .collect()
}

/// What `config` says it does not build, by what each part is about.
fn unbuilt_on_config(config: &atomos_config::schema::Config) -> Vec<&'static str> {
    derive(config).into_iter().map(|part| part.about).collect()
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
        ["networks", "vault: unlock: tpm", "the journal's seal"]
    );
}

#[test]
fn a_vault_its_tpm_opens_is_said_to_wait_for_setup_and_no_other_way_is() {
    // Decision 0258: only atomos Setup seals the vault to the TPM, as it
    // installs the machine, and Setup is not built (M8.24) -- held, with
    // what the machine has instead; no other way of opening is said.
    let pool = "pools:\n  - name: data\n    disks: 1\n    mirrored: false\n    \
                encrypted: true\n    datasets:\n      - name: work\n        path: /srv/work\n";
    let said = |unlock: &str| {
        let config = alone(&format!("{pool}vault:\n  unlock: {unlock}\n"))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        derive(&config)
            .into_iter()
            .find(|part| part.about == "vault: unlock: tpm")
    };
    let staging = said("tpm").expect("said");
    assert_eq!(staging.part.entry.id, "unbuilt-tpm-staging");
    assert_eq!(
        staging.part.entry.kind,
        atomos_catalogue::Kind::Held,
        "it holds the build until acknowledged"
    );
    let warning = staging.warning().text;
    for part in [
        "vault: unlock: tpm is not built yet",
        "atomos Setup alone seals",
        "(M8.24)",
        "`atomos install` and an installer medium refuse the machine",
        "stop at every start",
    ] {
        assert!(warning.contains(part), "{part:?}: {warning}");
    }
    assert_eq!(said("passphrase"), None);
}

#[test]
fn a_pool_and_a_secret_are_built_however_the_vault_opens() {
    // A machine creates its pools at its first start (Q-370), an encrypted
    // pool's keys the vault's; a vault opened at boot answers NetworkManager
    // for the secrets the networks name (decision 0032) -- the TPM's as the
    // others' (decision 0258).
    let pool = "pools:\n  - name: data\n    disks: 1\n    mirrored: false\n    \
                encrypted: true\n    datasets:\n      - name: work\n        path: /srv/work\n";
    for unlock in ["tpm", "passphrase"] {
        let rest = format!("{pool}vault:\n  unlock: {unlock}\n");
        // Nothing of the pool or the secret: only, for the TPM's, that Setup
        // seals it (above).
        let sealed: &[&str] = if unlock == "tpm" {
            &["vault: unlock: tpm"]
        } else {
            &[]
        };
        // Its journal, on the pool, not tamper-evident either way: journald
        // seals nothing until atomos seals it itself (Q-439 as amended,
        // M4.123).
        assert_eq!(
            unbuilt(&rest),
            [sealed, &["the journal's seal"]].concat(),
            "{rest}"
        );
        // The network is bound to no socket, which is said either way.
        assert_eq!(
            unbuilt_on(
                "networks:\n  - name: external\n    internet: exposed\n",
                &format!(
                    "networks:\n  - network: external\n    pppoe:\n      username: isp\n      \
                     password: vault:isp\nvault:\n  unlock: {unlock}\n"
                ),
            ),
            [&["networks"], sealed].concat(),
            "{unlock}"
        );
    }
}

#[test]
fn a_tpm_s_vault_keeps_the_root_of_a_served_clock_and_certifies_it() {
    // A machine that serves a network, with nothing else in its vault: the
    // CA's root its clock is certified from is the vault's, so the vault is
    // not one opened for nothing -- and, the TPM opening it at boot
    // (decision 0258), the clock is served over NTS (Q-263).
    let source = "target: installation\nnetworks:\n  - network: lan\n    role: provider\nvault:\n  \
                  unlock: tpm\n";
    let config = on(
        "domain: home.arpa\nnetworks:\n  - name: lan\n    range: 192.168.10.0/24\n    vlan: 10\n",
        source,
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        config
            .references()
            .iter()
            .map(|reference| reference.entry.as_ref())
            .collect::<Vec<_>>(),
        ["ca_root"]
    );
    assert!(atomos_config::schema::time::certified_names(&config).is_some());
    // Its network bound to no socket is said, and of its vault only that
    // Setup seals it.
    assert_eq!(
        unbuilt_on_config(&config),
        ["networks", "vault: unlock: tpm"]
    );
}

#[test]
fn a_host_key_is_kept_however_the_vault_opens() {
    // SSH and a pool: the key is kept in the vault's runtime half, which the
    // keyring that opens the vault keeps (Q-128), however the vault opens:
    // nothing of SSH is left unbuilt.
    let with = |machine: &str| {
        let size = if machine.starts_with("target: vm") {
            "    capacity: 1GiB\n"
        } else {
            ""
        };
        unbuilt_on(
            "networks:\n  - name: lan\n    internet: none\n",
            &format!(
                "networks:\n  - network: lan\nusers:\n  - name: ada\n    service: false\nssh:\n  reachable_from: [lan]\n  users:\n    - user: \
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
    // pool, plain, is the machine's to create, which is built. Its journal,
    // kept on the pool, is not tamper-evident either way: nothing seals it
    // until atomos's own sealer (Q-439 as amended 2026-12-22, M4.123).
    assert_eq!(
        with(&format!("{virtual_machine}vault:\n  unlock: hypervisor\n")),
        ["networks", "the journal's seal"]
    );
    assert_eq!(
        with(&format!("{virtual_machine}vault:\n  unlock: passphrase\n")),
        ["networks", "the journal's seal"]
    );
    // A TPM is an installation's, sealed by Setup.
    assert_eq!(
        with("vault:\n  unlock: tpm\n"),
        ["networks", "vault: unlock: tpm", "the journal's seal"]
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
    // administrator pushes to its single machines on the networks their
    // files name; one with no vault runs no receiver, and says so -- one
    // with a vault, which opens at boot however it opens, or one updated by
    // stick alone, says nothing of it. A class runs none either, its devices sharing one key,
    // and says so as well.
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
    let reached = "updates:\n  reachable_from: [lan]\n";
    let said = pushed(reached, false);
    assert_eq!(
        said.iter().map(|part| part.about).collect::<Vec<_>>(),
        ["administrators: pushed versions"]
    );
    assert_eq!(said[0].part.entry.id, "unbuilt-receiver");
    assert!(
        said[0].instead.contains("no receiver runs"),
        "{}",
        said[0].instead
    );
    for said_nothing in [
        "updates:\n  reachable_from: []\n".to_owned(),
        format!("{reached}vault:\n  unlock: passphrase\n"),
    ] {
        assert_eq!(pushed(&said_nothing, false), Vec::new(), "{said_nothing}");
    }
    // The TPM's way runs the receiver too: what it says is only that atomos
    // Setup alone seals its vault (decision 0258).
    let tpm = format!("{reached}vault:\n  unlock: tpm\n");
    assert_eq!(
        pushed(&tpm, false)
            .iter()
            .map(|part| part.about)
            .collect::<Vec<_>>(),
        ["vault: unlock: tpm"],
        "{tpm}"
    );
    // A class, its vault opened at boot all the same: no receiver, said
    // with its devices' ways -- whose file `updates` is refused on.
    let said = pushed("vault:\n  unlock: passphrase\n", true);
    assert_eq!(
        said.iter().map(|part| part.about).collect::<Vec<_>>(),
        ["administrators: pushed versions, on a class"]
    );
    assert_eq!(said[0].part.entry.id, "unbuilt-receiver");
    for way in ["installer stick", "Management Server", "M18.32"] {
        assert!(said[0].instead.contains(way), "{way}: {}", said[0].instead);
    }
}

/// A project's lines that name a receiver of its telemetry (decision 0122).
const RECEIVER: &str = "domain: office.example.com\ntelemetry:\n  to: \
                        https://telemetry.office.example.com:4318\n";

#[test]
fn a_machine_that_ships_no_journal_to_the_project_s_receiver_says_why() {
    // Roadmap M7.5: a machine ships with its certificate from the vault,
    // which the keyring gives the shipper from the vault it opens at boot.
    let telemetry = |source: &str| {
        derive(
            &on(RECEIVER, source)
                .unwrap_or_else(|error| panic!("it assembles:\n{}", atomos_error::said(&error))),
        )
        .into_iter()
        .find(|part| part.about == "telemetry")
    };
    // Its vault opened at boot, however it opens: it ships, and nothing is
    // said.
    for unlock in ["passphrase", "tpm"] {
        assert_eq!(telemetry(&format!("vault:\n  unlock: {unlock}\n")), None);
    }
    // No vault at all: said as what it is, not as a vault a TPM opens.
    let said = telemetry("").expect("said");
    assert_eq!(said.part.entry.id, "unbuilt-telemetry");
    assert_eq!(
        said.instead,
        "the machine proves who it is to the receiver with its certificate from the vault, and \
         it has none: a key its TPM makes for it, which needs no vault, is not built (M18.10) -- \
         until then the machine keeps its journal and ships none of it"
    );
    // A project that names no receiver says nothing of it.
    assert_eq!(
        unbuilt_on("domain: office.example.com\n", ""),
        Vec::<&str>::new()
    );
}

#[test]
fn a_class_s_device_ships_no_journal_and_says_why() {
    // Its devices would share one certificate between them (M18.10).
    let project = format!(
        "{RECEIVER}name: office\nmachines:\n  - name: gw\n    instances: one\n  - name: desk\n    \
         instances: many\n"
    );
    let every = atomos_config::recommended::every(&project, &["", ""])
        .unwrap_or_else(|error| panic!("it assembles:\n{}", atomos_error::said(&error)));
    let desk = every
        .iter()
        .find(|config| config.name.value == "desk")
        .expect("the desk");
    let said = derive(desk)
        .into_iter()
        .find(|part| part.about == "telemetry")
        .expect("said");
    assert_eq!(said.part.entry.id, "unbuilt-telemetry");
    assert_eq!(
        said.instead,
        "a class's devices would prove who they are to the receiver with one certificate between \
         them, which a stolen device would give away for every other: a key each device's TPM \
         makes for itself is not built (M18.10) -- until then a class's devices keep their \
         journal and ship none of it"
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
    let files = [
        "networks:\n  - network: lan\n    role: provider\nvault:\n  unlock: passphrase\n",
        "networks:\n  - network: lan\n",
    ];
    atomos_config::recommended::every(&source, &files)
        .unwrap_or_else(|error| panic!("it assembles:\n{}", atomos_error::said(&error)))
        .into_iter()
        .find(|config| config.name.value == "desk")
        .expect("the desk")
}

/// `ci/configuration-unbuilt.tsv` as the register says it: a row for each
/// part, in the register's order -- its warning, its debt's last day and
/// roadmap row, the owner's grant it cites, and why: the warning's title.
fn unbuilt_list() -> String {
    let mut list = String::from(
        "# @generated by `cargo xtask bless atomos-config unbuilt` from\n\
         # crates/atomos-config/src/unbuilt.rs: never edited by hand.\n\
         # The parts of a configuration that nothing builds yet, each said as its\n\
         # warning by every command (CONTRIBUTING, section 6a), with its last day\n\
         # and the roadmap row whose work builds it (decision 0279, section 5):\n\
         # `atomos_config::unbuilt::PARTS`. What the list gains against its base\n\
         # commit is the lists' rule C-LISTS-2's (CONTRIBUTING, section 10): a\n\
         # part added, a later day or another roadmap row stands only by the\n\
         # owner's grant, which the register's part cites; a part built leaves\n\
         # the register and the list.\n\
         #\n\
         # Exceptions: each row admits a part of a configuration that is accepted\n\
         # and not acted on, a breach of section 6a until its debt ends.\n\
         # kind: exceptions\n\
         # columns:\twarning\twhy\n",
    );
    for part in atomos_config::unbuilt::PARTS {
        let granted = part
            .granted
            .map_or_else(String::new, |grant| format!("\tgranted: {grant}"));
        writeln!(
            list,
            "{}\tuntil: {}\trow: {}{granted}\t{}",
            part.entry.id, part.until, part.row, part.entry.title
        )
        .expect("a String takes every write");
    }
    list
}

/// Golden copy (STD-UNI-05: one source, its copies generated): the list in
/// `ci/` is what the register says, written again under `ATOMOS_BLESS=1`
/// (`cargo xtask bless atomos-config unbuilt`). The oracle is the register
/// itself; the list's rules judge what the list says.
/// Verifies: REQ-CI-788, STD-UNI-05. Technique: differential. Oracle: the
/// register.
#[test]
fn the_register_is_the_list_the_base_commit_holds_it_by() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../ci/configuration-unbuilt.tsv"
    );
    let written = unbuilt_list();
    if std::env::var_os("ATOMOS_BLESS").is_some_and(|value| value == "1") {
        std::fs::write(path, &written).expect("the list written");
        return;
    }
    let listed = std::fs::read_to_string(path).expect("the list");
    assert!(
        listed == written,
        "{path} is not what the register says: `cargo xtask bless atomos-config unbuilt` \
         writes it again, for the diff to be read\n--- listed\n{listed}\n--- register\n{written}"
    );
}

/// Partition of the catalogue (totality, both ways): the warnings of the
/// category "not built yet" are exactly the register's parts, each once,
/// in the catalogue's order -- so that nothing is said as not built
/// without its debt, and no debt stands for nothing said. The oracle is
/// the catalogue's own category.
/// Verifies: REQ-CI-788. Technique: partition. Oracle:
/// the catalogue's category.
#[test]
fn every_warning_of_what_is_not_built_is_one_part_of_the_register() {
    let unbuilt: Vec<&str> = atomos_config::warnings::CATALOGUE
        .iter()
        .filter(|entry| entry.category == atomos_catalogue::Category::Unbuilt)
        .map(|entry| entry.id)
        .collect();
    let parts: Vec<&str> = atomos_config::unbuilt::PARTS
        .iter()
        .map(|part| part.entry.id)
        .collect();
    assert_eq!(parts, unbuilt);
}
