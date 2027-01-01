// SPDX-License-Identifier: Apache-2.0

//! What a configuration says and nothing builds yet: refused at its line
//! as `part-not-built` (D-20261226-1701), or, for the parts the brief of
//! 06-unbuiltfields keeps, said as their warnings (§6a).
//!
//! The list is the configuration's, not the build's: a part is named when the
//! file declares it, and not otherwise, so that a build that says "not built
//! yet" is saying something about this machine.

mod common;

use std::fmt::Write as _;

use atomos_config::error::Error;
use atomos_config::schema::registry::{File, registry};
use atomos_config::unbuilt::{Refused, derive};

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

/// Verifies: REQ-VAULT-347, REQ-CONFIG-194. Technique: decision-table.
/// Oracle: every way a vault opens at boot -- tpm, passphrase, hypervisor --
/// is said to wait for atomos Setup by the one part `unbuilt-tpm-staging`,
/// in words of its own way; held, so that the build stops until it is
/// acknowledged, on the TPM's way alone, and said holding nothing on the
/// other two (the coordinator's ruling of 2026-12-28 on
/// devicekeypassphrase).
#[test]
fn a_vault_that_opens_at_boot_is_said_to_wait_for_setup_and_held_on_the_tpm_s_way_alone() {
    // A virtual machine's pool is sized, its hypervisor the way's own.
    let source = |unlock: &str| {
        let (machine, size) = if unlock == "hypervisor" {
            ("target: vm\n", "    capacity: 1GiB\n")
        } else {
            ("", "")
        };
        format!(
            "{machine}pools:\n  - name: data\n    disks: 1\n{size}    encrypted: true\n    \
             datasets:\n      - name: work\n        path: /srv/work\nvault:\n  unlock: {unlock}\n"
        )
    };
    let said = |unlock: &str| {
        let config =
            alone(&source(unlock)).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let mut staging = derive(&config)
            .into_iter()
            .filter(|part| part.part.entry.id == "unbuilt-tpm-staging");
        let once = staging.next().expect("said");
        assert_eq!(staging.next(), None, "once");
        once
    };
    for (unlock, holds, words) in [
        (
            "tpm",
            true,
            &[
                "atomos Setup alone makes the device's own key and seals it to the machine's TPM",
                "`atomos installer write` and Setup itself refuse the machine",
                "stop at every start, so the build holds until it is acknowledged",
            ][..],
        ),
        (
            "passphrase",
            false,
            &[
                "wraps it under the key the passphrase gives",
                "`atomos install`, an installer medium and Setup itself refuse the machine",
                "Said, and not held as on the TPM's way",
            ][..],
        ),
        (
            "hypervisor",
            false,
            &[
                "the passphrase the hypervisor hands",
                "`atomos installer write` of its disk",
                "Said, and not held as on the TPM's way",
            ][..],
        ),
    ] {
        let staging = said(unlock);
        assert_eq!(staging.about, format!("vault: unlock: {unlock}"));
        assert_eq!(staging.part.entry.kind, atomos_catalogue::Kind::Held);
        assert_eq!(staging.said_alone, !holds, "{unlock}");
        let warning = staging.warning();
        assert_eq!(warning.holds(), holds, "{unlock}");
        // Held, it is acknowledged for its facts; said alone, for nothing.
        assert_eq!(warning.facts.is_some(), holds, "{unlock}");
        let text = &warning.text;
        assert!(text.starts_with(&format!("vault: unlock: {unlock} is not built yet: ")));
        for part in words
            .iter()
            .chain(&["06-setupseals", "`atomos test` stands in for Setup"])
        {
            assert!(text.contains(part), "{unlock}: {part:?}: {text}");
        }
    }
}

#[test]
fn a_pool_and_a_secret_are_built_however_the_vault_opens() {
    // A machine creates its pools at its first start (Q-370), an encrypted
    // pool's keys the vault's; a vault opened at boot answers NetworkManager
    // for the secrets the networks name (decision 0032) -- the TPM's as the
    // others' (decision 0258).
    let pool = "pools:\n  - name: data\n    disks: 1\n    \
                encrypted: true\n    datasets:\n      - name: work\n        path: /srv/work\n";
    for unlock in ["tpm", "passphrase"] {
        let rest = format!("{pool}vault:\n  unlock: {unlock}\n");
        // Nothing of the pool or the secret: only that Setup makes the
        // device's key, on either way (above).
        let sealed: &[&str] = if unlock == "tpm" {
            &["vault: unlock: tpm"]
        } else {
            &["vault: unlock: passphrase"]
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
        ["ca_issuing_gw"]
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
    // SSH and a pool: the key is kept in the device vault, which the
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
             name: data\n    disks: 1\n{size}    datasets:\n      - name: home\n        path: \
             /srv/home\n{machine}"
            ),
        )
    };
    let virtual_machine = "target: vm\n";
    // The network is bound to no socket, which is said either way, and the
    // device's key waits for Setup on every way; the pool, plain, is the
    // machine's to create, which is built. Its journal,
    // kept on the pool, is not tamper-evident either way: nothing seals it
    // until atomos's own sealer (Q-439 as amended 2026-12-22, M4.123).
    assert_eq!(
        with(&format!("{virtual_machine}vault:\n  unlock: hypervisor\n")),
        [
            "networks",
            "vault: unlock: hypervisor",
            "the journal's seal"
        ]
    );
    assert_eq!(
        with(&format!("{virtual_machine}vault:\n  unlock: passphrase\n")),
        [
            "networks",
            "vault: unlock: passphrase",
            "the journal's seal"
        ]
    );
    // Every way waits for Setup to make the device's key, the TPM's held
    // (above).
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
    assert_eq!(claim.origin.line(), Some(4));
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
        let read = atomos_config::project::image("desk.atomos.yaml", file).expect("it reads");
        config.updates = read.updates;
        config.vault = read.vault;
        config.published = Some(atomos_config::schema::update::Published {
            project: "office".to_owned(),
            at: atomos_config::error::Location { line: 3, column: 1 },
            administrators: Vec::new(),
            brake: atomos_brake::limits::Limits::default(),
            entries: atomos_brake::kept::Kept::default(),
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
    let unreached = "updates:\n  reachable_from: []\n";
    assert_eq!(pushed(unreached, false), Vec::new(), "{unreached}");
    // A vault opened at boot runs the receiver, on every way: what is said
    // is only that atomos Setup alone makes the device's own key (decision
    // 0258, the coordinator's ruling of 2026-12-28).
    for way in ["passphrase", "tpm"] {
        let opened = format!("{reached}vault:\n  unlock: {way}\n");
        assert_eq!(
            pushed(&opened, false)
                .iter()
                .map(|part| part.about)
                .collect::<Vec<_>>(),
            [format!("vault: unlock: {way}")],
            "{opened}"
        );
    }
    // A class, its vault opened at boot all the same: no receiver, said
    // with its devices' ways -- whose file `updates` is refused on -- after
    // the device's own key it waits for, as a machine's.
    let said = pushed("vault:\n  unlock: passphrase\n", true);
    assert_eq!(
        said.iter().map(|part| part.about).collect::<Vec<_>>(),
        [
            "vault: unlock: passphrase",
            "administrators: pushed versions, on a class"
        ]
    );
    assert_eq!(said[1].part.entry.id, "unbuilt-receiver");
    for way in ["installer stick", "Management Server", "M18.32"] {
        assert!(said[1].instead.contains(way), "{way}: {}", said[1].instead);
    }
}

/// A project's lines that name a receiver of its telemetry (decision 0122).
const RECEIVER: &str = "domain: office.example.com\ntelemetry:\n  to: \
                        https://telemetry.office.example.com:4318\n";

/// Every refusal `error` holds, each of several by itself.
fn each_of(error: &Error) -> Vec<&Error> {
    match error {
        Error::Refusals(refusals) => refusals.iter().collect(),
        one => vec![one],
    }
}

/// Every refusal of a part not built `error` holds, in its order.
fn unbuilt_of(error: &Error) -> Vec<&Refused> {
    each_of(error)
        .into_iter()
        .filter_map(|one| match one {
            Error::Unbuilt(refused) => Some(&**refused),
            _ => None,
        })
        .collect()
}

/// Verifies: REQ-CONFIG-733. Technique: decision table -- each machine of
/// the project single or a class's device, its vault opened at boot or
/// none -- with the receiver named. Oracle: decision 0122 and
/// D-20261226-1701: a machine proves who it is with its certificate from
/// the vault opened at boot, a class's devices would share one; where one
/// cannot, `telemetry` is refused at its line, every such machine named,
/// the key a machine's TPM makes for itself (roadmap M18.10) its part.
#[test]
fn telemetry_is_refused_at_its_line_where_a_machine_cannot_prove_who_it_is() {
    let project = |desk: &str| {
        format!(
            "{RECEIVER}name: office\nmachines:\n  - name: gw\n    instances: one\n  - name: \
             desk\n    instances: {desk}\n"
        )
    };
    let vault = "vault:\n  unlock: passphrase\n";
    let refused = |desk: &str, files: [&str; 2]| -> Option<Refused> {
        match atomos_config::recommended::every(&project(desk), &files) {
            Ok(_) => None,
            Err(error) => {
                let unbuilt = unbuilt_of(&error);
                assert_eq!(unbuilt.len(), 1, "{}", atomos_error::said(&error));
                let one = unbuilt[0];
                Some(Refused {
                    path: one.path.clone(),
                    location: one.location,
                    field: one.field.clone(),
                    part: one.part.clone(),
                    meanwhile: one.meanwhile.clone(),
                    row: one.row,
                })
            }
        }
    };
    // Both single machines with a vault opened at boot ship: nothing.
    assert!(refused("one", [vault, vault]).is_none());
    // One single machine without: named, and given a vault as the mend.
    let alone = refused("one", [vault, ""]).expect("refused");
    assert_eq!(
        (
            alone.path.as_str(),
            alone.location.line,
            alone.field.as_str(),
            alone.row
        ),
        (atomos_config::project::FILE, 2, "telemetry", "M18.10")
    );
    assert_eq!(
        alone.part,
        "a key a machine's TPM makes for itself, with which it proves who it is to the receiver"
    );
    assert_eq!(
        alone.meanwhile,
        "a machine proves who it is with its certificate from the vault meanwhile: give `desk` a \
         vault opened at boot, or take `telemetry` out"
    );
    // A class, its vault opened at boot all the same: named as a class.
    let class = refused("many", [vault, vault]).expect("refused");
    assert_eq!(
        class.meanwhile,
        "take `telemetry` out while the project has a class: `desk` would prove who its devices \
         are with one certificate between them, which a stolen device gives away for every other"
    );
    // A class and a single machine without a vault: both named.
    let both = refused("many", ["", vault]).expect("refused");
    assert_eq!(
        both.meanwhile,
        "take `telemetry` out while the project has a class: `desk` would prove who its devices \
         are with one certificate between them, which a stolen device gives away for every \
         other -- and `gw` would need a vault opened at boot besides"
    );
    // No receiver named: nothing of it.
    assert_eq!(
        unbuilt_on("domain: office.example.com\n", ""),
        Vec::<&str>::new()
    );
}

/// Verifies: REQ-CONFIG-732. Technique: equivalence partitioning -- a
/// project whose own file asks for a part not built, its machine otherwise
/// sound. Oracle: D-20261226-1701 and the coordinator's ruling 1 on the
/// review of unbuiltfields -- the machines are assembled and handed beside
/// the refusal, for a command to say their findings before it; the
/// assembly every other reader asks refuses them for it alike.
#[test]
fn the_machines_are_assembled_beside_the_parts_their_files_ask_for() {
    use atomos_config::project::{FILE, assemble_beside_unbuilt, assemble_every};
    let source = "name: office\nmachines:\n  - name: gw\n    instances: one\npasswords:\n  minimum_length: 20\n";
    let read = || {
        let mut project = atomos_config::project::read(FILE, source).expect("the project reads");
        let gw = atomos_config::project::image("gw.atomos.yaml", "").expect("the machine reads");
        let mut files = vec![(0, "gw.atomos.yaml".to_owned(), gw)];
        atomos_config::recommended::fill(&mut project, FILE, &mut files).expect("filled");
        (project, files)
    };
    let said = |refused: &[&Refused]| -> Vec<(String, &'static str)> {
        refused
            .iter()
            .map(|refused| (refused.field.clone(), refused.row))
            .collect()
    };
    let (project, files) = read();
    let entries = files
        .into_iter()
        .map(|(index, path, file)| (&project.machines[index], path, file))
        .collect();
    let (machines, unbuilt) = assemble_beside_unbuilt(&project, FILE, entries)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(machines.len(), 1, "the machine, assembled");
    let beside: Vec<&Refused> = unbuilt.iter().collect();
    assert_eq!(said(&beside), [("passwords".to_owned(), "M6.29")]);
    let (project, files) = read();
    let entries = files
        .into_iter()
        .map(|(index, path, file)| (&project.machines[index], path, file))
        .collect();
    let refused = assemble_every(&project, FILE, entries).expect_err("refused");
    assert_eq!(said(&unbuilt_of(&refused)), said(&beside));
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
        "# @generated by `cargo xtask build golden --package atomos-config --test unbuilt` from\n\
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
/// (`cargo xtask build golden --package atomos-config --test unbuilt`). The oracle is the register
/// itself; the list's rules judge what the list says.
/// Verifies: REQ-CI-788, STD-UNI-05. Technique: differential. Oracle: the
/// register.
#[test]
fn the_register_is_the_list_the_base_commit_holds_it_by() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../ci/configuration-unbuilt.tsv"
    );
    atomos_testkit::golden::held(path, unbuilt_list());
}

/// Partition of the catalogue (totality, both ways): the warnings of the
/// category "not built yet" -- its one refusal, `part-not-built`, aside --
/// are exactly the register's parts, each once, in the catalogue's order,
/// so that nothing is said as not built without its debt, and no debt
/// stands for nothing said. The oracle is the catalogue's own category.
/// Verifies: REQ-CI-788. Technique: partition. Oracle:
/// the catalogue's category.
#[test]
fn every_warning_of_what_is_not_built_is_one_part_of_the_register() {
    let unbuilt: Vec<&str> = atomos_config::warnings::CATALOGUE
        .iter()
        .filter(|entry| {
            entry.category == atomos_catalogue::Category::Unbuilt
                && entry.kind != atomos_catalogue::Kind::Refused
        })
        .map(|entry| entry.id)
        .collect();
    let parts: Vec<&str> = atomos_config::unbuilt::PARTS
        .iter()
        .map(|part| part.entry.id)
        .collect();
    assert_eq!(parts, unbuilt);
}

/// `path`'s keys, each the one key of the table above it, `x` the value
/// of the last: a text that writes the field and nothing else.
fn written_alone(path: &str) -> String {
    let mut text = String::new();
    let keys: Vec<&str> = path.split('.').collect();
    for (depth, key) in keys.iter().enumerate() {
        let value = if depth + 1 == keys.len() { " x" } else { "" };
        writeln!(text, "{}{key}:{value}", "  ".repeat(depth)).expect("a String takes every write");
    }
    text
}

/// What `text`, a file of `kind`, is refused with as the commands read it
/// -- a machine's alone, or the project's -- where it is refused.
fn read_as(kind: File, text: &str) -> Option<Error> {
    match kind {
        File::Image => atomos_config::project::image(common::projects::FILE, text).map(drop),
        File::Project => atomos_config::project::read(atomos_config::project::FILE, text).map(drop),
    }
    .err()
}

/// Verifies: REQ-CONFIG-732, S-CLASS-14. Technique: exhaustive over the
/// schema registry -- every path of each file whose field asks for a part
/// nothing builds, written alone. Oracle: the registry's not-built
/// attribute (D-20261226-1701): each is refused at its key's line and
/// column, after every other refusal of the text, as `part-not-built`,
/// with its part, its roadmap row beside it and the key to take out. The
/// breaker: every other path written the same way, outside a field
/// nothing builds, is refused for what it is and never as not built.
#[test]
fn every_field_nothing_builds_is_refused_at_its_line_with_its_roadmap_row() {
    let registry = registry();
    for kind in File::ALL {
        let not_built = registry.not_built(kind);
        assert!(!not_built.is_empty(), "{kind:?}: the registry marks none");
        for (written, _) in &not_built {
            // A field inside another nothing builds is refused at the
            // outer key alone, the outermost marked one.
            let Some((path, part)) = not_built.iter().find(|(outer, _)| {
                written.path == outer.path || written.path.starts_with(&format!("{}.", outer.path))
            }) else {
                panic!("{}: itself marked", written.path);
            };
            let error = read_as(kind, &written_alone(&written.path)).expect("refused");
            let unbuilt = unbuilt_of(&error);
            let [refused] = unbuilt.as_slice() else {
                panic!("{}: {}", written.path, atomos_error::said(&error));
            };
            let depth = u64::try_from(path.path.split('.').count()).expect("a depth");
            assert_eq!(
                (
                    refused.field.as_str(),
                    refused.location.line,
                    refused.location.column
                ),
                (path.path.as_str(), depth, 2 * depth - 1),
                "{}",
                atomos_error::said(&error)
            );
            assert_eq!((refused.part.as_str(), refused.row), (part.part, part.row));
            let key = path.path.rsplit('.').next().expect("a key");
            assert_eq!(
                refused.meanwhile,
                format!("take `{key}` out: {}", part.meanwhile)
            );
            // Said last, after every refusal of what the text holds.
            assert!(
                matches!(each_of(&error).last(), Some(Error::Unbuilt(_))),
                "{}",
                atomos_error::said(&error)
            );
            let said = error.diagnostics();
            let shown = said.last().expect("a diagnostic");
            assert_eq!(shown.entry.id, "part-not-built");
            assert_eq!(shown.notes, [format!("built by roadmap {}", part.row)]);
        }
        let marked: Vec<String> = not_built.into_iter().map(|(path, _)| path.path).collect();
        for path in registry.paths(kind) {
            if marked.iter().any(|refused| {
                path.path == *refused || path.path.starts_with(&format!("{refused}."))
            }) {
                continue;
            }
            if let Some(error) = read_as(kind, &written_alone(&path.path)) {
                assert!(
                    unbuilt_of(&error).is_empty(),
                    "{}: {}",
                    path.path,
                    atomos_error::said(&error)
                );
            }
        }
    }
}

/// Verifies: REQ-CONFIG-732. Technique: equivalence partitioning of the
/// fault beside a refused field -- one of another field's value, one the
/// reader refuses. Oracle: D-20261226-1701: a file is refused for every
/// fault it holds, said at once, the parts not built last.
#[test]
fn a_field_not_built_beside_another_fault_is_said_after_it() {
    let pool = |beside: &str| {
        format!(
            "{beside}pools:\n  - name: data\n    disks: 2\n    headroom: 10%\n    \
             accelerate:\n      metadata: true\n"
        )
    };
    // A value refused on its own terms, the part not built after it.
    let error = alone(&pool("")).expect_err("refused");
    let [Error::Invalid(invalid), Error::Unbuilt(refused)] = each_of(&error).as_slice() else {
        panic!("{}", atomos_error::said(&error));
    };
    assert_eq!(
        (invalid.field.as_str(), invalid.location.line),
        ("pools.headroom", 4)
    );
    assert_eq!(
        (refused.field.as_str(), refused.location.line, refused.row),
        ("pools.accelerate", 5, "M19.18")
    );
    // A line the reader refuses: the file read no further, and the part
    // not built said all the same, found in the text.
    let error = alone(&pool("keyboard: [de]\n")).expect_err("refused");
    let [Error::Parse { location, .. }, Error::Unbuilt(refused)] = each_of(&error).as_slice()
    else {
        panic!("{}", atomos_error::said(&error));
    };
    assert_eq!(location.map(|at| at.line), Some(1));
    assert_eq!(
        (refused.field.as_str(), refused.location.line),
        ("pools.accelerate", 6)
    );
}

/// Verifies: REQ-CONFIG-732. Technique: equivalence partitioning -- a
/// machine's file of a project refused as its blocks settle, beside a
/// field not built. Oracle: D-20261226-1701 -- a file is refused for every
/// fault it holds, said at once, the part not built last.
#[test]
fn a_machine_s_file_refused_as_it_settles_says_the_part_not_built_after() {
    let error = atomos_config::project::image(
        "gw.atomos.yaml",
        "dyndns:\n  address_from: https://ip.example.net\npools:\n  - name: data\n    disks: \
         2\n    accelerate:\n      metadata: true\n",
    )
    .map(drop)
    .expect_err("refused");
    let [Error::Invalid(invalid), Error::Unbuilt(refused)] = each_of(&error).as_slice() else {
        panic!("{}", atomos_error::said(&error));
    };
    assert_eq!(invalid.field, "dyndns", "{}", atomos_error::said(&error));
    assert_eq!(
        (refused.field.as_str(), refused.row),
        ("pools.accelerate", "M19.18")
    );
}

/// The warnings the catalogue said of a part not built before
/// D-20261226-1701 made each a refusal.
const REMOVED: [&str; 5] = [
    "unbuilt-telemetry",
    "unbuilt-password-policy",
    "unbuilt-workloads",
    "unbuilt-observation",
    "unbuilt-encrypted-home",
];

/// Verifies: REQ-CONFIG-732. Technique: equivalence partitioning -- each
/// warning the refusals replaced, acknowledged in the project's file and
/// in a machine's. Oracle: the catalogue (docs/warnings/README.md): an
/// acknowledgement of a warning atomos does not raise is refused as
/// unknown, so that none lifts a refusal by its old name.
#[test]
fn an_acknowledgement_of_a_warning_the_refusals_replaced_is_refused_as_unknown() {
    for id in REMOVED {
        assert!(
            atomos_config::warnings::CATALOGUE
                .iter()
                .all(|entry| entry.id != id),
            "{id}"
        );
        let acknowledged =
            format!("acknowledge:\n  - warning: {id}\n    because: it is not built yet\n");
        for read in [on(&acknowledged, ""), alone(&acknowledged)] {
            let said = atomos_error::said(&read.expect_err(id));
            assert!(
                said.contains(&format!("\"{id}\" is no warning atomos raises")),
                "{id}: {said}"
            );
        }
    }
}

/// Golden master (STD-UNI-05): the words of every refusal of a field
/// nothing builds, each written alone in its file, as every command says
/// them -- the field, its part, its roadmap row, and the key to take out --
/// held to `tests/golden/unbuilt/refused.txt` (`ATOMOS_BLESS=1` writes it
/// again, for its diff to be read).
/// Verifies: REQ-CONFIG-732. Technique: exhaustive over the marked fields.
/// Oracle: approved copy.
#[test]
fn the_words_of_every_refusal_of_a_field_not_built_are_its_approved_copy() {
    let registry = registry();
    let mut words = String::new();
    for kind in File::ALL {
        let not_built = registry.not_built(kind);
        for (path, _) in &not_built {
            if not_built
                .iter()
                .any(|(outer, _)| path.path.starts_with(&format!("{}.", outer.path)))
            {
                continue;
            }
            let error = read_as(kind, &written_alone(&path.path)).expect("refused");
            for refused in unbuilt_of(&error) {
                writeln!(words, "{refused}").expect("a String takes every write");
            }
        }
    }
    atomos_testkit::golden::held(
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/golden/unbuilt/refused.txt"
        ),
        words,
    );
}

/// The warnings of parts not built the commands still say rather than
/// refuse (the brief of 06-unbuiltfields, its table): each until its own
/// lane builds its part or makes it a refusal.
const KEPT: [&str; 6] = [
    "unbuilt-network-sockets",
    "unbuilt-tpm-staging",
    "unbuilt-receiver",
    "unbuilt-journal-sealing",
    "unbuilt-key-escrow",
    "unbuilt-roles",
];

/// One drawn configuration: the project's password policy, a period of
/// personal detail, a receiver named; the machine's vault opened at boot
/// by its passphrase where it keeps the receiver's certificate, and its
/// pool -- none, plain, asking for faster disks, or holding a person's
/// home on an encrypted pool, whose key the vault keeps.
type Drawn = (bool, bool, bool, bool, u8);

/// The project's blocks and the machine's file of `drawn`, and the roadmap
/// rows of what nothing builds that they write: the oracle, written from
/// the brief's table and not from the code.
fn drawn_files(
    (passwords, personal, telemetry, vault, pool): Drawn,
) -> (String, String, Vec<&'static str>) {
    let mut blocks = String::new();
    let mut source = String::new();
    let mut rows = Vec::new();
    if passwords {
        blocks.push_str("passwords:\n  minimum_length: 20\n");
        rows.push("M6.29");
    }
    if personal {
        blocks.push_str("retention:\n  security_evidence: 90d\n  personal_detail: 7d\n");
        rows.push("M7.69");
    }
    if telemetry {
        blocks.push_str(
            "domain: office.example.com\ntelemetry:\n  to: https://telemetry.office.example.com:4318\n",
        );
    }
    // A vault opened for nothing is refused: drawn where the receiver's
    // certificate is kept in it, or an encrypted pool's key.
    let vault = (vault && telemetry) || pool == 3;
    if telemetry && !vault {
        rows.push("M18.10");
    }
    match pool {
        1 => source.push_str(
            "pools:\n  - name: data\n    disks: 1\n    datasets:\n      - name: srv\n        \
             path: /srv\n",
        ),
        2 => {
            source.push_str(
                "pools:\n  - name: data\n    disks: 2\n    accelerate:\n      metadata: true\n    \
                 datasets:\n      - name: srv\n        path: /srv\n",
            );
            rows.push("M19.18");
        }
        3 => {
            source.push_str(
                "users:\n  - name: ada\n    shell: /bin/bash\n    service: false\npools:\n  - name: \
                 data\n    disks: 1\n    encrypted: true\n    datasets:\n      - name: ada\n        \
                 path: /home/ada\n",
            );
            rows.push("M6.27");
        }
        _ => {}
    }
    if vault {
        source.push_str("vault:\n  unlock: passphrase\n");
    }
    rows.sort_unstable();
    (blocks, source, rows)
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-CONFIG-732, REQ-CONFIG-733. Technique: property over
    /// drawn configurations. Oracle: the brief's table of parts
    /// (D-20261226-1701): a configuration that writes a part nothing
    /// builds is refused for exactly those parts, each at its roadmap row,
    /// and for nothing else; one the commands accept is said not to build
    /// nothing but the warnings kept ([`KEPT`]).
    #[test]
    fn what_is_accepted_is_said_to_lack_nothing_but_the_kept_parts(
        drawn in (
            proptest::bool::ANY,
            proptest::bool::ANY,
            proptest::bool::ANY,
            proptest::bool::ANY,
            0u8..4,
        )
    ) {
        let (blocks, source, rows) = drawn_files(drawn);
        match on(&blocks, &source) {
            Ok(config) => {
                proptest::prop_assert!(rows.is_empty(), "{blocks}{source}: taken");
                for part in derive(&config) {
                    proptest::prop_assert!(
                        KEPT.contains(&part.part.entry.id),
                        "{}",
                        part.part.entry.id
                    );
                }
            }
            Err(error) => {
                let mut refused: Vec<&str> = each_of(&error)
                    .into_iter()
                    .map(|one| match one {
                        Error::Unbuilt(refused) => refused.row,
                        other => panic!("{blocks}{source}: {}", atomos_error::said(other)),
                    })
                    .collect();
                refused.sort_unstable();
                proptest::prop_assert_eq!(refused, rows, "{}{}", blocks, source);
            }
        }
    }
}
