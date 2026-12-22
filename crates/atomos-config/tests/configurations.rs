// SPDX-License-Identifier: Apache-2.0

//! Every configuration file the repository keeps goes through the check step.
//!
//! The examples, the acceptance tests' fixtures and the prober's own image
//! are read by tests that boot machines, which only the slower tiers run; a
//! fixture that a change to the schema left behind would be found there, an
//! hour later, as a machine that never built. Here it is found in a second,
//! by its file and line. What is checked is syntax, coherence, every held
//! finding acknowledged, as `atomos validate` checks them short of the
//! files on the disk -- and, as a build would refuse it, every
//! acknowledgement answering a finding the configuration raises (decision
//! 0154).

use std::path::{Path, PathBuf};

mod common;

/// Every configuration under `directory`, its subdirectories included: a
/// project's directory, or a `*.atomos.yaml` outside one.
fn configurations(directory: &Path, found: &mut Vec<PathBuf>) {
    if directory.join(atomos_config::project::FILE).is_file() {
        found.push(directory.join(atomos_config::project::FILE));
        return;
    }
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            configurations(&path, found);
        } else if path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.ends_with(".atomos.yaml"))
        {
            found.push(path);
        }
    }
}

/// Every machine of the project whose file is `path`, assembled and held to
/// its findings and its acknowledgements, as `atomos validate` and a build
/// read them -- an
/// acceptance test's fixture with an administrator admitted, as its tests
/// build it ([`common::administrators::admitted`]).
fn project(path: &Path, shown: &str) -> Result<(), atomos_config::error::Error> {
    use atomos_config::project;
    let mut source = std::fs::read_to_string(path).expect("readable");
    let admitted = shown.starts_with("crates/atomos-cli/data/machines/")
        && common::administrators::admitted_in_its_tests(path);
    if admitted {
        source = common::administrators::admitted(&source);
    }
    let read = project::read(shown, &source)?;
    let directory = path.parent().expect("a directory");
    let mut machines = Vec::new();
    for entry in &read.machines {
        let source =
            std::fs::read_to_string(directory.join(entry.file())).expect("the machine's file");
        // From the repository's root, as the project's file is named.
        let display = Path::new(shown)
            .with_file_name(entry.file())
            .display()
            .to_string();
        let machine = project::machine(&display, &source)?;
        machines.push((entry, display, machine));
    }
    // What the fixture writes: not the admission's own acknowledgement of
    // its one administrator, which the tests' bench adds whatever its
    // machines weigh.
    let written: Vec<_> = read
        .acknowledge
        .iter()
        .filter(|acknowledged| !(admitted && acknowledged.warning.value == "single-administrator"))
        .cloned()
        .collect();
    let mut answered = std::collections::BTreeSet::new();
    // Every machine's findings, not the first machine's alone.
    let mut findings = Vec::new();
    for (_, display, config) in project::assemble_every(&read, shown, machines)? {
        match atomos_config::warnings::acknowledged(&display, &config) {
            Err(atomos_config::error::Error::Unacknowledged(stopped)) => {
                findings.extend(stopped.findings);
            }
            other => other?,
        }
        let raised = atomos_config::warnings::of_the_configuration(&config);
        // What `validate` refuses a stale acknowledgement of is what the
        // configuration alone raises: nothing else is.
        for warning in &raised {
            assert_eq!(
                warning.entry.known,
                atomos_config::warnings::Known::Configuration,
                "{display}: {}",
                warning.id()
            );
        }
        answered.extend(atomos_config::warnings::answered_by_the_project(
            &config, &raised,
        ));
    }
    findings.extend(
        atomos_config::warnings::unanswered_by_the_project(shown, &written, &answered)
            .into_iter()
            .map(|warning| atomos_config::warnings::Stopped {
                path: shown.to_owned(),
                warning,
                in_the_project: false,
            }),
    );
    if findings.is_empty() {
        Ok(())
    } else {
        Err(atomos_config::warnings::Unacknowledged { findings }.at())
    }
}

#[test]
fn every_configuration_the_repository_keeps_passes_the_check() {
    // Each by its path, which ci/affected.py reads (M0.27).
    let here = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut found = Vec::new();
    configurations(&here.join("../../examples"), &mut found);
    // The reference project, every field written (M3.8).
    configurations(&here.join("../../docs/schema/reference"), &mut found);
    for crate_directory in std::fs::read_dir(here.join("../../crates"))
        .expect("the crates are there")
        .flatten()
    {
        // What two crates' tests read is the data of the crate that owns
        // it (§5d rule 7): atomos-cli's machines, and the prober's image.
        configurations(&crate_directory.path().join("data"), &mut found);
    }
    found.sort();
    assert!(
        found
            .iter()
            .filter(|path| path.ends_with(atomos_config::project::FILE))
            .count()
            >= 4
            && found.len() >= 10,
        "the examples and fixtures are found: {found:?}"
    );

    let refused: Vec<String> = found
        .iter()
        .filter_map(|path| {
            let source = std::fs::read_to_string(path).expect("readable");
            // From the repository's root, as a reader names it.
            let shown = path
                .strip_prefix(here)
                .unwrap_or(path)
                .display()
                .to_string()
                .trim_start_matches("../")
                .to_owned();
            if path.ends_with(atomos_config::project::FILE) {
                return project(path, &shown).err().map(|error| error.to_string());
            }
            // A machine's file outside a project -- the prober's -- is the
            // one machine of a project that declares nothing else, called as
            // its file is, and writes its choices as every file does.
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .and_then(|name| name.strip_suffix(".atomos.yaml"))
                .expect("a machine's file");
            atomos_config::project::alone(&shown, name, &source)
                .and_then(|config| atomos_config::warnings::acknowledged(&shown, &config))
                .err()
                .map(|error| error.to_string())
        })
        .collect();
    assert!(refused.is_empty(), "{}", refused.join("\n\n"));
}

/// Every Rust file of a test target that boots machines -- one built only
/// with the `qemu` feature -- under `tests`: the target's own file, and the
/// files of the modules it declares.
fn booting(tests: &Path, found: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(tests) else {
        return;
    };
    for target in entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|found| found == "rs"))
    {
        let source = std::fs::read_to_string(&target).expect("readable");
        let gated = source
            .lines()
            .any(|line| line.starts_with("#![cfg(") && line.contains("feature = \"qemu\""));
        if !gated {
            continue;
        }
        for module in source.lines().filter_map(|line| {
            line.strip_prefix("mod ")
                .and_then(|rest| rest.strip_suffix(';'))
        }) {
            modules(&tests.join(module), found);
            found.push(tests.join(format!("{module}.rs")));
        }
        found.push(target);
    }
}

/// Every Rust file under `directory`, its subdirectories included.
fn modules(directory: &Path, found: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    for path in entries.flatten().map(|entry| entry.path()) {
        if path.is_dir() {
            modules(&path, found);
        } else if path.extension().is_some_and(|found| found == "rs") {
            found.push(path);
        }
    }
}

/// Whether a line of Rust source holds a configuration's `target:` line: at
/// the start of a line of a string written over several, or after an
/// escaped line break or a quote in one written on one.
fn holds_a_configuration(line: &str) -> bool {
    line.starts_with("target: ") || line.contains("\\ntarget: ") || line.contains("\"target: ")
}

#[test]
fn every_configuration_a_booting_test_builds_is_a_file_the_check_reads() {
    // A configuration written inside a test that boots machines is out of
    // the check's reach above: refused by coherence, it is found only when
    // the slowest tier builds it. So every one is a file of a crate's
    // `data/`, which the check reads, and a booting test includes it.
    let here = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut found = Vec::new();
    for crate_directory in std::fs::read_dir(here.join("../../crates"))
        .expect("the crates are there")
        .flatten()
    {
        booting(&crate_directory.path().join("tests"), &mut found);
    }
    found.retain(|path| path.is_file());
    found.sort();
    assert!(
        found
            .iter()
            .any(|path| path.ends_with("atomos-cli/tests/qemu.rs"))
            && found
                .iter()
                .any(|path| path.ends_with("atomos-cli/tests/acceptance/vm.rs"))
            && found
                .iter()
                .any(|path| path.ends_with("atomos-testkit/tests/qemu.rs")),
        "the booting tests are found: {found:?}"
    );

    let inline: Vec<String> = found
        .iter()
        .flat_map(|path| {
            let source = std::fs::read_to_string(path).expect("readable");
            source
                .lines()
                .enumerate()
                .filter(|(_, line)| holds_a_configuration(line))
                .map(|(number, _)| format!("{}:{}", path.display(), number + 1))
                .collect::<Vec<_>>()
        })
        .collect();
    assert!(
        inline.is_empty(),
        "a configuration written in a booting test, not a file of `data/`:\n{}",
        inline.join("\n")
    );
}

#[test]
fn a_configuration_s_target_line_is_found_however_a_string_is_written() {
    assert!(holds_a_configuration("target: vm"));
    assert!(holds_a_configuration(
        "const A: &str = \"name: a\\ntarget: vm\\n\";"
    ));
    assert!(holds_a_configuration("    \"target: vm\","));
    // A test that reads a target's name, or names a target's variant, holds
    // no configuration.
    assert!(!holds_a_configuration("    let target: Target = read();"));
    assert!(!holds_a_configuration("    // the target: a VM"));
}

/// What a machine is, as its files say it: whether it provides a network
/// (`role: provider`), keeps its domain (`dyndns`), has a desktop session
/// (`desktop`), and where it asks about names (Q-053).
#[derive(Debug, PartialEq, Eq)]
struct Facts {
    provides_a_network: bool,
    keeps_its_domain: bool,
    has_a_desktop: bool,
    asks: &'static str,
}

/// Where a machine asks about names, as a word of the table below.
fn asks(config: &atomos_config::schema::Config) -> &'static str {
    use atomos_config::schema::dns::{Forwarding, Resolution};
    match config.resolution() {
        Resolution::Local(Forwarding::Upstream(_)) => "itself, forwarding",
        Resolution::Local(Forwarding::Alone) => "itself, alone",
        Resolution::Assigned => "what its networks name",
        Resolution::Absent => "nobody",
    }
}

#[test]
fn each_machine_s_derived_facts_are_what_its_files_say() {
    // A table over the fixture machines, chosen so that each fact is true of
    // one and false of another, and each way of asking about names is some
    // machine's. The oracle is each machine's files, read by a person: the
    // schema's definition of each fact -- never what the code answers.
    let table = [
        (
            "office/gw01.atomos.yaml",
            true,
            false,
            false,
            "itself, forwarding",
        ),
        (
            "office/files.atomos.yaml",
            false,
            false,
            false,
            "what its networks name",
        ),
        (
            "studio/router.atomos.yaml",
            true,
            true,
            false,
            "itself, forwarding",
        ),
        (
            "studio/files.atomos.yaml",
            false,
            false,
            false,
            "what its networks name",
        ),
        (
            "lobby/kiosk01.atomos.yaml",
            false,
            false,
            false,
            "what its networks name",
        ),
        (
            "laptop-desktop/laptop.atomos.yaml",
            false,
            false,
            true,
            "what its networks name",
        ),
        ("ci/runner.atomos.yaml", false, false, false, "nobody"),
        (
            "vaulted/vaulted.atomos.yaml",
            true,
            true,
            false,
            "itself, forwarding",
        ),
    ];
    let every = common::configurations();
    for (name, provides_a_network, keeps_its_domain, has_a_desktop, asked) in table {
        let Some((_, config)) = every.iter().find(|(shown, _)| shown == name) else {
            panic!("no fixture machine {name}");
        };
        assert_eq!(
            Facts {
                provides_a_network: config.provides_a_network(),
                keeps_its_domain: config.keeps_its_domain(),
                has_a_desktop: config.has_a_desktop(),
                asks: asks(config),
            },
            Facts {
                provides_a_network,
                keeps_its_domain,
                has_a_desktop,
                asks: asked,
            },
            "{name}"
        );
    }
    // A machine that serves networks and has no way out asks nobody beyond
    // itself (Q-268).
    let alone = common::projects::on(
        "domain: home.arpa\nnetworks:\n  - name: lan\n    range: 192.168.10.0/24\n    vlan: 20\n",
        "vault:\n  unlock: passphrase\nnetworks:\n  - network: lan\n    role: provider\n",
    )
    .expect("the machine assembles");
    assert_eq!(asks(&alone), "itself, alone");
}
