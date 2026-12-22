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

#[test]
fn the_bench_s_office_test_waits_while_the_gateway_s_vault_is_one_the_tpm_opens() {
    // Technique: example against the repository, the outstanding entry's
    // own test. Oracle: the bench's entry for `office-test`
    // (crates/atomos-ci/src/bench/scenario.rs, roadmap M8.4) -- the office's
    // gateway dials its provider with a password from its vault, the TPM
    // opens that vault, and the world `atomos test` reads carries no
    // `vault` line for it, so that the test opens no copy of the vault and
    // stands no provider in front of the gateway.
    use atomos_config::project;
    let here = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/office");
    let shown = "examples/office/atomos.project.yaml";
    let source = std::fs::read_to_string(here.join("atomos.project.yaml")).expect("readable");
    let read = project::read(shown, &source).expect("the office's project");
    let machines = read
        .machines
        .iter()
        .map(|entry| {
            let display = format!("examples/office/{}", entry.file());
            let source =
                std::fs::read_to_string(here.join(entry.file())).expect("the machine's file");
            let machine = project::machine(&display, &source).expect("its machine");
            (entry, display, machine)
        })
        .collect();
    let assembled = project::assemble_every(&read, shown, machines).expect("assembled");
    let (_, _, gateway) = assembled
        .iter()
        .find(|(entry, _, _)| entry.file() == "gw01.atomos.yaml")
        .expect("the gateway");
    let world = atomos_config::expectations::wire::world(gateway);
    assert!(
        world.lines().any(|line| line.starts_with("provider\t")),
        "the gateway dials its provider: {world}"
    );
    assert!(
        !world.lines().any(|line| line.starts_with("vault\t")),
        "`atomos test` opens the office gateway's vault now, which the TPM opens (M8.4): \
         measure the bench's office-test and remove its outstanding entry in \
         crates/atomos-ci/src/bench/scenario.rs, docs/ci.md and this test"
    );
}
