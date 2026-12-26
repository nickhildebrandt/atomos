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
    let directory = path.parent().expect("a directory");
    let resolved = common::variables::project(directory, shown, &source)?;
    let read = &resolved.project;
    let mut machines = Vec::new();
    for entry in &read.machines {
        let source =
            std::fs::read_to_string(directory.join(entry.file())).expect("the machine's file");
        // From the repository's root, as the project's file is named.
        let display = Path::new(shown)
            .with_file_name(entry.file())
            .display()
            .to_string();
        let machine = common::variables::machine(directory, &display, &source, &resolved)?;
        machines.push((entry, display, machine));
    }
    // What the project's own lines raise -- its workloads' and entries' --
    // held and answered as `validate` holds and answers them, its machines'
    // files read as `validate` reads them.
    let files: Vec<_> = machines
        .iter()
        .map(|(entry, display, machine)| (*entry, display.as_str(), machine))
        .collect();
    let platform = atomos_config::workload::shown::of(read, shown, &files)?;
    let written: Vec<_> = read.acknowledge.clone();
    let mut answered = std::collections::BTreeSet::new();
    // Every machine's findings, not the first machine's alone.
    let mut findings = Vec::new();
    for (_, display, config) in project::assemble_every(read, shown, machines)? {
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
                atomos_catalogue::Known::Configuration,
                "{display}: {}",
                warning.id()
            );
        }
        answered.extend(atomos_config::warnings::answered_by_the_project(
            &config, &raised,
        ));
    }
    let (of_the_project, answered_here) =
        atomos_config::warnings::said_of_the_project(&written, platform.findings);
    answered.extend(answered_here);
    findings.extend(
        of_the_project
            .into_iter()
            .filter(atomos_config::warnings::stops)
            .map(|said| atomos_config::warnings::Stopped {
                path: shown.to_owned(),
                in_the_project: true,
                lapsed: said.lapsed,
                warning: said.warning,
            }),
    );
    findings.extend(
        atomos_config::warnings::unanswered_by_the_project(shown, &written, &answered)
            .into_iter()
            .map(|warning| atomos_config::warnings::Stopped {
                path: shown.to_owned(),
                warning,
                in_the_project: false,
                lapsed: None,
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

/// What an example raises once its project admits an administrator and
/// the choices that apply from then on are written: each by the example,
/// its machine's file and the finding. The receiver of pushed versions, not
/// built for a machine with no vault of its own or for a class (decision
/// 0098): held, and acknowledged by the test.
const ADMITTED: &[(&str, &str, &str)] = &[("studio", "desk.atomos.yaml", "unbuilt-receiver")];

/// The machines of the examples whose admission recommends no network a
/// pushed version may arrive on, by the example and the machine's file:
/// each on no network its project runs that an administrator pushes from
/// (decision 0098; the coordinator's decision of 2026-12-22 on Q-492 takes
/// a network whose pool hands any device an address for one of guests).
/// The laptop joins networks somebody else runs, and the kiosk its
/// lobby's, which no machine of its project provides; the office's file
/// server is on a network with a pool alone. Every other machine of an
/// example that is asked is recommended a network: the office's router
/// `admin`, the administrators' own.
const BY_STICK_ALONE: &[(&str, &str)] = &[
    ("laptop-desktop", "kq7zvx.atomos.yaml"),
    ("lobby", "kiosk01.atomos.yaml"),
    ("office", "files.atomos.yaml"),
];

/// Every example as a person takes it up. As shipped it holds (above). Once
/// its project admits an administrator -- `atomos init` admits the person,
/// and a vault is made by one -- what applies from the admission on is
/// asked for and nothing else: `updates.reachable_from` on each single
/// machine on a network (decision 0098), `maintenance` on each of those
/// without a desktop and the project's `updates` deadlines (M9.63), each
/// with the line to write. Where nothing is recommended -- the machines
/// [`BY_STICK_ALONE`] names, and those alone -- the test answers as a
/// person may: versions by stick alone, the finding each such machine
/// raises acknowledged by its digest. With those lines written, what is
/// left is [`ADMITTED`],
/// each acknowledged as the test answers it; then the project holds.
#[test]
fn every_example_once_admitted_asks_for_its_choices_and_holds_with_them_written() {
    let here = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut examples: Vec<PathBuf> = std::fs::read_dir(here.join("../../examples"))
        .expect("the examples")
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.join(atomos_config::project::FILE).is_file())
        .collect();
    examples.sort();
    assert!(examples.len() >= 5, "the examples are found: {examples:?}");
    let mut asked_in_all = 0;
    for example in examples {
        let name = example
            .file_name()
            .and_then(|name| name.to_str())
            .expect("the example's name")
            .to_owned();
        let at = tempfile::tempdir().expect("a directory for the copy");
        copied_tree(&example, at.path());
        let file = at.path().join(atomos_config::project::FILE);
        let source = std::fs::read_to_string(&file).expect("the project");
        std::fs::write(&file, common::administrators::admitted(&source)).expect("admitted");
        let shown = format!("examples/{name}/{}", atomos_config::project::FILE);
        let asked = match project(&file, &shown) {
            Ok(()) => Vec::new(),
            Err(atomos_config::error::Error::Unwritten(unwritten)) => unwritten.missing,
            Err(other) => panic!(
                "{shown}, admitted, refuses more than its choices: {}",
                atomos_error::said(&other)
            ),
        };
        // The networks a pushed version arrives on, each single machine's
        // windows where it has no desktop, and the project's deadlines
        // (decision 0098; M9.63), each with its line.
        for missing in &asked {
            let line = match missing.field.as_str() {
                "updates.reachable_from" => "updates: { reachable_from: [",
                "maintenance" => "maintenance: any",
                "updates" => "updates:\n  restart_within: 7d",
                other => panic!("{shown}: {other} asked: {missing:?}"),
            };
            assert!(
                missing.text.starts_with(line),
                "{shown}: the line to write is given: {missing:?}"
            );
        }
        asked_in_all += asked.len();
        recommended_as_named(&name, &shown, &asked);
        atomos_config::recommended::write(at.path()).expect("its choices written");
        let machine = |path: &str| {
            at.path()
                .join(Path::new(path).file_name().expect("a machine's file"))
        };
        let by_stick: std::collections::BTreeSet<PathBuf> = asked
            .iter()
            .filter(|missing| missing.recommended.is_none())
            .map(|missing| machine(&missing.path))
            .collect();
        let stopped = match project(&file, &shown) {
            Ok(()) => Vec::new(),
            Err(atomos_config::error::Error::Unacknowledged(stopped)) => stopped.findings,
            Err(other) => panic!(
                "{shown}, its choices written, refused: {}",
                atomos_error::said(&other)
            ),
        };
        let (stick_alone, left): (Vec<_>, Vec<_>) = stopped.into_iter().partition(|finding| {
            finding.warning.id() == "updates-by-stick-alone"
                && by_stick.contains(&machine(&finding.path))
        });
        assert_eq!(
            stick_alone
                .iter()
                .map(|finding| machine(&finding.path))
                .collect::<std::collections::BTreeSet<_>>(),
            by_stick,
            "{shown}: each machine nothing reaches is by its stick alone"
        );
        for finding in &stick_alone {
            acknowledged(
                &machine(&finding.path),
                &finding.warning,
                "versions reach it by its installer stick alone, the test's own answer",
            );
        }
        as_admitted(&name, &shown, &left);
        for finding in &left {
            acknowledged(
                &machine(&finding.path),
                &finding.warning,
                "the test's own answer to what is not built yet",
            );
        }
        project(&file, &shown).unwrap_or_else(|error| {
            panic!(
                "{shown}, every finding answered, refused: {}",
                atomos_error::said(&error)
            )
        });
    }
    assert!(
        asked_in_all > 0,
        "an admission asks for a choice of some example"
    );
}

/// That an admission of the example `name` (shown as `shown`) leaves no
/// network recommended for exactly the machines [`BY_STICK_ALONE`] names,
/// and recommends the office's router its administrators' network alone:
/// `asked`, what the admission asks for.
fn recommended_as_named(name: &str, shown: &str, asked: &[atomos_config::choices::Missing]) {
    let unrecommended: Vec<(&str, &str)> = asked
        .iter()
        .filter(|missing| missing.recommended.is_none())
        .map(|missing| {
            let file = Path::new(&missing.path)
                .file_name()
                .and_then(|file| file.to_str())
                .expect("a machine's file");
            (name, file)
        })
        .collect();
    let named: Vec<(&str, &str)> = BY_STICK_ALONE
        .iter()
        .filter(|(example, _)| *example == name)
        .copied()
        .collect();
    assert_eq!(
        unrecommended, named,
        "{shown}, admitted: the machines no network is recommended for"
    );
    // The office's router, from its administrators' network alone: not
    // `private`, whose pool hands any device an address.
    if name == "office" {
        let router = asked
            .iter()
            .find(|missing| missing.path.ends_with("/gw01.atomos.yaml"))
            .expect("the router is asked");
        assert_eq!(router.recommended.as_deref(), Some("[admin]"), "{shown}");
    }
}

/// That `left`, the findings that stop the example `name` (shown as
/// `shown`) once admitted and its choices written, are those [`ADMITTED`]
/// names of it, by each finding's file and id.
fn as_admitted(name: &str, shown: &str, left: &[atomos_config::warnings::Stopped]) {
    let found: Vec<(&str, String, String)> = left
        .iter()
        .map(|finding| {
            let file = Path::new(&finding.path)
                .file_name()
                .and_then(|file| file.to_str())
                .expect("a machine's file")
                .to_owned();
            (name, file, finding.warning.id().to_owned())
        })
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    let named: Vec<(&str, String, String)> = ADMITTED
        .iter()
        .filter(|(example, _, _)| *example == name)
        .map(|(example, file, id)| (*example, (*file).to_owned(), (*id).to_owned()))
        .collect();
    assert_eq!(found, named, "{shown}, admitted, its choices written");
}

/// Every file under `from` copied below `to`, its directories with it.
fn copied_tree(from: &Path, to: &Path) {
    for entry in std::fs::read_dir(from).expect("a directory").flatten() {
        let path = entry.path();
        let into = to.join(entry.file_name());
        if path.is_dir() {
            std::fs::create_dir_all(&into).expect("a directory");
            copied_tree(&path, &into);
        } else {
            std::fs::copy(&path, &into).expect("a file copied");
        }
    }
}

/// The machine's file `machine` acknowledging `warning`, the finding it
/// raised, for `because`: an entry first in its `acknowledge:` list, or the
/// list begun with it, naming the finding's subject and the digest of its
/// facts as an administrator's acknowledgement does.
fn acknowledged(machine: &Path, warning: &atomos_config::warnings::Warning, because: &str) {
    let text = std::fs::read_to_string(machine).expect("the machine's file");
    let entry = common::listed(&warning.acknowledgement_item(because));
    let written = match text.split_once("\nacknowledge:\n") {
        Some((before, after)) => format!("{before}\nacknowledge:\n{entry}{after}"),
        None => format!("{text}acknowledge:\n{entry}"),
    };
    std::fs::write(machine, written).expect("acknowledged");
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
            "laptop-desktop/kq7zvx.atomos.yaml",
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
