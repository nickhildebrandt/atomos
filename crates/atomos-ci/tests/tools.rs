// SPDX-License-Identifier: Apache-2.0

//! The one list of the host's tools, `ci/tools.tsv`, as the repository
//! holds it: it reads, its page `docs/host-tools.md` is what it writes, and
//! the two scripts that install from it agree with it -- Vale's version,
//! and the packages `ci/host-setup.sh` reads from the list rather than
//! from a list of its own (decision 0200).
//!
//! `ATOMOS_BLESS=1 cargo test -p atomos-ci --test tools` writes the page
//! again.

use std::path::{Path, PathBuf};

use atomos_ci::model::Stage;
use atomos_ci::tools::{self, Kind, Tool};

/// The list, `tools::LIST` in the repository.
const LIST: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/tools.tsv");

/// The page written from it, `tools::PAGE`.
const PAGE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/host-tools.md");

/// The installer of Vale, which pins its version.
const INSTALL_VALE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/install-vale.sh");

/// The root's part of the setup, `tools::HOST_SETUP`.
const HOST_SETUP: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/host-setup.sh");

#[test]
fn the_paths_read_are_the_library_s() {
    for (path, named) in [
        (LIST, tools::LIST),
        (PAGE, tools::PAGE),
        (HOST_SETUP, tools::HOST_SETUP),
    ] {
        assert!(Path::new(path).ends_with(named), "{path} is not {named}");
    }
}

/// The repository's list, read.
fn listed() -> Vec<Tool> {
    tools::read_file(Path::new(LIST))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// Requirement (decision 0059; archreview r6, R6-1): the mutation stage
/// runs the crates' tests -- cargo-mutants' baseline and every mutant -- so
/// every tool a stage that runs the tests needs, it needs too. Oracle: the
/// repository's own list, row by row.
#[test]
fn the_mutation_stage_needs_every_tool_running_the_tests_needs() {
    let tests: Vec<Tool> = listed()
        .into_iter()
        .filter(|tool| tool.stages.contains(&Stage::Affected))
        .collect();
    assert!(!tests.is_empty(), "no tool the tests need");
    for tool in tests {
        assert!(
            tool.stages.contains(&Stage::Mutation),
            "{} is needed by the tests and not by the mutants",
            tool.name
        );
    }
}

#[test]
fn the_list_reads_and_names_every_kind_a_stage_needs() {
    let tools = listed();
    assert!(tools.len() > 50, "{} rows", tools.len());
    for kind in [
        Kind::Package,
        Kind::Cargo,
        Kind::Program,
        Kind::Device,
        Kind::Setting,
    ] {
        assert!(
            tools.iter().any(|tool| tool.kind == kind),
            "no row of kind {}",
            kind.word()
        );
    }
    for tool in &tools {
        assert!(!tool.stages.is_empty(), "{} names no stage", tool.name);
        assert_eq!(
            tool.version.is_some(),
            matches!(tool.kind, Kind::Cargo | Kind::Program),
            "{}",
            tool.name
        );
    }
    // What every stage needs before anything: Git and Python.
    for name in ["git", "python3"] {
        let row = tools.iter().find(|tool| tool.name == name).expect("listed");
        assert_eq!(
            row.stages.len(),
            Stage::ALL.len(),
            "{name} is every stage's"
        );
    }
}

#[test]
fn the_page_is_what_the_list_writes() {
    let written = tools::page(&listed());
    let path = PathBuf::from(PAGE);
    if std::env::var_os("ATOMOS_BLESS").is_some() {
        std::fs::write(&path, &written).expect("the page written");
    }
    let kept = std::fs::read_to_string(&path).unwrap_or_default();
    assert!(
        kept == written,
        "{} is not what {} writes; write it again with ATOMOS_BLESS=1 cargo test -p atomos-ci --test tools",
        tools::PAGE,
        tools::LIST
    );
}

#[test]
fn vale_is_installed_at_the_version_the_list_pins() {
    let script = std::fs::read_to_string(INSTALL_VALE).expect("read");
    let pinned = script
        .lines()
        .find_map(|line| line.strip_prefix("VERSION="))
        .expect("ci/install-vale.sh pins a version");
    let row = listed()
        .into_iter()
        .find(|tool| tool.name == "vale")
        .expect("vale is listed");
    assert_eq!(row.kind, Kind::Program);
    assert_eq!(row.version.as_deref(), Some(pinned));
}

#[test]
fn the_root_s_script_installs_the_list_s_packages_and_no_list_of_its_own() {
    let script = std::fs::read_to_string(HOST_SETUP).expect("read");
    assert!(
        script.contains(r#"awk -F '\t' '$1 == "package" { print $2 }' "$here/tools.tsv""#),
        "ci/host-setup.sh reads its packages from ci/tools.tsv"
    );
    // No package of the list is installed by a command of the script's own:
    // no line outside its comments names one.
    let commands: Vec<&str> = script
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .collect();
    for tool in listed().iter().filter(|tool| tool.kind == Kind::Package) {
        let named = commands
            .iter()
            .flat_map(|line| line.split(|character: char| character.is_whitespace()))
            .any(|word| word == tool.name);
        assert!(!named, "ci/host-setup.sh names {} itself", tool.name);
    }
}
