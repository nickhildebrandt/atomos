// SPDX-License-Identifier: Apache-2.0

//! The rules hold on this repository: every file the rules read, as the
//! working tree has it, breaks none of them. The CI reads the index instead
//! (`atomos_ci::rules`); this test reads what a person has written, before
//! it is staged.

use std::path::{Path, PathBuf};

use atomos_conformance::registry::page::page;
use atomos_conformance::registry::unknown_verified;
use atomos_conformance::{
    CHANGE_RULES, Day, History, RULES, Scope, Step, Tree, change_places, check, check_history,
};

/// The repository's entries at its root, each named rather than the root,
/// so that a change to one tests this (M0.27). The rules' places are the
/// crates, the fuzz targets, the documents and the lists under `ci/`, and
/// the links rule reads every page and every file a link may point to: an
/// entry this list misses shows as a link to a file that is not there.
const ENTRIES: &[&str] = &[
    concat!(env!("CARGO_MANIFEST_DIR"), "/../../.cargo"),
    concat!(env!("CARGO_MANIFEST_DIR"), "/../../.gitattributes"),
    concat!(env!("CARGO_MANIFEST_DIR"), "/../../.githooks"),
    concat!(env!("CARGO_MANIFEST_DIR"), "/../../.gitignore"),
    concat!(env!("CARGO_MANIFEST_DIR"), "/../../CONTRIBUTING.md"),
    concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.lock"),
    concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.toml"),
    concat!(env!("CARGO_MANIFEST_DIR"), "/../../LICENSE"),
    concat!(env!("CARGO_MANIFEST_DIR"), "/../../LICENSES"),
    concat!(env!("CARGO_MANIFEST_DIR"), "/../../README.md"),
    concat!(env!("CARGO_MANIFEST_DIR"), "/../../SECURITY.md"),
    concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci"),
    concat!(env!("CARGO_MANIFEST_DIR"), "/../../clippy.toml"),
    concat!(env!("CARGO_MANIFEST_DIR"), "/../../crates"),
    concat!(env!("CARGO_MANIFEST_DIR"), "/../../deny.toml"),
    concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs"),
    concat!(env!("CARGO_MANIFEST_DIR"), "/../../engine"),
    concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples"),
    concat!(env!("CARGO_MANIFEST_DIR"), "/../../fuzz"),
    concat!(env!("CARGO_MANIFEST_DIR"), "/../../manual"),
    concat!(env!("CARGO_MANIFEST_DIR"), "/../../packaging"),
    concat!(env!("CARGO_MANIFEST_DIR"), "/../../rust-toolchain.toml"),
    concat!(env!("CARGO_MANIFEST_DIR"), "/../../site"),
];

/// The directories the walk passes over, by their paths from the root:
/// what `.gitignore` keeps out of the repository beneath the entries -- what
/// a fuzzing run leaves.
const UNTRACKED: &[&str] = &[
    "fuzz/artifacts",
    "fuzz/out",
    "fuzz/target",
    "fuzz/target-afl",
];

/// The endings of the files `.gitignore` keeps out wherever they are.
const UNTRACKED_ENDINGS: &[&str] = &[
    ".cpio.zst",
    ".efi",
    ".pdb",
    ".profraw",
    ".rs.bk",
    ".squashfs",
];

/// Every file under `directory`, whose path from the root is `named`, into
/// `tree`.
fn read(named: &str, directory: &Path, tree: &mut Tree) {
    let mut entries: Vec<PathBuf> = std::fs::read_dir(directory)
        .expect("a place the rules read is a directory")
        .map(|entry| entry.expect("an entry").path())
        .collect();
    entries.sort();
    for path in entries {
        let name = format!(
            "{named}/{}",
            path.file_name().expect("an entry's name").to_string_lossy()
        );
        let kind = std::fs::symlink_metadata(&path)
            .expect("an entry's kind")
            .file_type();
        // A link is the tree's as a link, as the index holds it: never
        // followed.
        if kind.is_symlink() {
            tree.insert_link(name);
        } else if kind.is_dir() {
            if !UNTRACKED.contains(&name.as_str()) && !name.ends_with("__pycache__") {
                read(&name, &path, tree);
            }
        } else if !UNTRACKED_ENDINGS
            .iter()
            .any(|ending| name.ends_with(ending))
        {
            tree.insert(name, std::fs::read(&path).expect("read"));
        }
    }
}

/// The repository's working tree, as the index would hold it: every entry
/// at its root.
fn repository() -> Tree {
    let mut tree = Tree::new();
    for entry in ENTRIES {
        let path = Path::new(entry);
        let name = path
            .file_name()
            .expect("an entry has a name")
            .to_string_lossy()
            .into_owned();
        let kind = std::fs::symlink_metadata(path)
            .expect("an entry of the repository")
            .file_type();
        if kind.is_dir() {
            read(&name, path, &mut tree);
        } else {
            tree.insert(name, std::fs::read(path).expect("read"));
        }
    }
    tree
}

/// The working tree, as the index would hold it, breaks no rule of any set.
///
/// Verifies: REQ-CI-42. Technique: exhaustive. Oracle: specification.
#[test]
fn the_repository_breaks_none_of_its_rules() {
    let tree = repository();
    assert!(tree.len() > 20, "the rules read {} file(s)", tree.len());
    assert!(
        tree.under(&["docs/QUESTIONS.md"]).next().is_some(),
        "the indices are read"
    );
    let found: Vec<String> = check(RULES, &tree, Scope::Whole)
        .iter()
        .map(ToString::to_string)
        .collect();
    assert!(found.is_empty(), "{}", found.join("\n"));
}

/// Every id of a rule over one tree or over a change, and every id it says
/// it verifies, is a requirement in force on this repository's pages, or a
/// rule a book of this repository defines.
///
/// Verifies: REQ-CI-592. Technique: exhaustive. Oracle: specification
/// (decision 0279, section 1).
#[test]
fn every_rule_and_what_it_verifies_is_in_force_or_a_book_s() {
    let tree = repository();
    let verified: usize = RULES
        .iter()
        .map(|rule| rule.verifies.len())
        .chain(CHANGE_RULES.iter().map(|rule| rule.verifies.len()))
        .sum();
    assert!(verified > 30, "the rules verify {verified} id(s)");
    let unknown = unknown_verified(&tree);
    assert!(unknown.is_empty(), "{unknown:?}");
}

/// The rules over a change hold on the working tree as its own base -- no
/// list grown against itself, no id dropped -- on the day its earliest debt
/// ends: every list of `ci/` declared, every debt within the horizon and
/// its row unbuilt, every grant a settled question. The day is the tree's
/// own, not the clock's, so that a commit passes this test whenever it is
/// run, as on a bisection; the gate's driver holds the lists to the
/// calendar.
///
/// Verifies: STD-HYG-06
#[test]
fn the_repository_s_lists_break_none_of_their_rules() {
    let tree = repository();
    let days: Vec<Day> = tree
        .under(&["ci/"])
        .flat_map(|(_, text)| {
            String::from_utf8_lossy(text)
                .split('\t')
                .filter_map(|column| column.strip_prefix("until: "))
                .filter_map(|until| Day::written(until.trim_end()))
                .collect::<Vec<_>>()
        })
        .collect();
    assert!(change_places(CHANGE_RULES).contains(&"ci/"));
    let today = days
        .into_iter()
        .min()
        .unwrap_or_else(|| Day::from_unix_days(0));
    let base = Step {
        name: "the working tree".to_owned(),
        tree,
    };
    let history = History {
        start: Some(base.clone()),
        base,
        steps: Vec::new(),
        today,
        based: std::collections::BTreeSet::new(),
    };
    let found: Vec<String> = check_history(CHANGE_RULES, &history)
        .findings
        .iter()
        .map(ToString::to_string)
        .collect();
    assert!(found.is_empty(), "{}", found.join("\n"));
}

/// The Archive Manager's engine.
const MODEL: &str = "atomos-archive-manager-model";

/// The manifest of the Archive Manager's engine, from the root.
const ENGINE: &str = "crates/atomos-archive-manager-model/Cargo.toml";

/// The workspace's manifest, which names its members.
const WORKSPACE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.toml");

/// The table of section 5's direction.
const DIRECTION: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../ci/dependency-direction.tsv"
);

/// The crates, each with its manifest.
const CRATES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../crates");

/// What the rule of section 5's direction reads of the working tree: the
/// workspace's manifest, every crate's and the direction table.
fn directed() -> Tree {
    let mut tree = Tree::new();
    for (place, path) in [
        ("Cargo.toml", WORKSPACE),
        ("ci/dependency-direction.tsv", DIRECTION),
    ] {
        tree.insert(place, std::fs::read(path).expect("read"));
    }
    // Every crate's, wherever it lies (`atomos_testkit::workspace`), at its
    // path from the root.
    let crates = Path::new(CRATES);
    for directory in
        atomos_testkit::workspace::crate_directories(crates).expect("the crates' directory")
    {
        let within = directory.strip_prefix(crates).expect("beneath crates/");
        tree.insert(
            format!("crates/{}/Cargo.toml", within.display()),
            std::fs::read(directory.join("Cargo.toml")).expect("read"),
        );
    }
    tree
}

/// Verifies: REQ-SEC-25, REQ-CI-38. Technique: fault-injection. Oracle:
/// specification (decision 0114 as amended 2026-12-20 and decision 0135 as
/// amended 2026-12-24: the engine writes by the formats' writers and parses
/// no archive; `ci/dependency-direction.tsv`'s row of the engine).
/// The Archive Manager's engine links the formats' writers and cannot link
/// their readers: the table permits the one edge it has, and the edge to
/// `atomos-archive-read`, added to its manifest, is the one finding of the
/// deps stage's rule of section 5 that names the engine. Findings about
/// other crates are `the_repository_breaks_none_of_its_rules`'s, not this
/// test's.
#[test]
fn the_archive_manager_s_engine_cannot_link_a_reader_of_an_archive() {
    // Security invariant, class S (decision 0114 as amended 2026-12-20,
    // REQ-SEC-25): the absence of the edge is the property itself, the
    // engine parsing no archive, held by the construction the table makes
    // and shown by its breaker.
    let rule = RULES
        .iter()
        .find(|rule| rule.id == "C-CRATES-2")
        .expect("the rule of section 5's direction, C-CRATES-2");
    let found = |tree: &Tree| -> Vec<String> {
        (rule.check)(tree)
            .iter()
            .map(ToString::to_string)
            .filter(|finding| finding.contains(MODEL))
            .collect()
    };
    let mut tree = directed();
    assert_eq!(found(&tree), Vec::<String>::new());
    let manifest = String::from_utf8(tree.file(ENGINE).expect("the engine's manifest").to_vec())
        .expect("UTF-8");
    assert!(
        manifest.contains("\natomos-archive = { workspace = true }\n"),
        "the engine writes by the formats' writers"
    );
    let linked = manifest.replacen(
        "[dependencies]\n",
        "[dependencies]\natomos-archive-read = { workspace = true }\n",
        1,
    );
    tree.insert(ENGINE, linked);
    assert_eq!(
        found(&tree),
        [format!(
            "{ENGINE}:0:0: atomos-archive-manager-model depends on atomos-archive-read, which \
             \u{a7}5 does not permit (a normal dependency): invert the dependency, or move the \
             shared type down into a crate both may see (C-CRATES-2)"
        )]
    );
}

/// The page of the standards, the rules and their checks is the one the
/// registry generates from this repository, held as its golden
/// (`ATOMOS_BLESS=1` writes it again, for its diff to be read).
///
/// Verifies: REQ-CI-592. Technique: exhaustive. Oracle: specification
/// (decision 0279, section 1: `docs/standards.md` is generated from the
/// three levels, held by a golden test).
#[test]
fn the_standards_page_is_the_one_the_registry_generates() {
    atomos_testkit::golden::held(
        concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/standards.md"),
        page(&repository()),
    );
}
