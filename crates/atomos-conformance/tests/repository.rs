// SPDX-License-Identifier: Apache-2.0

//! The rules hold on this repository: every file the rules read, as the
//! working tree has it, breaks none of them. The CI reads the index instead
//! (`atomos_ci::rules`); this test reads what a person has written, before
//! it is staged.

use std::path::{Path, PathBuf};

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

/// The lists the rules over a change read, named rather than the
/// repository's root, so that a change to a list tests this (M0.27).
const LISTS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci");

/// The roadmap, whose rows end the lists' debts.
const ROADMAP: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../docs/planning/roadmap.md"
);

/// The owner's questions, whose settled answers are the lists' grants.
const QUESTIONS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/QUESTIONS.md");

/// The specification's index, whose table of levels decides the row that
/// carries each surviving mutant.
const LEVELS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../docs/specification/README.md"
);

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
    walk(named, directory, &mut |name, path, link| {
        if link {
            tree.insert_link(name);
        } else {
            tree.insert(name, std::fs::read(path).expect("read"));
        }
    });
}

/// Each file and link under `directory`, whose path from the root is
/// `named`, handed to `found` by its path from the root, where it is, and
/// whether it is a link -- what `.gitignore` keeps out passed over, as the
/// index would list the rest.
fn walk(named: &str, directory: &Path, found: &mut dyn FnMut(String, &Path, bool)) {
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
            found(name, &path, true);
        } else if kind.is_dir() {
            if !UNTRACKED.contains(&name.as_str()) && !name.ends_with("__pycache__") {
                walk(&name, &path, found);
            }
        } else if !UNTRACKED_ENDINGS
            .iter()
            .any(|ending| name.ends_with(ending))
        {
            found(name, &path, false);
        }
    }
}

/// Verifies: REQ-CI-42. Technique: exhaustive. Oracle: specification.
/// The working tree, as the index would hold it, breaks no rule of any set.
#[test]
fn the_repository_breaks_none_of_its_rules() {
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

/// The rules over a change hold on the working tree as its own base -- no
/// list grown against itself -- on the day its earliest debt ends: every
/// list of `ci/` declared, every debt within the horizon and its row
/// unbuilt, every grant a settled question. The day is the tree's own, not
/// the clock's, so that a commit passes this test whenever it is run, as on
/// a bisection; the gate's driver holds the lists to the calendar. Every
/// path of the working tree is handed beside them by its name, as the
/// driver lists the index, for a place the rules read no file of -- the
/// `README.md` a quarantined job of the whole workspace may measure.
/// Verifies: STD-HYG-06
#[test]
fn the_repository_s_lists_break_none_of_their_rules() {
    let mut tree = Tree::new();
    let lists = PathBuf::from(LISTS);
    let mut days = Vec::new();
    for entry in std::fs::read_dir(&lists).expect("the lists' directory") {
        let path = entry.expect("an entry").path();
        if path.is_file() {
            let name = path.file_name().expect("a name").to_string_lossy();
            let text = std::fs::read(&path).expect("read");
            days.extend(
                String::from_utf8_lossy(&text)
                    .split('\t')
                    .filter_map(|column| column.strip_prefix("until: "))
                    .filter_map(|until| Day::written(until.trim_end())),
            );
            tree.insert(format!("ci/{name}"), text);
        }
    }
    for (place, path) in [
        ("docs/planning/roadmap.md", ROADMAP),
        ("docs/QUESTIONS.md", QUESTIONS),
        ("docs/specification/README.md", LEVELS),
    ] {
        tree.insert(place, std::fs::read(path).expect("read"));
    }
    assert!(change_places(CHANGE_RULES).contains(&"ci/"));
    let today = days
        .into_iter()
        .min()
        .unwrap_or_else(|| Day::from_unix_days(0));
    let base = Step {
        name: "the working tree".to_owned(),
        tree,
    };
    let mut paths = std::collections::BTreeSet::new();
    for entry in ENTRIES {
        let path = Path::new(entry);
        let name = path
            .file_name()
            .expect("an entry has a name")
            .to_string_lossy()
            .into_owned();
        if path.is_dir() {
            walk(&name, path, &mut |name, _, _| {
                paths.insert(name);
            });
        } else {
            paths.insert(name);
        }
    }
    assert!(paths.contains("README.md"), "every path is listed");
    let history = History {
        start: Some(base.clone()),
        base,
        steps: Vec::new(),
        today,
        based: std::collections::BTreeSet::new(),
        paths: Some(paths),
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
        .find(|rule| rule.paragraph == "\u{a7}5 direction")
        .expect("the rule of section 5's direction");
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
             shared type down into a crate both may see (C-CRATES-2, \u{a7}5 direction)"
        )]
    );
}

/// What C-TECHNOLOGIES-1 reads beside the manifests, each at its place
/// beneath the root and its path: the technology table, the debts beside
/// it, the owner table, the lock, the register of technology choices and
/// the fuzz project's manifest.
const TECHNOLOGY_LISTS: [(&str, &str); 6] = [
    (
        "ci/technologies.tsv",
        concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/technologies.tsv"),
    ),
    (
        "ci/technology-dependents.tsv",
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../ci/technology-dependents.tsv"
        ),
    ),
    (
        "ci/owners.tsv",
        concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/owners.tsv"),
    ),
    (
        "Cargo.lock",
        concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.lock"),
    ),
    (
        "docs/planning/performance.md",
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/planning/performance.md"
        ),
    ),
    (
        "fuzz/Cargo.toml",
        concat!(env!("CARGO_MANIFEST_DIR"), "/../../fuzz/Cargo.toml"),
    ),
];

/// The row of the technology table whose owner is the one wrapper of the
/// kernel's system calls.
const KERNEL_INTERFACE: &str = "the kernel's interface\tatomos-syscall\t";

/// What C-TECHNOLOGIES-1 reads of the working tree: every manifest
/// ([`directed`]), the lock, the technology table with its debts, the owner
/// table, the register of technology choices and the fuzz project's
/// manifest.
fn technological() -> Tree {
    let mut tree = directed();
    for (place, path) in TECHNOLOGY_LISTS {
        tree.insert(place, std::fs::read(path).expect("read"));
    }
    tree
}

/// Verifies: REQ-SYSCALL-14. Technique: fault-injection. Oracle:
/// specification (decision 0125: never a second crate of system calls; decision 0090 as
/// superseded by 0125 on 2026-12-23: `SO_BINDTODEVICE` through
/// atomos-syscall, socket2 gone; the row "the kernel's interface" of
/// `ci/technologies.tsv`, `replaced: nix,rustix,socket2`).
/// No member depends on a second wrapper of the kernel's system calls: the
/// tree depends on none, and a dependency on socket2, rustix or nix planted
/// in atomos-testd's manifest -- the crate decision 0090 once let take
/// socket2 -- is each the one finding of C-TECHNOLOGIES-1 that names it,
/// at the row that replaces it. Beneath the members, in the graph Cargo
/// resolves, the same row's refusals let rustix in only beneath the foreign
/// crates the row names and socket2 and nix beneath none: cargo-deny's
/// `wrappers` the `deps` stage holds the lock to.
#[test]
fn no_member_depends_on_a_second_wrapper_of_the_kernel_s_system_calls() {
    // Security invariant, class S (decision 0125, REQ-SYSCALL-14): one
    // crate says `unsafe` for the kernel, so a second wrapper is the absence
    // the property is; held by the table's construction, shown by its
    // breaker.
    let rules: Vec<_> = RULES
        .iter()
        .filter(|rule| rule.id == "C-TECHNOLOGIES-1")
        .collect();
    assert!(!rules.is_empty(), "C-TECHNOLOGIES-1 is a rule of the set");
    let found = |tree: &Tree, package: &str| -> Vec<(String, usize, String)> {
        rules
            .iter()
            .flat_map(|rule| (rule.check)(tree))
            .filter(|finding| finding.message.contains(package))
            .map(|finding| (finding.path, finding.line, finding.message))
            .collect()
    };
    let mut tree = technological();
    let table = String::from_utf8(
        tree.file("ci/technologies.tsv")
            .expect("the technology table")
            .to_vec(),
    )
    .expect("UTF-8");
    let row = 1 + table
        .lines()
        .position(|line| line.starts_with(KERNEL_INTERFACE))
        .expect("the row of the kernel's interface");
    let manifest = "crates/atomos-testd/Cargo.toml";
    let written =
        String::from_utf8(tree.file(manifest).expect("testd's manifest").to_vec()).expect("UTF-8");
    for package in ["socket2", "rustix", "nix"] {
        assert_eq!(found(&tree, package), Vec::new(), "{package} on the tree");
        let planted = written.replacen(
            "[dependencies]\n",
            &format!("[dependencies]\n{package} = \"1\"\n"),
            1,
        );
        assert_ne!(
            planted, written,
            "testd's manifest has a [dependencies] table"
        );
        tree.insert(manifest, planted);
        assert_eq!(
            found(&tree, package),
            [(
                "ci/technologies.tsv".to_owned(),
                row,
                format!(
                    "names {package}, on which atomos-testd depends: the kernel's interface is \
                     atomos-syscall's alone, so atomos-testd takes it from atomos-syscall -- or \
                     owes it, a row of ci/technology-dependents.tsv"
                ),
            )],
            "{package} planted"
        );
        tree.insert(manifest, written.clone());
    }
    let text =
        |place: &str| String::from_utf8(tree.file(place).expect("a list").to_vec()).expect("UTF-8");
    let lock = text("Cargo.lock");
    let (refusals, unread) = atomos_conformance::technologies::refusals(
        &text("ci/technologies.tsv"),
        &text("ci/technology-dependents.tsv"),
        Some(&lock),
    );
    let unread: Vec<String> = unread.iter().map(ToString::to_string).collect();
    assert_eq!(unread, Vec::<String>::new(), "the lists read");
    let wrappers = |package: &str| {
        refusals
            .iter()
            .find(|refusal| refusal.item == package)
            .map(|refusal| refusal.owners.clone())
    };
    assert_eq!(wrappers("socket2"), Some(Vec::new()));
    assert_eq!(wrappers("nix"), Some(Vec::new()));
    assert_eq!(
        wrappers("rustix"),
        Some(
            ["tempfile", "wayland-backend", "wayland-client"]
                .map(str::to_owned)
                .to_vec()
        )
    );
}
