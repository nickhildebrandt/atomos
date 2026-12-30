// SPDX-License-Identifier: Apache-2.0

//! The rules hold on this repository: every file the rules read, as the
//! working tree has it, breaks none of them. The CI reads the index instead
//! (`atomos_ci::rules`); this test reads what a person has written, before
//! it is staged.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use atomos_conformance::{
    CHANGE_RULES, DEBTS, Day, History, PENDING, RULES, Scope, Step, Tree, change_places, check,
    check_history, settled,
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

/// The repository's working tree, as the index would hold it: what the
/// rules read.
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

/// Verifies: REQ-CI-42. Technique: exhaustive. Oracle: specification.
/// The working tree, as the index would hold it, breaks no rule of any set.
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

/// The Archive Manager's manifest.
const APP: &str = "crates/atomos-archive-manager/Cargo.toml";

/// The workspace's manifest, which names its members.
const WORKSPACE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.toml");

/// The crates, each with its manifest.
const CRATES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../crates");

/// What the rule of the direction between the domains reads of the working
/// tree: the workspace's manifest and every crate's.
fn directed() -> Tree {
    let mut tree = Tree::new();
    tree.insert("Cargo.toml", std::fs::read(WORKSPACE).expect("read"));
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
/// no archive; the refused edge of the engine beside the domain table).
/// The Archive Manager's engine links the formats' writers and cannot link
/// their readers: the domains permit the edges it has, and the edge to
/// `atomos-archive-read`, added to its manifest, is the one finding of the
/// deps stage's rule of the direction that names the engine. Findings about
/// other crates are `the_repository_breaks_none_of_its_rules`'s, not this
/// test's.
#[test]
fn the_archive_manager_s_engine_cannot_link_a_reader_of_an_archive() {
    // Security invariant, class S (decision 0114 as amended 2026-12-20,
    // REQ-SEC-25): the absence of the edge is the property itself, the
    // engine parsing no archive, held by the edge refused beside the
    // domain table and shown by its breaker.
    let rule = RULES
        .iter()
        .find(|rule| rule.id == "C-CRATES-8")
        .expect("the rule of the direction between the domains");
    // The engine's own findings, said at its manifest; the Archive
    // Manager's fence, which reaches the reader through the engine, says
    // its own at the app's.
    let found = |tree: &Tree| -> Vec<String> {
        (rule.check)(tree)
            .iter()
            .map(ToString::to_string)
            .filter(|finding| finding.starts_with(ENGINE))
            .collect()
    };
    let reached = |tree: &Tree| -> bool {
        (rule.check)(tree)
            .iter()
            .map(ToString::to_string)
            .any(|finding| {
                finding.starts_with(APP)
                    && finding.contains(MODEL)
                    && finding.contains("atomos-archive-read")
            })
    };
    let mut tree = directed();
    assert_eq!(found(&tree), Vec::<String>::new());
    assert!(!reached(&tree), "the Archive Manager reaches no reader");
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
            "{ENGINE}:0:0: atomos-archive-manager-model depends on atomos-archive-read (a normal \
             dependency), which a decision refuses whatever the domains permit: the engine \
             parses no archive it must not trust: it writes by the formats' writers, and the \
             archive reader, a confined helper, reads (decisions 0114 and 0139; REQ-SEC-25) \
             (C-CRATES-8, \u{a7}5d, the tree)"
        )]
    );
    assert!(
        reached(&tree),
        "the Archive Manager's fence finds the reader its engine links"
    );
}

/// Verifies: REQ-CI-594. Technique: state-transition. Oracle: invariant.
/// Every debt of a rule that runs is still owed by the repository: a list
/// of debts only shrinks, and the commit that mends a breach takes its row
/// out.
#[test]
fn every_debt_is_still_owed_by_the_repository() {
    let settled: Vec<String> = settled(&repository())
        .iter()
        .map(|debt| format!("{} ({})", debt.subject, debt.row))
        .collect();
    assert!(
        settled.is_empty(),
        "no longer owed, so taken out of its rule's debts: {}",
        settled.join(", ")
    );
}

/// The owner's grant a row stands by, as its column says it.
fn granted(grant: Option<&str>) -> String {
    grant.map_or_else(String::new, |grant| format!("\tgranted: {grant}"))
}

/// `ci/structure-debts.tsv` as the rules of the repository's structure say
/// it: a row for each rule no stage runs yet, `<id> not run`, and one for
/// each breach a rule that runs admits, `<id> <subject>`, each with its
/// last day, its roadmap row, the owner's grant it cites and why.
fn structure_debts() -> String {
    let mut list = String::from(
        "# @generated by `cargo xtask build golden --package atomos-conformance --test repository`\n\
         # from atomos-conformance's rules of the repository's structure: never edited\n\
         # by hand. Each rule written and asserted that no stage runs yet\n\
         # (`atomos_conformance::PENDING`), a check that does not run as a row of\n\
         # ci/skips-allowed.tsv is one, and each breach a rule that runs admits\n\
         # (`atomos_conformance::DEBTS`), with its last day and the roadmap row\n\
         # whose commit switches the rule on or mends the breach (decision 0279,\n\
         # section 5; Q-R33-1). What the list gains against its base commit is the\n\
         # lists' rule C-LISTS-2's (CONTRIBUTING, section 10): a row added, a later\n\
         # day or another roadmap row stands only by the owner's grant, which the\n\
         # rule's own entry cites; a row switched on or mended leaves the rules and\n\
         # the list.\n\
         #\n\
         # Exceptions: each row is a rule of CONTRIBUTING section 5d not held yet,\n\
         # or a breach of one, until its debt ends.\n\
         # kind: exceptions\n\
         # columns:\tsubject\twhy\n",
    );
    for pending in PENDING {
        writeln!(
            list,
            "{} not run\tuntil: {}\trow: {}{}\t{}",
            pending.rule.id,
            pending.until,
            pending.row,
            granted(pending.granted),
            pending.why
        )
        .expect("a String takes every write");
    }
    for (rule, debts) in DEBTS {
        for debt in *debts {
            writeln!(
                list,
                "{rule} {}\tuntil: {}\trow: {}{}\t{}",
                debt.subject,
                debt.until,
                debt.row,
                granted(debt.granted),
                debt.why
            )
            .expect("a String takes every write");
        }
    }
    list
}

/// Golden copy (STD-UNI-05: one source, its copies generated): the list in
/// `ci/` is what the rules of the structure say, written again under
/// `ATOMOS_BLESS=1` (`cargo xtask build golden --package atomos-conformance --test repository`).
/// The oracle is the rules themselves; the lists' rules judge what the list
/// says, its days and rows among it.
/// Verifies: REQ-CI-595, STD-UNI-05. Technique: differential. Oracle: the
/// rules' own entries.
#[test]
fn the_structure_s_debts_are_the_list_the_base_commit_holds_them_by() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/structure-debts.tsv");
    atomos_testkit::golden::held(path, structure_debts());
}
