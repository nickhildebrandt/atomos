// SPDX-License-Identifier: Apache-2.0

//! The tests of the manifests' rules: apart from it so that each file stays
//! within CONTRIBUTING.md 5d rule 10's 3,000 lines.

#![cfg(test)]

use proptest::prelude::*;

use super::{
    CRATE_TABLE, MANIFEST_SHAPE, ROOT, Reached, WORKSPACE_VERSIONS, compatibility,
    crate_directories, crate_manifests, dependencies_in_order, headers, makes_the_kits_application,
    matches, names, row,
};
use crate::Tree;
use crate::workspace_names::WORKSPACE_NAMES;

/// Verifies: roadmap M3.82. Technique: partition (a flat crate, a
/// crate under a flat domain, under a group of crates and under a
/// component; a fixture's manifest under a crate's tests; a manifest
/// outside the crates). Oracle: specification (a crate's manifest is
/// directly in its directory, which is its place and its folder).
/// The crates' manifests and directories are read alike before the
/// move and after it, a fixture's manifest no crate's.
#[test]
fn the_crates_are_found_by_their_manifests_in_either_tree() {
    let mut tree = Tree::new();
    for path in [
        "Cargo.toml",
        "crates/atomos-a/Cargo.toml",
        "crates/atomos-a/tests/fixtures/x/Cargo.toml",
        "crates/foundation/atomos-b/Cargo.toml",
        "crates/desktop/libraries/atomos-c/Cargo.toml",
        "crates/desktop/apps/clocks/atomos-d/Cargo.toml",
        "crates/desktop/apps/clocks/atomos-d/src/lib.rs",
        "fuzz/Cargo.toml",
    ] {
        tree.insert(path, "");
    }
    assert_eq!(
        crate_manifests(&tree),
        [
            "crates/atomos-a/Cargo.toml",
            "crates/desktop/apps/clocks/atomos-d/Cargo.toml",
            "crates/desktop/libraries/atomos-c/Cargo.toml",
            "crates/foundation/atomos-b/Cargo.toml",
        ]
    );
    let directories: Vec<(&str, &str)> = crate_directories(&tree).into_iter().collect();
    assert_eq!(
        directories,
        [
            ("atomos-a", "crates/atomos-a"),
            ("atomos-b", "crates/foundation/atomos-b"),
            ("atomos-c", "crates/desktop/libraries/atomos-c"),
            ("atomos-d", "crates/desktop/apps/clocks/atomos-d"),
        ]
    );
}

/// How far the start of a member reaches toward the kit's application:
/// its manifest's tables `tables` after `[package]`, and its files
/// `files`, each a path below the member and its text.
fn reached(tables: &str, files: &[(&str, &str)]) -> Reached {
    let manifest = format!("[package]\nname = \"atomos-a\"\n{tables}");
    let mut tree = Tree::new();
    tree.insert("crates/atomos-a/Cargo.toml", manifest.clone());
    for (path, text) in files {
        tree.insert(format!("crates/atomos-a/{path}"), *text);
    }
    let read: toml::Table = manifest.parse().expect("a manifest");
    makes_the_kits_application(&tree, "crates/atomos-a/Cargo.toml", &read)
}

/// A module of the member's library that declares the kit's program as
/// `program` declares it, and whose `run` does `body`.
fn module(program: &str, body: &str) -> String {
    format!("{program}\n\npub fn run() -> glib::ExitCode {{\n    {body}\n}}\n")
}

/// The kit's program, written out by the kit's path.
const WRITTEN_OUT: &str = "pub static PROGRAM: atomos_desktop_kit::program::Program = Program {};";

#[test]
fn a_program_s_start_is_followed_by_its_library_s_name_and_each_program_it_builds() {
    // Partition of where the programs and the library's name come
    // from: `[lib]`'s name and `[[bin]]`'s paths, read; an item before
    // `main`; the kit's program and application by the kit's whole
    // path. Oracle: the kit's call is reached.
    let made = module(
        WRITTEN_OUT,
        "atomos_desktop_kit::program::application(&PROGRAM, flags())",
    );
    assert_eq!(
        reached(
            "\n[lib]\nname = \"alib\"\n\n[[bin]]\nname = \"one\"\npath = \"src/one.rs\"\n",
            &[
                (
                    "src/one.rs",
                    "use std::process;\n\nfn main() -> glib::ExitCode {\n    alib::made::run()\n}\n",
                ),
                ("src/made.rs", &made),
            ],
        ),
        Reached::Kit
    );
    // A second program, whose file is not there, is not followed: the
    // member's start is not read as the kit's.
    assert_eq!(
        reached(
            "\n[lib]\nname = \"alib\"\n\n[[bin]]\nname = \"one\"\npath = \"src/one.rs\"\n\n[[bin]]\nname = \"two\"\npath = \"src/two.rs\"\n",
            &[
                (
                    "src/one.rs",
                    "fn main() -> glib::ExitCode {\n    alib::made::run()\n}\n",
                ),
                ("src/made.rs", &made),
            ],
        ),
        Reached::Not
    );
}

#[test]
fn a_main_that_ends_in_no_call_of_a_library_s_module_reaches_nothing() {
    // Partition of the ends of `main` the rule does not follow: a
    // method's call, a call of no path, a function of one name alone,
    // another crate's, the library's own root, and a module that has
    // no function of the name. Oracle: none reaches the kit, though
    // the module would.
    let made = module(
        WRITTEN_OUT,
        "atomos_desktop_kit::program::application(&PROGRAM, flags())",
    );
    for ends in [
        "PROGRAM.run()",
        "(atomos_a::made::run)()",
        "run()",
        "other::made::run()",
        "atomos_a::run()",
        "atomos_a::made::absent()",
    ] {
        let main = format!("fn main() -> glib::ExitCode {{\n    {ends}\n}}\n");
        assert_eq!(
            reached("", &[("src/main.rs", &main), ("src/made.rs", &made)]),
            Reached::Not,
            "{ends}"
        );
    }
}

#[test]
fn a_call_of_application_counts_only_with_the_kit_s_static_by_the_kit_s_path() {
    // Partition of what a call named `application` holds: a module
    // three deep that is not the kit's; a static handed by value; a
    // reference to no static's name; a static whose type is a
    // reference; one whose `Program` is written out by another
    // module's path; a static of `Program` that no `use` brings in;
    // one a glob brings in; a call of no path in the body. Oracle:
    // none is the kit's call.
    let main = "fn main() -> glib::ExitCode {\n    atomos_a::made::run()\n}\n";
    for (program, body) in [
        (
            WRITTEN_OUT,
            "other::kit::program::application(&PROGRAM, flags())",
        ),
        (
            WRITTEN_OUT,
            "atomos_desktop_kit::program::application(PROGRAM, flags())",
        ),
        (
            WRITTEN_OUT,
            "atomos_desktop_kit::program::application(&program(), flags())",
        ),
        (
            "pub static PROGRAM: &atomos_desktop_kit::program::Program = &Program {};",
            "atomos_desktop_kit::program::application(&PROGRAM, flags())",
        ),
        (
            "pub static PROGRAM: other::program::Program = Program {};",
            "atomos_desktop_kit::program::application(&PROGRAM, flags())",
        ),
        (
            "pub static PROGRAM: Program = Program {};",
            "atomos_desktop_kit::program::application(&PROGRAM, flags())",
        ),
        (
            "use atomos_desktop_kit::program::*;\n\npub static PROGRAM: Program = Program {};",
            "atomos_desktop_kit::program::application(&PROGRAM, flags())",
        ),
        (WRITTEN_OUT, "(make)(&PROGRAM)"),
    ] {
        assert_eq!(
            reached(
                "",
                &[
                    ("src/main.rs", main),
                    ("src/made.rs", &module(program, body))
                ]
            ),
            Reached::Not,
            "{program} {body}"
        );
    }
}

#[test]
fn a_start_followed_to_its_bound_that_calls_nothing_more_reaches_nothing() {
    // Boundary: the last function the rule follows calls no function
    // of its own -- the rule has read all, and the program does not
    // reach the kit (`Not`), where one that calls more is `Limit`.
    let chain = "pub fn run() -> glib::ExitCode {\n    one()\n}\n\nfn one() {\n    two()\n}\n\nfn two() {\n    three()\n}\n\nfn three() {\n    four()\n}\n\nfn four() {\n    std::process::exit(0)\n}\n";
    assert_eq!(
        reached(
            "",
            &[
                (
                    "src/main.rs",
                    "fn main() -> glib::ExitCode {\n    atomos_a::made::run()\n}\n"
                ),
                ("src/made.rs", chain),
            ]
        ),
        Reached::Not
    );
}

#[test]
fn a_manifest_that_is_no_toml_is_one_finding_of_section_five() {
    // One finding per cause: §5 reads every member's manifest and says
    // one that is no TOML; §5d.1, §5d.2, C-WORKSPACE-1 and C-DEPS-1
    // pass over it. Oracle: each rule's first passing tree, a broken
    // member added.
    for rule in [
        WORKSPACE_VERSIONS,
        MANIFEST_SHAPE,
        WORKSPACE_NAMES,
        crate::dependencies::RULE,
    ] {
        let mut tree: Tree = rule.passers[0].tree();
        tree.insert("crates/atomos-broken/Cargo.toml", "[package\n");
        let found = (rule.check)(&tree);
        assert_eq!(found, Vec::new(), "{}", rule.id);
    }
}

#[test]
fn a_fuzz_lock_beside_no_workspace_lock_is_one_finding() {
    // Boundary: the fuzz targets' lock there, the workspace's not.
    // Oracle: §10 -- a place a check reads that is not there fails it.
    let mut tree = Tree::new();
    tree.insert(super::FUZZ_MANIFEST.0, super::FUZZ_MANIFEST.1);
    tree.insert(super::FUZZ_LOCK, super::LOCK_SYN_201);
    let found = super::fuzz_lock(&tree);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].path, super::LOCK);
    assert_eq!(found[0].message, "Cargo.lock is not there");
}

#[test]
fn a_root_manifest_that_is_no_toml_is_said_by_section_five_alone() {
    // One finding per cause: a root manifest that is no TOML is §5's
    // finding; C-WORKSPACE-1 and C-DEPS-1, which read the members it
    // names, say nothing. Oracle: each rule's first passing tree, the
    // root broken.
    for rule in [WORKSPACE_NAMES, crate::dependencies::RULE] {
        let mut tree: Tree = rule.passers[0].tree();
        tree.insert(ROOT, "[workspace\n");
        let found = (rule.check)(&tree);
        assert_eq!(found, Vec::new(), "{}", rule.paragraph);
    }
}

#[test]
fn a_member_of_no_atomos_name_is_said_by_c_workspace_1_alone() {
    // One finding per cause: §5's table has no row for a name it
    // cannot carry; C-WORKSPACE-1 says the name. Oracle: the table's
    // passing tree with a member named outside atomos.
    let mut tree: Tree = CRATE_TABLE.passers[0].tree();
    let root = String::from_utf8_lossy(tree.file(ROOT).expect("a root"))
        .replace("members = [", "members = [\"crates/other\", ");
    tree.insert(ROOT, root.as_bytes());
    tree.insert("crates/other/Cargo.toml", "[package]\nname = \"other\"\n");
    assert_eq!((CRATE_TABLE.check)(&tree), Vec::new());
    let named = (WORKSPACE_NAMES.check)(&tree);
    assert_eq!(named.len(), 1, "{named:?}");
}

#[test]
fn a_row_has_one_shape() {
    // Partition: a row; a row without its closing bar; a name that is
    // no atomos crate's; an empty word in the name.
    assert_eq!(
        row("| `atomos-a-b2` | It does | this |"),
        Some(("atomos-a-b2", "It does | this"))
    );
    assert_eq!(row("| `atomos-a` | Two"), None);
    assert_eq!(row("| `serde` | Two |"), None);
    assert_eq!(row("| `atomos--a` | Two |"), None);
    assert_eq!(row("| `atomos-A` | Two |"), None);
    assert_eq!(row("| `atomos-a` |"), None);
}

#[test]
fn compatible_versions_are_cargo_s() {
    // Boundary: the major, the minor below 1.0, the patch below 0.1, as
    // the Cargo book's SemVer compatibility says.
    assert_eq!(compatibility("2.0.1"), compatibility("2.9.0"));
    assert_ne!(compatibility("0.4.1"), compatibility("0.5.0"));
    assert_eq!(compatibility("0.4.1"), compatibility("0.4.9"));
    assert_ne!(compatibility("0.0.1"), compatibility("0.0.2"));
    assert_eq!(compatibility("1.2.3+spec-1.1.0"), compatibility("1.0.0"));
    assert_eq!(compatibility("1.2"), None);
    assert_eq!(compatibility("x.1.2"), None);
    assert_eq!(compatibility("1.2.x"), None);
}

/// Verifies: CONTRIBUTING §5d rule 2 (dependency order). Technique:
/// partition -- a manifest out of order, in order, not there and no
/// TOML. Oracle: specification (the order of names; a manifest the
/// rule cannot read is §5's one finding, not this one's).
#[test]
fn dependencies_are_found_out_of_order_only_in_a_manifest_read() {
    let manifest = "crates/atomos-a/Cargo.toml";
    let found = |text: Option<&str>| {
        let mut tree = Tree::new();
        if let Some(text) = text {
            tree.insert(manifest, text);
        }
        let mut found = Vec::new();
        dependencies_in_order(&tree, manifest, &mut found);
        found
            .iter()
            .map(|finding| (finding.line, finding.message.clone()))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        found(Some("[dependencies]\nb = \"1\"\na = \"1\"\n")),
        [(3, "[dependencies] lists a after b, out of order".to_owned())]
    );
    assert_eq!(found(Some("[dependencies]\na = \"1\"\nb = \"1\"\n")), []);
    assert_eq!(found(None), []);
    assert_eq!(found(Some("[dependencies\n")), []);
}

#[test]
fn headers_are_read_as_toml_writes_them() {
    assert_eq!(
        headers(
            "[package]\nname = 1\n[[bin]] # why\n[ lints ]x\n[]\n[a]]\n[\"b#\"]\n\
             [dependencies] # see [workspace]\n[\"a]b\\\"]\" ]\n['c]'.d]\n[[e]]x\n[f[g]\n[[]]\n"
        ),
        [
            ("package".to_owned(), 1),
            ("[bin]".to_owned(), 3),
            ("\"b#\"".to_owned(), 7),
            ("dependencies".to_owned(), 8),
            ("\"a]b\\\"]\" ".to_owned(), 9),
            ("'c]'.d".to_owned(), 10)
        ]
    );
}

#[test]
fn a_pattern_matches_one_directory_s_name() {
    assert!(matches("atomos-*", "atomos-a"));
    assert!(matches("*", ""));
    assert!(matches("a*b*c", "aXbYc"));
    assert!(!matches("a*b", "ac"));
    assert!(!matches("x", "y"));
    // Back to the last star: a first cut that fails is not the end.
    assert!(matches("a*ab", "aaab"));
    assert!(!matches("a*b*", "aaa"));
    // Many stars, a name that never matches: answered, not searched.
    let stars = "*a".repeat(40);
    assert!(!matches(&stars, &"a".repeat(39)));
}

#[test]
fn a_word_is_named_with_no_word_beside_it() {
    assert!(names("uses syn.", "syn"));
    assert!(names("syn", "syn"));
    assert!(!names("synapse", "syn"));
    assert!(!names("my-syn", "syn"));
    assert!(names("my syn and synapse", "syn"));
}

/// What each breaker must be found for, by the rule's id and the
/// breaker's name: where `ci/legacy.sh` had a breaker of the same
/// tree, the words its BREAKERS row expected, so that the port finds
/// what the script found (decision 0200's differential).
const EXPECTED: &[(&str, &str, &str)] = &[
    (
        "C-CRATES-1",
        "a member without its row",
        "atomos-beta, a member of the workspace (crates/atomos-beta), has no row in the table of §5",
    ),
    (
        "C-CRATES-1",
        "a row of no member",
        "the table of §5 has a row for atomos-gamma, which is no member of the workspace",
    ),
    (
        "C-CRATES-1",
        "a member's row twice",
        "the table of §5 has 2 rows for atomos-alpha",
    ),
    (
        "C-CRATES-1",
        "a crate under crates/ that is no member",
        "crates/atomos-gamma holds a crate that is no member of the workspace",
    ),
    (
        "C-CRATES-1",
        "a member renamed in its manifest",
        "atomos-beta-renamed, a member of the workspace (crates/atomos-beta), has no row in the table of §5",
    ),
    (
        "C-CRATES-1",
        "a line of the table in another shape",
        "a line of the table of §5 is no row of the form",
    ),
    (
        "C-CRATES-1",
        "a member that holds no manifest",
        "the workspace names the member crates/atomos-beta, which holds no Cargo.toml",
    ),
    (
        "C-CRATES-1",
        "the table moved out of §5",
        "CONTRIBUTING.md has no §5, whose table lists every crate",
    ),
    (
        "C-CRATES-1",
        "no book at all",
        "CONTRIBUTING.md is not there",
    ),
    (
        "C-CRATES-1",
        "a root manifest that is no TOML",
        "Cargo.toml is no TOML",
    ),
    (
        "C-CRATES-1",
        "a member's manifest that names no package",
        "crates/atomos-beta/Cargo.toml names no package",
    ),
    (
        "C-CRATES-1",
        "a member's manifest that is no TOML",
        "crates/atomos-beta/Cargo.toml is no TOML",
    ),
    (
        "C-CRATES-1",
        "a pattern of members that names no directory",
        "the workspace names the member tools/*, which holds no Cargo.toml",
    ),
    (
        "C-CRATES-2",
        "an edge the table does not permit, renamed by the workspace",
        "atomos-gettext depends on atomos-textdomain, which §5 does not permit",
    ),
    (
        "C-CRATES-2",
        "an edge of a build script the table does not permit",
        "atomos-gettext depends on atomos-textdomain, which §5 does not permit (a build \
         dependency)",
    ),
    (
        "C-CRATES-2",
        "an edge declared for a target alone, which the shell's parser let through (D6)",
        "atomos-gettext depends on atomos-textdomain, which §5 does not permit",
    ),
    (
        "C-CRATES-2",
        "an edge renamed in the crate's own manifest, which the shell's parser let through \
         (D6)",
        "atomos-gettext depends on atomos-textdomain, which §5 does not permit",
    ),
    (
        "C-CRATES-2",
        "the harness and the revision linked by a build",
        "atomos-a depends on atomos-testkit, which §5 does not permit",
    ),
    (
        "C-CRATES-2",
        "a member that is no row, a row that is no member, a row twice and a line that is no \
         row",
        "names atomos-gone, which is no member of the workspace",
    ),
    (
        "C-CRATES-2",
        "the table moved away",
        "is not in the index, so nothing says which way the crates may depend",
    ),
    (
        "C-CRATES-2",
        "a crate that links the login daemon's binding of Linux-PAM, which its row permits",
        "atomos-keyring depends on atomos-pam (a normal dependency), whose library \
         atomos-login alone links, whatever a row permits",
    ),
    (
        "C-CRATES-2",
        "a table whose header declares other columns",
        "declares the columns `crate [uses:] why`, where its reader reads `crate [links:] \
         [unreached:] why`",
    ),
    (
        "C-CRATES-2",
        "the configuration reaching a program's loader through the program's crate, which its \
         row says it never reaches",
        "atomos-config reaches atomos-ingress through atomos-config -> atomos-lease-names -> \
         atomos-ingress, which its row says no build of it reaches",
    ),
    (
        "C-CRATES-2",
        "a row that says its crate never reaches a crate that is no member",
        "says atomos-config never reaches atomos-ingres, which is no member of the workspace",
    ),
    (
        "C-CRATES-2",
        "a row of a crate that is no member, saying what its builds never reach",
        "names atomos-gone, which is no member of the workspace",
    ),
    (
        "C-DEPS-3",
        "a crate that links a program's library in its build",
        "atomos-a links the library of the program atomos-b (a normal dependency)",
    ),
    (
        "C-DEPS-3",
        "a program's library linked by its build script alone",
        "atomos-a links the library of the program atomos-b (a build dependency)",
    ),
    (
        "C-DEPS-3",
        "a program's library linked for a target alone",
        "atomos-a links the library of the program atomos-b (a normal dependency)",
    ),
    (
        "C-DEPS-3",
        "a program's library linked under another name",
        "atomos-a links the library of the program atomos-b (a normal dependency)",
    ),
    (
        "C-DEPS-3",
        "a program's library linked by another crate's tests alone",
        "atomos-a links the library of the program atomos-b (a development dependency)",
    ),
    (
        "C-DEPS-3",
        "a program's library linked by another crate's tests for a target alone",
        "atomos-a links the library of the program atomos-b (a development dependency)",
    ),
    (
        "C-DEPS-3",
        "a debt whose edge is gone",
        "lists atomos-a linking atomos-b, which none of its targets does now",
    ),
    (
        "C-DEPS-3",
        "the list moved away",
        "is no file of the tree, and the rule reads its exceptions there",
    ),
    (
        "C-CRATES-4",
        "the cache epochs' crate linked by a crate a shipped program links, renamed by the \
         workspace",
        "atomos-engine links atomos-epoch under [dependencies], and a release ships it",
    ),
    (
        "C-CRATES-4",
        "the reader of the workspace linked by a target's dependencies",
        "(atomos-cli -> atomos-engine -> atomos-cargo-workspace)",
    ),
    (
        "C-CRATES-4",
        "TOML's reading linked by a crate a shipped program links",
        "atomos-engine links toml under [dependencies], and a release ships it",
    ),
    (
        "C-CRATES-4",
        "the PDF interpreter linked by a crate a shipped program links before M22.402",
        "atomos-engine links atomos-pdf-interpret under [dependencies], and a release ships it",
    ),
    (
        "C-CRATES-4",
        "a release set that is not there",
        "is not in the index, so nothing says which programs a release ships",
    ),
    (
        "C-CRATES-5",
        "a crate of the product reached through a leaf's build script",
        "atomos-leaf links atomos-product (atomos-xtask -> atomos-ci -> atomos-leaf -> atomos-product)",
    ),
    (
        "C-CRATES-5",
        "a crate of crates.io the driver links beyond its row",
        "atomos-ci links regex (atomos-xtask -> atomos-ci -> regex)",
    ),
    (
        "C-CRATES-5",
        "a link a row lists that its crate does not make",
        "lists thiserror in the Links of atomos-ci",
    ),
    (
        "C-CRATES-5",
        "a row of a crate the driver starts rather than links",
        "has a row for atomos-product, which no build of the CI's driver links",
    ),
    (
        "C-CRATES-5",
        "a crate the driver links that has no row",
        "has no row for atomos-leaf, which the CI's driver links",
    ),
    (
        "C-CRATES-5",
        "the decision without its table",
        "so nothing says which crates the CI's driver links",
    ),
    (
        "C-CRATES-5",
        "the decision moved away",
        "is not in the index, so nothing says which crates the CI's driver links",
    ),
    (
        "C-CRATES-5",
        "the entry the table names gone from the workspace",
        "its one entry, and the workspace has no such member",
    ),
    (
        "C-CRATES-6",
        "the toolkit reached through the app's kit by the library the command links",
        "atomos-desktop-kit links gtk4, a toolkit's crate, and a command links it",
    ),
    (
        "C-CRATES-6",
        "GLib linked by the command itself, under a target's dependencies",
        "atomos-pack links glib, a toolkit's crate, and a command links it (atomos-pack -> glib)",
    ),
    (
        "C-CRATES-6",
        "GTK beneath a crate of crates.io the command links, in the lock",
        "atomos-pack links relm4, which brings gtk4, a toolkit's crate, and a command links it",
    ),
    (
        "C-CRATES-6",
        "a crate of the own user interface library linked by the command",
        "atomos-pack links atomos-layout, a crate of atomos's own user interface library",
    ),
    (
        "C-CRATES-6",
        "a crate of the own user interface library on no toolkit, linked by the command",
        "atomos-pack links atomos-components, a crate of atomos's own user interface library",
    ),
    (
        "C-DEPS-2",
        "a member's dependency with a version of its own",
        "[dependencies] syn is written \"2\", not { workspace = true }",
    ),
    (
        "C-DEPS-2",
        "a dependency inherited with a path of its own",
        "[dev-dependencies] syn inherits from the workspace and names its own source as well",
    ),
    (
        "C-DEPS-2",
        "the fuzz lock a compatible version behind",
        "fuzz/Cargo.lock resolves syn 2.0.0, and the workspace's lock 2.0.1",
    ),
    (
        "C-DEPS-2",
        "no fuzz manifest to read",
        "fuzz/Cargo.toml is not there",
    ),
    (
        "C-DEPS-2",
        "no fuzz lock beside the fuzz manifest",
        "fuzz/Cargo.lock is missing",
    ),
    (
        "C-DEPS-2",
        "a lock Cargo does not write",
        "Cargo.lock is no lock Cargo writes",
    ),
    (
        "C-MANIFEST-1",
        "a description that is not the table's sentence",
        "the description \"Another\" is not the sentence of the table of §5, \"One\"",
    ),
    (
        "C-MANIFEST-1",
        "no description where the table has a sentence",
        "the description \"\" is not the sentence of the table of §5, \"One\"",
    ),
    (
        "C-MANIFEST-1",
        "publish not inherited",
        "publish is not inherited from [workspace.package]",
    ),
    (
        "C-MANIFEST-1",
        "dependencies out of order",
        "[dependencies] lists alpha after beta, out of order",
    ),
    (
        "C-MANIFEST-1",
        "a section §5d rule 2 does not name",
        "[badges] is not one of the sections §5d rule 2 names",
    ),
    (
        "C-MANIFEST-1",
        "the Debian package's section in another crate",
        "[package.metadata.deb] is the Debian package, and that is atomos-cli alone",
    ),
    (
        "C-MANIFEST-1",
        "a program an image carries without atomos-version",
        "atomos-a builds a program an image carries or a command line installed, and neither depends on atomos-version, its answer to --version, nor links atomos-desktop-kit and makes its application by the kit's program::application",
    ),
    (
        "C-MANIFEST-1",
        "a command line installed without atomos-version",
        "atomos-a builds a program an image carries or a command line installed, and neither depends on atomos-version, its answer to --version, nor links atomos-desktop-kit and makes its application by the kit's program::application",
    ),
    (
        "C-MANIFEST-1",
        "a command line under GPL-2.0-only whose version line no test holds",
        "atomos-a builds a program an image carries or a command line installed under GPL-2.0-only, which forbids it to link atomos-version, and no test of its src/ or tests/ holds the line it states to ci/release-identity.ere",
    ),
    (
        "C-MANIFEST-1",
        "a program linking the kit whose main is its own",
        "atomos-a builds a program an image carries or a command line installed, and neither depends on atomos-version",
    ),
    (
        "C-MANIFEST-1",
        "a program linking the kit whose application is another module's",
        "nor links atomos-desktop-kit and makes its application by the kit's program::application, which answers by it (decision 0068)",
    ),
    (
        "C-MANIFEST-1",
        "a program whose kit's application is made in a function its start never calls",
        "nor links atomos-desktop-kit and makes its application by the kit's program::application, which answers by it (decision 0068)",
    ),
    (
        "C-MANIFEST-1",
        "a program whose start reaches the kit's application past the calls the rule follows",
        "its start was followed through 4 functions of its own without reaching the kit's program::application, and calls more: the rule follows no further",
    ),
    (
        "C-MANIFEST-1",
        "a program run by the kit's Program whose application is its own",
        "nor links atomos-desktop-kit and makes its application by the kit's program::application, which answers by it (decision 0068)",
    ),
    (
        "C-MANIFEST-1",
        "the program's facts after its dependencies",
        "[package.metadata.atomos] comes after [dependencies]",
    ),
    (
        "C-MANIFEST-1",
        "sections out of order",
        "[dependencies] comes after [lints]",
    ),
    (
        "C-MANIFEST-1",
        "the domain's declaration after the Debian package",
        "[package.metadata.atomos] comes after [package.metadata.deb]",
    ),
    ("C-DEPS-4", "a test file alone", "named by the tests alone"),
    ("C-DEPS-4", "a test module alone", "proptest is named by"),
    ("C-DEPS-4", "a build script alone", "the build script alone"),
    ("C-DEPS-4", "comments and strings", "itoa is named by no"),
    ("C-DEPS-4", "nothing names it", "libc is named by no code"),
    ("C-DEPS-4", "no test names it", "tempfile is named by none"),
    ("C-DEPS-4", "no build script names it", "by no build script"),
    ("C-DEPS-4", "a target table's key", "libc is named by no"),
    ("C-DEPS-4", "no fuzz target names it", "by no fuzz target"),
    ("C-DEPS-4", "a test module's file", "tempfile is named by"),
    ("C-DEPS-4", "a manifest that is no TOML", "is no TOML"),
    ("C-DEPS-4", "a Rust file the lexer refuses", "is no Rust"),
    ("C-DEPS-4", "no manifest to read", "has none to read"),
    (
        "C-CRATES-3",
        "a member in its place's folder that declares it too",
        "atomos-alpha: its folder says its place",
    ),
    (
        "C-CRATES-3",
        "a member in a folder that is no place",
        "atomos-alpha: \"system\" is no domain of the table",
    ),
    (
        "C-CRATES-3",
        "a member in a place's folder named other than its package",
        "atomos-alpha: its folder \"alpha\" is not named as its package",
    ),
    (
        "C-CRATES-3",
        "a member that declares no domain",
        "atomos-beta: declares no domain",
    ),
    (
        "C-CRATES-3",
        "a declaration without its domain",
        "atomos-beta: declares no domain",
    ),
    (
        "C-CRATES-3",
        "a declaration that is no table",
        "[package.metadata.atomos] is no table",
    ),
    (
        "C-CRATES-3",
        "a declaration in dotted keys of [package]",
        "write it as the section [package.metadata.atomos]",
    ),
    (
        "C-CRATES-3",
        "a domain that is no string",
        "[package.metadata.atomos] domain is no string",
    ),
    (
        "C-CRATES-3",
        "a domain the table does not have",
        "\"system\" is no domain of the table",
    ),
    (
        "C-CRATES-3",
        "a group of a flat domain",
        "build holds its crates directly, in no group",
    ),
    (
        "C-CRATES-3",
        "a grouped domain without its group",
        "desktop holds groups, never a crate",
    ),
    (
        "C-CRATES-3",
        "a group its domain does not have",
        "\"shell\" is no group of desktop",
    ),
    (
        "C-CRATES-3",
        "a group of components without the component",
        "desktop/apps holds a folder per component",
    ),
    (
        "C-CRATES-3",
        "a component in a group of crates",
        "desktop/libraries holds its crates directly, in no component",
    ),
    (
        "C-CRATES-3",
        "a component named as a crate",
        "\"atomos-calculator\" is no component's name",
    ),
    (
        "C-CRATES-3",
        "a place deeper than a component",
        "goes deeper than a component",
    ),
    (
        "C-CRATES-3",
        "a new name that is no crate's",
        "renamed = \"Beta\" is no crate's name",
    ),
    (
        "C-CRATES-3",
        "a new name that is the crate's own",
        "renamed = \"atomos-beta\" is the crate's own name",
    ),
    (
        "C-CRATES-3",
        "two members named alike after the move",
        "atomos-alpha and atomos-beta are named atomos-alpha alike after the move",
    ),
    ("C-CRATES-3", "no root manifest", "Cargo.toml is not there"),
    (
        "C-WORKSPACE-1",
        "a member named for another",
        "helper is no name of atomos's",
    ),
    (
        "C-WORKSPACE-1",
        "a member's name with an empty word",
        "atomos--a is no name of atomos's",
    ),
    (
        "C-WORKSPACE-1",
        "the fuzz targets named for another",
        "fuzz is no name of atomos's",
    ),
    (
        "C-DEPS-1",
        "a direct dependency without a row",
        "x, a direct dependency of atomos-a, has no row",
    ),
    (
        "C-DEPS-1",
        "a row of no dependency",
        "z is judged, and no crate of the workspace",
    ),
    ("C-DEPS-1", "a dependency judged twice", "x is judged twice"),
    (
        "C-DEPS-1",
        "a judgement of another version than the lock's",
        "x is judged at 1 and the lock resolves 2.0.1",
    ),
    ("C-DEPS-1", "a standing removal", "x is judged `remove`"),
    ("C-DEPS-1", "a pain outside one to five", "x's pain is `6`"),
    (
        "C-DEPS-1",
        "a recommendation of no form",
        "x recommends `replace soon`",
    ),
    (
        "C-DEPS-1",
        "a row of work the roadmap does not hold",
        "x's recommendation names M9.99",
    ),
    (
        "C-DEPS-1",
        "a record that does not name the crate, and one not there",
        "x cites docs/decisions/0002-z.md, which does not name it",
    ),
    ("C-DEPS-1", "no list", "ci/dependencies.tsv is not there"),
    ("C-DEPS-1", "no lock", "Cargo.lock is not there"),
    (
        "C-DEPS-1",
        "a lock Cargo does not write",
        "Cargo.lock is no lock Cargo writes",
    ),
    (
        "C-DEPS-1",
        "a list of other columns",
        "ci/dependencies.tsv does not declare the columns the dependency tables read",
    ),
    (
        "C-DEPS-1",
        "a recommendation whose row is built",
        "x's recommendation names M1.1, which is built (90 %)",
    ),
    (
        "C-DEPS-1",
        "no decision record",
        "docs/decisions/ holds no record",
    ),
    (
        "C-DEPS-1",
        "a row no record in force decides",
        "x is decided by no record in force",
    ),
    // C-CRYPTO-1 and C-CRYPTO-2, the two fences ci/cryptography.py
    // held before them: each breaker by what its finding says.
    (
        "C-CRYPTO-1",
        "a second crate that inherits the binding",
        "atomos-vault depends on atomos-openssl",
    ),
    (
        "C-CRYPTO-1",
        "a crate's tests that bind it under another key",
        "atomos-vault depends on atomos-openssl",
    ),
    (
        "C-CRYPTO-1",
        "a target's dependency on the binding",
        "atomos-vault depends on atomos-openssl",
    ),
    (
        "C-CRYPTO-1",
        "the fuzz targets binding it",
        "atomos-fuzz depends on atomos-openssl",
    ),
    (
        "C-CRYPTO-1",
        "the policy without its binding",
        "atomos-cryptography does not depend on atomos-openssl",
    ),
    (
        "C-CRYPTO-1",
        "the auditor binding it beside the checker's handshake",
        "atomos-testd depends on atomos-openssl",
    ),
    (
        "C-CRYPTO-1",
        "the binding taken out while the policy still names it",
        "atomos-cryptography depends on atomos-openssl, which no manifest of the tree is",
    ),
    (
        "C-CRYPTO-1",
        "the binding renamed while the policy still names it",
        "atomos-cryptography depends on atomos-openssl, which no manifest of the tree is",
    ),
    (
        "C-CRYPTO-1",
        "a manifest that is no TOML",
        "crates/atomos-vault/Cargo.toml is no TOML",
    ),
    (
        "C-CRYPTO-1",
        "a root that is no TOML",
        "Cargo.toml is no TOML",
    ),
    (
        "C-CRYPTO-1",
        "the root's own package binding it",
        "atomos depends on atomos-openssl",
    ),
    (
        "C-CRYPTO-1",
        "the fuzz targets inheriting it from their own workspace under another key",
        "atomos-fuzz depends on atomos-openssl",
    ),
    (
        "C-CRYPTO-2",
        "a crate enabling the feature in its dependency",
        "atomos-vault enables atomos-cryptography's feature `audit`",
    ),
    (
        "C-CRYPTO-2",
        "a crate inheriting the feature from the workspace's entry",
        "atomos-vault enables atomos-cryptography's feature `audit`",
    ),
    (
        "C-CRYPTO-2",
        "a crate enabling it by a feature of its own, under another key",
        "atomos-vault enables atomos-cryptography's feature `audit`",
    ),
    (
        "C-CRYPTO-2",
        "a crate naming the module's path",
        "names atomos-cryptography's tls::audit",
    ),
    (
        "C-CRYPTO-2",
        "a crate naming it in a group",
        "names atomos-cryptography's tls::audit",
    ),
    (
        "C-CRYPTO-2",
        "a crate naming it beside self in a group",
        "names atomos-cryptography's tls::audit",
    ),
    (
        "C-CRYPTO-2",
        "a crate taking every item of tls in a group",
        "names atomos-cryptography's tls::audit",
    ),
    (
        "C-CRYPTO-2",
        "a crate taking every item of tls",
        "names atomos-cryptography's tls::audit",
    ),
    (
        "C-CRYPTO-2",
        "a crate naming tls under another name",
        "names atomos-cryptography's tls::audit",
    ),
    (
        "C-CRYPTO-2",
        "a crate naming tls itself under another name in a group",
        "names atomos-cryptography's tls::audit",
    ),
    (
        "C-CRYPTO-2",
        "a crate naming it in a macro's body",
        "names atomos-cryptography's tls::audit",
    ),
    (
        "C-CRYPTO-2",
        "a fuzz target naming it",
        "names atomos-cryptography's tls::audit",
    ),
    (
        "C-CRYPTO-2",
        "a crate naming it by raw identifiers",
        "names atomos-cryptography's tls::audit",
    ),
    (
        "C-CRYPTO-2",
        "a crate naming it in a group within a group",
        "names atomos-cryptography's tls::audit",
    ),
    (
        "C-CRYPTO-2",
        "a crate naming it after a group within the group",
        "names atomos-cryptography's tls::audit",
    ),
    (
        "C-CRYPTO-2",
        "a macro naming it by its metavariable",
        "names atomos-cryptography's tls::audit",
    ),
    (
        "C-CRYPTO-2",
        "the policy turning it on by default",
        "atomos-cryptography's feature `default` turns on `audit`",
    ),
    (
        "C-CRYPTO-2",
        "the policy turning it on by another feature of its own",
        "atomos-cryptography's feature `checks` turns on `audit`",
    ),
    (
        "C-CRYPTO-2",
        "a Rust file no lexer reads",
        "is no Rust the rule can read",
    ),
    (
        "C-CRYPTO-3",
        "a build root that turns the fuzz targets' feature on",
        "the build root workspace turns on atomos-cryptography's feature `harness`, \
         sanctioned to the fuzz targets' workspace alone by `fuzzing-only` in \
         crates/atomos-cryptography/Cargo.toml: it opens a keyed layer for the fuzz targets",
    ),
    (
        "C-CRYPTO-3",
        "a test's build that turns it on alone",
        "the build root workspace-tests turns on atomos-cryptography's feature `harness`",
    ),
    (
        "C-CRYPTO-3",
        "the workspace's build that turns the probe on",
        "the build root workspace turns on atomos-cryptography's feature `probe`, \
         sanctioned to a dev-dependency alone by C-CRYPTO-3's list: a test's key of no row \
         of the register of keys",
    ),
    (
        "C-CRYPTO-3",
        "a program's build that turns the probe on",
        "the build root atomos-cli turns on atomos-cryptography's feature `probe`",
    ),
    (
        "C-CRYPTO-3",
        "the listed feature gone from its crate",
        "atomos-cryptography has no feature `probe`, which C-CRYPTO-3's list sanctions to a \
         dev-dependency alone, and no marker of its own says what became of it: the rule \
         cannot tell",
    ),
    (
        "C-CRYPTO-3",
        "a fence named but the resolution not there",
        "crates/atomos-epoch/data/resolved-features.tsv is not there",
    ),
    (
        "C-CRYPTO-3",
        "a fence of no feature of the crate's",
        "names `harnes`, no feature of its [features]",
    ),
    (
        "C-CRYPTO-3",
        "a fence that is no list",
        "`fuzzing-only` is no list of the names of its features",
    ),
    (
        "C-CRYPTO-3",
        "a build root but the tests' that turns a testing-only feature on",
        "the build root workspace turns on atomos-syscall-process's feature `fault-injection`",
    ),
    (
        "C-CRYPTO-3",
        "a gate of tests on what is outside the machine its crate leaves unmarked",
        "atomos-pki's feature `network` is a gate of tests on what is outside the machine, \
         and its `testing-only` does not list it",
    ),
    (
        "C-CRYPTO-3",
        "a shipped program's build that turns the compositor's lock role on",
        "the build root atomos-compositor turns on atomos-compositor's feature `harness`, \
         sanctioned to a dev-dependency alone by `testing-only` in \
         crates/atomos-compositor/Cargo.toml: it opens a seam for the tests, which no program \
         may hold",
    ),
    (
        "C-CRYPTO-3",
        "the workspace's build that turns the compositor's lock role on",
        "the build root workspace turns on atomos-compositor's feature `harness`",
    ),
    (
        "C-CRYPTO-3",
        "a program's build that turns on the ACME harness",
        "the build root atomos-node turns on atomos-acme's feature `harness`, sanctioned to \
         the fuzz targets' workspace alone by `fuzzing-only` in crates/atomos-acme/Cargo.toml",
    ),
    (
        "C-CRYPTO-3",
        "a test's build that turns on the ACME harness",
        "the build root workspace-tests turns on atomos-acme's feature `harness`",
    ),
    (
        "C-CRYPTO-3",
        "the workspace's build that turns on a test's helper",
        "the build root workspace turns on atomos-config's feature `recommended`, sanctioned \
         to a dev-dependency alone by `testing-only` in crates/atomos-config/Cargo.toml",
    ),
    (
        "C-CRYPTO-3",
        "a testing-only fence that is no list",
        "`testing-only` is no list of the names of its features",
    ),
    (
        "C-CRYPTO-3",
        "a resolution not in its form",
        "is not in its form: line 2 is a file without its inputs line",
    ),
    (
        "C-CRYPTO-4",
        "a program passing a judgement in its main, without a source",
        "the program atomos-feeds passes a revocation judgement along (crates/atomos-feeds/src/main.rs names Checked) and makes no revocation source",
    ),
    (
        "C-CRYPTO-4",
        "a program whose library passes one, without a source",
        "the program atomos-feeds passes a revocation judgement along (crates/atomos-feeds/src/fetch.rs names Checked) and makes no revocation source",
    ),
    (
        "C-CRYPTO-4",
        "a program passing one in a group of its own, without a source",
        "the program atomos-dyndns passes a revocation judgement along (crates/atomos-dyndns/src/run.rs names Checked) and makes no revocation source",
    ),
    (
        "C-CRYPTO-4",
        "a program naming Unchecked in its product",
        "names Unchecked, the closed list's reason a peer's chain is not judged, in atomos-node's product",
    ),
    (
        "C-CRYPTO-4",
        "a source made only under a test's cfg",
        "the program atomos-feeds passes a revocation judgement along (crates/atomos-feeds/src/main.rs names Checked) and makes no revocation source",
    ),
    (
        "C-CRYPTO-4",
        "a source of a crate the program does not link",
        "the program atomos-feeds passes a revocation judgement along (crates/atomos-feeds/src/bin/feeds.rs names Checked) and makes no revocation source",
    ),
    (
        "C-CRYPTO-4",
        "a Rust file no lexer reads",
        "is no Rust the rule can read",
    ),
    (
        "C-ORIGIN-1",
        "a crate that declares a kind of no name the declaration has",
        "kind \"forked\" is none of own, adopted, ported, studied and generated",
    ),
    (
        "C-ORIGIN-1",
        "an ATTRIBUTION.md without a table",
        "has no table, not the head of the template",
    ),
    (
        "C-ORIGIN-1",
        "a head that lacks an upstream of the manifest",
        "the head lacks the manifest's upstream | mutter |",
    ),
    (
        "C-ORIGIN-1",
        "a crate that declares no origin",
        "declares no [package.metadata.atomos.origin]",
    ),
    (
        "C-ORIGIN-1",
        "a ported crate without its ATTRIBUTION.md",
        "crates/atomos-port/ATTRIBUTION.md is missing",
    ),
    (
        "C-ORIGIN-1",
        "a head that says another version than the manifest",
        "| 48.6 | 48.7 | GPL-2.0-or-later |, the manifest's upstream 1",
    ),
    (
        "C-ORIGIN-1",
        "an ATTRIBUTION.md whose first table is not the head",
        "has the columns Project | Licence, not the head of the template",
    ),
    (
        "C-ORIGIN-1",
        "a head with an upstream more than the manifest",
        "which the manifest declares no upstream of",
    ),
    (
        "C-ORIGIN-1",
        "an adopted crate's file of src/ in no line of its list",
        "lists no line of crates/atomos-a/src/new.rs",
    ),
    (
        "C-ORIGIN-1",
        "an adopted crate without a file list",
        "has no `## Files`",
    ),
    (
        "C-ORIGIN-1",
        "a file named both atomos's own and following an upstream file",
        "names src/lib.rs as own and as following an upstream file",
    ),
    (
        "C-ORIGIN-1",
        "a line of the file list out of its form",
        "is no line of `## Files`",
    ),
    (
        "C-ORIGIN-1",
        "a line naming a file the crate does not have, of an upstream it does not declare",
        "names src/gone.rs, which is no file of crates/atomos-a",
    ),
    (
        "C-ORIGIN-1",
        "a line naming a file beside src/ the crate does not have",
        "names share/gone.p, which is no file of crates/atomos-a",
    ),
    (
        "C-ORIGIN-1",
        "a file below a directory of upstream's bytes changed by one byte",
        "is upstream's bytes by the digest",
    ),
    (
        "C-ORIGIN-1",
        "a file come below a directory of upstream's bytes",
        "but its files digest to",
    ),
    (
        "C-ORIGIN-1",
        "a directory listed with a relation other than upstream's bytes",
        "names the directory share/, which a line lists only as upstream's bytes",
    ),
    (
        "C-ORIGIN-1",
        "an upstream file kept and listed by no adopting crate",
        "keeps up's src/b.rs, which no adopting crate's ATTRIBUTION.md lists",
    ),
    (
        "C-ORIGIN-1",
        "an upstream file listed and not kept",
        "lists up:src/a.rs, which ci/adopted/up.sha256 does not keep",
    ),
    (
        "C-ORIGIN-1",
        "one upstream file listed by two crates",
        "lists up:src/a.rs, which crates/atomos-a/ATTRIBUTION.md lists too",
    ),
    (
        "C-ORIGIN-1",
        "one upstream declared two ways by the crates that adopt it",
        "one upstream, one declaration",
    ),
    (
        "C-ORIGIN-1",
        "an adopted upstream without its kept files",
        "ci/adopted/up.sha256 is missing",
    ),
    (
        "C-ORIGIN-1",
        "a kept file out of its form",
        "line 2 is no SHA-256, two spaces and a path",
    ),
    (
        "C-ORIGIN-1",
        "a kept file outside the upstream's root",
        "line 2 keeps ../b.rs, which is no file beneath the upstream's root",
    ),
    (
        "C-ORIGIN-1",
        "the kept files of an upstream no crate adopts",
        "is no upstream's record",
    ),
    (
        "C-ORIGIN-1",
        "an adopted crate without its ATTRIBUTION.md",
        "crates/atomos-a/ATTRIBUTION.md is missing: adopted code says where it comes from",
    ),
    (
        "C-ORIGIN-1",
        "an adopted upstream without its units",
        "ci/adopted/up.units is missing: every unit of up at the version followed",
    ),
    (
        "C-ORIGIN-1",
        "a unit neither followed nor said not taken",
        "up's src/d.rs is neither followed nor listed as not taken",
    ),
    (
        "C-ORIGIN-1",
        "a unit said not taken that holds a followed file",
        "lists up:src/a.rs as not taken, which holds a file ci/adopted/up.sha256 keeps",
    ),
    (
        "C-ORIGIN-1",
        "a unit said not taken that the upstream does not have",
        "lists up:src/gone/ as not taken, which is no unit of ci/adopted/up.units",
    ),
    (
        "C-ORIGIN-1",
        "a unit said not taken by two crates",
        "lists up:src/c/ as not taken, which crates/atomos-a/ATTRIBUTION.md lists too",
    ),
    (
        "C-ORIGIN-1",
        "a unit said not taken without a reason, of an upstream not declared",
        "is no line of `## Not taken`: `<upstream>:<unit>` -- why it was not taken",
    ),
    (
        "C-ORIGIN-1",
        "a kept file in no unit",
        "keeps up's src/b.rs, which no line of ci/adopted/up.units holds",
    ),
    (
        "C-ORIGIN-1",
        "a unit inside another",
        "line 4: src/c/d.rs lies in src/c/, and no unit lies in another",
    ),
    (
        "C-ORIGIN-1",
        "a unit outside the upstream's root beside kept files out of their form",
        "line 2 names ../b.rs, which is no unit beneath the upstream's root",
    ),
    (
        "C-ORIGIN-1",
        "the units of an upstream no crate adopts",
        "is no upstream's record: ci/adopted/ holds a <upstream>.sha256 and a <upstream>.units",
    ),
    (
        "C-ORIGIN-1",
        "a record with a section of no name of the template",
        "which is no section of the template",
    ),
    (
        "C-ORIGIN-1",
        "a record with a section out of the template's order",
        "out of the template's order",
    ),
    (
        "C-ORIGIN-1",
        "a record without a section its kind has",
        "which the record of",
    ),
    (
        "C-ORIGIN-1",
        "a section of lines that holds none and does not say so",
        "holds no line and does not say",
    ),
    (
        "C-ORIGIN-1",
        "a section of prose that says nothing",
        "` says nothing",
    ),
    (
        "C-ORIGIN-1",
        "a date in what atomos changed",
        "the history is git's",
    ),
    (
        "C-ORIGIN-1",
        "a line of the file list without its relation",
        "is no line of `## Files`",
    ),
    (
        "C-ORIGIN-1",
        "a citation of an upstream's change that no line of the changes taken names",
        "`## Changes taken` names",
    ),
    (
        "C-ORIGIN-1",
        "a citation whose line of the changes taken does not name the citing file",
        "does not name src/a.rs",
    ),
    (
        "C-ORIGIN-1",
        "a citation in another form than the one",
        "cites \"#5\"",
    ),
    (
        "C-ORIGIN-1",
        "another project's issue and bug cited without their addresses",
        "without its address",
    ),
    (
        "C-ORIGIN-1",
        "a change of an upstream the crate does not declare",
        "names other, which is no upstream the manifest declares",
    ),
    (
        "C-ORIGIN-1",
        "a change naming a file the crate does not have",
        "names src/gone.rs as following up pull request 9",
    ),
    (
        "C-ORIGIN-1",
        "a change naming a file outside the crate's src/ and tests/",
        "names Cargo.toml as following up pull request 9",
    ),
    (
        "C-ORIGIN-1",
        "a ported upstream test naming a test its file does not declare",
        "names the test gone, which src/a.rs does not declare",
    ),
    (
        "C-ORIGIN-1",
        "a ported upstream test naming a file the crate does not have",
        "names tests/gone.rs, which is no file of crates/atomos-a",
    ),
    (
        "C-ORIGIN-1",
        "an upstream test of an upstream the crate does not declare",
        "names other, which is no upstream the manifest declares",
    ),
    (
        "C-ORIGIN-1",
        "an upstream's documentation examples not counted",
        "does not count up's documentation examples",
    ),
    (
        "C-ORIGIN-1",
        "an upstream's documentation examples counted twice",
        "counts up's documentation examples twice",
    ),
    (
        "C-ORIGIN-1",
        "a name whose atomos side its file does not declare",
        "became Gone, which src/a.rs does not declare",
    ),
    (
        "C-ORIGIN-1",
        "a name whose two files no line of the files pairs",
        "pairs up:src/a.rs with src/lib.rs, which no line of `## Files` pairs",
    ),
    (
        "C-ORIGIN-1",
        "a kept name of an upstream file no line of the files lists",
        "keeps a name of up:src/z.rs, which no line of `## Files` names",
    ),
    (
        "C-ORIGIN-1",
        "a name of an upstream the crate does not declare",
        "names other, which is no upstream the manifest declares",
    ),
    (
        "C-ORIGIN-1",
        "a file whose documentation states another origin than its lines",
        "opens its documentation with",
    ),
    (
        "C-ORIGIN-1",
        "a file without documentation to state its origin",
        "opens with no //! paragraph",
    ),
    (
        "C-ORIGIN-1",
        "a file cut from one another crate does not list",
        "as listed by atomos-x, whose ATTRIBUTION.md lists no such line",
    ),
    (
        "C-PROFILE-1",
        "no debug profile, and no compression",
        "[profile.dev] says no debug",
    ),
    (
        "C-PROFILE-1",
        "full debug information for every crate",
        "[profile.dev] says debug = true",
    ),
    (
        "C-PROFILE-1",
        "a manifest that is no TOML, and no configuration",
        ".cargo/config.toml is not there",
    ),
    (
        "C-PROFILE-1",
        "a configuration its reader refuses",
        "\"link-arg=-Wl,--compress-debug-sections=zstd\" is no flag",
    ),
    (
        "C-PROFILE-1",
        "the test profile's own debug information",
        "[profile.test] says debug = false",
    ),
    (
        "C-PROFILE-1",
        "the dependencies' debug information off",
        "[profile.dev.package.\"*\"] says debug = false",
    ),
    (
        "C-PROFILE-1",
        "the debug information stripped",
        "[profile.dev] says strip = \"debuginfo\"",
    ),
    (
        "C-PROFILE-1",
        "the debug information split off",
        "[profile.dev] says split-debuginfo = \"unpacked\"",
    ),
    (
        "C-PROFILE-1",
        "a package of the test profile stripped",
        "[profile.test.package.atomos-a] says strip = true",
    ),
    (
        "C-PROFILE-1",
        "the fuzz targets at full debug information",
        "[profile.dev] says no debug",
    ),
    (
        "C-PROFILE-1",
        "what runs while the workspace is built without its lines",
        "[profile.dev.build-override] says no debug",
    ),
    (
        "C-PROFILE-1",
        "what runs while the fuzz targets are built at full debug information",
        "[profile.dev.build-override] says debug = true",
    ),
    (
        "C-PROFILE-1",
        "what runs while the workspace is built stripped, and its own level for the tests",
        "[profile.dev.build-override] says strip = true",
    ),
    (
        "C-UNICODE-2",
        "ICU4X's glue to unicode-bidi turned on",
        "turns on the feature unicode_bidi of icu_properties",
    ),
    (
        "C-UNICODE-2",
        "a library of the text stack the list names not",
        "names not icu_properties_data, which atomos-text is built or tested with",
    ),
    (
        "C-UNICODE-2",
        "a row of a library beneath no crate of the text stack",
        "names regex-syntax, which atomos-text is neither built nor tested with",
    ),
    (
        "C-UNICODE-2",
        "a library named twice",
        "names icu_properties_data a second time",
    ),
    (
        "C-UNICODE-2",
        "tables held by a test that is not there",
        "icu4x_agrees, which crates/atomos-text/tests/character_database.rs holds not",
    ),
    (
        "C-UNICODE-2",
        "a library of unreached tables a crate is built with",
        "builds with harfrust, whose tables ci/unicode-libraries.tsv says",
    ),
    (
        "C-UNICODE-2",
        "rows that are none: a library of tables held by no test, one without that \
         names one, a kind of no meaning, a row of three columns",
        "is no row: the package, a tab, none or tables",
    ),
    (
        "C-UNICODE-2",
        "a lock that is no lock",
        "Cargo.lock is no lock Cargo writes",
    ),
    (
        "C-UNICODE-2",
        "a crate's manifest that is no TOML",
        "crates/atomos-text/Cargo.toml is no TOML",
    ),
    (
        "C-ADOPTED-1",
        "a crate naming the server half by its path",
        "names wayland-backend's `rs`",
    ),
    (
        "C-ADOPTED-1",
        "a crate naming the server half by its re-export",
        "names wayland-backend's `server`",
    ),
    (
        "C-ADOPTED-1",
        "a crate naming it in a group",
        "names wayland-backend's `rs`",
    ),
    (
        "C-ADOPTED-1",
        "a crate naming it in a group within a group",
        "names wayland-backend's `rs`",
    ),
    (
        "C-ADOPTED-1",
        "a crate taking every module by a glob",
        "names wayland-backend through a glob",
    ),
    (
        "C-ADOPTED-1",
        "a crate taking every module by a glob in a group",
        "names wayland-backend through a glob",
    ),
    (
        "C-ADOPTED-1",
        "a crate naming the crate under another name",
        "names wayland-backend through an alias",
    ),
    (
        "C-ADOPTED-1",
        "a crate naming the crate itself under another name in a group",
        "names wayland-backend through an alias",
    ),
    (
        "C-ADOPTED-1",
        "a crate binding the crate under another name",
        "names wayland-backend through an alias",
    ),
    (
        "C-ADOPTED-1",
        "a crate naming it by raw identifiers",
        "names wayland-backend's `rs`",
    ),
    (
        "C-ADOPTED-1",
        "a crate naming it in a macro's body",
        "names wayland-backend's `rs`",
    ),
    (
        "C-ADOPTED-1",
        "a macro naming a module by its metavariable",
        "names wayland-backend through a macro's metavariable",
    ),
    (
        "C-ADOPTED-1",
        "a fuzz target naming it",
        "names wayland-backend's `rs`",
    ),
    (
        "C-ADOPTED-1",
        "a row of the table that no Rust names any longer",
        "lists wayland-backend's `smallvec`, which no Rust of the tree names any longer",
    ),
    (
        "C-ADOPTED-1",
        "a crate depending on the package under another key",
        "depends on wayland-backend under the key `backend`",
    ),
    (
        "C-ADOPTED-1",
        "a crate inheriting the package under the workspace's other key",
        "depends on wayland-backend under the key `backend`",
    ),
    (
        "C-ADOPTED-1",
        "the fuzz targets depending on it under another key",
        "depends on wayland-backend under the key `backend`",
    ),
    (
        "C-ADOPTED-1",
        "a manifest that is no TOML",
        "crates/atomos-a/Cargo.toml cannot be read",
    ),
    (
        "C-ADOPTED-1",
        "a Rust file that says the crate's name and no lexer reads",
        "is no Rust the rule can read",
    ),
];

/// Verifies: §5d rule 2 by its condition (the coordinator's ruling 4
/// of 2026-12-29). Technique: equivalence partitioning -- a command
/// line under GPL-2.0-only whose test holds its line to the form, and
/// the same program under MIT. Oracle: specification: a program whose
/// licence forbids linking atomos-version answers by its own line held
/// to the form, and any other still owes the link.
#[test]
fn a_program_that_may_not_link_the_version_answers_by_a_line_its_test_holds() {
    let manifest = "[package]\nname = \"atomos-a\"\nlicense = \"GPL-2.0-only\"\npublish.workspace = true\n\n[package.metadata.atomos]\nhost = \"command-line\"\n";
    let mut tree = Tree::new();
    tree.insert("crates/atomos-a/Cargo.toml", manifest);
    tree.insert(
        "crates/atomos-a/src/version.rs",
        "#[test]\nfn the_line_has_the_form() {\n    let _ = include_str!(\"../../../ci/release-identity.ere\");\n}\n",
    );
    let found = super::shape(&tree);
    assert!(
        !found
            .iter()
            .any(|finding| finding.message.contains("atomos-version")),
        "{found:?}"
    );
    tree.insert(
        "crates/atomos-a/Cargo.toml",
        manifest.replace("GPL-2.0-only", "MIT"),
    );
    assert!(super::shape(&tree).iter().any(|finding| {
        finding
            .message
            .contains("neither depends on atomos-version")
    }));
}

#[test]
fn every_breaker_is_found_for_its_own_reason() {
    // Oracle: the failure each breaker was written to cause, as the
    // script's breakers named it; every breaker of the deps rules has
    // its row, and its row's words are among what it is found for.
    let mut named = 0;
    for rule in &crate::of(crate::Set::Deps) {
        for breaker in rule.breakers {
            // A breaker of no row finds no words, and fails here.
            let words = EXPECTED
                .iter()
                .find(|(id, name, _)| *id == rule.id && *name == breaker.name)
                .map_or("", |(_, _, words)| words);
            assert!(
                !words.is_empty(),
                "{}: '{}' has no expected finding",
                rule.id,
                breaker.name
            );
            let found = (rule.check)(&breaker.tree());
            assert!(
                found.iter().any(|finding| finding.message.contains(words)),
                "{}: '{}' is not found for '{words}': {found:?}",
                rule.id,
                breaker.name,
            );
            named += 1;
        }
    }
    assert_eq!(
        named,
        EXPECTED.len(),
        "every expected finding is a breaker's"
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn compatibility_is_an_equivalence_of_shaped_versions(
        major in 0u64..3, minor in 0u64..3, patch in 0u64..3,
        other_minor in 0u64..3, other_patch in 0u64..3,
    ) {
        // Metamorphic: within the same major above 0, any minor and
        // patch are compatible; below it, the relation is the
        // leftmost non-zero part's.
        let one = compatibility(&format!("{major}.{minor}.{patch}"));
        let two = compatibility(&format!("{major}.{other_minor}.{other_patch}"));
        prop_assert!(one.is_some() && two.is_some());
        let expected = if major > 0 {
            true
        } else if minor > 0 || other_minor > 0 {
            minor == other_minor
        } else {
            patch == other_patch
        };
        prop_assert_eq!(one == two, expected);
    }
}
