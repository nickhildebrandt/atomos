// SPDX-License-Identifier: Apache-2.0

//! The structure's own parts held to what they say: each file its crate's,
//! an entry of no crate named once, a breach admitted by its debt alone, a
//! debt the tree no longer owes settled, an edge a breach where a build
//! links what the table refuses, one reader of a manifest's edges, and the
//! table's reach in one direction.

use super::{by_path, crates, direction, folder, owed, settled};
use crate::domains::{DOMAINS, Place};
use crate::manifests::packages;
use crate::{Admitted, Finding, Tree};

/// The failure each breaker of the repository's structure rules is
/// written to cause (CONTRIBUTING §5d, "The tree" and "A crate's
/// folder"), as `manifests`' test of the deps rules asserts them: the
/// rule's id, the breaker's name and words of what it is found for.
pub(crate) const STRUCTURE_EXPECTED: &[(&str, &str, &str)] = &[
    (
        "C-TREE-1",
        "a folder named for another package",
        "atomos-gamma is in crates/atomos-beta: a crate's folder is named as its package",
    ),
    (
        "C-CRATES-9",
        "a README beside the manifest",
        "README.md stands in atomos-alpha's folder",
    ),
    (
        "C-CRATES-9",
        "a crate's catalogues in a crate of no component",
        "po stands in atomos-alpha's folder",
    ),
    (
        "C-CRATES-9",
        "a README in a component's program",
        "README.md stands in atomos-dial's folder, which holds ATTRIBUTION.md, Cargo.toml, build.rs, data, src, tests alone, and a generated binding's inputs bindings, bindings.h, bindings.list, generate, handles.list, probe.list -- and po, a component's catalogues, until the move",
    ),
    (
        "C-CRATES-9",
        "a crate with no root",
        "atomos-alpha has neither src/lib.rs nor src/main.rs",
    ),
    (
        "C-CRATES-9",
        "a second program under src/bin",
        "src/bin/tool.rs is in src/",
    ),
    (
        "C-CRATES-9",
        "proptest's own folder of kept cases, which no test reads",
        "proptest-regressions stands in atomos-alpha's folder",
    ),
    (
        "C-CRATES-9",
        "the sources a crate left when its manifest went",
        "crates/atomos-old lies under crates/ in no crate's folder",
    ),
    (
        "C-CRATES-9",
        "a file beside the crates' folders",
        "crates/README.md lies under crates/ in no crate's folder",
    ),
    (
        "C-CRATES-9",
        "a folder of no crate beside a crate of the moved tree",
        "crates/foundation/notes lies under crates/ in no crate's folder",
    ),
    (
        "C-CRATES-9",
        "a link in a crate's folder",
        "crates/atomos-alpha/README.md is a symbolic link",
    ),
    (
        "C-LINTS-2",
        "a crate with no [lints]",
        "atomos-alpha's [lints] is not workspace = true alone",
    ),
    (
        "C-LINTS-2",
        "a crate that sets a lint of its own",
        "atomos-alpha's [lints] is not workspace = true alone",
    ),
    (
        "C-NAMES-5",
        "a program named otherwise than its crate",
        "atomos-alpha declares the program alpha: a program is named as its crate",
    ),
    (
        "C-NAMES-6",
        "a module's file in camel case",
        "Reading.rs is no snake_case name",
    ),
    (
        "C-NAMES-6",
        "a test target's file in kebab case",
        "read-all.rs is no snake_case name",
    ),
    (
        "C-NAMES-6",
        "a module's file with a dot in its name",
        "reading.v2.rs is no snake_case name",
    ),
    (
        "C-MODULES-3",
        "a module in a file its identifier does not name",
        "the module system-file is src/systemfiles.rs",
    ),
    (
        "C-MODULES-3",
        "a module in a folder its identifier does not name",
        "the module kernel is src/linux/mod.rs",
    ),
    (
        "C-MODULES-3",
        "a source of the modules that is no Rust",
        "is no Rust the rule can read",
    ),
    (
        "C-CRATES-8",
        "the build reaching the machine",
        "atomos-builder (build) reaches atomos-init (machine)",
    ),
    (
        "C-CRATES-8",
        "the build reaching the machine by a renamed dependency of a target",
        "atomos-builder (build) reaches atomos-init (machine)",
    ),
    (
        "C-CRATES-8",
        "the foundation reaching the machine by a dependency the workspace renames",
        "foundation reaches only its own domain",
    ),
    (
        "C-CRATES-8",
        "an edge upward: the machine reaching the plane's control",
        "atomos-init (machine) reaches atomos-controller (plane/control)",
    ),
    (
        "C-CRATES-8",
        "a cycle between two domains",
        "atomos-alpha (foundation) reaches atomos-builder (build)",
    ),
    (
        "C-CRATES-8",
        "a leaf of the foundation gaining a dependency of the network",
        "atomos-alpha (foundation) reaches atomos-dns (network)",
    ),
    (
        "C-CRATES-8",
        "a build linking what a decision refuses: the harness, the revision by a normal \
         dependency and the login daemon's binding of Linux-PAM",
        "atomos-probe depends on atomos-testkit (a normal dependency), which a decision \
         refuses whatever the domains permit: the harness is in no build",
    ),
    (
        "C-CRATES-8",
        "the Archive Manager's engine linking the reader of an archive",
        "atomos-archive-manager-model depends on atomos-archive-read (a normal dependency), \
         which a decision refuses whatever the domains permit: the engine parses no archive",
    ),
    (
        "C-CRATES-8",
        "the Archive Manager's engine linking the decoder of an archive",
        "atomos-archive-manager-model depends on atomos-archive-decoder (a normal dependency), \
         which a decision refuses whatever the domains permit: the engine decodes no archive",
    ),
    (
        "C-CRATES-8",
        "the Archive Manager's engine linking a crate of the foundation its fence does not \
         name",
        "atomos-archive-manager-model depends on atomos-alpha (a normal dependency), which its \
         fence does not name",
    ),
    (
        "C-CRATES-8",
        "the Archive Manager's engine reaching the reader of an archive through the formats' \
         writers",
        "atomos-archive-manager-model reaches atomos-archive-read through atomos-archive, which \
         its fence refuses by any path",
    ),
    (
        "C-TREE-2",
        "a crate in the flat tree",
        "atomos-alpha is in crates/atomos-alpha, not in its domain's folder crates/foundation/atomos-alpha",
    ),
    (
        "C-TREE-3",
        "the members listed by hand",
        "[workspace] members lists 2 entries",
    ),
    (
        "C-CRATES-7",
        "a program's catalogues in its own folder",
        "po stands in atomos-dial's folder",
    ),
    (
        "C-CRATES-7",
        "a program's data in its own folder",
        "data stands in atomos-dial's folder",
    ),
    (
        "C-CRATES-7",
        "a model's catalogues in its own folder",
        "po stands in atomos-dial-model's folder: a component's crate holds Cargo.toml, build.rs, src, tests, and data, as its model",
    ),
    (
        "C-CRATES-7",
        "a notes file in the component's folder",
        "NOTES.md stands in the component's folder crates/desktop/apps/dial",
    ),
    (
        "C-TESTCODE-20",
        "a test module written inline",
        "src/lib.rs holds a test module written inline",
    ),
    (
        "C-TESTCODE-20",
        "a runtime's test in a module's file",
        "src/reading.rs holds a test function",
    ),
    (
        "C-TESTCODE-20",
        "a property block in a program's root",
        "src/main.rs holds a proptest! block",
    ),
    (
        "C-TESTCODE-20",
        "a leaf module's tests in a folder of its name",
        "src/reading/tests.rs has no src/reading/mod.rs to declare it",
    ),
    (
        "C-TESTCODE-20",
        "a program's root with unit tests",
        "src/tests.rs has no src/lib.rs to declare it",
    ),
    (
        "C-TESTCODE-20",
        "a tests.rs its module does not declare",
        "src/tests.rs is declared by no #[cfg(test)] mod tests; of src/lib.rs",
    ),
    (
        "C-TESTCODE-20",
        "a source that is no Rust",
        "is no Rust the rule can read",
    ),
    (
        "C-TESTCODE-21",
        "a second program with no reason",
        "has the integration-test program more beside its suite",
    ),
    (
        "C-TESTCODE-21",
        "a second program declared without a reason",
        "has the integration-test program more beside its suite",
    ),
    (
        "C-TESTCODE-21",
        "a second program whose comment names no reason",
        "has the integration-test program more beside its suite",
    ),
    (
        "C-TESTCODE-22",
        "a program's modules in a folder found by #[path]",
        "1 module(s) found by #[path], the first #[path = \"window/rows.rs\"]",
    ),
    (
        "C-TESTCODE-22",
        "the helpers found by #[path] from a program of one file",
        "1 module(s) found by #[path], the first #[path = \"../common/mod.rs\"]",
    ),
    (
        "C-TESTCODE-22",
        "a #[path] that names no file",
        "1 module(s) found by #[path], the first #[path = \"\"]",
    ),
    (
        "C-TESTCODE-22",
        "a folder of a program's modules without its main.rs",
        "tests/window is no program of tests/",
    ),
    (
        "C-TESTCODE-22",
        "a file of tests/ that is no program",
        "tests/notes.txt is no program of tests/",
    ),
];

/// A tree of `files`.
fn tree(files: &[(&str, &str)]) -> Tree {
    let mut tree = Tree::new();
    for (path, text) in files {
        tree.insert(*path, text.as_bytes());
    }
    tree
}

/// A finding of the tests' own at `path`.
fn at(path: &str) -> Finding {
    Finding {
        path: path.to_owned(),
        line: 0,
        column: 0,
        rule: "C-CRATES-9",
        message: "a breach".to_owned(),
    }
}

/// Verifies: REQ-CI-594. Technique: partition. Oracle: specification.
/// Each file under `crates/` is its crate's by the folder of the member it
/// lies in, the flat tree's and the moved tree's alike; a file of no member
/// and a member whose place cannot be read are no crate's.
#[test]
fn each_file_is_the_crate_s_whose_folder_it_lies_in() {
    let files = [
        (
            "Cargo.toml",
            "[workspace]\nmembers = [\"crates/atomos-alpha\", \"crates/desktop/libraries/atomos-desktop-kit\", \"crates/atomos-beta\"]\n",
        ),
        (
            "crates/atomos-alpha/Cargo.toml",
            "[package]\nname = \"atomos-alpha\"\n\n[package.metadata.atomos]\ndomain = \"foundation\"\n",
        ),
        ("crates/atomos-alpha/src/lib.rs", ""),
        ("crates/atomos-alpha/src/reading/mod.rs", ""),
        (
            "crates/atomos-alpha/tests/fixtures/app/crates/inner/src/.keep",
            "",
        ),
        (
            "crates/desktop/libraries/atomos-desktop-kit/Cargo.toml",
            "[package]\nname = \"atomos-desktop-kit\"\n",
        ),
        ("crates/desktop/libraries/atomos-desktop-kit/src/lib.rs", ""),
        // A member whose place cannot be read: the domain rule's finding.
        (
            "crates/atomos-beta/Cargo.toml",
            "[package]\nname = \"atomos-beta\"\n",
        ),
        ("crates/atomos-beta/src/lib.rs", ""),
        ("crates/atomos-stray/src/lib.rs", ""),
    ];
    let whole = tree(&files);
    let members = crates(&whole);
    let read: Vec<(&str, Vec<&str>, Vec<&str>)> = members
        .iter()
        .map(|member| {
            (
                member.directory(),
                member.files.iter().map(|(within, _)| *within).collect(),
                member.entries(),
            )
        })
        .collect();
    assert_eq!(
        read,
        [
            (
                "crates/atomos-alpha",
                vec![
                    "Cargo.toml",
                    "src/lib.rs",
                    "src/reading/mod.rs",
                    "tests/fixtures/app/crates/inner/src/.keep"
                ],
                vec!["Cargo.toml", "src", "tests"]
            ),
            (
                "crates/desktop/libraries/atomos-desktop-kit",
                vec!["Cargo.toml", "src/lib.rs"],
                vec!["Cargo.toml", "src"]
            ),
        ]
    );
    let alpha = &members[0];
    assert_eq!(alpha.path("src/lib.rs"), "crates/atomos-alpha/src/lib.rs");
    assert!(alpha.holds("src/reading/mod.rs") && !alpha.holds("src/reading"));
    // No root manifest: no member, and no crate.
    assert!(crates(&tree(&files[1..])).is_empty());
}

/// Verifies: REQ-CI-594. Technique: partition. Oracle: specification.
/// A breach is admitted by the debt whose subject is its own, and by no
/// other.
#[test]
fn a_breach_is_admitted_by_the_debt_of_its_subject_alone() {
    let debts = [Admitted {
        subject: "crates/atomos-alpha/README.md",
        why: "a reason",
        row: "M3.82",
        until: "2027-01-02",
        granted: None,
    }];
    let breaches = by_path(vec![
        at("crates/atomos-alpha/README.md"),
        at("crates/atomos-alpha/README.md.orig"),
        at("crates/atomos-beta/README.md"),
    ]);
    assert_eq!(breaches[0].0, "crates/atomos-alpha/README.md");
    assert_eq!(
        owed(breaches, &debts),
        [
            at("crates/atomos-alpha/README.md.orig"),
            at("crates/atomos-beta/README.md")
        ]
    );
}

/// Verifies: REQ-CI-594. Technique: state-transition. Oracle: invariant.
/// A list of debts only shrinks: every debt whose breach the tree no
/// longer holds is settled, and one it holds is not.
#[test]
fn a_debt_the_tree_no_longer_owes_is_settled() {
    // A tree that holds none of the debts' breaches: each is settled.
    let all = settled(&Tree::new());
    let listed: usize = crate::DEBTS.iter().map(|(_, debts)| debts.len()).sum();
    assert_eq!(all.len(), listed);
    // A tree that holds the protocols' folder and the image's edge to the
    // machine: those two are owed, the rest settled.
    let owing = tree(&[
        (
            "Cargo.toml",
            "[workspace]\nmembers = [\"crates/atomos-wayland-protocols\", \"crates/atomos-image\", \"crates/atomos-init\"]\n",
        ),
        (
            "crates/atomos-wayland-protocols/Cargo.toml",
            "[package]\nname = \"atomos-wayland-protocols\"\n\n[package.metadata.atomos]\ndomain = \"desktop/libraries\"\n",
        ),
        ("crates/atomos-wayland-protocols/src/lib.rs", ""),
        ("crates/atomos-wayland-protocols/protocols/wayland.xml", ""),
        (
            "crates/atomos-image/Cargo.toml",
            "[package]\nname = \"atomos-image\"\n\n[package.metadata.atomos]\ndomain = \"build\"\n\n[dependencies]\natomos-init = { path = \"../atomos-init\" }\n",
        ),
        ("crates/atomos-image/src/lib.rs", ""),
        (
            "crates/atomos-init/Cargo.toml",
            "[package]\nname = \"atomos-init\"\n\n[package.metadata.atomos]\ndomain = \"machine\"\n",
        ),
        ("crates/atomos-init/src/main.rs", ""),
    ]);
    let subjects: Vec<&str> = settled(&owing).iter().map(|debt| debt.subject).collect();
    assert_eq!(subjects.len(), listed - 2, "{subjects:?}");
    assert!(!subjects.contains(&"crates/atomos-wayland-protocols/protocols"));
    assert!(!subjects.contains(&"atomos-image -> atomos-init"));
    assert!(subjects.contains(&"crates/atomos-modules/src/systemfile.rs"));
}

/// Verifies: REQ-CI-596. Technique: partition. Oracle: specification.
/// Of the edges between members, exactly those a build links and the
/// domain table neither permits nor names are breaches: a normal edge the
/// table refuses is one; a permitted edge, a named edge and a development
/// edge are none.
#[test]
fn an_edge_is_a_breach_where_a_build_links_what_the_table_refuses() {
    let edges = tree(&[
        (
            "Cargo.toml",
            "[workspace]\nmembers = [\"crates/atomos-alpha\", \"crates/atomos-builder\", \"crates/atomos-image\", \"crates/atomos-init\", \"crates/atomos-testkit\"]\n",
        ),
        (
            "crates/atomos-alpha/Cargo.toml",
            "[package]\nname = \"atomos-alpha\"\n\n[package.metadata.atomos]\ndomain = \"foundation\"\n",
        ),
        (
            "crates/atomos-builder/Cargo.toml",
            "[package]\nname = \"atomos-builder\"\n\n[package.metadata.atomos]\ndomain = \"build\"\n\n\
             [dependencies]\natomos-alpha = { path = \"../atomos-alpha\" }\natomos-init = { path = \"../atomos-init\" }\n\n\
             [dev-dependencies]\natomos-testkit = { path = \"../atomos-testkit\" }\n",
        ),
        (
            "crates/atomos-image/Cargo.toml",
            "[package]\nname = \"atomos-image\"\n\n[package.metadata.atomos]\ndomain = \"build\"\n",
        ),
        (
            "crates/atomos-init/Cargo.toml",
            "[package]\nname = \"atomos-init\"\n\n[package.metadata.atomos]\ndomain = \"machine\"\n",
        ),
        (
            "crates/atomos-testkit/Cargo.toml",
            "[package]\nname = \"atomos-testkit\"\n\n[package.metadata.atomos]\ndomain = \"test\"\n\n\
             [dependencies]\natomos-image = { path = \"../atomos-image\" }\n",
        ),
    ]);
    let subjects: Vec<String> = direction::breaches(&edges)
        .into_iter()
        .map(|(subject, _)| subject)
        .collect();
    assert_eq!(subjects, ["atomos-builder -> atomos-init"]);
}

/// Verifies: REQ-CI-596. Technique: exhaustive. Oracle: invariant.
/// The places of the domain table reach one another in one direction: no
/// two places reach each other, by any path of the table, so a cycle
/// between crates of two places holds an edge C-CRATES-8 refuses (one
/// within a place, Cargo refuses for a build: a cyclic package
/// dependency).
#[test]
fn the_domain_table_reaches_in_one_direction() {
    let places: Vec<Place> = DOMAINS
        .iter()
        .flat_map(|domain| {
            let groups = domain.groups.iter().map(|group| {
                let component = if group.components { "/one" } else { "" };
                format!("{}/{}{component}", domain.name, group.name)
            });
            (!domain.grouped())
                .then(|| domain.name.to_owned())
                .into_iter()
                .chain(groups)
        })
        .map(|place| place.parse().expect("a place of the table"))
        .collect();
    assert_eq!(places.len(), 15);
    // The places each reaches, by one edge or by many.
    let mut reach: Vec<Vec<bool>> = places
        .iter()
        .map(|from| places.iter().map(|to| from.reaches(to)).collect())
        .collect();
    for via in 0..places.len() {
        for from in 0..places.len() {
            for to in 0..places.len() {
                if reach[from][via] && reach[via][to] {
                    reach[from][to] = true;
                }
            }
        }
    }
    for (from, reached) in places.iter().enumerate() {
        for (to, back) in places.iter().enumerate().skip(from + 1) {
            assert!(
                !(reach[from][to] && reach[to][from]),
                "{reached} and {back} reach each other"
            );
        }
    }
}

/// Verifies: REQ-CI-596. Technique: partition. Oracle: specification.
/// One reader gives a manifest's edges, §4's and C-CRATES-8's alike: each
/// table of the kinds asked for, the manifest's and every target's, each
/// dependency by its package -- renamed in its entry, or by the workspace
/// it inherits from.
#[test]
fn one_reader_gives_the_packages_of_every_table_by_their_names() {
    let manifest: toml::Table = "[dependencies]\natomos-alpha = { path = \"a\" }\n\
         boot = { workspace = true }\n\n\
         [dev-dependencies]\natomos-testkit = { path = \"t\" }\n\n\
         [target.'cfg(unix)'.build-dependencies]\nnames = { path = \"n\", package = \"atomos-names\" }\n"
        .parse()
        .expect("a manifest");
    let workspace: toml::Table = "boot = { path = \"b\", package = \"atomos-init\" }\n"
        .parse()
        .expect("the workspace's dependencies");
    let built = packages(
        &manifest,
        Some(&workspace),
        &["dependencies", "build-dependencies"],
    );
    assert_eq!(
        built.iter().map(String::as_str).collect::<Vec<_>>(),
        ["atomos-alpha", "atomos-init", "atomos-names"]
    );
    let every = packages(
        &manifest,
        None,
        &["dependencies", "dev-dependencies", "build-dependencies"],
    );
    assert_eq!(
        every.iter().map(String::as_str).collect::<Vec<_>>(),
        ["atomos-alpha", "atomos-names", "atomos-testkit", "boot"]
    );
}

/// Verifies: REQ-CI-594. Technique: partition. Oracle: specification.
/// C-CRATES-9 names each entry under `crates/` that lies in no crate's
/// folder once, at the first segment that leads to no folder the tree
/// gives a crate -- a folder said at the first file it holds -- and every
/// link; a folder with a manifest of its own (§5's table's finding) and a
/// component's folder are none.
#[test]
fn an_entry_of_no_crate_is_named_once_and_every_link() {
    let mut strays = tree(&[
        (
            "Cargo.toml",
            "[workspace]\nmembers = [\"crates/atomos-alpha\", \"crates/desktop/apps/dial/atomos-dial\"]\n",
        ),
        (
            "crates/atomos-alpha/Cargo.toml",
            "[package]\nname = \"atomos-alpha\"\n\n[package.metadata.atomos]\ndomain = \"foundation\"\n",
        ),
        ("crates/atomos-alpha/src/lib.rs", ""),
        (
            "crates/desktop/apps/dial/atomos-dial/Cargo.toml",
            "[package]\nname = \"atomos-dial\"\n",
        ),
        ("crates/desktop/apps/dial/atomos-dial/src/main.rs", ""),
        ("crates/desktop/apps/dial/po/LINGUAS", ""),
        ("crates/desktop/apps/notes.md", ""),
        ("crates/atomos-old/src/lib.rs", ""),
        ("crates/atomos-old/src/reading/mod.rs", ""),
        ("crates/atomos-unlisted/Cargo.toml", "[package]\n"),
        ("crates/atomos-unlisted/src/lib.rs", ""),
    ]);
    strays.insert_link("crates/atomos-alpha/README.md");
    let paths: Vec<String> = (folder::ENTRIES.check)(&strays)
        .into_iter()
        .map(|finding| finding.path)
        .collect();
    assert_eq!(
        paths,
        [
            "crates/atomos-old/src/lib.rs",
            "crates/desktop/apps/notes.md",
            "crates/atomos-alpha/README.md"
        ]
    );
}
