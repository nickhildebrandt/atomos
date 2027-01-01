// SPDX-License-Identifier: Apache-2.0

//! C-UNICODE-2 (§6b, decision 0397): every library of the text stack is
//! named in [`LIST`] -- each package `atomos-text` is built or tested with,
//! everything beneath it in `Cargo.lock` -- as one with tables of Unicode
//! or one without; a library with tables names the tests of `atomos-text`
//! that hold every property it reads to the tree's database over every
//! code point, and each is there. A new dependency is refused until it is
//! in the list, and one with tables until its comparison is: the check is
//! total, never a sample (the coordinator's ruling of 2026-12-27 on
//! 0397). A library whose tables the comparison cannot reach all of, by
//! no interface it has, is a development dependency alone: no crate is
//! built with it. And unicode-bidi's one data source is atomos-text's:
//! no manifest turns on `icu_properties`' feature `unicode_bidi`, which
//! makes ICU4X's map of classes a second source, one whose bracket pairs
//! are unicode-bidi's own of Unicode 16.
//!
//! A row of the list, apart by tabs: the package; `none`, `tables` or
//! `tables, development only`; the tests that hold it, apart by spaces, or
//! `-` for one without tables; why. A table matched to the tree (class
//! P): a package not in it, a row of no package beneath the text stack, a
//! test that is not there and a library built with that may only be
//! tested with are found. What the rule cannot see, said: whether a
//! package the list says has no tables has none -- the list's review --
//! and a crate of the tree outside the text stack, whose libraries the
//! rule does not read.

use std::collections::BTreeSet;

use crate::cargo_lock::Graph;
use crate::manifests::{self, finding};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id.
pub(crate) const ID: &str = "C-UNICODE-2";

/// The list of the text stack's libraries.
const LIST: &str = "ci/unicode-libraries.tsv";

/// The crate of the text stack, whose libraries the list names.
const STACK: &str = "atomos-text";

/// The tests that hold a library's tables to the tree's database.
const TESTS: &str = "crates/atomos-text/tests/character_database.rs";

/// The workspace's lock.
const LOCK: &str = "Cargo.lock";

/// The workspace's manifest.
const ROOT: &str = "Cargo.toml";

/// ICU4X's properties, and its feature that makes a second data source.
const GLUE: (&str, &str) = ("icu_properties", "unicode_bidi");

/// What a row says of its package's tables.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// None.
    None,
    /// Tables, every property of which the tests compare.
    Tables,
    /// Tables some of which no interface reaches: a development
    /// dependency alone.
    Development,
}

impl Kind {
    /// The kind a row's second column names.
    fn of(word: &str) -> Option<Self> {
        match word {
            "none" => Some(Self::None),
            "tables" => Some(Self::Tables),
            "tables, development only" => Some(Self::Development),
            _ => None,
        }
    }
}

/// A row of the list.
struct Row<'a> {
    /// Its line.
    line: usize,
    /// The package.
    package: &'a str,
    /// What it says of the package's tables.
    kind: Kind,
    /// The tests that hold them.
    tests: Vec<&'a str>,
}

/// The rows of `text`; what is no row a finding.
fn rows<'a>(text: &'a str, found: &mut Vec<Finding>) -> Vec<Row<'a>> {
    let mut rows = Vec::new();
    for (index, line) in text.lines().enumerate() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split('\t').collect();
        let row = match fields[..] {
            [package, kind, tests, why] if !why.trim().is_empty() => {
                Kind::of(kind).and_then(|kind| {
                    let tests: Vec<&str> = tests.split(' ').filter(|test| *test != "-").collect();
                    (tests.is_empty() == (kind == Kind::None)).then_some(Row {
                        line: index + 1,
                        package,
                        kind,
                        tests,
                    })
                })
            }
            _ => None,
        };
        match row {
            Some(row) => rows.push(row),
            None => found.push(finding(
                LIST,
                index + 1,
                ID,
                "is no row: the package, a tab, none or tables or `tables, development only`, \
                 a tab, the tests that hold its tables apart by spaces or - where it has none, \
                 a tab and why"
                    .to_owned(),
            )),
        }
    }
    rows
}

/// C-UNICODE-2.
fn check(tree: &Tree) -> Vec<Finding> {
    let mut found = Vec::new();
    let root = manifests::toml_of(tree, ROOT, ID)
        .map_err(|unread| found.push(unread))
        .ok();
    let inherited = root.as_ref().and_then(manifests::workspace_dependencies);
    if let Some(table) = inherited {
        // The workspace's own entries, read as a crate's would be.
        let mut entries = toml::Table::new();
        entries.insert("dependencies".to_owned(), toml::Value::Table(table.clone()));
        glued(ROOT, &manifests::declared(&entries, None), &mut found);
    }
    let mut built = BTreeSet::new();
    for path in manifests::crate_manifests(tree) {
        let Ok(manifest) = manifests::toml_of(tree, path, ID).map_err(|unread| found.push(unread))
        else {
            continue;
        };
        glued(path, &manifests::declared(&manifest, inherited), &mut found);
        for package in manifests::packages(
            &manifest,
            inherited,
            &["dependencies", "build-dependencies"],
        ) {
            built.insert((package, path));
        }
    }
    let graph = match Graph::of(tree, LOCK) {
        None => return found,
        Some(Err((line, why))) => {
            found.push(finding(LOCK, line, ID, why));
            return found;
        }
        Some(Ok(graph)) => graph,
    };
    let mut stack = graph.beneath(STACK);
    stack.remove(STACK);
    let text = tree
        .file(LIST)
        .map_or_else(Default::default, String::from_utf8_lossy);
    let tests = tree
        .file(TESTS)
        .map_or_else(Default::default, String::from_utf8_lossy);
    let rows = rows(&text, &mut found);
    let mut named = BTreeSet::new();
    for row in &rows {
        let say = |message: String| finding(LIST, row.line, ID, message);
        if !named.insert(row.package) {
            found.push(say(format!("names {} a second time", row.package)));
        }
        if !stack.contains(row.package) {
            found.push(say(format!(
                "names {}, which {STACK} is neither built nor tested with: take the row out",
                row.package
            )));
        }
        for test in row
            .tests
            .iter()
            .filter(|test| !tests.contains(&format!("fn {test}(")))
        {
            found.push(say(format!(
                "names the test {test}, which {TESTS} holds not: a library's tables are held by \
                 tests that are there"
            )));
        }
        if row.kind == Kind::Development {
            for (_, path) in built.iter().filter(|(package, _)| package == row.package) {
                found.push(finding(
                    path,
                    0,
                    ID,
                    format!(
                        "builds with {}, whose tables {LIST} says no interface lets the tests \
                         reach all of: a development dependency alone until they are (decision \
                         0397)",
                        row.package
                    ),
                ));
            }
        }
    }
    for package in stack.iter().filter(|package| !named.contains(*package)) {
        found.push(finding(
            LIST,
            0,
            ID,
            format!(
                "names not {package}, which {STACK} is built or tested with: a row says whether it \
                 has tables of Unicode and, where it has, the tests that hold every property it \
                 reads to the tree's database (decision 0397)"
            ),
        ));
    }
    found
}

/// A finding at `path` for each of `declared` that turns on [`GLUE`].
fn glued(path: &str, declared: &[manifests::Declared], found: &mut Vec<Finding>) {
    let (package, feature) = GLUE;
    if declared
        .iter()
        .any(|entry| entry.package == package && entry.features.iter().any(|on| on == feature))
    {
        found.push(finding(
            path,
            0,
            ID,
            format!(
                "turns on the feature {feature} of {package}, which makes ICU4X's map of classes \
                 a second data source of unicode-bidi, whose bracket pairs are of Unicode 16: \
                 atomos_text::bidirectional::Properties is the one (decision 0397)"
            ),
        ));
    }
}

/// A workspace of the text stack and one crate besides it.
const WORKSPACE: (&str, &str) = (
    ROOT,
    "[workspace]\nmembers = [\"crates/*\"]\n\n[workspace.dependencies]\n\
     icu_properties = { version = \"2.4.0\", features = [\"compiled_data\"] }\n\
     harfrust = \"0.16.2\"\n",
);

/// The text stack's manifest, which tests with the shaper alone.
const TEXT: (&str, &str) = (
    "crates/atomos-text/Cargo.toml",
    "[package]\nname = \"atomos-text\"\n\n[dependencies]\nicu_properties = { workspace = true \
     }\n\n[dev-dependencies]\nharfrust = { workspace = true }\n",
);

/// The lock: the text stack on ICU4X's properties, their data and the
/// shaper, both of which bring smallvec, one package reached twice.
const LOCKED: (&str, &str) = (
    LOCK,
    "version = 4\n\n[[package]]\nname = \"atomos-text\"\nversion = \"0.1.0\"\ndependencies = \
     [\n \"harfrust\",\n \"icu_properties\",\n]\n\n[[package]]\nname = \"harfrust\"\nversion = \
     \"0.16.2\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n\
     dependencies = [\n \"smallvec\",\n]\n\n[[package]]\nname = \"icu_properties\"\nversion = \
     \"2.4.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n\
     dependencies = [\n \"icu_properties_data\",\n \"smallvec\",\n]\n\n[[package]]\nname = \
     \"icu_properties_data\"\nversion = \"2.4.0\"\nsource = \
     \"registry+https://github.com/rust-lang/crates.io-index\"\n\n[[package]]\nname = \
     \"smallvec\"\nversion = \"1.15.1\"\nsource = \
     \"registry+https://github.com/rust-lang/crates.io-index\"\n",
);

/// The tests that hold the tables.
const HELD: (&str, &str) = (
    TESTS,
    "#[test]\nfn icu4x_agrees() {}\n\n#[test]\nfn harfrust_agrees() {}\n",
);

/// The list, every library of the lock in it.
const LISTED: (&str, &str) = (
    LIST,
    "# The text stack's libraries.\nharfrust\ttables, development only\tharfrust_agrees\tits \
     shapers' tables are private\nicu_properties\tnone\t-\tICU4X's code; its data is \
     icu_properties_data's\nicu_properties_data\ttables\ticu4x_agrees\tICU4X's compiled data\n\
     smallvec\tnone\t-\tsmall vectors\n",
);

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "every library atomos-text is built or tested with is in ci/unicode-libraries.tsv, \
            each with tables held by tests of atomos-text that are there, one whose tables no \
            interface reaches all of a development dependency alone, and no manifest turns on \
            icu_properties' feature unicode_bidi",
    verifies: &[],
    // A table matched to the tree (decision 0279): the lock's libraries
    // and the manifests.
    class: Class::Positive,
    set: Set::Deps,
    reach: Reach::Tree,
    places: &[ROOT, LOCK, LIST, "crates/"],
    reads: Reads::Text,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "ICU4X's glue to unicode-bidi turned on",
            files: &[
                (
                    ROOT,
                    "[workspace]\nmembers = [\"crates/*\"]\n\n[workspace.dependencies]\n\
                     icu_properties = { version = \"2.4.0\", features = [\"compiled_data\", \
                     \"unicode_bidi\"] }\nharfrust = \"0.16.2\"\n",
                ),
                TEXT,
                LOCKED,
                HELD,
                LISTED,
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "Cargo.toml",
                    line: 0,
                    says: "turns on the feature unicode_bidi of icu_properties, which makes ICU4X's map of classes a second data source of unicode-bidi, whose bracket pairs are of",
                },
                Expected {
                    path: "crates/atomos-text/Cargo.toml",
                    line: 0,
                    says: "turns on the feature unicode_bidi of icu_properties, which makes ICU4X's map of classes a second data source of unicode-bidi, whose bracket pairs are of",
                },
            ]),
        },
        Breaker {
            name: "a library of the text stack the list names not",
            files: &[
                WORKSPACE,
                TEXT,
                LOCKED,
                HELD,
                (
                    LIST,
                    "harfrust\ttables, development only\tharfrust_agrees\tits shapers' tables \
                     are private\nicu_properties\tnone\t-\tICU4X's code\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "ci/unicode-libraries.tsv",
                    line: 0,
                    says: "names not icu_properties_data, which atomos-text is built or tested with: a row says whether it has tables of Unicode and, where it has, the tests that hold",
                },
                Expected {
                    path: "ci/unicode-libraries.tsv",
                    line: 0,
                    says: "names not smallvec, which atomos-text is built or tested with: a row says whether it has tables of Unicode and, where it has, the tests that hold every",
                },
            ]),
        },
        Breaker {
            name: "a row of a library beneath no crate of the text stack",
            files: &[
                WORKSPACE,
                TEXT,
                LOCKED,
                HELD,
                (
                    LIST,
                    "harfrust\ttables, development only\tharfrust_agrees\tprivate tables\n\
                     icu_properties\tnone\t-\tICU4X's code\nicu_properties_data\ttables\t\
                     icu4x_agrees\tdata\nregex-syntax\ttables\ticu4x_agrees\tnot the text \
                     stack's\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "ci/unicode-libraries.tsv",
                    line: 4,
                    says: "names regex-syntax, which atomos-text is neither built nor tested with: take the row out",
                },
                Expected {
                    path: "ci/unicode-libraries.tsv",
                    line: 0,
                    says: "names not smallvec, which atomos-text is built or tested with: a row says whether it has tables of Unicode and, where it has, the tests that hold every",
                },
            ]),
        },
        Breaker {
            name: "a library named twice",
            files: &[
                WORKSPACE,
                TEXT,
                LOCKED,
                HELD,
                (
                    LIST,
                    "harfrust\ttables, development only\tharfrust_agrees\tprivate tables\n\
                     icu_properties\tnone\t-\tICU4X's code\nicu_properties_data\ttables\t\
                     icu4x_agrees\tdata\nicu_properties_data\ttables\ticu4x_agrees\tdata\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "ci/unicode-libraries.tsv",
                    line: 4,
                    says: "names icu_properties_data a second time",
                },
                Expected {
                    path: "ci/unicode-libraries.tsv",
                    line: 0,
                    says: "names not smallvec, which atomos-text is built or tested with: a row says whether it has tables of Unicode and, where it has, the tests that hold every",
                },
            ]),
        },
        Breaker {
            name: "tables held by a test that is not there",
            files: &[
                WORKSPACE,
                TEXT,
                LOCKED,
                (TESTS, "#[test]\nfn harfrust_agrees() {}\n"),
                LISTED,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/unicode-libraries.tsv",
                line: 4,
                says: "names the test icu4x_agrees, which crates/atomos-text/tests/character_database.rs holds not: a library's tables are held by tests that are there",
            }]),
        },
        Breaker {
            name: "a library of unreached tables a crate is built with",
            files: &[
                WORKSPACE,
                (
                    "crates/atomos-text/Cargo.toml",
                    "[package]\nname = \"atomos-text\"\n\n[dependencies]\nicu_properties = { \
                     workspace = true }\nharfrust = { workspace = true }\n",
                ),
                LOCKED,
                HELD,
                LISTED,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-text/Cargo.toml",
                line: 0,
                says: "builds with harfrust, whose tables ci/unicode-libraries.tsv says no interface lets the tests reach all of: a development dependency alone until they are",
            }]),
        },
        Breaker {
            name: "rows that are none: a library of tables held by no test, one without that \
                   names one, a kind of no meaning, a row of three columns",
            files: &[
                WORKSPACE,
                TEXT,
                LOCKED,
                HELD,
                (
                    LIST,
                    "harfrust\ttables\t-\tno test\nicu_properties\tnone\ticu4x_agrees\ta test\n\
                     icu_properties_data\tsome\ticu4x_agrees\tdata\nunicode-bidi\tnone\t-\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "ci/unicode-libraries.tsv",
                    line: 1,
                    says: "is no row: the package, a tab, none or tables or `tables, development only`, a tab, the tests that hold its tables apart by spaces or - where it has none, a",
                },
                Expected {
                    path: "ci/unicode-libraries.tsv",
                    line: 2,
                    says: "is no row: the package, a tab, none or tables or `tables, development only`, a tab, the tests that hold its tables apart by spaces or - where it has none, a",
                },
                Expected {
                    path: "ci/unicode-libraries.tsv",
                    line: 3,
                    says: "is no row: the package, a tab, none or tables or `tables, development only`, a tab, the tests that hold its tables apart by spaces or - where it has none, a",
                },
                Expected {
                    path: "ci/unicode-libraries.tsv",
                    line: 4,
                    says: "is no row: the package, a tab, none or tables or `tables, development only`, a tab, the tests that hold its tables apart by spaces or - where it has none, a",
                },
                Expected {
                    path: "ci/unicode-libraries.tsv",
                    line: 0,
                    says: "names not harfrust, which atomos-text is built or tested with: a row says whether it has tables of Unicode and, where it has, the tests that hold every",
                },
                Expected {
                    path: "ci/unicode-libraries.tsv",
                    line: 0,
                    says: "names not icu_properties, which atomos-text is built or tested with: a row says whether it has tables of Unicode and, where it has, the tests that hold every",
                },
                Expected {
                    path: "ci/unicode-libraries.tsv",
                    line: 0,
                    says: "names not icu_properties_data, which atomos-text is built or tested with: a row says whether it has tables of Unicode and, where it has, the tests that hold",
                },
                Expected {
                    path: "ci/unicode-libraries.tsv",
                    line: 0,
                    says: "names not smallvec, which atomos-text is built or tested with: a row says whether it has tables of Unicode and, where it has, the tests that hold every",
                },
            ]),
        },
        Breaker {
            name: "a crate's manifest that is no TOML",
            files: &[
                WORKSPACE,
                ("crates/atomos-text/Cargo.toml", "[package\n"),
                LOCKED,
                HELD,
                LISTED,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-text/Cargo.toml",
                line: 1,
                says: "crates/atomos-text/Cargo.toml is no TOML: unclosed table, expected `]`",
            }]),
        },
        Breaker {
            name: "a lock that is no lock",
            files: &[
                WORKSPACE,
                TEXT,
                (LOCK, "[[package]]\nversion = \"1\"\n"),
                HELD,
                LISTED,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "Cargo.lock",
                line: 1,
                says: "Cargo.lock is no lock Cargo writes: it says no version of its form before its first package",
            }]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "every library of the text stack in the list, its tables held",
        files: &[WORKSPACE, TEXT, LOCKED, HELD, LISTED],
        links: &[],
    }]),
};
