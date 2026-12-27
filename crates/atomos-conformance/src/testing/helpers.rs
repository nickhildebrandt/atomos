// SPDX-License-Identifier: Apache-2.0

//! §5d rule 30: a helper two test files of one crate need is written once,
//! in that crate's `tests/common/`. A name a crate's `tests/` defines at
//! the top level of two files -- a `fn`, a `struct` or an `enum` -- is
//! found, whether the two are one helper copied or two meanings under one
//! name: the first moves into `tests/common/`, the second is named for
//! what each is. Not counted: a test's function, `main` of a test target
//! the crate's manifest runs without the harness (`[[test]]` with `harness
//! = false`, by its `path`, or else its `name`), `tests/common/` itself,
//! which is where the shared one lives, and `tests/golden/`, whose Rust is
//! a generator's output that a test compiles (rule 32). An exception is a
//! row of `ci/test-helpers.tsv` -- the crate, the name and why -- and a row
//! that excepts no name defined twice is found too, so that the list only
//! shrinks.
//!
//! It ports `check_test_helpers`, which read an item at the start of a line
//! and a test by the attribute lines above it: here a file's own items are
//! read from its tokens, which is the same for every file rustfmt wrote,
//! and a finding is at the definition in the second of the files, by
//! their order, naming them all.

use std::collections::{BTreeMap, BTreeSet};

use proc_macro2::{Delimiter, TokenStream, TokenTree};

use super::{crate_of, sources};
use crate::listed::Listed;
use crate::manifests::toml_of;
use crate::syntax::{is_test_function_attribute, place, unraw, within_crate};
use crate::test_code::CRATES;
use crate::unsafety::attribute;
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-TESTCODE-3";

/// The list of the exceptions, from the root.
const LIST: &str = "ci/test-helpers.tsv";

/// A row of the list, as its header writes it.
const FORM: &str = "<crate>, a tab, the name, a tab, why the two files cannot share one helper";

/// A place in a file: its line and column, from one.
type Place = (usize, usize);

/// A crate's manifest whose two targets run without the harness, one by
/// its path and one by its name.
const MANIFEST: (&str, &str) = (
    "crates/atomos-a/Cargo.toml",
    "[package]\nname = \"atomos-a\"\n\n[[test]]\nname = \"flood\"\npath = \"tests/./flood.rs\"\n\
     harness = false\n\n[[test]]\nname = \"apt\"\nharness = false\n\n[dependencies]\n",
);

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "a name two files of one crate's tests/ define is one helper of its tests/common/",
    verifies: &["REQ-CI-42"],
    // Positive (decision 0279): each crate's tests define a name once,
    // matched against the list of the exceptions both ways.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::Tree,
    places: &[CRATES, LIST],
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a struct copied into two files of the tests",
            files: &[
                (
                    "crates/atomos-a/tests/one.rs",
                    "struct Workspace;\n#[test]\nfn one_holds_here() {}\n",
                ),
                (
                    "crates/atomos-a/tests/two.rs",
                    "pub(crate) struct Workspace(u8);\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/tests/two.rs",
                line: 1,
                says: "Workspace is defined in one.rs and two.rs of the crate's tests",
            }]),
        },
        Breaker {
            name: "two meanings under one name, in three files, and main of two harnessed targets",
            files: &[
                MANIFEST,
                (
                    "crates/atomos-a/tests/a.rs",
                    "enum Recording {}\nfn main() {}\n",
                ),
                (
                    "crates/atomos-a/tests/b.rs",
                    "pub const unsafe extern \"C\" fn Recording() {}\nfn main() {}\n",
                ),
                (
                    "crates/atomos-a/tests/c/mod.rs",
                    "#[derive(Debug)]\npub async\tfn Recording() {}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-a/tests/b.rs",
                    line: 1,
                    says: "Recording is defined in a.rs, b.rs and c/mod.rs of the crate's tests",
                },
                Expected {
                    path: "crates/atomos-a/tests/b.rs",
                    line: 2,
                    says: "main is defined in a.rs and b.rs of the crate's tests",
                },
            ]),
        },
        Breaker {
            name: "a row that excepts no name defined twice, and a row without its reason",
            files: &[
                (LIST, "atomos-a\tgone\twhy\natomos-a\tlater\n"),
                ("crates/atomos-a/src/lib.rs", "fn f() {}\n"),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: LIST,
                    line: 1,
                    says: "lists gone in atomos-a, which its tests no longer define twice",
                },
                Expected {
                    path: LIST,
                    line: 2,
                    says: "lists atomos-a without all of its columns",
                },
                Expected {
                    path: LIST,
                    line: 2,
                    says: "lists later in atomos-a, which its tests no longer define twice",
                },
            ]),
        },
        Breaker {
            name: "a file of the tests the lexer refuses",
            files: &[("crates/atomos-a/tests/a.rs", "fn f() { \"open }")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/tests/a.rs",
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "one helper in tests/common/, tests and mains, a listed name, goldens and inner items",
        files: &[
            MANIFEST,
            (LIST, "# The exceptions.\natomos-a\tlisted\twhy\n"),
            (
                "crates/atomos-a/tests/common/mod.rs",
                "pub fn directory() {}\n",
            ),
            (
                "crates/atomos-a/tests/common/more.rs",
                "pub fn directory() {}\n",
            ),
            (
                "crates/atomos-a/tests/golden/a/out.rs",
                "pub fn directory() {}\n",
            ),
            (
                "crates/atomos-a/tests/flood.rs",
                "fn main() {}\nfn listed() {}\n#[test]\nfn a_flood_drains() {}\n",
            ),
            (
                "crates/atomos-a/tests/apt.rs",
                "fn main() {}\nfn listed() {}\n#[tokio::test(flavor = \"x\")]\n#[ignore]\n\
                 async\tfn a_flood_drains() {}\n",
            ),
            (
                "crates/atomos-a/tests/inner.rs",
                "mod inner {\n    fn directory() {}\n}\nconst S: &str = \"fn directory() {}\";\n\
                 impl X {\n    fn listed() {}\n}\n",
            ),
            ("crates/atomos-b/tests/a.rs", "fn directory() {}\n"),
            ("crates/atomos-c/tests/a.rs", "fn directory() {}\n"),
        ],
        links: &[],
    }]),
};

/// The path of a Rust file of a crate's `tests/` from there, where it is
/// one the rule reads: neither in `tests/common/` nor in `tests/golden/`.
fn within_tests(path: &str) -> Option<&str> {
    let inside = within_crate(path).strip_prefix("tests/")?;
    (path.starts_with(CRATES) && !inside.starts_with("common/") && !inside.starts_with("golden/"))
        .then_some(inside)
}

/// `path` with its `.` parts gone and each `..` taking the part before it.
fn normal(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." if parts.last().is_some_and(|last| *last != "..") => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    parts.join("/")
}

/// The files of a crate, from its root, whose test targets its `manifest`
/// runs without the harness: each `[[test]]` whose `harness` is not
/// `true`, by its `path`, or by its `name` under `tests/`.
fn unharnessed(manifest: &toml::Table) -> BTreeSet<String> {
    let named = |target: &toml::Table, key: &str| {
        target
            .get(key)
            .and_then(toml::Value::as_str)
            .filter(|text| !text.is_empty())
            .map(str::to_owned)
    };
    manifest
        .get("test")
        .and_then(toml::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(toml::Value::as_table)
        .filter(|target| {
            target
                .get("harness")
                .is_some_and(|harness| harness.as_bool() != Some(true))
        })
        .filter_map(|target| {
            named(target, "path")
                .map(|path| normal(&path))
                .or_else(|| named(target, "name").map(|name| format!("tests/{name}.rs")))
        })
        .collect()
}

/// A name a file defines at its top level.
#[derive(Debug)]
struct Defined {
    /// The name.
    name: String,
    /// Where it is.
    at: Place,
    /// Whether it is a test's function.
    test: bool,
}

/// Every `fn`, `struct` and `enum` the file of `tokens` defines at its top
/// level: after its outer attributes, a visibility and the qualifiers
/// `const`, `async`, `unsafe` and `extern` with its ABI.
fn defined(tokens: TokenStream) -> Vec<Defined> {
    let stream: Vec<TokenTree> = tokens.into_iter().collect();
    let mut found = Vec::new();
    let mut test = false;
    let mut at = 0;
    while at < stream.len() {
        if let Some((inner, body)) = attribute(&stream, at) {
            test |= !inner && is_test_function_attribute(&body);
            at += if inner { 3 } else { 2 };
            continue;
        }
        if let TokenTree::Ident(word) = &stream[at] {
            let word = word.to_string();
            match word.as_str() {
                "pub" => {
                    at += 1;
                    if matches!(stream.get(at), Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Parenthesis)
                    {
                        at += 1;
                    }
                    continue;
                }
                "const" | "async" | "unsafe" => {
                    at += 1;
                    continue;
                }
                "extern" => {
                    at += 1;
                    if matches!(stream.get(at), Some(TokenTree::Literal(_))) {
                        at += 1;
                    }
                    continue;
                }
                "fn" | "struct" | "enum" => {
                    if let Some(TokenTree::Ident(name)) = stream.get(at + 1) {
                        found.push(Defined {
                            name: unraw(name),
                            at: place(name.span()),
                            test: test && word == "fn",
                        });
                        test = false;
                        at += 2;
                        continue;
                    }
                }
                _ => {}
            }
        }
        test = false;
        at += 1;
    }
    found
}

/// `files` as a sentence names them: `a.rs, b.rs and c.rs`.
fn said(files: &[&str]) -> String {
    match files.split_last() {
        Some((last, before)) if !before.is_empty() => format!("{} and {last}", before.join(", ")),
        _ => files.join(""),
    }
}

/// The names the crates' tests define, each by its crate -- its folder's
/// name and its directory -- and itself, with the files of the crate's tests
/// that define it, each with its first place there.
type Names<'a> = BTreeMap<((&'a str, &'a str), String), BTreeMap<&'a str, Place>>;

/// Every place in `tree` that breaks the rule.
fn check(tree: &Tree) -> Vec<Finding> {
    let (listed, mut findings) = Listed::read(tree, LIST, 2, ID, FORM);
    let (files, unreadable) = sources(tree, ID, |path| within_tests(path).is_some());
    findings.extend(unreadable);
    let mut manifests: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    // Each crate's name, by the crate -- its folder's name and its
    // directory -- and the files of its tests that define it, each with its
    // first place there.
    let mut names: Names<'_> = BTreeMap::new();
    for (path, tokens) in files {
        let (directory, crate_name) = crate_of(path);
        let inside = within_tests(path).unwrap_or_default();
        let unharnessed = manifests.entry(directory).or_insert_with(|| {
            let path = format!("{directory}/Cargo.toml");
            if tree.file(&path).is_none() {
                return BTreeSet::new();
            }
            // A manifest that is no TOML is a finding: which of the crate's
            // tests run without the harness is then unknown.
            toml_of(tree, &path, ID).map_or_else(
                |finding| {
                    findings.push(finding);
                    BTreeSet::new()
                },
                |manifest| unharnessed(&manifest),
            )
        });
        for Defined { name, at, test } in defined(tokens) {
            if test || (name == "main" && unharnessed.contains(&format!("tests/{inside}"))) {
                continue;
            }
            names
                .entry(((crate_name, directory), name))
                .or_default()
                .entry(inside)
                .or_insert(at);
        }
    }
    let mut excepted: Vec<Vec<String>> = Vec::new();
    for (((crate_name, directory), name), files) in &names {
        let Some((second, (line, column))) = files.iter().nth(1) else {
            continue;
        };
        if listed.admits(&[crate_name, name]) {
            excepted.push(vec![(*crate_name).to_owned(), name.clone()]);
            continue;
        }
        let all: Vec<&str> = files.keys().copied().collect();
        findings.push(Finding {
            path: format!("{directory}/tests/{second}"),
            line: *line,
            column: *column,
            rule: ID,
            message: format!(
                "{name} is defined in {} of the crate's tests: one helper copied moves into \
                 tests/common/ and is used from there; two meanings under one name are each \
                 named for what they are",
                said(&all)
            ),
        });
    }
    findings.extend(listed.unused(tree, &excepted, ID, |key| {
        let parts: Vec<&str> = key.iter().rev().map(String::as_str).collect();
        format!(
            "lists {}, which its tests no longer define twice",
            parts.join(" in ")
        )
    }));
    findings
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{RULE, check, defined, normal, said, unharnessed};
    use crate::Tree;
    use crate::syntax::lexed;

    /// Each finding of `tree`, as it is said, in order.
    fn found(tree: &Tree) -> Vec<String> {
        let mut said: Vec<String> = check(tree).iter().map(ToString::to_string).collect();
        said.sort();
        said
    }

    /// The finding of `name` defined in `files`, at `at`.
    fn twice(at: &str, name: &str, files: &str) -> String {
        format!(
            "{at}: {name} is defined in {files} of the crate's tests: one helper copied moves \
             into tests/common/ and is used from there; two meanings under one name are each \
             named for what they are (C-TESTCODE-3)"
        )
    }

    /// Verifies: REQ-CI-42. Technique: partition (each failure kind of
    /// `check_test_helpers`: a name in two files, in three, a stale row, a
    /// row without its reason; an unreadable file). Oracle: specification
    /// -- `check_test_helpers`'s findings on the same files.
    #[test]
    fn each_breaker_is_found_as_the_legacy_check_found_it() {
        let found: Vec<Vec<String>> = RULE
            .breakers
            .all()
            .iter()
            .map(|case| found(&case.tree()))
            .collect();
        assert_eq!(
            found,
            [
                vec![twice(
                    "crates/atomos-a/tests/two.rs:1:19",
                    "Workspace",
                    "one.rs and two.rs"
                )],
                vec![
                    twice(
                        "crates/atomos-a/tests/b.rs:1:32",
                        "Recording",
                        "a.rs, b.rs and c/mod.rs"
                    ),
                    twice("crates/atomos-a/tests/b.rs:2:4", "main", "a.rs and b.rs"),
                ],
                vec![
                    "ci/test-helpers.tsv:1:0: lists gone in atomos-a, which its tests no \
                     longer define twice: take the row out, the list only shrinks \
                     (C-TESTCODE-3)"
                        .to_owned(),
                    "ci/test-helpers.tsv:2:0: lists atomos-a without all of its columns: \
                     write <crate>, a tab, the name, a tab, why the two files cannot share \
                     one helper (C-TESTCODE-3)"
                        .to_owned(),
                    "ci/test-helpers.tsv:2:0: lists later in atomos-a, which its tests no \
                     longer define twice: take the row out, the list only shrinks \
                     (C-TESTCODE-3)"
                        .to_owned(),
                ],
                vec![
                    "crates/atomos-a/tests/a.rs:0:0: is no Rust the rule can read (line 1, \
                     column 10: cannot parse string into token stream; the compiler refuses it \
                     too) (C-TESTCODE-3)"
                        .to_owned()
                ],
            ]
        );
    }

    /// Verifies: REQ-CI-42. Technique: fault-injection. Oracle:
    /// specification -- a manifest that is no TOML fails closed, at the line
    /// where its reading stopped.
    #[test]
    fn a_manifest_that_cannot_be_read_is_a_finding_at_its_line() {
        let mut tree = Tree::new();
        tree.insert("ci/test-helpers.tsv", "");
        tree.insert(
            "crates/atomos-a/Cargo.toml",
            "[package]\nname = \"atomos-a\"\n[[test]\n",
        );
        tree.insert("crates/atomos-a/tests/a.rs", "fn main() {}\n");
        tree.insert("crates/atomos-a/tests/b.rs", "fn main() {}\n");
        let found: Vec<String> = check(&tree).iter().map(ToString::to_string).collect();
        assert_eq!(found.len(), 2, "{found:?}");
        assert_eq!(
            found[0],
            "crates/atomos-a/Cargo.toml:3:0: crates/atomos-a/Cargo.toml is no TOML: unclosed \
             array table, expected `]` (C-TESTCODE-3)"
        );
        assert!(
            found[1].starts_with("crates/atomos-a/tests/b.rs:"),
            "{found:?}"
        );
    }

    /// Verifies: REQ-CI-42. Technique: partition (a target by its path,
    /// by its name, harnessed, without either; a table after it; keys that
    /// only begin alike). Oracle: specification -- the legacy check's
    /// reading of `[[test]]` tables.
    #[test]
    fn the_targets_without_the_harness_are_read_from_the_manifest() {
        let manifest = "[[test]] # first\nname = \"by_name\"\nharness=false\n\n[[test]]\n\
                        path = \"./tests/../tests/by_path.rs\"\nharness = false\n\
                        name = \"ignored\"\n\n[[test]]\nname = \"harnessed\"\n\n[[test]]\n\
                        harness = false\npaths = \"tests/not.rs\"\nname = \"\"\n\n\
                        [dependencies]\nharness = false\nname = \"other\"\n";
        assert_eq!(
            unharnessed(&manifest.parse().expect("the manifest is TOML"))
                .into_iter()
                .collect::<Vec<_>>(),
            ["tests/by_name.rs", "tests/by_path.rs"]
        );
        assert_eq!(normal("../a/./b/../c.rs"), "../a/c.rs");
        assert_eq!(said(&[]), "");
        assert_eq!(said(&["a.rs"]), "a.rs");
    }

    /// Verifies: REQ-CI-42. Technique: partition (`extern` with and
    /// without its ABI, a keyword with no name after it, a test's struct).
    /// Oracle: specification -- the legacy check's expression of an item,
    /// `(pub )?(const )?(async )?(unsafe )?(extern )?(fn|struct|enum) name`.
    #[test]
    fn the_items_of_the_file_s_own_are_read_after_their_qualifiers() {
        let (_, tokens) = lexed(
            "a.rs",
            b"extern crate alloc;\nextern fn plain() {}\nunsafe extern \"C\" fn abi() {}\n\
              #[test]\nstruct Case;\nenum <T> {}\nfn",
            "\u{a7}0",
        )
        .expect("Rust");
        let found: Vec<(String, usize, bool)> = defined(tokens)
            .into_iter()
            .map(|item| (item.name, item.at.0, item.test))
            .collect();
        assert_eq!(
            found,
            [
                ("plain".to_owned(), 2, false),
                ("abi".to_owned(), 3, false),
                ("Case".to_owned(), 5, false)
            ]
        );
    }

    /// Verifies: REQ-CI-42. Technique: state transition (a listed name
    /// defined twice; then once). Oracle: specification -- the list only
    /// shrinks.
    #[test]
    fn a_listed_name_passes_while_it_is_defined_twice_and_is_found_after() {
        let mut tree = RULE.breakers.all()[0].tree();
        tree.insert("ci/test-helpers.tsv", "atomos-a\tWorkspace\twhy\n");
        assert_eq!(found(&tree), Vec::<String>::new());
        tree.insert("crates/atomos-a/tests/two.rs", "struct Other;\n");
        assert_eq!(
            found(&tree),
            [
                "ci/test-helpers.tsv:1:0: lists Workspace in atomos-a, which its tests no longer \
                 define twice: take the row out, the list only shrinks (C-TESTCODE-3)"
            ]
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-42. Technique: property. Oracle: invariant --
        /// any text in a file of the tests or the manifest is read without a
        /// panic, and every finding is of the tests or the manifest.
        #[test]
        fn any_text_is_read_without_a_panic(text in ".{0,300}") {
            let mut tree = Tree::new();
            tree.insert("crates/atomos-a/tests/a.rs", text.as_bytes());
            tree.insert("crates/atomos-a/tests/b.rs", text.as_bytes());
            tree.insert("crates/atomos-a/Cargo.toml", text.as_bytes());
            for finding in check(&tree) {
                prop_assert!(
                    finding.path.starts_with("crates/atomos-a/tests/")
                        || finding.path == "crates/atomos-a/Cargo.toml",
                    "{}",
                    finding
                );
            }
        }

        /// Verifies: REQ-CI-42. Technique: metamorphic. Oracle: invariant --
        /// a helper of another crate's tests, defined once, added to a tree
        /// leaves its findings as they were.
        #[test]
        fn another_crate_s_helper_changes_no_finding(index in 0usize..4) {
            let base = RULE.breakers.all()[index].tree();
            let mut grown = base.clone();
            grown.insert("crates/atomos-z/tests/a.rs", "fn Workspace() {}\nstruct Recording;\n");
            prop_assert_eq!(check(&grown), check(&base));
        }
    }
}
