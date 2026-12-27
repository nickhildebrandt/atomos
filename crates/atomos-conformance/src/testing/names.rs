// SPDX-License-Identifier: Apache-2.0

//! §5d rule 21: a test is named as the sentence it proves -- a test per
//! case file or per module too -- and a sentence has three words at the
//! least: `the_syntax_cases_render_as_jinja2_does`,
//! `hostname_writes_its_goldens`.
//!
//! Every function under a test's attribute -- a path whose last segment is
//! `test`, `#[test]` or `#[tokio::test]` -- in a Rust file of the crates,
//! `src/` and `tests/` alike and within a macro's body, is held to it: its
//! name split at `_`, the empty parts left out, has three parts at the
//! least. `clippy::redundant_test_prefix` holds the `test_` prefix.
//!
//! It ports `check_test_names`, and departs from it in two places, each a
//! test its expression did not see: one under a test attribute with
//! arguments, `#[tokio::test(flavor = "multi_thread")]`, which it did not
//! read as a test's; and a raw identifier's name, `fn r#loop`, which it
//! read as `r` and found too short.

use super::{function_at, sources};
use crate::syntax::{is_test_function_attribute, place, unraw};
use crate::test_code::CRATES;
use crate::unsafety::{attribute, streams};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-TESTCODE-1";

/// The fewest words a test's name has.
const FEWEST: usize = 3;

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "a test is named as the sentence it proves, in three words at the least",
    verifies: &["REQ-CI-42", "C-TRACE-8"],
    // Positive (decision 0279): each test's name is a sentence, matched
    // against the rule's measure of one.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::File {
        kinds: &["rs"],
        context: &[],
    },
    places: &[CRATES],
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a test of two words",
            files: &[(
                "crates/atomos-a/src/lib.rs",
                "#[cfg(test)]\nmod tests {\n    #[test]\n    fn it_works() {}\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 4,
                says: "names a test it_works, which is no sentence",
            }]),
        },
        Breaker {
            name: "an async test of a runtime's attribute, its parts empty between underscores",
            files: &[(
                "crates/atomos-a/tests/run.rs",
                "#[tokio::test]\n#[ignore]\npub async\tfn __answers__twice() {}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/tests/run.rs",
                line: 3,
                says: "names a test __answers__twice, which is no sentence",
            }]),
        },
        Breaker {
            name: "a property test of one word",
            files: &[(
                "crates/atomos-a/tests/laws.rs",
                "proptest! {\n    #[test]\n    fn involution(x in 0u8..) {}\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/tests/laws.rs",
                line: 3,
                says: "names a test involution, which is no sentence",
            }]),
        },
        Breaker {
            name: "a file the lexer refuses",
            files: &[("crates/atomos-a/src/lib.rs", "fn f() { \"open }")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "tests named as sentences, and tests in comments, strings and macros' patterns",
        files: &[
            (
                "crates/atomos-a/src/lib.rs",
                "// #[test]\n// fn short() {}\n\
                 const S: &str = \"#[test] fn short() {}\";\n\
                 #[cfg(test)]\nmod tests {\n    #[test]\n    fn the_plan_is_kept() {}\n\
                 \n    #[test]\n    #[should_panic]\n    fn a_bad_plan_panics() {}\n}\n",
            ),
            (
                "crates/atomos-a/tests/cases.rs",
                "macro_rules! case {\n    ($name:ident) => {\n        #[test]\n        \
                 fn $name() {}\n    };\n}\n#[test_case]\nfn two() {}\n",
            ),
        ],
        links: &[],
    }]),
};

/// Every test in `tree` whose name has fewer than [`FEWEST`] words.
fn check(tree: &Tree) -> Vec<Finding> {
    let (files, mut findings) = sources(tree, ID, |_| true);
    for (path, tokens) in files {
        for stream in streams(tokens) {
            for at in 0..stream.len() {
                let Some((false, body)) = attribute(&stream, at) else {
                    continue;
                };
                if !is_test_function_attribute(&body) {
                    continue;
                }
                let Some(name) = function_at(&stream, at + 2) else {
                    continue;
                };
                let spelt = unraw(&name);
                if spelt.split('_').filter(|word| !word.is_empty()).count() >= FEWEST {
                    continue;
                }
                let (line, column) = place(name.span());
                findings.push(Finding {
                    path: path.to_owned(),
                    line,
                    column,
                    rule: ID,
                    message: format!(
                        "names a test {spelt}, which is no sentence: name it as the sentence it \
                         proves, three words at the least -- what holds, of what"
                    ),
                });
            }
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{RULE, check};
    use crate::Tree;

    /// Each finding of `files`, shortly: its path, line, column and message.
    fn found(files: &[(&str, &str)]) -> Vec<String> {
        let mut tree = Tree::new();
        for (path, text) in files {
            tree.insert(*path, text.as_bytes());
        }
        check(&tree).iter().map(ToString::to_string).collect()
    }

    /// The message for a test named `name`.
    fn short(at: &str, name: &str) -> String {
        format!(
            "{at}: names a test {name}, which is no sentence: name it as the sentence it proves, \
             three words at the least -- what holds, of what (C-TESTCODE-1)"
        )
    }

    /// Verifies: REQ-CI-42. Technique: partition (each breaker of the
    /// rule: a unit test, a runtime's async test, a property test, an
    /// unreadable file). Oracle: specification -- `check_test_names`'s
    /// findings on the same files.
    #[test]
    fn each_breaker_is_found_at_the_test_s_name() {
        let said: Vec<Vec<String>> = RULE
            .breakers
            .all()
            .iter()
            .map(|case| {
                let mut found: Vec<String> = check(&case.tree())
                    .iter()
                    .map(ToString::to_string)
                    .collect();
                found.sort();
                found
            })
            .collect();
        assert_eq!(
            said,
            [
                vec![short("crates/atomos-a/src/lib.rs:4:8", "it_works")],
                vec![short(
                    "crates/atomos-a/tests/run.rs:3:14",
                    "__answers__twice"
                )],
                vec![short("crates/atomos-a/tests/laws.rs:3:8", "involution")],
                vec![
                    "crates/atomos-a/src/lib.rs:0:0: is no Rust the rule can read (line 1, \
                     column 10: cannot parse string into token stream; the compiler refuses it \
                     too) (C-TESTCODE-1)"
                        .to_owned()
                ],
            ]
        );
    }

    /// Verifies: REQ-CI-42. Technique: boundary (two words and three; a
    /// test attribute with arguments; a raw name). Oracle: specification --
    /// rule 21's three words, and the departures the module names.
    #[test]
    fn a_name_of_three_words_passes_and_one_of_two_is_found() {
        let source = "#[test]\nfn two_words() {}\n#[test]\nfn now_three_words() {}\n\
                      #[tokio::test(flavor = \"multi_thread\")]\nasync\tfn many() {}\n\
                      #[test]\nfn r#loop() {}\n#[test]\nconst fn not_one() {}\n";
        assert_eq!(
            found(&[("crates/atomos-a/tests/a.rs", source)]),
            [
                short("crates/atomos-a/tests/a.rs:2:4", "two_words"),
                short("crates/atomos-a/tests/a.rs:6:10", "many"),
                short("crates/atomos-a/tests/a.rs:8:4", "loop"),
            ]
        );
    }

    /// Verifies: REQ-CI-42. Technique: partition (no Rust of the crates; a
    /// symbolic link to a Rust file; a file outside the crates). Oracle:
    /// specification -- a rule does not pass what it could not read (D8).
    #[test]
    fn a_tree_without_rust_and_a_linked_file_are_found() {
        assert_eq!(
            found(&[("fuzz/targets/a.rs", "#[test]\nfn short() {}\n")]),
            [
                "crates/:0:0: holds no Rust file to read: nothing to read is no pass \
                 (C-TESTCODE-1)"
            ]
        );
        let mut tree = Tree::new();
        tree.insert("crates/atomos-a/src/lib.rs", "fn f() {}");
        tree.insert_link("crates/atomos-a/src/linked.rs");
        let said: Vec<String> = check(&tree)
            .iter()
            .map(|finding| finding.path.clone())
            .collect();
        assert_eq!(said, ["crates/atomos-a/src/linked.rs"]);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-42. Technique: property. Oracle: invariant --
        /// any text in a file of the crates is read without a panic, and
        /// every finding is of that file.
        #[test]
        fn any_text_is_read_without_a_panic(text in ".{0,300}") {
            let mut tree = Tree::new();
            tree.insert("crates/atomos-a/src/lib.rs", text.as_bytes());
            for finding in check(&tree) {
                prop_assert_eq!(finding.path, "crates/atomos-a/src/lib.rs");
            }
        }

        /// Verifies: REQ-CI-42. Technique: metamorphic. Oracle: invariant --
        /// a file of tests well named added to a tree leaves its findings
        /// as they were.
        #[test]
        fn a_well_named_file_added_changes_no_finding(words in 3usize..8) {
            let name = vec!["word"; words].join("_");
            let base = RULE.breakers.all()[0].tree();
            let mut grown = base.clone();
            grown.insert(
                "crates/atomos-b/tests/more.rs",
                format!("#[test]\nfn {name}() {{}}\n").into_bytes(),
            );
            prop_assert_eq!(check(&grown), check(&base));
        }
    }
}
