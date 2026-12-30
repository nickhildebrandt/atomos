// SPDX-License-Identifier: Apache-2.0

//! The property tests the coverage stage leaves out, each by its name, and
//! the rule that no such name leaves out another test (CONTRIBUTING §7,
//! "Every line is covered"; REQ-CI-416; C-TESTCODE-23).
//!
//! A line only a property test reaches is covered in one run and not the
//! next, so the coverage stage measures every test but the property tests:
//! the tests of a `proptest!` block, as the tests' inventory reads them
//! ([`Inventory::names`], [`Test::property`]) -- each target's modules as
//! the compiler resolves them, from the tokens its lexer reads, so that a
//! `proptest!` written in a string or a comment holds no test, and a
//! function of a block without its `#[test]`, a strategy, is none. The
//! inventory reads tokens for every use, the obsolete list's and the
//! flakes stage's too, and parses no file: in stage 1 no other rule
//! parses every file, and the parse would cost this rule alone 5 to 7 s
//! of the processor. Each is left out by its name ([`names`]), libtest's
//! `--skip <name>`, which the stage hands every test program it runs; and
//! `--skip` leaves out every test whose full name holds the word
//! -- its own name, a module's on its path, or a part of either. So a
//! property test's name another test's full name holds would leave that
//! test out of the measurement unseen, and the lines only it reaches
//! uncovered for no reason a reader can find ([`clashes`]): a test of the
//! same name in another crate, or one whose name or module holds it. A
//! program of `harness = false` names its trials by strings, and the test
//! harness reads `--skip` as libtest does: a trial a call names by a
//! literal is held as a test is, and where a program computes its trials'
//! names -- over a table of cases, mostly -- each string literal of its
//! files is, as what a computed name is made of. A name computed from
//! parts no literal holds whole is not seen; review holds what a program
//! computes. Another property test is no clash: both are left out, as
//! both are to be.
//!
//! The rule, C-TESTCODE-23, holds it of the tree in stage 1, and the
//! driver's coverage measures no tree that breaks it, by the same reading
//! (`atomos_ci::coverage::properties`). It replaces the shell's
//! `check_property_names`, whose regular expressions over the text took a
//! `proptest!` in a string for a block (every coverage run on `develop`
//! refused by 62 such names, 2026-12-30), every function of a block for a
//! property test, and every function and module of the crates, the
//! product's too, for a test it could leave out.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::obsolete::inventory::{Inventory, Test, Written};
use crate::{Case, Class, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-TESTCODE-23";

/// The crates the rule reads: every one, as the inventory reads them.
const PLACES: &[&str] = &["crates/"];

/// How many bytes of a word [`Words`] finds it by.
const PREFIX: usize = 8;

/// A property test whose name leaves out other tests too.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Clash {
    /// Its name: the word the coverage stage leaves it out by.
    pub name: String,
    /// Its program, `<crate>/<target>`, and its full name, a space between.
    pub property: String,
    /// Where it is written.
    pub written: Written,
    /// Every test it would leave out too: `<crate>/<target>` and its full
    /// name, a space between; or a program whose trials' names its source
    /// computes, by the literal of its files that holds the word.
    pub held: BTreeSet<String>,
}

impl Clash {
    /// What the clash is, said: the property test, and what it would leave
    /// out too.
    #[must_use]
    pub fn said(&self) -> String {
        let held: Vec<&str> = self.held.iter().map(String::as_str).collect();
        format!(
            "{}, a property test the coverage stage leaves out by its name, would leave out \
             {} too: rename the property test, or what holds its name",
            self.property,
            held.join("; ")
        )
    }
}

/// The name of a test whose full name is `full`: its last segment.
fn name_of(full: &str) -> &str {
    full.rsplit("::").next().unwrap_or(full)
}

/// Every property test of `inventory`, with its program and full name.
fn properties(inventory: &Inventory) -> impl Iterator<Item = (String, &str, &Written)> {
    inventory
        .programs
        .iter()
        .flat_map(|((krate, target), tests)| {
            tests.iter().filter_map(move |(full, test)| {
                test.property
                    .as_ref()
                    .map(|written| (format!("{krate}/{target}"), full.as_str(), written))
            })
        })
}

/// The words the coverage stage hands every test program to leave out the
/// property tests of `inventory`: each one's name, once.
#[must_use]
pub fn names(inventory: &Inventory) -> BTreeSet<String> {
    properties(inventory)
        .map(|(_, full, _)| name_of(full).to_owned())
        .collect()
}

/// Every property test of `inventory` whose name another test's full name
/// holds, or a literal of a program whose trials' names its source
/// computes, with what holds it.
#[must_use]
pub fn clashes(inventory: &Inventory) -> Vec<Clash> {
    let names = names(inventory);
    let words = Words::new(names.iter().map(String::as_str));
    let mut held: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    let mut found_in = |text: &str, what: &dyn Fn(&str) -> String| {
        words.held(text, |word| {
            held.entry(word).or_default().insert(what(word));
        });
    };
    for ((krate, target), tests) in &inventory.programs {
        for full in fixed(tests) {
            found_in(full, &|_| format!("{krate}/{target} {full}"));
        }
    }
    for (program, trials) in &inventory.trials {
        let (krate, target) = program;
        for full in fixed(&trials.named) {
            found_in(full, &|_| format!("{krate}/{target} {full}"));
        }
        for literal in &trials.literals {
            found_in(literal, &|_| {
                format!(
                    "the trials of {krate}/{target}, whose names its source computes, by \
                     its literal \"{literal}\""
                )
            });
        }
    }
    properties(inventory)
        .filter_map(|(program, full, written)| {
            let name = name_of(full);
            held.get(name).map(|held| Clash {
                name: name.to_owned(),
                property: format!("{program} {full}"),
                written: written.clone(),
                held: held.clone(),
            })
        })
        .collect()
}

/// The full names of the tests of `tests` that are no property tests.
fn fixed(tests: &BTreeMap<String, Test>) -> impl Iterator<Item = &str> {
    tests
        .iter()
        .filter(|(_, test)| test.property.is_none())
        .map(|(full, _)| full.as_str())
}

/// The words a text holds, found in one pass over it: each of [`PREFIX`]
/// bytes or more by its first ones, each shorter one by a search of its
/// own. The property tests are some two thousand, and the tests whose
/// full names are searched for them some forty thousand: a search of each
/// name for each word would be eighty million.
struct Words<'w> {
    /// Each word of [`PREFIX`] bytes or more, by its first ones.
    long: HashMap<[u8; PREFIX], Vec<&'w str>>,
    /// Each shorter word.
    short: Vec<&'w str>,
}

impl<'w> Words<'w> {
    /// The index of `words`.
    fn new(words: impl IntoIterator<Item = &'w str>) -> Self {
        let mut index = Self {
            long: HashMap::new(),
            short: Vec::new(),
        };
        for word in words {
            match first(word.as_bytes()) {
                Some(prefix) => index.long.entry(prefix).or_default().push(word),
                None => index.short.push(word),
            }
        }
        index
    }

    /// Each word `text` holds, handed to `found`: once, or once for each
    /// place it starts at.
    fn held(&self, text: &str, mut found: impl FnMut(&'w str)) {
        let bytes = text.as_bytes();
        for at in 0..bytes.len() {
            let Some(words) = first(&bytes[at..]).and_then(|prefix| self.long.get(&prefix)) else {
                continue;
            };
            for word in words {
                if bytes[at..].starts_with(word.as_bytes()) {
                    found(word);
                }
            }
        }
        for word in &self.short {
            if text.contains(word) {
                found(word);
            }
        }
    }
}

/// The first [`PREFIX`] bytes of `bytes`, where it has as many.
fn first(bytes: &[u8]) -> Option<[u8; PREFIX]> {
    bytes.get(..PREFIX)?.try_into().ok()
}

/// The tests' inventory as [`Inventory::names`] reads it, a type of its
/// own: a run keeps one derivation of a type (`syntax::derived`), and the
/// whole reading is another.
struct Named(Inventory);

/// Every property test of the tree whose name another test holds.
fn check(tree: &Tree) -> Vec<Finding> {
    let inventory = crate::syntax::derived(tree, |tree| Named(Inventory::names(tree)));
    clashes(&inventory.0)
        .into_iter()
        .map(|clash| Finding {
            path: clash.written.file.clone(),
            line: clash.written.line,
            column: clash.written.column,
            rule: ID,
            message: clash.said(),
        })
        .collect()
}

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    paragraph: "\u{a7}7",
    holds: "every property test is left out of the coverage's measurement by a name no other \
            test's full name holds",
    // A property over the inventory of the tests (decision 0279): what
    // every property test's name is to the rest, stated of each.
    class: Class::TestRegistry,
    set: Set::Lint,
    // The tree's: a name is judged against every program's tests.
    reach: Reach::Tree,
    places: PLACES,
    // The inventory's names, read flat: no file parsed, which in stage 1,
    // whose other rules but a few read only what a change touched, would
    // be a parse of every file for this rule alone.
    reads: Reads::Tokens,
    check,
    breakers: &[
        Case {
            name: "a fixed test of the property test's name in another crate (open-reds.tsv's \
                   pair of 2026-12-29)",
            files: &[
                (
                    "crates/atomos-s3/src/lib.rs",
                    "mod encoded_words {\n    #[cfg(test)]\n    mod tests {\n        \
                     proptest! {\n            \
                     #![proptest_config(atomos_testkit::properties::configuration())]\n            \
                     #[test]\n            \
                     fn a_value_written_reads_back_as_itself(value in \".*\") {}\n        \
                     }\n    }\n}\n",
                ),
                (
                    "crates/atomos-intrusion-rules/src/lib.rs",
                    "mod bytes {\n    #[cfg(test)]\n    mod tests {\n        #[test]\n        \
                     fn a_value_written_reads_back_as_itself() {}\n    }\n}\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a fixed test whose name holds the property test's, and a module of tests \
                   whose name does",
            files: &[
                (
                    "crates/atomos-a/src/lib.rs",
                    "proptest! {\n    #[test]\n    fn round_trips(value in 0_u8..) {}\n    \
                     #[test]\n    fn framed(value in 0_u8..) {}\n}\n\
                     #[test]\nfn round_trips_once() {}\n",
                ),
                (
                    "crates/atomos-a/tests/framed_reads.rs",
                    "mod framed_reads {\n    #[test]\n    fn a_frame_reads() {}\n}\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a trial of a program of harness = false named by a literal that holds it, \
                   and one whose trials' names are computed beside it",
            files: &[
                (
                    "crates/atomos-a/src/lib.rs",
                    "proptest! {\n    #[test]\n    fn a_window_opens(value in 0_u8..) {}\n    \
                     #[test]\n    fn a_table_case_holds(value in 0_u8..) {}\n}\n",
                ),
                (
                    "crates/atomos-a/tests/window.rs",
                    "fn main() { run(vec![Trial::test(\"a_window_opens_twice\", twice)]) }\n",
                ),
                (
                    "crates/atomos-b/tests/table.rs",
                    "const CASES: &[&str] = &[\"a_table_case_holds_once\"];\n\
                     fn main() { for name in CASES { Trial::test(name, || {}); } }\n",
                ),
            ],
            links: &[],
        },
    ],
    passers: &[Case {
        name: "a proptest! in a string, a strategy of a block, a property's name held by \
               another property test or by the product's code, and two property tests of one \
               name",
        files: &[
            (
                "crates/atomos-conformance/src/lib.rs",
                "#[cfg(test)]\nmod tests {\n    const ITEMS: &str = \
                 \"proptest! { #[test] fn generated(x in 0..1) { let f = |y: u8| y; } }\";\n    \
                 #[test]\n    fn generated_items_are_read() {}\n}\n",
            ),
            (
                "crates/atomos-a/src/lib.rs",
                "mod strategy_of_values {\n    fn values() {}\n}\n\
                 mod round_trips_codec {\n    pub fn round_trips() {}\n}\n\
                 #[cfg(test)]\nmod tests {\n    proptest! {\n        \
                 fn strategy() -> u8 { 0 }\n        #[test]\n        \
                 fn round_trips(value in strategy()) {}\n        #[test]\n        \
                 fn round_trips_twice(value in strategy()) {}\n    }\n    #[test]\n    \
                 fn strategy_draws_a_value() {}\n}\n",
            ),
            (
                "crates/atomos-b/src/lib.rs",
                "proptest::proptest! {\n    #[test]\n    fn round_trips(value in 0_u8..) {}\n}\n",
            ),
            (
                "crates/atomos-b/tests/window.rs",
                "fn main() { run(vec![Trial::test(\"a_window_opens\", opens)]) }\n",
            ),
        ],
        links: &[],
    }],
};

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use proptest::prelude::*;

    use super::{Words, clashes, names};
    use crate::Tree;
    use crate::obsolete::inventory::{Inventory, Written};

    /// The inventory of the tree of `files`.
    fn read(files: &[(&str, &str)]) -> Inventory {
        let mut tree = Tree::new();
        for (path, text) in files {
            tree.insert(*path, *text);
        }
        Inventory::read(&tree)
    }

    /// Verifies: REQ-CI-416. Technique: equivalence partitioning over what
    /// a `proptest!` block holds and where one is written. Oracle:
    /// specification -- proptest's macro makes a test of each `#[test]`
    /// function of its block, and of nothing else; a string is no code.
    #[test]
    fn the_words_left_out_are_the_names_of_a_proptest_block_s_tests_alone() {
        let inventory = read(&[
            (
                "crates/atomos-a/src/lib.rs",
                "const SAID: &str = \"proptest! { #[test] fn generated(x in 0..1) {} }\";\n\
                 // proptest! { #[test] fn commented(x in 0..1) {} }\n\
                 #[cfg(test)]\nmod tests {\n    proptest! {\n        fn strategy() -> u8 { 0 }\n        \
                 #[test]\n        fn a_value_reads_back(value in strategy()) {}\n    }\n    \
                 #[test]\n    fn a_fixed_case_holds() {}\n}\n",
            ),
            (
                "crates/atomos-a/tests/kept.rs",
                "proptest::proptest! {\n    #[test]\n    fn a_value_reads_back(x in 0_u8..) {}\n}\n\
                 other! {\n    #[test]\n    fn held_by_another_macro() {}\n}\n",
            ),
        ]);
        assert_eq!(
            names(&inventory),
            BTreeSet::from(["a_value_reads_back".to_owned()])
        );
        let library = &inventory.programs[&(
            "atomos-a".to_owned(),
            crate::lists::identity::Target {
                kind: crate::lists::identity::TargetKind::Lib,
                name: "atomos_a".to_owned(),
            },
        )];
        assert_eq!(
            library["tests::a_value_reads_back"].property,
            Some(Written {
                file: "crates/atomos-a/src/lib.rs".to_owned(),
                line: 8,
                column: 12,
            })
        );
        assert_eq!(library["tests::a_fixed_case_holds"].property, None);
        assert_eq!(library.len(), 2);
        assert_eq!(clashes(&inventory), []);
    }

    /// Verifies: REQ-CI-416. Technique: equivalence partitioning over what
    /// can hold a property test's name -- a fixed test's name, a module's,
    /// a trial's literal, a program that computes its trials' names --
    /// and what cannot: another property test, the product's code.
    /// Oracle: specification -- libtest's `--skip` leaves out every test
    /// whose full name holds the word (library/test/src/lib.rs, the
    /// 1.101.0 toolchain), as the test harness does.
    #[test]
    fn a_clash_names_the_property_test_where_it_is_written_and_everything_it_would_leave_out() {
        let inventory = read(&[
            (
                "crates/atomos-a/src/lib.rs",
                "mod tests {\n    proptest! {\n        #[test]\n        fn round_trips(x in 0_u8..) {}\n    \
                 }\n    #[test]\n    fn round_trips_once() {}\n    mod round_trips_framed {\n        \
                 #[test]\n        fn a_frame_reads() {}\n    }\n}\n\
                 pub fn round_trips_in_the_product() {}\n",
            ),
            (
                "crates/atomos-b/src/lib.rs",
                "proptest! {\n    #[test]\n    fn round_trips(x in 0_u8..) {}\n    #[test]\n    \
                 fn round_trips_twice(x in 0_u8..) {}\n}\n",
            ),
            (
                "crates/atomos-b/tests/window.rs",
                "fn main() { run(vec![Trial::test(\"round_trips_by_hand\", it)]) }\n",
            ),
            (
                "crates/atomos-c/tests/table.rs",
                "// round_trips_commented: a comment is no name.\n\
                 const CASES: &[&str] = &[\"round_trips_from_the_table\"];\n\
                 fn main() { for name in CASES { Trial::test(name, || {}); } }\n",
            ),
        ]);
        let said: Vec<(String, String, Written, Vec<String>)> = clashes(&inventory)
            .into_iter()
            .map(|clash| {
                (
                    clash.name,
                    clash.property,
                    clash.written,
                    clash.held.into_iter().collect(),
                )
            })
            .collect();
        let held = vec![
            "atomos-a/lib/atomos_a tests::round_trips_framed::a_frame_reads".to_owned(),
            "atomos-a/lib/atomos_a tests::round_trips_once".to_owned(),
            "atomos-b/test/window round_trips_by_hand".to_owned(),
            "the trials of atomos-c/test/table, whose names its source computes, by its \
             literal \"round_trips_from_the_table\""
                .to_owned(),
        ];
        assert_eq!(
            said,
            [
                (
                    "round_trips".to_owned(),
                    "atomos-a/lib/atomos_a tests::round_trips".to_owned(),
                    Written {
                        file: "crates/atomos-a/src/lib.rs".to_owned(),
                        line: 4,
                        column: 12,
                    },
                    held.clone(),
                ),
                (
                    "round_trips".to_owned(),
                    "atomos-b/lib/atomos_b round_trips".to_owned(),
                    Written {
                        file: "crates/atomos-b/src/lib.rs".to_owned(),
                        line: 3,
                        column: 8,
                    },
                    held,
                ),
            ]
        );
        let tree_said: Vec<String> = super::check(&{
            let mut tree = Tree::new();
            tree.insert(
                "crates/atomos-a/src/lib.rs",
                "proptest! {\n    #[test]\n    fn framed(x in 0_u8..) {}\n}\n#[test]\nfn framed_once() {}\n",
            );
            tree
        })
        .iter()
        .map(ToString::to_string)
        .collect();
        assert_eq!(
            tree_said,
            [
                "crates/atomos-a/src/lib.rs:3:8: atomos-a/lib/atomos_a framed, a property test the \
              coverage stage leaves out by its name, would leave out atomos-a/lib/atomos_a \
              framed_once too: rename the property test, or what holds its name \
              (C-TESTCODE-23, \u{a7}7)"
            ]
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-416. Technique: property-based, over words on
        /// either side of the index's prefix and texts of a few letters.
        /// Oracle: `str::contains`, a search of the text for each word.
        #[test]
        fn the_index_finds_the_words_a_text_holds_as_a_search_for_each_does(
            words in proptest::collection::btree_set("[ab_]{1,12}", 1..8),
            text in "[ab_:]{0,40}",
        ) {
            let index = Words::new(words.iter().map(String::as_str));
            let mut found: BTreeSet<&str> = BTreeSet::new();
            index.held(&text, |word| {
                found.insert(word);
            });
            let searched: BTreeSet<&str> = words
                .iter()
                .map(String::as_str)
                .filter(|word| text.contains(word))
                .collect();
            prop_assert_eq!(found, searched);
        }
    }
}
