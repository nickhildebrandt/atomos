// SPDX-License-Identifier: Apache-2.0

//! The repository's rules, as pure functions over the tree a commit holds
//! (decision 0200).
//!
//! A rule is a value ([`Rule`]): the paragraph of CONTRIBUTING.md it holds,
//! the places it reads, the function that reads them, and its cases -- the
//! breakers, trees that break the rule and that the rule must find, and the
//! passers, trees that keep it and that it must pass. [`RULES`] is every
//! rule; a test of this crate fails a rule without a breaker, a breaker it
//! does not find and a passer it does, so that no rule can stand that could
//! not fail.
//!
//! The tree ([`Tree`]) is what the CI's driver reads from the index or the
//! commit being gated, never the working directory around it, and a Rust
//! file in it is read as the compiler reads it, by `syn`, once for every
//! rule that reads Rust -- in place of the regular expressions over its text
//! each check of the shell script wrote for itself. Nothing here starts a
//! program, reads a file or looks at the clock: the driver hands the tree
//! in, and says what comes back.
//!
//! The rules so far:
//!
//! - **§5d.48**, no secret printed: outside the tests, no type that derives
//!   `Debug` has a field named as a secret that holds it as plain text or
//!   bytes ([`secrets`](self));
//! - **§5d.49**, the desktop's one motion: no crate's code outside its
//!   tests but `atomos-motion` and the kit's motion module names
//!   libadwaita's animations or easings or a curve of its own, and no
//!   stylesheet but the kit's sets a transition or an animation
//!   ([`motion`](self));
//! - **§8**, an index's id names one row: no two rows of the questions,
//!   the decisions' and the measurements' indices or the roadmap's
//!   milestones begin with one id ([`ids`](self));
//! - **§9**, no commit holds a conflict's marker: no line of any file is
//!   one Git or a fold leaves where it could not resolve
//!   ([`markers`](self));
//! - **§15.15**, one place starts a program: in the workspace's own tasks --
//!   `atomos-xtask`, `atomos-ci`, `atomos-conformance` and
//!   `atomos-manual-build` -- no code outside the tests names a way to start
//!   one but `atomos_ci::process`, the exception's one module
//!   ([`programs`](self)).
//!
//! Beside them, the rules over a change ([`ChangeRule`]), which read the
//! tree against its base and the day of the run:
//!
//! - **C-LISTS-1** (§10), every list of `ci/` says whether it is data or
//!   exceptions, and each exception is a debt that expires or the owner's
//!   grant; **C-LISTS-2**, against the base, the exceptions and the figures
//!   only fall but by the owner's grant ([`lists`]).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod change;
mod day;
mod ids;
pub mod lists;
mod markers;
mod motion;
mod programs;
mod secrets;
pub mod syntax;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

pub use change::{CHANGE_RULES, Change, ChangeRule, Pair, change_places, check_change};
pub use day::Day;

/// The files a commit holds, by their paths from the repository's root,
/// each with its bytes, and its symbolic links, by their paths alone: a
/// link is no file a rule reads, and a rule decides what one means where
/// it reads.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Tree {
    files: BTreeMap<String, Vec<u8>>,
    links: BTreeSet<String>,
}

impl Tree {
    /// A tree of no files.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// `path` put in the tree with `bytes`, in place of what it held.
    pub fn insert(&mut self, path: impl Into<String>, bytes: impl Into<Vec<u8>>) {
        self.files.insert(path.into(), bytes.into());
    }

    /// A symbolic link at `path` put in the tree.
    pub fn insert_link(&mut self, path: impl Into<String>) {
        self.links.insert(path.into());
    }

    /// Every symbolic link under one of `places`, as [`Tree::under`] takes
    /// them, in the order of their paths.
    pub fn links_under<'a>(&'a self, places: &'a [&'a str]) -> impl Iterator<Item = &'a str> {
        self.links
            .iter()
            .filter(|path| places.iter().any(|place| path.starts_with(place)))
            .map(String::as_str)
    }

    /// Every file under one of `places` -- a path from the root ending in
    /// `/` for a directory, or a file's own -- in the order of their paths.
    pub fn under<'a>(&'a self, places: &'a [&'a str]) -> impl Iterator<Item = (&'a str, &'a [u8])> {
        self.files
            .iter()
            .filter(|(path, _)| places.iter().any(|place| path.starts_with(place)))
            .map(|(path, bytes)| (path.as_str(), bytes.as_slice()))
    }

    /// How many files and links the tree holds.
    #[must_use]
    pub fn len(&self) -> usize {
        self.files.len() + self.links.len()
    }

    /// Whether the tree holds no file and no link.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.files.is_empty() && self.links.is_empty()
    }
}

/// A place in the tree that breaks a rule.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Finding {
    /// The file, from the repository's root.
    pub path: String,
    /// Its line, from one; nought for the file as a whole.
    pub line: usize,
    /// Its column, from one; nought for the line as a whole.
    pub column: usize,
    /// The rule it breaks: its paragraph's number.
    pub rule: &'static str,
    /// What is wrong there, and what to do about it.
    pub message: String,
}

impl fmt::Display for Finding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{}:{}:{}: {} ({})",
            self.path, self.line, self.column, self.message, self.rule
        )
    }
}

/// A tree a rule is asked about by its own test: files written out in the
/// rule's source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Case {
    /// What the case is, as a sentence.
    pub name: &'static str,
    /// Its files: each path from the root, and its text.
    pub files: &'static [(&'static str, &'static str)],
    /// Its symbolic links, by their paths from the root.
    pub links: &'static [&'static str],
}

impl Case {
    /// The case as a tree.
    #[must_use]
    pub fn tree(&self) -> Tree {
        let mut tree = Tree::new();
        for (path, text) in self.files {
            tree.insert(*path, text.as_bytes());
        }
        for path in self.links {
            tree.insert_link(*path);
        }
        tree
    }
}

/// What kind of check a rule is (decision 0279's classes, measurement
/// 0182's classification): the five a check may be. A scan for a
/// forbidden text, or a guard against one incident's symptom, is no class
/// a rule can declare.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Class {
    /// It states what the thing is, against an oracle: a table matched to
    /// the tree, a property over every input.
    Positive,
    /// It tests the construction that makes the wrong state impossible.
    Construction,
    /// It is a property over the inventory of the tests.
    TestRegistry,
    /// It holds a measured quantity to a bound.
    Budget,
    /// It holds an absence that is the security property itself.
    Security,
}

impl Class {
    /// The class's letter, as decision 0279 writes it.
    #[must_use]
    pub fn letter(self) -> char {
        match self {
            Self::Positive => 'P',
            Self::Construction => 'C',
            Self::TestRegistry => 'T',
            Self::Budget => 'B',
            Self::Security => 'S',
        }
    }
}

/// A rule of the repository.
#[derive(Debug, Clone, Copy)]
pub struct Rule {
    /// The paragraph of CONTRIBUTING.md it holds, which names it: `§15.15`.
    pub paragraph: &'static str,
    /// What it holds, as a sentence.
    pub holds: &'static str,
    /// The places it reads, as [`Tree::under`] takes them: the driver
    /// reads these from the index, and no more. The empty place is every
    /// file of the tree.
    pub places: &'static [&'static str],
    /// The rule itself: every place in the tree that breaks it.
    pub check: fn(&Tree) -> Vec<Finding>,
    /// Trees that break it, each of which it must find.
    pub breakers: &'static [Case],
    /// Trees that keep it, each of which it must pass.
    pub passers: &'static [Case],
}

/// Every rule, in the order of their paragraphs.
pub const RULES: &[Rule] = &[
    secrets::PRINTED,
    motion::RULE,
    ids::RULE,
    markers::RULE,
    programs::RULE,
];

/// Every place in `tree` that breaks a rule of `rules`, in the order of
/// their paths and places. The rules run on a thread of their own, whose
/// stack holds the deepest file a rule reads ([`syntax::STACK`]).
///
/// # Panics
///
/// Where a rule panicked, with its panic.
#[must_use]
pub fn check(rules: &[Rule], tree: &Tree) -> Vec<Finding> {
    checked(rules, tree, syntax::STACK)
}

/// [`check`], on a thread of a `stack` of bytes -- or, where the machine
/// will not give one so large, on the caller's, as deep as that goes.
fn checked(rules: &[Rule], tree: &Tree, stack: usize) -> Vec<Finding> {
    let all = || {
        let mut findings: Vec<Finding> = rules.iter().flat_map(|rule| (rule.check)(tree)).collect();
        findings.sort();
        findings.dedup();
        findings
    };
    std::thread::scope(|scope| {
        match std::thread::Builder::new()
            .name("atomos-conformance".to_owned())
            .stack_size(stack)
            .spawn_scoped(scope, all)
        {
            Ok(checking) => checking
                .join()
                .unwrap_or_else(|panic| std::panic::resume_unwind(panic)),
            Err(_) => all(),
        }
    })
}

/// Every place `rules` read, once each, in order: what the driver reads
/// from the index for them.
#[must_use]
pub fn places(rules: &[Rule]) -> Vec<&'static str> {
    let mut places: Vec<&'static str> = rules
        .iter()
        .flat_map(|rule| rule.places.iter().copied())
        .collect();
    places.sort_unstable();
    places.dedup();
    places
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use proptest::prelude::*;

    use super::{Case, Finding, RULES, Rule, Tree};

    #[test]
    fn every_rule_has_a_breaker_it_finds_and_a_passer_it_passes() {
        let mut paragraphs = BTreeSet::new();
        for rule in RULES {
            assert!(
                paragraphs.insert(rule.paragraph),
                "{} twice",
                rule.paragraph
            );
            assert!(!rule.breakers.is_empty(), "{}: no breaker", rule.paragraph);
            assert!(!rule.passers.is_empty(), "{}: no passer", rule.paragraph);
            assert!(!rule.places.is_empty(), "{}: reads nothing", rule.paragraph);
            for breaker in rule.breakers {
                let found = (rule.check)(&breaker.tree());
                assert!(
                    !found.is_empty() && found.iter().all(|finding| finding.rule == rule.paragraph),
                    "{}: the breaker '{}' is not found: {found:?}",
                    rule.paragraph,
                    breaker.name
                );
                for path in breaker
                    .files
                    .iter()
                    .map(|(path, _)| *path)
                    .chain(breaker.links.iter().copied())
                {
                    assert!(
                        rule.places.iter().any(|place| path.starts_with(place)),
                        "{}: '{}' writes {path}, which the rule does not read",
                        rule.paragraph,
                        breaker.name
                    );
                }
            }
            for passer in rule.passers {
                assert_eq!(
                    (rule.check)(&passer.tree()),
                    [],
                    "{}: the passer '{}' is found",
                    rule.paragraph,
                    passer.name
                );
            }
        }
    }

    /// A rule that finds every file under `ours/`, for the registry's own
    /// tests.
    fn every_file(tree: &Tree) -> Vec<Finding> {
        tree.under(&["ours/"])
            .map(|(path, _)| Finding {
                path: path.to_owned(),
                line: 0,
                column: 0,
                rule: "§0",
                message: "a file".to_owned(),
            })
            .collect()
    }

    const EVERY_FILE: Rule = Rule {
        paragraph: "§0",
        holds: "no file under ours/",
        places: &["ours/", "also/"],
        check: every_file,
        breakers: &[Case {
            name: "a file under ours",
            files: &[("ours/a", "")],
            links: &[],
        }],
        passers: &[Case {
            name: "a file elsewhere",
            files: &[("theirs/a", "")],
            links: &["theirs/link"],
        }],
    };

    #[test]
    fn the_findings_of_every_rule_come_in_order_once_each() {
        let mut tree = EVERY_FILE.breakers[0].tree();
        tree.insert("ours/b", "x");
        tree.insert("theirs/c", "x");
        assert_eq!(tree.len(), 3);
        assert!(!tree.is_empty() && Tree::new().is_empty());
        let mut linked = Tree::new();
        linked.insert_link("ours/link");
        linked.insert_link("theirs/link");
        assert_eq!((linked.len(), linked.is_empty()), (2, false));
        assert_eq!(
            linked.links_under(&["ours/"]).collect::<Vec<_>>(),
            ["ours/link"]
        );
        let found = super::check(&[EVERY_FILE, EVERY_FILE], &tree);
        let said: Vec<String> = found.iter().map(ToString::to_string).collect();
        assert_eq!(said, ["ours/a:0:0: a file (§0)", "ours/b:0:0: a file (§0)"]);
        assert_eq!(super::places(&[EVERY_FILE, EVERY_FILE]), ["also/", "ours/"]);
        assert_eq!(EVERY_FILE.holds, "no file under ours/");
        assert_eq!(
            super::check(&[EVERY_FILE], &EVERY_FILE.passers[0].tree()),
            []
        );
        // A stack no machine maps: the same answer, on the caller's thread.
        assert_eq!(
            super::checked(&[EVERY_FILE, EVERY_FILE], &tree, 1 << 60),
            found
        );
    }

    /// A rule that cannot hold: it panics.
    const PANICKING: Rule = Rule {
        paragraph: "§0",
        holds: "nothing",
        places: &["ours/"],
        check: |_| panic!("the rule's own"),
        breakers: &[],
        passers: &[],
    };

    /// Partition: each class says its letter, as decision 0279 writes it.
    /// Verifies: STD-HYG-10
    #[test]
    fn every_class_says_its_letter() {
        use super::Class;
        let letters: String = [
            Class::Positive,
            Class::Construction,
            Class::TestRegistry,
            Class::Budget,
            Class::Security,
        ]
        .into_iter()
        .map(Class::letter)
        .collect();
        assert_eq!(letters, "PCTBS");
    }

    #[test]
    fn a_rule_s_panic_is_the_caller_s() {
        let panicked = std::panic::catch_unwind(|| super::check(&[PANICKING], &Tree::new()));
        let panic = panicked.expect_err("it panicked");
        assert_eq!(panic.downcast_ref::<&str>(), Some(&"the rule's own"));
    }

    #[test]
    fn the_places_of_every_rule_are_read_once() {
        let places = super::places(RULES);
        let mut sorted = places.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(places, sorted);
        assert!(places.contains(&"crates/atomos-ci/"));
    }

    proptest! {
        #[test]
        fn any_file_in_the_places_is_read_without_a_panic(
            text in ".{0,400}",
            bytes in proptest::collection::vec(any::<u8>(), 0..200),
        ) {
            let mut tree = Tree::new();
            tree.insert("crates/atomos-ci/src/any.rs", text.as_bytes());
            tree.insert("crates/atomos-ci/src/bytes.rs", bytes);
            for finding in super::check(RULES, &tree) {
                prop_assert!(finding.path.starts_with("crates/atomos-ci/src/"));
            }
        }
    }
}
