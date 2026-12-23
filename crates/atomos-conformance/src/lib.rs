// SPDX-License-Identifier: Apache-2.0

//! The repository's rules, as pure functions over the tree a commit holds
//! (decision 0200).
//!
//! A rule is a value ([`Rule`]): the paragraph of CONTRIBUTING.md it holds,
//! its class (decision 0279) and its stage's set, the places it reads, the
//! function that reads them, and its cases -- the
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
//! - **§3**, `unsafe` only in the five exceptions' `raw` modules (§15.1):
//!   each use under a `// SAFETY:` comment, the lint lifted exactly once on
//!   each module, every other crate root forbidding it and the exceptions'
//!   denying it (Q-004) ([`unsafety`](self)).
//! - **§5d rule 24**, a derive's order: std's traits in std's order, then
//!   serde's, then any other crate's by name, then the error derive
//!   ([`order::DERIVES`]).
//! - **§5d rule 10**, no Rust file longer than 3,000 lines but those
//!   `ci/long-files.tsv` names with their reasons, the list naming no other
//!   ([`lengths`](self)).
//! - **§5d rule 11**, an item has one public path: no re-export of an item
//!   public by its own module's path, of another workspace crate's item,
//!   or of a foreign one but at the root under its comment
//!   ([`surfaces`](self)).
//! - **§5d rule 25**, a scope's imports: one run of four groups -- std;
//!   external and workspace crates; crate, super and what the file
//!   declares; re-exports -- a blank line between two groups and none
//!   within one ([`order::IMPORTS`]); [`order::fixed`] mends both.
//! - **R6.5** of the desktop's rulebook, the gtk-rs macros an allow-list:
//!   only those `ci/gtk-macros.tsv` names are written, each by its path
//!   ([`gtk`](self)).
//! - **§5d.48**, no secret printed: outside the tests, no type that derives
//!   `Debug` has a field named as a secret that holds it as plain text or
//!   bytes ([`secrets`](self));
//! - **§5d.49**, the desktop's one motion: no crate's code outside its
//!   tests but `atomos-motion` and the kit's motion module names
//!   libadwaita's animations or easings or a curve of its own, and no
//!   stylesheet but the kit's sets a transition or an animation
//!   ([`motion`](self));
//! - **§8 index ids**, an index's id names one row: no two rows of the questions,
//!   the decisions' and the measurements' indices or the roadmap's
//!   milestones begin with one id ([`ids`](self));
//! - **§10 own binaries**, a test starts its own crate's binaries by
//!   `CARGO_BIN_EXE_<name>` alone: no source names a path of the test
//!   build's directory but those `ci/own-binaries.tsv` names with their
//!   reasons ([`binaries`](self)).
//! - **§5d rules 14 and 15**, an identifier's words written out and in
//!   British English, but the names `ci/foreign-words.tsv` says another API
//!   or a program fixes; **§5d rule 17**, no parser named `parse` or
//!   `from_text` visible beyond its module, and every fuzz target `read_*`
//!   calling a `read`, but those `ci/parser-names.tsv` names; **§5d rule
//!   18**, a variant's word `word` and a value's text its `Display` or
//!   `said`, under no other name; **§5d rule 19**, a module of one
//!   configuration block named for it, one of none on
//!   `ci/cross-block-modules.tsv`, and no two sibling modules apart only by
//!   inflection ([`names`](self)).
//! - **§9**, no commit holds a conflict's marker: no line of any file is
//!   one Git or a fold leaves where it could not resolve
//!   ([`markers`](self));
//! - **§7a rule 17**, one owner table: `clippy.toml`'s refusals by resolved
//!   path and `deny.toml`'s refused crates are what `ci/owners.tsv`
//!   generates, every lift of a refusal stands in a file the table grants,
//!   and every granted file lifts one ([`owners`]) -- the construction that
//!   holds §3's and §15.15's one place to start a program, the one lock, the
//!   one temporary directory and the crates no crate brings;
//! - **§3 starters**, no program started a way the owner table cannot
//!   refuse: a transient unit asked for outside `atomos-console-host`'s
//!   `shell.rs`, a starter's system-call number, or a starter of the C
//!   library's declared again ([`starters`](self)).
//! - **§5d rule 44 macros**, a macro for generated code and clear
//!   repetition alone: every file that defines `macro_rules!` a row of
//!   `ci/macros.tsv`, its count met and its reason given, and no crate of
//!   procedural macros ([`macros`](self));
//! - **M22.74**, generated code in `atomos-wayland-protocols`'s
//!   `src/generated/` alone, and there ([`generated`](self));
//! - **§5d rule 23**, a suppressed lint says why: every `allow` and
//!   `expect` its reason, §3's `allow(unsafe_code)` its comment
//!   ([`attributes`](self)).
//! - **§5d rule 26**, no `#[non_exhaustive]` and no `#[macro_use]`, and
//!   every `unreachable!` says why ([`attributes`](self)).
//! - **§5d rule 5**, every file of a crate's `src/` opens with its `//!`,
//!   or, included, with a plain comment ([`rustdoc`](self)).
//! - **§5d rule 13**, every item of a crate's `src/` visible beyond its
//!   module carries a doc ([`rustdoc`](self)).
//! - **§8**, every internal link, anchor, reference and reference definition
//!   of every page resolves ([`documents`]).
//! - **§6a**, every entry of the warnings' catalogue has its page, listed in
//!   the index, and is raised; every page is an entry's.
//! - **Q-355**, the API Standard's table of rules has its form; **§12g**, the
//!   database standards' tables have theirs.
//! - **§8 module pages**, every module has its page, with the nine sections,
//!   linked from the index.
//! - **§12e**, every module page in scope says how it is cut to atomos: its
//!   sources, its measurement and the day it was checked; the days since are
//!   the driver's to count ([`documents::due_again`]).
//! - **§5d rules 8, 27, 28 and 32**, and **§7**'s one verifier of units, a
//!   helper two places need written once: no `fn` or `const` two build
//!   scripts define; no journal priority as its digits, and no `eprint!`
//!   outside the `say` of the three programs that write the journal on
//!   their standard error; no byte as hexadecimal by hand, and the mount
//!   table named by atomos-mounts alone; no build record's key written by
//!   hand; and systemd's verifier started by the testkit alone
//!   ([`helpers`](self)).
//! - **§12**, the hardening maxim: the unit module's baseline is its page's
//!   table, no other source writes a unit's section but two named
//!   exceptions, and no name or string switches hardening off
//!   ([`hardening`](self)).
//!
//! Beside the rules, two checks the driver calls itself, being no rule over
//! one tree:
//!
//! - [`commits`], the `commit` stage's judgement of a commit, which reads
//!   no tree but what git says of the commit (§9, and the desktop's
//!   rulebook, R9.5): its message a Conventional Commit that credits no
//!   model and mentions no AI authorship, and the languages its change takes
//!   out of an app's `po/LINGUAS` named in its trailers;
//! - [`secret_scan`], the `secrets` stage's scan, which reads every version
//!   of a file the history since the base wrote, as well as the tree.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod attributes;
mod binaries;
pub mod commits;
pub mod documents;
mod exceptions;
mod generated;
mod gtk;
mod hardening;
mod helpers;
mod ids;
mod lengths;
mod macros;
mod markers;
mod motion;
mod names;
pub mod order;
pub mod owners;
mod rustdoc;
pub mod secret_scan;
mod secrets;
mod starters;
mod surfaces;
pub mod syntax;
mod unsafety;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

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

    /// The bytes of the file at `path`, where the tree holds one there.
    #[must_use]
    pub fn file(&self, path: &str) -> Option<&[u8]> {
        self.files.get(path).map(Vec::as_slice)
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
    /// `/` for a directory, or a file's own; the empty place is every file
    /// -- in the order of their paths.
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
    /// The paragraph of CONTRIBUTING.md it holds, or the rulebook's rule,
    /// which names it: `§3 starters`, `R6.5`.
    pub paragraph: &'static str,
    /// What it holds, as a sentence.
    pub holds: &'static str,
    /// What kind of check it is.
    pub class: Class,
    /// The stage whose set it is of: the stage runs it, and no other.
    pub set: Set,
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

/// A stage's set of the rules: each rule names its set, so that one list,
/// [`RULES`], is both what the registry tests and what the stages run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Set {
    /// The `lint` stage's: the order rules, the one place that starts a
    /// program, no secret printed, the desktop's one motion, no
    /// conflict's marker, an index's id naming one row, one public path an
    /// item, no file longer than the limit and no path of the test build's
    /// directory but those listed, the macros held to their list,
    /// generated code in its one directory, the suppressions' reasons, the
    /// attributes and macros that hide nothing, the modules' and items'
    /// docs, the names of §5d rules 14 to 19, the helpers written once
    /// and the hardening of the units atomos writes.
    Lint,
    /// The `unsafe` stage's: `unsafe` where §3 grants it, and the gtk-rs
    /// macros the desktop's rulebook allows.
    Unsafe,
    /// The `docs` stage's: the documentation's structure.
    Docs,
}

/// Every rule, each of one stage's set: the one list, whose sets [`of`]
/// takes.
pub const RULES: &[Rule] = &[
    order::DERIVES,
    order::IMPORTS,
    owners::RULE,
    starters::RULE,
    secrets::PRINTED,
    motion::RULE,
    markers::RULE,
    ids::RULE,
    surfaces::RULE,
    lengths::RULE,
    binaries::RULE,
    macros::RULE,
    generated::RULE,
    attributes::SUPPRESSIONS,
    attributes::EXPLICIT,
    rustdoc::MODULE_DOCS,
    rustdoc::ITEM_DOCS,
    names::WORDS,
    names::PARSERS,
    names::TEXT,
    names::MODULES,
    helpers::BUILD_SCRIPTS,
    helpers::JOURNAL,
    helpers::WRITTEN_ONCE,
    helpers::RECORD,
    helpers::VERIFIER,
    hardening::BASELINE,
    hardening::UNIT_WRITERS,
    hardening::SWITCHES,
    unsafety::RULE,
    gtk::RULE,
    documents::LINKS,
    documents::CATALOGUE,
    documents::API_STANDARD,
    documents::DATABASE_STANDARDS,
    documents::MODULE_PAGES,
    documents::CUT_TO_ATOMOS,
];

/// The rules of `set`, in the order of [`RULES`].
#[must_use]
pub fn of(set: Set) -> Vec<Rule> {
    RULES
        .iter()
        .filter(|rule| rule.set == set)
        .copied()
        .collect()
}

/// Every place in `tree` that breaks a rule of `rules`, in the order of
/// their paths and places. The rules run on a thread of their own, whose
/// stack holds the deepest file a rule reads ([`syntax::STACK`]), and parse
/// each Rust file once between them (`syntax::shared`).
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
        let mut findings: Vec<Finding> =
            syntax::shared(|| rules.iter().flat_map(|rule| (rule.check)(tree)).collect());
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

    use super::{Case, Class, Finding, RULES, Rule, Set, Tree, owners};

    /// Verifies: REQ-CI-22. Technique: exhaustive. Oracle: specification.
    /// Every rule is run by one stage of stage 1, as CONTRIBUTING's table of
    /// the stages names them.
    #[test]
    fn each_stage_s_set_is_the_rules_that_name_it() {
        // The oracle: the paragraphs each stage holds, as CONTRIBUTING's
        // table of the stages names them.
        let paragraphs = |set| {
            super::of(set)
                .iter()
                .map(|rule| rule.paragraph)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            paragraphs(Set::Lint),
            [
                "\u{a7}5d rule 24",
                "\u{a7}5d rule 25",
                "\u{a7}7a rule 17",
                "\u{a7}3 starters",
                "\u{a7}5d.48",
                "\u{a7}5d.49",
                "\u{a7}9",
                "\u{a7}8 index ids",
                "\u{a7}5d rule 11",
                "\u{a7}5d rule 10",
                "\u{a7}10 own binaries",
                "\u{a7}5d rule 44 macros",
                "M22.74",
                "\u{a7}5d rule 23",
                "\u{a7}5d rule 26",
                "\u{a7}5d rule 5",
                "\u{a7}5d rule 13",
                "\u{a7}5d rules 14 and 15",
                "\u{a7}5d rule 17",
                "\u{a7}5d rule 18",
                "\u{a7}5d rule 19",
                "\u{a7}5d rule 8",
                "\u{a7}5d rule 27",
                "\u{a7}5d rule 28",
                "\u{a7}5d rule 32 build record",
                "\u{a7}7 unit verifier",
                "\u{a7}12 baseline",
                "\u{a7}12 one unit writer",
                "\u{a7}12 not switchable"
            ]
        );
        assert_eq!(paragraphs(Set::Unsafe), ["\u{a7}3", "R6.5"]);
        assert_eq!(
            paragraphs(Set::Docs),
            [
                "\u{a7}8",
                "\u{a7}6a",
                "Q-355",
                "\u{a7}12g",
                "\u{a7}8 module pages",
                "\u{a7}12e"
            ]
        );
        // Every rule the registry holds is run by one stage: the sets
        // together are the list, each rule once.
        let run: usize = [Set::Lint, Set::Unsafe, Set::Docs]
            .into_iter()
            .map(|set| super::of(set).len())
            .sum();
        assert_eq!(run, RULES.len());
    }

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
                rule: "\u{a7}0",
                message: "a file".to_owned(),
            })
            .collect()
    }

    const EVERY_FILE: Rule = Rule {
        paragraph: "\u{a7}0",
        holds: "no file under ours/",
        class: Class::Positive,
        set: Set::Lint,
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
        assert_eq!(
            said,
            [
                "ours/a:0:0: a file (\u{a7}0)",
                "ours/b:0:0: a file (\u{a7}0)"
            ]
        );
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
        paragraph: "\u{a7}0",
        holds: "nothing",
        class: Class::Security,
        set: Set::Docs,
        places: &["ours/"],
        check: |_| panic!("the rule's own"),
        breakers: &[],
        passers: &[],
    };

    #[test]
    fn a_rule_s_panic_is_the_caller_s() {
        let panicked = std::panic::catch_unwind(|| super::check(&[PANICKING], &Tree::new()));
        let panic = panicked.expect_err("it panicked");
        assert_eq!(panic.downcast_ref::<&str>(), Some(&"the rule's own"));
    }

    /// Verifies: REQ-CI-24. Technique: exhaustive. Oracle: specification.
    /// Decision 0279's form: a rule's class said by one letter of its own, its
    /// initial.
    #[test]
    fn each_class_has_its_own_letter() {
        let letters: Vec<char> = [
            Class::Positive,
            Class::Construction,
            Class::TestRegistry,
            Class::Budget,
            Class::Security,
        ]
        .map(Class::letter)
        .to_vec();
        assert_eq!(letters, ['P', 'C', 'T', 'B', 'S']);
    }

    #[test]
    fn the_places_of_every_rule_are_read_once() {
        let places = super::places(RULES);
        let mut sorted = places.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(places, sorted);
        assert!(places.contains(&"crates/"));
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
            tree.insert("docs/modules/any.md", text.as_bytes());
            // The gtk-rs macros' list, which R6.5 finds absent otherwise,
            // and the macros' list, which rule 44 does.
            tree.insert("ci/gtk-macros.tsv", "clone\tglib::clone!\n");
            // The long files' and the own binaries' lists of exceptions,
            // which their rules find absent otherwise.
            tree.insert("ci/long-files.tsv", "");
            tree.insert("ci/own-binaries.tsv", "");
            tree.insert("ci/macros.tsv", "# none\n");
            // The names' lists, which \u{a7}5d rules 14 to 19 find absent
            // otherwise.
            for list in [
                "ci/foreign-words.tsv",
                "ci/parser-names.tsv",
                "ci/cross-block-modules.tsv",
            ] {
                tree.insert(list, "# None.\n");
            }
            // A finding is in a file read, or names a place of the docs
            // rules or the owner table's this tree does not hold (D8).
            for finding in super::check(RULES, &tree) {
                prop_assert!(
                    finding.path.starts_with("crates/")
                        || finding.path.starts_with("docs/")
                        || [owners::TABLE, owners::CLIPPY, owners::DENY]
                            .contains(&finding.path.as_str()),
                    "{}",
                    finding
                );
            }
        }
    }
}
