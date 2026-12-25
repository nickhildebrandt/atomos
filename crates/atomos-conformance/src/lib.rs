// SPDX-License-Identifier: Apache-2.0

//! The repository's rules, as pure functions over the tree a commit holds
//! (decision 0200).
//!
//! A rule is a value ([`Rule`]), in the one shape decision 0279 gives every
//! rule and check of the registry: its id, which its book writes beside the
//! rule and every finding of it names, its statement, the ids it verifies
//! beside its own, its class and its stage's set, the places it reads, the
//! function that reads them, and its cases -- the breakers, trees that
//! break the rule, each with the findings the rule must make of it, and the
//! passers, trees that keep it and that it must pass. A rule's cases are
//! [`Cases`], which are never none: a rule that could not fail is no rule
//! the crate compiles. [`RULES`] is every rule; a test of this crate fails a
//! breaker the rule finds otherwise than it expects, and a passer it finds.
//!
//! The tree ([`Tree`]) is what the CI's driver reads from the index or the
//! commit being gated, never the working directory, and a Rust file in it
//! is read as the compiler reads it, by `syn`, once for every rule that
//! reads Rust. Nothing here starts a program, reads a file or looks at the
//! clock: the driver hands the tree in, and says what comes back.
//!
//! A check is found by what its finding names: its id, `C-<TOPIC>-<n>`, given
//! once and never reused ([`Rule::id`]), which its book writes beside the
//! paragraph that states it; the paragraph moves as the text does, and is no
//! key. A test names what it verifies by the same ids, in the one form that
//! [`trace`] reads. [`RULES`] is every rule over
//! one tree, each of one stage's set ([`Set`]); [`CHANGE_RULES`] every rule over a
//! change, which reads the tree against its base and the day of the run. Each
//! rule lives in a module, whose documentation says what it holds and why,
//! and `docs/ci.md` says what each stage's rules hold. Beside them stand two
//! checks the driver calls itself, being no rule over one tree: [`commits`]
//! and [`cryptography`]. The `secrets` stage's scan, which reads every version
//! of a file the history since the base wrote, is `atomos-secret-patterns`', a
//! crate of its own, since the test kit's records are withheld by it too.

#![forbid(unsafe_code)]

pub mod accepted;
mod accuracy;
mod attributes;
mod binaries;
mod cases;
mod catalogue;
mod change;
pub mod commits;
pub mod cryptography;
mod data_places;
mod day;
mod desktop;
mod digests;
mod direction;
pub mod documents;
mod errors;
mod float_ranges;
mod form;
pub mod generated;
mod generated_code;
mod gtk;
mod hardening;
mod helpers;
mod inventory;
mod language;
mod lengths;
mod licence_headers;
pub mod licences;
mod listed;
pub mod lists;
mod macros;
pub mod makeshift;
pub mod manifests;
mod markers;
mod module_contract;
mod motion;
mod names;
pub mod order;
pub mod owners;
mod pages;
mod panics;
mod pauses;
mod places;
mod preconditions;
mod processor;
mod properties;
pub mod quarantine;
mod records;
mod registry;
mod rule_ids;
mod rustdoc;
mod search;
mod secrets;
pub mod specification;
mod starters;
mod surfaces;
pub mod syntax;
pub mod target_gates;
mod test_code;
mod testing;
pub mod trace;
mod unsafety;
mod window_waits;
mod workspace;
mod yaml_corpus;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

pub use cases::Cases;
pub use change::{
    CHANGE_RULES, Change, ChangeRule, Pair, PairBreaker, change_places, check_change,
};
pub use day::Day;
pub use registry::{registered, unknown_verified};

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

    /// Whether a file of the tree lies under `place`, found without
    /// reading the others.
    #[must_use]
    pub fn holds_under(&self, place: &str) -> bool {
        self.files
            .range::<str, _>((std::ops::Bound::Included(place), std::ops::Bound::Unbounded))
            .next()
            .is_some_and(|(path, _)| path.starts_with(place))
    }

    /// Whether the tree holds `path`: a file or a link of that path, or,
    /// for a path that ends in `/`, a directory -- some file beneath it
    /// ([`Self::holds_under`]).
    #[must_use]
    pub fn holds(&self, path: &str) -> bool {
        if path.ends_with('/') {
            self.holds_under(path)
        } else {
            self.files.contains_key(path) || self.links.contains(path)
        }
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
    /// The rule it breaks, by its id ([`Rule::id`], [`ChangeRule::id`]).
    pub rule: &'static str,
    /// What is wrong there, and what to do about it.
    pub message: String,
}

/// The finding as its reader is told it: the place, what is wrong there,
/// and the rule by its id -- `crates/a/src/lib.rs:3:1: ... (C-UNSAFE-1)` --
/// which its book writes beside the rule's paragraph.
impl fmt::Display for Finding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{}:{}:{}: {} ({})",
            self.path, self.line, self.column, self.message, self.rule
        )
    }
}

/// A tree a rule is asked about by its own test and must pass: files
/// written out in the rule's source.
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
        tree_of(self.files, self.links)
    }
}

/// A tree that breaks a rule, written out in the rule's source, with every
/// finding the rule must make of it: the rule is found for the reason the
/// breaker's name gives, at the places it gives, and for no other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Breaker {
    /// What the case is, as a sentence.
    pub name: &'static str,
    /// Its files: each path from the root, and its text.
    pub files: &'static [(&'static str, &'static str)],
    /// Its symbolic links, by their paths from the root.
    pub links: &'static [&'static str],
    /// The findings the rule makes of it, each once, and no others --
    /// written from the rule's message, never taken from a run.
    pub expects: Cases<Expected>,
}

impl Breaker {
    /// The case as a tree.
    #[must_use]
    pub fn tree(&self) -> Tree {
        tree_of(self.files, self.links)
    }
}

/// A tree of `files` and `links`.
fn tree_of(files: &[(&str, &str)], links: &[&str]) -> Tree {
    let mut tree = Tree::new();
    for (path, text) in files {
        tree.insert(*path, text.as_bytes());
    }
    for path in links {
        tree.insert_link(*path);
    }
    tree
}

/// A finding a breaker expects: its file, its line, and words its message
/// says, which name the reason it is found for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Expected {
    /// The file, from the repository's root.
    pub path: &'static str,
    /// Its line, from one; nought for the file as a whole.
    pub line: usize,
    /// Words the message says, as it says them.
    pub says: &'static str,
}

impl Expected {
    /// Whether `finding` is the one expected: of its file and line, and
    /// saying its words.
    #[must_use]
    pub fn is(&self, finding: &Finding) -> bool {
        finding.path == self.path
            && finding.line == self.line
            && finding.message.contains(self.says)
    }
}

/// What `expects` and `found` do not share: each expectation no finding
/// meets, and each finding no expectation is -- nothing, where the rule
/// found its breaker as it should. The two are paired one to one, each
/// expectation with a finding it is ([`Expected::is`]), as many pairs as
/// can be made (a maximum matching, by augmenting paths), so that the
/// order in which they are written decides nothing; what is left of either
/// side is what they do not share.
#[must_use]
pub fn unmet(expects: &[Expected], found: &[Finding]) -> (Vec<Expected>, Vec<Finding>) {
    // For each finding, the expectation it is paired with.
    let mut paired: Vec<Option<usize>> = vec![None; found.len()];
    for expected in 0..expects.len() {
        let mut visited = vec![false; found.len()];
        pair(expected, expects, found, &mut paired, &mut visited);
    }
    let mut met = vec![false; expects.len()];
    let mut left = Vec::new();
    for (finding, with) in found.iter().zip(&paired) {
        match with {
            Some(expected) => met[*expected] = true,
            None => left.push(finding.clone()),
        }
    }
    let missed = expects
        .iter()
        .zip(met)
        .filter(|(_, met)| !met)
        .map(|(expected, _)| *expected)
        .collect();
    (missed, left)
}

/// Whether the expectation `expected` is paired with a finding: one it is
/// that is free, or one whose expectation can be paired with another --
/// an augmenting path of the matching `paired`.
fn pair(
    expected: usize,
    expects: &[Expected],
    found: &[Finding],
    paired: &mut [Option<usize>],
    visited: &mut [bool],
) -> bool {
    for finding in 0..found.len() {
        if visited[finding] || !expects[expected].is(&found[finding]) {
            continue;
        }
        visited[finding] = true;
        let free = match paired[finding] {
            None => true,
            Some(other) => pair(other, expects, found, paired, visited),
        };
        if free {
            paired[finding] = Some(expected);
            return true;
        }
    }
    false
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

/// A rule a check outside this crate holds -- a job of the CI's driver --
/// as the check declares it in its own definition (decision 0279, section
/// 1): the rule's id, which the check's findings name, and the check's
/// class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Held {
    /// The rule's id, as its book writes it.
    pub id: &'static str,
    /// What kind of check holds it.
    pub class: Class,
}

/// A rule of the repository, as its check: one shape for every rule and
/// check of the registry (decision 0279, section 1) -- its id, its
/// statement, what it verifies, its class -- with what the check reads,
/// the check itself and its cases.
#[derive(Debug, Clone, Copy)]
pub struct Rule {
    /// Its id (decision 0279, section 1), the key a finding and a trace
    /// name it by: bare, unique across the registry and never reused --
    /// its book's own where the book numbers its rules (the desktop's
    /// rulebook's `R6.5`), else `<BOOK>-<TOPIC>-<n>` (CONTRIBUTING's
    /// `C-UNSAFE-1`), written beside the rule in its book, which says where
    /// it stands. The ids of both lists, [`RULES`] and [`CHANGE_RULES`],
    /// are held to that grammar, and none twice, when the crate compiles.
    pub id: &'static str,
    /// What it holds, as a sentence.
    pub statement: &'static str,
    /// The ids it verifies beside its own, in a test's `Verifies:` form
    /// ([`trace`]): the requirements of the specification it holds, and the
    /// rules of another book it is the check of. None where its own id is
    /// all it holds.
    pub verifies: &'static [&'static str],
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
    /// Trees that break it, each with the findings it must make of it.
    pub breakers: Cases<Breaker>,
    /// Trees that keep it, each of which it must pass.
    pub passers: Cases<Case>,
}

/// A stage's set of the rules: each rule names its set, so that one list,
/// [`RULES`], is both what the registry tests and what the stages run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Set {
    /// The `lint` stage's: the order rules, the one place that starts a
    /// program, every YAML file beneath a place of the YAML differential, no
    /// secret printed, the desktop's one motion, the specification of
    /// requirements, no conflict's marker, an index's id naming one row, a text
    /// format's refusal naming its place, the bench's accepted slowdowns, no
    /// `unwrap` or `expect` outside the tests, an error's form, how a test is
    /// written, the inventory of the tests held to the tables and lists that
    /// name it, one public path an item, no file longer than the limit and no
    /// path of the test build's directory but those listed, the macros held to
    /// their list, generated code in its one directory, the suppressions'
    /// reasons, the attributes and macros that hide nothing, the modules' and
    /// items' docs, the names of §5d rules 14 to 19, the helpers written once,
    /// the hardening of the units atomos writes, and the rules of the licence
    /// headers, the processor level, the language, the data's places and the
    /// desktop's apps, a float drawn in a property test the one way, a
    /// window test's waits through the kit, the accuracy statement, and
    /// every property test's failing cases kept beside it.
    Lint,
    /// The `unsafe` stage's: `unsafe` where §3 grants it, and the gtk-rs
    /// macros the desktop's rulebook allows.
    Unsafe,
    /// The `docs` stage's: the documentation's structure.
    Docs,
    /// The `deps` stage's: the manifests, the locks and cargo-deny's
    /// configuration, as the index holds them, and the direction between
    /// the crates.
    Deps,
}

/// Every rule, each of one stage's set: the one list, whose sets [`of`]
/// takes.
pub const RULES: &[Rule] = &[
    order::DERIVES,
    order::IMPORTS,
    owners::RULE,
    starters::RULE,
    yaml_corpus::RULE,
    secrets::PRINTED,
    motion::RULE,
    specification::pages::RULE,
    specification::sources::RULE,
    specification::levels::RULE,
    float_ranges::RULE,
    window_waits::RULE,
    markers::RULE,
    records::RULE,
    places::RULE,
    accuracy::RULE,
    properties::RULE,
    catalogue::RULE,
    accepted::RULE,
    surfaces::RULE,
    lengths::RULE,
    binaries::RULE,
    macros::RULE,
    generated_code::RULE,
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
    digests::RULE,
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
    manifests::DEPENDENCY_RECORDS,
    manifests::CRATE_TABLE,
    direction::RULE,
    manifests::WORKSPACE_VERSIONS,
    manifests::MANIFEST_SHAPE,
    licences::RULE,
    form::MANIFESTS,
    form::ROOTS,
    errors::RESULTS,
    preconditions::RULE,
    panics::RULE,
    errors::BINDINGS,
    errors::NAMES,
    errors::IMPLS,
    errors::STRINGS,
    errors::CAUSES,
    errors::CHAINS,
    errors::SECRET_CAUSES,
    inventory::golden::RULE,
    inventory::levels::RULE,
    inventory::core::RULE,
    inventory::kinds::RULE,
    testing::NAMES,
    testing::MODULES,
    testing::HELPERS,
    testing::GATES,
    licence_headers::RULE,
    processor::RULE,
    language::RULE,
    data_places::RULE,
    desktop::CONFORMANCE_RULE,
    desktop::SHIPPED_RULE,
    search::RULE,
    module_contract::RULE,
    pauses::RULE,
    pauses::POLLS_RULE,
    pages::RULE,
    generated::RULE,
    cryptography::fences::OPENSSL,
    cryptography::fences::AUDIT,
    rule_ids::RULE,
];

// Every rule's id, of both lists, in decision 0279's grammar, and none an
// earlier rule's: a list that breaks either does not compile: the
// compiler's error names the id, and the line it points at which of the
// two it breaks.
const _: () = {
    if let Some(out_of_the_grammar) = registry::malformed(&registry::IDS) {
        panic!("{}", out_of_the_grammar);
    }
    if let Some(the_id_of_two_rules) = registry::doubled(&registry::IDS) {
        panic!("{}", the_id_of_two_rules);
    }
};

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
        let mut findings: Vec<Finding> =
            syntax::memoised(|| rules.iter().flat_map(|rule| (rule.check)(tree)).collect());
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

/// Where the repository's Rust is, every file of it: the workspace's crates,
/// and the fuzz project's targets.
pub const RUST_SOURCES: &[&str] = &["crates/", "fuzz/targets/"];

/// Every symbolic link of `tree` among the repository's Rust -- below the
/// crates' and the fuzz targets' sources, or one of those places itself or
/// above it -- each a finding of the `unsafe` rule's (§3): the compiler,
/// and rustfmt with it, follow such a link to whatever it points at, which
/// no rule reads and no fix may write. The rule finds them in the index;
/// `cargo xtask ci --fix` in the working tree, before it writes a file or
/// starts rustfmt.
#[must_use]
pub fn linked_sources(tree: &Tree) -> Vec<Finding> {
    unsafety::linked(tree)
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
    use proptest::prelude::*;

    use super::{Breaker, Case, Cases, Class, Expected, Finding, RULES, Rule, Set, Tree, owners};

    /// The ids of the rules `set` holds, in their order.
    fn ids(set: Set) -> Vec<&'static str> {
        super::of(set).iter().map(|rule| rule.id).collect()
    }

    /// The rules the `lint` stage holds, by their ids, as CONTRIBUTING's
    /// table of the stages names them: the oracle of
    /// `each_stage_s_set_is_the_rules_that_name_it`.
    const LINT_STAGE: &[&str] = &[
        "C-FORM-3",
        "C-FORM-4",
        "C-OWNERS-1",
        "C-PROCESS-2",
        "C-YAML-1",
        "C-SECRET-1",
        "C-MOTION-1",
        "C-SPEC-1",
        "C-SPEC-2",
        "C-SPEC-3",
        "C-TESTCODE-6",
        "C-WAITS-1",
        "C-COMMIT-1",
        "C-RECORDS-1",
        "C-REFUSALS-1",
        "C-ACCURACY-1",
        "C-TESTCODE-5",
        "C-BEHAVIOUR-1",
        "C-BENCH-1",
        "C-SURFACE-1",
        "C-LENGTH-1",
        "C-BINARIES-1",
        "C-MACROS-1",
        "C-GENERATED-2",
        "C-LINTS-1",
        "C-FORM-5",
        "C-RUSTDOC-1",
        "C-RUSTDOC-2",
        "C-NAMES-1",
        "C-NAMES-2",
        "C-NAMES-3",
        "C-NAMES-4",
        "C-HELPERS-1",
        "C-HELPERS-2",
        "C-HELPERS-3",
        "C-HELPERS-4",
        "C-HELPERS-5",
        "C-DIGEST-1",
        "C-HARDENING-1",
        "C-HARDENING-2",
        "C-HARDENING-3",
        "C-FORM-1",
        "C-FORM-2",
        "C-ERROR-1",
        "C-PANIC-1",
        "C-ERROR-2",
        "C-ERROR-3",
        "C-ERROR-4",
        "C-ERROR-5",
        "C-ERROR-6",
        "C-ERROR-7",
        "C-ERROR-8",
        "C-MODULES-2",
        "C-INVENTORY-1",
        "C-INVENTORY-2",
        "C-INVENTORY-3",
        "C-TESTCODE-1",
        "C-TESTCODE-2",
        "C-TESTCODE-3",
        "C-TESTCODE-4",
        "C-LICENCE-2",
        "C-PROCESSOR-1",
        "C-LANGUAGE-1",
        "C-DATA-1",
        "R15.3",
        "R9.5",
        "R23.4",
        "C-MODULES-1",
        "C-TEST-44",
        "C-CODE-44",
        "C-GENERATED-1",
        "C-RULES-1",
    ];

    /// Verifies: REQ-CI-22. Technique: exhaustive. Oracle: specification.
    /// Every rule is run by one stage of stage 1, as CONTRIBUTING's table of
    /// the stages names them: the `deps` stage's among them.
    #[test]
    fn each_stage_s_set_is_the_rules_that_name_it() {
        // The oracle: the rules each stage holds, by their ids, as
        // CONTRIBUTING's table of the stages names them.
        assert_eq!(ids(Set::Lint), LINT_STAGE);
        assert_eq!(ids(Set::Unsafe), ["C-UNSAFE-1", "R6.5", "C-UNSAFE-2"]);
        assert_eq!(
            ids(Set::Docs),
            [
                "C-DOCS-6",
                "C-WARNINGS-1",
                "C-API-1",
                "C-DATABASE-1",
                "C-DOCS-3",
                "C-DOCS-7",
                "C-DOCS-1",
            ]
        );
        assert_eq!(
            ids(Set::Deps),
            [
                "C-DEPS-1",
                "C-CRATES-1",
                "C-CRATES-2",
                "C-DEPS-2",
                "C-MANIFEST-1",
                "C-LICENCE-1",
                "C-CRYPTO-1",
                "C-CRYPTO-2",
            ]
        );
    }

    /// Verifies: REQ-CI-22. Technique: exhaustive. Oracle: specification.
    /// Every rule the registry holds is run by one stage: the sets together
    /// are the list, each rule once.
    #[test]
    fn every_rule_is_run_by_one_stage() {
        let run: usize = [Set::Lint, Set::Unsafe, Set::Docs, Set::Deps]
            .into_iter()
            .map(|set| super::of(set).len())
            .sum();
        assert_eq!(run, RULES.len());
    }

    /// Verifies: REQ-CI-21, REQ-CI-42. Technique: exhaustive, by fault
    /// injection. Oracle: specification -- each breaker's own expectations,
    /// written from its rule's message. Every rule of the one list finds each
    /// of its breakers as it expects, each finding by its place and its
    /// reason and none beside them, only where it reads, and passes each of
    /// its passers.
    #[test]
    fn every_rule_finds_its_breakers_as_they_expect_and_passes_its_passers() {
        for rule in RULES {
            assert!(!rule.places.is_empty(), "{}: reads nothing", rule.id);
            for breaker in rule.breakers.all() {
                let found = (rule.check)(&breaker.tree());
                assert!(
                    found.iter().all(|finding| finding.rule == rule.id),
                    "{}: '{}' is found under another id: {found:?}",
                    rule.id,
                    breaker.name
                );
                let (missed, unexpected) = super::unmet(breaker.expects.all(), &found);
                assert!(
                    missed.is_empty() && unexpected.is_empty(),
                    "{}: '{}' is not found as it expects: expected and not found {missed:?}; \
                     found and not expected {unexpected:?}",
                    rule.id,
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
                        rule.id,
                        breaker.name
                    );
                }
            }
            for passer in rule.passers.all() {
                assert_eq!(
                    (rule.check)(&passer.tree()),
                    [],
                    "{}: the passer '{}' is found",
                    rule.id,
                    passer.name
                );
            }
        }
    }

    /// Verifies: REQ-CI-21. Technique: error guessing, the ways a breaker's
    /// findings can differ from what it expects. Oracle: specification: an
    /// expectation is met by one finding of its file, line and words, each
    /// finding by one expectation.
    #[test]
    fn a_breaker_found_for_another_reason_or_elsewhere_is_unmet() {
        let finding = |path: &str, line, message: &str| Finding {
            path: path.to_owned(),
            line,
            column: 1,
            rule: "C-OURS-1",
            message: message.to_owned(),
        };
        let expected = |path, line, says| Expected { path, line, says };
        let expects = [expected("a", 1, "marker"), expected("a", 2, "marker")];
        let right = [
            finding("a", 2, "a marker"),
            finding("a", 1, "the marker here"),
        ];
        assert_eq!(super::unmet(&expects, &right), (vec![], vec![]));
        // Another reason, another line, another file, and one finding for
        // two expectations.
        for (found, missed) in [
            (
                vec![finding("a", 1, "unreadable"), right[0].clone()],
                expects[0],
            ),
            (
                vec![finding("a", 3, "a marker"), right[0].clone()],
                expects[0],
            ),
            (
                vec![finding("b", 1, "a marker"), right[0].clone()],
                expects[0],
            ),
        ] {
            let (unmet, unexpected) = super::unmet(&expects, &found);
            assert_eq!((unmet, unexpected), (vec![missed], vec![found[0].clone()]));
        }
        assert_eq!(
            super::unmet(&expects, &right[..1]),
            (vec![expects[0]], vec![])
        );
        // Two expectations of one line, the first of which either finding
        // meets: paired one to one whatever their order.
        let narrow = [expected("a", 1, "marker"), expected("a", 1, "the marker")];
        let both = [finding("a", 1, "the marker"), finding("a", 1, "a marker")];
        assert_eq!(super::unmet(&narrow, &both), (vec![], vec![]));
        // One finding for two expectations meets the one it is.
        assert_eq!(super::unmet(&narrow, &both[1..]), (vec![narrow[1]], vec![]));
        // Two expectations one finding alone meets: one is met, and the
        // other cannot take it from the first.
        let twice = [expected("a", 1, "marker"), expected("a", 1, "marker")];
        assert_eq!(super::unmet(&twice, &both[1..]), (vec![twice[1]], vec![]));
        // A finding no expectation names.
        let mut more = right.to_vec();
        more.push(finding("a", 1, "a marker"));
        assert_eq!(
            super::unmet(&expects, &more),
            (vec![], vec![more[2].clone()])
        );
    }

    /// A rule that finds every file under `ours/`, for the registry's own
    /// tests.
    fn every_file(tree: &Tree) -> Vec<Finding> {
        tree.under(&["ours/"])
            .map(|(path, _)| Finding {
                path: path.to_owned(),
                line: 0,
                column: 0,
                rule: "C-OURS-1",
                message: "a file".to_owned(),
            })
            .collect()
    }

    const EVERY_FILE: Rule = Rule {
        id: "C-OURS-1",
        statement: "no file under ours/",
        verifies: &["REQ-CI-21"],
        class: Class::Positive,
        set: Set::Lint,
        places: &["ours/", "also/"],
        check: every_file,
        breakers: Cases::of(&[Breaker {
            name: "a file under ours",
            files: &[("ours/a", "")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ours/a",
                line: 0,
                says: "a file",
            }]),
        }]),
        passers: Cases::of(&[Case {
            name: "a file elsewhere",
            files: &[("theirs/a", "")],
            links: &["theirs/link"],
        }]),
    };

    #[test]
    fn the_findings_of_every_rule_come_in_order_once_each() {
        let mut tree = EVERY_FILE.breakers.all()[0].tree();
        tree.insert("ours/b", "x");
        tree.insert("theirs/c", "x");
        assert_eq!(tree.len(), 3);
        assert!(!tree.is_empty() && Tree::new().is_empty());
        assert_eq!(tree.file("ours/b"), Some(&b"x"[..]));
        assert_eq!(tree.file("ours"), None);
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
                "ours/a:0:0: a file (C-OURS-1)",
                "ours/b:0:0: a file (C-OURS-1)"
            ]
        );
        assert_eq!(super::places(&[EVERY_FILE, EVERY_FILE]), ["also/", "ours/"]);
        assert_eq!(
            (EVERY_FILE.statement, EVERY_FILE.verifies),
            ("no file under ours/", &["REQ-CI-21"][..])
        );
        assert_eq!(
            super::check(&[EVERY_FILE], &EVERY_FILE.passers.all()[0].tree()),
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
        id: "C-OURS-2",
        statement: "nothing",
        verifies: &[],
        class: Class::Security,
        set: Set::Docs,
        places: &["ours/"],
        check: |_| panic!("the rule's own"),
        ..EVERY_FILE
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

    /// Verifies: REQ-CI-592. Technique: exhaustive over both lists of
    /// rules. Oracle: specification (decision 0279, section 1): a finding of
    /// any rule names its rule by the id alone, the key its book writes
    /// beside the paragraph.
    #[test]
    fn a_finding_names_its_rule_by_its_id() {
        let ids = RULES
            .iter()
            .map(|rule| rule.id)
            .chain(super::CHANGE_RULES.iter().map(|rule| rule.id));
        for id in ids {
            let said = Finding {
                path: "crates/a/src/lib.rs".to_owned(),
                line: 3,
                column: 1,
                rule: id,
                message: "wrong".to_owned(),
            }
            .to_string();
            assert_eq!(said, format!("crates/a/src/lib.rs:3:1: wrong ({id})"));
        }
    }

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
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_file_in_the_places_is_read_without_a_panic(
            text in ".{0,400}",
            bytes in proptest::collection::vec(any::<u8>(), 0..200),
        ) {
            let mut tree = Tree::new();
            // The entries the documentation's reach reads, so that what is
            // found is the arbitrary files' alone.
            tree.insert("docs/README.md", "# atomos\n");
            tree.insert("manual/src/SUMMARY.md", "# Summary\n");
            tree.insert(
                "ci/generated.tsv",
                "# kind: data\n# columns:\tpath\tgenerator\tinputs\twhy\n",
            );
            tree.insert("crates/atomos-ci/src/any.rs", text.as_bytes());
            tree.insert("crates/atomos-ci/src/bytes.rs", bytes.clone());
            tree.insert("crates/atomos-ci/src/bench/scenario.rs", bytes);
            tree.insert("ci/bench-accepted.tsv", text.as_bytes());
            tree.insert("docs/planning/roadmap.md", text.as_bytes());
            tree.insert("docs/modules/any.md", text.as_bytes());
            // The gtk-rs macros' list, which R6.5 finds absent otherwise,
            // and the macros' list, which rule 46 does.
            tree.insert("ci/gtk-macros.tsv", "clone\tglib::clone!\n");
            // The text formats' readers, which the place rule finds absent
            // otherwise.
            tree.insert("ci/text-readers.tsv", "# No reader.\n");
            // The accuracy statement's list, which its rule finds absent
            // otherwise.
            tree.insert("ci/accuracy.tsv", "# None.\n");
            // The oracle groups, which §5d rule 33 finds absent otherwise.
            tree.insert("ci/oracles.tsv", "");
            // The core's list, which the core's rule finds absent otherwise.
            tree.insert("ci/core-paths.tsv", "crates/atomos-ci/src/any.rs\tthe case's\n");
            // The long files' and the own binaries' lists of exceptions,
            // which their rules find absent otherwise.
            tree.insert("ci/long-files.tsv", "");
            tree.insert("ci/own-binaries.tsv", "");
            tree.insert("ci/macros.tsv", "# none\n");
            tree.insert("ci/digests.tsv", "");
            // The names' lists, which \u{a7}5d rules 14 to 19 find absent
            // otherwise.
            for list in [
                "ci/foreign-words.tsv",
                "ci/parser-names.tsv",
                "ci/cross-block-modules.tsv",
            ] {
                tree.insert(list, "# None.\n");
            }
            // A finding is in a file read, or names a place of a rule this
            // tree does not hold (D8) -- the docs', the manifests', the
            // processor's, the lists' and the owner table's --, or is the
            // records rule's saying that a record it reads is not there.
            let absent = super::places(RULES);
            for finding in super::check(RULES, &tree) {
                prop_assert!(
                    finding.path.starts_with("crates/")
                        || finding.path.starts_with("docs/")
                        || finding.path == "ci/bench-accepted.tsv"
                        || [owners::TABLE, owners::CLIPPY, owners::DENY]
                            .contains(&finding.path.as_str())
                        || absent
                            .iter()
                            .any(|place| !place.is_empty() && finding.path.starts_with(place))
                        || (finding.rule == "C-RECORDS-1"
                            && finding.line == 0
                            && finding.path == "CONTRIBUTING.md"),
                    "{}",
                    finding
                );
            }
        }
    }
}
