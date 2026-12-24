// SPDX-License-Identifier: Apache-2.0

//! The repository's rules, as pure functions over the tree a commit holds
//! (decision 0200).
//!
//! A rule is a value ([`Rule`]): its id (decision 0279), which its book
//! writes beside the rule and every finding of it names, the paragraph that
//! states it, its class and its stage's set, the places it reads, the
//! function that reads them, and its cases -- the
//! breakers, trees that break the rule and that the rule must find, and the
//! passers, trees that keep it and that it must pass. [`RULES`] is every
//! rule; a test of this crate fails a rule without a breaker, a breaker it
//! does not find and a passer it does, so that no rule can stand that could
//! not fail.
//!
//! The tree ([`Tree`]) is what the CI's driver reads from the index or the
//! commit being gated, never the working directory, and a Rust file in it
//! is read as the compiler reads it, by `syn`, once for every rule that
//! reads Rust. Nothing here starts a program, reads a file or looks at the
//! clock: the driver hands the tree in, and says what comes back.
//!
//! The rules so far, each by its id and the paragraph that states it, in
//! [`RULES`]' order of their stages:
//!
//! - Lint, Rust's form: **C-FORM-3** and **C-FORM-4** (§5d rules 24 and
//!   25), a derive's order and a scope's import groups ([`order`], which
//!   [`order::fixed`] mends); **C-FORM-1** and **C-FORM-2** (§5d rules 2
//!   and 6), a manifest's keys and a crate root's attributes ([`form`](self));
//!   **C-FORM-5**, **C-LINTS-1**, **C-RUSTDOC-1** and **C-RUSTDOC-2** (§5d
//!   rules 26, 23, 5 and 13), the attributes refused, a suppression's reason
//!   and the docs; **C-LENGTH-1** and **C-SURFACE-1** (§5d rules 10 and 11),
//!   a file's length and one public path an item; **C-NAMES-1** to
//!   **C-NAMES-4** (§5d rules 14 to 19), the names; **C-MACROS-1** (§5d rule
//!   46) and **C-GENERATED-2** (M22.74), the macros and generated code in
//!   its one directory ([`macros`](self), [`generated_code`](self)).
//! - Lint, one way for each thing: **C-OWNERS-1** (§7a rule 17), the owner
//!   table that `clippy.toml` and `deny.toml` are generated from ([`owners`]);
//!   **C-PROCESS-2** (§3 starters), no program started a way the table cannot
//!   refuse; **C-HELPERS-1** to **C-HELPERS-5** (§5d rules 8, 27, 28 and 32,
//!   §7), a helper written once; **C-DIGEST-1** (§13), the one framed
//!   digest; **C-HARDENING-1** to **C-HARDENING-3** (§12), the units'
//!   hardening; **C-BINARIES-1** (§10), no path of the test build's directory;
//!   **C-GENERATED-1** (§7), the `@generated` files and `ci/generated.tsv`
//!   one set, each held to its source ([`generated`](self)).
//! - Lint, errors and tests: **C-ERROR-1** to **C-ERROR-8** (§5d rules 16,
//!   22 and 39, §6), an error's type, name, binding, cause and saying
//!   ([`errors`](self)); **C-PANIC-1** (§6), no `unwrap` or `expect` lifted;
//!   **C-TESTCODE-1** to **C-TESTCODE-4** (§5d rules 20, 21, 29, 30 and 33),
//!   how a test is written; **C-MODULES-1**, **C-MODULES-2** (Q-230) and
//!   **C-INVENTORY-1** to **C-INVENTORY-3** (§7), the tests' inventory;
//!   **C-TEST-44** and **C-CODE-44** (§5d rule 44), a debt's pause on its
//!   row of `ci/pauses.tsv` or `ci/polls.tsv` ([`pauses`](self));
//!   **C-TESTCODE-5** (§5d rule 51), every property test keeps its failing
//!   cases beside it: each block of `proptest!` opens with the testkit's
//!   one configuration ([`properties`](self)).
//! - Lint, the records and the tree: **C-YAML-1** (§5d.32), every YAML file
//!   beneath the differential's places; **C-SECRET-1** (§5d.48), no secret
//!   printed; **C-MOTION-1** (§5d.49), the desktop's one motion;
//!   **C-SPEC-1** to **C-SPEC-3** (§7a.1, §7a.2 and §7a.10), the
//!   specification's pages, its sources and its levels ([`specification`]);
//!   **C-COMMIT-1** (§9), no conflict's marker; **C-RECORDS-1** (§8), the
//!   records level with one another ([`records`](self)); **C-BEHAVIOUR-1**
//!   (§13), the program behaviour catalogue ([`catalogue`](self));
//!   **C-BENCH-1** (§10), the slowdowns the bench accepts ([`accepted`]);
//!   **C-LANGUAGE-1** (§1), every text's language; **C-DATA-1** (§5d rules 7
//!   and 32), data in its places; **C-PROCESSOR-1** (§5), the processor
//!   level; **C-LICENCE-2** (§11), each source's licence notice; **R15.3**
//!   and **R9.5** of the desktop's rulebook, the apps' conformance call and
//!   the languages they ship; **C-RULES-1** (the preamble), every rule's id
//!   cited names a rule, and a book that numbers its rules numbers each
//!   once ([`rule_ids`](self)).
//! - Unsafe: **C-UNSAFE-1** (§3), `unsafe` only in the six exceptions' `raw`
//!   modules (§15.1), each use under its `// SAFETY:` comment
//!   ([`unsafety`](self)); **R6.5**, the gtk-rs macros an allow-list
//!   ([`gtk`](self)); **C-UNSAFE-2** (§3), every precondition of an
//!   exception crate held by a running test ([`preconditions`](self)).
//! - Docs: **C-DOCS-6** (§8), every link resolves ([`documents`]);
//!   **C-WARNINGS-1** (§6a), the warnings' catalogue; **C-API-1** and
//!   **C-DATABASE-1** (§12g), the standards' tables; **C-DOCS-3** (§8), every
//!   module's page; **C-DOCS-7** (§12e), its cut to atomos, whose days since
//!   are the driver's to count ([`documents::due_again`]); **C-DOCS-1** (§8),
//!   every page of `docs/` linked from its two entries ([`pages`](self)).
//! - Deps: **C-DEPS-1** (§4), **C-CRATES-1** and **C-CRATES-2** (§5),
//!   **C-DEPS-2** and **C-MANIFEST-1** (§5d rules 1 and 2) and
//!   **C-LICENCE-1** (§11's fence), the manifests, the locks, the crates'
//!   direction and cargo-deny's configuration ([`manifests`], [`licences`]);
//!   **C-CRYPTO-1** and **C-CRYPTO-2** (§4), the two fences around the
//!   cryptography crate ([`cryptography`](self)).
//!
//! [`registry`](self) is the one list of the ids -- these rules', the rules
//! over a change and the rules a book states that no check here holds --
//! and holds it to decision 0279's grammar and to one id a rule when the
//! crate compiles, so that a rule out of form is no rule the build makes.
//!
//! Beside the rules, two checks the driver calls itself, being no rule over
//! one tree:
//!
//! - [`commits`], the `commit` stage's judgement of a commit, which reads
//!   no tree but what git says of the commit (§9, and the desktop's
//!   rulebook, R9.5): its message a Conventional Commit that credits no
//!   model and mentions no AI authorship, and the languages its change takes
//!   out of an app's `po/LINGUAS` named in its trailers;
//! - [`cryptography`], the `contract` stage's audit of the one crate that
//!   chooses cryptography (§4, decision 0074), which reads what Cargo
//!   resolved for both workspaces beside the tree.
//!
//! The `secrets` stage's scan, which reads every version of a file the
//! history since the base wrote, is `atomos-secret-patterns`', a crate of
//! its own, since the test kit's records are withheld by it too.
//!
//! Beside both, the rules over a change ([`ChangeRule`]), which read the
//! tree against its base and the day of the run:
//!
//! - **C-LISTS-1** (§10), every list of `ci/` says whether it is data or
//!   exceptions, and each exception is a debt that expires or the owner's
//!   grant; **C-LISTS-2**, against the base, the exceptions and the figures
//!   only fall but by the owner's grant ([`lists`]);
//! - **C-MAKESHIFT-1** (§3 makeshifts), the makeshifts a shipped file may
//!   still hold only fall against the base, each carried by its row until
//!   its day ([`makeshift`]).

#![forbid(unsafe_code)]

pub mod accepted;
mod attributes;
mod binaries;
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
mod preconditions;
mod processor;
mod properties;
mod records;
mod registry;
mod rule_ids;
mod rustdoc;
mod secrets;
pub mod specification;
mod starters;
mod surfaces;
pub mod syntax;
pub mod target_gates;
mod test_code;
mod testing;
mod unsafety;
mod workspace;
mod yaml_corpus;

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
/// and the rule as [`Rule::cited`] cites a rule of either list --
/// `crates/a/src/lib.rs:3:1: ... (C-UNSAFE-1, §3)` -- or by its id alone,
/// for a rule of no list.
impl fmt::Display for Finding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let cited = RULES
            .iter()
            .find(|rule| rule.id == self.rule)
            .map(Rule::cited)
            .or_else(|| {
                CHANGE_RULES
                    .iter()
                    .find(|rule| rule.id == self.rule)
                    .map(ChangeRule::cited)
            })
            .unwrap_or_else(|| self.rule.to_owned());
        write!(
            formatter,
            "{}:{}:{}: {} ({cited})",
            self.path, self.line, self.column, self.message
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
    /// Its id (decision 0279, section 1), the key a finding and a trace
    /// name it by: bare, unique across the registry and never reused --
    /// its book's own where the book numbers its rules (the desktop's
    /// rulebook's `R6.5`), else `<BOOK>-<TOPIC>-<n>` (CONTRIBUTING's
    /// `C-UNSAFE-1`), written beside the rule in its book. The ids of both
    /// lists, [`RULES`] and [`CHANGE_RULES`], are held to that grammar, and
    /// none twice, when the crate compiles.
    pub id: &'static str,
    /// The paragraph that states it, for the reader: `§15.15`, the
    /// rulebook's `R6.5`. No key: paragraphs are renumbered, and two have
    /// had one number.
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
    /// program, every YAML file beneath a place of the YAML differential,
    /// no secret printed, the desktop's one motion, the specification of
    /// requirements, no conflict's marker,
    /// an index's id naming one row, the bench's accepted slowdowns, no
    /// `unwrap` or `expect` outside the tests, an error's form, how a test
    /// is written, the inventory of the tests held to the tables and lists
    /// that name it, one public path an item, no file longer than the limit
    /// and no path of the test build's directory but those listed, the
    /// macros held to their list, generated code in its one directory, the
    /// suppressions' reasons, the attributes and macros that hide nothing,
    /// the modules' and items' docs, the names of §5d rules 14 to 19, the
    /// helpers written once, the hardening of the units atomos writes, and
    /// the rules of the licence headers, the processor level, the language,
    /// the data's places and the desktop's apps, and every property test's
    /// failing cases kept beside it.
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
    markers::RULE,
    records::RULE,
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
    module_contract::RULE,
    pauses::RULE,
    pauses::POLLS_RULE,
    pages::RULE,
    generated::RULE,
    cryptography::fences::OPENSSL,
    cryptography::fences::AUDIT,
    rule_ids::RULE,
];

impl Rule {
    /// The rule as its reader is told it, the one form a finding and the
    /// driver's lines cite it in: its id and the paragraph that states it,
    /// `C-UNSAFE-1, §3`, or its id alone where the id is the paragraph's
    /// own number, a rulebook's `R6.5`.
    #[must_use]
    pub fn cited(&self) -> String {
        cited(self.id, self.paragraph)
    }
}

impl ChangeRule {
    /// The rule as its reader is told it, as [`Rule::cited`]:
    /// `C-LISTS-1, §10`.
    #[must_use]
    pub fn cited(&self) -> String {
        cited(self.id, self.paragraph)
    }
}

/// A rule of `id`, stated in `paragraph`, as its reader is told it.
fn cited(id: &str, paragraph: &str) -> String {
    if paragraph == id {
        id.to_owned()
    } else {
        format!("{id}, {paragraph}")
    }
}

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

    use super::{CHANGE_RULES, Case, Class, Finding, RULES, Rule, Set, Tree, owners};

    /// The ids of the rules `set` holds, in their order.
    fn ids(set: Set) -> Vec<&'static str> {
        super::of(set).iter().map(|rule| rule.id).collect()
    }

    /// Verifies: REQ-CI-22. Technique: exhaustive. Oracle: specification.
    /// Every rule is run by one stage of stage 1, as CONTRIBUTING's table of
    /// the stages names them: the `deps` stage's among them.
    #[test]
    fn each_stage_s_set_is_the_rules_that_name_it() {
        // The oracle: the rules each stage holds, by their ids, as
        // CONTRIBUTING's table of the stages names them.
        assert_eq!(
            ids(Set::Lint),
            [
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
                "C-COMMIT-1",
                "C-RECORDS-1",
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
                "C-MODULES-1",
                "C-TEST-44",
                "C-CODE-44",
                "C-GENERATED-1",
                "C-RULES-1",
            ]
        );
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
    /// injection. Oracle: specification. Every rule of the one list finds
    /// each of its breakers and passes each of its passers.
    #[test]
    fn every_rule_has_a_breaker_it_finds_and_a_passer_it_passes() {
        for rule in RULES {
            assert!(!rule.breakers.is_empty(), "{}: no breaker", rule.id);
            assert!(!rule.passers.is_empty(), "{}: no passer", rule.id);
            assert!(!rule.places.is_empty(), "{}: reads nothing", rule.id);
            for breaker in rule.breakers {
                let found = (rule.check)(&breaker.tree());
                // Each finding names the rule by its id.
                assert!(
                    !found.is_empty() && found.iter().all(|finding| finding.rule == rule.id),
                    "{}: the breaker '{}' is not found: {found:?}",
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
            for passer in rule.passers {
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
        id: "C-OURS-2",
        paragraph: "\u{a7}0",
        holds: "nothing",
        class: Class::Security,
        set: Set::Docs,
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

    /// Verifies: REQ-CI-592. Technique: equivalence partitioning -- a rule of
    /// each stage's set, a rulebook's rule whose id is its number, a rule
    /// over a change, and a rule of no list. Oracle: specification
    /// (decision 0279, section 1, and CONTRIBUTING's ids beside their
    /// paragraphs): a finding names its rule by the id, and tells its reader
    /// the paragraph that states it.
    #[test]
    fn a_finding_names_its_rule_s_id_and_paragraph() {
        let said = |rule: &'static str| {
            Finding {
                path: "crates/a/src/lib.rs".to_owned(),
                line: 3,
                column: 1,
                rule,
                message: "wrong".to_owned(),
            }
            .to_string()
        };
        for (id, cited) in [
            ("C-FORM-3", "C-FORM-3, \u{a7}5d rule 24"),
            ("C-UNSAFE-1", "C-UNSAFE-1, \u{a7}3"),
            ("R6.5", "R6.5"),
            ("C-DOCS-6", "C-DOCS-6, \u{a7}8"),
            ("C-API-1", "C-API-1, \u{a7}12g"),
            ("C-DEPS-1", "C-DEPS-1, \u{a7}4"),
        ] {
            let rule = RULES
                .iter()
                .find(|rule| rule.id == id)
                .unwrap_or_else(|| panic!("{id} is a rule of the list"));
            assert_eq!(rule.cited(), cited);
            assert_eq!(
                said(id),
                format!("crates/a/src/lib.rs:3:1: wrong ({cited})")
            );
        }
        assert_eq!(CHANGE_RULES[0].cited(), "C-LISTS-1, \u{a7}10");
        assert_eq!(
            said("C-LISTS-2"),
            "crates/a/src/lib.rs:3:1: wrong (C-LISTS-2, \u{a7}10)"
        );
        assert_eq!(
            said("C-OURS-9"),
            "crates/a/src/lib.rs:3:1: wrong (C-OURS-9)"
        );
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
