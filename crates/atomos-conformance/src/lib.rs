// SPDX-License-Identifier: Apache-2.0

//! The repository's rules, as pure functions over the tree a commit holds
//! (decision 0200).
//!
//! A rule is a value ([`Rule`]): its paragraph of CONTRIBUTING.md, its
//! class (decision 0279), its stage's set, the places it reads, the function
//! that reads them, and its cases -- breakers it must find, passers it must
//! pass. [`RULES`] is every rule; a test of this crate fails a rule without
//! a breaker, a breaker it does not find and a passer it does, so that no
//! rule can stand that could not fail.
//!
//! The tree ([`Tree`]) is what the CI's driver reads from the index or the
//! commit being gated, never the working directory, and a Rust file in it
//! is read as the compiler reads it, by `syn`, once for every rule that
//! reads Rust. Nothing here starts a program, reads a file or looks at the
//! clock: the driver hands the tree in, and says what comes back.
//!
//! The rules so far, each with its paragraph, are listed where they are
//! one list, at [`RULES`].
//!
//! Beside the rules, three checks the driver calls itself, being no rule
//! over one tree:
//!
//! - [`commits`], the `commit` stage's judgement of a commit, which reads
//!   no tree but what git says of the commit (§9, and the desktop's
//!   rulebook, R9.5): its message a Conventional Commit that credits no
//!   model and mentions no AI authorship, and the languages its change takes
//!   out of an app's `po/LINGUAS` named in its trailers;
//! - [`secret_scan`], the `secrets` stage's scan, which reads every version
//!   of a file the history since the base wrote, as well as the tree;
//! - [`cryptography`], the `contract` stage's audit of the one crate that
//!   chooses cryptography (§4, decision 0074), which reads what Cargo
//!   resolved for both workspaces beside the tree.
//!
//! Beside both, the rules over a change ([`ChangeRule`]), which read the
//! tree against its base and the day of the run:
//!
//! - **C-LISTS-1** (§10), every list of `ci/` says whether it is data or
//!   exceptions, and each exception is a debt that expires or the owner's
//!   grant; **C-LISTS-2**, against the base, the exceptions and the figures
//!   only fall but by the owner's grant ([`lists`]).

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
mod preconditions;
mod processor;
mod records;
mod rustdoc;
pub mod secret_scan;
mod secrets;
pub mod specification;
mod starters;
mod surfaces;
pub mod syntax;
pub mod target_gates;
mod test_code;
mod testing;
mod transient;
mod unsafety;
mod window_waits;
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
    /// which names it: `§3 starters`, `R6.5`; or, for a rule that has one,
    /// its stable id of decision 0279, which CONTRIBUTING writes beside the
    /// rule's paragraph: `C-FORM-1`.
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
    /// the data's places and the desktop's apps, a float drawn in a property
    /// test the one way, and a window test's waits through the kit.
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
/// takes. The rules so far:
///
/// - **§3**, `unsafe` only in the six exceptions' `raw` modules (§15.1):
///   each use under a `// SAFETY:` comment, the lint lifted exactly once on
///   each module, every other crate root forbidding it and the exceptions'
///   denying it (Q-004) ([`unsafety`](self)).
/// - **§5d rule 24**, a derive's order: std's traits in std's order, then
///   serde's, then any other crate's by name, then the error derive
///   ([`order::DERIVES`]).
/// - The rules of structure the `contract` stage held: **§7a rule 17**,
///   one owner table -- `clippy.toml`'s and `deny.toml`'s refusals what
///   `ci/owners.tsv` generates, every lift in a file the table grants and
///   naming only what it grants, every path dependency a crate of the
///   workspace ([`owners`]); **§3 starters**, no program started a way the
///   table cannot refuse ([`starters`](self)); **§3 transient units**, one
///   file starting a transient unit and one naming its method
///   ([`transient`](self)); **§5d rules 5, 10, 11, 13, 23 and 26** and **§10
///   own binaries**, a file's docs, its length, one public path an item, a
///   suppression's reason and no test build's path but those listed
///   ([`rustdoc`](self), [`lengths`](self), [`surfaces`](self),
///   [`attributes`](self), [`binaries`](self));
///   **§5d rules 14 to 19**, the names ([`names`](self)); **§5d rule 46
///   macros** and **M22.74**, the macros on their list and generated code
///   in its one directory ([`macros`](self), [`generated_code`](self)); **§5d
///   rules 8, 27, 28 and 32** and **§7 unit verifier**, a helper written
///   once ([`helpers`](self)); **§13 digests**, a name made by the one
///   framing ([`digests`](self)); and **§12**, the hardening of the units
///   atomos writes ([`hardening`](self)).
/// - **§5d rule 25**, a scope's imports: one run of four groups -- std;
///   external and workspace crates; crate, super and what the file
///   declares; re-exports -- a blank line between two groups and none
///   within one ([`order::IMPORTS`]); [`order::fixed`] mends both.
/// - **R6.5** of the desktop's rulebook, the gtk-rs macros an allow-list:
///   only those `ci/gtk-macros.tsv` names are written, each by its path
///   ([`gtk`](self)).
/// - **§5d.32**, the YAML differential reads every YAML file: each one
///   outside `fuzz/`, which its script freezes, lies beneath a place of
///   atomos-yaml's corpus test, the one list of them ([`yaml_corpus`](self));
/// - **§5d.48**, no secret printed: outside the tests, no type that derives
///   `Debug` has a field named as a secret that holds it as plain text or
///   bytes ([`secrets`](self));
/// - **§5d.49**, the desktop's one motion: no crate's code outside its
///   tests but `atomos-motion` and the kit's motion module names
///   libadwaita's animations or easings or a curve of its own, and no
///   stylesheet but the kit's sets a transition or an animation
///   ([`motion`](self));
/// - **§7a.1**, **§7a.2** and **§7a.10**, the specification's pages, its
///   sources and its levels ([`specification`]);
/// - **§5d rule 34**, a float drawn in a property test the one way: no
///   range of floats is a proptest strategy, whose sampler fails now and
///   then; `atomos_testkit::floats::within` draws it ([`float_ranges`](self));
/// - **§5d rule 44 deadlines**, a window test waits through the kit: no
///   deadline on the clock made in a test target the desktop's harness
///   runs ([`window_waits`](self));
/// - **§8 records**, the records are level: no two rows of the questions, the
///   decisions' and the measurements' indices or the roadmap's milestones
///   begin with one id; one number a rule of each of the rulebook's
///   paragraphs; the decisions agree with their index and with one
///   another; every reference to a decision or a numbered rule resolves;
///   and a record that is not there or is no UTF-8 is a finding
///   ([`records`](self));
/// - **§9**, no commit holds a conflict's marker: no line of any file is
///   one Git or a fold leaves where it could not resolve ([`markers`](self));
/// - **§13**, the program behaviour catalogue is of the lock's archive
///   state and of its generator's measurement: `program-behaviour.tab`
///   names the archive state of `ci/oracles/packages.lock` in the lock's
///   own lines, every run of it is of the `MEASUREMENT` its generator
///   says, and `program-controls.tab` is held to its attempts both ways
///   ([`catalogue`](self)).
/// - **C-FORM-1** (§5d rule 2), a member manifest's keys in the Rust Style
///   Guide's order ([`form`](self));
/// - **C-FORM-2** (§5d rule 6), a crate root's attributes in their order,
///   and no lint level but §3's ([`form`](self));
/// - **C-ERROR-1** (§5d rule 22), every `Result` in a signature names its
///   error ([`errors`](self));
/// - **C-CRYPTO-1** and **C-CRYPTO-2** (§4), the two fences around the
///   cryptography crate ([`cryptography`](self));
/// - **C-UNSAFE-2** (§3), every precondition of an exception crate held by
///   a running test ([`preconditions`](self));
/// - **§10**, the slowdowns the bench accepts: every line of
///   `ci/bench-accepted.tsv` as its head says -- a scenario of the bench's,
///   a factor above 1, the commit of `main` in full, why, and a row of the
///   roadmap ([`accepted`]), whose reading of the list the bench shares.
/// - **Q-230**, every module of atomos-modules has its golden cases, or is
///   listed as writing nothing of its own; **§7 test levels**, every module
///   is named by a test; **§7 core**, `ci/core-paths.tsv` names Rust files
///   of the crates, each once; **§7 test kinds**, `docs/test-kinds.md` says
///   of each crate what tests the tree holds ([`inventory`](self)).
/// - **§5d rules 20, 21, 29, 30 and 33**, how a test is written: its name
///   a sentence of three words at the least; a file's tests in its one
///   `#[cfg(test)] mod tests`, its last item, importing by name, the name
///   `tests` that module's alone; a helper two files of a crate's `tests/`
///   need written once, in its `tests/common/`; and a test ignored as an
///   oracle a group of `ci/oracles.tsv` runs or as a measurement, a feature
///   gating a whole file of `tests/` ([`testing`](self)).
/// - **§5d rule 16**, **§5d rule 22 impls**, **§5d rule 22 strings** and
///   **§6 causes**, an error's form: outside the tests no type named
///   `...Error` but `Error`, no `impl Error` by hand but those
///   `ci/hand-written-errors.tsv` lists, no library function's error a
///   `String` or a `&str` but those `ci/string-errors.tsv` lists, and no
///   `thiserror` message that prints what its error returns as `source()`;
///   **§5d rule 16 bindings**, no value bound as `e` or `err`; **§5d rule
///   39**, an error reported or made text said whole, by
///   `atomos_error::said`; and **§6 secret causes**, no error of a crate a
///   secret passes through holding a cause of another crate's that could
///   say its input ([`errors`](self));
/// - **§6**, no `unwrap` or `expect` outside the tests: no product code
///   lifts Clippy's `unwrap_used` or `expect_used` ([`panics`](self));
/// - **C-TEST-44** and **C-CODE-44** (§5d rule 44), a debt's pause on its
///   row of `ci/pauses.tsv` or `ci/polls.tsv` ([`pauses`](self)).
/// - **§8**, every internal link, anchor, reference and reference definition
///   of every page resolves ([`documents`]).
/// - **C-DOCS-1**, every page of `docs/` linked from its two entries
///   ([`pages`](self)); **C-GENERATED-1**, the `@generated` files and
///   `ci/generated.tsv` one set, each held to its source ([`generated`](self)).
/// - **§6a**, every entry of the warnings' catalogue has its page, listed in
///   the index, and is raised; every page is an entry's.
/// - **Q-355**, the API Standard's table of rules has its form; **§12g**, the
///   database standards' tables have theirs.
/// - **§8 module pages**, every module has its page, with the nine sections,
///   linked from the index.
/// - **§12e**, every module page in scope says how it is cut to atomos: its
///   sources, its measurement and the day it was checked; the days since are
///   the driver's to count ([`documents::due_again`]).
/// - **§5 direction**, every crate links only what its row of
///   `ci/dependency-direction.tsv` names, every member a row
///   ([`direction`](self), [`workspace`](self)); **§5 processor**, the
///   level for Rust and C, by Cargo's configuration's reader
///   ([`processor`](self)); **§11 headers**, each source's licence notice
///   its crate's ([`licence_headers`](self)).
/// - **§1**, every text UTF-8, no invisible character, its letters ASCII
///   but where an exception names the place ([`language`](self)); **§5d
///   rules 7 and 32**, data in `data/` and the fixtures, no path into
///   another crate's sources unlisted ([`data_places`](self)).
/// - **The desktop's rulebook, §23 and R9.5**, and **Q-230**: every app on
///   the kit held by the conformance call, Help where the session lays the
///   manual, an app shipping no language saying why ([`desktop`](self));
///   the module contract's test ([`module_contract`](self)).
pub const RULES: &[Rule] = &[
    order::DERIVES,
    order::IMPORTS,
    owners::RULE,
    starters::RULE,
    transient::RULE,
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
    use std::collections::BTreeSet;

    use proptest::prelude::*;

    use super::{Case, Class, Finding, RULES, Rule, Set, Tree, owners};

    /// The paragraphs of the rules `set` holds, in their order.
    fn paragraphs(set: Set) -> Vec<&'static str> {
        super::of(set).iter().map(|rule| rule.paragraph).collect()
    }

    /// Verifies: REQ-CI-22. Technique: exhaustive. Oracle: specification.
    /// Every rule is run by one stage of stage 1, as CONTRIBUTING's table of
    /// the stages names them: the `deps` stage's among them.
    #[test]
    fn each_stage_s_set_is_the_rules_that_name_it() {
        // The oracle: the paragraphs each stage holds, as CONTRIBUTING's
        // table of the stages names them.
        assert_eq!(
            paragraphs(Set::Lint),
            [
                "\u{a7}5d rule 24",
                "\u{a7}5d rule 25",
                "\u{a7}7a rule 17",
                "\u{a7}3 starters",
                "\u{a7}3 transient units",
                "\u{a7}5d.32",
                "\u{a7}5d.48",
                "\u{a7}5d.49",
                "\u{a7}7a.1",
                "\u{a7}7a.2",
                "\u{a7}7a.10",
                "\u{a7}5d rule 34",
                "\u{a7}5d rule 44 deadlines",
                "\u{a7}9",
                "\u{a7}8 records",
                "\u{a7}13",
                "\u{a7}10",
                "\u{a7}5d rule 11",
                "\u{a7}5d rule 10",
                "\u{a7}10 own binaries",
                "\u{a7}5d rule 46 macros",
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
                "\u{a7}13 digests",
                "\u{a7}12 baseline",
                "\u{a7}12 one unit writer",
                "\u{a7}12 not switchable",
                "C-FORM-1",
                "C-FORM-2",
                "C-ERROR-1",
                "\u{a7}6",
                "\u{a7}5d rule 16 bindings",
                "\u{a7}5d rule 16",
                "\u{a7}5d rule 22 impls",
                "\u{a7}5d rule 22 strings",
                "\u{a7}6 causes",
                "\u{a7}5d rule 39",
                "\u{a7}6 secret causes",
                "Q-230",
                "\u{a7}7 test levels",
                "\u{a7}7 core",
                "\u{a7}7 test kinds",
                "\u{a7}5d rule 21",
                "\u{a7}5d rules 20 and 29",
                "\u{a7}5d rule 30",
                "\u{a7}5d rule 33",
                "\u{a7}11 headers",
                "\u{a7}5 processor",
                "\u{a7}1",
                "\u{a7}5d rule 7",
                "R23",
                "R9.5",
                "Q-230 contract",
                "C-TEST-44",
                "C-CODE-44",
                "C-GENERATED-1"
            ]
        );
        assert_eq!(paragraphs(Set::Unsafe), ["\u{a7}3", "R6.5", "C-UNSAFE-2"]);
        assert_eq!(
            paragraphs(Set::Docs),
            [
                "\u{a7}8",
                "\u{a7}6a",
                "Q-355",
                "\u{a7}12g",
                "\u{a7}8 module pages",
                "\u{a7}12e",
                "C-DOCS-1"
            ]
        );
        assert_eq!(
            paragraphs(Set::Deps),
            [
                "\u{a7}4",
                "\u{a7}5",
                "\u{a7}5 direction",
                "\u{a7}5d.1",
                "\u{a7}5d.2",
                "\u{a7}11",
                "C-CRYPTO-1",
                "C-CRYPTO-2"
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
                        || (finding.rule == "\u{a7}8 records"
                            && finding.line == 0
                            && finding.path == "CONTRIBUTING.md"),
                    "{}",
                    finding
                );
            }
        }
    }
}
