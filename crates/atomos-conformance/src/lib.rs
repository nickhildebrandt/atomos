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
//! A check is found by what its finding names: its id, `C-<TOPIC>-<n>`, given
//! once and never reused ([`Rule::id`]), beside the paragraph of
//! CONTRIBUTING.md that states it, which moves as the text does
//! ([`Rule::paragraph`]). [`RULES`] is every rule over
//! one tree, each of one stage's set ([`Set`]); [`CHANGE_RULES`] every rule over a
//! change, which reads each commit against the tree before it, from the change's
//! base, and its last tree on the day of the run ([`check_history`]). Each
//! rule lives in a module, whose documentation says what it holds and why,
//! and `docs/ci.md` says what each stage's rules hold. Beside them stand two
//! checks the driver calls itself, being no rule over one tree: [`commits`]
//! and [`cryptography`]. The `secrets` stage's scan, which reads every version
//! of a file the history since the base wrote, is `atomos-secret-patterns`', a
//! crate of its own, since the test kit's records are withheld by it too.
//!
//! Each rule says what its findings in a file rest on ([`Reach`]): the
//! file and the lists it judges every file by, or the tree as a whole. A
//! run over what a change touched ([`Scope::Touched`]), stage 1's, hands a
//! rule of a file's reach only the touched files of its places with its
//! lists whole; every other run, and every rule of the tree's reach, reads
//! every file.

#![forbid(unsafe_code)]

mod accuracy;
mod api;
mod attributes;
mod beneath;
mod binaries;
pub mod bindings;
mod blessing;
pub mod budgets;
mod cargo_lock;
mod catalogue;
mod change;
pub mod character_database;
mod checksums;
mod closure;
pub mod commits;
pub mod coverage;
pub mod cryptography;
mod data_places;
mod day;
pub mod dependencies;
mod dependency_names;
mod desktop;
mod digests;
mod direction;
pub mod documents;
pub mod domains;
mod durations;
mod errors;
pub mod escapes;
mod examples;
pub mod fault_trailers;
pub mod faults;
pub mod fix;
mod flat;
mod float_ranges;
mod form;
pub mod formal_models;
pub mod formats;
pub mod generated;
mod generated_code;
pub mod generated_protocols;
mod globals;
mod gtk;
mod hardening;
mod helpers;
mod inventory;
mod journal_readers;
mod kernel_files;
mod language;
mod legacy;
mod lengths;
mod licence_headers;
mod listed;
pub mod lists;
mod lock;
mod macros;
pub mod manifests;
mod markdown;
mod markers;
mod module_contract;
mod motion;
mod names;
pub mod obsolete;
pub mod oracles;
pub mod order;
mod orderings;
pub mod origin;
mod outermost;
pub mod owners;
mod pages;
mod panics;
pub mod pathspec;
mod pauses;
mod pictures;
mod places;
mod preconditions;
mod processor;
mod profile;
mod program_libraries;
mod properties;
mod protection_claims;
mod provision;
pub mod quarantine;
mod reached;
pub mod reads;
mod records;
mod registry;
mod rule_ids;
mod rustdoc;
mod said_tests;
mod search;
mod secrets;
mod settings;
mod shipped;
pub mod spdx;
pub mod specification;
mod starters;
mod structure;
pub mod surfaces;
pub mod syntax;
pub mod target_gates;
pub mod technology_register;
mod test_code;
mod testing;
mod transient;
mod unsafety;
mod upstreams;
mod version_option;
mod window_waits;
mod workspace;
mod workspace_names;
mod written_ports;

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

pub use change::{
    CHANGE_RULES, Change, ChangeRule, Compared, History, Judged, LastTree, Pair, Step,
    change_places, check_history, compared_places,
};
pub use day::Day;
pub use markers::holds_a_marker;
pub use structure::{Admitted, DEBTS, PENDING, Pending, settled};
pub use testing::measured;
pub use unsafety::{EXCEPTION_SOURCE, exception_crates};

/// The files a commit holds, by their paths from the repository's root,
/// each with its bytes, and its symbolic links, by their paths alone: a
/// link is no file a rule reads, and a rule decides what one means where
/// it reads. A rule's part of a tree ([`Scope::Touched`]) holds the files
/// it reads with their bytes, and every path of the whole beside them, so
/// that what the whole holds no file of is known in the part too.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Tree {
    files: BTreeMap<String, Vec<u8>>,
    links: BTreeSet<String>,
    /// Every file's path of the whole tree, where this is a part of one.
    whole: Option<Arc<BTreeSet<String>>>,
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
        roots(places).into_iter().flat_map(move |place| {
            self.links
                .range::<str, _>((std::ops::Bound::Included(place), std::ops::Bound::Unbounded))
                .take_while(move |path| path.starts_with(place))
                .map(String::as_str)
        })
    }

    /// Every file under one of `places` -- a path from the root ending in
    /// `/` for a directory, or a file's own; the empty place is every file
    /// -- in the order of their paths. The paths are the tree's index:
    /// each place's files are a run of it, found where it begins and read
    /// to where it ends, never by asking every file of the tree.
    pub fn under<'a>(&'a self, places: &'a [&'a str]) -> impl Iterator<Item = (&'a str, &'a [u8])> {
        roots(places).into_iter().flat_map(move |place| {
            self.files
                .range::<str, _>((std::ops::Bound::Included(place), std::ops::Bound::Unbounded))
                .take_while(move |(path, _)| path.starts_with(place))
                .map(|(path, bytes)| (path.as_str(), bytes.as_slice()))
        })
    }

    /// Whether a file of the tree lies under `place`, found without
    /// reading the others -- of the whole tree, where this is a part of
    /// one.
    #[must_use]
    pub fn holds_under(&self, place: &str) -> bool {
        let from = (std::ops::Bound::Included(place), std::ops::Bound::Unbounded);
        match &self.whole {
            Some(whole) => whole
                .range::<str, _>(from)
                .next()
                .is_some_and(|path| path.starts_with(place)),
            None => self
                .files
                .range::<str, _>(from)
                .next()
                .is_some_and(|(path, _)| path.starts_with(place)),
        }
    }

    /// Whether a run judges what the file at `path` holds: every path of a
    /// whole tree; of a part of one, the files it holds -- those the change
    /// touched -- and the paths the whole holds no file at. A list's row
    /// that names an untouched file is left as the base has it: where the
    /// base is develop's, it passed under its own rules, and stage 2 judges
    /// every row.
    #[must_use]
    pub fn judges(&self, path: &str) -> bool {
        self.whole
            .as_ref()
            .is_none_or(|whole| self.files.contains_key(path) || !whole.contains(path))
    }

    /// Whether a file under one of `places` is of the kind `kind` takes
    /// its path for -- of the whole tree, where this is a part of one: what
    /// a rule that has nothing to read asks, which no part can say.
    #[must_use]
    pub fn holds_any(&self, places: &[&str], kind: fn(&str) -> bool) -> bool {
        let under = |path: &str| places.iter().any(|place| path.starts_with(place)) && kind(path);
        match &self.whole {
            Some(whole) => whole.iter().any(|path| under(path)),
            None => self.files.keys().any(|path| under(path)),
        }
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
    /// The file, from the repository's root; empty for the tree as a
    /// whole, the place of a rule that reads every file.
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

/// Whether `finding`, one of `rule`'s over `tree`, lies where a person
/// finds what it says: in a file or link of the tree, exactly at one of the
/// rule's places, or -- at no line -- at a path at or under one of the
/// rule's places that the tree holds neither as a file nor as a directory
/// of files. An absence is said where the missing file belongs, the one
/// place a person looks for it; a pattern or a directory that holds files
/// names no file to open, so neither passes as one. The conformance tests
/// hold every breaker to it, and the fuzz targets every finding.
#[must_use]
pub fn placed(rule: &Rule, tree: &Tree, finding: &Finding) -> bool {
    let path = finding.path.as_str();
    let held = tree.file(path).is_some() || tree.links_under(&[path]).any(|link| link == path);
    let absent = finding.line == 0
        && !held
        && !tree.holds_under(&format!("{}/", path.trim_end_matches('/')))
        && rule
            .places
            .iter()
            .any(|place| !place.is_empty() && path.starts_with(place));
    held || rule.places.contains(&path) || absent
}

/// The finding as its reader is told it: the place, what is wrong there,
/// and the rule as [`Rule::cited`] cites a rule of either list --
/// `crates/a/src/lib.rs:3:1: ... (C-UNSAFE-1, §3)` -- or by its id alone,
/// for a rule of no list. The tree as a whole is said as `.`.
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
        let path = if self.path.is_empty() {
            "."
        } else {
            self.path.as_str()
        };
        write!(
            formatter,
            "{path}:{}:{}: {} ({cited})",
            self.line, self.column, self.message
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
    /// What its findings in a file rest on: the file alone, or the tree.
    pub reach: Reach,
    /// The places it reads, as [`Tree::under`] takes them: the driver
    /// reads these from the index, and no more. The empty place is every
    /// file of the tree.
    pub places: &'static [&'static str],
    /// What it reads of the Rust files of its places: their syntax trees,
    /// their tokens alone, or none of them. A run on several threads runs
    /// every rule that parses on the first, so that each file is parsed
    /// once in the run, and lexes each file once for all its threads; the
    /// rules that read tokens alone, or none, are taken by whichever thread
    /// is free ([`check_costed`]). The conformance crate's own tests hold
    /// it: a reading of a file's syntax tree under the id of a rule that
    /// says it reads tokens alone or none, or of its tokens under one that
    /// says it reads none, or while a run of the rules runs such a rule,
    /// fails whichever test reaches it, and the registry's test runs each
    /// rule over its cases and a tree of the Rust files and lists those
    /// rules read.
    pub reads: Reads,
    /// The rule itself: every place in the tree that breaks it.
    pub check: fn(&Tree) -> Vec<Finding>,
    /// Trees that break it, each of which it must find.
    pub breakers: &'static [Case],
    /// Trees that keep it, each of which it must pass.
    pub passers: &'static [Case],
}

/// What a rule reads of the Rust files of its places ([`Rule::reads`]):
/// syn's syntax trees stay on the thread that parsed them, so a run on
/// several threads runs every rule that parses on one thread; a file's
/// tokens are read flat, once a run for every thread ([`check_costed`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reads {
    /// Their syntax trees, and their tokens.
    Rust,
    /// Their tokens alone, read flat: no syntax tree.
    Tokens,
    /// No file's tokens or syntax tree: its files, Rust's too, read as
    /// text.
    Text,
}

/// A stage's set of the rules: each rule names its set, so that one list,
/// [`RULES`], is both what the registry tests and what the stages run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Set {
    /// The `lint` stage's: the order rules, the one place that starts a
    /// program, no secret printed, the desktop's one motion, no global with interior
    /// mutability in the user interface library's crates, the crates on its
    /// runtime and their components', the specification of
    /// requirements, no conflict's marker, every type the configuration's
    /// reader reads reached from a file a person writes, an index's id naming
    /// one row, a text format's refusal naming its place, the one table of
    /// budgets, no `unwrap` or `expect` outside the tests, an error's form, how
    /// a test is written, the inventory of the tests held to the tables and
    /// lists that name it, one public path an item, no file longer than the
    /// limit and no path of the test build's directory but those listed, the
    /// macros held to their list, generated code in its one directory, every
    /// claim the protection matrix names one the derivation makes, the
    /// suppressions' reasons, the attributes and macros that hide nothing, the
    /// modules' and items' docs, the names of §5d rules 14 to 19, the helpers
    /// written once, the hardening of the units atomos writes, and the rules of
    /// the licence headers, the processor level, the language, the data's
    /// places, the desktop's apps and its settings within GNOME's bound, a
    /// float drawn in a property test the one way, a window test's waits
    /// through the kit, no port a test writes bound on the network its binary
    /// shares, a program that ends read by the identifier it says its lines
    /// under, every literal duration of a test a pause or its subject listed,
    /// the accuracy statement, every property test's failing cases kept beside
    /// it, a format of ours naming itself with no number, the escape ledger
    /// in the words of a fault, every formal model's announcements in their
    /// form, and the two rules of the documentation that read every Rust
    /// file's tokens -- the links of the code's documentation comments, and
    /// each runtime entry and journal message raised once -- which this
    /// stage's rules lex once for all of them (roadmap M0.532).
    Lint,
    /// The `unsafe` stage's: `unsafe` where §3 grants it, and the gtk-rs
    /// macros the desktop's rulebook allows.
    Unsafe,
    /// The `docs` stage's: the documentation's structure, the warnings'
    /// catalogue, and the register of technology choices.
    Docs,
    /// The `deps` stage's: the manifests, the locks and cargo-deny's
    /// configuration, as the index holds them, the direction between the
    /// crates, who links a program's library, what a release ships links,
    /// what the CI's driver links, and the debug profile.
    Deps,
}

/// What a rule's findings in a file rest on (roadmap M0.213, step 4):
/// whether a run over a change may read, of the files the rule judges one
/// by one, only those the change touched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reach {
    /// Each finding lies in the file it is about, one of the `kinds` it
    /// judges, and rests on that file and on `context` alone -- the lists
    /// and tables the rule judges every file by, which [`Rule::places`]
    /// names too: a run over a change reads the files of those kinds under
    /// the rule's places the change touched, with `context` whole, and one
    /// that touched `context` reads every file.
    File {
        /// The extensions of the files it judges one by one, `rs` for
        /// Rust; none for every file of its places.
        kinds: &'static [&'static str],
        /// The places, as [`Tree::under`] takes them, that every file is
        /// judged by.
        context: &'static [&'static str],
    },
    /// Its findings rest on the tree as a whole -- one file's on what
    /// another holds, or on what the tree holds no file of: every run
    /// reads every file of its places.
    Tree,
}

impl Rule {
    /// Whether the rule, of [`Reach::File`], judges `path` one by one: a
    /// file of its kinds under its places.
    #[must_use]
    pub fn judges_by_file(&self, path: &str) -> bool {
        let Reach::File { kinds, .. } = self.reach else {
            return false;
        };
        within(path, self.places)
            && (kinds.is_empty() || kinds.iter().any(|kind| syntax::has_extension(path, kind)))
    }

    /// Whether the rule, of [`Reach::File`], judges every file by `path`:
    /// a path of its context, which, touched, makes a run over a change
    /// read every file for it -- whether or not it also judges that path
    /// one by one.
    #[must_use]
    pub fn judges_every_file_by(&self, path: &str) -> bool {
        match self.reach {
            Reach::File { context, .. } => within(path, context),
            Reach::Tree => false,
        }
    }

    /// Whether a run over a change that touched `path` reads it for the
    /// rule, of [`Reach::File`]: a file it judges one by one, or one of
    /// what it judges every file by.
    #[must_use]
    pub fn reads_of_a_change(&self, path: &str) -> bool {
        self.judges_every_file_by(path) || self.judges_by_file(path)
    }
}

/// The places of `places` no other of them lies within, in order: each
/// path under one of `places` lies under exactly one of these, and the
/// paths under each follow those under the one before it, since no place
/// begins another.
fn roots<'a>(places: &[&'a str]) -> Vec<&'a str> {
    let mut roots = places.to_vec();
    roots.sort_unstable();
    roots.dedup_by(|later, earlier| later.starts_with(*earlier));
    roots
}

/// Whether `path` lies under one of `places`, as [`Tree::under`] takes
/// them.
fn within(path: &str, places: &[&str]) -> bool {
    places.iter().any(|place| path.starts_with(place))
}

/// What a run of the rules reads of the tree it is handed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope<'a> {
    /// Every file, as stages 2 and 3 read it.
    Whole,
    /// What a change touched -- each path whose entry it added, changed or
    /// took out against its base -- as stage 1 reads it: a rule of
    /// [`Reach::File`] the touched files of its places, and a rule of
    /// [`Reach::Tree`] every file. What the rule found at the base stands
    /// unread: where the base is develop's, it passed under its own rules,
    /// and stage 2 holds every rule to the whole tree.
    Touched(&'a BTreeSet<String>),
}

/// Every rule, each of one stage's set: the one list, whose sets [`of`]
/// takes.
pub const RULES: &[Rule] = &[
    order::DERIVES,
    order::IMPORTS,
    owners::RULE,
    formats::OWNERS,
    formats::FUZZ,
    starters::RULE,
    transient::RULE,
    kernel_files::RULE,
    secrets::PRINTED,
    motion::RULE,
    globals::RULE,
    specification::pages::RULE,
    specification::sources::RULE,
    specification::levels::RULE,
    specification::injected::RULE,
    float_ranges::RULE,
    window_waits::RULE,
    journal_readers::RULE,
    lock::RULE,
    orderings::RULE,
    said_tests::RULE,
    written_ports::RULE,
    markers::RULE,
    character_database::RULE,
    reached::RULE,
    records::RULE,
    places::RULE,
    pictures::RULE,
    accuracy::RULE,
    properties::RULE,
    catalogue::RULE,
    budgets::ROWS,
    surfaces::RULE,
    lengths::RULE,
    formal_models::RULE,
    lists::subjects::RULE,
    binaries::RULE,
    macros::RULE,
    generated_code::RULE,
    generated_protocols::RULE,
    protection_claims::RULE,
    attributes::SUPPRESSIONS,
    attributes::EXPLICIT,
    rustdoc::MODULE_DOCS,
    rustdoc::ITEM_DOCS,
    names::WORDS,
    names::PARSERS,
    checksums::RULE,
    outermost::RULE,
    examples::RULE,
    names::TEXT,
    names::MODULES,
    helpers::BUILD_SCRIPTS,
    helpers::WRITTEN_ONCE,
    helpers::RECORD,
    helpers::VERIFIER,
    digests::RULE,
    hardening::BASELINE,
    hardening::UNIT_WRITERS,
    hardening::SWITCHES,
    beneath::RULE,
    unsafety::RULE,
    gtk::RULE,
    documents::LINKS,
    documents::COMMENT_LINKS,
    documents::CATALOGUE,
    documents::RAISED_ONCE,
    documents::RUNTIME_CHECKS,
    documents::API_STANDARD,
    documents::DATABASE_STANDARDS,
    documents::PAGE_SECTIONS,
    documents::CUT_TO_ATOMOS,
    documents::TECHNOLOGY,
    dependencies::RULE,
    manifests::CRATE_TABLE,
    workspace_names::WORKSPACE_NAMES,
    direction::RULE,
    program_libraries::RULE,
    shipped::RULE,
    closure::RULE,
    manifests::WORKSPACE_VERSIONS,
    manifests::MANIFEST_SHAPE,
    dependency_names::RULE,
    domains::DECLARED,
    structure::tree::NAMED,
    structure::folder::ENTRIES,
    structure::lints::INHERITED,
    structure::names::PROGRAMS_NAMED,
    structure::names::FILES_NAMED,
    structure::modules::IDENTIFIED,
    structure::direction::PERMITTED,
    origin::RULE,
    profile::RULE,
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
    testing::BODIES,
    testing::GATES,
    oracles::PINS,
    oracles::ASKED,
    testing::BUDGETS,
    licence_headers::RULE,
    processor::RULE,
    processor::GUARD,
    language::RULE,
    data_places::RULE,
    desktop::CONFORMANCE_RULE,
    desktop::LANGUAGES_RULE,
    desktop::INSTALLED_RULE,
    desktop::WINDOW_STATE_RULE,
    search::RULE,
    settings::RULE,
    module_contract::RULE,
    provision::RULE,
    pauses::RULE,
    pauses::POLLS_RULE,
    durations::RULE,
    pages::RULE,
    generated::RULE,
    cryptography::fences::OPENSSL,
    cryptography::fences::AUDIT,
    cryptography::weakening::WEAKENING,
    formats::versions::RULE,
    character_database::libraries::RULE,
    upstreams::WAYLAND_BACKEND,
    rule_ids::RULE,
    api::RULE,
    blessing::RULE,
    escapes::WORDS_RULE,
    escapes::ENTRIES_RULE,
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

/// Every place in `tree` that breaks a rule of `rules`, of what `scope`
/// reads of it, in the order of their paths and places. Each file a rule
/// lexes or parses is read once in the run, however many rules read it.
/// The rules run on a thread of their own, whose
/// stack holds the deepest file a rule reads ([`syntax::STACK`]).
///
/// # Panics
///
/// Where a rule panicked, with its panic.
#[must_use]
pub fn check(rules: &[Rule], tree: &Tree, scope: Scope<'_>) -> Vec<Finding> {
    checked(
        rules,
        tree,
        scope,
        syntax::STACK,
        syntax::Ending::Freed,
        NonZeroUsize::MIN,
        || (),
    )
    .0
    .findings
}

/// [`check`], on as many as `threads` threads, with what each rule cost
/// the run: the driver says the rules that cost most, so that a stage over
/// its bound names where its time went (roadmap M0.213). The rules that
/// read Rust run on one thread, so that each file is lexed and parsed once
/// in the run, and the others on whichever is free ([`Rule::reads`]). What
/// the run read -- every file's tokens and syntax tree -- is let go as
/// `ending` says: the caller alone knows whether its process ends with the run
/// ([`syntax::Ending::WithTheProcess`]) or goes on after it
/// ([`syntax::Ending::Freed`]). Its findings are the same on any number of
/// threads. `beside` is the caller's own work, done on its thread while
/// the rules run, and what it gave comes back beside what they found.
///
/// # Panics
///
/// Where a rule panicked, with its panic.
#[must_use]
pub fn check_costed<T>(
    rules: &[Rule],
    tree: &Tree,
    scope: Scope<'_>,
    ending: syntax::Ending,
    threads: NonZeroUsize,
    beside: impl FnOnce() -> T,
) -> (Checked, T) {
    checked(rules, tree, scope, syntax::STACK, ending, threads, beside)
}

/// What a run of the rules found, and what each rule cost it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked {
    /// Every finding, in the order of their paths and places, none twice.
    pub findings: Vec<Finding>,
    /// Each rule by its id, in the order of the rules run, with the clock's
    /// time it took on the thread that ran it: the first rule of a thread
    /// to lex or parse a file pays for it, the thread's others reading it
    /// shared.
    pub spent: Vec<(&'static str, std::time::Duration)>,
    /// The threads the rules were given, no more than there are rules.
    pub threads: usize,
    /// The clock's time the rules took, their threads side by side: from
    /// the run's start to the end of the last rule of the last thread.
    pub took: std::time::Duration,
}

/// What of `tree` `rule` reads where a run reads `scope`: the whole tree,
/// or the part of it a change touched with the rule's context
/// ([`Reach::File`]) -- the files it changed or added, and beside them the
/// paths of the whole, which say what it took out; none where the change
/// touched no path the rule judges, and nothing it judges by, so that
/// what it found at the base stands.
fn read_by<'t>(
    rule: &Rule,
    tree: &'t Tree,
    scope: Scope<'_>,
    whole: &Arc<BTreeSet<String>>,
) -> Option<Cow<'t, Tree>> {
    let (Scope::Touched(touched), Reach::File { context, .. }) = (scope, rule.reach) else {
        return Some(Cow::Borrowed(tree));
    };
    if touched.iter().any(|path| rule.judges_every_file_by(path)) {
        return Some(Cow::Borrowed(tree));
    }
    let mut judged = touched
        .iter()
        .map(String::as_str)
        .filter(|path| rule.judges_by_file(path));
    let first = judged.next()?;
    let mut part = Tree {
        whole: Some(Arc::clone(whole)),
        ..Tree::new()
    };
    // A path taken out holds no file: the whole's paths say it is gone.
    for (path, bytes) in std::iter::once(first)
        .chain(judged)
        .filter_map(|path| tree.file(path).map(|bytes| (path, bytes)))
    {
        part.insert(path, bytes);
    }
    for (path, bytes) in tree.under(context) {
        part.insert(path, bytes);
    }
    for path in tree.links_under(rule.places) {
        part.insert_link(path);
    }
    Some(Cow::Owned(part))
}

/// What one thread of a run of the rules did: each rule it ran, by its
/// index in the run's rules and its id, with what it found and the clock's
/// time it took; when it ended; and, in the test build, how often the
/// thread lexed or parsed each file ([`syntax::readings`]).
struct Share {
    /// Each rule run: its index, its id, its findings, its time.
    ran: Vec<Ran>,
    /// When the thread had run its last rule.
    ended: std::time::Instant,
    /// The thread's readings, which the caller's thread takes over.
    #[cfg(test)]
    readings: std::collections::BTreeMap<(String, &'static str), usize>,
}

/// A rule a thread ran: its index in the run's rules, its id, what it
/// found and the clock's time it took.
type Ran = (usize, &'static str, Vec<Finding>, std::time::Duration);

/// A rule of a run, by its index in the run's rules.
type Indexed<'r> = (usize, &'r Rule);

/// The reading of a run of `rules` over `tree`, each reading its part,
/// `parts`: every Rust file a rule that lexes reads, read once for all
/// threads when a rule first asks for it, and whether a rule that parses
/// reads it -- those the first thread reads while it runs those rules.
fn read_once(rules: &[Rule], parts: &[Option<Cow<'_, Tree>>], tree: &Tree) -> syntax::Run {
    let mut lexed: BTreeMap<&str, bool> = BTreeMap::new();
    for (rule, part) in rules.iter().zip(parts) {
        let Some(part) = part.as_deref().filter(|_| rule.reads != Reads::Text) else {
            continue;
        };
        for (path, _) in part.under(rule.places) {
            if syntax::is_rust(path) {
                *lexed.entry(path).or_default() |= rule.reads == Reads::Rust;
            }
        }
    }
    syntax::Run::new(
        tree,
        lexed
            .iter()
            .filter_map(|(path, parsed)| tree.file(path).map(|bytes| (*path, bytes, *parsed))),
    )
}

/// `rules` by index as a run takes them: those that parse, the first
/// thread's, and the others for whichever thread is free -- those that
/// read no Rust first, since nothing they read waits for the first thread.
fn ordered(rules: &[Rule]) -> (Vec<Indexed<'_>>, Vec<Indexed<'_>>) {
    let (parsing, others): (Vec<Indexed<'_>>, Vec<Indexed<'_>>) = rules
        .iter()
        .enumerate()
        .partition(|(_, rule)| rule.reads == Reads::Rust);
    let (mut others, lexing): (Vec<Indexed<'_>>, Vec<Indexed<'_>>) = others
        .into_iter()
        .partition(|(_, rule)| rule.reads == Reads::Text);
    others.extend(lexing);
    (parsing, others)
}

/// [`check`] on as many as `threads` threads of a `stack` of bytes each --
/// or, where the machine will not give one so large, on the caller's, as
/// deep as that goes -- what each read let go as `ending` says, and
/// `beside` done on the caller's thread meanwhile.
///
/// syn's syntax trees stay on the thread that parsed them, so the rules
/// that parse ([`Reads::Rust`]) run on the first thread, in their order,
/// each file parsed once in the run. Each Rust file a rule of the run
/// lexes is lexed once, when a rule first asks for it, and kept flat for
/// every thread ([`syntax::memoised`]): a file no rule asks for is never
/// read. A file a rule that parses may read is the first thread's to read
/// until it has run those rules, which parse it from the same lexing; any
/// other, whichever thread asks first reads. The rules that read tokens
/// alone ([`Reads::Tokens`]) and those that read none ([`Reads::Text`])
/// are taken in their order -- those that read none first -- by whichever
/// thread is free, the first among them once its own are done, a rule that
/// reads tokens waiting for a file another thread is reading, or for one
/// the first thread may still parse. No
/// file is lexed or parsed twice, so the threads cost the processor
/// nothing a run on one would not; the conformance crate's tests hold that
/// every file is lexed once across the threads and parsed only on the
/// first, and that no rule reads what it says it does not
/// ([`Rule::reads`]). Which thread ran a rule changes nothing it finds:
/// a rule is a function of the tree, and a reading of a file is the
/// file's.
fn checked<T>(
    rules: &[Rule],
    tree: &Tree,
    scope: Scope<'_>,
    stack: usize,
    ending: syntax::Ending,
    threads: NonZeroUsize,
    beside: impl FnOnce() -> T,
) -> (Checked, T) {
    let began = std::time::Instant::now();
    // The whole's paths, which a part holds beside its own files.
    let whole = Arc::new(match scope {
        Scope::Whole => BTreeSet::new(),
        Scope::Touched(_) => tree.files.keys().cloned().collect(),
    });
    // What each rule reads of the tree: all of it, its part of a change,
    // or nothing.
    let parts: Vec<Option<Cow<'_, Tree>>> = rules
        .iter()
        .map(|rule| read_by(rule, tree, scope, &whole))
        .collect();
    let reading = Arc::new(read_once(rules, &parts, tree));
    let (parsing, others) = ordered(rules);
    let next = AtomicUsize::new(0);
    // No more threads than rules: a thread with no rule to take reads nothing.
    let threads = threads.get().min(rules.len().max(1));
    let share = |first: bool| -> Share {
        let ran = syntax::memoised(&reading, first, ending, || {
            let mut ran: Vec<Ran> = Vec::new();
            let mut run = |&(index, rule): &Indexed<'_>| {
                let began = std::time::Instant::now();
                let read = parts.get(index).and_then(Option::as_deref);
                let found = read.map_or_else(Vec::new, |read| {
                    // What the rule reads held to its word, whatever id it
                    // reads under.
                    #[cfg(test)]
                    let _running = syntax::Running::rule(rule.reads);
                    (rule.check)(read)
                });
                ran.push((index, rule.id, found, began.elapsed()));
            };
            if first {
                parsing.iter().for_each(&mut run);
                syntax::parsed_all();
            }
            // Ordering: Relaxed -- a counter that hands each thread the next
            // rule's index: the read-modify-write alone gives each index once,
            // and what each thread found is handed back by the scope's join,
            // which orders it; no other data is published through it.
            while let Some(taken) = others.get(next.fetch_add(1, Ordering::Relaxed)) {
                run(taken);
            }
            ran
        });
        let ended = std::time::Instant::now();
        #[cfg(test)]
        let readings = syntax::readings();
        // No thread but the first parses: a rule that says it parses
        // nothing and does would parse its files again there.
        #[cfg(test)]
        assert!(
            first || !syntax::parsed_any(&readings),
            "a rule that parses no Rust, by its word, parsed: {readings:?}"
        );
        Share {
            ran,
            ended,
            #[cfg(test)]
            readings,
        }
    };
    let (shares, besides): (Vec<Share>, T) = std::thread::scope(|threaded| {
        let started: Vec<_> = (0..threads)
            .map(|thread| {
                let share = &share;
                let spawned = std::thread::Builder::new()
                    .name(format!("atomos-conformance-{thread}"))
                    .stack_size(stack)
                    .spawn_scoped(threaded, move || share(thread == 0));
                (thread, spawned)
            })
            .collect();
        // The caller's own work, while the rules run.
        let besides = beside();
        let shares = started
            .into_iter()
            .map(|(thread, spawned)| match spawned {
                Ok(sharing) => sharing
                    .join()
                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic)),
                // A thread the machine would not give: its share on the
                // caller's, which takes what the others have left.
                Err(_) => share(thread == 0),
            })
            .collect();
        (shares, besides)
    });
    // The rules' clock, from the run's start to the last thread's last
    // rule, whatever `beside` took.
    let took = shares
        .iter()
        .map(|share| share.ended.duration_since(began))
        .max()
        .unwrap_or_default();
    let mut ran: Vec<Ran> = Vec::with_capacity(rules.len());
    for share in shares {
        #[cfg(test)]
        syntax::count(share.readings);
        ran.extend(share.ran);
    }
    ran.sort_by_key(|(index, ..)| *index);
    let spent = ran.iter().map(|(_, id, _, took)| (*id, *took)).collect();
    let mut findings: Vec<Finding> = ran.into_iter().flat_map(|(_, _, found, _)| found).collect();
    findings.sort();
    findings.dedup();
    let checked = Checked {
        findings,
        spent,
        threads,
        took,
    };
    (checked, besides)
}

/// Where the repository's Rust is, every file of it: the workspace's crates,
/// and the fuzz project's targets.
pub const RUST_SOURCES: &[&str] = &["crates/", "fuzz/targets/"];

/// Every symbolic link of `tree` among the repository's Rust -- below the
/// crates' and the fuzz targets' sources, or one of those places itself or
/// above it -- each a finding of the `unsafe` rule's (§3): the compiler,
/// and rustfmt with it, follow such a link to whatever it points at, which
/// no rule reads and no fix may write. The rule finds them in the index;
/// `cargo xtask fix` in the working tree, before it writes a file or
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
    use std::num::NonZeroUsize;

    use proptest::prelude::*;

    use super::{
        CHANGE_RULES, Case, Class, DEBTS, Finding, PENDING, RULES, Reach, Reads, Rule, Scope, Set,
        Tree, flat, owners, syntax,
    };
    use crate::syntax::Ending;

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
            "C-CRATES-6",
            "a README beside the manifest",
            "README.md stands in atomos-alpha's folder",
        ),
        (
            "C-CRATES-6",
            "a crate's catalogues in a crate of no component",
            "po stands in atomos-alpha's folder",
        ),
        (
            "C-CRATES-6",
            "a README in a component's program",
            "README.md stands in atomos-dial's folder, which holds ATTRIBUTION.md, Cargo.toml, build.rs, data, src, tests alone, and a generated binding's inputs bindings.h, bindings.list, generate, handles.list, probe.list -- and po, a component's catalogues, until the move",
        ),
        (
            "C-CRATES-6",
            "a crate with no root",
            "atomos-alpha has neither src/lib.rs nor src/main.rs",
        ),
        (
            "C-CRATES-6",
            "a second program under src/bin",
            "src/bin/tool.rs is in src/",
        ),
        (
            "C-CRATES-6",
            "proptest's own folder of kept cases, which no test reads",
            "proptest-regressions stands in atomos-alpha's folder",
        ),
        (
            "C-CRATES-6",
            "the sources a crate left when its manifest went",
            "crates/atomos-old lies under crates/ in no crate's folder",
        ),
        (
            "C-CRATES-6",
            "a file beside the crates' folders",
            "crates/README.md lies under crates/ in no crate's folder",
        ),
        (
            "C-CRATES-6",
            "a folder of no crate beside a crate of the moved tree",
            "crates/foundation/notes lies under crates/ in no crate's folder",
        ),
        (
            "C-CRATES-6",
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
        "C-FORMATS-1",
        "C-FORMATS-2",
        "C-PROCESS-2",
        "C-PROCESS-3",
        "C-FORMATS-4",
        "C-SECRET-1",
        "C-MOTION-1",
        "C-GLOBALS-1",
        "C-SPEC-1",
        "C-SPEC-2",
        "C-SPEC-3",
        "C-SPEC-4",
        "C-TESTCODE-6",
        "C-WAITS-1",
        "C-JOURNAL-1",
        "R22.61",
        "C-ORDERING-1",
        "C-TESTCODE-7",
        "C-PORTS-1",
        "C-COMMIT-1",
        "C-UNICODE-1",
        "C-SCHEMA-1",
        "C-RECORDS-1",
        "C-REFUSALS-1",
        "C-PICTURES-1",
        "C-ACCURACY-1",
        "C-TESTCODE-5",
        "C-BEHAVIOUR-1",
        "C-BUDGETS-1",
        "C-SURFACE-1",
        "C-LENGTH-1",
        "C-MODELS-1",
        "C-LISTS-3",
        "C-BINARIES-1",
        "C-MACROS-1",
        "C-GENERATED-2",
        "C-GENERATED-3",
        "C-PROTECTION-1",
        "C-LINTS-1",
        "C-FORM-5",
        "C-RUSTDOC-1",
        "C-RUSTDOC-2",
        "C-NAMES-1",
        "C-NAMES-2",
        "C-CHECKSUMS-1",
        "C-FUZZ-2",
        "C-EXAMPLES-1",
        "C-NAMES-3",
        "C-NAMES-4",
        "C-HELPERS-1",
        "C-HELPERS-3",
        "C-HELPERS-4",
        "C-HELPERS-5",
        "C-DIGEST-1",
        "C-HARDENING-1",
        "C-HARDENING-2",
        "C-HARDENING-3",
        "C-HARDENING-4",
        "C-DOCS-8",
        "C-WARNINGS-2",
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
        "C-TESTCODE-19",
        "C-TESTCODE-4",
        "C-ORACLES-1",
        "C-ORACLES-2",
        "C-BUDGETS-3",
        "C-LICENCE-2",
        "C-PROCESSOR-1",
        "C-PROCESSOR-2",
        "C-LANGUAGE-1",
        "C-DATA-1",
        "R15.3",
        "R9.5",
        "R13.4",
        "R23.13",
        "R23.4",
        "R1.8",
        "C-MODULES-1",
        "C-SHIPPING-1",
        "C-TEST-44",
        "C-CODE-44",
        "C-TEST-35",
        "C-GENERATED-1",
        "C-FORMATS-3",
        "C-RULES-1",
        "C-API-2",
        "C-GOLDEN-1",
        "C-ESCAPES-1",
        "C-ESCAPES-2",
    ];

    /// Verifies: REQ-CI-22. Technique: exhaustive. Oracle: specification.
    /// The `docs` stage runs the rules CONTRIBUTING's table of the stages
    /// names for it; the two that read every Rust file's tokens, the links
    /// of the code's documentation comments and the runtime entries raised
    /// once, are the lint stage's, which lexes them once (roadmap M0.532).
    #[test]
    fn the_docs_stage_s_set_is_the_rules_that_name_it() {
        assert_eq!(
            ids(Set::Docs),
            [
                "C-DOCS-6",
                "C-WARNINGS-1",
                "C-WARNINGS-3",
                "C-API-1",
                "C-DATABASE-1",
                "C-DOCS-3",
                "C-DOCS-7",
                "C-TECHNOLOGY-1",
                "C-DOCS-1",
            ]
        );
    }

    /// Verifies: REQ-CI-22. Technique: exhaustive. Oracle: specification.
    /// Every rule is run by one stage of stage 1, as CONTRIBUTING's table of
    /// the stages names them: here the `lint` stage's, and the other
    /// stages' in `each_other_stage_s_set_is_the_rules_that_name_it`.
    #[test]
    fn each_stage_s_set_is_the_rules_that_name_it() {
        // The oracle: the rules each stage holds, by their ids, as
        // CONTRIBUTING's table of the stages names them.
        assert_eq!(ids(Set::Lint), LINT_STAGE);
        assert_eq!(ids(Set::Unsafe), ["C-UNSAFE-1", "R6.5", "C-UNSAFE-2"]);
        assert_eq!(
            ids(Set::Deps),
            [
                "C-DEPS-1",
                "C-CRATES-1",
                "C-WORKSPACE-1",
                "C-CRATES-2",
                "C-DEPS-3",
                "C-CRATES-4",
                "C-CRATES-5",
                "C-DEPS-2",
                "C-MANIFEST-1",
                "C-DEPS-4",
                "C-CRATES-3",
                "C-TREE-1",
                "C-CRATES-6",
                "C-LINTS-2",
                "C-NAMES-5",
                "C-NAMES-6",
                "C-MODULES-3",
                "C-CRATES-8",
                "C-ORIGIN-1",
                "C-PROFILE-1",
                "C-CRYPTO-1",
                "C-CRYPTO-2",
                "C-CRYPTO-3",
                "C-UNICODE-2",
                "C-ADOPTED-1",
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
        // The rules that wait for their row are asserted as those that run:
        // a row switches on a rule that can fail.
        for rule in RULES
            .iter()
            .chain(PENDING.iter().map(|pending| &pending.rule))
        {
            assert!(!rule.breakers.is_empty(), "{}: no breaker", rule.id);
            assert!(!rule.passers.is_empty(), "{}: no passer", rule.id);
            assert!(!rule.places.is_empty(), "{}: reads nothing", rule.id);
            // What a rule of a file's reach judges every file by is read
            // from the index with its places.
            if let Reach::File { context, .. } = rule.reach {
                for place in context {
                    assert!(
                        rule.places.iter().any(|read| place.starts_with(read)),
                        "{}: judges by {place}, which it does not read",
                        rule.id
                    );
                }
            }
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

    /// Verifies: REQ-CI-21. Technique: exhaustive, over every rule's
    /// breakers. Oracle: [`super::placed`], the one word on where a finding
    /// lies that the fuzz targets ask too -- a file of the tree, a place of
    /// its rule, or an absence under one. A row of C-ADOPTED-1's table said
    /// at the table, which was none of its places, crashed a fuzz target's
    /// replay (2026-12-30), which no tier before the landing runs; four
    /// rules said an empty tree at a pattern, and one a pair of modules at
    /// their directory.
    #[test]
    fn every_breaker_s_finding_lies_in_its_tree_or_at_its_rule_s_place() {
        let mut astray = Vec::new();
        for rule in RULES {
            for breaker in rule.breakers {
                let tree = breaker.tree();
                for finding in (rule.check)(&tree) {
                    if !super::placed(rule, &tree, &finding) {
                        astray.push(format!("{}: '{}': {finding}", rule.id, breaker.name));
                    }
                }
            }
        }
        assert!(
            astray.is_empty(),
            "found neither in a file of the breaker's tree nor at one of its rule's places:\n{}",
            astray.join("\n")
        );
    }

    /// Verifies: REQ-CI-595. Technique: exhaustive. Oracle: specification.
    /// A rule that waits names the row that switches it on and says why, and
    /// runs in no stage: no rule both runs and waits, and its skip names it.
    #[test]
    fn a_waiting_rule_names_its_row_and_runs_in_no_stage() {
        assert!(!PENDING.is_empty());
        for pending in PENDING {
            assert!(pending.row.starts_with('M'), "{}", pending.rule.id);
            assert!(!pending.why.is_empty(), "{}", pending.rule.id);
            assert!(
                RULES.iter().all(|rule| rule.id != pending.rule.id),
                "{} both runs and waits",
                pending.rule.id
            );
        }
        assert_eq!(
            PENDING[0].skipped(),
            "C-TREE-2: not run until M3.82 switches it on"
        );
    }

    /// Verifies: REQ-CI-594. Technique: exhaustive. Oracle: specification.
    /// A debt belongs to a rule that runs, names its subject and its row,
    /// and says why; no subject is owed twice to one rule.
    #[test]
    fn a_debt_belongs_to_a_rule_that_runs_and_names_its_row() {
        for (id, debts) in DEBTS {
            assert!(RULES.iter().any(|rule| rule.id == *id), "{id} does not run");
            let mut subjects = BTreeSet::new();
            for debt in *debts {
                assert!(
                    subjects.insert(debt.subject),
                    "{id}: {} twice",
                    debt.subject
                );
                assert!(debt.row.starts_with('M'), "{id}: {debt:?}");
                assert!(!debt.why.is_empty(), "{id}: {debt:?}");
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
        reach: Reach::Tree,
        places: &["ours/", "also/"],
        reads: Reads::Text,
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
        let found = super::check(&[EVERY_FILE, EVERY_FILE], &tree, Scope::Whole);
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
            super::check(&[EVERY_FILE], &EVERY_FILE.passers[0].tree(), Scope::Whole),
            []
        );
        // A stack no machine maps: the same answer, on the caller's thread,
        // however many threads were asked for.
        for threads in [1, 3] {
            let (checked, beside) = super::checked(
                &[EVERY_FILE, EVERY_FILE],
                &tree,
                Scope::Whole,
                1 << 60,
                Ending::Freed,
                NonZeroUsize::new(threads).expect("threads"),
                || "the caller's own",
            );
            assert_eq!(checked.findings, found);
            assert_eq!(beside, "the caller's own");
            // Each rule's cost, by its id, in the order of the rules; as
            // many threads as there are rules at most.
            let ids: Vec<&str> = checked.spent.iter().map(|(id, _)| *id).collect();
            assert_eq!(ids, ["C-OURS-1", "C-OURS-1"]);
            assert_eq!(checked.threads, threads.min(2));
        }
        // Let go either way, a run's findings are the same.
        for ending in [Ending::Freed, Ending::WithTheProcess] {
            assert_eq!(
                super::check_costed(
                    &[EVERY_FILE],
                    &tree,
                    Scope::Whole,
                    ending,
                    NonZeroUsize::MIN,
                    || ()
                )
                .0
                .findings,
                super::check(&[EVERY_FILE], &tree, Scope::Whole),
                "{ending:?}"
            );
        }
    }

    /// A rule that judges every file and link under `ours/` by itself,
    /// each by how many files of its context, `also/`, the tree holds, and
    /// by whether the whole tree holds `theirs/` and `ours/b`, which a part
    /// knows by their paths alone.
    fn by_file(tree: &Tree) -> Vec<Finding> {
        let known =
            tree.holds_under("theirs/") && tree.holds_any(&["ours/"], |path| path.ends_with('b'));
        let context = format!(
            "{}{}",
            tree.under(&["also/"]).count(),
            if known { "" } else { ", the whole unknown" }
        );
        tree.under(&["ours/"])
            .map(|(path, _)| path)
            .chain(tree.links_under(&["ours/"]))
            .map(|path| Finding {
                path: path.to_owned(),
                line: 0,
                column: 0,
                rule: "C-OURS-1",
                message: format!("judged by {context}"),
            })
            .collect()
    }

    const BY_FILE: Rule = Rule {
        reach: Reach::File {
            kinds: &[],
            context: &["also/"],
        },
        check: by_file,
        ..EVERY_FILE
    };

    /// Verifies: REQ-CI-42 (roadmap M0.213, step 4; the review of oneparse,
    /// finding 6). Technique: equivalence partitioning of a touched path --
    /// a file of the rule's kinds under its places, one of another kind
    /// there, its context, a path elsewhere -- by the rule's reach. Oracle:
    /// the definition of [`Reach`]: a rule of a file's reach judges the
    /// first one by one and reads the first and the context of a change; a
    /// rule of the tree's reads no path of a change one by one.
    #[test]
    fn a_rule_says_which_touched_paths_it_reads() {
        const RUST: Rule = Rule {
            reach: Reach::File {
                kinds: &["rs"],
                context: &["also/"],
            },
            ..BY_FILE
        };
        // Each path: judged one by one, judged every file by, read.
        let said = |rule: &Rule| {
            ["ours/a.rs", "ours/a.md", "also/list", "theirs/c.rs"].map(|path| {
                (
                    rule.judges_by_file(path),
                    rule.judges_every_file_by(path),
                    rule.reads_of_a_change(path),
                )
            })
        };
        assert_eq!(
            said(&RUST),
            [
                (true, false, true),
                (false, false, false),
                (false, true, true),
                (false, false, false)
            ]
        );
        // No kinds: every file of its places, its context among them.
        assert_eq!(
            said(&BY_FILE),
            [
                (true, false, true),
                (true, false, true),
                (true, true, true),
                (false, false, false)
            ]
        );
        assert_eq!(said(&EVERY_FILE), [(false, false, false); 4]);
    }

    /// Verifies: REQ-CI-42 (roadmap M0.213, step 4). Technique: equivalence
    /// partitioning of what a change touched -- a file the rule judges, its
    /// context, a file elsewhere, a path taken out -- by the rule's reach.
    /// Oracle: the definition of [`Reach`]: a rule of a file's reach reads
    /// the touched files of its places with its context whole, every file
    /// once the context is touched, and nothing where nothing it reads was
    /// touched; a rule of the tree's reads every file.
    #[test]
    fn a_change_is_read_by_each_rule_as_far_as_its_findings_reach() {
        let mut tree = Tree::new();
        for path in ["ours/a", "ours/b", "also/list", "theirs/c"] {
            tree.insert(path, "x");
        }
        tree.insert_link("ours/l");
        let said = |rules: &[Rule], touched: &[&str]| {
            let touched: BTreeSet<String> = touched.iter().map(|path| (*path).to_owned()).collect();
            super::check(rules, &tree, Scope::Touched(&touched))
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
        };
        let whole: Vec<String> = super::check(&[BY_FILE], &tree, Scope::Whole)
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            whole,
            [
                "ours/a:0:0: judged by 1 (C-OURS-1)",
                "ours/b:0:0: judged by 1 (C-OURS-1)",
                "ours/l:0:0: judged by 1 (C-OURS-1)"
            ]
        );
        // A file it judges: that file, its context whole, and the links.
        assert_eq!(
            said(&[BY_FILE], &["ours/a", "theirs/c"]),
            [
                "ours/a:0:0: judged by 1 (C-OURS-1)",
                "ours/l:0:0: judged by 1 (C-OURS-1)"
            ]
        );
        // Its context: every file.
        assert_eq!(said(&[BY_FILE], &["also/list"]), whole);
        assert_eq!(said(&[BY_FILE], &["also/gone", "ours/a"]), whole);
        // A path taken out: the rule runs, on no file of its own but the
        // links, the whole's paths beside them.
        assert_eq!(
            said(&[BY_FILE], &["ours/gone"]),
            ["ours/l:0:0: judged by 1 (C-OURS-1)"]
        );
        // Nothing it reads: the rule does not run, and what it found at the
        // base stands.
        assert_eq!(said(&[BY_FILE], &["theirs/c"]), Vec::<String>::new());
        assert_eq!(said(&[BY_FILE], &[]), Vec::<String>::new());
        // A tree of its own, no part of one, knows only what it holds.
        let mut alone = Tree::new();
        alone.insert("ours/a", "x");
        assert_eq!(by_file(&alone)[0].message, "judged by 0, the whole unknown");
        // A rule of the tree's reach reads every file, whatever was touched.
        assert_eq!(
            said(&[EVERY_FILE], &["theirs/c"]),
            [
                "ours/a:0:0: a file (C-OURS-1)",
                "ours/b:0:0: a file (C-OURS-1)"
            ]
        );
    }

    /// What `rule` finds in `tree` where a run reads `scope`, said.
    fn found_by(rule: &Rule, tree: &Tree, scope: Scope<'_>) -> BTreeSet<String> {
        super::check(&[*rule], tree, scope)
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    /// Where a finding of a rule lies in a tree.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Lies {
        /// In a file the rule judges.
        Judged,
        /// In its context.
        Context,
        /// In no file: that the tree holds none to read.
        Nowhere,
    }

    /// `tree` with the file at `gone` taken out.
    fn without(tree: &Tree, gone: &str) -> Tree {
        let mut left = Tree::new();
        for (path, bytes) in tree.under(&[""]).filter(|(path, _)| *path != gone) {
            left.insert(path, bytes);
        }
        for path in tree.links_under(&[""]) {
            left.insert_link(path);
        }
        left
    }

    /// Where `finding`, of a rule of `context`, lies in `tree`.
    fn lies(finding: &Finding, tree: &Tree, context: &[&str]) -> Lies {
        if tree.file(&finding.path).is_none() {
            Lies::Nowhere
        } else if context.iter().any(|place| finding.path.starts_with(place)) {
            Lies::Context
        } else {
            Lies::Judged
        }
    }

    /// Whether `rule`, of a file's reach, finds in `tree` read whole what
    /// it finds read a file at a time -- each touched alone, as a change
    /// that touched only it reads it ([`Scope::Touched`]): of the files it
    /// judges, each reading only in the touched one; of its context, which
    /// every reading holds whole, together what the whole does, and each
    /// nothing the whole does not; and of no file, what the whole does. And
    /// each file taken out alone, a run over that change finds in the
    /// context what taking it out made. The findings at the tree's links,
    /// which every reading reads, are apart. Where it does not, why.
    fn decomposed(rule: &Rule, tree: &Tree) -> Result<(), String> {
        let Reach::File { kinds, context } = rule.reach else {
            return Ok(());
        };
        let links: BTreeSet<&str> = tree.links_under(rule.places).collect();
        let said = |findings: &[Finding], place: Lies| -> BTreeSet<String> {
            findings
                .iter()
                .filter(|finding| !links.contains(finding.path.as_str()))
                .filter(|finding| lies(finding, tree, context) == place)
                .map(ToString::to_string)
                .collect()
        };
        let whole = super::check(&[*rule], tree, Scope::Whole);
        let whole = [
            said(&whole, Lies::Judged),
            said(&whole, Lies::Context),
            said(&whole, Lies::Nowhere),
        ];
        let mut parts = [BTreeSet::new(), BTreeSet::new()];
        let mut read = false;
        for (path, _) in tree.under(rule.places).filter(|(path, _)| {
            (kinds.is_empty() || kinds.iter().any(|kind| syntax::has_extension(path, kind)))
                && !context.iter().any(|place| path.starts_with(place))
        }) {
            read = true;
            let touched = BTreeSet::from([path.to_owned()]);
            let found = super::check(&[*rule], tree, Scope::Touched(&touched));
            if let Some(elsewhere) = found.iter().find(|finding| {
                !links.contains(finding.path.as_str())
                    && lies(finding, tree, context) == Lies::Judged
                    && finding.path != path
            }) {
                return Err(format!(
                    "touched alone, {path} is found elsewhere: {elsewhere}"
                ));
            }
            let (in_context, in_none) = (said(&found, Lies::Context), said(&found, Lies::Nowhere));
            if !in_context.is_subset(&whole[1]) || in_none != whole[2] {
                return Err(format!(
                    "touched alone, {path} finds {in_context:?} in the context and {in_none:?} \
                     in no file; the whole {:?} and {:?}",
                    whole[1], whole[2]
                ));
            }
            parts[0].extend(said(&found, Lies::Judged));
            parts[1].extend(in_context);
            // The file taken out: a run over that change finds in the
            // context what taking it out made, and nothing the whole
            // without it does not.
            let left = without(tree, path);
            let after = said(&super::check(&[*rule], &left, Scope::Whole), Lies::Context);
            let taken = said(
                &super::check(&[*rule], &left, Scope::Touched(&touched)),
                Lies::Context,
            );
            if !taken.is_subset(&after)
                || !after.difference(&whole[1]).all(|made| taken.contains(made))
            {
                return Err(format!(
                    "{path} taken out, a run over that change finds {taken:?} in the context; \
                     the whole without it {after:?}"
                ));
            }
        }
        if parts[0] == whole[0] && (!read || parts[1] == whole[1]) {
            Ok(())
        } else {
            Err(format!(
                "whole, it finds {:?}; a file at a time, {parts:?}",
                &whole[..2]
            ))
        }
    }

    /// Verifies: REQ-CI-42 (roadmap M0.213, step 4). Technique:
    /// metamorphic, over every breaker and passer of every rule. Oracle:
    /// [`Reach::File`]'s definition -- a rule declared to judge file by file
    /// finds the same in a tree read whole as in the tree read a file at a
    /// time, each file's findings in that file alone, so that a change's
    /// run, which reads the files it touched, misses no finding of theirs.
    #[test]
    fn a_rule_that_judges_file_by_file_finds_the_same_read_whole_or_a_file_at_a_time() {
        for rule in RULES {
            for case in rule.breakers.iter().chain(rule.passers) {
                if let Err(why) = decomposed(rule, &case.tree()) {
                    panic!("{}, '{}': {why}", rule.id, case.name);
                }
            }
        }
        assert!(
            RULES
                .iter()
                .any(|rule| matches!(rule.reach, Reach::File { .. })),
            "a rule judges file by file"
        );
    }

    /// Every rule of the stages' sets that reads Rust, with every file it
    /// lexes or parses: a crate's code and its tests, a fuzz target, and
    /// the lists those rules find absent otherwise.
    fn read_by_every_rule() -> Tree {
        let mut tree = Tree::new();
        let code = "// SPDX-License-Identifier: Apache-2.0\n\n//! A module.\n\n\
                    #![forbid(unsafe_code)]\n\nmod read;\n\n\
                    /// A value.\n#[derive(Debug, Clone)]\npub struct Value(u8);\n";
        tree.insert("crates/atomos-ci/src/lib.rs", code);
        tree.insert(
            "crates/atomos-ci/src/read.rs",
            "// SPDX-License-Identifier: Apache-2.0\n\n//! Reading.\n\n\
             use std::io;\n\n/// Read.\npub fn read() -> io::Result<u8> { Ok(1) }\n\n\
             #[cfg(test)]\nmod tests {\n    #[test]\n    fn a_value_is_read() {}\n}\n",
        );
        tree.insert(
            "crates/atomos-ci/tests/read.rs",
            "//! Reads.\n\n#[test]\nfn a_value_is_read_whole() {}\n",
        );
        tree.insert(
            "crates/atomos-ci/Cargo.toml",
            "[package]\nname = \"atomos-ci\"\n",
        );
        tree.insert(
            "fuzz/targets/read.rs",
            "#![no_main]\n\nfn read(input: &[u8]) { let _ = input; }\n",
        );
        for (list, text) in [
            (
                "ci/gtk-macros.tsv",
                "# kind: data\n# columns:\tname\twhy\nclone\tglib::clone!\n",
            ),
            (
                "ci/oracles.tsv",
                "# kind: data\n# columns:\tcrate\tprograms\t[filter:]\twhy\n",
            ),
            ("ci/long-files.tsv", ""),
            ("ci/own-binaries.tsv", ""),
            (
                "ci/macros.tsv",
                "# kind: data\n# columns:\tpath\tmacros\twhy\n",
            ),
            ("ci/foreign-words.tsv", "# None.\n"),
            ("ci/parser-names.tsv", "# None.\n"),
            ("ci/cross-block-modules.tsv", "# None.\n"),
        ] {
            tree.insert(list, text);
        }
        tree
    }

    /// Verifies: REQ-CI-42 (the oneparse block: one reading of each file
    /// per run). Technique: state-based, by the test build's count of the
    /// readings. Oracle: invariant -- a run of every rule of the lint and
    /// unsafe sets lexes each file at most once and parses it at most
    /// once, however many rules read it, and reads at least one file.
    #[test]
    fn a_run_of_every_rule_reads_each_file_once() {
        let tree = read_by_every_rule();
        let rules = [super::of(Set::Lint), super::of(Set::Unsafe)].concat();
        let _ = syntax::readings();
        // A stack no machine maps: the run, as `check` runs it, on this
        // thread, whose count of the readings this test reads.
        let _ = super::checked(
            &rules,
            &tree,
            Scope::Whole,
            1 << 60,
            Ending::Freed,
            NonZeroUsize::MIN,
            || (),
        );
        let readings = syntax::readings();
        assert!(
            readings
                .keys()
                .any(|(path, _)| path == "crates/atomos-ci/src/read.rs"),
            "{readings:?}"
        );
        let again: Vec<&(String, &str)> = readings
            .iter()
            .filter(|(_, count)| **count > 1)
            .map(|(read, _)| read)
            .collect();
        assert_eq!(again, Vec::<&(String, &str)>::new());
        // Outside a run, each rule reads for itself: the count the run saves.
        for rule in &rules {
            let _ = (rule.check)(&tree);
        }
        assert!(syntax::readings().values().any(|count| *count > 1));
    }

    /// The kind of reading [`syntax::read`] counts: a syntax tree.
    fn parsed() -> &'static str {
        std::any::type_name::<std::rc::Rc<syn::File>>()
    }

    /// Verifies: REQ-CI-42 (the stage1clock block: the rules on several
    /// threads). Technique: state-based, by the test build's count of the
    /// readings, which each thread of a run hands to the thread that
    /// started it. Oracle: invariant -- a run of every rule of the lint and
    /// unsafe sets on four threads lexes each file at most once and parses
    /// it at most once, as on one, so that the threads cost no reading
    /// twice, and it reads the tree's Rust.
    #[test]
    fn a_run_on_several_threads_reads_each_file_once() {
        let tree = read_by_every_rule();
        let rules = [super::of(Set::Lint), super::of(Set::Unsafe)].concat();
        let _ = syntax::readings();
        let (checked, ()) = super::checked(
            &rules,
            &tree,
            Scope::Whole,
            syntax::STACK,
            Ending::Freed,
            NonZeroUsize::new(4).expect("four"),
            || (),
        );
        assert_eq!(checked.threads, 4);
        let readings = syntax::readings();
        assert!(
            readings.keys().any(|(path, kind)| {
                path == "crates/atomos-ci/src/read.rs" && *kind == parsed()
            }),
            "{readings:?}"
        );
        let again: Vec<&(String, &str)> = readings
            .iter()
            .filter(|(_, count)| **count > 1)
            .map(|(read, _)| read)
            .collect();
        assert_eq!(again, Vec::<&(String, &str)>::new());
    }

    /// The thread [`TEXT_SAYS`] ran on, once it has run, and the waits for
    /// it.
    static SAID: (std::sync::Mutex<Option<String>>, std::sync::Condvar) =
        (std::sync::Mutex::new(None), std::sync::Condvar::new());

    /// The thread a rule's check runs on, by its name.
    fn this_thread() -> String {
        std::thread::current()
            .name()
            .map_or_else(String::new, str::to_owned)
    }

    /// A finding of `rule` that says `message`.
    fn saying(rule: &'static str, message: String) -> Vec<Finding> {
        vec![Finding {
            path: "ours/a".to_owned(),
            line: 0,
            column: 0,
            rule,
            message,
        }]
    }

    /// A rule that reads Rust, by its word, and waits, within an answer's
    /// time, for [`TEXT_SAYS`] to have run: what it finds says on which
    /// thread each of them ran, none for the other's where it had not.
    const RUST_WAITS: Rule = Rule {
        id: "C-OURS-3",
        reads: Reads::Rust,
        check: |_| {
            let (said, ran) = &SAID;
            let (said, _) = ran
                .wait_timeout_while(
                    said.lock().expect("the lock"),
                    atomos_testkit::timeout::Timeout::Answer.duration(),
                    |said| said.is_none(),
                )
                .expect("the lock");
            let other = said.clone().unwrap_or_default();
            saying("C-OURS-3", format!("{} after {other}", this_thread()))
        },
        ..EVERY_FILE
    };

    /// A rule that reads no Rust: it says on which thread it ran.
    const TEXT_SAYS: Rule = Rule {
        id: "C-OURS-4",
        reads: Reads::Text,
        check: |_| {
            let (said, ran) = &SAID;
            *said.lock().expect("the lock") = Some(this_thread());
            ran.notify_all();
            saying("C-OURS-4", this_thread())
        },
        ..EVERY_FILE
    };

    /// Verifies: REQ-CI-42 (the stage1clock block: the rules on several
    /// threads). Technique: state-based, two rules that meet across
    /// threads. Oracle: the schedule -- a rule that reads no Rust is taken
    /// by another thread while the first runs the rules that read Rust, so
    /// that the first, waiting for it, sees it run on the second.
    #[test]
    fn a_rule_that_reads_no_rust_runs_beside_those_that_do() {
        *SAID.0.lock().expect("the lock") = None;
        let (checked, ()) = super::checked(
            &[RUST_WAITS, TEXT_SAYS],
            &Tree::new(),
            Scope::Whole,
            syntax::STACK,
            Ending::Freed,
            NonZeroUsize::new(2).expect("two"),
            || (),
        );
        let said: Vec<String> = checked.findings.iter().map(ToString::to_string).collect();
        assert_eq!(
            said,
            [
                "ours/a:0:0: atomos-conformance-0 after atomos-conformance-1 (C-OURS-3)",
                "ours/a:0:0: atomos-conformance-1 (C-OURS-4)"
            ]
        );
        assert_eq!(checked.threads, 2);
    }

    /// The thread [`TOKENS_SAY`] ran on, once it has run, and the waits for
    /// it.
    static LEXED_ON: (std::sync::Mutex<Option<String>>, std::sync::Condvar) =
        (std::sync::Mutex::new(None), std::sync::Condvar::new());

    /// A rule that parses every Rust file it reads, by its word, then
    /// waits, within an answer's time, for [`TOKENS_SAY`] to have run: what
    /// it finds says on which thread each of them ran.
    const PARSING_WAITS: Rule = Rule {
        id: "C-OURS-6",
        reads: Reads::Rust,
        check: |tree| {
            let mut found: Vec<Finding> = tree
                .under(&[""])
                .filter_map(|(path, bytes)| syntax::read(path, bytes, "C-OURS-6").err())
                .collect();
            let (said, ran) = &LEXED_ON;
            let (said, _) = ran
                .wait_timeout_while(
                    said.lock().expect("the lock"),
                    atomos_testkit::timeout::Timeout::Answer.duration(),
                    |said| said.is_none(),
                )
                .expect("the lock");
            let other = said.clone().unwrap_or_default();
            found.extend(saying(
                "C-OURS-6",
                format!("{} after {other}", this_thread()),
            ));
            found
        },
        places: &["crates/"],
        ..EVERY_FILE
    };

    /// A rule that reads the tokens of every Rust file it reads, by its
    /// word: it says on which thread it ran, and what it read of each.
    const TOKENS_SAY: Rule = Rule {
        id: "C-OURS-7",
        reads: Reads::Tokens,
        check: |tree| {
            let words: usize = tree
                .under(&[""])
                .filter_map(|(path, bytes)| syntax::lexed(path, bytes, "C-OURS-7").ok())
                .map(|(_, tokens)| tokens.stream().into_iter().count())
                .sum();
            let (said, ran) = &LEXED_ON;
            *said.lock().expect("the lock") = Some(this_thread());
            ran.notify_all();
            saying("C-OURS-7", format!("{} read {words}", this_thread()))
        },
        places: &["crates/"],
        ..EVERY_FILE
    };

    /// Verifies: REQ-CI-42 (the rulescost2 block, roadmap M0.524: one
    /// flat reading of each file's tokens for every thread). Technique:
    /// state-based, two rules that meet across threads, and the test
    /// build's count of the readings. Oracle: the schedule and the
    /// invariant -- a rule that reads tokens alone is taken by another
    /// thread while the first runs the rules that parse, so that the
    /// first, waiting for it, sees it run on the second; and each file is
    /// lexed and parsed once in the run, the second thread reading the
    /// first's reading.
    #[test]
    fn a_rule_that_reads_tokens_runs_beside_those_that_parse_on_one_reading() {
        *LEXED_ON.0.lock().expect("the lock") = None;
        let mut tree = Tree::new();
        tree.insert(
            "crates/a/src/lib.rs",
            "fn f() {}
",
        );
        tree.insert(
            "crates/a/src/b.rs",
            "pub(crate) struct B;
",
        );
        let _ = syntax::readings();
        let (checked, ()) = super::checked(
            &[PARSING_WAITS, TOKENS_SAY],
            &tree,
            Scope::Whole,
            syntax::STACK,
            Ending::Freed,
            NonZeroUsize::new(2).expect("two"),
            || (),
        );
        let said: Vec<String> = checked.findings.iter().map(ToString::to_string).collect();
        assert_eq!(
            said,
            [
                "ours/a:0:0: atomos-conformance-0 after atomos-conformance-1 (C-OURS-6)",
                "ours/a:0:0: atomos-conformance-1 read 9 (C-OURS-7)"
            ]
        );
        let readings = syntax::readings();
        let flat = std::any::type_name::<flat::Tokens>();
        for path in ["crates/a/src/lib.rs", "crates/a/src/b.rs"] {
            for kind in [flat, parsed()] {
                assert_eq!(
                    readings.get(&(path.to_owned(), kind)),
                    Some(&1),
                    "{path} {kind}: {readings:?}"
                );
            }
        }
    }

    /// What `rule` reads of the Rust of its cases and of the tree every
    /// rule reads, each case checked alone outside a run -- where every
    /// file a rule asks for is read anew -- by the test build's count of the readings: Rust where it parsed a
    /// file, tokens where it lexed one and parsed none, else none.
    fn read_of_its_cases(rule: &Rule, every: &Tree) -> Reads {
        let mut readings = std::collections::BTreeMap::new();
        for tree in rule
            .breakers
            .iter()
            .chain(rule.passers)
            .map(Case::tree)
            .chain([every.clone()])
        {
            // On a thread of the run's stack, whose count is its own.
            let read = std::thread::scope(|scope| {
                std::thread::Builder::new()
                    .stack_size(syntax::STACK)
                    .spawn_scoped(scope, || {
                        let _ = (rule.check)(&tree);
                        syntax::readings()
                    })
                    .expect("a thread")
                    .join()
                    .expect("the rule's check")
            });
            readings.extend(read);
        }
        if readings.keys().any(|(_, kind)| *kind == parsed()) {
            Reads::Rust
        } else if readings.is_empty() {
            Reads::Text
        } else {
            Reads::Tokens
        }
    }

    /// Verifies: REQ-CI-42 (the stage1clock block). Technique: state-based,
    /// by the test build's count of the readings, each rule run alone over
    /// each of its cases and over the tree every rule reads. Oracle: each
    /// rule's own word -- what it says it reads of Rust ([`Rule::reads`])
    /// is what it reads -- so that a run on several threads runs every
    /// rule that reads Rust on the one thread that reads it.
    #[test]
    fn every_rule_says_what_it_reads_of_rust() {
        let every = read_by_every_rule();
        let unsaid: Vec<(&str, Reads, Reads)> = RULES
            .iter()
            .map(|rule| (rule.id, rule.reads, read_of_its_cases(rule, &every)))
            .filter(|(_, said, read)| said != read)
            .collect();
        assert_eq!(unsaid, []);
    }

    /// A rule that cannot hold: it panics.
    const PANICKING: Rule = Rule {
        id: "C-OURS-2",
        paragraph: "\u{a7}0",
        holds: "nothing",
        class: Class::Security,
        set: Set::Docs,
        reach: Reach::Tree,
        places: &["ours/"],
        reads: Reads::Text,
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

    /// A rule that says it reads no Rust and lexes every file it reads,
    /// under an id of no rule's, as a helper shared by rules reads.
    const READS_UNSAID: Rule = Rule {
        id: "C-OURS-5",
        paragraph: "\u{a7}0",
        holds: "nothing it reads is Rust",
        class: Class::Positive,
        set: Set::Lint,
        reach: Reach::Tree,
        places: &[""],
        reads: Reads::Text,
        check: |tree| {
            tree.under(&[""])
                .filter_map(|(path, bytes)| syntax::lexed(path, bytes, "\u{a7}0").err())
                .collect()
        },
        breakers: &[],
        passers: &[],
    };

    /// Verifies: REQ-CI-42 (the stage1clock block). Technique: partition
    /// -- a rule that lexes under an id of no rule's, saying it reads no
    /// Rust and saying it reads some, run twice on one thread and on two. Oracle:
    /// the rule's own word ([`Rule::reads`]) -- a run of the rules holds
    /// the rule it runs to it, whatever id its reading is for, and passes
    /// it where it says what it reads.
    #[test]
    fn a_rule_that_reads_rust_under_another_id_is_held_to_its_word() {
        let mut tree = Tree::new();
        tree.insert("crates/a/src/lib.rs", "fn f() {}\n");
        let run = |rule: Rule, threads: NonZeroUsize| {
            std::panic::catch_unwind(|| {
                super::checked(
                    &[rule, rule],
                    &tree,
                    Scope::Whole,
                    1 << 60,
                    Ending::Freed,
                    threads,
                    || (),
                )
                .0
                .findings
            })
            .is_ok()
        };
        let saying = Rule {
            reads: Reads::Rust,
            ..READS_UNSAID
        };
        let two = NonZeroUsize::MIN.saturating_add(1);
        assert_eq!(
            [
                run(READS_UNSAID, NonZeroUsize::MIN),
                run(READS_UNSAID, two),
                run(saying, NonZeroUsize::MIN),
                run(saying, two),
            ],
            [false, false, true, true]
        );
        let _ = syntax::readings();
    }

    #[test]
    fn a_rule_s_panic_is_the_caller_s() {
        let panicked =
            std::panic::catch_unwind(|| super::check(&[PANICKING], &Tree::new(), Scope::Whole));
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

    /// The pieces generated Rust is made of: what the rules that read Rust
    /// judge -- derives, imports, starters, errors, tests, attributes,
    /// `unsafe`, secrets, journal lines -- right and wrong, and a piece no
    /// rule can read.
    const PIECES: &[&str] = &[
        "//! A module.\n",
        "// SPDX-License-Identifier: Apache-2.0\n",
        "use std::io;\n",
        "use std::fmt;\nuse crate::a;\n\nuse std::io;\n",
        "/// A value.\n#[derive(Debug, Clone, PartialEq)]\npub struct Value(u8);\n",
        "#[derive(Clone, Debug)]\nstruct Unordered;\n",
        "#[derive(Debug)]\npub struct Key { pub password: String }\n",
        "/// Read.\npub fn read() -> Result<u8, String> { Err(String::new()) }\n",
        "fn run() { let _ = std::process::Command::new(\"ls\"); }\n",
        "fn f() { let x: Option<u8> = None; let _ = x.unwrap(); }\n",
        "fn g() { match h() { Err(e) => drop(e), Ok(_) => {} } }\n",
        "#[allow(dead_code)]\nfn unused() {}\n",
        "fn raw(p: *const u8) -> u8 { unsafe { *p } }\n",
        "fn say() { eprintln!(\"<3>a journal line\"); }\n",
        "#[cfg(test)]\nmod tests {\n    #[test]\n    fn a_value_is_read_whole() {}\n}\n",
        "#[test]\nfn t() {}\n",
        "fn open( {\n",
    ];

    /// Generated Rust: a crate's root and module, its test and a fuzz
    /// target, each a run of [`PIECES`], beside the lists the rules read.
    fn generated() -> impl Strategy<Value = Tree> {
        let file = || proptest::collection::vec(0..PIECES.len(), 0..6);
        (file(), file(), file(), file()).prop_map(|(root, module, test, target)| {
            let mut tree = read_by_every_rule();
            for (path, pieces) in [
                ("crates/atomos-ci/src/lib.rs", root),
                ("crates/atomos-ci/src/read.rs", module),
                ("crates/atomos-ci/tests/read.rs", test),
                ("fuzz/targets/read.rs", target),
            ] {
                let text: String = pieces.into_iter().map(|piece| PIECES[piece]).collect();
                tree.insert(path, text);
            }
            tree
        })
    }

    proptest! {
        // Each case runs every rule of the lint and unsafe sets four times
        // over -- together, alone, and a file at a time -- so fewer cases
        // than the tier's keep the property within the unit tests' time.
        #![proptest_config(atomos_testkit::properties::with_cases(48))]

        /// Verifies: REQ-CI-42 (the oneparse block). Technique:
        /// metamorphic, over generated Rust. Oracle: invariant -- a rule
        /// finds the same whether the tree was read once for every rule of
        /// the lint and unsafe sets or by the rule alone, and a rule of a
        /// file's reach the same read whole or a file at a time.
        #[test]
        fn a_rule_finds_the_same_read_once_for_all_or_by_itself(tree in generated()) {
            let rules = [super::of(Set::Lint), super::of(Set::Unsafe)].concat();
            let together: BTreeSet<String> = super::check(&rules, &tree, Scope::Whole)
                .iter()
                .map(ToString::to_string)
                .collect();
            let mut alone = BTreeSet::new();
            for rule in &rules {
                alone.extend(found_by(rule, &tree, Scope::Whole));
                if let Err(why) = decomposed(rule, &tree) {
                    prop_assert!(false, "{}: {}", rule.id, why);
                }
            }
            prop_assert_eq!(together, alone);
        }
    }

    proptest! {
        // Each case runs every rule of the lint and unsafe sets on one
        // thread and on several, read whole and a change's part: as few
        // cases as the property above.
        #![proptest_config(atomos_testkit::properties::with_cases(48))]

        /// Verifies: REQ-CI-42 (the stage1clock block: the rules on several
        /// threads). Technique: metamorphic, over generated Rust and the
        /// paths a change touched. Oracle: invariant -- a run of every rule
        /// of the lint and unsafe sets finds the same, in the same order,
        /// and says each rule's cost in the order of the rules, on one
        /// thread or on two to four, read whole or as a change touched it.
        #[test]
        fn a_run_finds_the_same_on_any_number_of_threads(
            tree in generated(),
            threads in 2..=4_usize,
            touched in proptest::sample::subsequence(
                vec![
                    "crates/atomos-ci/src/lib.rs",
                    "crates/atomos-ci/src/read.rs",
                    "crates/atomos-ci/tests/read.rs",
                    "fuzz/targets/read.rs",
                    "ci/macros.tsv",
                ],
                0..=5,
            ),
        ) {
            let rules = [super::of(Set::Lint), super::of(Set::Unsafe)].concat();
            let touched: BTreeSet<String> = touched.into_iter().map(str::to_owned).collect();
            let several = NonZeroUsize::new(threads).expect("two or more");
            for scope in [Scope::Whole, Scope::Touched(&touched)] {
                let run = |threads| {
                    super::checked(
                        &rules,
                        &tree,
                        scope,
                        syntax::STACK,
                        Ending::Freed,
                        threads,
                        || (),
                    )
                    .0
                };
                let (one, many) = (run(NonZeroUsize::MIN), run(several));
                prop_assert_eq!(&many.findings, &one.findings);
                let ids = |checked: &super::Checked| -> Vec<&str> {
                    checked.spent.iter().map(|(id, _)| *id).collect()
                };
                let order: Vec<&str> = rules.iter().map(|rule| rule.id).collect();
                prop_assert_eq!(ids(&one), order.clone());
                prop_assert_eq!(ids(&many), order);
                prop_assert_eq!((one.threads, many.threads), (1, threads));
            }
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-42 (roadmap M0.213). Technique: property, over
        /// paths and places of a small alphabet, so that places begin one
        /// another, repeat, and are empty. Oracle: the definition --
        /// [`Tree::under`] and [`Tree::links_under`] hand every path one of
        /// the places begins, each once, in the order of the paths, as a
        /// filter over every path of the tree does.
        #[test]
        fn a_place_s_files_are_found_by_the_paths_index_as_a_filter_finds_them(
            paths in proptest::collection::btree_set("[ab/]{0,4}", 0..24),
            links in proptest::collection::btree_set("[ab/]{0,4}", 0..6),
            places in proptest::collection::vec("[ab/]{0,3}", 0..5),
        ) {
            let mut tree = Tree::new();
            for path in &paths {
                tree.insert(path.clone(), path.as_bytes());
            }
            for link in &links {
                tree.insert_link(link.clone());
            }
            let places: Vec<&str> = places.iter().map(String::as_str).collect();
            let named = |path: &str| places.iter().any(|place| path.starts_with(place));
            let found: Vec<(&str, &[u8])> = tree.under(&places).collect();
            let filtered: Vec<(&str, &[u8])> = paths
                .iter()
                .filter(|path| named(path))
                .map(|path| (path.as_str(), path.as_bytes()))
                .collect();
            prop_assert_eq!(found, filtered);
            let linked: Vec<&str> = tree.links_under(&places).collect();
            let filtered: Vec<&str> = links
                .iter()
                .map(String::as_str)
                .filter(|link| named(link))
                .collect();
            prop_assert_eq!(linked, filtered);
        }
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
            tree.insert("ci/budgets.tsv", text.as_bytes());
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
            // The long files', the temporary code's and the own binaries'
            // lists of exceptions, which their rules find absent otherwise.
            tree.insert("ci/long-files.tsv", "");
            tree.insert("ci/temporary-code.tsv", "");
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
            // A finding is in a file read, or names a place of a rule this
            // tree does not hold (D8) -- the docs', the manifests', the
            // processor's, the lists' and the owner table's --, or is the
            // records rule's saying that a record it reads is not there.
            let absent = super::places(RULES);
            for finding in super::check(RULES, &tree, Scope::Whole) {
                prop_assert!(
                    finding.path.starts_with("crates/")
                        || finding.path.starts_with("docs/")
                        || finding.path == "ci/budgets.tsv"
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
