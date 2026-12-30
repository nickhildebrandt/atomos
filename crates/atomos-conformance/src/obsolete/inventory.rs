// SPDX-License-Identifier: Apache-2.0

//! The tests of the workspace, by the program cargo builds them into and
//! by the full name libtest knows each by, read from the crates' sources
//! as the compiler resolves modules: each target's root -- `src/lib.rs`,
//! `src/main.rs`, `src/bin/<name>.rs` or `src/bin/<name>/main.rs`,
//! `tests/<name>.rs` or `tests/<name>/main.rs` -- and every module it
//! declares, a file of its own (`#[path]` honoured) or inline; a test is a
//! function whose attribute's last segment is `test`, its full name its
//! modules and its own, as libtest says it, and one a macro's body holds
//! (a `proptest!` block's) is read from the body's tokens as a module's
//! items are. Each test keeps the ids its documentation's `Verifies:`
//! line names, and a `proptest!` block's its place too: it is a property
//! test ([`Test::property`]). Every file is read as the compiler's lexer
//! reads it, its tokens flat, as the run's rules share them, and none is
//! parsed: one reader for every use, and a string or a comment is no
//! code -- a `proptest!` written in one holds no test, and a function of
//! a block without its `#[test]` -- a strategy -- is none.
//!
//! A target is named as cargo names it: by the crate's manifest where it
//! names it -- `[lib]`'s name, a `[[bin]]`'s or a `[[test]]`'s name and
//! path, the package's name for `src/main.rs` -- and by its file
//! otherwise; one the manifest places elsewhere is read from there.
//!
//! What this guarantees, and what it does not: a row names a test read
//! here, and the rule refuses one whose name `--skip` would match in
//! another test read here, or in the source of a program no `#[test]`
//! names -- a target of `harness = false`, whose trials are named by
//! strings ([`Inventory::unseen`]). A test generated otherwise -- by a
//! macro this reader does not expand, in a program that has `#[test]`s
//! besides -- is not seen, and `--skip`, handed to every program, would
//! leave it out too where its name holds the row's: the rule cannot rule
//! that out, and review holds what a macro generates.
//!
//! **What a change adds or edits** ([`edited`]): each test keeps what it
//! is as its tokens say it ([`Test::tokens`]) -- its attributes, its
//! signature and its body, as the lexer reads them, so that whitespace
//! and comments count for nothing. Its documentation does
//! not count either: a line of it, the `Verifies:` line among them,
//! changes nothing the test does, while an attribute -- `#[ignore]`,
//! `#[should_panic]`, a `#[cfg]` -- changes whether and how it runs. A
//! program of `harness = false` names its trials by strings, in calls
//! the reader finds in its files ([`Trials`]): a trial is added or edited
//! where its call is new or changed, or the function its call names as
//! its body is. A test of the tree is added or edited where the base has
//! none of its program and full name, or one of other tokens; a test
//! moved to another module has another full name, and is added. The
//! flakes stage repeats only those in stage 2 (REQ-CI-6110): they alone
//! can become unsteady by this change; stage 3 repeats every test. What
//! a test calls is not part of it: a helper the change edits makes none
//! of its callers edited, and stage 3 is where they are repeated.

use std::collections::{BTreeMap, BTreeSet};
use std::hash::{DefaultHasher, Hash as _, Hasher as _};

use crate::Tree;
use crate::flat::{Delimiter, Ident, Spacing, Stream, Token};
use crate::lists::identity::{Target, TargetKind, TestIdentity};
use crate::syntax::unraw;

/// What a finding of an unreadable file would be filed under: the rule of
/// the lists' debts (CONTRIBUTING §10), whose kind the obsolete list's rows
/// are. Nothing reads it, since a file that does not read holds no test
/// that is seen.
const READER: &str = "C-LISTS-1";

/// How deep modules are followed: deeper than any crate nests.
const DEEPEST: usize = 32;

/// A test the source names.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Test {
    /// The ids its `Verifies:` line names.
    pub ids: Vec<String>,
    /// Whether it is `#[ignore]`d: run only by the steps that hand
    /// `--ignored`, the oracles' and the networks', some of which must run
    /// a test.
    pub ignored: bool,
    /// What it is, as an edit is told by: the fingerprint of its item's
    /// tokens, from its first attribute to the end of its body -- a
    /// trial's, of its call's and its body's ([`Trials::named`]). A number
    /// compared within one run, never kept.
    pub tokens: u64,
    /// Where it is written, where it is a property test: a test of a
    /// `proptest!` block, whose cases are drawn anew in every run, which the
    /// coverage stage leaves out by its name (CONTRIBUTING §7;
    /// [`crate::coverage::properties`]). None for every other test and
    /// trial.
    pub property: Option<Written>,
}

/// Where a test is written: its file, from the repository's root, and the
/// line and the column of its name, each from one.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Written {
    /// The file.
    pub file: String,
    /// The line of the test's name.
    pub line: usize,
    /// The column of the test's name.
    pub column: usize,
}

/// The tests of one program, each by its full name.
pub type Tests = BTreeMap<String, Test>;

/// The trials of a program whose tests the source does not name, as the
/// calls in its files name them: the test harness's
/// `Trial::test(<name>, <body>)` (`atomos_test_harness`), and the window
/// tests' `Test::new(<name>, <body>)` and `Test::ignored(<name>,
/// <reason>, <body>)` (`atomos_desktop_testkit::harness`), which hand
/// each test to the harness as a trial of the same name.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Trials {
    /// Each trial a call names by a string literal, by that name: its
    /// tokens those of its call and of every function of the program's
    /// files named by its body's path's last segment, where its body is a
    /// path -- a closure is in the call's own tokens. A trial of
    /// `Test::ignored` is ignored.
    pub named: Tests,
    /// Whether some trial is named otherwise: a call whose name is no
    /// literal -- one computed, as over a table of cases -- or, in a
    /// program of `tests/`, no call the reader finds at all. Its trials are
    /// then known as the whole program alone.
    pub unnamed: bool,
    /// What the program's files are, all of them: the fingerprint of each
    /// one's tokens with its path, in the order of their paths.
    pub files: u64,
    /// Where some trial is named otherwise ([`Self::unnamed`]), every
    /// string literal of the program's files: what a name it computes is
    /// made of, a table's names among them. None where every trial is
    /// named.
    pub literals: BTreeSet<String>,
}

/// Every test program of the workspace, by its crate and its target.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Inventory {
    /// Each program's tests.
    pub programs: BTreeMap<(String, Target), Tests>,
    /// The programs whose tests the source does not name: those of no
    /// `#[test]` function -- a target of `harness = false`, whose trials are
    /// named by strings -- each with the text it is read from: every path
    /// and file of its crate's `tests/`, or `src/` for a binary or library.
    pub unseen: BTreeMap<(String, Target), String>,
    /// The trials of each program of [`Self::unseen`], read from the files
    /// of its modules.
    pub trials: BTreeMap<(String, Target), Trials>,
}

/// What a change adds or edits of one program's tests ([`edited`]).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Edited {
    /// These tests, by the full names libtest, or the test harness, knows
    /// them by.
    Tests(BTreeSet<String>),
    /// Every test of the program: one whose trials are not all named
    /// ([`Trials::unnamed`]), whose files the change adds or edits.
    Whole,
}

/// The tests of `tree`, the inventory of a change's tree, that `base`,
/// the inventory of its base, lacks or holds with other tokens, by their
/// programs: each program's tests by name ([`Edited::Tests`]), or the
/// whole program where its trials are not all named and its files differ
/// from the base's ([`Edited::Whole`]). A test the base holds and the
/// tree does not is no test of the tree's, and none of them; a test
/// moved to another module is one of them by its new full name.
#[must_use]
pub fn edited(tree: &Inventory, base: &Inventory) -> BTreeMap<(String, Target), Edited> {
    let changed = |tests: &Tests, before: Option<&Tests>| -> BTreeSet<String> {
        tests
            .iter()
            .filter(|(name, test)| {
                before
                    .and_then(|before| before.get(*name))
                    .is_none_or(|was| was.tokens != test.tokens)
            })
            .map(|(name, _)| name.clone())
            .collect()
    };
    let mut edited = BTreeMap::new();
    for (program, tests) in &tree.programs {
        let names = match tree.trials.get(program) {
            Some(trials) if trials.unnamed => {
                if base
                    .trials
                    .get(program)
                    .is_none_or(|before| before.files != trials.files)
                {
                    edited.insert(program.clone(), Edited::Whole);
                }
                continue;
            }
            Some(trials) => changed(
                &trials.named,
                base.trials.get(program).map(|before| &before.named),
            ),
            None => changed(tests, base.programs.get(program)),
        };
        if !names.is_empty() {
            edited.insert(program.clone(), Edited::Tests(names));
        }
    }
    edited
}

/// What `tokens`, a file's read flat ([`crate::flat`]), are, as an edit
/// is told by: each token in turn -- a word, a mark with whether the next
/// is joined to it, a literal as it is written -- and each group's
/// delimiters around its own, documentation (`#[doc = ..]` and
/// `#![doc = ..]`, which `///` and `//!` are to the lexer) left out. The
/// lexer leaves out what is no token: whitespace and every other comment.
/// A number compared within one run, never kept: the standard library's
/// hasher is the same within a run, not across its releases.
fn fingerprinted<'a>(tokens: impl IntoIterator<Item = Token<'a>>) -> u64 {
    let mut hasher = DefaultHasher::new();
    fed(&mut hasher, tokens);
    hasher.finish()
}

/// `tokens` fed to `hasher`, as [`fingerprinted`] reads them.
fn fed<'a>(hasher: &mut DefaultHasher, tokens: impl IntoIterator<Item = Token<'a>>) {
    let tokens: Vec<Token<'a>> = tokens.into_iter().collect();
    let mut at = 0;
    while at < tokens.len() {
        if let Some(after) = documentation_end(&tokens, at) {
            at = after;
            continue;
        }
        match tokens[at] {
            Token::Group(group) => {
                let delimiter: u8 = match group.delimiter() {
                    Delimiter::Parenthesis => 0,
                    Delimiter::Brace => 1,
                    Delimiter::Bracket => 2,
                    Delimiter::None => 3,
                };
                (0_u8, delimiter).hash(hasher);
                fed(hasher, group.stream());
                1_u8.hash(hasher);
            }
            Token::Ident(word) => (2_u8, word.as_str()).hash(hasher),
            Token::Punct(mark) => {
                (3_u8, mark.as_char(), mark.spacing() == Spacing::Joint).hash(hasher);
            }
            Token::Literal(literal) => (4_u8, literal.as_str()).hash(hasher),
        }
        at += 1;
    }
}

/// Where the documentation that begins at `at` of `tokens` ends, where
/// some does: a `#`, an inner attribute's `!`, and a `[..]` whose first
/// word is `doc`.
fn documentation_end(tokens: &[Token<'_>], at: usize) -> Option<usize> {
    let mark = |at: usize| match tokens.get(at) {
        Some(Token::Punct(mark)) => Some(mark.as_char()),
        _ => None,
    };
    if mark(at)? != '#' {
        return None;
    }
    let mut next = at + 1;
    if mark(next) == Some('!') {
        next += 1;
    }
    let Some(Token::Group(group)) = tokens.get(next) else {
        return None;
    };
    if group.delimiter() != Delimiter::Bracket {
        return None;
    }
    matches!(group.stream().into_iter().next(), Some(Token::Ident(word)) if word == "doc")
        .then_some(next + 1)
}

/// What reading a program's modules found: its tests, and the files its
/// modules are read from.
#[derive(Debug, Default)]
struct Found {
    /// Whether the reading names each test function by its place alone
    /// ([`defined`]), rather than reading each test whole.
    placing: bool,
    /// The tests.
    tests: Tests,
    /// The files, by their paths.
    files: BTreeSet<String>,
    /// Each test function's full names, by its file and the place of its
    /// name, where the reading is [`Self::placing`].
    defined: BTreeMap<(String, (usize, usize)), BTreeSet<String>>,
}

/// What a reading of the inventory takes ([`Inventory::read`],
/// [`Inventory::names`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reading {
    /// Everything: each test's and trial's tokens too, and the text of
    /// every program whose tests the source does not name.
    Whole,
    /// The tests' names, places and trials alone: each test's tokens are
    /// left unread, [`Test::tokens`] 0, and no program's text is kept. A
    /// rule of stage 1 over the whole tree reads it, and takes no more of
    /// the commit tier's 230 s than it needs. Both readings read every file
    /// flat ([`crate::flat`]) and parse none: a parse of every file cost
    /// such a rule 5 to 7 s of the processor (propertynames, 2026-12-30).
    Names,
}

impl Inventory {
    /// The test programs of the crates `tree` holds under `crates/`.
    #[must_use]
    pub fn read(tree: &Tree) -> Self {
        Self::read_as(tree, Reading::Whole)
    }

    /// The test programs of the crates `tree` holds under `crates/`, as
    /// [`Self::read`] reads them, but for what a test's name does not need:
    /// each test's tokens ([`Test::tokens`], 0 here) and the text of the
    /// programs whose tests the source does not name ([`Self::unseen`],
    /// empty here).
    #[must_use]
    pub fn names(tree: &Tree) -> Self {
        Self::read_as(tree, Reading::Names)
    }

    /// The test programs of the crates `tree` holds, read as `reading` says.
    fn read_as(tree: &Tree, reading: Reading) -> Self {
        let mut inventory = Self::default();
        for (path, (name, target, crate_directory)) in programs(tree) {
            let mut found = Found::default();
            let directory = parent(&path).to_owned();
            walk(
                tree,
                &path,
                &mut Vec::new(),
                &directory,
                &mut found,
                reading,
            );
            let Found { tests, files, .. } = found;
            if tests.is_empty() && reading == Reading::Whole {
                let scope = format!(
                    "{crate_directory}/{}/",
                    if target.kind == TargetKind::Test {
                        "tests"
                    } else {
                        "src"
                    }
                );
                let mut text = String::new();
                for (path, bytes) in tree.under(&[scope.as_str()]) {
                    text.push_str(path);
                    text.push('\n');
                    text.push_str(&String::from_utf8_lossy(bytes));
                    text.push('\n');
                }
                inventory
                    .unseen
                    .insert((name.clone(), target.clone()), text);
            }
            if tests.is_empty() {
                inventory.trials.insert(
                    (name.clone(), target.clone()),
                    trials(tree, &files, target.kind, reading),
                );
            }
            inventory.programs.insert((name, target), tests);
        }
        inventory
    }

    /// The tests of the program of `crate_name` built from `target`.
    #[must_use]
    pub fn program(&self, crate_name: &str, target: &Target) -> Option<&Tests> {
        self.programs.get(&(crate_name.to_owned(), target.clone()))
    }

    /// The test or trial of `program` named `name`, where it has one.
    #[must_use]
    pub fn test(&self, program: &(String, Target), name: &str) -> Option<&Test> {
        self.programs
            .get(program)
            .and_then(|tests| tests.get(name))
            .or_else(|| self.trials.get(program)?.named.get(name))
    }

    /// Each program whose tests the source does not name, said as
    /// `<crate>/<target>`, whose text holds the last segment of `test`'s
    /// full name: a test there might be named so that libtest's or the test
    /// harness's `--skip` of `test` leaves it out too.
    #[must_use]
    pub fn unseen(&self, test: &str) -> Vec<String> {
        let last = test.rsplit("::").next().unwrap_or(test);
        self.unseen
            .iter()
            .filter(|(_, text)| text.contains(last))
            .map(|((crate_name, target), _)| format!("{crate_name}/{target}"))
            .collect()
    }

    /// Every test whose full name holds `name`, as libtest's `--skip`
    /// matches a test: its crate, its target and its full name.
    #[must_use]
    pub fn matching(&self, name: &str) -> Vec<(String, Target, String)> {
        self.programs
            .iter()
            .flat_map(|((crate_name, target), tests)| {
                tests
                    .keys()
                    .filter(|test| test.contains(name))
                    .map(|test| (crate_name.clone(), target.clone(), test.clone()))
            })
            .collect()
    }
}

/// Each program of the crates `tree` holds under `crates/`, by its root's
/// path: its crate's name, its target and its crate's directory, the crate
/// wherever it lies ([`crate::domains::in_crate`]) -- named and placed as
/// its manifest names and places it, and by its file otherwise.
pub(crate) fn programs(tree: &Tree) -> BTreeMap<String, (String, Target, String)> {
    let mut declared: BTreeMap<String, (String, Target, String)> = BTreeMap::new();
    for (path, bytes) in tree.under(&["crates/"]) {
        if let Some(krate) =
            crate::domains::in_crate(path).filter(|krate| krate.within == "Cargo.toml")
        {
            let text = String::from_utf8_lossy(bytes);
            for (root, target) in manifest_targets(krate.directory, &text) {
                let named = (krate.folder.to_owned(), target, krate.directory.to_owned());
                declared.insert(root, named);
            }
        }
    }
    let mut roots: BTreeMap<String, (String, Target, String)> = tree
        .under(&["crates/"])
        .filter_map(|(path, _)| root(path))
        .map(|(name, target, path, directory)| (path, (name, target, directory)))
        .collect();
    // The manifest names what it names, and places what it places.
    for (path, named) in declared {
        if tree.file(&path).is_some() {
            roots.insert(path, named);
        }
    }
    roots
}

/// Each test function of the programs of the crates `tree` holds, by where
/// it is written -- its file and the line and column of its name -- with
/// every test it is, by the lists' one identity: one for each program whose
/// modules reach its file, and one for each module path they reach it by.
/// What a rule that reads a file's syntax tree finds there is a test of
/// these programs by these names, as libtest names it, wherever a
/// `#[path]` moved its module; a function no program's modules reach is
/// none, and so is one a macro's body holds. The modules are read as
/// [`Inventory::names`] reads them, each test named and no more: neither
/// its tokens nor a program's trials.
#[must_use]
pub fn defined(tree: &Tree) -> BTreeMap<(String, (usize, usize)), BTreeSet<TestIdentity>> {
    let mut defined: BTreeMap<(String, (usize, usize)), BTreeSet<TestIdentity>> = BTreeMap::new();
    for (path, (name, target, _)) in programs(tree) {
        let mut found = Found {
            placing: true,
            ..Found::default()
        };
        let directory = parent(&path).to_owned();
        walk(
            tree,
            &path,
            &mut Vec::new(),
            &directory,
            &mut found,
            Reading::Names,
        );
        for (place, names) in found.defined {
            defined
                .entry(place)
                .or_default()
                .extend(names.into_iter().map(|test| TestIdentity {
                    crate_name: name.clone(),
                    target: target.clone(),
                    test,
                }));
        }
    }
    defined
}

/// The targets the manifest `text` of the crate in `directory` names, by
/// the path of each one's root: `[lib]`'s name, the package's name for
/// `src/main.rs`, and each `[[bin]]`'s and `[[test]]`'s name at its path --
/// a `[[bin]]` of the package's name without one at `src/main.rs`. A
/// manifest that does not read names nothing.
fn manifest_targets(directory: &str, text: &str) -> Vec<(String, Target)> {
    let Ok(manifest) = text.parse::<toml::Table>() else {
        return Vec::new();
    };
    let at = |path: &str| format!("{directory}/{}", path.trim_start_matches("./"));
    let named = |table: &toml::Value, key: &str| {
        table
            .get(key)
            .and_then(toml::Value::as_str)
            .map(str::to_owned)
    };
    let package = manifest
        .get("package")
        .and_then(|package| named(package, "name"));
    let mut targets = Vec::new();
    if let Some(package) = &package {
        targets.push((
            at("src/main.rs"),
            Target {
                kind: TargetKind::Bin,
                name: package.clone(),
            },
        ));
        targets.push((
            at("src/lib.rs"),
            Target {
                kind: TargetKind::Lib,
                name: package.replace('-', "_"),
            },
        ));
    }
    if let Some(lib) = manifest.get("lib")
        && let Some(name) = named(lib, "name")
    {
        let path = named(lib, "path").unwrap_or_else(|| "src/lib.rs".to_owned());
        targets.push((
            at(&path),
            Target {
                kind: TargetKind::Lib,
                name,
            },
        ));
    }
    for (section, kind) in [("bin", TargetKind::Bin), ("test", TargetKind::Test)] {
        let entries = manifest.get(section).and_then(toml::Value::as_array);
        for entry in entries.into_iter().flatten() {
            let Some(name) = named(entry, "name") else {
                continue;
            };
            let path = named(entry, "path").or_else(|| {
                (kind == TargetKind::Bin && package.as_ref() == Some(&name))
                    .then(|| "src/main.rs".to_owned())
            });
            if let Some(path) = path {
                targets.push((at(&path), Target { kind, name }));
            }
        }
    }
    targets
}

/// The program `path` is the root of: its crate, its target, the path and
/// its crate's directory, the crate wherever it lies
/// ([`crate::domains::in_crate`]).
fn root(path: &str) -> Option<(String, Target, String, String)> {
    let krate = crate::domains::in_crate(path)?;
    let (crate_name, within) = (krate.folder, krate.within);
    let target = |kind, name: &str| {
        Some((
            crate_name.to_owned(),
            Target {
                kind,
                name: name.to_owned(),
            },
            path.to_owned(),
            krate.directory.to_owned(),
        ))
    };
    match within.split('/').collect::<Vec<_>>().as_slice() {
        ["src", "lib.rs"] => target(TargetKind::Lib, &crate_name.replace('-', "_")),
        ["src", "main.rs"] => target(TargetKind::Bin, crate_name),
        ["src", "bin", file] => target(TargetKind::Bin, file.strip_suffix(".rs")?),
        ["src", "bin", name, "main.rs"] => target(TargetKind::Bin, name),
        ["tests", file] => target(TargetKind::Test, file.strip_suffix(".rs")?),
        ["tests", name, "main.rs"] => target(TargetKind::Test, name),
        _ => None,
    }
}

/// The directory of `path`: what is before its last `/`.
fn parent(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(directory, _)| directory)
}

/// The path `relative` names from the directory `directory`: each `..` a
/// directory up, each `.` and empty segment none.
fn joined(directory: &str, relative: &str) -> String {
    let mut segments: Vec<&str> = directory
        .split('/')
        .filter(|segment| !segment.is_empty())
        .collect();
    for segment in relative.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            _ => segments.push(segment),
        }
    }
    segments.join("/")
}

/// The tests of the module whose file is `path`, at `modules`, its child
/// modules' files in `directory`, added to `found` with the file: its
/// tokens read flat, as the run's other readers share them
/// ([`crate::syntax::lexed`]), and none parsed. [`Place::module`]
/// descends no deeper than [`DEEPEST`].
fn walk(
    tree: &Tree,
    path: &str,
    modules: &mut Vec<String>,
    directory: &str,
    found: &mut Found,
    reading: Reading,
) {
    let Some(bytes) = tree.file(path) else {
        return;
    };
    found.files.insert(path.to_owned());
    let place = Place {
        tree,
        path,
        file: parent(path),
        directory,
        reading,
        drawn: false,
    };
    if let Ok((_, tokens)) = crate::syntax::lexed(path, bytes, READER) {
        place.items(tokens.stream(), modules, found);
    }
}

/// What the outer attributes of an item say of it ([`Place::items`]).
#[derive(Default)]
struct Attributes {
    /// Where the first of them is, among its items' tokens.
    from: Option<usize>,
    /// Whether one makes a function a test: a path whose last segment is
    /// `test`, alone or with its arguments in parentheses
    /// ([`crate::syntax::is_test_function_attribute`]) -- `#[test]`,
    /// `#[tokio::test]`.
    test: bool,
    /// Whether it is `#[ignore]`d.
    ignored: bool,
    /// Its documentation's lines.
    documentation: Vec<String>,
    /// The path a `#[path = "..."]` names.
    path: Option<String>,
}

impl Attributes {
    /// The attribute at `at`, its tokens within its brackets `body`, read.
    fn read(&mut self, body: &[Token<'_>], at: usize) {
        self.from.get_or_insert(at);
        self.test |= crate::syntax::is_test_function_attribute(body);
        match body {
            [Token::Ident(word), ..] if word == "ignore" => {
                self.ignored |=
                    !matches!(body.get(1), Some(Token::Punct(colon)) if colon.as_char() == ':');
            }
            [Token::Ident(word), Token::Punct(equals), value]
                if equals.as_char() == '=' && (word == "doc" || word == "path") =>
            {
                if let Some(text) = crate::syntax::string_value(value) {
                    if word == "doc" {
                        self.documentation.push(text);
                    } else {
                        self.path = Some(text);
                    }
                }
            }
            _ => {}
        }
    }
}

/// Where a module's items are read: the tree, the file they are in and its
/// directory, and that of their child modules' files; what is read; and
/// whether they are a `proptest!` block's, whose tests are property tests.
struct Place<'a> {
    tree: &'a Tree,
    path: &'a str,
    file: &'a str,
    directory: &'a str,
    reading: Reading,
    drawn: bool,
}

impl Place<'_> {
    /// The tests of a module's items, `stream`, read flat, at `modules`,
    /// added to `found`: a function after an attribute of a test, a child
    /// module, and a macro's invocation, whose body is read as items are,
    /// each where an item stands, never within a function's body or an
    /// implementation's. A string or a comment is no token of them.
    fn items(&self, stream: Stream<'_>, modules: &mut Vec<String>, found: &mut Found) {
        let tokens: Vec<Token<'_>> = stream.into_iter().collect();
        let mut attributes = Attributes::default();
        let mut at = 0;
        while at < tokens.len() {
            if let Some((inner, body)) = crate::unsafety::attribute(&tokens, at) {
                if inner {
                    at += 3;
                } else {
                    attributes.read(&body, at);
                    at += 2;
                }
                continue;
            }
            match &tokens[at] {
                Token::Ident(word) if word == "mod" => {
                    if let Some(Token::Ident(name)) = tokens.get(at + 1) {
                        let content = match tokens.get(at + 2) {
                            Some(Token::Group(group)) if group.delimiter() == Delimiter::Brace => {
                                Some(group.stream())
                            }
                            _ => None,
                        };
                        let placed = attributes.path.take();
                        self.module(&unraw(name), content, placed, modules, found);
                        // Its `{..}` or its `;` ends the item next.
                        at += 2;
                        continue;
                    }
                }
                Token::Ident(word) if word == "fn" => {
                    if let Some(Token::Ident(name)) = tokens.get(at + 1)
                        && attributes.test
                    {
                        self.function(&tokens, at, *name, &attributes, modules, found);
                    }
                    attributes = Attributes::default();
                }
                Token::Punct(bang) if bang.as_char() == '!' => {
                    // A macro's invocation: its path's last word, `!`, the
                    // name a `macro_rules!` defines, and its group.
                    let named = at
                        .checked_sub(1)
                        .and_then(|before| match tokens.get(before) {
                            Some(Token::Ident(word)) => Some(*word),
                            _ => None,
                        });
                    let group = match (tokens.get(at + 1), tokens.get(at + 2)) {
                        (Some(Token::Group(group)), _) => Some((at + 1, group)),
                        (Some(Token::Ident(_)), Some(Token::Group(group))) => Some((at + 2, group)),
                        _ => None,
                    };
                    if let (Some(word), Some((end, group))) = (named, group) {
                        // A test a macro's body holds is no function a
                        // syntax tree's reader finds where it is written.
                        if found.placing {
                            attributes = Attributes::default();
                            at = end + 1;
                            continue;
                        }
                        let body = Place {
                            tree: self.tree,
                            path: self.path,
                            file: self.file,
                            directory: self.directory,
                            reading: self.reading,
                            drawn: word == "proptest",
                        };
                        body.items(group.stream(), modules, found);
                        attributes = Attributes::default();
                        at = end + 1;
                        continue;
                    }
                }
                Token::Punct(semicolon) if semicolon.as_char() == ';' => {
                    attributes = Attributes::default();
                }
                Token::Group(group) if group.delimiter() == Delimiter::Brace => {
                    attributes = Attributes::default();
                }
                _ => {}
            }
            at += 1;
        }
    }

    /// A test function, `name` the word after its `fn` at `at`: its place
    /// when placing, or else the test it is, by its full name.
    fn function(
        &self,
        tokens: &[Token<'_>],
        at: usize,
        name: Ident<'_>,
        attributes: &Attributes,
        modules: &[String],
        found: &mut Found,
    ) {
        let (line, column) = crate::syntax::place(name.span());
        // The function ends with its body, the first `{..}`;
        // what it is begins with its first attribute.
        let end = tokens[at..]
            .iter()
            .position(|token| {
                matches!(token, Token::Group(group) if group.delimiter() == Delimiter::Brace)
            })
            .map_or(tokens.len(), |body| at + body + 1);
        let begins = attributes.from.unwrap_or(at);
        let full = full_name(modules, &unraw(&name));
        if found.placing {
            found
                .defined
                .entry((self.path.to_owned(), (line, column)))
                .or_default()
                .insert(full);
        } else {
            found.tests.insert(
                full,
                Test {
                    ids: verified(&attributes.documentation.join("\n")),
                    ignored: attributes.ignored,
                    tokens: if self.reading == Reading::Whole {
                        fingerprinted(tokens[begins..end].iter().copied())
                    } else {
                        0
                    },
                    property: self.drawn.then(|| Written {
                        file: self.path.to_owned(),
                        line,
                        column,
                    }),
                },
            );
        }
    }

    /// The tests of the module `name`, a child of the module at `modules`:
    /// its items written inline, its `content`, or in the file its `#[path]`
    /// names, `placed`, or else in its own file.
    fn module(
        &self,
        name: &str,
        content: Option<Stream<'_>>,
        placed: Option<String>,
        modules: &mut Vec<String>,
        found: &mut Found,
    ) {
        let directory = format!("{}/{name}", self.directory);
        modules.push(name.to_owned());
        if modules.len() <= DEEPEST {
            if let Some(content) = content {
                let inline = Place {
                    tree: self.tree,
                    path: self.path,
                    file: self.file,
                    directory: &directory,
                    reading: self.reading,
                    drawn: false,
                };
                inline.items(content, modules, found);
            } else if let Some(at) = placed {
                // A file a `#[path]` names owns its directory, as a
                // `mod.rs` does: its children are beside it. Its path is
                // from the declaring file's directory, `..` and `.` among
                // it as the compiler reads them.
                let path = joined(self.file, &at);
                let children = parent(&path).to_owned();
                walk(self.tree, &path, modules, &children, found, self.reading);
            } else {
                let file = format!("{}/{name}.rs", self.directory);
                let path = if self.tree.file(&file).is_some() {
                    file
                } else {
                    format!("{directory}/mod.rs")
                };
                walk(self.tree, &path, modules, &directory, found, self.reading);
            }
        }
        modules.pop();
    }
}

/// A test's full name: its modules' names and its own, `::` between.
fn full_name(modules: &[String], name: &str) -> String {
    let mut parts = modules.to_vec();
    parts.push(name.to_owned());
    parts.join("::")
}

/// A call of a program's files that names a trial ([`Trials`]).
struct Call {
    /// The trial's name, where the call names it by a string literal.
    name: Option<String>,
    /// The word it names it by otherwise, where that is one word: one of
    /// the parameters of the function the call is in, where that function
    /// hands its own on ([`Forwarder`]).
    named_by: Option<String>,
    /// Whether the trial is ignored: `Test::ignored`'s.
    ignored: bool,
    /// The [`fingerprinted`] of the call's tokens.
    tokens: u64,
    /// The last segment of its body's path, where its body is one.
    body: Option<String>,
}

/// A function that hands a trial's name and body on as its parameters --
/// `fn test(name: &'static str, body: fn()) -> Test { Test::new(name,
/// body) }`: a call of it names a trial as the call it holds does, by the
/// places of those parameters.
#[derive(Debug, Clone, Copy)]
struct Forwarder {
    /// The place of the parameter that is the trial's name.
    name: usize,
    /// The place of the one that is its body, where one is.
    body: Option<usize>,
    /// Whether its trials are ignored.
    ignored: bool,
}

/// A function's name and its parameters' names, in their order: none for
/// a parameter that is a pattern of more than a name.
type Signature = (String, Vec<Option<String>>);

/// What a program's files hold ([`scanned`]).
#[derive(Default)]
struct Scan {
    /// Each call that names a trial, with the function whose body holds it.
    calls: Vec<(Call, Option<Signature>)>,
    /// Each function's [`fingerprinted`]s, by its name, where they are taken.
    functions: BTreeMap<String, Vec<u64>>,
    /// Whether each function's fingerprints are taken: none where a trial's
    /// tokens are left unread ([`Reading::Names`]).
    fingerprints: bool,
}

/// The trials of the program whose modules' files are `files` of `tree`,
/// a program of `kind` ([`Trials`]), read as `reading` says: where it
/// leaves the tokens unread, every trial's tokens and the files' are 0,
/// and a file that holds neither `Trial` nor `Test` -- a call's first word
/// -- is not walked for calls. A file that does not lex counts with its
/// bytes.
fn trials(tree: &Tree, files: &BTreeSet<String>, kind: TargetKind, reading: Reading) -> Trials {
    let whole_reading = reading == Reading::Whole;
    let mut scan = Scan {
        fingerprints: whole_reading,
        ..Scan::default()
    };
    let mut lexed = Vec::new();
    let mut whole = DefaultHasher::new();
    for path in files {
        let Some(bytes) = tree.file(path) else {
            continue;
        };
        path.hash(&mut whole);
        match crate::syntax::lexed(path, bytes, READER) {
            Ok((_, tokens)) => {
                if whole_reading {
                    fingerprinted(tokens.stream()).hash(&mut whole);
                }
                if whole_reading || may_name_a_trial(bytes) {
                    scanned(tokens.stream(), None, &mut scan);
                }
                lexed.push(tokens);
            }
            Err(_) => bytes.hash(&mut whole),
        }
    }
    let mut trials = Trials {
        named: Tests::new(),
        unnamed: scan.calls.is_empty() && kind == TargetKind::Test,
        files: if whole_reading { whole.finish() } else { 0 },
        literals: BTreeSet::new(),
    };
    // A call that names its trial by a parameter of the function it is in
    // makes that function a forwarder, whose calls name the trials.
    let mut forwarders: BTreeMap<String, Forwarder> = BTreeMap::new();
    let mut calls = Vec::new();
    for (call, within) in scan.calls {
        if call.name.is_some() {
            calls.push(call);
            continue;
        }
        match within.and_then(|signature| forwarder(&call, signature)) {
            Some((function, forwarder)) => {
                forwarders.insert(function, forwarder);
            }
            None => trials.unnamed = true,
        }
    }
    if !forwarders.is_empty() {
        for tokens in &lexed {
            forwarded(tokens.stream(), &forwarders, &mut calls);
        }
    }
    for call in calls {
        let Some(name) = call.name else {
            trials.unnamed = true;
            continue;
        };
        let mut hasher = DefaultHasher::new();
        call.tokens.hash(&mut hasher);
        if let Some(body) = &call.body {
            let mut bodies = scan.functions.get(body).cloned().unwrap_or_default();
            bodies.sort_unstable();
            bodies.hash(&mut hasher);
        }
        let tokens = hasher.finish();
        // A name two calls give is one trial, of both calls' tokens.
        let trial = trials.named.entry(name).or_insert(Test {
            ids: Vec::new(),
            ignored: call.ignored,
            tokens: 0,
            property: None,
        });
        if whole_reading {
            let mut both = DefaultHasher::new();
            (trial.tokens, tokens).hash(&mut both);
            trial.tokens = both.finish();
        }
        trial.ignored &= call.ignored;
    }
    if trials.unnamed {
        for tokens in &lexed {
            literals(tokens.stream(), &mut trials.literals);
        }
    }
    trials
}

/// Whether the file of `bytes` may hold a call that names a trial: one
/// whose bytes hold a call's first word, `Trial` or `Test`.
fn may_name_a_trial(bytes: &[u8]) -> bool {
    ["Trial", "Test"]
        .iter()
        .any(|word| memchr::memmem::find(bytes, word.as_bytes()).is_some())
}

/// Every string literal of `tokens` and of every group they hold, added to
/// `found`, but documentation's: a `///` or `//!` is a `#[doc = ".."]` to
/// the lexer, and no name is made of it.
fn literals(tokens: Stream<'_>, found: &mut BTreeSet<String>) {
    let tokens: Vec<Token<'_>> = tokens.into_iter().collect();
    let mut at = 0;
    while at < tokens.len() {
        if let Some(after) = documentation_end(&tokens, at) {
            at = after;
            continue;
        }
        match &tokens[at] {
            Token::Group(group) => literals(group.stream(), found),
            literal @ Token::Literal(_) => found.extend(crate::syntax::string_value(literal)),
            _ => {}
        }
        at += 1;
    }
}

/// The function of `signature` as a [`Forwarder`], with its name, where
/// `call`, in its body, names its trial by one of its parameters.
fn forwarder(call: &Call, (function, parameters): Signature) -> Option<(String, Forwarder)> {
    let place = |word: &String| {
        parameters
            .iter()
            .position(|parameter| parameter.as_ref() == Some(word))
    };
    let name = place(call.named_by.as_ref()?)?;
    let body = call.body.as_ref().and_then(place);
    Some((
        function,
        Forwarder {
            name,
            body,
            ignored: call.ignored,
        },
    ))
}

/// The calls that name a trial in `tokens` and in every group they hold,
/// each with the function whose body holds it -- `within`, where no
/// function of `tokens` does -- and each function's [`fingerprinted`], from
/// its `fn` to the end of its body or of its declaration, by its name:
/// added to `scan`.
fn scanned(tokens: Stream<'_>, within: Option<&Signature>, scan: &mut Scan) {
    let tokens: Vec<Token<'_>> = tokens.into_iter().collect();
    // The bodies of the functions of `tokens`, by their places.
    let mut bodies: BTreeMap<usize, Signature> = BTreeMap::new();
    for (at, token) in tokens.iter().enumerate() {
        match token {
            Token::Group(group) => scanned(group.stream(), bodies.get(&at).or(within), scan),
            Token::Ident(word) if word == "fn" => {
                let Some(Token::Ident(name)) = tokens.get(at + 1) else {
                    continue;
                };
                let end = tokens[at..]
                    .iter()
                    .position(|token| match token {
                        Token::Group(group) => group.delimiter() == Delimiter::Brace,
                        Token::Punct(punct) => punct.as_char() == ';',
                        _ => false,
                    })
                    .map_or(tokens.len(), |last| at + last + 1);
                if scan.fingerprints {
                    scan.functions
                        .entry(unraw(name))
                        .or_default()
                        .push(fingerprinted(tokens[at..end].iter().copied()));
                }
                if let Some(Token::Group(body)) = tokens.get(end - 1)
                    && body.delimiter() == Delimiter::Brace
                {
                    let parameters = parameters(&tokens[at + 2..end - 1]);
                    bodies.insert(end - 1, (unraw(name), parameters));
                }
            }
            Token::Ident(_) => scan.calls.extend(
                trial_call(&tokens[at..])
                    .or_else(|| trial_value(&tokens, at))
                    .map(|call| (call, within.cloned())),
            ),
            _ => {}
        }
    }
}

/// The names of the parameters a function's tokens `between` its name and
/// its body declare: those of its first `(..)` outside its generics.
fn parameters(between: &[Token<'_>]) -> Vec<Option<String>> {
    let mut depth = 0_usize;
    let mut arrow = false;
    for token in between {
        match token {
            Token::Punct(punct) if punct.as_char() == '<' => depth += 1,
            // The `>` of an `->` closes no generics.
            Token::Punct(punct) if punct.as_char() == '>' && !arrow => {
                depth = depth.saturating_sub(1);
            }
            Token::Group(group) if depth == 0 && group.delimiter() == Delimiter::Parenthesis => {
                return given(group.stream())
                    .iter()
                    .map(|parameter| match parameter.as_slice() {
                        [Token::Ident(word), Token::Punct(colon), ..]
                        | [Token::Ident(_), Token::Ident(word), Token::Punct(colon), ..]
                            if colon.as_char() == ':' =>
                        {
                            Some(unraw(word))
                        }
                        _ => None,
                    })
                    .collect();
            }
            _ => {}
        }
        arrow = matches!(token, Token::Punct(punct) if punct.as_char() == '-' && punct.spacing() == Spacing::Joint);
    }
    Vec::new()
}

/// The calls of `forwarders` in `tokens` and in every group they hold,
/// each as the call it holds names its trial ([`Forwarder`]), added to
/// `calls`. A function's definition, `fn test(..)`, and a method's call,
/// `.test(..)`, are none.
fn forwarded(tokens: Stream<'_>, forwarders: &BTreeMap<String, Forwarder>, calls: &mut Vec<Call>) {
    let tokens: Vec<Token<'_>> = tokens.into_iter().collect();
    for (at, token) in tokens.iter().enumerate() {
        match token {
            Token::Group(group) => forwarded(group.stream(), forwarders, calls),
            Token::Ident(word) => {
                let Some(forwarder) = forwarders.get(&unraw(word)) else {
                    continue;
                };
                let Some(Token::Group(arguments)) = tokens.get(at + 1) else {
                    continue;
                };
                let defined = at
                    .checked_sub(1)
                    .and_then(|before| tokens.get(before))
                    .is_some_and(|before| match before {
                        Token::Ident(word) => word == "fn",
                        Token::Punct(dot) => dot.as_char() == '.',
                        _ => false,
                    });
                if defined || arguments.delimiter() != Delimiter::Parenthesis {
                    continue;
                }
                let given = given(arguments.stream());
                calls.push(Call {
                    name: given.get(forwarder.name).and_then(|value| literal(value)),
                    named_by: None,
                    ignored: forwarder.ignored,
                    tokens: fingerprinted(tokens[at..at + 2].iter().copied()),
                    body: forwarder.body.and_then(|body| path_end(given.get(body)?)),
                });
            }
            _ => {}
        }
    }
}

/// The call `tokens` begin with, where it names a trial:
/// `Trial::test(<name>, <body>)`, `Test::new(<name>, <body>)` or
/// `Test::ignored(<name>, <reason>, <body>)`, whatever path is before.
fn trial_call(tokens: &[Token<'_>]) -> Option<Call> {
    let [
        Token::Ident(kind),
        Token::Punct(first),
        Token::Punct(second),
        Token::Ident(function),
        Token::Group(arguments),
        ..,
    ] = tokens
    else {
        return None;
    };
    if first.as_char() != ':'
        || second.as_char() != ':'
        || arguments.delimiter() != Delimiter::Parenthesis
    {
        return None;
    }
    let (body, ignored) = match (kind.as_str(), function.as_str()) {
        ("Trial", "test") | ("Test", "new") => (1, false),
        ("Test", "ignored") => (2, true),
        _ => return None,
    };
    let given = given(arguments.stream());
    let name = given.first().map_or(&[][..], Vec::as_slice);
    Some(Call {
        name: literal(name),
        named_by: one_word(name),
        ignored,
        tokens: fingerprinted(tokens[..5].iter().copied()),
        body: given.get(body).and_then(|path| path_end(path)),
    })
}

/// The trial the value at `at` of `tokens` names, where it is one: `Test
/// { name: <name>, body: <body> }` (`atomos_testkit::network_namespace`'s)
/// -- not a type's definition or implementation of that name.
fn trial_value(tokens: &[Token<'_>], at: usize) -> Option<Call> {
    let [Token::Ident(kind), Token::Group(fields), ..] = &tokens[at..] else {
        return None;
    };
    let defined = at
        .checked_sub(1)
        .and_then(|before| tokens.get(before))
        .is_some_and(|before| {
            matches!(before, Token::Ident(word)
                if ["struct", "enum", "union", "impl", "for", "trait"].iter().any(|kind| word == kind))
        });
    if kind != "Test" || fields.delimiter() != Delimiter::Brace || defined {
        return None;
    }
    let mut call = Call {
        name: None,
        named_by: None,
        ignored: false,
        tokens: fingerprinted(tokens[at..at + 2].iter().copied()),
        body: None,
    };
    let mut named = false;
    for field in given(fields.stream()) {
        let (word, value) = match field.as_slice() {
            [Token::Ident(word)] => (unraw(word), field.as_slice()),
            [Token::Ident(word), Token::Punct(colon), value @ ..] if colon.as_char() == ':' => {
                (unraw(word), value)
            }
            _ => continue,
        };
        match word.as_str() {
            "name" => {
                named = true;
                call.name = literal(value);
                call.named_by = one_word(value);
            }
            "body" => call.body = path_end(value),
            _ => {}
        }
    }
    named.then_some(call)
}

/// The arguments, or fields, `tokens` give: the tokens between their
/// commas.
fn given(tokens: Stream<'_>) -> Vec<Vec<Token<'_>>> {
    let mut given = Vec::new();
    let mut one = Vec::new();
    for token in tokens {
        match &token {
            Token::Punct(comma) if comma.as_char() == ',' => {
                given.push(std::mem::take(&mut one));
            }
            _ => one.push(token),
        }
    }
    given.push(one);
    given
}

/// The string `value` is, where it is one literal.
fn literal(value: &[Token<'_>]) -> Option<String> {
    match value {
        [literal @ Token::Literal(_)] => crate::syntax::string_value(literal),
        _ => None,
    }
}

/// The word `value` is, where it is one.
fn one_word(value: &[Token<'_>]) -> Option<String> {
    match value {
        [Token::Ident(word)] => Some(unraw(word)),
        _ => None,
    }
}

/// The last segment of the path `value` is, where it is one.
fn path_end(value: &[Token<'_>]) -> Option<String> {
    let is_path = value.iter().all(|token| match token {
        Token::Ident(_) => true,
        Token::Punct(colon) => colon.as_char() == ':',
        _ => false,
    });
    match value.last() {
        Some(Token::Ident(last)) if is_path => Some(unraw(last)),
        _ => None,
    }
}

/// The ids a test's `documentation` says it verifies: its `Verifies:`
/// line's, bare and separated by `, `, the list ending at the first
/// character that continues no id (decision 0259 §2).
#[must_use]
pub fn verified(documentation: &str) -> Vec<String> {
    let mut ids = Vec::new();
    for line in documentation.lines() {
        let Some(mut rest) = line.trim().strip_prefix("Verifies:") else {
            continue;
        };
        loop {
            rest = rest.trim_start();
            let end = rest
                .find(|character: char| {
                    !(character.is_ascii_alphanumeric() || character == '-' || character == '.')
                })
                .unwrap_or(rest.len());
            let id = rest[..end].trim_end_matches('.');
            if id.is_empty() {
                break;
            }
            ids.push(id.to_owned());
            match rest[id.len()..].strip_prefix(',') {
                Some(after) => rest = after,
                None => break,
            }
        }
    }
    ids
}

/// What a test's trace says of it (CONTRIBUTING §7a rule 4): the ids it
/// verifies and the techniques its inputs were chosen by.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Trace {
    /// The ids its `Verifies:` list names.
    pub ids: Vec<String>,
    /// The techniques its `Technique:` list names, each the word that
    /// begins its item.
    pub techniques: Vec<String>,
}

/// The trace a test's `documentation` holds: the paragraph its first
/// `Verifies:` line begins, read as one line however many lines it is
/// wrapped over -- its ids as [`verified`] reads them, and the techniques
/// of the `Technique:` after them, separated by `, ` up to the end of its
/// sentence, each the word that begins its item: `fault-injection (a list
/// cut short)` and `fault-injection -- a volume cut` are
/// `fault-injection`, and `fault injection` is `fault`, no technique of
/// rule 6's. A documentation without a `Verifies:` line traces nothing.
#[must_use]
pub fn traced(documentation: &str) -> Trace {
    let paragraph = documentation
        .lines()
        .map(str::trim)
        .skip_while(|line| !line.starts_with("Verifies:"))
        .take_while(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    let techniques = paragraph
        .split_once("Technique:")
        .map_or_else(Vec::new, |(_, listed)| {
            let listed = listed.split_once(". ").map_or(listed, |(listed, _)| listed);
            listed
                .trim()
                .trim_end_matches('.')
                .split(", ")
                .filter_map(|item| {
                    item.trim_start()
                        .split(|character: char| character.is_whitespace() || character == '(')
                        .next()
                })
                .map(ToOwned::to_owned)
                .collect()
        });
    Trace {
        ids: verified(&paragraph),
        techniques,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use proc_macro2::{Delimiter, Group, TokenStream, TokenTree};

    use super::{
        Edited, Inventory, Reading, Scan, edited, fingerprinted, parameters, path_end, scanned,
        traced, trials, verified,
    };
    use crate::Tree;
    use crate::lists::identity::{Target, TargetKind};

    /// A crate of every kind of target, its modules in files, inline, by
    /// `#[path]` and in a macro's body, and a file that does not read.
    fn tree() -> Tree {
        let mut tree = Tree::new();
        for (path, text) in [
            (
                "crates/a-b/src/lib.rs",
                "mod inner;\nmod nested;\n#[path = \"elsewhere/place.rs\"]\nmod placed;\n\
                 #[cfg(any())]\nmod gone;\n#[path = concat!(\"elsewhere/\", \"place.rs\")]\nmod computed;\n\
                 /// Verifies: REQ-A-1, REQ-A-2. Technique: partition.\n#[test]\nfn at_the_root() {}\n\
                 fn not_a_test() {}\n",
            ),
            (
                "crates/a-b/src/inner.rs",
                "#[cfg(test)]\nmod tests {\n    #[tokio::test]\n    async fn r#in_a_module() {}\n\n    \
                 #[test]\n    #[ignore = \"it consults a tool\"]\n    fn consulted() {}\n}\n",
            ),
            (
                "crates/a-b/src/nested/mod.rs",
                "mod deeper;\nproptest::proptest! {\n    #![proptest_config(x)]\n    /// Verifies: REQ-A-3.\n    #[test]\n    fn a_property_the_inventory_reads(x in 0..1) {}\n    #[allow(unused)]\n    fn no_test_of_the_inventory_s_macro() {}\n}\n",
            ),
            (
                "crates/a-b/src/nested/deeper.rs",
                "#[doc = concat!(\"computed\")]\n#[test]\nfn deep() {}\n",
            ),
            ("crates/c-d/src/main.rs", "fn main() {}\n"),
            (
                "crates/a-b/src/elsewhere/place.rs",
                "mod child;\n#[test]\nfn placed_one() {}\n",
            ),
            (
                "crates/a-b/src/elsewhere/child.rs",
                "#[test]\nfn placed_child() {}\n",
            ),
            ("crates/a-b/src/main.rs", "#[test]\nfn of_the_binary() {}\n"),
            (
                "crates/a-b/src/bin/tool.rs",
                "#[test]\nfn of_the_tool() {}\n",
            ),
            (
                "crates/a-b/src/bin/other/main.rs",
                "#[test]\nfn of_the_other() {}\n",
            ),
            (
                "crates/a-b/tests/plan.rs",
                "mod common;\n#[test]\nfn planned() {}\n",
            ),
            (
                "crates/a-b/tests/common/mod.rs",
                "#[test]\nfn shared() {}\n",
            ),
            ("crates/a-b/tests/whole/main.rs", "#[test]\nfn whole() {}\n"),
            ("crates/a-b/tests/broken.rs", "fn (\n"),
            (
                "crates/a-b/tests/trials.rs",
                "fn main() { run(vec![Trial::test(\"mimicked\", it)]) }\n",
            ),
            ("crates/a-b/benches/b.rs", "#[test]\nfn benched() {}\n"),
            ("crates/a-b/README.md", "# a\n"),
        ] {
            tree.insert(path, text);
        }
        tree
    }

    /// The program of `kind` and `name`.
    fn target(kind: TargetKind, name: &str) -> Target {
        Target {
            kind,
            name: name.to_owned(),
        }
    }

    /// Verifies: REQ-CI-616. Technique: equivalence partitioning over a
    /// target's roots and a module's forms. Oracle: specification -- the
    /// Rust Reference's module resolution and cargo's target discovery,
    /// libtest's full names.
    #[test]
    fn every_program_s_tests_are_read_by_their_full_names_as_modules_resolve() {
        let inventory = Inventory::read(&tree());
        let names = |kind, name| {
            inventory
                .program("a-b", &target(kind, name))
                .map(|tests| tests.keys().cloned().collect::<Vec<_>>())
        };
        assert_eq!(
            names(TargetKind::Lib, "a_b").expect("the library"),
            [
                "at_the_root",
                "inner::tests::consulted",
                "inner::tests::in_a_module",
                "nested::a_property_the_inventory_reads",
                "nested::deeper::deep",
                "placed::child::placed_child",
                "placed::placed_one",
            ]
        );
        assert_eq!(
            names(TargetKind::Bin, "a-b").expect("the binary"),
            ["of_the_binary"]
        );
        assert_eq!(
            names(TargetKind::Bin, "tool").expect("a binary"),
            ["of_the_tool"]
        );
        assert_eq!(
            names(TargetKind::Bin, "other").expect("a binary"),
            ["of_the_other"]
        );
        assert_eq!(
            names(TargetKind::Test, "plan").expect("a test"),
            ["common::shared", "planned"]
        );
        assert_eq!(names(TargetKind::Test, "whole").expect("a test"), ["whole"]);
        assert_eq!(
            names(TargetKind::Test, "broken").expect("read, empty"),
            Vec::<String>::new()
        );
        assert_eq!(names(TargetKind::Test, "b"), None);
        assert_eq!(inventory.programs.len(), 9);
        // The programs no #[test] names, read by their crate's tests/: a
        // trial's name the source holds is seen, a binary's never is.
        assert_eq!(
            inventory.unseen.keys().cloned().collect::<Vec<_>>(),
            [
                ("a-b".to_owned(), target(TargetKind::Test, "broken")),
                ("a-b".to_owned(), target(TargetKind::Test, "trials")),
                ("c-d".to_owned(), target(TargetKind::Bin, "c-d")),
            ]
        );
        assert_eq!(
            inventory.unseen[&("c-d".to_owned(), target(TargetKind::Bin, "c-d"))],
            "crates/c-d/src/main.rs\nfn main() {}\n\n"
        );
        assert_eq!(
            inventory.unseen("elsewhere::mimicked"),
            ["a-b/test/broken", "a-b/test/trials"]
        );
        assert_eq!(inventory.unseen("of_the_tool"), Vec::<String>::new());
        let library = inventory
            .program("a-b", &target(TargetKind::Lib, "a_b"))
            .expect("the library");
        assert_eq!(library["at_the_root"].ids, ["REQ-A-1", "REQ-A-2"]);
        assert_eq!(
            library["nested::a_property_the_inventory_reads"].ids,
            ["REQ-A-3"]
        );
        assert_eq!(library["nested::deeper::deep"].ids, Vec::<String>::new());
        let ignored: Vec<&String> = library
            .iter()
            .filter(|(_, test)| test.ignored)
            .map(|(name, _)| name)
            .collect();
        assert_eq!(ignored, ["inner::tests::consulted"]);
        assert_eq!(target(TargetKind::Test, "plan").to_string(), "test/plan");
        for kind in [TargetKind::Lib, TargetKind::Bin, TargetKind::Test] {
            assert_eq!(TargetKind::of(kind.word()), Some(kind));
        }
        assert_eq!(TargetKind::of("bench"), None);
    }

    /// Verifies: REQ-CI-416. Technique: equivalence partitioning over the
    /// two readings of one tree, every kind of target among it, and of the
    /// trials' tree, every way a trial is named among it. Oracle: the
    /// whole reading -- the names' reading holds its programs, tests,
    /// places and trials, every test's and trial's tokens unread and no
    /// program's text.
    #[test]
    fn the_names_reading_holds_the_whole_reading_s_tests_without_their_tokens() {
        let (_, trials_tree) = trial_inventories();
        let (_, trials_by_name) = trial_inventories_read(Inventory::names);
        let unread_trials = |inventory: &Inventory| {
            let mut trials = inventory.trials.clone();
            for program in trials.values_mut() {
                program.files = 0;
                for test in program.named.values_mut() {
                    test.tokens = 0;
                }
            }
            trials
        };
        assert_eq!(trials_by_name.trials, unread_trials(&trials_tree));
        assert_ne!(trials_by_name.trials, trials_tree.trials);
        let whole = Inventory::read(&tree());
        let names = Inventory::names(&tree());
        assert_eq!(names.trials, unread_trials(&whole));
        assert_eq!(names.unseen, BTreeMap::new());
        assert_ne!(whole.unseen, BTreeMap::new());
        let unread: BTreeMap<_, _> = whole
            .programs
            .iter()
            .map(|(program, tests)| {
                let tests: BTreeMap<_, _> = tests
                    .iter()
                    .map(|(name, test)| {
                        let mut test = test.clone();
                        test.tokens = 0;
                        (name.clone(), test)
                    })
                    .collect();
                (program.clone(), tests)
            })
            .collect();
        assert_eq!(names.programs, unread);
        assert!(
            whole
                .programs
                .values()
                .flat_map(BTreeMap::values)
                .any(|test| test.tokens != 0)
        );
    }

    /// Verifies: REQ-CI-416, REQ-CI-616. Technique: equivalence
    /// partitioning over what a parser and a lexer once read apart -- a
    /// test in a file whose other function no parser reads, an attribute of
    /// a test's path given a value, an `#[ignore]` in a `proptest!` block --
    /// and over items no parser takes: a `#[path]` of no string, a `mod` of
    /// no name, a `!` before no group. Oracle: specification -- the
    /// compiler's lexer and the Rust Reference's test attributes (`#[test]`
    /// takes no value): both readings hold the same tests, each read by its
    /// tokens wherever its file holds what no parser reads.
    #[test]
    fn both_readings_read_every_file_by_its_tokens_alike() {
        let mut tree = Tree::new();
        tree.insert(
            "crates/n/src/lib.rs",
            "#[test]\nfn read_where_a_parse_fails() {}\nfn unparsed() { 1 +; }\n\
             #[test = \"no\"]\nfn no_test_by_a_value() {}\n\
             proptest::proptest! {\n    #[test]\n    #[ignore]\n    fn drawn_and_ignored(x in 0..1) {}\n}\n\
             #[path = elsewhere]\nmod placed_by_no_string;\nm! { mod }\n\
             struct Kept;\nimpl !Sync for Kept {}\n",
        );
        let whole = Inventory::read(&tree);
        for inventory in [&whole, &Inventory::names(&tree)] {
            let tests = inventory
                .program("n", &target(TargetKind::Lib, "n"))
                .expect("the library");
            assert_eq!(
                tests.keys().map(String::as_str).collect::<Vec<_>>(),
                ["drawn_and_ignored", "read_where_a_parse_fails"]
            );
            let drawn = &tests["drawn_and_ignored"];
            assert!(drawn.ignored);
            assert_eq!(drawn.property.as_ref().map(|written| written.line), Some(9));
        }
        assert!(
            whole.programs[&("n".to_owned(), target(TargetKind::Lib, "n"))]
                .values()
                .all(|test| test.tokens != 0)
        );
    }

    /// Verifies: REQ-CI-616. Technique: equivalence partitioning over how
    /// a manifest names a target -- by `[lib]`'s name, a `[[bin]]`'s name at
    /// `src/main.rs` given or of the package's name, a `[[test]]`'s name at
    /// a path of its own or at one no file is, a `[lib]` of a manifest
    /// without a package's name, by nothing -- and a manifest that does not
    /// read. Oracle: specification -- cargo's
    /// target names (the Cargo Book, "Cargo Targets"): a row names a
    /// program as cargo does, never by a name cargo does not have.
    #[test]
    fn a_target_is_named_as_its_manifest_names_it_and_read_where_it_places_it() {
        let mut tree = Tree::new();
        for (path, text) in [
            (
                "crates/e-f/Cargo.toml",
                "[package]\nname = \"e-f\"\n\n[lib]\nname = \"ef\"\n\n[[bin]]\nname = \"atomos\"\n\
                 path = \"src/main.rs\"\n\n[[test]]\nname = \"elsewhere\"\npath = \"checks/elsewhere.rs\"\n\n\
                 [[test]]\nname = \"pathless\"\n\n[[bin]]\npath = \"src/nameless.rs\"\n\n\
                 [[test]]\nname = \"missing\"\npath = \"checks/missing.rs\"\n",
            ),
            ("crates/e-f/src/main.rs", "#[test]\nfn in_main() {}\n"),
            ("crates/e-f/src/lib.rs", "#[test]\nfn in_lib() {}\n"),
            (
                "crates/e-f/checks/elsewhere.rs",
                "#[test]\nfn placed() {}\n",
            ),
            ("crates/e-f/tests/plain.rs", "#[test]\nfn plain() {}\n"),
            (
                "crates/g-h/Cargo.toml",
                "[package]\nname = \"gh-renamed\"\n\n[[bin]]\nname = \"gh-renamed\"\n",
            ),
            ("crates/g-h/src/main.rs", "#[test]\nfn in_main() {}\n"),
            ("crates/g-h/src/lib.rs", "#[test]\nfn in_lib() {}\n"),
            ("crates/i/Cargo.toml", "[[bin\n"),
            ("crates/i/src/main.rs", "#[test]\nfn in_main() {}\n"),
            ("crates/k/Cargo.toml", "[lib]\nname = \"kay\"\n"),
            ("crates/k/src/lib.rs", "#[test]\nfn in_lib() {}\n"),
        ] {
            tree.insert(path, text);
        }
        let inventory = Inventory::read(&tree);
        let programs: Vec<String> = inventory
            .programs
            .keys()
            .map(|(crate_name, target)| format!("{crate_name}/{target}"))
            .collect();
        assert_eq!(
            programs,
            [
                "e-f/lib/ef",
                "e-f/bin/atomos",
                "e-f/test/elsewhere",
                "e-f/test/plain",
                "g-h/lib/gh_renamed",
                "g-h/bin/gh-renamed",
                "i/bin/i",
                "k/lib/kay",
            ]
        );
        assert!(
            inventory
                .program("e-f", &target(TargetKind::Test, "elsewhere"))
                .is_some_and(|tests| tests.contains_key("placed"))
        );
    }

    /// Verifies: REQ-CI-616. Technique: boundary value of the modules'
    /// depth. Oracle: specification -- a module that names its own file
    /// again is read to the depth [`super::DEEPEST`] and no further, each
    /// level's test once.
    #[test]
    fn a_module_that_names_itself_is_read_to_the_deepest_level_and_no_further() {
        let mut tree = Tree::new();
        tree.insert(
            "crates/r/src/lib.rs",
            "#[path = \"lib.rs\"]\nmod again;\n#[test]\nfn looped() {}\n",
        );
        let inventory = Inventory::read(&tree);
        let tests = inventory
            .program("r", &target(TargetKind::Lib, "r"))
            .expect("the library");
        assert_eq!(tests.len(), super::DEEPEST + 1);
        assert!(tests.contains_key("looped"));
        let deepest = format!("{}looped", "again::".repeat(super::DEEPEST));
        assert!(tests.contains_key(&deepest), "{:?}", tests.keys().last());
    }

    /// Verifies: REQ-CI-6210. Technique: equivalence partitioning over where
    /// a test function is written -- a target's root, a module a `#[path]`
    /// moves and its child, a module two test targets share and a third
    /// reaches by a `#[path]` up and back (`./..`), a file no target's
    /// modules reach, a test a macro's body holds. Oracle: specification --
    /// the Rust Reference's module resolution: a function is a test of
    /// every program whose modules reach its file, by each path they reach
    /// it by, and of no other; the inventory's tests, each known by its
    /// place but the macro's.
    #[test]
    fn a_test_function_is_known_by_its_place_as_every_test_it_is() {
        let mut tree = tree();
        tree.insert("crates/a-b/tests/again.rs", "mod common;\n");
        tree.insert(
            "crates/a-b/tests/up/main.rs",
            "#[path = \"./../common/mod.rs\"]\nmod common;\n",
        );
        tree.insert("crates/a-b/src/stray.rs", "#[test]\nfn stray() {}\n");
        let defined = super::defined(&tree);
        let at = |file: &str, line: usize, column: usize| -> Vec<String> {
            defined
                .get(&(file.to_owned(), (line, column)))
                .map_or_default(|tests| tests.iter().map(ToString::to_string).collect())
        };
        assert_eq!(
            at("crates/a-b/src/lib.rs", 11, 4),
            ["a-b/lib/a_b/at_the_root"]
        );
        assert_eq!(
            at("crates/a-b/src/elsewhere/child.rs", 2, 4),
            ["a-b/lib/a_b/placed::child::placed_child"]
        );
        assert_eq!(
            at("crates/a-b/tests/common/mod.rs", 2, 4),
            [
                "a-b/test/again/common::shared",
                "a-b/test/plan/common::shared",
                "a-b/test/up/common::shared"
            ]
        );
        let files: BTreeSet<&str> = defined.keys().map(|(file, _)| file.as_str()).collect();
        assert!(!files.contains("crates/a-b/src/stray.rs"), "{files:?}");
        assert!(!files.contains("crates/a-b/src/nested/mod.rs"), "{files:?}");
        // Every test the inventory reads is known by its place, but the
        // one a macro's body holds.
        let named: usize = defined.values().map(BTreeSet::len).sum();
        let held: usize = Inventory::read(&tree)
            .programs
            .values()
            .map(BTreeMap::len)
            .sum();
        assert_eq!(named + 1, held);
    }

    /// Verifies: REQ-CI-6210. Technique: partition (a path down, `.`, `..`
    /// within and past the directory, an empty segment). Oracle:
    /// specification -- a path from a directory, as a file system reads it.
    #[test]
    fn a_path_is_joined_to_its_directory_as_a_file_system_reads_it() {
        for (directory, relative, path) in [
            ("crates/a/tests/t", "m.rs", "crates/a/tests/t/m.rs"),
            ("crates/a/tests/t", "./m.rs", "crates/a/tests/t/m.rs"),
            (
                "crates/a/tests/t",
                "../common/mod.rs",
                "crates/a/tests/common/mod.rs",
            ),
            ("crates/a/tests/t", "x//../y.rs", "crates/a/tests/t/y.rs"),
            ("a", "../../b.rs", "b.rs"),
        ] {
            assert_eq!(super::joined(directory, relative), path, "{relative}");
        }
    }

    /// Verifies: REQ-CI-616. Technique: boundary values of a name inside
    /// another. Oracle: specification -- libtest's `--skip` without
    /// `--exact` matches a test whose full name holds the word.
    #[test]
    fn a_name_matches_every_test_whose_full_name_holds_it() {
        let inventory = Inventory::read(&tree());
        let matched = |name| {
            inventory
                .matching(name)
                .into_iter()
                .map(|(crate_name, target, test)| format!("{crate_name} {target} {test}"))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            matched("placed"),
            [
                "a-b lib/a_b placed::child::placed_child",
                "a-b lib/a_b placed::placed_one",
            ]
        );
        assert_eq!(matched("at_the_root"), ["a-b lib/a_b at_the_root"]);
        assert_eq!(matched("nothing_of_that_name"), Vec::<String>::new());
    }

    /// The inventory of the files `files`.
    fn read(files: &[(&str, &str)]) -> Inventory {
        let mut tree = Tree::new();
        for (path, text) in files {
            tree.insert(*path, *text);
        }
        Inventory::read(&tree)
    }

    /// The program of crate `krate` and `kind` and `name`.
    fn program(krate: &str, kind: TargetKind, name: &str) -> (String, Target) {
        (krate.to_owned(), target(kind, name))
    }

    /// The tests named, as a set.
    fn named(names: &[&str]) -> Edited {
        Edited::Tests(names.iter().map(|name| (*name).to_owned()).collect())
    }

    /// Verifies: REQ-CI-6110. Technique: equivalence partitioning over
    /// what a change does to a test -- none, its body, an attribute, its
    /// documentation, its whitespace and comments alone, added, removed,
    /// moved to another module, a property's body, a program the base has
    /// not. Oracle: specification -- the tests the change adds or edits
    /// are named by their full names, each once; one edited in its
    /// documentation, whitespace or comments alone, or removed, is not.
    #[test]
    fn the_tests_a_change_adds_or_edits_are_named_and_no_other() {
        let base = read(&[
            (
                "crates/a/src/lib.rs",
                "mod inner;\n/// Verifies: REQ-A-1.\n#[test]\nfn kept() { assert_eq!(1, 1); }\n\
                 #[test]\nfn edited_body() { assert_eq!(1, 1); }\n\
                 #[test]\nfn reformatted() { assert_eq!(1, 1); }\n\
                 #[test]\nfn attributed() {}\n#[test]\nfn removed() {}\n#[test]\nfn moved() {}\n\
                 proptest::proptest! {\n    #[test]\n    fn a_drawn_range_is_edited(x in 0..1) { let _ = x; }\n}\n",
            ),
            ("crates/a/src/inner.rs", "\n"),
        ]);
        let tree = read(&[
            (
                "crates/a/src/lib.rs",
                "mod inner;\n/// Verifies: REQ-A-2. Documented otherwise.\n#[test]\nfn kept() { assert_eq!(1, 1); }\n\
                 #[test]\nfn edited_body() { assert_eq!(1, 2); }\n\
                 // A comment.\n#[test]\nfn reformatted() {\n    assert_eq!(\n        1, // one\n        1\n    );\n}\n\
                 #[test]\n#[should_panic]\nfn attributed() {}\n#[test]\nfn added() {}\n\
                 proptest::proptest! {\n    #[test]\n    fn a_drawn_range_is_edited(x in 0..2) { let _ = x; }\n}\n",
            ),
            ("crates/a/src/inner.rs", "#[test]\nfn moved() {}\n"),
            ("crates/b/tests/new.rs", "#[test]\nfn fresh() {}\n"),
        ]);
        assert_eq!(
            edited(&tree, &base),
            BTreeMap::from([
                (
                    program("a", TargetKind::Lib, "a"),
                    named(&[
                        "added",
                        "attributed",
                        "edited_body",
                        "a_drawn_range_is_edited",
                        "inner::moved",
                    ])
                ),
                (program("b", TargetKind::Test, "new"), named(&["fresh"])),
            ])
        );
        assert_eq!(edited(&tree, &tree), BTreeMap::new());
        assert_eq!(edited(&base, &base), BTreeMap::new());
    }

    /// Verifies: REQ-CI-6110. Technique: equivalence partitioning over
    /// what a change does to a token stream -- whitespace, a comment,
    /// documentation inner and outer, a mark joined or apart, a literal.
    /// Oracle: specification -- the Rust Reference's tokens: whitespace,
    /// comments and documentation count for nothing, every token and
    /// whether a mark is joined to the next do (`a && b` is no `a & &b`),
    /// and a `#` that begins no attribute is a token as any other.
    #[test]
    fn a_fingerprint_counts_the_tokens_and_nothing_else() {
        let of = |text: &str| fingerprinted(crate::flat::Tokens::lexed(text).stream());
        let plain = of("fn a() { b && c }");
        assert_eq!(
            of(
                "/// Said.\n#[doc = \"more\"]\nfn a() {\n    //! Inner.\n    b /* c */ && c // d\n}"
            ),
            plain
        );
        assert_ne!(of("fn a() { b & &c }"), plain);
        assert_ne!(of("fn a() { b && d }"), plain);
        assert_ne!(of("fn a() { (b && c) }"), plain);
        assert_ne!(of("fn a() { \"b\" }"), of("fn a() { \"b \" }"));
        assert_ne!(of("#[ignore]\nfn a() { b && c }"), plain);
        // A `#` that begins no attribute is a token as any other.
        assert_ne!(of("fn a() { # b && c }"), plain);
        assert_ne!(of("fn a() { #(doc) b && c }"), plain);
        assert_ne!(
            of("fn a() { #(doc) b && c }"),
            of("fn a() { #[doc] b && c }")
        );
        assert_eq!(
            of("//! Inner.\n/// Said.\n#[ignore]\nfn a() { b && (c) [\"d\"] r#e }"),
            of("#[ignore]\nfn a() { b && (c) [\"d\"] r#e }")
        );
    }

    /// The inventories of a base and of a change of programs of
    /// `harness = false`: crate `w`'s window tests, named by `Test::new`,
    /// `Test::ignored` and `Trial::test` in a module of their own, two
    /// programs of trials named by no literal, one of no call at all, and
    /// a library of neither.
    fn trial_inventories() -> (Inventory, Inventory) {
        trial_inventories_read(Inventory::read)
    }

    /// [`trial_inventories`], each tree read by `reading`.
    fn trial_inventories_read(reading: fn(&Tree) -> Inventory) -> (Inventory, Inventory) {
        let editing_file = |editing: &str| -> (&'static str, String) {
            ("crates/w/tests/window/editing.rs", editing.to_owned())
        };
        let shared = [
            (
                "crates/w/tests/window.rs",
                "#[path = \"window/editing.rs\"]\nmod editing;\nfn main() { run(editing::tests()); }\n",
            ),
            ("crates/w/src/lib.rs", "pub fn f() {}\n"),
            (
                "crates/w/tests/cases.rs",
                "//! The program of the cases, \"documented\".\n// The cases.\n\
                 fn main() { for (name, case) in CASES { Trial::test(name, *case); } }\n\
                 const CASES: &[(&str, fn())] = &[(\"one\", one)];\nfn one() {}\n",
            ),
            (
                "crates/w/tests/table.rs",
                "fn main() { for name in [\"a\"] { Trial::test(name, || {}); } }\n",
            ),
            (
                "crates/w/tests/wrapped.rs",
                "fn main() { run(vec![test(\"wrapped\", wrapped), test(\"unwrapped\", unwrapped)]); }\n\
                 pub(crate) const fn test(name: &'static str, body: fn()) -> Test {\n    \
                 Test::new(name, body)\n}\nfn wrapped() { assert!(true); }\nfn unwrapped() {}\n",
            ),
            (
                "crates/w/tests/valued.rs",
                "const TESTS: &[Test] = &[\n    Test { name: \"valued\", body: valued },\n    \
                 Test { name: \"unvalued\", body: unvalued },\n];\nfn main() { run(TESTS); }\n\
                 fn valued() {}\nfn unvalued() {}\npub struct Test {\n    name: &'static str,\n    body: fn(),\n}\n",
            ),
        ];
        let calls = "pub fn tests() -> Vec<Test> {\n    vec![\n        \
                     Test::new(\"kept\", kept),\n        \
                     Test::new(\"body_edited\", crate::editing::body_edited),\n        \
                     Test::new(\"call_edited\", call_edited),\n        \
                     Test::new(\"reformatted\", reformatted),\n        \
                     Test::ignored(\"ignored_one\", \"an oracle\", ignored_one),\n        \
                     Trial::test(\"closure\", || { assert!(true) }),\n    ]\n}\n";
        let base_editing = format!(
            "{calls}fn kept() {{}}\nfn body_edited() {{ assert_eq!(1, 1); }}\nfn call_edited() {{}}\n\
             fn other() {{}}\nfn reformatted() {{ assert_eq!(1, 1); }}\nfn ignored_one() {{}}\n"
        );
        let tree_editing = format!(
            "{}fn kept() {{}}\nfn body_edited() {{ assert_eq!(1, 2); }}\nfn call_edited() {{}}\n\
             fn other() {{}}\n/// Reformatted.\nfn reformatted() {{\n    assert_eq!(1, 1); // the same\n}}\n\
             fn ignored_one() {{}}\nfn added() {{}}\n",
            calls
                .replace(
                    "Test::new(\"call_edited\", call_edited)",
                    "Test::new(\"call_edited\", other)"
                )
                .replace("assert!(true)", "assert!(false)")
                .replace("    ]\n", "        Test::new(\"added\", added),\n    ]\n")
        );
        let files = |editing: &str, more: &[(&'static str, &'static str)]| {
            let mut files: Vec<(&str, String)> = shared
                .iter()
                .map(|(path, text)| (*path, (*text).to_owned()))
                .collect();
            files.push(editing_file(editing));
            files.extend(more.iter().map(|(path, text)| (*path, (*text).to_owned())));
            files
        };
        let inventory = |files: &[(&str, String)]| {
            let mut tree = Tree::new();
            for (path, text) in files {
                tree.insert(*path, text.as_str());
            }
            reading(&tree)
        };
        let base = inventory(&files(&base_editing, &[]));
        let mut tree_files = files(
            &tree_editing,
            &[("crates/w/tests/plain.rs", "fn main() { checked(); }\n")],
        );
        for (path, text) in &mut tree_files {
            match *path {
                "crates/w/tests/cases.rs" => *text = text.replace("The cases.", "Every case."),
                "crates/w/tests/table.rs" => *text = text.replace("[\"a\"]", "[\"a\", \"b\"]"),
                "crates/w/src/lib.rs" => *text = "pub fn g() {}\n".to_owned(),
                "crates/w/tests/wrapped.rs" => {
                    *text = text.replace("assert!(true)", "assert!(false)");
                }
                "crates/w/tests/valued.rs" => {
                    *text = text.replace("fn valued() {}", "fn valued() { let _ = 1; }");
                }
                _ => {}
            }
        }
        (base, inventory(&tree_files))
    }

    /// Verifies: REQ-CI-6110. Technique: equivalence partitioning over a
    /// trial of `harness = false` -- its call and its function unchanged,
    /// its function's body edited, its call naming another function, its
    /// function only reformatted, added, a closure edited, ignored, named
    /// through a function that hands its name on, named by a value of
    /// `Test { name, body }` -- and over programs whose trials are not all
    /// named: by a computed name, by no call at all, edited or in a comment
    /// alone, and a library of neither. Oracle: specification -- a trial is
    /// named where its `Test::new`, `Test::ignored`, `Trial::test` or
    /// forwarding call, or its value, or the function it names, is new or
    /// changed; a program whose trials are not all named is repeated whole
    /// where its files' tokens changed, and not otherwise.
    #[test]
    fn a_trial_is_named_where_its_call_or_its_function_changed() {
        let (base, tree) = trial_inventories();
        let window = program("w", TargetKind::Test, "window");
        assert_eq!(
            edited(&tree, &base),
            BTreeMap::from([
                (
                    window.clone(),
                    named(&["added", "body_edited", "call_edited", "closure"])
                ),
                (program("w", TargetKind::Test, "plain"), Edited::Whole),
                (program("w", TargetKind::Test, "table"), Edited::Whole),
                (program("w", TargetKind::Test, "valued"), named(&["valued"])),
                (
                    program("w", TargetKind::Test, "wrapped"),
                    named(&["wrapped"])
                ),
            ])
        );
        assert_eq!(edited(&tree, &tree), BTreeMap::new());
        let trials = &tree.trials[&window];
        assert_eq!(
            trials.named.keys().map(String::as_str).collect::<Vec<_>>(),
            [
                "added",
                "body_edited",
                "call_edited",
                "closure",
                "ignored_one",
                "kept",
                "reformatted"
            ]
        );
        assert!(!trials.unnamed);
        assert!(
            tree.test(&window, "ignored_one")
                .is_some_and(|test| test.ignored)
        );
        assert!(tree.test(&window, "kept").is_some_and(|test| !test.ignored));
        assert!(tree.trials[&program("w", TargetKind::Test, "cases")].unnamed);
        // The literals a computed name is made of, where some trial's name
        // is computed: its files' strings, never a comment or documentation;
        // none otherwise.
        assert_eq!(
            tree.trials[&program("w", TargetKind::Test, "cases")].literals,
            BTreeSet::from(["one".to_owned()])
        );
        assert_eq!(
            tree.trials[&program("w", TargetKind::Test, "table")].literals,
            BTreeSet::from(["a".to_owned(), "b".to_owned()])
        );
        assert_eq!(trials.literals, BTreeSet::new());
        for named in ["wrapped", "valued"] {
            let trials = &tree.trials[&program("w", TargetKind::Test, named)];
            assert!(!trials.unnamed, "{named}");
            assert_eq!(trials.named.len(), 2, "{named}");
        }
        assert!(!tree.trials[&program("w", TargetKind::Lib, "w")].unnamed);
    }

    /// Verifies: REQ-CI-616. Technique: equivalence partitioning over a
    /// trace line's forms. Oracle: specification -- 0259 §2's grammar.
    #[test]
    fn a_trace_line_s_ids_end_at_the_first_character_that_continues_none() {
        assert_eq!(
            verified("A test.\n\nVerifies: REQ-CI-24. Technique: x, y. Oracle: z."),
            ["REQ-CI-24"]
        );
        assert_eq!(
            verified(" Verifies: R22.35, STD-SEC-32, SC-2 Technique: x"),
            ["R22.35", "STD-SEC-32", "SC-2"]
        );
        assert_eq!(verified("Verifies:  . Technique"), Vec::<String>::new());
        assert_eq!(verified("verifies nothing"), Vec::<String>::new());
    }

    /// Verifies: REQ-CI-461. Technique: syntax (a trace on one line, one
    /// wrapped over three, an item's remark in parentheses and after
    /// dashes, the technique written with a space, a list that ends the
    /// documentation, one in the paragraph after the trace, and no trace).
    /// Oracle: specification -- §7a rule 4's form, rule 6's words.
    #[test]
    fn a_trace_s_techniques_are_read_over_the_lines_it_is_wrapped_over() {
        let said = |documentation: &str| {
            let trace = traced(documentation);
            (trace.ids, trace.techniques)
        };
        assert_eq!(
            said(
                " A test.\n\n Verifies: REQ-A-1. Technique: partition, fault-injection. Oracle: x."
            ),
            (
                vec!["REQ-A-1".to_owned()],
                vec!["partition".to_owned(), "fault-injection".to_owned()]
            )
        );
        assert_eq!(
            said(
                " Verifies: REQ-A-1,\n REQ-A-2. Technique: boundary,\n fault-injection (a list \
                 cut, and\n a list whole). Oracle: specification.\n\n Technique: property."
            ),
            (
                vec!["REQ-A-1".to_owned(), "REQ-A-2".to_owned()],
                vec![
                    "boundary".to_owned(),
                    "fault-injection".to_owned(),
                    "and".to_owned()
                ]
            )
        );
        assert_eq!(
            said(" Verifies: REQ-A-1. Technique: fault-injection -- a volume cut"),
            (
                vec!["REQ-A-1".to_owned()],
                vec!["fault-injection".to_owned()]
            )
        );
        assert_eq!(
            said(" Verifies: REQ-A-1. Technique: fault injection."),
            (vec!["REQ-A-1".to_owned()], vec!["fault".to_owned()])
        );
        assert_eq!(
            said(" Verifies: REQ-A-1. Oracle: x.\n\n Technique: fault-injection."),
            (vec!["REQ-A-1".to_owned()], Vec::new())
        );
        assert_eq!(
            said(" Technique: fault-injection."),
            (Vec::new(), Vec::new())
        );
    }

    /// Verifies: REQ-CI-6110. Technique: equivalence partitioning over the
    /// shapes the trial scanner meets in a program's tokens -- a
    /// function's parameters behind generics that hold an `->`, a
    /// signature of no parameters, a function pointer's type, a function
    /// declared without a body, an index of a path that names a trial's
    /// function, a call of a path that names no trial, a trial's value by field shorthand and
    /// with a base, a body that is no path, an invisible group. Oracle: the
    /// Rust Reference's grammar of functions, struct expressions and
    /// paths -- each read as what it is, none taken for a trial or a
    /// function it is not.
    #[test]
    fn the_scanner_reads_each_shape_by_its_grammar() {
        let lexed = |text: &str| text.parse::<TokenStream>().expect("tokens");
        let read = |text: &str| crate::flat::Tokens::of(text, lexed(text)).expect("counts");
        let (generic, call, path) = (
            read("<F: Fn() -> u8, T: Into<String>>(name: T, mut body: F)"),
            read("run()"),
            read("tests::run"),
        );
        assert_eq!(
            parameters(&generic.stream().into_iter().collect::<Vec<_>>()),
            [Some("name".to_owned()), Some("body".to_owned())]
        );
        assert_eq!(parameters(&[]), Vec::<Option<String>>::new());
        assert_eq!(
            path_end(&call.stream().into_iter().collect::<Vec<_>>()),
            None
        );
        assert_eq!(
            path_end(&path.stream().into_iter().collect::<Vec<_>>()),
            Some("run".to_owned())
        );
        let mut scan = Scan {
            fingerprints: true,
            ..Scan::default()
        };
        scanned(
            read(
                "type F = fn(u8);\ntrait T { fn declared(); }\nconst C: u8 = Test::new[0];\n\
                 fn make(name: &str) -> Test { Test { name, body: run, ..Test::default() } }",
            )
            .stream(),
            None,
            &mut scan,
        );
        assert_eq!(
            scan.functions.keys().collect::<Vec<_>>(),
            ["declared", "make"]
        );
        assert_eq!(
            scan.calls
                .iter()
                .map(|(call, within)| (
                    call.name.clone(),
                    call.named_by.clone(),
                    call.body.clone(),
                    within.as_ref().map(|(function, _)| function.clone())
                ))
                .collect::<Vec<_>>(),
            [(
                None,
                Some("name".to_owned()),
                Some("run".to_owned()),
                Some("make".to_owned())
            )]
        );
        let invisible = |delimiter| {
            let grouped = TokenStream::from(TokenTree::Group(Group::new(delimiter, lexed("a"))));
            fingerprinted(
                crate::flat::Tokens::of("a", grouped)
                    .expect("counts")
                    .stream(),
            )
        };
        assert_ne!(
            invisible(Delimiter::None),
            invisible(Delimiter::Parenthesis)
        );
        assert_ne!(invisible(Delimiter::None), invisible(Delimiter::Bracket));
    }

    /// Verifies: REQ-CI-6110. Technique: fault injection -- a forwarder
    /// called with a name that is no literal, beside a mention of it that
    /// is no call and a call after a group; a program's file the tree does
    /// not hold. Oracle: specification -- a trial whose name the scanner
    /// cannot read makes its program unnamed, which then runs whole; a
    /// file the tree lacks is passed over, a program of no trial call is
    /// unnamed.
    #[test]
    fn a_trial_named_by_no_literal_runs_its_program_whole() {
        let mut tree = Tree::new();
        tree.insert(
            "crates/w/tests/forwarded.rs",
            "fn make(name: &str) -> Test { Test { name, body: run } }\n\
             fn main() { let made = make; [] make(\"literal\"); main(); make(format!(\"x\")); }\n",
        );
        let forwarded = trials(
            &tree,
            &BTreeSet::from(["crates/w/tests/forwarded.rs".to_owned()]),
            TargetKind::Test,
            Reading::Whole,
        );
        assert!(forwarded.unnamed);
        assert_eq!(
            forwarded
                .named
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["literal"]
        );
        let gone = trials(
            &tree,
            &BTreeSet::from(["crates/w/tests/gone.rs".to_owned()]),
            TargetKind::Test,
            Reading::Whole,
        );
        assert!(gone.unnamed);
        assert_eq!(gone.named.len(), 0);
    }
}
