// SPDX-License-Identifier: Apache-2.0

//! Which Rust files of the workspace's crates are test code: the one
//! predicate every rule that tells a crate's tests from its product asks
//! (decision 0200; the architecture review of 2026-12-22, round 6, which
//! found six implementations of it disagreeing on four cases).
//!
//! A file is test code where the compiler compiles it only into a test:
//!
//! - it lies under a crate's `tests/`, `benches/` or `examples/`, beside
//!   `src/`, where Cargo finds its test targets;
//! - it says so of itself, an inner `#![cfg(test)]` -- any `cfg` whose
//!   predicate holds only in a test build -- before its first item;
//! - or every module declaration that takes it into a crate passes such a
//!   `cfg` on the way: on the `mod` item itself (`#[cfg(test)] mod tests;`
//!   takes `tests.rs`), on an inline module around it, or in a file that is
//!   test code itself.
//!
//! The module graph is read as the compiler resolves it: `mod name;` in a
//! crate root, a `mod.rs` or a file a `#[path]` named takes `name.rs` or
//! `name/mod.rs` beside it, any other file's from the directory of its own
//! name, and an inline module adds its name to the directory; `#[path]` is
//! joined to the file's directory, or within inline modules to theirs. A
//! directory's name decides nothing: a module under `src/tests/` that a
//! crate declares without a test's `cfg` is its product like any other.
//! A file no declaration takes, or one a `cfg` takes into its product on
//! one path and into its tests on another, is the product's: a rule reads
//! it as the product's, the stricter reading. `#[cfg(any(test, feature =
//! "..."))]` is the product's too, being compiled into it with the feature.
//!
//! What a file holds is read by the rules themselves: an item under
//! `#[test]` or a test's `cfg` within the product's file is a test's
//! ([`syntax::is_test`](crate::syntax)).
//!
//! The same graph says under which of a crate's features a test function
//! of its `src/` is compiled ([`TestCode::gated_tests`]): those every way
//! to it requires -- a `cfg` on the `mod` that takes its file, on an
//! inline module around it, on the function itself, or a file's own
//! `#![cfg]` -- as `feature = "..."`, alone or in `all(...)`. A test
//! behind a feature is run only by a stage that turns the feature on
//! (CONTRIBUTING §10, "A feature that gates tests runs them in a named
//! stage"; archreview-r29 R29-9, r49 R49-8: `atomos-wayland`'s `harness`
//! held 17 tests no stage ran).
//!
//! And the same reading says which modules lie at the top of a crate
//! root's graph ([`tops`]): those the root declares, inline or taking a
//! file, by which a test program's listing names its tests
//! (`real_world::...`). It is asked of one root at a time -- a test
//! target's, as Cargo names it -- and reads that root alone, a crate root
//! whose `mod name;` takes `name.rs` or `name/mod.rs` beside it, and of a
//! module's file only its own `#![cfg]`s ([`own_features`]).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use crate::Tree;
use crate::flat::{Delimiter, Stream, Token};
use crate::syntax::{self, is_punct, within_crate};
use crate::unsafety::attribute;

/// Where the workspace's crates are.
pub(crate) const CRATES: &str = "crates/";

/// The test code of a tree's crates, read once from its module graph.
#[derive(Debug, Clone, Default)]
pub(crate) struct TestCode {
    /// Every Rust file of the crates that is test code.
    test: BTreeSet<String>,
    /// Every file of a crate's `src/` that holds a test function compiled
    /// only with features, each with the sets of features its tests need.
    gated: BTreeMap<String, BTreeSet<BTreeSet<String>>>,
    /// The crate roots whose module graph holds each file of `gated`.
    roots: BTreeMap<String, BTreeSet<String>>,
}

/// A module at the top of a crate root's module graph: one the root
/// declares ([`tops`]).
#[derive(Debug)]
pub(crate) struct Top {
    /// Its name.
    pub(crate) name: String,
    /// The features the `cfg`s on its declaration require.
    pub(crate) features: BTreeSet<String>,
    /// The file `mod name;` takes; none for an inline module.
    pub(crate) file: Option<String>,
}

impl TestCode {
    /// The test code of the crates `tree` holds, read once in a run of the
    /// rules however many of them ask ([`syntax::derived`]).
    pub(crate) fn of(tree: &Tree) -> Arc<Self> {
        syntax::derived(tree, Self::read)
    }

    /// The test code of the crates `tree` holds, read from its module
    /// graph.
    fn read(tree: &Tree) -> Self {
        let files: BTreeSet<&str> = tree
            .under(&[CRATES])
            .map(|(path, _)| path)
            .filter(|path| syntax::is_rust(path))
            .collect();
        let mut test: BTreeSet<String> = BTreeSet::new();
        let mut read: Vec<(&str, Read)> = Vec::new();
        for (path, bytes) in tree.under(&[CRATES]) {
            if !syntax::is_rust(path) {
                continue;
            }
            if is_beside_the_source(path) {
                test.insert(path.to_owned());
                continue;
            }
            // A file that does not lex is no test code: the rule that
            // reads it says it cannot.
            let Ok((_, tokens)) = syntax::lexed(path, bytes, "") else {
                continue;
            };
            let found = Read::of(tokens.stream());
            if found.whole {
                test.insert(path.to_owned());
            }
            read.push((path, found));
        }
        // The files a `#[path]` takes, whose own modules are beside them.
        let named: BTreeSet<String> = read
            .iter()
            .flat_map(|(path, found)| {
                found
                    .declared
                    .iter()
                    .filter(|declared| declared.named.is_some())
                    .flat_map(|declared| {
                        declared.targets(path, false, |candidate| files.contains(candidate))
                    })
            })
            .collect();
        // Each file a declaration takes, with every declaration of it:
        // the file that declares it, whether a test's `cfg` is passed, and
        // the features its `cfg`s require on the way.
        let mut declarations: Declarations<'_> = BTreeMap::new();
        for (path, found) in &read {
            let beside = named.contains(*path);
            for declared in &found.declared {
                for target in declared.targets(path, beside, |candidate| files.contains(candidate))
                {
                    declarations.entry(target).or_default().push((
                        path,
                        declared.gated,
                        &declared.features,
                    ));
                }
            }
        }
        // Test code is closed under declaration: a file every declaration
        // of which passes a test's `cfg`, or comes from test code, is test
        // code -- to the fixed point, each round adding to the set.
        loop {
            let more: Vec<String> = declarations
                .iter()
                .filter(|(target, _)| !test.contains(*target))
                .filter(|(_, by)| {
                    by.iter()
                        .all(|(parent, gated, _)| *gated || test.contains(*parent))
                })
                .map(|(target, _)| target.clone())
                .collect();
            if more.is_empty() {
                break;
            }
            test.extend(more);
        }
        let own: BTreeMap<&str, &BTreeSet<String>> = read
            .iter()
            .map(|(path, found)| (*path, &found.own))
            .collect();
        let mut required: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut gated: BTreeMap<String, BTreeSet<BTreeSet<String>>> = BTreeMap::new();
        let mut roots: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (path, found) in &read {
            if found.tests.is_empty() || is_beside_the_source(path) {
                continue;
            }
            let file = features_of(path, &declarations, &own, &mut required, 0);
            for test in &found.tests {
                let needs: BTreeSet<String> = file.union(test).cloned().collect();
                if !needs.is_empty() {
                    gated.entry((*path).to_owned()).or_default().insert(needs);
                    roots.insert((*path).to_owned(), roots_of(path, &declarations, 0));
                }
            }
        }
        Self { test, gated, roots }
    }

    /// The crate roots -- `src/lib.rs`, `src/main.rs`, a program of
    /// `src/bin/` -- whose module graph holds the file at `path`, one of
    /// [`Self::gated_tests`]: the target whose test build compiles its
    /// tests.
    pub(crate) fn roots(&self, path: &str) -> BTreeSet<String> {
        self.roots.get(path).cloned().unwrap_or_default()
    }

    /// Every file of a crate's `src/` that holds a test function compiled
    /// only with some of the crate's features, each with every set of
    /// features one of its tests needs.
    pub(crate) fn gated_tests(&self) -> &BTreeMap<String, BTreeSet<BTreeSet<String>>> {
        &self.gated
    }

    /// Whether the file at `path` is test code.
    pub(crate) fn is_test_code(&self, path: &str) -> bool {
        self.test.contains(path)
    }

    /// Whether the file at `path` is a crate's product: Rust under its
    /// `src/`, or its build script, and no test code.
    pub(crate) fn is_product(&self, path: &str) -> bool {
        syntax::is_production(path) && !self.is_test_code(path)
    }
}

/// Each file a declaration takes, with every declaration of it: the file
/// that declares it, whether a test's `cfg` is passed on the way, and the
/// features the way requires.
type Declarations<'a> = BTreeMap<String, Vec<(&'a str, bool, &'a BTreeSet<String>)>>;

/// The deepest module graph a crate's way to a file is followed through:
/// past it, a cycle of `#[path]`s is cut.
const DEEPEST: usize = 64;

/// The features every way to the file at `path` requires, from the crate
/// root down (`required` remembers each file's): its own `#![cfg]`'s, and
/// those each way requires that all ways do. A file no declaration takes --
/// a crate root -- requires its own alone.
fn features_of(
    path: &str,
    declarations: &Declarations<'_>,
    own: &BTreeMap<&str, &BTreeSet<String>>,
    required: &mut BTreeMap<String, BTreeSet<String>>,
    depth: usize,
) -> BTreeSet<String> {
    if let Some(known) = required.get(path) {
        return known.clone();
    }
    let mut features: BTreeSet<String> = own.get(path).map_or_default(|own| (*own).clone());
    if depth < DEEPEST
        && let Some(ways) = declarations.get(path)
    {
        let mut common: Option<BTreeSet<String>> = None;
        for (parent, _, way) in ways {
            let mut needs = features_of(parent, declarations, own, required, depth + 1);
            needs.extend(way.iter().cloned());
            common = Some(match common {
                Some(common) => common.intersection(&needs).cloned().collect(),
                None => needs,
            });
        }
        features.extend(common.unwrap_or_default());
    }
    required.insert(path.to_owned(), features.clone());
    features
}

/// The files no declaration takes that a way of declarations leads from
/// to the file at `path` -- itself where none takes it: the crate roots
/// whose module graph holds it. Past [`DEEPEST`], a cycle of `#[path]`s is
/// cut, and the way leads to none.
fn roots_of(path: &str, declarations: &Declarations<'_>, depth: usize) -> BTreeSet<String> {
    match declarations.get(path) {
        None => BTreeSet::from([path.to_owned()]),
        Some(_) if depth >= DEEPEST => BTreeSet::new(),
        Some(ways) => ways
            .iter()
            .flat_map(|(parent, _, _)| roots_of(parent, declarations, depth + 1))
            .collect(),
    }
}

/// The modules at the top of the module graph whose crate root is the
/// file at `root` of `tree` -- a test target's, as Cargo names its root --
/// each the root declares, inline or by `mod name;` with the file that
/// takes as the compiler resolves it, and the features the `cfg`s on the
/// declaration require; none where the tree holds no such file, or it does
/// not lex.
pub(crate) fn tops(tree: &Tree, root: &str) -> Vec<Top> {
    let Some(Ok((_, tokens))) = tree.file(root).map(|bytes| syntax::lexed(root, bytes, "")) else {
        return Vec::new();
    };
    let found = Read::of(tokens.stream());
    let inline = found.inline.iter().map(|(name, features)| Top {
        name: name.clone(),
        features: features.clone(),
        file: None,
    });
    // A crate root's modules lie beside it, as a file's a `#[path]` takes.
    let declared = found
        .declared
        .iter()
        .filter(|declared| declared.within.is_empty())
        .flat_map(|declared| {
            declared
                .targets(root, true, |candidate| tree.file(candidate).is_some())
                .into_iter()
                .map(|file| Top {
                    name: declared.name.clone(),
                    features: declared.features.clone(),
                    file: Some(file),
                })
        });
    inline.chain(declared).collect()
}

/// Where each Rust file of the crates' `tests/` in `tree` lies in the
/// module graph of the test targets that take it, as the compiler resolves
/// it, a `#[path]` among the ways (`#[path = "qemu/floor.rs"] mod floor;`):
/// each target's unit -- its root's path without `.rs`, or the directory
/// of its `main.rs` -- with the file's modules within it, by the target's
/// root first. A file two targets take, a module they share
/// (`tests/common/`), is said with each; a file no target takes, with
/// none. A file that does not lex declares nothing; a file is placed in a
/// target once, so a cycle of `#[path]`s is cut where it would take a file
/// again.
pub(crate) fn test_modules(tree: &Tree) -> BTreeMap<String, Vec<(&str, Vec<String>)>> {
    let mut placed: BTreeMap<String, Vec<(&str, Vec<String>)>> = BTreeMap::new();
    for (root, _) in tree.under(&[CRATES]) {
        let Some(unit) = test_target_unit(root) else {
            continue;
        };
        // The root's modules lie beside it, as a file's a `#[path]` takes.
        let mut open: Vec<(String, Vec<String>, bool)> = vec![(root.to_owned(), Vec::new(), true)];
        while let Some((file, module, beside)) = open.pop() {
            let taken_by = placed.entry(file.clone()).or_default();
            if taken_by.iter().any(|(taken, _)| *taken == unit) {
                continue;
            }
            taken_by.push((unit, module.clone()));
            let Some(Ok((_, tokens))) = tree
                .file(&file)
                .map(|bytes| syntax::lexed(&file, bytes, ""))
            else {
                continue;
            };
            for declared in Read::of(tokens.stream()).declared {
                for target in
                    declared.targets(&file, beside, |candidate| tree.file(candidate).is_some())
                {
                    let mut within = module.clone();
                    within.extend(declared.within.iter().cloned());
                    within.push(declared.name.clone());
                    open.push((target, within, declared.named.is_some()));
                }
            }
        }
    }
    placed
}

/// The unit of the test target whose root is the file at `path`: a file
/// of a crate's `tests/`, flat or in its place
/// ([`crate::domains::in_crate`]), its path without `.rs`, or a
/// directory's `main.rs` there, the directory -- Cargo's targets; none for
/// any other file.
pub(crate) fn test_target_unit(path: &str) -> Option<&str> {
    let target = crate::domains::in_crate(path)?
        .within
        .strip_prefix("tests/")?;
    match target.split('/').collect::<Vec<_>>().as_slice() {
        [_] => path.strip_suffix(".rs"),
        [_, "main.rs"] => path.strip_suffix("/main.rs"),
        _ => None,
    }
}

/// The features the file at `path`, holding `bytes`, requires of itself by
/// the `#![cfg]`s before its first item; none for a file that does not
/// lex, which the rule that reads it says.
pub(crate) fn own_features(path: &str, bytes: &[u8]) -> BTreeSet<String> {
    syntax::lexed(path, bytes, "").map_or_else(
        |_| BTreeSet::new(),
        |(_, tokens)| head(&tokens.stream().into_iter().collect::<Vec<_>>()).1,
    )
}

/// What the inner attributes before the first item of `file`, its tokens,
/// say of it: whether one makes the whole file a test's, and the features
/// its `#![cfg]`s require.
fn head(file: &[Token<'_>]) -> (bool, BTreeSet<String>) {
    let mut whole = false;
    let mut own = BTreeSet::new();
    let mut at = 0;
    while let Some((true, body)) = attribute(file, at) {
        whole |= syntax::is_test_condition_attribute(&body);
        own.extend(syntax::required_features(&body));
        at += 3;
    }
    (whole, own)
}

/// Whether `path` lies in a crate's `tests/`, `benches/` or `examples/`.
pub(crate) fn is_beside_the_source(path: &str) -> bool {
    path.starts_with(CRATES)
        && ["tests/", "benches/", "examples/"]
            .iter()
            .any(|tests| within_crate(path).starts_with(tests))
}

/// What a file says of its modules.
#[derive(Debug, Default)]
struct Read {
    /// Whether an inner attribute makes the whole file a test's.
    whole: bool,
    /// The features its inner `#![cfg]` requires of the whole file.
    own: BTreeSet<String>,
    /// Every `mod name;` it declares.
    declared: Vec<Declared>,
    /// For each test function it holds, the features the `cfg`s within
    /// the file require of it: on it and on the inline modules around it.
    tests: Vec<BTreeSet<String>>,
    /// The inline modules at its top, each with the features the `cfg`s on
    /// it require.
    inline: Vec<(String, BTreeSet<String>)>,
}

/// A module a file declares, `mod name;`.
#[derive(Debug)]
struct Declared {
    /// Its name.
    name: String,
    /// The path its `#[path = "..."]` names.
    named: Option<String>,
    /// The inline modules it is declared within, outermost first.
    within: Vec<String>,
    /// Whether a test's `cfg` is passed on the way to it: on it, or on an
    /// inline module around it.
    gated: bool,
    /// The features the `cfg`s on the way to it require: on it, and on
    /// the inline modules around it.
    features: BTreeSet<String>,
}

impl Declared {
    /// The files the declaration in the file at `path` takes: where the
    /// compiler looks, as it would, each that `holds` says the tree holds.
    /// `beside` says the file was taken by a `#[path]` itself, which puts
    /// its own modules beside it.
    fn targets(&self, path: &str, beside: bool, holds: impl Fn(&str) -> bool) -> Vec<String> {
        let (directory, file) = path.rsplit_once('/').unwrap_or(("", path));
        let stem = file.strip_suffix(".rs").unwrap_or(file);
        let owns_its_directory = beside
            || matches!(file, "mod.rs" | "lib.rs" | "main.rs" | "build.rs")
            || directory.ends_with("/src/bin");
        let mut inline: Vec<&str> = vec![directory];
        if !owns_its_directory && (!self.within.is_empty() || self.named.is_none()) {
            inline.push(stem);
        }
        inline.extend(self.within.iter().map(String::as_str));
        let base = inline
            .into_iter()
            .filter(|segment| !segment.is_empty())
            .collect::<Vec<_>>()
            .join("/");
        let candidates = match &self.named {
            Some(named) => joined(&base, named).into_iter().collect(),
            None => vec![
                format!("{base}/{}.rs", self.name),
                format!("{base}/{}/mod.rs", self.name),
            ],
        };
        candidates
            .into_iter()
            .filter(|candidate| holds(candidate.as_str()))
            .collect()
    }
}

/// `target`, a path written in a file of `directory`, as the compiler
/// joins it; none for an absolute one or one that climbs above the root.
fn joined(directory: &str, target: &str) -> Option<String> {
    if target.starts_with('/') {
        return None;
    }
    let mut segments: Vec<&str> = directory
        .split('/')
        .filter(|part| !part.is_empty())
        .collect();
    for segment in target.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                segments.pop()?;
            }
            name => segments.push(name),
        }
    }
    Some(segments.join("/"))
}

impl Read {
    /// What the tokens of a file, read flat, say of its modules, read
    /// without recursing into anything but inline modules, and those from a
    /// stack.
    fn of(tokens: Stream<'_>) -> Self {
        let mut read = Self::default();
        let file: Vec<Token<'_>> = tokens.into_iter().collect();
        (read.whole, read.own) = head(&file);
        let mut open: Vec<Open<'_>> = vec![(file, Vec::new(), false, BTreeSet::new())];
        while let Some((stream, within, gated, features)) = open.pop() {
            let mut pending: Vec<Vec<Token<'_>>> = Vec::new();
            let mut at = 0;
            while at < stream.len() {
                if let Some((inner, body)) = attribute(&stream, at) {
                    if !inner {
                        pending.push(body);
                    }
                    at += if inner { 3 } else { 2 };
                    continue;
                }
                match &stream[at] {
                    Token::Ident(word) if word == "pub" => {
                        at += 1;
                        if matches!(stream.get(at), Some(Token::Group(group)) if group.delimiter() == Delimiter::Parenthesis)
                        {
                            at += 1;
                        }
                    }
                    Token::Ident(word) if word == "mod" => {
                        let Some(Token::Ident(name)) = stream.get(at + 1) else {
                            pending.clear();
                            at += 1;
                            continue;
                        };
                        let name = name.as_str();
                        let name = name.strip_prefix("r#").unwrap_or(name).to_owned();
                        let here = gated
                            || pending
                                .iter()
                                .any(|body| syntax::is_test_condition_attribute(body));
                        let needs = required(&features, &pending);
                        match stream.get(at + 2) {
                            Some(Token::Group(group)) if group.delimiter() == Delimiter::Brace => {
                                if within.is_empty() {
                                    read.inline.push((name.clone(), needs.clone()));
                                }
                                let mut inner = within.clone();
                                inner.push(name);
                                open.push((
                                    group.stream().into_iter().collect(),
                                    inner,
                                    here,
                                    needs,
                                ));
                            }
                            next if is_punct(next, ';') => read.declared.push(Declared {
                                name,
                                named: pending.iter().find_map(|body| path_named(body)),
                                within: within.clone(),
                                gated: here,
                                features: needs,
                            }),
                            _ => {}
                        }
                        pending.clear();
                        at += 3;
                    }
                    _ => {
                        // An item begins: a test function where one of its
                        // attributes makes it one.
                        if pending
                            .iter()
                            .any(|body| syntax::is_test_function_attribute(body))
                        {
                            read.tests.push(required(&features, &pending));
                        }
                        pending.clear();
                        at += 1;
                    }
                }
            }
        }
        read
    }
}

/// A token stream still to read: its tokens, the inline modules it is
/// within, whether a test's `cfg` was passed on the way, and the features
/// the way requires.
type Open<'a> = (Vec<Token<'a>>, Vec<String>, bool, BTreeSet<String>);

/// `features`, and those the `cfg`s among the attributes `pending` require.
fn required(features: &BTreeSet<String>, pending: &[Vec<Token<'_>>]) -> BTreeSet<String> {
    let mut needs = features.clone();
    for body in pending {
        needs.extend(syntax::required_features(body));
    }
    needs
}

/// The path `body`, an attribute's tokens, names, where it is `path = "..."`:
/// the word, `=` and one string literal, what syn reads as a name and its
/// value that is a string -- any other value is an expression of more
/// tokens than the literal, or none.
fn path_named(body: &[Token<'_>]) -> Option<String> {
    match body {
        [
            Token::Ident(name),
            Token::Punct(equals),
            Token::Literal(text),
        ] if name == "path" && equals.as_char() == '=' => text.value().map(str::to_owned),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::TestCode;
    use crate::Tree;

    /// A tree of `files`, each a path and its text.
    fn tree(files: &[(&str, &str)]) -> Tree {
        let mut tree = Tree::new();
        for (path, text) in files {
            tree.insert(*path, text.as_bytes());
        }
        tree
    }

    /// A disputed case: what it is, its files, the file asked about, and
    /// whether that file is test code.
    type Disputed = (
        &'static str,
        &'static [(&'static str, &'static str)],
        &'static str,
        bool,
    );

    /// Verifies: REQ-CI-42. Technique: partition (the four cases on which
    /// six implementations disagreed, archreview-r6 strand B, 1.6). Oracle:
    /// specification -- the Rust reference's module resolution and `cfg`.
    #[test]
    fn the_four_disputed_cases_are_test_code_where_a_test_build_alone_compiles_them() {
        let cases: &[Disputed] = &[
            (
                "a module under src/tests/ declared by a test's cfg",
                &[
                    ("crates/a/src/lib.rs", "#[cfg(test)]\nmod tests;\n"),
                    ("crates/a/src/tests/mod.rs", "mod y;\n"),
                    ("crates/a/src/tests/y.rs", "fn f() {}\n"),
                ],
                "crates/a/src/tests/y.rs",
                true,
            ),
            (
                "a module under src/tests/ the product declares",
                &[
                    ("crates/a/src/lib.rs", "mod tests;\n"),
                    ("crates/a/src/tests/mod.rs", "mod y;\n"),
                    ("crates/a/src/tests/y.rs", "fn f() {}\n"),
                ],
                "crates/a/src/tests/y.rs",
                false,
            ),
            (
                "a module declared under cfg(any(test, feature))",
                &[
                    (
                        "crates/a/src/lib.rs",
                        "#[cfg(any(test, feature = \"kms\"))]\nmod scan;\n",
                    ),
                    ("crates/a/src/scan.rs", "fn f() {}\n"),
                ],
                "crates/a/src/scan.rs",
                false,
            ),
            (
                "a tests.rs declared #[cfg(test)] mod tests;",
                &[
                    (
                        "crates/a/src/plan.rs",
                        "fn f() {}\n#[cfg(test)]\nmod tests;\n",
                    ),
                    ("crates/a/src/plan/tests.rs", "fn g() {}\n"),
                ],
                "crates/a/src/plan/tests.rs",
                true,
            ),
            (
                "a file that says #![cfg(test)] of itself",
                &[
                    ("crates/a/src/lib.rs", "mod helper;\n"),
                    ("crates/a/src/helper.rs", "#![cfg(test)]\nfn g() {}\n"),
                ],
                "crates/a/src/helper.rs",
                true,
            ),
        ];
        for (name, files, path, expected) in cases {
            let code = TestCode::of(&tree(files));
            assert_eq!(code.is_test_code(path), *expected, "{name}");
            assert_eq!(code.is_product(path), !*expected, "{name}");
        }
    }

    /// Verifies: REQ-CI-42. Technique: partition. Oracle: specification
    /// (Cargo's targets; the reference's `#[path]` and inline modules).
    #[test]
    fn a_file_s_place_in_the_module_graph_decides_and_not_its_directory_s_name() {
        let code = TestCode::of(&tree(&[
            // Beside the source: test targets, whatever they hold.
            (
                "crates/a/tests/window.rs",
                "#[path = \"window/act.rs\"]\nmod act;\n",
            ),
            ("crates/a/tests/window/act.rs", "fn f() {}\n"),
            ("crates/a/benches/load.rs", "fn main() {}\n"),
            ("crates/a/examples/show.rs", "fn main() {}\n"),
            // An inline test module that declares a file of its own.
            (
                "crates/a/src/lib.rs",
                "pub(crate) mod plan;\n#[cfg(test)]\nmod tests {\n    mod cases;\n}\n\
                 #[path = \"other/named.rs\"]\npub mod named;\nmod r#loop;\n",
            ),
            ("crates/a/src/tests/cases.rs", "fn f() {}\n"),
            // A file #[path] takes keeps its modules beside it.
            ("crates/a/src/other/named.rs", "#[cfg(test)]\nmod near;\n"),
            ("crates/a/src/other/near.rs", "fn f() {}\n"),
            // A product module: a non-mod-rs file's modules are under its
            // own name, and an inline module's under its name too.
            (
                "crates/a/src/plan.rs",
                "mod step;\nmod inner { #[cfg(test)] mod deep; }\n",
            ),
            ("crates/a/src/plan/step.rs", "fn f() {}\n"),
            ("crates/a/src/plan/inner/deep.rs", "fn f() {}\n"),
            ("crates/a/src/loop.rs", "fn f() {}\n"),
            // Declared into the product on one path, into tests on another.
            (
                "crates/b/src/main.rs",
                "mod twice;\n#[cfg(test)]\n#[path = \"twice.rs\"]\nmod again;\n",
            ),
            ("crates/b/src/twice.rs", "fn f() {}\n"),
            // A file no declaration takes, and one that does not lex.
            ("crates/b/src/orphan.rs", "fn f() {}\n"),
            ("crates/b/src/broken.rs", "fn f() { \"open }\n"),
            ("crates/b/build.rs", "fn main() {}\n"),
            ("crates/b/README.md", "mod x;\n"),
        ]));
        for path in [
            "crates/a/tests/window.rs",
            "crates/a/tests/window/act.rs",
            "crates/a/benches/load.rs",
            "crates/a/examples/show.rs",
            "crates/a/src/tests/cases.rs",
            "crates/a/src/other/near.rs",
            "crates/a/src/plan/inner/deep.rs",
        ] {
            assert!(code.is_test_code(path), "{path} is test code");
            assert!(!code.is_product(path), "{path} is no product");
        }
        for path in [
            "crates/a/src/lib.rs",
            "crates/a/src/plan.rs",
            "crates/a/src/plan/step.rs",
            "crates/a/src/other/named.rs",
            "crates/a/src/loop.rs",
            "crates/b/src/twice.rs",
            "crates/b/src/orphan.rs",
            "crates/b/src/broken.rs",
            "crates/b/build.rs",
        ] {
            assert!(!code.is_test_code(path), "{path} is no test code");
            assert!(code.is_product(path), "{path} is the product");
        }
        assert!(!code.is_product("crates/b/README.md"));
    }

    /// Verifies: REQ-CI-42. Technique: state transition (test code closed
    /// under declaration, to its fixed point). Oracle: specification.
    #[test]
    fn a_chain_of_modules_under_one_test_condition_is_test_code_to_its_end() {
        let code = TestCode::of(&tree(&[
            (
                "crates/a/src/lib.rs",
                "#[cfg(all(test, unix))]\nmod tests;\n",
            ),
            ("crates/a/src/tests.rs", "mod one;\n"),
            ("crates/a/src/tests/one.rs", "mod two;\n"),
            ("crates/a/src/tests/one/two.rs", "pub mod three;\n"),
            ("crates/a/src/tests/one/two/three/mod.rs", "fn f() {}\n"),
            ("crates/a/src/kept.rs", "#![cfg(not(test))]\nfn f() {}\n"),
        ]));
        for path in [
            "crates/a/src/tests.rs",
            "crates/a/src/tests/one.rs",
            "crates/a/src/tests/one/two.rs",
            "crates/a/src/tests/one/two/three/mod.rs",
        ] {
            assert!(code.is_test_code(path), "{path}");
        }
        assert!(!code.is_test_code("crates/a/src/kept.rs"));
        assert!(!code.is_test_code("crates/a/src/lib.rs"));
        // A module's name with neither a body nor a `;` after it declares
        // nothing: the chain ends there.
        let code = TestCode::of(&tree(&[
            ("crates/a/src/lib.rs", "#[cfg(test)]\nmod tests"),
            ("crates/a/src/tests.rs", "fn f() {}\n"),
        ]));
        assert!(!code.is_test_code("crates/a/src/tests.rs"));
    }

    /// Verifies: REQ-CI-42. Technique: boundary. Oracle: specification --
    /// a `#[path]` that leaves the tree, or names nothing it holds, takes
    /// nothing.
    #[test]
    fn a_path_that_climbs_out_or_names_no_file_takes_nothing() {
        assert_eq!(super::joined("crates/a/src", "../../../../x.rs"), None);
        assert_eq!(super::joined("crates/a/src", "/etc/x.rs"), None);
        assert_eq!(
            super::joined("crates/a/src", "./b/../c.rs").as_deref(),
            Some("crates/a/src/c.rs")
        );
        let code = TestCode::of(&tree(&[
            (
                "crates/a/src/lib.rs",
                "#[cfg(test)]\n#[path = \"/etc/x.rs\"]\nmod x;\n#[cfg(test)]\nmod gone;\n\
                 mod;\nmod 1;\n#[path = 1]\n#[cfg(test)]\nmod y;\n",
            ),
            ("crates/a/src/y.rs", "fn f() {}\n"),
        ]));
        assert!(code.is_test_code("crates/a/src/y.rs"));
        assert!(!code.is_test_code("crates/a/src/x.rs"));
    }

    /// Verifies: REQ-CI-668. Technique: partition over the ways a feature
    /// reaches a test function -- the `mod` that takes its file, a chain of
    /// files, an inline module with a test's `cfg`, the function's own
    /// `cfg` after its `#[test]`, a file's own `#![cfg]`, a file taken on a
    /// gated and an ungated way, and `any`/`not`, which require nothing.
    /// Oracle: specification (the reference's `cfg` and module
    /// resolution).
    #[test]
    fn a_test_is_gated_on_the_features_every_way_to_it_requires() {
        let code = TestCode::of(&tree(&[
            (
                "crates/w/src/lib.rs",
                "#[cfg(feature = \"harness\")]\npub mod harness;\nmod plain;\nmod either;\n\
                 #[cfg(feature = \"x\")]\nmod twice;\n#[path = \"twice.rs\"]\nmod again;\n\
                 #[cfg(any(feature = \"y\", test))]\nmod any;\n",
            ),
            ("crates/w/src/harness.rs", "mod wire;\n#[test]\nfn a() {}\n"),
            (
                "crates/w/src/harness/wire.rs",
                "#[test]\n#[cfg(feature = \"z\")]\nfn b() {}\n",
            ),
            (
                "crates/w/src/plain.rs",
                "#[cfg(all(test, feature = \"kms\"))]\nmod tests {\n    #[test]\n    fn c() {}\n}\n\
                 #[cfg(test)]\nmod more {\n    #[tokio::test]\n    async fn d() {}\n}\n",
            ),
            (
                "crates/w/src/either.rs",
                "#![cfg(feature = \"own\")]\n#[test]\nfn e() {}\n",
            ),
            ("crates/w/src/twice.rs", "#[test]\nfn f() {}\n"),
            (
                "crates/w/src/any.rs",
                "#[cfg(not(feature = \"q\"))]\n#[test]\nfn g() {}\n",
            ),
            (
                "crates/w/tests/t.rs",
                "#![cfg(feature = \"network\")]\n#[test]\nfn h() {}\n",
            ),
            // A program beside the library, and a module both declare.
            (
                "crates/w/src/main.rs",
                "mod tool;\n#[path = \"plain.rs\"]\nmod shared;\n",
            ),
            (
                "crates/w/src/tool.rs",
                "#[cfg(feature = \"t\")]\n#[test]\nfn i() {}\n",
            ),
            // Two files that declare each other, and no root either.
            (
                "crates/c/src/a.rs",
                "#[path = \"b.rs\"]\nmod b;\n#[cfg(feature = \"c\")]\n#[test]\nfn j() {}\n",
            ),
            ("crates/c/src/b.rs", "#[path = \"a.rs\"]\nmod a;\n"),
        ]));
        let set = |features: &[&str]| -> BTreeSet<String> {
            features
                .iter()
                .map(|feature| (*feature).to_owned())
                .collect()
        };
        let gated: Vec<(&str, Vec<BTreeSet<String>>)> = code
            .gated_tests()
            .iter()
            .map(|(path, sets)| (path.as_str(), sets.iter().cloned().collect()))
            .collect();
        assert_eq!(
            gated,
            [
                ("crates/c/src/a.rs", vec![set(&["c"])]),
                ("crates/w/src/either.rs", vec![set(&["own"])]),
                ("crates/w/src/harness.rs", vec![set(&["harness"])]),
                ("crates/w/src/harness/wire.rs", vec![set(&["harness", "z"])]),
                ("crates/w/src/plain.rs", vec![set(&["kms"])]),
                ("crates/w/src/tool.rs", vec![set(&["t"])]),
            ]
        );
        // Each file's tests are compiled by the targets whose roots' graphs
        // hold it: the library's, the program's, or both.
        let roots = |path: &str| -> Vec<String> { code.roots(path).into_iter().collect() };
        assert_eq!(
            roots("crates/w/src/harness/wire.rs"),
            ["crates/w/src/lib.rs"]
        );
        assert_eq!(roots("crates/w/src/tool.rs"), ["crates/w/src/main.rs"]);
        assert_eq!(
            roots("crates/w/src/plain.rs"),
            ["crates/w/src/lib.rs", "crates/w/src/main.rs"]
        );
        assert_eq!(roots("crates/w/src/lib.rs"), Vec::<String>::new());
        // A cycle is cut at the deepest graph, and leads to no root.
        assert_eq!(roots("crates/c/src/a.rs"), Vec::<String>::new());
    }

    /// Verifies: REQ-CI-6222. Technique: partition (a target's file and a
    /// directory's `main.rs`; a module beside its root, one a `#[path]` in
    /// the root takes, one a `#[path]` in such a file takes beside it, one
    /// in an inline module's directory, a `mod.rs`; a module two targets
    /// share; a file no target takes; a root that does not lex; a cycle of
    /// `#[path]`s). Oracle: specification -- the Rust reference's module
    /// resolution, and Cargo's test targets.
    #[test]
    fn a_test_file_s_modules_are_its_place_in_each_target_that_takes_it() {
        let tree = tree(&[
            (
                "crates/a/tests/qemu.rs",
                "mod acceptance;\nmod common;\n#[path = \"qemu/floor.rs\"]\nmod floor;\n\
                 mod outer {\n    mod inner;\n}\n",
            ),
            (
                "crates/a/tests/qemu/floor.rs",
                "#[path = \"floor_said.rs\"]\nmod said;\nmod beside;\n",
            ),
            ("crates/a/tests/qemu/floor_said.rs", "fn f() {}\n"),
            ("crates/a/tests/qemu/beside.rs", "fn f() {}\n"),
            ("crates/a/tests/outer/inner.rs", "fn f() {}\n"),
            (
                "crates/a/tests/acceptance/mod.rs",
                "pub(crate) mod desktop;\n",
            ),
            ("crates/a/tests/acceptance/desktop.rs", "fn f() {}\n"),
            ("crates/a/tests/common/mod.rs", "fn f() {}\n"),
            ("crates/a/tests/t/main.rs", "mod common;\nmod m;\n"),
            ("crates/a/tests/t/m.rs", "fn f() {}\n"),
            ("crates/a/tests/t/common.rs", "fn f() {}\n"),
            ("crates/a/tests/u.rs", "mod common;\n"),
            ("crates/a/tests/alone/x.rs", "fn f() {}\n"),
            ("crates/a/tests/broken.rs", "fn f() { \"open }\nmod m;\n"),
            (
                "crates/a/tests/round.rs",
                "#[path = \"round.rs\"]\nmod again;\n",
            ),
            ("crates/a/src/lib.rs", "mod x;\n"),
        ]);
        let modules = super::test_modules(&tree);
        let places = |path: &str| -> Vec<(String, String)> {
            modules
                .get(path)
                .into_iter()
                .flatten()
                .map(|(unit, module)| ((*unit).to_owned(), module.join("::")))
                .collect()
        };
        let one = |unit: &str, module: &str| vec![(unit.to_owned(), module.to_owned())];
        let qemu = "crates/a/tests/qemu";
        assert_eq!(places("crates/a/tests/qemu.rs"), one(qemu, ""));
        assert_eq!(places("crates/a/tests/qemu/floor.rs"), one(qemu, "floor"));
        assert_eq!(
            places("crates/a/tests/qemu/floor_said.rs"),
            one(qemu, "floor::said")
        );
        assert_eq!(
            places("crates/a/tests/qemu/beside.rs"),
            one(qemu, "floor::beside")
        );
        assert_eq!(
            places("crates/a/tests/outer/inner.rs"),
            one(qemu, "outer::inner")
        );
        assert_eq!(
            places("crates/a/tests/acceptance/desktop.rs"),
            one(qemu, "acceptance::desktop")
        );
        assert_eq!(
            places("crates/a/tests/common/mod.rs"),
            [
                (qemu.to_owned(), "common".to_owned()),
                ("crates/a/tests/u".to_owned(), "common".to_owned())
            ]
        );
        assert_eq!(
            places("crates/a/tests/t/m.rs"),
            one("crates/a/tests/t", "m")
        );
        assert_eq!(
            places("crates/a/tests/t/common.rs"),
            one("crates/a/tests/t", "common")
        );
        assert_eq!(places("crates/a/tests/alone/x.rs"), Vec::new());
        assert_eq!(places("crates/a/src/lib.rs"), Vec::new());
        assert_eq!(
            places("crates/a/tests/broken.rs"),
            one("crates/a/tests/broken", "")
        );
        assert_eq!(
            places("crates/a/tests/round.rs"),
            one("crates/a/tests/round", "")
        );
    }

    /// Verifies: REQ-CI-6222. Technique: partition (a target's file, a
    /// directory's `main.rs`, a file beneath that directory, a file that
    /// is no Rust, a crate's `src/`, a `tests/` of no crate's; the crate
    /// flat and in its place, in a domain and in a component). Oracle:
    /// specification -- Cargo's test targets, in a crate's directory
    /// wherever the move lays it (roadmap M3.82).
    #[test]
    fn a_test_target_is_a_file_or_directory_of_its_crate_s_tests_flat_or_in_its_place() {
        for (path, unit) in [
            ("crates/a/tests/qemu.rs", Some("crates/a/tests/qemu")),
            ("crates/a/tests/t/main.rs", Some("crates/a/tests/t")),
            ("crates/a/tests/t/m.rs", None),
            ("crates/a/tests/notes.txt", None),
            ("crates/a/src/main.rs", None),
            ("fuzz/tests/x.rs", None),
            // A crate in its place, as the move lays it: in a domain, and
            // in a component.
            (
                "crates/foundation/atomos-a/tests/q.rs",
                Some("crates/foundation/atomos-a/tests/q"),
            ),
            (
                "crates/desktop/apps/clocks/atomos-a/tests/t/main.rs",
                Some("crates/desktop/apps/clocks/atomos-a/tests/t"),
            ),
            ("crates/desktop/apps/clocks/atomos-a/tests/t/m.rs", None),
            ("crates/foundation/tests/x.rs", None),
        ] {
            assert_eq!(super::test_target_unit(path), unit, "{path}");
        }
    }
}
