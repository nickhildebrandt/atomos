// SPDX-License-Identifier: Apache-2.0

//! What a lift of `clippy::disallowed_methods` covers: the functions the
//! owner table grants its file, and no other.
//!
//! Clippy lifts a lint for all an attribute stands on, not for one path:
//! the `#[expect]` that lets the helpers' launcher call `pidfd_spawn`, which
//! its row grants it, would let the same function call `Command::new` or
//! `libc::system` as well. So inside every item that lifts the lint -- a
//! function, an impl's or a trait's, a module, a whole file -- by an
//! attribute that names it (`expect` or `allow`, under a `cfg_attr` too),
//! on the item or on a statement, an expression or an arm it holds, or by a
//! macro's tokens that name it, each path that names a function of a
//! `method` row of the table must be one the row grants the file; every
//! other one is found where it is named. A macro of the file's own that the
//! item invokes is read as part of it, wherever it is defined. A lift over a
//! module whose code is another file's -- `mod shell;` under a lift, or in
//! a file that lifts the lint for all it holds -- is found: that file is
//! read with no lift, so the lift is to stand in it. And the two files
//! granted the one runner's `Program::new`
//! (`atomos_syscall_process::supervision`) for a machine's programs start
//! those and no other, each call with a constant `atomos-qemu` names a
//! program by: the tester's machine, `atomos-cli`'s `testing/qemu/mod.rs`,
//! the TPM's emulator and its manufacturer, `SWTPM` and `SWTPM_SETUP`,
//! imported from it -- QEMU, the third program §15.9 grants it, it asks
//! `atomos-qemu`'s machine to start, so that no row grants the file a way
//! to start a program of the image's own --; and that machine,
//! `atomos-qemu`'s `machine/started.rs`, QEMU alone, by `QEMU`, its crate's
//! own (roadmap M0.265 and M0.502).
//!
//! A path is read as the file's `use` declarations, `extern crate` renames
//! and type aliases bring it in -- under another name, in a group, by a
//! glob of a named module, an import of an import, a word of the path that
//! a module re-exports -- and matched to a row's function from its end:
//! `Command::new` after `use std::process::Command`, `Shell::new` after `use
//! std::process::Command as Shell`, `<std::process::Command>::new`,
//! `Self::new` in an `impl` of `Command`, `crate::spawn::pidfd_spawn` within
//! atomos-syscall-process, a module's own words (`crate`, `self`,
//! `super`) standing for the path they are at within the file's crate, and
//! so naming a row of that crate's alone. A word an import brings in is read as that import
//! alone: `Command::new` after `use clap::Command` names no row. A word
//! alone that no `use` brings in names a local thing, and no row -- but in
//! a file that globs its parent module (`use super::*`), whose imports are
//! another file's, where a word alone that is a function's of a row is read
//! as that function. A macro's tokens are read for paths alike; a name a
//! method is called by, `.clone()`, is no path. Only the last words of a
//! path are kept, as many as a row's path can have, so that no spelling
//! makes the work grow with a path's length.
//!
//! What it cannot see, said: a method called on a value, whose type Clippy
//! resolves and a syntax tree does not -- no row of a way to start a
//! program is one -- a function a crate of the workspace exports again
//! under a path of its own, which the row's path does not end with, and a
//! macro of another file's.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::Range;

use proc_macro2::{Ident, Span, TokenStream, TokenTree};
use syn::ext::IdentExt as _;
use syn::visit::{self, Visit};

use super::{ID, Kind, Row, TABLE, Table};
use crate::Finding;
use crate::syntax::{self, is_punct, place};

/// The lint whose lifts this reads.
const LINT: &str = "disallowed_methods";

/// The attributes that lift a lint, by their path's word.
const LIFTS: [&str; 3] = ["expect", "allow", "cfg_attr"];

/// The words of a path that stand for the module it is written in, and so
/// for whatever path that module is at.
const RELATIVE: [&str; 3] = ["crate", "self", "super"];

/// The most words of a path kept, from its end: more than any row's path
/// has, so that matching reads them all.
const KEPT: usize = 16;

/// How many times an import of an import is followed.
const FOLLOWED: usize = 3;

/// The most paths a name is read as through imports of imports.
const READINGS: usize = 8;

/// How a file of [`MACHINES`] names the programs it starts.
#[derive(Debug, Clone, Copy)]
enum Named {
    /// From a crate of its own: a path of [`MACHINE_CRATE`]'s that ends with
    /// one of these constants.
    Imported(&'static [&'static str]),
    /// Within [`MACHINE_CRATE`]: exactly one of these paths, from where the
    /// file stands -- not a constant of the same name another module of
    /// the crate, or the file, makes.
    Own(&'static [&'static str]),
}

impl Named {
    /// Whether `reading`, a path as the file's imports read it, names one of
    /// the programs.
    fn names(self, reading: &[String]) -> bool {
        match self {
            Self::Imported(constants) => {
                reading.first().map(String::as_str) == Some(MACHINE_CRATE)
                    && reading
                        .last()
                        .is_some_and(|last| constants.contains(&last.as_str()))
            }
            Self::Own(paths) => paths
                .iter()
                .any(|path| path.split("::").eq(reading.iter().map(String::as_str))),
        }
    }

    /// The programs, as they are named.
    fn said(self) -> String {
        let (Self::Imported(names) | Self::Own(names)) = self;
        names.join(" and ")
    }
}

/// The files that start a machine's programs by [`START`], each with how it
/// names the programs it starts, as `atomos-qemu` names them: the tester's
/// machine, the file §15.9 grants the start of its programs, the TPM's
/// emulator and its manufacturer -- the third, QEMU, `atomos-qemu`'s machine
/// starts --; and that machine, QEMU alone, the constant of its module.
const MACHINES: [(&str, Named); 2] = [
    (
        "crates/atomos-cli/src/testing/qemu/mod.rs",
        Named::Imported(&["SWTPM", "SWTPM_SETUP"]),
    ),
    (
        "crates/atomos-qemu/src/machine/started.rs",
        Named::Own(&["super::QEMU", "crate::machine::QEMU"]),
    ),
];

/// The crate that names the machine's programs.
const MACHINE_CRATE: &str = "atomos_qemu";

/// The function the machine starts them through: atomos's one runner's
/// (`atomos_syscall_process::supervision`, decision 0200's amendment of
/// 2026-12-26).
const START: &str = "atomos_syscall_process::supervision::Program::new";

/// A path as its words, each read as the compiler reads it.
type Words = Vec<String>;

/// What the lifts of `clippy::disallowed_methods` in one file cover.
#[derive(Debug, Default)]
pub(super) struct Covered {
    /// Every place where a lift names a function of the table whose row
    /// does not grant the file, or covers a module of another file -- or,
    /// in a file of [`MACHINES`], starts a program that is none of its own.
    pub(super) findings: Vec<Finding>,
    /// The lines of the table's rows whose function a lift of the file
    /// names, granted or not.
    pub(super) named: BTreeSet<usize>,
}

/// What the lifts of `clippy::disallowed_methods` cover in the file at
/// `path`, `bytes`, read against `table`.
pub(super) fn covered(path: &str, bytes: &[u8], table: &Table) -> Covered {
    let file = match syntax::read(path, bytes, ID) {
        Ok(file) => file,
        Err(unread) => {
            return Covered {
                findings: vec![unread],
                named: BTreeSet::new(),
            };
        }
    };
    let mut imports = Imports::default();
    imports.visit_file(&file);
    imports.follow();
    let mut paths = Paths::default();
    paths.visit_file(&file);
    let rows: Vec<(Words, &Row)> = table
        .rows
        .iter()
        .filter(|row| row.kind == Kind::Method && refuses_in(row, path))
        .map(|row| (row.item.split("::").map(str::to_owned).collect(), row))
        .collect();
    let own = crate_of(path);
    let machine = MACHINES
        .iter()
        .find_map(|(file, named)| (*file == path).then_some(*named));
    let started = machine.map_or_else(BTreeSet::new, |named| paths.started(&imports, named));
    let mut findings = Vec::new();
    let mut lines = BTreeSet::new();
    let mut found = |span: Span, message: String| {
        let (line, column) = place(span);
        findings.push(Finding {
            path: path.to_owned(),
            line,
            column,
            rule: ID,
            message,
        });
    };
    // What each path names, once for each way it is written.
    let mut reached: HashMap<&[String], Vec<usize>> = HashMap::new();
    for (name, span) in paths.lifted() {
        let words = match name {
            Name::Path(words) => words,
            Name::Module(module) => {
                found(
                    *span,
                    format!(
                        "lifts clippy::{LINT} over the module {module}, whose code is another \
                         file's, read with no lift: lift it in that file, in the item that \
                         calls what the file is granted"
                    ),
                );
                continue;
            }
            Name::Invoked(_) => continue,
        };
        let named = reached.entry(words).or_insert_with(|| {
            rows.iter()
                .enumerate()
                .filter(|(_, (row_words, _))| imports.reaches(words, row_words, own.as_deref()))
                .map(|(index, _)| index)
                .collect()
        });
        for (_, row) in named.iter().filter_map(|index| rows.get(*index)) {
            lines.insert(row.line);
            if !row.owners.iter().any(|owner| owner == path) {
                found(
                    *span,
                    format!(
                        "names {} where it lifts clippy::{LINT}, and {TABLE}'s row of it does \
                         not grant this file: a lift covers the functions its file is granted, \
                         and no other",
                        row.item
                    ),
                );
            } else if let Some(named) = machine
                && row.item == START
                && !started.contains(&place(*span))
            {
                found(
                    *span,
                    format!(
                        "starts a program by {START} that is none of {}, the programs this file \
                         starts of a machine's (\u{a7}15.9, roadmap M0.502): start one of them by \
                         the constant {MACHINE_CRATE} names it by",
                        named.said()
                    ),
                );
            }
        }
    }
    Covered {
        findings,
        named: lines,
    }
}

/// Whether `reading`, a path as its imports read it in a file of the crate
/// `own`, names the function `row`: its words end with the row's. A word
/// alone names a local thing.
fn names(reading: &[String], row: &[String], own: Option<&str>) -> bool {
    reading.len() > 1 && aligned(reading, row, own)
}

/// Whether `words` end as `row` does, as far as both go: a module's own
/// word standing for whatever path it is at within the file's crate, `own`
/// -- and so only before a row of that crate's.
fn aligned(words: &[String], row: &[String], own: Option<&str>) -> bool {
    let relative = row.first().map(String::as_str) == own;
    words
        .iter()
        .rev()
        .zip(row.iter().rev())
        .enumerate()
        .all(|(index, (word, of_row))| {
            word == of_row || (relative && index > 0 && RELATIVE.contains(&word.as_str()))
        })
}

/// `before`, then `after`: the last [`KEPT`] words of the two.
fn joined(before: &[String], after: &[String]) -> Words {
    kept(before.iter().chain(after).cloned().collect())
}

/// The last [`KEPT`] words of `words`.
fn kept(mut words: Words) -> Words {
    let past = words.len().saturating_sub(KEPT);
    words.drain(..past);
    words
}

/// The words of a type, where it is a path: `std::process::Command`.
fn type_words(ty: &syn::Type) -> Words {
    match ty {
        syn::Type::Path(path) => kept(
            path.path
                .segments
                .iter()
                .map(|segment| word(&segment.ident))
                .collect(),
        ),
        _ => Vec::new(),
    }
}

/// The name a path of the crate the file at `path` is in begins with: its
/// folder's under `crates/`, flat or under its place
/// ([`crate::domains::in_crate`]), as Rust writes it. A fuzz target's is
/// no row's.
fn crate_of(path: &str) -> Option<String> {
    let krate = crate::domains::in_crate(path).filter(|krate| !krate.within.is_empty())?;
    Some(krate.folder.replace('-', "_"))
}

/// Whether `row` refuses its path in the file at `path`: everywhere, or in
/// the product's code of a crate it names -- its library, its programs and
/// its build script, what the `clippy` stage's job of the products'
/// refusals lints; a lift elsewhere lifts nothing the row refuses.
fn refuses_in(row: &Row, path: &str) -> bool {
    row.product.is_empty()
        || crate::domains::in_crate(path).is_some_and(|krate| {
            row.product.iter().any(|name| name == krate.folder)
                && (krate.within.starts_with("src/") || krate.within == "build.rs")
        })
}

/// The word `ident` is, read as the compiler reads it: `r#fork` as `fork`.
fn word(ident: &Ident) -> String {
    ident.unraw().to_string()
}

/// Whether `attribute` lifts `clippy::disallowed_methods`: an `expect`, an
/// `allow` or a `cfg_attr` that names the lint.
fn lifts(attribute: &syn::Attribute) -> bool {
    let syn::Meta::List(list) = &attribute.meta else {
        return false;
    };
    list.path
        .get_ident()
        .is_some_and(|ident| LIFTS.contains(&word(ident).as_str()))
        && holds(list.tokens.clone())
}

/// Whether `tokens` name the lint, at any depth.
fn holds(tokens: TokenStream) -> bool {
    tokens.into_iter().any(|token| match token {
        TokenTree::Group(group) => holds(group.stream()),
        TokenTree::Ident(ident) => word(&ident) == LINT,
        _ => false,
    })
}

/// The file's imports: each name a `use`, an `extern crate` or a type alias
/// brings in, with every path it was brought in as, and the modules
/// globbed.
#[derive(Debug, Default)]
struct Imports {
    /// Each name, with the paths it stands for.
    named: BTreeMap<String, BTreeSet<Words>>,
    /// The modules whose every name a glob brings in, but a module's own
    /// words alone (`use super::*`).
    globbed: BTreeSet<Words>,
    /// Whether the file globs a module's own words, whose names may be the
    /// imports of another file.
    globs_its_parent: bool,
}

impl Imports {
    /// `name` brought in as `path`.
    fn bring(&mut self, name: String, path: Words) {
        self.named.entry(name).or_default().insert(kept(path));
    }

    /// The imports of a `use` tree under `prefix`.
    fn tree(&mut self, tree: &syn::UseTree, mut prefix: Words) {
        match tree {
            syn::UseTree::Path(path) => {
                prefix.push(word(&path.ident));
                self.tree(&path.tree, kept(prefix));
            }
            syn::UseTree::Name(name) => {
                let name = word(&name.ident);
                // `self` in a group names the module it is in, by its last
                // word.
                let local = if name == "self" {
                    prefix.last().cloned().unwrap_or(name)
                } else {
                    prefix.push(name.clone());
                    name
                };
                self.bring(local, prefix);
            }
            syn::UseTree::Rename(rename) => {
                let original = word(&rename.ident);
                if original != "self" {
                    prefix.push(original);
                }
                self.bring(word(&rename.rename), prefix);
            }
            syn::UseTree::Glob(_) => {
                if prefix.iter().all(|part| RELATIVE.contains(&part.as_str())) {
                    self.globs_its_parent = true;
                } else {
                    self.globbed.insert(prefix);
                }
            }
            syn::UseTree::Group(group) => {
                for tree in &group.items {
                    self.tree(tree, prefix.clone());
                }
            }
        }
    }

    /// Each import whose first word is itself an import, followed
    /// [`FOLLOWED`] times: `use libc as l; use l::system as run;` reads
    /// `run` as `libc::system`. A name is read as at most [`READINGS`]
    /// paths, so that the work stays bounded.
    fn follow(&mut self) {
        for _ in 0..FOLLOWED {
            let mut found = Vec::new();
            for (name, imported) in &self.named {
                for path in imported {
                    if let Some((first, rest)) = path.split_first()
                        && first != name
                        && let Some(further) = self.named.get(first)
                    {
                        found.extend(
                            further
                                .iter()
                                .take(READINGS)
                                .map(|before| (name.clone(), joined(before, rest))),
                        );
                    }
                }
            }
            for (name, path) in found {
                let readings = self.named.entry(name).or_default();
                if readings.len() < READINGS {
                    readings.insert(path);
                }
            }
        }
    }

    /// What `words` stand for: each path its first word was imported as,
    /// with the rest after it, or the words as written where it is no
    /// import.
    fn read_as(&self, words: &[String]) -> Vec<Words> {
        let imported = words
            .split_first()
            .and_then(|(first, rest)| Some((self.named.get(first)?, rest)));
        imported.map_or_else(
            || vec![words.to_vec()],
            |(paths, rest)| paths.iter().map(|path| joined(path, rest)).collect(),
        )
    }

    /// Whether `words`, a path as a file of the crate `own` writes it, names
    /// the function `row`: as written where its first word is no import,
    /// with each of its words that is one read as each path it was imported
    /// as, or after a glob. An import or a glob can make a path name the row
    /// only where the rest of its words end the row's, and is looked through
    /// for such a path alone, so that the work is bounded by the rows' few
    /// words rather than by the file's imports.
    fn reaches(&self, words: &[String], row: &[String], own: Option<&str>) -> bool {
        let imported = words
            .first()
            .is_some_and(|first| self.named.contains_key(first));
        if !imported && names(words, row, own) {
            return true;
        }
        for (index, word) in words.iter().enumerate() {
            let rest = &words[index + 1..];
            if rest.len() < row.len()
                && aligned(rest, row, own)
                && self.named.get(word).is_some_and(|paths| {
                    paths
                        .iter()
                        .any(|path| names(&joined(path, rest), row, own))
                })
            {
                return true;
            }
        }
        if imported || words.len() >= row.len() || !aligned(words, row, own) {
            return false;
        }
        self.globbed
            .iter()
            .any(|module| names(&joined(module, words), row, own))
            || (self.globs_its_parent
                && words.len() == 1
                && row.len() > 1
                && row[row.len() - 2].starts_with(|first: char| first.is_ascii_lowercase()))
    }
}

impl<'ast> Visit<'ast> for Imports {
    fn visit_item_use(&mut self, item: &'ast syn::ItemUse) {
        self.tree(&item.tree, Vec::new());
    }

    fn visit_item_extern_crate(&mut self, item: &'ast syn::ItemExternCrate) {
        let name = item
            .rename
            .as_ref()
            .map_or(&item.ident, |(_, rename)| rename);
        self.bring(word(name), vec![word(&item.ident)]);
    }

    fn visit_item_type(&mut self, item: &'ast syn::ItemType) {
        let aliased = type_words(&item.ty);
        if !aliased.is_empty() {
            self.bring(word(&item.ident), aliased);
        }
        visit::visit_item_type(self, item);
    }
}

/// What a file names, in the order it is written.
#[derive(Debug)]
enum Name {
    /// A path, as its last words.
    Path(Words),
    /// A module whose code is another file's: `mod shell;`.
    Module(String),
    /// A macro invoked, by its last word.
    Invoked(String),
}

/// What a file names, each with its place and whether an item that holds
/// it lifts the lint, the file's own macros, and the machine's calls.
#[derive(Debug, Default)]
struct Paths {
    /// Each name, with the place of its first word.
    named: Vec<(Name, Span)>,
    /// Whether each item open -- the file, then each item inside the last
    /// -- lifts the lint by an attribute or a macro's tokens of its own.
    open: Vec<bool>,
    /// The names inside an item that lifts the lint, by their places in
    /// `named`.
    inside: Vec<Range<usize>>,
    /// Each macro the file defines by `macro_rules!`, with the names its
    /// definitions hold.
    macros: BTreeMap<String, Vec<Range<usize>>>,
    /// The type of each `impl` open, as its words: what `Self` is.
    selves: Vec<Words>,
    /// Each call of a path with a path as its first argument: the place of
    /// the function's first word, and the argument's words.
    calls: Vec<((usize, usize), Words)>,
}

impl Paths {
    /// What is inside an item that lifts the lint, each once: an item's
    /// own, and a macro's of the file's own that one invokes.
    fn lifted(&self) -> impl Iterator<Item = &(Name, Span)> {
        let mut lifted = vec![false; self.named.len()];
        let mut ranges: Vec<Range<usize>> = self.inside.clone();
        let mut read: BTreeSet<&str> = BTreeSet::new();
        while let Some(range) = ranges.pop() {
            let (start, length) = (range.start, range.len());
            for (slot, (name, _)) in lifted.iter_mut().zip(&self.named).skip(start).take(length) {
                let newly = !*slot;
                *slot = true;
                if newly
                    && let Name::Invoked(name) = name
                    && read.insert(name)
                {
                    ranges.extend(self.macros.get(name).into_iter().flatten().cloned());
                }
            }
        }
        self.named
            .iter()
            .zip(lifted)
            .filter_map(|(name, lifted)| lifted.then_some(name))
    }

    /// The places of a machine's starts of one of its programs, `named`:
    /// each call whose argument names one of them.
    fn started(&self, imports: &Imports, named: Named) -> BTreeSet<(usize, usize)> {
        self.calls
            .iter()
            .filter(|(_, argument)| {
                imports
                    .read_as(argument)
                    .iter()
                    .any(|reading| named.names(reading))
            })
            .map(|(place, _)| *place)
            .collect()
    }

    /// An item, `visit` reading what it holds: the names within it are
    /// inside a lift where it lifts the lint. Its range in `named`.
    fn item(&mut self, visit: impl FnOnce(&mut Self)) -> Range<usize> {
        let start = self.named.len();
        self.open.push(false);
        visit(self);
        let range = start..self.named.len();
        if self.open.pop() == Some(true) {
            self.inside.push(range.clone());
        }
        range
    }

    /// The item open lifts the lint.
    fn lift(&mut self) {
        // The file is open while it is read: there is always an item.
        self.open
            .last_mut()
            .into_iter()
            .for_each(|open| *open = true);
    }

    /// A path's words, at its first word's place: `Self` read as the type
    /// of the `impl` it is in.
    fn path<'a>(&mut self, words: impl IntoIterator<Item = &'a Ident>) {
        let words: Vec<&Ident> = words.into_iter().collect();
        // A path has a first word: syn reads none without one.
        let place = words
            .first()
            .map_or_else(Span::call_site, |first| first.span());
        let mut read: Words = words.iter().map(|each| word(each)).collect();
        if read.first().map(String::as_str) == Some("Self")
            && let Some(own) = self.selves.last()
            && !own.is_empty()
        {
            read.splice(..1, own.iter().cloned());
        }
        self.named.push((Name::Path(kept(read)), place));
    }

    /// The paths a `use` tree names, under `prefix`.
    fn tree(&mut self, tree: &syn::UseTree, mut prefix: Vec<Ident>) {
        match tree {
            syn::UseTree::Path(path) => {
                prefix.push(path.ident.clone());
                let past = prefix.len().saturating_sub(KEPT);
                prefix.drain(..past);
                self.tree(&path.tree, prefix);
            }
            syn::UseTree::Name(syn::UseName { ident })
            | syn::UseTree::Rename(syn::UseRename { ident, .. }) => {
                prefix.push(ident.clone());
                self.path(&prefix);
            }
            syn::UseTree::Glob(_) => {}
            syn::UseTree::Group(group) => {
                for tree in &group.items {
                    self.tree(tree, prefix.clone());
                }
            }
        }
    }

    /// The paths among a macro's `tokens`: words joined by `::`, but a
    /// name a method or a field is called by, after a `.`.
    fn tokens(&mut self, tokens: TokenStream) {
        let trees: Vec<TokenTree> = tokens.into_iter().collect();
        let mut index = 0;
        while index < trees.len() {
            match &trees[index] {
                TokenTree::Group(group) => self.tokens(group.stream()),
                TokenTree::Ident(first) if !(index > 0 && is_punct(trees.get(index - 1), '.')) => {
                    let mut words = vec![first.clone()];
                    while is_punct(trees.get(index + 1), ':')
                        && is_punct(trees.get(index + 2), ':')
                        && let Some(TokenTree::Ident(next)) = trees.get(index + 3)
                    {
                        words.push(next.clone());
                        index += 3;
                    }
                    self.path(&words);
                }
                _ => {}
            }
            index += 1;
        }
    }
}

impl<'ast> Visit<'ast> for Paths {
    fn visit_file(&mut self, file: &'ast syn::File) {
        self.item(|paths| visit::visit_file(paths, file));
    }

    fn visit_item(&mut self, item: &'ast syn::Item) {
        let range = self.item(|paths| {
            if let syn::Item::Mod(module) = item
                && module.content.is_none()
            {
                paths
                    .named
                    .push((Name::Module(word(&module.ident)), module.ident.span()));
            }
            visit::visit_item(paths, item);
        });
        if let syn::Item::Macro(definition) = item
            && let Some(name) = &definition.ident
        {
            self.macros.entry(word(name)).or_default().push(range);
        }
    }

    fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
        self.selves.push(type_words(&item.self_ty));
        visit::visit_item_impl(self, item);
        self.selves.pop();
    }

    fn visit_impl_item(&mut self, item: &'ast syn::ImplItem) {
        self.item(|paths| visit::visit_impl_item(paths, item));
    }

    fn visit_trait_item(&mut self, item: &'ast syn::TraitItem) {
        self.item(|paths| visit::visit_trait_item(paths, item));
    }

    // An attribute lifts the lint for the item that holds it, and names
    // nothing the code calls.
    fn visit_attribute(&mut self, attribute: &'ast syn::Attribute) {
        if lifts(attribute) {
            self.lift();
        }
    }

    fn visit_path(&mut self, path: &'ast syn::Path) {
        self.path(path.segments.iter().map(|segment| &segment.ident));
        visit::visit_path(self, path);
    }

    // `<std::process::Command>::new`: the type, then what is named in it.
    fn visit_expr_path(&mut self, expression: &'ast syn::ExprPath) {
        if let Some(qualified) = &expression.qself {
            let mut words = type_words(&qualified.ty);
            words.extend(
                expression
                    .path
                    .segments
                    .iter()
                    .skip(qualified.position)
                    .map(|segment| word(&segment.ident)),
            );
            self.named
                .push((Name::Path(kept(words)), qualified.lt_token.spans[0]));
        }
        visit::visit_expr_path(self, expression);
    }

    fn visit_use_tree(&mut self, tree: &'ast syn::UseTree) {
        self.tree(tree, Vec::new());
    }

    // A lift a macro's tokens write stands on what the macro expands to,
    // which no syntax tree holds: the item that holds the macro lifts it.
    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        if holds(mac.tokens.clone()) {
            self.lift();
        }
        self.named.extend(
            mac.path
                .segments
                .last()
                .map(|last| (Name::Invoked(word(&last.ident)), last.ident.span())),
        );
        self.visit_path(&mac.path);
        self.tokens(mac.tokens.clone());
    }

    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let syn::Expr::Path(function) = &*call.func
            && let Some(syn::Expr::Path(argument)) = call.args.first()
            && let Some(first) = function.path.segments.first()
        {
            self.calls.push((
                place(first.ident.span()),
                argument
                    .path
                    .segments
                    .iter()
                    .map(|segment| word(&segment.ident))
                    .collect(),
            ));
        }
        visit::visit_expr_call(self, call);
    }
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;
    use std::time::Instant;

    use atomos_testkit::timeout::Timeout;

    use super::covered;
    use crate::owners::read;

    /// Verifies: REQ-CI-59. Technique: stress. Oracle: specification.
    /// The work is bounded by the rows' few words, not by a file's imports:
    /// 10,000 globs, 10,000 imports of one name and 10,000 paths of each
    /// kind inside one lift are each looked through once, within a bound
    /// that reading every path through every import and glob -- some 10^8
    /// paths made -- would not keep.
    #[test]
    fn the_work_is_bounded_however_many_imports_and_globs_a_lift_reads() {
        let (table, unread) = read(
            "method\tstd::process::Command::new\t-\teverywhere\tone way\nmethod\tlibc::system\t-\twhere-depended\ta shell\n",
        );
        assert_eq!(unread, []);
        let mut file = String::new();
        for index in 0..10_000 {
            let _ = writeln!(file, "use a{index}::process::*;\nuse b{index}::x as C;");
        }
        file.push_str("use C::y as D;\n");
        file.push_str("#[expect(clippy::disallowed_methods, reason = \"x\")]\nfn f() {\n");
        for index in 0..10_000 {
            let _ = writeln!(
                file,
                "    let _ = Command::new; let _ = C::new; let _ = w{index}::new; let _ = C;"
            );
        }
        file.push_str("}\n");
        let started = Instant::now();
        let found = covered("crates/atomos-alpha/src/lib.rs", file.as_bytes(), &table).findings;
        let took = started.elapsed();
        assert!(took < Timeout::Answer.duration(), "{took:?}");
        assert_eq!(found.len(), 10_000);
    }
}
