// SPDX-License-Identifier: Apache-2.0

//! What a lift of `clippy::disallowed_methods` or `clippy::disallowed_types`
//! covers: the functions, or the types, the owner table grants its file,
//! and no other.
//!
//! Clippy lifts a lint for all an attribute stands on, not for one path:
//! the `#[expect]` that lets the helpers' launcher call `pidfd_spawn`, which
//! its row grants it, would let the same function call `Command::new` or
//! `libc::system` as well; and the lift of `disallowed_types` a template's
//! widget's module carries for its stacks, which gtk4-macros'
//! `CompositeTemplate` names again in an impl beside the struct, would let
//! it name `glib::SendWeakRef`. So inside every item that lifts the lint -- a
//! function, an impl's or a trait's, a module, a whole file -- by an
//! attribute that names it (`expect` or `allow`, under a `cfg_attr` too),
//! on the item or on a statement, an expression or an arm it holds, or by a
//! macro's tokens that name it, each path that names a function of a
//! `method` row of the table -- or, under a lift of `disallowed_types`, a
//! type of a `type` row -- must be one the row grants the file; every
//! other one is found where it is named. A macro of the file's own that the
//! item invokes is read as part of it, wherever it is defined. A lift over a
//! module whose code is another file's -- `mod shell;` under a lift, or in
//! a file that lifts the lint for all it holds -- is found: that file is
//! read with no lift, so the lift is to stand in it. And the machine's
//! launch, `atomos-qemu`'s `launch/mod.rs`, starts the three programs §15.9
//! grants it and no other: each `Command::new` there is called with one of
//! the constants `atomos-qemu` names them by, `QEMU`, `SWTPM` and
//! `SWTPM_SETUP`, named from the crate's root -- as its own files name it
//! (`crate::tpm::SWTPM`) or another crate does (`atomos_qemu::tpm::SWTPM`).
//!
//! A path is read as the file's imports resolve it where it is written
//! ([`crate::imports`]: the `use` declarations in scope, renamed or not, in
//! a group, an import of an import, an `extern crate` rename, a re-export
//! of a module of the file's own), as the
//! file's type aliases bring it in, and a row's crate under every name the
//! workspace's `[workspace.dependencies]` gives it (`gtk` for `gtk4`) --
//! or by a glob in scope of a named module -- and matched to a row's
//! function or type from its end, a type also by a path that goes on to one of its items
//! (`adw::ViewStack::new`) and at its crate's root, where gtk-rs and most
//! crates export their types again (`glib::SendWeakRef` for
//! `glib::object::SendWeakRef`):
//! `Command::new` after `use std::process::Command`, `Shell::new` after `use
//! std::process::Command as Shell`, `<std::process::Command>::new`,
//! `Self::new` in an `impl` of `Command`, `crate::spawn::pidfd_spawn` within
//! atomos-syscall, a module's own words (`crate`, `self`, `super`) standing
//! for the path they are at within the file's crate, and so naming a row of
//! that crate's alone. A word an import brings in is read as that import
//! alone: `Command::new` after `use clap::Command` names no row. A word
//! alone that no `use` brings in names a local thing, and no row -- but in
//! a file that globs its parent module (`use super::*`), whose imports are
//! another file's, where a word alone that is a function's or a type's of
//! a row is read as that function or type. A macro's tokens are read for paths alike; a name a
//! method is called by, `.clone()`, is no path. Only the last words of a
//! path are kept, as many as a row's path can have, so that no spelling
//! makes the work grow with a path's length.
//!
//! What it cannot see, said: a method called on a value, whose type Clippy
//! resolves and a syntax tree does not -- no row of a way to start a
//! program is one; the build sandbox's ways in (`Installation::installed`,
//! a recipe's `build`) are, so a module's code lifts each
//! on the one statement that calls it, which review reads whole -- a
//! function a crate of the workspace exports again under a path of its
//! own, which the row's path does not end with, a type a crate exports
//! again elsewhere than at its root, a crate a member's own manifest
//! renames -- the root's `[workspace.dependencies]` alone is read -- and a
//! macro of another file's.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::rc::Rc;

use proc_macro2::{Ident, Span, TokenStream, TokenTree};
use syn::ext::IdentExt as _;
use syn::visit::{self, Visit};

use super::{ID, Kind, Row, TABLE, Table};
use crate::imports::{By, Imports, Leaf, Resolved, leaves};
use crate::syntax::{self, is_punct_of, place};
use crate::{Finding, Tree};

/// The attributes that lift a lint, by their path's word.
const LIFTS: [&str; 3] = ["expect", "allow", "cfg_attr"];

/// The words of a path that stand for the module it is written in, and so
/// for whatever path that module is at.
const RELATIVE: [&str; 3] = ["crate", "self", "super"];

/// The most words of a path kept, from its end: more than any row's path
/// has, so that matching reads them all.
const KEPT: usize = 16;

/// The machine's launch, the file §15.9 grants the start of its programs.
const MACHINE: &str = "crates/atomos-qemu/src/launch/mod.rs";

/// The crate that names the machine's programs.
const MACHINE_CRATE: &str = "atomos_qemu";

/// The constants of the three programs it starts, as `atomos-qemu` names
/// them: QEMU, the TPM's emulator and its manufacturer.
const MACHINE_PROGRAMS: [&str; 3] = ["QEMU", "SWTPM", "SWTPM_SETUP"];

/// The function the machine starts them through: atomos's one runner's
/// (`atomos_syscall_process::supervision`, decision 0200's amendment of
/// 2026-12-26).
const START: &str = "atomos_syscall_process::supervision::Program::new";

/// A path as its words, each read as the compiler reads it.
type Words = Vec<String>;

/// The names the workspace gives a crate it depends on, by the word a
/// path of the crate begins with: `gtk4` named `gtk`.
pub(super) type Renames = BTreeMap<String, BTreeSet<String>>;

/// What the lifts of a lint of `kind` in one file cover.
#[derive(Debug, Default)]
pub(super) struct Covered {
    /// Every place where a lift names a function or a type of the table
    /// whose row does not grant the file, or covers a module of another
    /// file -- or, in the machine's launch, starts a program that is none of
    /// its three.
    pub(super) findings: Vec<Finding>,
    /// The lines of the table's rows whose function or type a lift of the
    /// file names, granted or not.
    pub(super) named: BTreeSet<usize>,
}

/// What the lifts of `kind`'s lint -- `clippy::disallowed_methods` or
/// `clippy::disallowed_types` -- cover in the file at `path`, `bytes`, read
/// against the rows of `kind` of `table`, each row's crate read under the
/// names `renames` gives it too.
pub(super) fn covered(
    tree: &Tree,
    path: &str,
    bytes: &[u8],
    table: &Table,
    kind: Kind,
    renames: &Renames,
) -> Covered {
    // A kind without a lint of Clippy's lifts nothing: no attribute names
    // the empty word.
    let lint_name = kind.lint().unwrap_or_default();
    let what = refused(kind);
    let file = match syntax::read(path, bytes, ID) {
        Ok(file) => file,
        Err(unread) => {
            return Covered {
                findings: vec![unread],
                named: BTreeSet::new(),
            };
        }
    };
    let Reading { bindings, own } = Reading::of(tree, path, &file);
    let mut paths = Paths::new(lint_name, &bindings);
    paths.visit_file(&file);
    let rows = spelled(table, kind, renames, path);
    let by_line: BTreeMap<usize, &Row> = rows.iter().map(|(_, row)| (row.line, *row)).collect();
    let started = paths.started();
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
    // What each path names -- for a type, each path cut after each of its
    // words -- once for each way it is read: the rows by their lines.
    let mut reached: BTreeMap<(&[String], bool, usize), BTreeSet<usize>> = BTreeMap::new();
    // Each row a type's finding names, by the line it is found at: one
    // naming, `<gtk::Stack>::new`, is one finding.
    let mut said: BTreeSet<(usize, usize)> = BTreeSet::new();
    for (name, span) in paths.lifted() {
        let reading = match name {
            Name::Path(reading) => reading,
            Name::Module(module) => {
                found(
                    *span,
                    format!(
                        "lifts clippy::{lint_name} over the module {module}, whose code is another \
                         file's, read with no lift: lift it in that file, in the item that \
                         names what the file is granted"
                    ),
                );
                continue;
            }
            Name::Invoked(_) => continue,
        };
        // A type is named by a path that ends with it, or goes on to one of
        // its items: `adw::ViewStack::new` names `adw::ViewStack`.
        let shortest = |length: usize| if kind == Kind::Type { 1 } else { length };
        let mut named = BTreeSet::new();
        for cut in reading.cuts(shortest) {
            let rows_named = reached.entry(cut.key()).or_insert_with(|| {
                rows.iter()
                    .filter(|(row_words, _)| {
                        cut.reaches(row_words, own.as_deref(), bindings.globs_its_parent)
                    })
                    .map(|(_, row)| row.line)
                    .collect()
            });
            named.extend(rows_named.iter().copied());
        }
        for row in named.iter().filter_map(|line| by_line.get(line)) {
            lines.insert(row.line);
            if kind == Kind::Type && !said.insert((place(*span).0, row.line)) {
                continue;
            }
            if !row.owners.iter().any(|owner| owner == path) {
                found(
                    *span,
                    format!(
                        "names {} where it lifts clippy::{lint_name}, and {TABLE}'s row of it does \
                         not grant this file: a lift covers the {what} its file is granted, and \
                         no other",
                        row.item
                    ),
                );
            } else if path == MACHINE && row.item == START && !started.contains(&place(*span)) {
                found(
                    *span,
                    format!(
                        "starts a program by {START} that is none of {}, the three \u{a7}15.9 \
                         grants this file: start one of them by the constant {MACHINE_CRATE} \
                         names it by",
                        MACHINE_PROGRAMS.join(", ")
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

/// What the rows of `kind` refuse, in a finding's words.
fn refused(kind: Kind) -> &'static str {
    if kind == Kind::Type {
        "types"
    } else {
        "functions"
    }
}

/// The rows of `kind` of `table`, each as its path's words -- a type's
/// also at its crate's root, where gtk-rs and most crates export their
/// types again: `glib::object::SendWeakRef` as `glib::SendWeakRef` -- and
/// each of those again as each name `renames` gives its crate:
/// `gtk4::Stack` as `gtk::Stack` too -- those alone that the table refuses
/// in the file at `path` ([`refuses_in`]).
fn spelled<'table>(
    table: &'table Table,
    kind: Kind,
    renames: &Renames,
    path: &str,
) -> Vec<(Words, &'table Row)> {
    let mut rows = Vec::new();
    for row in table
        .rows
        .iter()
        .filter(|row| row.kind == kind && refuses_in(row, path))
    {
        let words: Words = row.item.split("::").map(str::to_owned).collect();
        let mut spellings = vec![words.clone()];
        if kind == Kind::Type
            && words.len() > 2
            && let (Some(first), Some(last)) = (words.first(), words.last())
        {
            spellings.push(vec![first.clone(), last.clone()]);
        }
        for spelling in spellings {
            // A path has a first word: `split` yields one even of "".
            let names = spelling.first().and_then(|first| renames.get(first));
            let rest = spelling.get(1..).unwrap_or_default();
            for name in names.into_iter().flatten() {
                let respelled = std::iter::once(name.clone())
                    .chain(rest.iter().cloned())
                    .collect();
                rows.push((respelled, row));
            }
            rows.push((spelling, row));
        }
    }
    rows
}

/// A file's imports, read as a lift's paths are read here: shared with
/// C-STATE-1 (`crate::state`), which asks the same of what each lift
/// stands on.
#[derive(Debug)]
pub(crate) struct Reading {
    /// What binds the file's words: its imports, resolved scope by scope
    /// ([`crate::imports`]), and its type aliases.
    bindings: Bindings,
    /// The name the paths of the file's crate begin with.
    own: Option<String>,
}

impl Reading {
    /// The imports of `file`, the file at `path` of `tree`.
    pub(crate) fn of(tree: &Tree, path: &str, file: &syn::File) -> Self {
        Self {
            bindings: Bindings::of(tree, path, file),
            own: crate_of(path),
        }
    }

    /// Whether `words`, a path as the file writes it with its first word at
    /// the line and column `at`, read by the `use`s in scope there -- a
    /// function's own among them -- names the function whose path is
    /// `row`.
    pub(crate) fn names(&self, words: &[String], at: (usize, usize), row: &[String]) -> bool {
        let reading = self.bindings.reading_at(at, kept(words.to_vec()));
        reading
            .cuts(|length| length)
            .iter()
            .any(|cut| cut.reaches(row, self.own.as_deref(), self.bindings.globs_its_parent))
    }
}

/// Whether `reading`, a path as its imports read it in a file of the crate
/// `own`, names the function or the type `row`: its words end with the
/// row's. A word alone names a local thing.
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
            (krate.within.starts_with("src/") || krate.within == "build.rs")
                && row.product.iter().any(|name| name == krate.folder)
        })
}

/// The word `ident` is, read as the compiler reads it: `r#fork` as `fork`.
fn word(ident: &Ident) -> String {
    ident.unraw().to_string()
}

/// Whether `attribute` lifts `lint_name`: an `expect`, an `allow` or a
/// `cfg_attr` that names it.
fn lifts(attribute: &syn::Attribute, lint_name: &str) -> bool {
    let syn::Meta::List(list) = &attribute.meta else {
        return false;
    };
    list.path
        .get_ident()
        .is_some_and(|ident| LIFTS.contains(&word(ident).as_str()))
        && holds(list.tokens.clone(), lint_name)
}

/// Whether `tokens` name `lint_name`, at any depth.
fn holds(tokens: TokenStream, lint_name: &str) -> bool {
    tokens.into_iter().any(|token| match token {
        TokenTree::Group(group) => holds(group.stream(), lint_name),
        TokenTree::Ident(ident) => word(&ident) == lint_name,
        _ => false,
    })
}

/// What binds a file's words: its imports, resolved scope by scope
/// ([`crate::imports`]: a `use`, renamed or not, in a group, an import of
/// an import, an `extern crate`), its type aliases, each with the path its
/// type is, and whether it globs a module's own words, whose names may be
/// the imports of another file.
#[derive(Debug)]
struct Bindings {
    /// The file's imports.
    imports: Rc<Imports>,
    /// Each type alias of the file, with the path its type is, in full.
    aliases: BTreeMap<String, Words>,
    /// Whether the file globs a module's own words (`use super::*`).
    globs_its_parent: bool,
    /// No glob: what a path read in full sees.
    none: Rc<[Words]>,
}

impl Bindings {
    /// What binds the words of `file`, at `path` of `tree`.
    fn of(tree: &Tree, path: &str, file: &syn::File) -> Self {
        let imports = Imports::at(tree, path, file);
        let mut aliases = Aliases {
            imports: &imports,
            found: BTreeMap::new(),
            relative_globs: false,
        };
        aliases.visit_file(file);
        let (aliases, globs_its_parent) = (aliases.found, aliases.relative_globs);
        Self {
            imports,
            aliases,
            globs_its_parent,
            none: Rc::from([]),
        }
    }

    /// The path of `written`, its first word at `at`, as the file reads
    /// it.
    fn reading(&self, at: Span, written: Words) -> PathRead {
        let resolved = self.imports.resolve_words(at, &written);
        self.read_as(written, resolved)
    }

    /// The path of `written`, its first word at the line and column `at`,
    /// as the file reads it there.
    fn reading_at(&self, at: (usize, usize), written: Words) -> PathRead {
        let resolved = self.imports.resolve_words_at(at, &written);
        self.read_as(written, resolved)
    }

    /// The path a `use`'s `leaf` imports, as its `use` reads it, written
    /// from the root where `global`: [`Imports::resolve_leaf`].
    fn leaf_reading(&self, leaf: &Leaf, global: bool) -> PathRead {
        let resolved = self.imports.resolve_leaf(leaf, global);
        self.read_as(leaf.words(), resolved)
    }

    /// The path `written`, which the file's imports resolve as `resolved`.
    fn read_as(&self, written: Words, resolved: Resolved) -> PathRead {
        let (full, globs) = match resolved.by {
            By::Import => (Some(resolved.path), Rc::clone(&self.none)),
            By::Module => (
                written.split_first().and_then(|(first, rest)| {
                    self.aliases.get(first).map(|alias| joined(alias, rest))
                }),
                Rc::clone(&self.none),
            ),
            By::Written { globs } => (None, globs),
        };
        PathRead {
            written: kept(written),
            full: full.map(kept),
            globs,
        }
    }
}

/// A file's type aliases, each with the path its type is as the file's
/// imports resolve it, and whether a `use` of it globs a module's own
/// words.
struct Aliases<'i> {
    /// The file's imports.
    imports: &'i Imports,
    /// The aliases found.
    found: BTreeMap<String, Words>,
    /// Whether a glob of a module's own words was found.
    relative_globs: bool,
}

impl<'ast> Visit<'ast> for Aliases<'_> {
    fn visit_item_use(&mut self, item: &'ast syn::ItemUse) {
        self.relative_globs |= leaves(&item.tree).iter().any(|leaf| {
            leaf.name().is_none()
                && leaf
                    .words()
                    .iter()
                    .all(|part| RELATIVE.contains(&part.as_str()))
        });
    }

    fn visit_item_type(&mut self, item: &'ast syn::ItemType) {
        if let syn::Type::Path(aliased) = &*item.ty
            && aliased.qself.is_none()
        {
            let path = self.imports.resolve(&aliased.path).path;
            self.found.insert(word(&item.ident), kept(path));
        }
        visit::visit_item_type(self, item);
    }
}

/// A path a file names, as its bindings read it: its last words as written
/// -- `Self` read as the type of the `impl` it is in -- and where a `use`
/// in scope or a type alias binds its first word, its last words in full;
/// and the modules the globs in scope read.
#[derive(Debug)]
struct PathRead {
    /// Its last words, as written.
    written: Words,
    /// Its last words in full, where its first word is bound.
    full: Option<Words>,
    /// The modules the globs in scope read, in full.
    globs: Rc<[Words]>,
}

impl PathRead {
    /// Each way the path may be looked up, cut after each of its words
    /// from the `shortest`th on: in full where it is bound, as written
    /// otherwise.
    fn cuts(&self, shortest: impl Fn(usize) -> usize) -> Vec<Cut<'_>> {
        let (words, full) = match &self.full {
            Some(full) => (full, true),
            None => (&self.written, false),
        };
        (shortest(words.len())..=words.len())
            .map(|end| Cut {
                words: &words[..end],
                full,
                globs: &self.globs,
            })
            .collect()
    }

    /// The paths it is read as: in full where it is bound, as written
    /// otherwise.
    fn read(&self) -> &[String] {
        self.full.as_deref().unwrap_or(&self.written)
    }
}

/// A path's words, cut after one of them, as one of a row's is looked for.
#[derive(Debug, Clone, Copy)]
struct Cut<'r> {
    /// The words.
    words: &'r [String],
    /// Whether they are the path in full, a `use`'s or an alias's.
    full: bool,
    /// The modules the globs in scope read.
    globs: &'r Rc<[Words]>,
}

impl<'r> Cut<'r> {
    /// What the cut is looked up by: a path read in full sees no glob, one
    /// as written the globs of its scope.
    fn key(&self) -> (&'r [String], bool, usize) {
        let globs = if self.full {
            0
        } else {
            Rc::as_ptr(self.globs).cast::<()>() as usize
        };
        (self.words, self.full, globs)
    }

    /// Whether the cut, in a file of the crate `own`, names the function or
    /// the type `row`: in full, by its words; as written, by its words, or
    /// after a glob in scope, or -- a word alone in a file that globs its
    /// parent -- as a function or a type of a module. A glob can make a
    /// path name the row only where its words end the row's, and is looked
    /// through for such a path alone, so that the work is bounded by the
    /// rows' few words rather than by the file's globs.
    fn reaches(&self, row: &[String], own: Option<&str>, globs_its_parent: bool) -> bool {
        if names(self.words, row, own) {
            return true;
        }
        if self.full || self.words.len() >= row.len() || !aligned(self.words, row, own) {
            return false;
        }
        self.globs
            .iter()
            .any(|module| names(&joined(module, self.words), row, own))
            || (globs_its_parent
                && self.words.len() == 1
                && row.len() > 1
                && row[row.len() - 2].starts_with(|first: char| first.is_ascii_lowercase()))
    }
}

/// What a file names, in the order it is written.
#[derive(Debug)]
enum Name {
    /// A path, as the file reads it.
    Path(PathRead),
    /// A module whose code is another file's: `mod shell;`.
    Module(String),
    /// A macro invoked, by its last word.
    Invoked(String),
}

/// What a file names, each with its place and whether an item that holds
/// it lifts the lint, the file's own macros, and the machine's calls.
#[derive(Debug)]
struct Paths<'b> {
    /// The lint whose lifts are read: `disallowed_methods` or
    /// `disallowed_types`.
    lint: &'static str,
    /// What binds the file's words.
    bindings: &'b Bindings,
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
    /// the function's first word, and the argument as the file reads it.
    calls: Vec<((usize, usize), PathRead)>,
}

impl<'b> Paths<'b> {
    /// Nothing read yet of a file whose words `bindings` bind, of the lifts
    /// of `lint`.
    fn new(lint: &'static str, bindings: &'b Bindings) -> Self {
        Self {
            lint,
            bindings,
            named: Vec::new(),
            open: Vec::new(),
            inside: Vec::new(),
            macros: BTreeMap::new(),
            selves: Vec::new(),
            calls: Vec::new(),
        }
    }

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

    /// The places of the machine's starts of one of its three programs:
    /// each call whose argument is one of their constants, as
    /// [`MACHINE_CRATE`] names it -- from its root, by its name or, in the
    /// launch, which is its own file, by `crate`.
    fn started(&self) -> BTreeSet<(usize, usize)> {
        self.calls
            .iter()
            .filter(|(_, argument)| {
                let reading = argument.read();
                reading
                    .first()
                    .is_some_and(|root| [MACHINE_CRATE, "crate"].contains(&root.as_str()))
                    && reading
                        .last()
                        .is_some_and(|last| MACHINE_PROGRAMS.contains(&last.as_str()))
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
        let reading = self.bindings.reading(place, read);
        self.named.push((Name::Path(reading), place));
    }

    /// The paths among a macro's `tokens`: words joined by `::`, but a
    /// name a method or a field is called by, after a `.`.
    fn tokens(&mut self, tokens: TokenStream) {
        let trees: Vec<TokenTree> = tokens.into_iter().collect();
        let mut index = 0;
        while index < trees.len() {
            match &trees[index] {
                TokenTree::Group(group) => self.tokens(group.stream()),
                TokenTree::Ident(first)
                    if !(index > 0 && is_punct_of(trees.get(index - 1), '.')) =>
                {
                    let mut words = vec![first.clone()];
                    while is_punct_of(trees.get(index + 1), ':')
                        && is_punct_of(trees.get(index + 2), ':')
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

impl<'ast> Visit<'ast> for Paths<'_> {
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
        if lifts(attribute, self.lint) {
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
            let at = qualified.lt_token.spans[0];
            let reading = self.bindings.reading(at, words);
            self.named.push((Name::Path(reading), at));
        }
        visit::visit_expr_path(self, expression);
    }

    // Each path a `use` imports ([`leaves`]), a glob's aside, read as the
    // `use` reads it where it stands.
    fn visit_item_use(&mut self, used: &'ast syn::ItemUse) {
        for attribute in &used.attrs {
            self.visit_attribute(attribute);
        }
        self.visit_visibility(&used.vis);
        for leaf in leaves(&used.tree) {
            if leaf.name().is_some() {
                let place = leaf.path.first().map_or_else(Span::call_site, Ident::span);
                let reading = self
                    .bindings
                    .leaf_reading(&leaf, used.leading_colon.is_some());
                self.named.push((Name::Path(reading), place));
            }
        }
    }

    // A lift a macro's tokens write stands on what the macro expands to,
    // which no syntax tree holds: the item that holds the macro lifts it.
    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        if holds(mac.tokens.clone(), self.lint) {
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
            let words: Words = argument
                .path
                .segments
                .iter()
                .map(|segment| word(&segment.ident))
                .collect();
            let at = argument
                .path
                .segments
                .first()
                .map_or_else(Span::call_site, |first| first.ident.span());
            let reading = self.bindings.reading(at, words);
            self.calls.push((place(first.ident.span()), reading));
        }
        visit::visit_expr_call(self, call);
    }
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;
    use std::time::Instant;

    use atomos_testkit::timeout::Timeout;
    use syn::visit::Visit as _;

    use super::{Bindings, Name, Paths, Renames, Words, covered};
    use crate::Tree;
    use crate::owners::{Kind, read};

    /// Verifies: REQ-CI-6169. Technique: partition -- a leaf whose name is
    /// its own first word, one renamed, one through another `use`'s
    /// binding. Oracle: specification -- a `use`'s path is read as the
    /// `use` imports it, its own name never read as its first word.
    #[test]
    fn a_use_s_path_is_read_as_the_use_imports_it() {
        let file = syn::parse_file(
            "#[allow(unused_imports)]\nuse log::log;\nuse std::process as spawned;\nuse \
             spawned::Command;\nm!();\n",
        )
        .expect("a file");
        let bindings = Bindings::of(&Tree::new(), "crates/atomos-alpha/src/lib.rs", &file);
        let mut paths = Paths::new("disallowed_methods", &bindings);
        paths.visit_file(&file);
        let read: Vec<(Words, Option<Words>)> = paths
            .named
            .iter()
            .filter_map(|(name, _)| match name {
                Name::Path(reading) => Some((reading.written.clone(), reading.full.clone())),
                Name::Module(_) | Name::Invoked(_) => None,
            })
            .collect();
        let words = |path: &str| path.split("::").map(str::to_owned).collect::<Words>();
        assert_eq!(
            read,
            [
                (words("log::log"), None),
                (words("std::process"), None),
                (
                    words("spawned::Command"),
                    Some(words("std::process::Command"))
                ),
                (words("m"), None),
            ]
        );
    }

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
        let found = covered(
            &Tree::new(),
            "crates/atomos-alpha/src/lib.rs",
            file.as_bytes(),
            &table,
            Kind::Method,
            &Renames::new(),
        )
        .findings;
        let took = started.elapsed();
        assert!(took < Timeout::Answer.duration(), "{took:?}");
        assert_eq!(found.len(), 10_000);
    }

    /// Verifies: REQ-CI-59. Technique: stress. Oracle: specification.
    /// A type's path is cut after each of its words, and each cut is looked
    /// up once: 10,000 globs, and 10,000 paths each that go on from a
    /// type's last word -- which every glob could bring in -- and from the
    /// type under its crate's workspace name, inside one lift of
    /// `clippy::disallowed_types`, are read within the bound that reading
    /// every cut through every glob -- some 2 * 10^8 paths made -- would
    /// not keep; each path of the type is found once, and no glob brings
    /// it in.
    #[test]
    fn the_work_is_bounded_however_many_globs_a_lift_of_types_reads() {
        let (table, unread) = read("type\tgtk4::Stack\t-\twhere-depended\ta template's stack\n");
        assert_eq!(unread, []);
        let mut file = String::new();
        for index in 0..10_000 {
            let _ = writeln!(file, "use m{index}::n::*;");
        }
        file.push_str("#[expect(clippy::disallowed_types, reason = \"x\")]\nfn f() {\n");
        for index in 0..10_000 {
            let _ = writeln!(
                file,
                "    let _ = Stack::f{index}; let _ = gtk::Stack::f{index};"
            );
        }
        file.push_str("}\n");
        let renames = Renames::from([("gtk4".to_owned(), ["gtk".to_owned()].into())]);
        let started = Instant::now();
        let found = covered(
            &Tree::new(),
            "crates/atomos-alpha/src/lib.rs",
            file.as_bytes(),
            &table,
            Kind::Type,
            &renames,
        )
        .findings;
        let took = started.elapsed();
        assert!(took < Timeout::Answer.duration(), "{took:?}");
        assert_eq!(found.len(), 10_000);
    }

    /// Verifies: M22.622. Technique: decision table over the repository's
    /// own table. Oracle: decision 0149 as amended 2026-12-27 and decision
    /// 0205 -- the door to an inotify instance and to a fanotify group, and
    /// the C library's calls beneath them, are rows that `clippy.toml`
    /// refuses: inside a lift, the file a row grants calls its door, and a
    /// file it does not -- the installer's watch and a test's wait for a
    /// file, which moved onto the one watch, among them -- is found calling
    /// it;
    /// the C library's call without flags, and rustix's, are granted to
    /// none; and the type of what a watch is told is named where the door
    /// is granted and in the loop's watch, which chooses it, alone.
    #[test]
    fn the_file_system_s_watches_are_called_where_their_rows_grant_alone() {
        let text =
            std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/owners.tsv"))
                .expect("the table read");
        let (table, unread) = read(&text);
        assert_eq!(unread, []);
        let clippy = crate::owners::clippy_entries(&table);
        let raw = "crates/atomos-syscall/src/raw/fs.rs";
        let watch = "crates/atomos-event-loop/src/watch/instance.rs";
        let moved = [
            "crates/atomos-installer/src/attached.rs",
            "crates/atomos-oci/tests/fetch.rs",
        ];
        for (kind, door, granted, refused) in [
            (
                Kind::Method,
                "atomos_syscall::fs::inotify::init",
                Some(watch),
                moved,
            ),
            (
                Kind::Type,
                "atomos_syscall::fs::inotify::WatchFlags",
                Some("crates/atomos-event-loop/src/watch/files.rs"),
                moved,
            ),
            (
                Kind::Method,
                "atomos_syscall::fs::fanotify::init",
                Some("crates/atomos-search-feed/src/service.rs"),
                [watch, "crates/atomos-search-feed/src/grant.rs"],
            ),
            (
                Kind::Method,
                "libc::inotify_init1",
                Some(raw),
                [watch, "crates/atomos-syscall/src/fs/inotify.rs"],
            ),
            (
                Kind::Method,
                "libc::fanotify_init",
                Some(raw),
                [watch, "crates/atomos-syscall/src/fs/fanotify.rs"],
            ),
            (Kind::Method, "libc::inotify_init", None, [raw, watch]),
            (
                Kind::Method,
                "rustix::fs::inotify::init",
                None,
                [raw, watch],
            ),
        ] {
            let row = table
                .rows
                .iter()
                .find(|row| row.kind == kind && row.item == door)
                .expect(door);
            assert_eq!(row.owners.is_empty(), granted.is_none(), "{door}");
            assert!(
                clippy.contains(&format!(
                    "{{ path = \"{door}\", reason = \"{}\", allow-invalid = true }}",
                    row.reason
                )),
                "Clippy refuses {door} with its row's reason"
            );
            // A type is named by a path that goes on to one of its items.
            let (lint, named) = if kind == Kind::Type {
                ("disallowed_types", format!("{door}::CREATE"))
            } else {
                ("disallowed_methods", door.to_owned())
            };
            let file = format!(
                "#[expect(clippy::{lint}, reason = \"x\")]\nfn f() {{\n    let _ = {named};\n}}\n"
            );
            let found = |path: &str| {
                covered(path, file.as_bytes(), &table, kind, &Renames::new())
                    .findings
                    .len()
            };
            if let Some(granted) = granted {
                assert_eq!(found(granted), 0, "{door} in {granted}");
            }
            for refused in refused {
                assert_eq!(found(refused), 1, "{door} in {refused}");
            }
        }
    }

    /// Verifies: REQ-CI-6252. Technique: fault injection -- a lift of the
    /// raw poll(2) planted in files the row does not grant, the call
    /// written by its path, by a name imported for it, by its module
    /// imported under another name, after a glob of its module or of the
    /// file's parent, and within atomos-syscall by the crate's own words.
    /// Oracle: decision 0149 -- `clippy.toml` refuses the call everywhere,
    /// with the row's reason, and the lift that keeps it is found in each
    /// file the row does not grant -- among them the six program files
    /// whose tests took the test kit's look -- and in none of the files it
    /// grants for good.
    #[test]
    fn the_raw_poll_is_lifted_where_its_row_grants_alone() {
        let text =
            std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/owners.tsv"))
                .expect("the table read");
        let (table, unread) = read(&text);
        assert_eq!(unread, []);
        let door = "atomos_syscall::event::poll";
        let row = table
            .rows
            .iter()
            .find(|row| row.kind == Kind::Method && row.item == door)
            .expect(door);
        assert!(
            crate::owners::clippy_entries(&table).contains(&format!(
                "{{ path = \"{door}\", reason = \"{}\", allow-invalid = true }}",
                row.reason
            )),
            "Clippy refuses {door} with its row's reason"
        );
        // The files granted for good, atomos-syscall's and the loop's: a
        // file granted until its mover takes it off the row is no sample,
        // or the mover's shrink of the row would turn this case red.
        let granted = [
            "crates/atomos-event-loop/src/signals.rs",
            "crates/atomos-syscall/src/event/mod.rs",
            "crates/atomos-syscall/src/time.rs",
        ];
        for path in granted {
            assert!(
                ["crates/atomos-syscall/", "crates/atomos-event-loop/"]
                    .iter()
                    .any(|owner| path.starts_with(owner)),
                "{path} is granted for good"
            );
        }
        let refused = [
            "crates/atomos-a/src/lib.rs",
            "crates/atomos-testkit/src/run.rs",
            "crates/atomos-engine/src/sandbox/mod.rs",
            "crates/atomos-engine/src/variables.rs",
            "crates/atomos-graphics/src/readback.rs",
            "crates/atomos-hotplug/src/kernel.rs",
            "crates/atomos-init/src/entered.rs",
            "crates/atomos-time/src/hypervisor.rs",
            "crates/atomos-testkit/src/bus/mod.rs",
        ];
        let lift = "#[expect(clippy::disallowed_methods, reason = \"x\")]\nfn f() {\n";
        let spellings = [
            ("", "atomos_syscall::event::poll"),
            ("use atomos_syscall::event::poll;\n", "poll"),
            ("use atomos_syscall::event as waits;\n", "waits::poll"),
            ("use atomos_syscall::event::*;\n", "poll"),
            ("use super::*;\n", "poll"),
        ];
        let found = |path: &str, file: &str| {
            covered(path, file.as_bytes(), &table, Kind::Method, &Renames::new())
                .findings
                .len()
        };
        for (imported, called) in spellings {
            let file = format!("{imported}{lift}    let _ = {called}(&mut [], None);\n}}\n");
            for path in granted {
                assert!(row.owners.iter().any(|owner| owner == path), "{path}");
                assert_eq!(found(path, &file), 0, "{called} in {path}");
            }
            for path in refused {
                assert!(!row.owners.iter().any(|owner| owner == path), "{path}");
                assert_eq!(found(path, &file), 1, "{called} in {path}");
            }
        }
        // Within atomos-syscall a path may begin with the crate's own words.
        for called in ["crate::event::poll", "super::event::poll"] {
            let file = format!("{lift}    let _ = {called}(&mut [], None);\n}}\n");
            assert_eq!(
                found("crates/atomos-syscall/src/time.rs", &file),
                0,
                "{called}"
            );
            assert_eq!(
                found("crates/atomos-syscall/src/landlock.rs", &file),
                1,
                "{called}"
            );
        }
    }
}
