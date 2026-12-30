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
//! it name `glib::SendWeakRef`. So inside every lift -- what an attribute
//! that names the lint (`expect` or `allow`, under a `cfg_attr` too) stands
//! on, as Clippy reads it: an item (a function, an impl's or a trait's, a
//! module, a whole file), a statement, an expression, an arm or a field's
//! value; or the innermost of these that holds a macro whose tokens name
//! the lint --, each path that names a function of a
//! `method` row of the table -- or, under a lift of `disallowed_types`, a
//! type of a `type` row -- must be one the row grants the file; every
//! other one is found where it is named. A name beside a lift is Clippy's
//! to refuse. A macro of the file's own that a
//! lift invokes is read as part of it, wherever it is defined, and what an
//! invocation hands a macro of the file's own that writes a lift is read
//! as inside that lift -- an invocation inside another macro's tokens
//! (`cfg_if!`'s, `assert!`'s) alike. A lift over a
//! module whose code is another file's -- `mod shell;` under a lift, or in
//! a file that lifts the lint for all it holds -- is found: that file is
//! read with no lift, so the lift is to stand in it. And the machine's
//! launch, `atomos-qemu`'s `launch/mod.rs`, starts the three programs §15.9
//! grants it and no other: each `Command::new` there is called with one of
//! the constants `atomos-qemu` names them by, `QEMU`, `SWTPM` and
//! `SWTPM_SETUP`, named from the crate's root -- as its own files name it
//! (`crate::tpm::SWTPM`) or another crate does (`atomos_qemu::tpm::SWTPM`).
//!
//! A path is read as the file's `use` declarations, `extern crate` renames
//! and type aliases bring it in, and a row's crate under every name the
//! workspace's `[workspace.dependencies]` gives it (`gtk` for `gtk4`) --
//! under another name, in a group, by a
//! glob of a named module, an import of an import, a word of the path that
//! a module re-exports -- and matched to a row's function or type from its
//! end, a type also by a path that goes on to one of its items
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
//! a row is read as that function or type. A macro's tokens are read for paths alike;
//! a name a method is called by, `.clone()`, is no path. Only the last
//! words of a path are kept, as many as a row's path can have, so that no
//! spelling makes the work grow with a path's length.
//!
//! A method called on a value, whose type Clippy resolves and a syntax
//! tree does not, is judged by its name, in a macro's tokens alike: under
//! a lift of `disallowed_methods`, a call `.accept()` whose name is the
//! last word of a type's or a trait's function of a `method` row -- a
//! module's function is called by its path alone, and a function of a
//! crate of the workspace with no receiver, or one of a crate the file's
//! crate does not hold, by no value ([`super::called`]) -- is found where no
//! row of that name grants the file, and where some do and others do not
//! (`accept` of `UnixListener`, granted, and of `TcpListener`, not) until
//! it is written by its path, `UnixListener::accept(&listener)`, which is
//! read as every path is; where every row of its name grants the file,
//! the lift covers the call whichever function it is. A value of a type
//! of no row's whose method shares a row's name is written by its path
//! too, which names no row.
//!
//! What it cannot see, said: a function a crate of the workspace exports
//! again under a path of its own, which the row's path does not end with,
//! a type a crate exports again elsewhere than at its root, a crate a
//! member's own manifest renames -- the root's `[workspace.dependencies]`
//! alone is read -- and a macro of another file's.

use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::Range;

use proc_macro2::{Delimiter, Ident, Span, TokenStream, TokenTree};
use syn::ext::IdentExt as _;
use syn::visit::{self, Visit};

use super::called::Callable;
use super::{ID, Kind, Row, TABLE, Table};
use crate::Finding;
use crate::syntax::{self, is_punct_of, place};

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

/// The machine's launch, the file §15.9 grants the start of its programs.
const MACHINE: &str = "crates/atomos-qemu/src/launch/mod.rs";

/// The crate that names the machine's programs.
const MACHINE_CRATE: &str = "atomos_qemu";

/// The constants of the three programs it starts, as `atomos-qemu` names
/// them: QEMU, the TPM's emulator and its manufacturer.
const MACHINE_PROGRAMS: [&str; 3] = ["QEMU", "SWTPM", "SWTPM_SETUP"];

/// The function the machine starts them through.
const START: &str = "std::process::Command::new";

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
/// names `renames` gives it too, and a method called on a value against
/// the rows `callable` says it may be.
pub(super) fn covered(
    path: &str,
    bytes: &[u8],
    table: &Table,
    kind: Kind,
    renames: &Renames,
    callable: &Callable,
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
    let mut imports = Imports::default();
    imports.visit_file(&file);
    imports.follow();
    let mut paths = Paths {
        lint: lint_name,
        ..Paths::default()
    };
    paths.visit_file(&file);
    let rows = spelled(table, kind, renames, path);
    let by_line: BTreeMap<usize, &Row> = rows.iter().map(|(_, row)| (row.line, *row)).collect();
    let calls = Calls::new(table, kind, callable, path, lint_name);
    let own = crate_of(path);
    let started = paths.started(&imports);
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
    // words -- once for each way it is written: the rows by their lines.
    let mut reached: HashMap<&[String], BTreeSet<usize>> = HashMap::new();
    // Each row a type's finding names, by the line it is found at: one
    // naming, `<gtk::Stack>::new`, is one finding.
    let mut said: BTreeSet<(usize, usize)> = BTreeSet::new();
    for (name, span) in paths.lifted() {
        let words = match name {
            Name::Path(words) => words,
            Name::Module(module) => {
                found(*span, over_module(lint_name, module));
                continue;
            }
            Name::Called(method) => {
                if let Some(message) = calls.judged(method) {
                    found(*span, message);
                }
                continue;
            }
            Name::Invoked(_) => continue,
        };
        // A type is named by a path that ends with it, or goes on to one of
        // its items: `adw::ViewStack::new` names `adw::ViewStack`.
        let shortest = if kind == Kind::Type { 1 } else { words.len() };
        let mut named = BTreeSet::new();
        for end in shortest..=words.len() {
            let cut = &words[..end];
            let rows_named = reached.entry(cut).or_insert_with(|| {
                rows.iter()
                    .filter(|(row_words, _)| imports.reaches(cut, row_words, own.as_deref()))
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

/// What a lift that holds a module whose code is another file's is told.
fn over_module(lint_name: &str, module: &str) -> String {
    format!(
        "lifts clippy::{lint_name} over the module {module}, whose code is another file's, read \
         with no lift: lift it in that file, in the item that names what the file is granted"
    )
}

/// The methods a file's lifts call on a value, judged by their names.
struct Calls<'t> {
    /// The rows a method called on a value may be, by their function's
    /// name: each type's or trait's function of a `method` row -- a
    /// module's is called by its path alone -- and none under a lift of
    /// types.
    methods: BTreeMap<&'t str, Vec<&'t Row>>,
    /// Which of them a value of the file's crate can reach.
    callable: &'t Callable,
    /// The file's path.
    path: &'t str,
    /// The lint its lifts lift.
    lint_name: &'static str,
    /// The packages the file's crate holds, read once, where a call asks.
    beneath: OnceCell<Option<BTreeSet<String>>>,
}

impl<'t> Calls<'t> {
    /// The methods the lifts of `kind`'s lint, `lint_name`, call in the
    /// file at `path`, to be judged against `table` as `callable` says.
    fn new(
        table: &'t Table,
        kind: Kind,
        callable: &'t Callable,
        path: &'t str,
        lint_name: &'static str,
    ) -> Self {
        let mut methods: BTreeMap<&str, Vec<&Row>> = BTreeMap::new();
        for row in table
            .rows
            .iter()
            .filter(|row| kind == Kind::Method && row.kind == kind && !row.is_free())
        {
            methods.entry(row.function()).or_default().push(row);
        }
        Self {
            methods,
            callable,
            path,
            lint_name,
            beneath: OnceCell::new(),
        }
    }

    /// What a lift is told of the method it calls on a value by `method`:
    /// nothing where no function of that name it may be is refused it --
    /// a row of a crate's product refuses nothing elsewhere
    /// ([`refuses_in`]).
    fn judged(&self, method: &str) -> Option<String> {
        let named = self.methods.get(method)?;
        let beneath = self
            .beneath
            .get_or_init(|| self.callable.beneath(self.path));
        let reached: Vec<&Row> = named
            .iter()
            .copied()
            .filter(|row| refuses_in(row, self.path) && self.callable.may_be(row, beneath.as_ref()))
            .collect();
        call_judged(method, &reached, self.path, self.lint_name)
    }
}

/// What a lift of `lint_name` in the file at `path` is told of a method
/// it calls on a value by `method`, `rows` the functions of that name it
/// may be: nothing where each grants the file -- or there is none --, and
/// else that the lift covers more than the file is granted, or that the
/// call is to be written by the path of what it is granted.
fn call_judged(method: &str, rows: &[&Row], path: &str, lint_name: &str) -> Option<String> {
    let (granted, refused): (Vec<&Row>, Vec<&Row>) = rows
        .iter()
        .partition(|row| row.owners.iter().any(|owner| owner == path));
    if refused.is_empty() {
        return None;
    }
    let listed = |rows: &[&Row]| {
        rows.iter()
            .map(|row| row.item.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    };
    Some(if granted.is_empty() {
        format!(
            "calls .{method}() on a value where it lifts clippy::{lint_name}, and {TABLE} grants \
             this file none of the functions of that name, {}: a lift covers the functions its \
             file is granted, and no other; a method of another type is called by that type's \
             path",
            listed(&refused)
        )
    } else {
        let by_path: Vec<String> = granted
            .iter()
            .map(|row| format!("{}::{}(...)", row.holder(), row.function()))
            .collect();
        format!(
            "calls .{method}() on a value where it lifts clippy::{lint_name}, and of the \
             functions of that name {TABLE} grants this file {}, not {}: write the call by the \
             path of what the file is granted, {}, so that the lift covers that alone -- or, a \
             method of another type, by that type's path",
            listed(&granted),
            listed(&refused),
            by_path.join(" or ")
        )
    })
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
    /// the function or the type `row`: as written where its first word is no import,
    /// with each of its words that is one read as each path it was imported
    /// as, or after a glob. An import or a glob can make a path name the row
    /// only where the rest of its words end the row's, and is looked through
    /// for such a path alone, so that the work is bounded by the rows' few
    /// words rather than by the file's imports -- a type's path cut after
    /// each of its words is looked up once for each cut.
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
    /// A method called on a value, by its name: `.accept()`.
    Called(String),
}

/// What a file names, each with its place and whether a scope that holds
/// it lifts the lint, the file's own macros, and the machine's calls.
#[derive(Debug, Default)]
struct Paths {
    /// The lint whose lifts are read: `disallowed_methods` or
    /// `disallowed_types`.
    lint: &'static str,
    /// Each name, with the place of its first word.
    named: Vec<(Name, Span)>,
    /// Whether each scope open -- the file, then each item, statement,
    /// expression, arm or field's value inside the last -- lifts the lint
    /// by an attribute or a macro's tokens of its own.
    open: Vec<bool>,
    /// The names inside a scope that lifts the lint, by their places in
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
    /// Each macro invoked, by its last word, with the names the tokens it
    /// is handed hold.
    handed: Vec<(String, Range<usize>)>,
    /// The file's own macros whose definitions write a lift: what an
    /// invocation hands one may stand inside it.
    lifting: BTreeSet<String>,
}

impl Paths {
    /// What is inside a scope that lifts the lint, each once: a scope's
    /// own, a macro's of the file's own that one invokes, and what an
    /// invocation hands a macro of the file's own that writes a lift.
    fn lifted(&self) -> impl Iterator<Item = &(Name, Span)> {
        let mut lifted = vec![false; self.named.len()];
        let mut ranges: Vec<Range<usize>> = self.inside.clone();
        ranges.extend(
            self.handed
                .iter()
                .filter(|(name, _)| self.lifting.contains(name))
                .map(|(_, range)| range.clone()),
        );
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
    fn started(&self, imports: &Imports) -> BTreeSet<(usize, usize)> {
        self.calls
            .iter()
            .filter(|(_, argument)| {
                imports.read_as(argument).iter().any(|reading| {
                    reading
                        .first()
                        .is_some_and(|root| [MACHINE_CRATE, "crate"].contains(&root.as_str()))
                        && reading
                            .last()
                            .is_some_and(|last| MACHINE_PROGRAMS.contains(&last.as_str()))
                })
            })
            .map(|(place, _)| *place)
            .collect()
    }

    /// A scope a lift can stand on -- an item, a statement, an
    /// expression, an arm or a field's value, which is what Clippy's lift
    /// by an attribute on it covers --, `visit` reading what it holds: the
    /// names within it are inside a lift where it lifts the lint. Its
    /// range in `named`.
    fn scope(&mut self, visit: impl FnOnce(&mut Self)) -> Range<usize> {
        let start = self.named.len();
        self.open.push(false);
        visit(self);
        let range = start..self.named.len();
        if self.open.pop() == Some(true) {
            self.inside.push(range.clone());
        }
        range
    }

    /// The innermost scope open lifts the lint.
    fn lift(&mut self) {
        // The file is open while it is read: there is always a scope.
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

    /// The paths among a macro's `tokens` -- words joined by `::` -- and
    /// the methods called on a value: a name after a `.` that is no
    /// range's `..`, followed by its arguments or a turbofish. A field's
    /// name after a `.` is neither. A macro invoked among them,
    /// `lifted!(...)`, is invoked as one syn reads, with the tokens it is
    /// handed.
    fn tokens(&mut self, tokens: TokenStream) {
        let trees: Vec<TokenTree> = tokens.into_iter().collect();
        let mut index = 0;
        while index < trees.len() {
            match &trees[index] {
                TokenTree::Group(group) => self.tokens(group.stream()),
                TokenTree::Ident(name)
                    if index > 0
                        && is_punct_of(trees.get(index - 1), '.')
                        && !(index > 1 && is_punct_of(trees.get(index - 2), '.')) =>
                {
                    let called = match trees.get(index + 1) {
                        Some(TokenTree::Group(arguments)) => {
                            arguments.delimiter() == Delimiter::Parenthesis
                        }
                        next => is_punct_of(next, ':'),
                    };
                    if called {
                        self.named.push((Name::Called(word(name)), name.span()));
                    }
                }
                TokenTree::Ident(first) => {
                    let mut words = vec![first.clone()];
                    while is_punct_of(trees.get(index + 1), ':')
                        && is_punct_of(trees.get(index + 2), ':')
                        && let Some(TokenTree::Ident(next)) = trees.get(index + 3)
                    {
                        words.push(next.clone());
                        index += 3;
                    }
                    // `lifted!(...)` inside another macro's tokens is a
                    // macro invoked, read as `visit_macro` reads one.
                    if is_punct_of(trees.get(index + 1), '!')
                        && let Some(TokenTree::Group(handed)) = trees.get(index + 2)
                        && let Some(invoked) = words.last()
                    {
                        let start = self.named.len();
                        self.named
                            .push((Name::Invoked(word(invoked)), invoked.span()));
                        self.path(&words);
                        self.tokens(handed.stream());
                        self.handed.push((word(invoked), start..self.named.len()));
                        index += 2;
                    } else {
                        self.path(&words);
                    }
                }
                _ => {}
            }
            index += 1;
        }
    }
}

impl<'ast> Visit<'ast> for Paths {
    fn visit_file(&mut self, file: &'ast syn::File) {
        self.scope(|paths| visit::visit_file(paths, file));
    }

    fn visit_item(&mut self, item: &'ast syn::Item) {
        let range = self.scope(|paths| {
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
            if self.inside.last() == Some(&range) {
                self.lifting.insert(word(name));
            }
            self.macros.entry(word(name)).or_default().push(range);
        }
    }

    fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
        self.selves.push(type_words(&item.self_ty));
        visit::visit_item_impl(self, item);
        self.selves.pop();
    }

    fn visit_impl_item(&mut self, item: &'ast syn::ImplItem) {
        self.scope(|paths| visit::visit_impl_item(paths, item));
    }

    fn visit_trait_item(&mut self, item: &'ast syn::TraitItem) {
        self.scope(|paths| visit::visit_trait_item(paths, item));
    }

    // A lift on a statement, an expression, an arm or a field's value
    // covers that alone, as Clippy reads it: a name beside it is Clippy's.
    fn visit_local(&mut self, local: &'ast syn::Local) {
        self.scope(|paths| visit::visit_local(paths, local));
    }

    fn visit_stmt_macro(&mut self, statement: &'ast syn::StmtMacro) {
        self.scope(|paths| visit::visit_stmt_macro(paths, statement));
    }

    fn visit_expr(&mut self, expression: &'ast syn::Expr) {
        self.scope(|paths| visit::visit_expr(paths, expression));
    }

    fn visit_arm(&mut self, arm: &'ast syn::Arm) {
        self.scope(|paths| visit::visit_arm(paths, arm));
    }

    fn visit_field_value(&mut self, field: &'ast syn::FieldValue) {
        self.scope(|paths| visit::visit_field_value(paths, field));
    }

    // An attribute lifts the lint for the scope it stands on, and names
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
            self.named
                .push((Name::Path(kept(words)), qualified.lt_token.spans[0]));
        }
        visit::visit_expr_path(self, expression);
    }

    fn visit_use_tree(&mut self, tree: &'ast syn::UseTree) {
        self.tree(tree, Vec::new());
    }

    // A lift a macro's tokens write stands on what the macro expands to,
    // which no syntax tree holds: the scope that holds the macro lifts it.
    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        if holds(mac.tokens.clone(), self.lint) {
            self.lift();
        }
        let invoked = mac.path.segments.last().map(|last| &last.ident);
        let start = self.named.len();
        self.named
            .extend(invoked.map(|name| (Name::Invoked(word(name)), name.span())));
        self.visit_path(&mac.path);
        self.tokens(mac.tokens.clone());
        self.handed
            .extend(invoked.map(|name| (word(name), start..self.named.len())));
    }

    // `listener.accept()`: a method called on a value, by its name.
    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        self.named
            .push((Name::Called(word(&call.method)), call.method.span()));
        visit::visit_expr_method_call(self, call);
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

    use super::{Callable, Renames, covered};
    use crate::Tree;
    use crate::owners::called::LOCK;
    use crate::owners::{Kind, read};

    /// The accept core's file, granted `UnixListener::accept` alone.
    const ACCEPTING: &str = "crates/atomos-serving/src/accepting.rs";

    /// A file granted both listeners' `accept`.
    const BOTH: &str = "crates/atomos-alpha/src/both.rs";

    /// The listeners' rows: `accept` of a Unix listener granted to
    /// [`ACCEPTING`] and [`BOTH`], of a TCP listener to [`BOTH`] alone,
    /// either's `incoming` to none; a module's function; and `exists`,
    /// refused in atomos-alpha's product alone.
    const LISTENERS: &str = "method\tstd::os::unix::net::UnixListener::accept\tcrates/atomos-serving/src/accepting.rs,crates/atomos-alpha/src/both.rs\teverywhere\tone paused accept\nmethod\tstd::net::TcpListener::accept\tcrates/atomos-alpha/src/both.rs\teverywhere\tone paused accept\nmethod\tstd::os::unix::net::UnixListener::incoming\t-\teverywhere\tone paused accept\nmethod\tstd::net::TcpListener::incoming\t-\teverywhere\tone paused accept\nmethod\tlibc::system\t-\twhere-depended\ta shell\nmethod\tstd::path::Path::exists\t-\tproduct of atomos-alpha\ta module resolves nothing\n";

    /// What a lift of `kind`'s lint in the file at `path`, `text`, is told
    /// under [`LISTENERS`]' rows: each finding as `line:column: message`.
    fn told(path: &str, text: &str, kind: Kind) -> Vec<String> {
        let (table, unread) = read(LISTENERS);
        assert_eq!(unread, []);
        covered(
            path,
            text.as_bytes(),
            &table,
            kind,
            &Renames::new(),
            &Callable::default(),
        )
        .findings
        .into_iter()
        .map(|finding| format!("{}:{}: {}", finding.line, finding.column, finding.message))
        .collect()
    }

    /// The places, `line:column`, of what [`told`] says under a lift of
    /// `clippy::disallowed_methods` whose message begins with `start`.
    fn places(path: &str, text: &str, start: &str) -> Vec<String> {
        told(path, text, Kind::Method)
            .into_iter()
            .filter_map(|said| {
                let (place, message) = said.split_once(": ")?;
                message.starts_with(start).then(|| place.to_owned())
            })
            .collect()
    }

    /// Verifies: REQ-CI-59. Technique: partition. Oracle: specification.
    /// The accept core's own form: a method called on a value inside a lift
    /// of `clippy::disallowed_methods`, whose type Clippy resolves and a
    /// syntax tree does not, is judged by its name. `incoming`, whose rows
    /// grant the file none, is found; `accept`, granted of a Unix listener
    /// and not of a TCP one, is found until it is written by its path, which
    /// then names the granted row; each message names the rows and the way
    /// out. A lift on a `let` alone, the core's form on a TCP listener,
    /// judges the call it stands on and none beside it.
    #[test]
    fn a_method_a_lift_calls_on_a_value_is_judged_by_the_rows_of_its_name() {
        let file = "use std::net::TcpListener;\nuse std::os::unix::net::UnixListener;\n#[expect(clippy::disallowed_methods, reason = \"x\")]\nfn serve(unix: &UnixListener, listener: &TcpListener) {\n    let _ = UnixListener::accept(unix);\n    for _ in listener.incoming() {}\n    let _ = listener.accept();\n}\n";
        assert_eq!(
            told(ACCEPTING, file, Kind::Method),
            [
                "6:23: calls .incoming() on a value where it lifts clippy::disallowed_methods, \
                 and ci/owners.tsv grants this file none of the functions of that name, \
                 std::os::unix::net::UnixListener::incoming, std::net::TcpListener::incoming: a \
                 lift covers the functions its file is granted, and no other; a method of another \
                 type is called by that type's path",
                "7:22: calls .accept() on a value where it lifts clippy::disallowed_methods, and \
                 of the functions of that name ci/owners.tsv grants this file \
                 std::os::unix::net::UnixListener::accept, not std::net::TcpListener::accept: \
                 write the call by the path of what the file is granted, \
                 UnixListener::accept(...), so that the lift covers that alone -- or, a method \
                 of another type, by that type's path",
            ]
        );
        // Written by its path, the call is the granted function's, and the
        // TCP listener's by its path is found as a path is.
        let by_path = "use std::net::TcpListener;\nuse std::os::unix::net::UnixListener;\n#[expect(clippy::disallowed_methods, reason = \"x\")]\nfn serve(unix: &UnixListener, listener: &TcpListener) {\n    let _ = UnixListener::accept(unix);\n    let _ = TcpListener::accept(listener);\n}\n";
        assert_eq!(places(ACCEPTING, by_path, "calls"), Vec::<String>::new());
        assert_eq!(places(ACCEPTING, by_path, "names"), ["6:13"]);
        // In a closure, on a chained call and in a macro's tokens alike.
        let around = "use std::net::TcpListener;\n#[expect(clippy::disallowed_methods, reason = \"x\")]\nfn serve(listener: &TcpListener) {\n    let _ = || listener.accept();\n    let _ = listener.try_clone().map(|l| l.accept());\n    assert!(listener.accept().is_ok());\n}\n";
        assert_eq!(
            places(ACCEPTING, around, "calls .accept()"),
            ["4:25", "5:44", "6:22"]
        );
        // The accept core's form on a TCP listener: a lift on the `let`
        // alone judges its call; a call beside it is Clippy's.
        let statement = "fn incoming(\n    listener: &std::net::TcpListener,\n) -> impl Iterator<Item = Result<std::net::TcpStream, io::Error>> + '_ {\n    let _ = listener.incoming();\n    #[expect(\n        clippy::disallowed_methods,\n        reason = \"atomos-serving's one paused accept (decision 0381)\"\n    )]\n    let connections = listener.incoming();\n    let _ = listener.incoming();\n    connections\n}\n";
        assert_eq!(places(ACCEPTING, statement, "calls .incoming()"), ["9:32"]);
        assert_eq!(places(ACCEPTING, statement, ""), ["9:32"]);
        // Under a lift of types, a method called is no type's.
        let types = file.replace("disallowed_methods", "disallowed_types");
        assert_eq!(told(ACCEPTING, &types, Kind::Type), Vec::<String>::new());
    }

    /// Verifies: REQ-CI-59. Technique: partition. Oracle: specification.
    /// A method whose rows refuse it in one crate's product alone is judged
    /// there and nowhere else: called under a lift in that crate's library,
    /// it is found; in its tests, and in another crate's library, it is
    /// not, as Clippy's refusal there is lifted for nothing the row says.
    #[test]
    fn a_method_a_product_row_refuses_is_judged_in_that_product_alone() {
        let file = "#[expect(clippy::disallowed_methods, reason = \"x\")]\nfn f(path: &std::path::Path) -> bool {\n    path.exists()\n}\n";
        assert_eq!(
            places("crates/atomos-alpha/src/lib.rs", file, "calls .exists()"),
            ["3:10"]
        );
        assert_eq!(
            places("crates/atomos-alpha/tests/lib.rs", file, ""),
            Vec::<String>::new()
        );
        assert_eq!(
            places("crates/atomos-beta/src/lib.rs", file, ""),
            Vec::<String>::new()
        );
    }

    /// Verifies: REQ-CI-59. Technique: partition. Oracle: specification.
    /// A method of a name no row granting the file has is found wherever a
    /// lift calls it -- in a closure, in a chain, in a macro's tokens, by a
    /// turbofish, in a macro of the file's own the lift invokes, handed to
    /// a macro of the file's own that writes a lift, either invoked inside
    /// another macro's tokens too --; one every row of
    /// its name grants, in each of those forms, a module's function's name,
    /// a field's, a function called after a range's `..` and a call outside
    /// every lift are not; a path after a range's `..` in a macro's tokens
    /// is read as a path.
    #[test]
    fn a_method_called_on_a_value_is_found_wherever_a_lift_calls_it() {
        let file = "macro_rules! taken {\n    ($listener:expr) => {\n        $listener.incoming().next()\n    };\n}\n#[expect(clippy::disallowed_methods, reason = \"x\")]\nfn f(listener: &std::net::TcpListener, state: &State) {\n    let _ = listener.accept();\n    let _ = listener.system();\n    let _ = state.incoming;\n    let take = |l: &std::net::TcpListener| l.incoming().count();\n    let _ = listener.try_clone().map(|l| l.incoming().next());\n    assert!(listener.incoming().next().is_some());\n    assert!(state.incoming[0] || state.incoming);\n    let _ = format!(\"{:?}\", listener.incoming::<()>());\n    let _ = vec![0..incoming(), 0..libc::system(p)];\n    let _ = (|| listener.accept(), listener.try_clone().map(|l| l.accept()));\n    assert!(listener.accept().is_ok());\n    let _ = taken!(listener);\n}\nfn g(listener: &std::net::TcpListener) {\n    let _ = listener.incoming();\n}\n";
        assert_eq!(
            places(BOTH, file, "calls .incoming()"),
            ["3:19", "11:46", "12:44", "13:22", "15:38"]
        );
        assert_eq!(
            places(BOTH, file, "calls"),
            places(BOTH, file, "calls .incoming()")
        );
        assert_eq!(places(BOTH, file, "names"), ["16:36"]);
        // What an invocation hands a macro of the file's own that writes a
        // lift is inside the lift; beside it, Clippy's.
        let handed = "macro_rules! lifted {\n    ($($handed:tt)*) => {\n        #[expect(clippy::disallowed_methods, reason = \"x\")]\n        { $($handed)* }\n    };\n}\nfn f(listener: &std::net::TcpListener) {\n    lifted!(listener.incoming());\n    let _ = listener.incoming();\n}\n";
        assert_eq!(places(BOTH, handed, "calls"), ["8:22"]);
        // Invoked inside another macro's tokens, outside every lift, the
        // file's own macro that writes one is handed what it lifts alike.
        let wrapped = "macro_rules! lifted {\n    ($n:ident = $e:expr) => {\n        #[expect(clippy::disallowed_methods, reason = \"x\")]\n        let $n = $e;\n    };\n}\nfn f(listener: &std::net::TcpListener) {\n    cfg_if::cfg_if! { if #[cfg(unix)] { lifted!(c = listener.incoming()); } }\n    let _ = listener.incoming();\n}\n";
        assert_eq!(places(BOTH, wrapped, "calls"), ["8:62"]);
        // And one a lift invokes inside another macro's tokens is read as
        // part of the lift, as one invoked outside them is.
        let inside = "macro_rules! taken {\n    ($l:expr) => {\n        $l.incoming().next()\n    };\n}\n#[expect(clippy::disallowed_methods, reason = \"x\")]\nfn f(listener: &std::net::TcpListener) {\n    assert!(taken!(listener).is_some());\n}\nfn g(listener: &std::net::TcpListener) {\n    let _ = taken!(listener);\n}\n";
        assert_eq!(places(BOTH, inside, "calls"), ["3:12"]);
    }

    /// Verifies: REQ-CI-59. Technique: partition. Oracle: specification.
    /// A function no value of the file's crate can reach is no method call's:
    /// a parser of a crate of the workspace, which takes no receiver, is
    /// found nowhere, and a `where-depended` row's of a crate the file's
    /// crate's graph lacks is found only where the graph holds it; where
    /// nothing is known of the tree, both are found.
    #[test]
    fn a_function_no_value_of_the_crate_reaches_is_no_method_call_s() {
        let (table, unread) = read(
            "method\tatomos_dbus::names::ErrorName::read\t-\twhere-depended\ta parser\nmethod\tgio::Menu::append\t-\twhere-depended\ta label\n",
        );
        assert_eq!(unread, []);
        let mut tree = Tree::new();
        tree.insert(
            "crates/atomos-dbus/src/names.rs",
            "pub struct ErrorName;\nimpl ErrorName {\n    pub fn read(text: &str) -> Self { todo!() }\n}\n"
                .as_bytes(),
        );
        tree.insert(
            LOCK,
            "version = 4\n\n[[package]]\nname = \"atomos-alpha\"\nversion = \"0.1.0\"\ndependencies = [\n \"atomos-dbus\",\n]\n\n[[package]]\nname = \"atomos-beta\"\nversion = \"0.1.0\"\ndependencies = [\n \"atomos-dbus\",\n \"gio\",\n]\n\n[[package]]\nname = \"atomos-dbus\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"gio\"\nversion = \"0.20.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n"
                .as_bytes(),
        );
        let file = "#[expect(clippy::disallowed_methods, reason = \"x\")]\nfn f(menu: &Menu, bytes: &mut &[u8]) {\n    let _ = bytes.read(&mut []);\n    menu.append(None, None);\n}\n";
        let found = |path: &str, callable: &Callable| {
            covered(
                path,
                file.as_bytes(),
                &table,
                Kind::Method,
                &Renames::new(),
                callable,
            )
            .findings
            .into_iter()
            .map(|finding| format!("{}:{}", finding.line, finding.column))
            .collect::<Vec<_>>()
        };
        let known = Callable::of(&tree, &table);
        assert_eq!(
            found("crates/atomos-alpha/src/lib.rs", &known),
            Vec::<String>::new()
        );
        assert_eq!(found("crates/atomos-beta/src/lib.rs", &known), ["4:10"]);
        let unknown = Callable::default();
        assert_eq!(
            found("crates/atomos-alpha/src/lib.rs", &unknown),
            ["3:19", "4:10"]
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
            "crates/atomos-alpha/src/lib.rs",
            file.as_bytes(),
            &table,
            Kind::Method,
            &Renames::new(),
            &Callable::default(),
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
            "crates/atomos-alpha/src/lib.rs",
            file.as_bytes(),
            &table,
            Kind::Type,
            &renames,
            &Callable::default(),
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
                covered(
                    path,
                    file.as_bytes(),
                    &table,
                    kind,
                    &Renames::new(),
                    &Callable::default(),
                )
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
}
