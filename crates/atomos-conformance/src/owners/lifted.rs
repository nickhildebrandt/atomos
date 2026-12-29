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
//! read with no lift, so the lift is to stand in it. And the tester's
//! machine, `atomos-cli`'s `testing/qemu/mod.rs`, starts the three programs
//! §15.9 grants it and no other: QEMU by asking `atomos-qemu`'s machine to
//! start it, which alone names it (roadmap M0.265), so that no row grants
//! the file a way to start a program of the image's own; and the TPM's
//! emulator and its manufacturer by `Command::new`, each call with one of
//! the constants `atomos-qemu` names them by, `SWTPM` and `SWTPM_SETUP`,
//! imported from it.
//!
//! A row may grant the file one item of it alone (`<path>#<item>`,
//! `crate::items`): each path that names its function or type is then
//! held to the items it grants, by the item the path stands in, and a
//! type's method whose row grants items is read by its name as well --
//! `.recv_timeout(` on whatever value, in a macro's tokens too -- since a
//! syntax tree sees no path in a call on a value: a method called so names
//! each such row of its name, and is granted where any of them grants its
//! item. The item each lift stands in is said to the rule beside, by the
//! place of the word `clippy` that names the lint.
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
//! a row is read as that function or type. A macro's tokens are read for paths alike; a name a
//! method is called by, `.clone()`, is no path. Only the last words of a
//! path are kept, as many as a row's path can have, so that no spelling
//! makes the work grow with a path's length.
//!
//! What it cannot see, said: a method called on a value, whose type Clippy
//! resolves and a syntax tree does not, but of a row that grants items --
//! no row of a way to start a program is one; the build sandbox's ways in (`Installation::installed`,
//! a recipe's `build`) are, so a module's code lifts each
//! on the one statement that calls it, which review reads whole -- a
//! function a crate of the workspace exports again under a path of its
//! own, which the row's path does not end with, a type a crate exports
//! again elsewhere than at its root, a crate a member's own manifest
//! renames -- the root's `[workspace.dependencies]` alone is read -- and a
//! macro of another file's.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::Range;

use proc_macro2::{Ident, Span, TokenStream, TokenTree};
use syn::ext::IdentExt as _;
use syn::visit::{self, Visit};

use super::{ID, Kind, Row, TABLE, Table};
use crate::Finding;
use crate::items::Place;
use crate::syntax::{self, is_punct, place};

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

/// The tester's machine, the file §15.9 grants the start of its programs.
const MACHINE: &str = "crates/atomos-cli/src/testing/qemu/mod.rs";

/// The crate that names the machine's programs.
const MACHINE_CRATE: &str = "atomos_qemu";

/// The constants of the two programs it starts by [`START`], as
/// `atomos-qemu` names them: the TPM's emulator and its manufacturer. The
/// third, QEMU, `atomos-qemu`'s machine starts.
const MACHINE_PROGRAMS: [&str; 2] = ["SWTPM", "SWTPM_SETUP"];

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
    /// file -- or, in the tester's machine, starts a program that is none of
    /// its three.
    pub(super) findings: Vec<Finding>,
    /// The lines of the table's rows whose function or type a lift of the
    /// file names, granted or not, each with the item it is named in
    /// (`crate::items`).
    pub(super) named: BTreeSet<(usize, String)>,
    /// The item each lift of the lint stands in, by the place of the word
    /// `clippy` that names the lint.
    pub(super) lifts: BTreeMap<(usize, usize), String>,
    /// The name of each item of the file a row can grant: each function,
    /// constant and static.
    pub(super) grantable: BTreeSet<String>,
}

/// What the lifts of `kind`'s lint -- `clippy::disallowed_methods` or
/// `clippy::disallowed_types` -- cover in the file at `path`, `bytes`, read
/// against the rows of `kind` of `table`, each row's crate read under the
/// names `renames` gives it too.
pub(super) fn covered(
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
                ..Covered::default()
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
    let rows: Vec<(Words, &Row)> = spelled(table, kind, renames)
        .into_iter()
        .filter(|(_, row)| refuses_in(row, path))
        .collect();
    let by_line: BTreeMap<usize, &Row> = rows.iter().map(|(_, row)| (row.line, *row)).collect();
    let by_name = by_names(&by_line, kind, path);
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
    for (name, span, at) in paths.lifted() {
        let item = paths.places[*at].as_str();
        let words = match name {
            Name::Path(words) => words,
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
            Name::Called(method) => {
                let named = by_name.get(method.as_str()).map_or(&[][..], Vec::as_slice);
                lines.extend(named.iter().map(|row| (row.line, item.to_owned())));
                let grantable = paths.grantable.contains(item);
                if let Some(said) = called(method, named, (path, item, grantable), lint_name) {
                    found(*span, said);
                }
                continue;
            }
        };
        let named = rows_named(words, kind, &rows, &imports, own.as_deref(), &mut reached);
        for row in named.iter().filter_map(|line| by_line.get(line)) {
            lines.insert((row.line, item.to_owned()));
            if kind == Kind::Type && !said.insert((place(*span).0, row.line)) {
                continue;
            }
            let judged = Named {
                row,
                path,
                item,
                grantable: paths.grantable.contains(item),
                lint_name,
                what,
            };
            if let Some(said) = judged.said(path == MACHINE && !started.contains(&place(*span))) {
                found(*span, said);
            }
        }
    }
    findings.extend(shared(&paths, &by_line, path, lint_name));
    Covered {
        findings,
        named: lines,
        lifts: paths
            .lifts
            .iter()
            .map(|(at, place)| (*at, paths.places[*place].clone()))
            .collect(),
        grantable: paths.grantable,
    }
}

/// The lines of the rows of `rows` the path `words` names, read through
/// `imports` in a file of the crate `own`, each way of writing it looked up
/// once in `reached`. A type is named by a path that ends with it, or goes
/// on to one of its items: `adw::ViewStack::new` names `adw::ViewStack`.
fn rows_named<'w>(
    words: &'w [String],
    kind: Kind,
    rows: &[(Words, &Row)],
    imports: &Imports,
    own: Option<&str>,
    reached: &mut HashMap<&'w [String], BTreeSet<usize>>,
) -> BTreeSet<usize> {
    let shortest = if kind == Kind::Type { 1 } else { words.len() };
    let mut named = BTreeSet::new();
    for end in shortest..=words.len() {
        let cut = &words[..end];
        let rows_named = reached.entry(cut).or_insert_with(|| {
            rows.iter()
                .filter(|(row_words, _)| imports.reaches(cut, row_words, own))
                .map(|(_, row)| row.line)
                .collect()
        });
        named.extend(rows_named.iter().copied());
    }
    named
}

/// Each lift of `lint_name` in the file at `path`, read as `paths`, that
/// stands in a function whose name another function of the file shares,
/// where a row of `by_line` grants an item of the file that covers it: a
/// grant of the name would admit both.
fn shared(
    paths: &Paths,
    by_line: &BTreeMap<usize, &Row>,
    path: &str,
    lint_name: &str,
) -> Vec<Finding> {
    let granted: Vec<&str> = by_line
        .values()
        .flat_map(|row| granted_items(row, path))
        .collect();
    paths
        .lifts
        .iter()
        .filter_map(|((line, column), at)| {
            let item = paths.places[*at].as_str();
            let twice = paths
                .functions
                .iter()
                .find(|(name, count)| **count > 1 && crate::items::covers(name, item))?;
            granted
                .iter()
                .any(|granted| crate::items::covers(granted, item))
                .then(|| Finding {
                    path: path.to_owned(),
                    line: *line,
                    column: *column,
                    rule: ID,
                    message: format!(
                        "lifts clippy::{lint_name} in {item}, and {} names two functions of \
                         this file: a grant of the name would admit both -- name them apart",
                        twice.0
                    ),
                })
        })
        .collect()
}

/// The rows a method called on a value in the file at `path` names by its
/// name, of `by_line`, rows of `kind`: each of a type's method read so
/// ([`by_its_name`]) -- a timed wait's in every file, any other's in the
/// files its row grants by item alone, where a second call of it would
/// stand under another lift -- by the method's name; none of a type.
fn by_names<'r>(
    by_line: &BTreeMap<usize, &'r Row>,
    kind: Kind,
    path: &str,
) -> BTreeMap<&'r str, Vec<&'r Row>> {
    let mut by_name: BTreeMap<&str, Vec<&Row>> = BTreeMap::new();
    for row in by_line.values().copied().filter(|row| {
        kind == Kind::Method
            && by_its_name(row)
            && (super::TIMED_WAITS.contains(&row.item.as_str())
                || !granted_items(row, path).is_empty())
    }) {
        by_name.entry(last_word(&row.item)).or_default().push(row);
    }
    by_name
}

/// What is said of a call of `method` on a value in the item `item` of the
/// file at `path`, `grantable` where a row can grant the item, under a lift
/// of `lint_name`, `named` the rows read by the method's name: nothing
/// where none is, or one grants it there.
fn called(
    method: &str,
    named: &[&Row],
    (path, item, grantable): (&str, &str, bool),
    lint_name: &str,
) -> Option<String> {
    if named.is_empty() || named.iter().any(|row| grants(row, path, item)) {
        return None;
    }
    let items: Vec<&str> = named.iter().map(|row| row.item.as_str()).collect();
    Some(format!(
        "calls {method}, the name of {}, where it lifts clippy::{lint_name}{}, and {TABLE} does \
         not grant it there: a row that grants items, or a timed wait's, holds a method called \
         on a value to them by its name -- {}",
        items.join(" or "),
        in_item(item),
        remedy(path, item, grantable)
    ))
}

/// A path of a row named under a lift: the row, the file at `path`, the
/// item it stands in, the lint lifted and what the row's kind refuses.
struct Named<'a> {
    /// The row the path names.
    row: &'a Row,
    /// The file.
    path: &'a str,
    /// The item the path stands in.
    item: &'a str,
    /// Whether a row can grant that item: a function, a constant or a
    /// static.
    grantable: bool,
    /// The lint lifted.
    lint_name: &'a str,
    /// What the rows of its kind refuse, in a finding's words.
    what: &'a str,
}

impl Named<'_> {
    /// What is said of the path: nothing where its row grants it there;
    /// in the tester's machine, `unstarted` where it is a start of a
    /// program by none of its constants.
    fn said(&self, unstarted: bool) -> Option<String> {
        let Self {
            row,
            path,
            item,
            grantable,
            lint_name,
            what,
        } = *self;
        let items = granted_items(row, path);
        if !row.owners.iter().any(|owner| owner == path) && items.is_empty() {
            Some(format!(
                "names {} where it lifts clippy::{lint_name}, and {TABLE}'s row of it does not \
                 grant this file: a lift covers the {what} its file is granted, and no other",
                row.item
            ))
        } else if !grants(row, path, item) {
            Some(format!(
                "names {} where it lifts clippy::{lint_name}{}, and {TABLE}'s row of it grants \
                 this file {} alone: a lift covers the {what} its item is granted, and no other \
                 -- {}",
                row.item,
                in_item(item),
                items.join(", "),
                remedy(path, item, grantable)
            ))
        } else if unstarted && row.item == START {
            Some(format!(
                "starts a program by {START} that is none of {}, which \u{a7}15.9 grants this \
                 file beside QEMU, which {MACHINE_CRATE}'s machine starts: start one of them by \
                 the constant {MACHINE_CRATE} names it by",
                MACHINE_PROGRAMS.join(" and ")
            ))
        } else {
            None
        }
    }
}

/// Whether `row` is read by its method's name too, on whatever value it is
/// called: a type's method -- the word before it a type's, capitalised --
/// whose row grants items, or a timed wait's whatever its row grants
/// ([`super::TIMED_WAITS`], items or nothing), so that a call of it in an
/// item its row does not grant is found under a lift of another row's,
/// which a syntax tree sees by no path. A row that grants nothing else is
/// not read so: its method's name is shared by other types' (`status`,
/// `exists`), whose calls a name cannot tell apart, and Clippy refuses it
/// wherever no lift stands.
pub(super) fn by_its_name(row: &Row) -> bool {
    (row.owners
        .iter()
        .any(|owner| super::granted_item(owner).1.is_some())
        || (row.owners.is_empty() && super::TIMED_WAITS.contains(&row.item.as_str())))
        && row
            .item
            .rsplit("::")
            .nth(1)
            .is_some_and(|before| before.starts_with(|first: char| first.is_ascii_uppercase()))
}

/// The last word of `path`.
fn last_word(path: &str) -> &str {
    path.rsplit("::").next().unwrap_or(path)
}

/// The items of the file at `path` that `row` grants by name.
fn granted_items<'r>(row: &'r Row, path: &str) -> Vec<&'r str> {
    row.owners
        .iter()
        .filter_map(|owner| match super::granted_item(owner) {
            (file, Some(item)) if file == path => Some(item),
            _ => None,
        })
        .collect()
}

/// Whether `row` grants the file at `path`, whole or in an item that covers
/// the item `item`.
fn grants(row: &Row, path: &str, item: &str) -> bool {
    row.owners.iter().any(|owner| owner == path)
        || granted_items(row, path)
            .into_iter()
            .any(|granted| crate::items::covers(granted, item))
}

/// Where a lift stands, said after the lint it lifts: in its item, or at
/// the file's top.
pub(super) fn in_item(item: &str) -> String {
    if item.is_empty() {
        " at the file's top".to_owned()
    } else {
        format!(" in {item}")
    }
}

/// What mends a lift in the item `item` of the file at `path` that no row
/// grants there, `grantable` where a row can grant the item: its grant,
/// written as the table writes it, or, at the file's top or in a module,
/// a type or an implementation, which no grant may name, a lift on the
/// function that calls it.
pub(super) fn remedy(path: &str, item: &str, grantable: bool) -> String {
    if item.is_empty() {
        "the file's top is no item a row can grant: lift it on the item that calls it".to_owned()
    } else if grantable {
        format!("call it where it is granted, or grant `{path}#{item}` on its row with the reason")
    } else {
        format!(
            "{item} is no function, constant or static, which alone a row can grant: lift it on \
             the function that calls it"
        )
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
/// `gtk4::Stack` as `gtk::Stack` too.
fn spelled<'table>(
    table: &'table Table,
    kind: Kind,
    renames: &Renames,
) -> Vec<(Words, &'table Row)> {
    let mut rows = Vec::new();
    for row in table.rows.iter().filter(|row| row.kind == kind) {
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
            row.product.iter().any(|name| name == krate.folder)
                && (krate.within.starts_with("src/") || krate.within == "build.rs")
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
    /// A method called on a value, by its name.
    Called(String),
}

/// What a file names, each with its place and whether an item that holds
/// it lifts the lint, the file's own macros, and the machine's calls.
#[derive(Debug, Default)]
struct Paths {
    /// The lint whose lifts are read: `disallowed_methods` or
    /// `disallowed_types`.
    lint: &'static str,
    /// Each name, with the place of its first word and the item it stands
    /// in, by its index in `places`.
    named: Vec<(Name, Span, usize)>,
    /// Where the reader stands in the file, the items named as the owner
    /// table grants them (`crate::items`).
    place: Place,
    /// The name of each item the reader stood in, the file's top first.
    places: Vec<String>,
    /// The item the reader stands in, by its index in `places`, and those
    /// it entered it from.
    at: Vec<usize>,
    /// The item each lift of the lint stands in, by the place of the word
    /// `clippy` that names the lint, and its index in `places`.
    lifts: BTreeMap<(usize, usize), usize>,
    /// The name of each function, constant and static of the file: the
    /// items a row can grant.
    grantable: BTreeSet<String>,
    /// How many functions of the file each function's name names: two
    /// implementations of one trait for one type, by their generics, name
    /// their functions alike.
    functions: BTreeMap<String, usize>,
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
    fn lifted(&self) -> impl Iterator<Item = &(Name, Span, usize)> {
        let mut lifted = vec![false; self.named.len()];
        let mut ranges: Vec<Range<usize>> = self.inside.clone();
        let mut read: BTreeSet<&str> = BTreeSet::new();
        while let Some(range) = ranges.pop() {
            let (start, length) = (range.start, range.len());
            for (slot, (name, _, _)) in lifted.iter_mut().zip(&self.named).skip(start).take(length)
            {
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
    /// [`MACHINE_CRATE`] names it.
    fn started(&self, imports: &Imports) -> BTreeSet<(usize, usize)> {
        self.calls
            .iter()
            .filter(|(_, argument)| {
                imports.read_as(argument).iter().any(|reading| {
                    reading.first().map(String::as_str) == Some(MACHINE_CRATE)
                        && reading
                            .last()
                            .is_some_and(|last| MACHINE_PROGRAMS.contains(&last.as_str()))
                })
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

    /// The item the reader stands in, by its index in `places`.
    fn here(&self) -> usize {
        self.at.last().copied().unwrap_or_default()
    }

    /// `name` at `place`, in the item the reader stands in.
    fn name(&mut self, name: Name, place: Span) {
        let here = self.here();
        self.named.push((name, place, here));
    }

    /// `visit`, standing where `enter` moves the place, which `leave` moves
    /// back; a function's name counted where `enter` enters one.
    fn standing(
        &mut self,
        enter: impl FnOnce(&mut Place),
        visit: impl FnOnce(&mut Self),
        leave: impl FnOnce(&mut Place),
    ) {
        let outer = self.place.function().map(str::to_owned);
        enter(&mut self.place);
        if let Some(function) = self.place.function()
            && Some(function) != outer.as_deref()
        {
            *self.functions.entry(function.to_owned()).or_default() += 1;
        }
        let named = self.place.named();
        if self.place.in_grantable() {
            self.grantable.insert(named.clone());
        }
        self.places.push(named);
        self.at.push(self.places.len() - 1);
        visit(self);
        self.at.pop();
        leave(&mut self.place);
    }

    /// The lifts of the lint `tokens` name, each at the item the reader
    /// stands in.
    fn lifting(&mut self, tokens: TokenStream) {
        let here = self.here();
        for (_, line, column) in super::lints(tokens)
            .into_iter()
            .filter(|(lint, _, _)| *lint == self.lint)
        {
            self.lifts.insert((line, column), here);
        }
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
        self.name(Name::Path(kept(read)), place);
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
                TokenTree::Ident(method)
                    if index > 0
                        && is_punct(trees.get(index - 1), '.')
                        && matches!(trees.get(index + 1), Some(TokenTree::Group(group)) if group.delimiter() == proc_macro2::Delimiter::Parenthesis) =>
                {
                    self.name(Name::Called(word(method)), method.span());
                }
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
        self.places.push(String::new());
        self.item(|paths| visit::visit_file(paths, file));
    }

    fn visit_item(&mut self, item: &'ast syn::Item) {
        let range = self.item(|paths| {
            if let syn::Item::Mod(module) = item
                && module.content.is_none()
            {
                paths.name(Name::Module(word(&module.ident)), module.ident.span());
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
        self.standing(
            |place| place.enter_impl(item),
            |paths| visit::visit_item_impl(paths, item),
            Place::leave_owner,
        );
        self.selves.pop();
    }

    fn visit_item_trait(&mut self, item: &'ast syn::ItemTrait) {
        self.standing(
            |place| place.enter_trait(item),
            |paths| visit::visit_item_trait(paths, item),
            Place::leave_owner,
        );
    }

    fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
        self.standing(
            |place| place.enter_module(&item.ident),
            |paths| visit::visit_item_mod(paths, item),
            Place::leave_module,
        );
    }

    fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
        self.standing(
            |place| place.enter_function(&item.sig.ident, true),
            |paths| visit::visit_item_fn(paths, item),
            |place| place.leave_function(true),
        );
    }

    fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
        self.standing(
            |place| place.enter_function(&item.sig.ident, false),
            |paths| visit::visit_impl_item_fn(paths, item),
            |place| place.leave_function(false),
        );
    }

    fn visit_trait_item_fn(&mut self, item: &'ast syn::TraitItemFn) {
        self.standing(
            |place| place.enter_function(&item.sig.ident, false),
            |paths| visit::visit_trait_item_fn(paths, item),
            |place| place.leave_function(false),
        );
    }

    // A constant or a static that lifts the lint is an item a grant names
    // as it names a function: a function's pointer kept in it is called
    // where the code reads it.
    fn visit_item_const(&mut self, item: &'ast syn::ItemConst) {
        self.standing(
            |place| place.enter_kept(&item.ident),
            |paths| visit::visit_item_const(paths, item),
            Place::leave_kept,
        );
    }

    fn visit_item_static(&mut self, item: &'ast syn::ItemStatic) {
        self.standing(
            |place| place.enter_kept(&item.ident),
            |paths| visit::visit_item_static(paths, item),
            Place::leave_kept,
        );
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
        // An attribute that names the lint at all -- a `warn` or a `deny`
        // too, which the rule finds beside the lifts -- stands where it is;
        // only a lift lifts.
        if let syn::Meta::List(list) = &attribute.meta
            && holds(list.tokens.clone(), self.lint)
        {
            self.lifting(list.tokens.clone());
        }
        if lifts(attribute, self.lint) {
            self.lift();
        }
    }

    // A method called on a value, by its name: the path of the type it is
    // called on is Clippy's to resolve.
    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        self.name(Name::Called(word(&call.method)), call.method.span());
        visit::visit_expr_method_call(self, call);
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
            self.name(Name::Path(kept(words)), qualified.lt_token.spans[0]);
        }
        visit::visit_expr_path(self, expression);
    }

    fn visit_use_tree(&mut self, tree: &'ast syn::UseTree) {
        self.tree(tree, Vec::new());
    }

    // A lift a macro's tokens write stands on what the macro expands to,
    // which no syntax tree holds: the item that holds the macro lifts it.
    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        if holds(mac.tokens.clone(), self.lint) {
            self.lift();
            self.lifting(mac.tokens.clone());
        }
        let here = self.here();
        self.named.extend(
            mac.path
                .segments
                .last()
                .map(|last| (Name::Invoked(word(&last.ident)), last.ident.span(), here)),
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

    use super::{Renames, covered};
    use crate::owners::{Kind, read};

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
        )
        .findings;
        let took = started.elapsed();
        assert!(took < Timeout::Answer.duration(), "{took:?}");
        assert_eq!(found.len(), 10_000);
    }
}
