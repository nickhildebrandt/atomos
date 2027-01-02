// SPDX-License-Identifier: Apache-2.0

//! What a quarantined test verifies: its function found in its program's
//! files, read as the compiler reads them, its `Verifies:` trace, and each
//! requirement the trace names, read from the specification by its one
//! reader ([`crate::specification::requirements`]) with why its tests are
//! never left out ([`crate::specification::Requirement::kept`]) -- the
//! registry's class of the requirement, by which a test of security is
//! told wherever it lies (decision 0259 §9; decision 0358).

use std::collections::BTreeMap;

use syn::visit::Visit;

use super::SECURITY_ID;
use crate::Tree;
use crate::lists::identity::{Target, TargetKind, TestIdentity};
use crate::preconditions::holds;
use crate::specification::Kept;
use crate::syntax::{self, is_rust};

/// The prefixes of the ids of security's requirements and standards, which
/// no trace that admits a test names: asked of an id the specification
/// does not hold alone -- one it holds is answered by the one predicate
/// ([`crate::specification::Requirement::kept`]), whose area `SEC` a held
/// `REQ-SEC-` id is of.
const SECURE: [&str; 2] = ["REQ-SEC-", "STD-SEC-"];

/// Every requirement of the specification, by its id, with why its tests
/// are never left out ([`crate::specification::Requirement::kept`]), none
/// where they may be, each the first of its id.
pub(super) fn requirements(tree: &Tree) -> BTreeMap<String, Option<Kept>> {
    let mut requirements = BTreeMap::new();
    for requirement in crate::specification::requirements(tree) {
        let kept = requirement.kept();
        requirements.entry(requirement.id).or_insert(kept);
    }
    requirements
}

/// What a test's trace says of security, read in a tree against the
/// specification's requirements, the least strict first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Traced {
    /// Its function found, and every one found traced to one requirement
    /// or more, read whole, each a requirement the specification holds
    /// whose tests may be left out ([`Kept`] none).
    Outside,
    /// Its function found, every one read whole, and none with a
    /// `Verifies:` id: a test of no trace by its kind, a QEMU test's among
    /// them -- the reason.
    Untraced(String),
    /// A trace that cannot be read: its function found nowhere, a
    /// `Verifies:` line not read whole, or one naming a requirement the
    /// specification does not hold -- the reason.
    Unread(String),
    /// A trace to security: an id of security's, or a requirement whose
    /// tests are never left out ([`Kept`]) -- the reason.
    Security(String),
}

impl Traced {
    /// How strict the reading is: the stricter of two readings of one test
    /// wins.
    const fn strictness(&self) -> u8 {
        match self {
            Self::Outside => 0,
            Self::Untraced(_) => 1,
            Self::Unread(_) => 2,
            Self::Security(_) => 3,
        }
    }
}

/// A tree read for traces: its files and its specification's requirements,
/// by their ids, each with why its tests are never left out.
pub(super) struct Reading<'t> {
    /// The tree.
    pub(super) tree: &'t Tree,
    /// Its specification's requirements ([`requirements`]).
    pub(super) requirements: BTreeMap<String, Option<Kept>>,
}

impl<'t> Reading<'t> {
    /// `tree`, its requirements read.
    pub(super) fn of(tree: &'t Tree) -> Self {
        Self {
            tree,
            requirements: requirements(tree),
        }
    }

    /// The class of the requirement `id` by this tree: security's -- one
    /// its specification holds whose tests are never left out ([`Kept`]),
    /// or an id of security's it does not hold ([`SECURE`]) -- another, or
    /// none its specification holds.
    pub(super) fn class(&self, id: &str) -> Classed {
        match self.requirements.get(id) {
            Some(Some(kept)) => Classed::Security(kept.to_string()),
            Some(None) => Classed::Other,
            None if SECURE.iter().any(|prefix| id.starts_with(prefix)) => {
                Classed::Security("a requirement of security".to_owned())
            }
            None => Classed::Unheld,
        }
    }
}

/// The class a tree gives a requirement by its id ([`Reading::class`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Classed {
    /// Its specification does not hold it.
    Unheld,
    /// Its tests may be left out.
    Other,
    /// It is security's -- why, a clause after its id.
    Security(String),
}

/// What the trace of the test `test` says of security, read in the
/// change's tree `change` and, where the base's tree `base` holds its
/// function, in the base too, the stricter reading winning: a change that
/// traces a test of security outside it, or makes its requirement another
/// class's, finds it security still; a test new in the change is read in
/// the change alone (the coordinator's ruling of 2026-12-30 on the review
/// of landuntilone).
pub(super) fn traced_in(change: &Reading<'_>, base: &Reading<'_>, test: &TestIdentity) -> Traced {
    let now = traced(change.tree, test, &change.requirements);
    if traces(base.tree, &test.crate_name, &test.target, &test.test).is_empty() {
        return now;
    }
    let was = traced(base.tree, test, &base.requirements);
    if was.strictness() > now.strictness() {
        was
    } else {
        now
    }
}

/// What the trace of the test `test` says of security, read in `tree`
/// against the specification's `requirements`: a trace to security
/// wherever an id of any function found is one, else one that cannot be
/// read where any is not found, not read whole or names a requirement the
/// specification does not hold, else none by its kind where a function
/// found names no id, else outside security.
pub(super) fn traced(
    tree: &Tree,
    test: &TestIdentity,
    requirements: &BTreeMap<String, Option<Kept>>,
) -> Traced {
    let traces = traces(tree, &test.crate_name, &test.target, &test.test);
    if traces.is_empty() {
        return Traced::Unread(format!(
            "its function is found in no file of the test program {} of {}, whose trace would \
             say what it verifies",
            test.target, test.crate_name
        ));
    }
    let (mut unread, mut untraced) = (None, None);
    for ids in &traces {
        let Some(ids) = ids else {
            unread.get_or_insert_with(|| {
                "its `Verifies:` line does not end its list on its line, so that an id of it may \
                 go unread: write every id on that line, a full stop after the last"
                    .to_owned()
            });
            continue;
        };
        if ids.is_empty() {
            untraced
                .get_or_insert_with(|| "its documentation says no `Verifies:` trace".to_owned());
        }
        for id in ids {
            match requirements.get(id) {
                None if SECURE.iter().any(|prefix| id.starts_with(prefix)) => {
                    return Traced::Security(format!(
                        "it verifies {id}, a requirement of security"
                    ));
                }
                None => {
                    unread.get_or_insert_with(|| {
                        format!(
                            "it verifies {id}, which no table of {} holds",
                            super::SPECIFICATION
                        )
                    });
                }
                Some(Some(kept)) => {
                    return Traced::Security(format!("it verifies {id}, {kept}"));
                }
                Some(None) => {}
            }
        }
    }
    match (unread, untraced) {
        (Some(why), _) => Traced::Unread(why),
        (None, Some(why)) => Traced::Untraced(why),
        (None, None) => Traced::Outside,
    }
}

/// Why a test read as `traced` may not be in quarantine: none where its
/// trace admits it, outside security. Its registry class, wherever the
/// test lies: a trace not found, not read whole or none at all refuses it
/// as one of security would be (decision 0358, by construction).
pub(super) fn refused(traced: Traced) -> Option<String> {
    match traced {
        Traced::Outside => None,
        Traced::Security(why) | Traced::Unread(why) | Traced::Untraced(why) => Some(why),
    }
}

/// A test program's sources: the file its root is, where it is one of its
/// own, and the directory its modules' files are under.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Program {
    /// Its root's file, read as the program's root module.
    root: Option<String>,
    /// The directory of its modules' files, each by its path below it.
    directory: String,
}

/// The directory of the crate `krate` in `tree`, by its folder's name:
/// `crates/<krate>`, or `crates/<place>/<krate>` after the move
/// ([`crate::domains::in_crate`]); none where the tree holds no file of it.
fn directory<'t>(tree: &'t Tree, krate: &str) -> Option<&'t str> {
    tree.under(&["crates/"]).find_map(|(path, _)| {
        crate::domains::in_crate(path)
            .filter(|found| found.folder == krate && !found.within.is_empty())
            .map(|found| found.directory)
    })
}

/// The program of `krate` in `tree` that cargo builds from `target`, by
/// its kind: the library's -- its name the crate's with underscores -- and
/// the main binary's -- its name the crate's -- under `src/`; another
/// binary's under `src/bin/` and a test's under `tests/`, a file of its own
/// or a directory with its `main.rs`. None for a name its kind does not
/// give a program of these places, or a crate the tree holds no file of.
fn program(tree: &Tree, krate: &str, target: &Target) -> Option<Program> {
    let directory = directory(tree, krate)?;
    let place = match target.kind {
        TargetKind::Lib if target.name == krate.replace('-', "_") => {
            return Some(Program {
                root: None,
                directory: format!("{directory}/src/"),
            });
        }
        TargetKind::Bin if target.name == krate => {
            return Some(Program {
                root: None,
                directory: format!("{directory}/src/"),
            });
        }
        TargetKind::Lib => return None,
        TargetKind::Bin => format!("{directory}/src/bin/"),
        TargetKind::Test => format!("{directory}/tests/"),
    };
    Some(Program {
        root: Some(format!("{place}{}.rs", target.name)),
        directory: format!("{place}{}/", target.name),
    })
}

/// The module path a file at `below`, below its program's directory, is
/// read as: its path without `.rs`, a `mod.rs` its directory's module, and
/// a `lib.rs` or `main.rs` at the top the root.
fn module_of(below: &str) -> Vec<&str> {
    let mut parts: Vec<&str> = below
        .strip_suffix(".rs")
        .unwrap_or(below)
        .split('/')
        .collect();
    if parts.last() == Some(&"mod") {
        parts.pop();
    }
    if parts == ["lib"] || parts == ["main"] {
        parts.clear();
    }
    parts
}

/// The traces of every function of the program `target` of `krate` whose
/// path is `test`, as libtest names it: for each, the ids its `Verifies:`
/// lines name. A file that does not read as Rust is no function's.
fn traces(tree: &Tree, krate: &str, target: &Target, test: &str) -> Vec<Option<Vec<String>>> {
    let wanted: Vec<&str> = test.split("::").collect();
    let mut found = Vec::new();
    let Some(program) = program(tree, krate, target) else {
        return found;
    };
    let places = [program.directory.as_str()];
    let files = tree
        .under(&places)
        .map(|(path, bytes)| (path, bytes, module_of(&path[program.directory.len()..])))
        .chain(program.root.as_deref().and_then(|root| {
            tree.file(root)
                .map(|bytes| (root, bytes, Vec::<&str>::new()))
        }));
    for (path, bytes, module) in files {
        if !is_rust(path) {
            continue;
        }
        let Ok(file) = syntax::read(path, bytes, SECURITY_ID) else {
            continue;
        };
        let mut functions = Functions {
            wanted: &wanted,
            modules: module.iter().map(|part| (*part).to_owned()).collect(),
            found: Vec::new(),
        };
        functions.visit_file(&file);
        found.append(&mut functions.found);
    }
    found
}

/// Whether every `Verifies:` line of the documentation `attributes` ends
/// its list on its line -- with a full stop, or at its paragraph's end or
/// before a line of another key, `Technique:` -- so that the ids read of it
/// are all it holds, and every line of it a literal. A list that runs on
/// into the next line, after a comma or none, or a documentation a macro
/// writes, is not read whole: under a rule of class S an id unread may be
/// security's, so the test is refused, never admitted.
fn whole(attributes: &[syn::Attribute]) -> bool {
    let mut lines = Vec::new();
    for attribute in attributes {
        let syn::Meta::NameValue(pair) = &attribute.meta else {
            continue;
        };
        if !pair.path.is_ident("doc") {
            continue;
        }
        // A documentation a macro writes is not read at all.
        let syn::Expr::Lit(syn::ExprLit {
            lit: syn::Lit::Str(text),
            ..
        }) = &pair.value
        else {
            return false;
        };
        lines.extend(
            text.value()
                .split('\n')
                .map(|line| line.trim().to_owned())
                .collect::<Vec<_>>(),
        );
    }
    lines.iter().enumerate().all(|(at, line)| {
        let Some(ids) = line.strip_prefix("Verifies:") else {
            return true;
        };
        let ids = ids.trim_end();
        if ids.contains(". ") || ids.ends_with('.') {
            return true;
        }
        !ids.ends_with(',')
            && lines.get(at + 1).is_none_or(|next| {
                next.is_empty()
                    || next.split_once(": ").is_some_and(|(key, _)| {
                        key.chars().next().is_some_and(char::is_uppercase)
                            && key.chars().all(char::is_alphabetic)
                    })
            })
    })
}

/// The functions of a file whose path is the one wanted, each one's trace.
struct Functions<'a> {
    /// The path wanted, a segment each.
    wanted: &'a [&'a str],
    /// The modules the visit is in, from the program's root.
    modules: Vec<String>,
    /// The trace of each function found: its ids, or none where a
    /// `Verifies:` line of it is not read whole ([`whole`]).
    found: Vec<Option<Vec<String>>>,
}

impl<'ast> Visit<'ast> for Functions<'_> {
    fn visit_item_mod(&mut self, module: &'ast syn::ItemMod) {
        self.modules.push(module.ident.to_string());
        syn::visit::visit_item_mod(self, module);
        self.modules.pop();
    }

    fn visit_item_fn(&mut self, function: &'ast syn::ItemFn) {
        let name = function.sig.ident.to_string();
        let path = self
            .modules
            .iter()
            .map(String::as_str)
            .chain([name.as_str()]);
        if path.eq(self.wanted.iter().copied()) {
            self.found
                .push(whole(&function.attrs).then(|| holds(&function.attrs).0));
        }
    }
}
