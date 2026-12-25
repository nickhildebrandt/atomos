// SPDX-License-Identifier: Apache-2.0

//! What a quarantined test of security verifies: its function found in its
//! program's files, read as the compiler reads them, its `Verifies:` trace,
//! and each requirement the trace names, read from the specification's
//! tables with its quality characteristic.

use std::collections::BTreeMap;

use syn::visit::Visit;

use super::{Entry, SECURITY_ID, SPECIFICATION};
use crate::Tree;
use crate::preconditions::holds;
use crate::syntax::{self, is_rust};

/// The prefixes of the ids of security's requirements and standards, which
/// no trace that admits a test names.
const SECURE: [&str; 2] = ["REQ-SEC-", "STD-SEC-"];

/// Every requirement of the specification's tables, by its id, with
/// whether its quality characteristic is security: a table of a page
/// directly under `docs/specification/`, whose head names its columns `Id`
/// and `Characteristic`, each row the first of its id.
pub(super) fn requirements(tree: &Tree) -> BTreeMap<String, bool> {
    let mut requirements = BTreeMap::new();
    for (path, bytes) in tree.under(&[SPECIFICATION]) {
        let page = &path[SPECIFICATION.len()..];
        if page.contains('/') || !syntax::has_extension(page, "md") {
            continue;
        }
        let text = String::from_utf8_lossy(bytes);
        let mut column = None;
        for line in text.lines() {
            let line = line.replace("\\|", "");
            let Some(inner) = line.trim().strip_prefix('|') else {
                column = None;
                continue;
            };
            let cells: Vec<&str> = inner.split('|').map(str::trim).collect();
            if cells.first() == Some(&"Id") {
                column = cells.iter().position(|cell| *cell == "Characteristic");
                continue;
            }
            if let (Some(at), Some(id)) = (column, cells.first())
                && let Some(characteristic) = cells.get(at)
                && !id.is_empty()
                && !id.starts_with('-')
            {
                requirements
                    .entry((*id).to_owned())
                    .or_insert_with(|| is_security(characteristic));
            }
        }
    }
    requirements
}

/// Whether a requirement's `characteristic` is security: `Security: ...`,
/// its quality characteristic before the colon.
fn is_security(characteristic: &str) -> bool {
    characteristic
        .split(':')
        .next()
        .is_some_and(|said| said.trim().eq_ignore_ascii_case("security"))
}

/// Why the test of `entry` may not be in quarantine, read in `tree`
/// against the specification's `requirements`; none where its trace admits
/// it: its function found, and every one found traced to one requirement
/// or more, none of security's ids, each a requirement the specification
/// holds outside the security characteristic.
pub(super) fn refused(
    tree: &Tree,
    entry: &Entry,
    requirements: &BTreeMap<String, bool>,
) -> Option<String> {
    let traces = traces(tree, &entry.krate, &entry.target, &entry.test);
    if traces.is_empty() {
        return Some(format!(
            "its function is found in no file of the test program {} of {}, whose trace would say \
             what it verifies",
            entry.target, entry.krate
        ));
    }
    traces.iter().find_map(|ids| {
        let Some(ids) = ids else {
            return Some(
                "its `Verifies:` line does not end its list on its line, so that an id of it may \
                 go unread: write every id on that line, a full stop after the last"
                    .to_owned(),
            );
        };
        if ids.is_empty() {
            return Some("its documentation says no `Verifies:` trace".to_owned());
        }
        ids.iter().find_map(|id| {
            if SECURE.iter().any(|prefix| id.starts_with(prefix)) {
                return Some(format!("it verifies {id}, a requirement of security"));
            }
            match requirements.get(id) {
                None => Some(format!(
                    "it verifies {id}, which no table of {SPECIFICATION} holds"
                )),
                Some(true) => Some(format!(
                    "it verifies {id}, whose quality characteristic is security"
                )),
                Some(false) => None,
            }
        })
    })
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

/// The programs of `krate` that cargo builds as `target`: its library's
/// and its main binary's where `target` is the crate's name with
/// underscores, and each test or binary of `tests/` and `src/bin/` -- a
/// file of its own, or a directory with its `main.rs` -- of that name.
fn programs(tree: &Tree, krate: &str, target: &str) -> Vec<Program> {
    let mut programs = Vec::new();
    let Some(directory) = directory(tree, krate) else {
        return programs;
    };
    if krate.replace('-', "_") == target {
        programs.push(Program {
            root: None,
            directory: format!("{directory}/src/"),
        });
    }
    for kind in ["tests/", "src/bin/"] {
        let place = format!("{directory}/{kind}");
        for (path, _) in tree.under(&[place.as_str()]) {
            let rest = &path[place.len()..];
            let name = match rest.split_once('/') {
                Some((name, "main.rs")) => name,
                None => rest.strip_suffix(".rs").unwrap_or_default(),
                Some(_) => continue,
            };
            let program = Program {
                root: Some(format!("{place}{name}.rs")),
                directory: format!("{place}{name}/"),
            };
            if !name.is_empty() && name.replace('-', "_") == target && !programs.contains(&program)
            {
                programs.push(program);
            }
        }
    }
    programs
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
fn traces(tree: &Tree, krate: &str, target: &str, test: &str) -> Vec<Option<Vec<String>>> {
    let wanted: Vec<&str> = test.split("::").collect();
    let mut found = Vec::new();
    for program in programs(tree, krate, target) {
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
