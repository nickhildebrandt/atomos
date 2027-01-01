// SPDX-License-Identifier: Apache-2.0

//! C-TEST-44 and C-CODE-44 (CONTRIBUTING.md §5d rule 44): a wait is written
//! on its event, never for a while -- the waits not yet converted, listed
//! as debt, a test's apart from a program's.
//!
//! The construction is clippy's: `disallowed-methods` refuses
//! `std::thread::sleep` in every crate (`clippy.toml`), and a pause the code
//! still makes says why in the reason of the lint's expectation on its
//! statement. A pause that waits for a while where an event exists, and is
//! not converted yet, is a debt, listed with the file, the function, how
//! many such pauses it makes, the row's last day and the roadmap row whose
//! work converts them, and what they wait for:
//!
//! - **C-TEST-44**: a test's pause -- in a crate's `tests/`, under
//!   `#[cfg(test)]` or `#[test]`, or in a test kit (a crate named
//!   `*testkit`) -- marked [`PAUSES`]' way, its row in `ci/pauses.tsv`;
//! - **C-CODE-44**: a program's own poll of a state the kernel or a peer
//!   says when it changes -- any other code -- marked [`POLLS`]' way,
//!   its row in `ci/polls.tsv`, which also names the row's owner: the work
//!   that converts it is its owner's, and its last day its owner's row's.
//!
//! Each rule holds its list and the code to each other, both ways (class
//! P, positive: the list is what the code marks):
//!
//! - a function with a marked pause has a row naming it, with their number;
//! - a row names a function that makes exactly that many marked pauses, in
//!   its file;
//! - a row has each of its columns, a function has one row, a mark sits
//!   inside a function, and in the kind of code its list is for.
//!
//! A function is named by its place in its file: its inline modules, its
//! type -- `<Type as Trait>` in a trait's implementation -- and, for a
//! function inside a function, the outer one's name: `tests::S::waits`,
//! `<Pipe as Read>::read`, `outer::inner`. Two functions of one name in one
//! file are two rows.
//!
//! A row's last day and its roadmap row are the lists' own rule's to judge
//! against the day and the base (decision 0279 §5); these read one tree and
//! no clock. A mark is read where the compiler reads attributes: on an
//! item, a statement, an expression, a match's arm -- not inside a macro's
//! tokens, where no row can name it and the rule finds the row unmatched.

use std::collections::BTreeMap;

use atomos_tsv::list::{self, Misread};
use syn::visit::Visit;

use crate::day::Day;
use crate::{
    Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree, syntax,
};

/// One list of debts: the rule that holds it, the list, the mark, and the
/// kind of code its marks belong in.
#[derive(Debug)]
struct Debt {
    /// The rule's id: CONTRIBUTING.md's §5d rule 44, until the registry's
    /// ids land (decision 0279 §1).
    id: &'static str,
    /// The list of the debts.
    list: &'static str,
    /// The list's columns, as its header declares them: read by the lists'
    /// reader, for a row's count and owner are optional columns and every
    /// row carries a debt's columns (C-LISTS-1).
    columns: &'static [&'static str],
    /// What a marked pause's reason begins with.
    mark: &'static str,
    /// How a marked pause's reason is written in a file's text, as rustfmt
    /// leaves it: what the rule counts against the marks it reads.
    written: &'static str,
    /// Whether its marks are a test's: else a program's.
    tests: bool,
    /// What a pause it lists is called, in its findings.
    called: &'static str,
}

/// A test's pauses: C-TEST-44, `ci/pauses.tsv`.
const PAUSES: Debt = Debt {
    id: "C-TEST-44",
    list: "ci/pauses.tsv",
    columns: &["path", "function", "[sites:]", "why"],
    mark: "debt (ci/pauses.tsv): ",
    written: "reason = \"debt (ci/pauses.tsv): ",
    tests: true,
    called: "a test's pause",
};

/// A program's own polls: C-CODE-44, `ci/polls.tsv`.
const POLLS: Debt = Debt {
    id: "C-CODE-44",
    list: "ci/polls.tsv",
    columns: &["path", "function", "[sites:]", "[owner:]", "why"],
    mark: "debt (ci/polls.tsv): ",
    written: "reason = \"debt (ci/polls.tsv): ",
    tests: false,
    called: "a program's poll",
};

/// A row of a list, as it is written.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Row {
    /// Its line in the list, from one.
    line: usize,
    /// How many marked pauses it says the function makes.
    sites: usize,
}

/// C-TEST-44's check.
fn check_pauses(tree: &Tree) -> Vec<Finding> {
    check(tree, &PAUSES, reads_pauses)
}

/// C-CODE-44's check.
fn check_polls(tree: &Tree) -> Vec<Finding> {
    check(tree, &POLLS, reads_polls)
}

/// Whether C-TEST-44 reads the file at `path` of `tree` as Rust: a Rust
/// file that holds its mark.
fn reads_pauses(tree: &Tree, path: &str) -> bool {
    tree.file(path)
        .is_some_and(|bytes| holds_mark(&PAUSES, path, bytes))
}

/// Whether C-CODE-44 reads the file at `path` of `tree` as Rust: a Rust
/// file that holds its mark.
fn reads_polls(tree: &Tree, path: &str) -> bool {
    tree.file(path)
        .is_some_and(|bytes| holds_mark(&POLLS, path, bytes))
}

/// Whether the file at `path`, of `bytes`, is Rust and holds `debt`'s mark:
/// the files whose marks the rule counts, and no others it parses.
fn holds_mark(debt: &Debt, path: &str, bytes: &[u8]) -> bool {
    std::path::Path::new(path)
        .extension()
        .is_some_and(|extension| extension == "rs")
        && contains(bytes, debt.mark.as_bytes())
}

/// Every place in `tree` where `debt`'s list and its marked pauses part:
/// the Rust files `reads` takes -- those that hold the mark -- read once
/// each, and a file that holds the mark and cannot be read a finding of
/// its own.
fn check(tree: &Tree, debt: &Debt, reads: fn(&Tree, &str) -> bool) -> Vec<Finding> {
    let mut findings = Vec::new();
    let rows = match tree.under(&[debt.list]).next() {
        Some((_, bytes)) => read_list(debt, bytes, &mut findings),
        None => BTreeMap::new(),
    };
    let mut marked = BTreeMap::new();
    for (path, bytes) in tree
        .under(&["crates/"])
        .filter(|(path, _)| reads(tree, path))
    {
        match syntax::read(path, bytes, debt.id) {
            Ok(file) => read_marks(debt, path, bytes, &file, &mut findings, &mut marked),
            Err(unread) => findings.push(unread),
        }
    }
    for ((path, function), (count, line)) in &marked {
        match rows.get(&(path.clone(), function.clone())) {
            None => findings.push(Finding {
                path: path.clone(),
                line: *line,
                column: 0,
                rule: debt.id,
                message: format!(
                    "{function} makes {count} pause(s) marked as a debt, and {} has no row \
                     for it: wait for the event instead, or add its row",
                    debt.list
                ),
            }),
            Some(row) if row.sites != *count => findings.push(Finding {
                path: debt.list.to_owned(),
                line: row.line,
                column: 0,
                rule: debt.id,
                message: format!(
                    "{path} {function}: the row says {} pause(s), the code marks {count}",
                    row.sites
                ),
            }),
            Some(_) => {}
        }
    }
    for ((path, function), row) in &rows {
        if !marked.contains_key(&(path.clone(), function.clone())) {
            findings.push(Finding {
                path: debt.list.to_owned(),
                line: row.line,
                column: 0,
                rule: debt.id,
                message: format!(
                    "{path} {function} marks no pause as a debt: the row is paid, take it out"
                ),
            });
        }
    }
    findings
}

/// Counts the pauses the Rust file at `path`, of `bytes` and read as
/// `file`, marks as a debt of `debt` into `marked`, by function, with the
/// line of each function's first; each mark the rule cannot count is a
/// finding.
fn read_marks(
    debt: &Debt,
    path: &str,
    bytes: &[u8],
    file: &syn::File,
    findings: &mut Vec<Finding>,
    marked: &mut BTreeMap<(String, String), (usize, usize)>,
) {
    let mut reader = Marks {
        debt,
        tests: usize::from(is_tests(path)),
        modules: Vec::new(),
        owners: Vec::new(),
        within: Vec::new(),
        found: Vec::new(),
        outside: Vec::new(),
        on_functions: Vec::new(),
        misplaced: Vec::new(),
        reasoned: 0,
    };
    reader.visit_file(file);
    let written = count(bytes, debt.written.as_bytes());
    let read = reader.reasoned;
    let finding = |line: usize, column: usize, message: String| Finding {
        path: path.to_owned(),
        line,
        column,
        rule: debt.id,
        message,
    };
    if written != read {
        findings.push(finding(
            0,
            0,
            format!(
                "{written} pause(s) are marked as a debt of {} in the text and {read} where \
                 the compiler reads attributes: a mark inside a macro's tokens has no \
                 function a row can name; mark the statement outside the macro",
                debt.list
            ),
        ));
    }
    for (line, column) in reader.on_functions {
        findings.push(finding(
            line,
            column,
            format!(
                "a whole function marked as a debt of {}: mark each pausing statement, so \
                 that each pause is counted",
                debt.list
            ),
        ));
    }
    for (line, column) in reader.outside {
        findings.push(finding(
            line,
            column,
            format!(
                "a pause marked as a debt of {} outside a function: mark it on the statement \
                 inside the function that pauses",
                debt.list
            ),
        ));
    }
    let other = if debt.tests { &POLLS } else { &PAUSES };
    for (line, column) in reader.misplaced {
        findings.push(finding(
            line,
            column,
            format!(
                "{} marked as a debt of {}, which lists {}: mark it `{}` and list it in {}",
                other.called, debt.list, debt.called, other.mark, other.list
            ),
        ));
    }
    for (function, line) in reader.found {
        marked
            .entry((path.to_owned(), function))
            .and_modify(|(count, _)| *count += 1)
            .or_insert((1, line));
    }
}

/// Whether the file at `path` is a test's as a whole: a crate's `tests/`,
/// or a test kit's -- a crate whose folder's name ends in `testkit`
/// ([`crate::domains::in_crate`]).
fn is_tests(path: &str) -> bool {
    crate::domains::in_crate(path).is_some_and(|krate| {
        krate.folder.ends_with("testkit") || krate.within.starts_with("tests/")
    })
}

/// Whether `haystack` holds `needle`.
fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    count(haystack, needle) > 0
}

/// How often `haystack` holds `needle`.
fn count(haystack: &[u8], needle: &[u8]) -> usize {
    haystack
        .windows(needle.len())
        .filter(|window| *window == needle)
        .count()
}

/// `debt`'s list's rows by file and function; each row that is not as the
/// list writes them, a finding.
fn read_list(
    debt: &Debt,
    bytes: &[u8],
    findings: &mut Vec<Finding>,
) -> BTreeMap<(String, String), Row> {
    let mut rows = BTreeMap::new();
    let text = String::from_utf8_lossy(bytes);
    let declaration = match list::declaration(&text, debt.columns) {
        Ok(declaration) => declaration,
        Err(undeclared) => {
            findings.push(Finding {
                path: debt.list.to_owned(),
                line: 0,
                column: 0,
                rule: debt.id,
                message: atomos_error::said(&undeclared),
            });
            return rows;
        }
    };
    let form = if debt.tests {
        "<path>, <function>, `sites: <n>`"
    } else {
        "<path>, <function>, `sites: <n>`, `owner: <the work's owner>`"
    };
    let wrong = |line: usize, why: &str| Finding {
        path: debt.list.to_owned(),
        line,
        column: 0,
        rule: debt.id,
        message: format!(
            "{why}: a row is {form}, `until: <YYYY-MM-DD>`, `row: M<milestone>.<item>` and what \
             the pauses wait for, by tabs"
        ),
    };
    let (written, misread) = list::rows(&text, &declaration);
    findings.extend(misread.into_iter().map(|(line, why)| match why {
        Misread::EmptyColumn => wrong(line, "an empty column"),
        _ => wrong(line, "not each column"),
    }));
    for row in written {
        let Some(sites) = keyed(&row, "sites")
            .filter(|count| count.bytes().all(|byte| byte.is_ascii_digit()))
            .and_then(|count| count.parse::<usize>().ok())
            .filter(|count| *count > 0)
        else {
            findings.push(wrong(row.line, "no count of pauses"));
            continue;
        };
        if !debt.tests && keyed(&row, "owner").is_none() {
            findings.push(wrong(row.line, "no owner"));
            continue;
        }
        if row
            .until
            .as_deref()
            .is_none_or(|day| Day::written(day).is_none())
        {
            findings.push(wrong(row.line, "no last day"));
            continue;
        }
        if !row.ended_by.as_deref().is_some_and(atomos_roadmap::is_id) {
            findings.push(wrong(row.line, "no roadmap row"));
            continue;
        }
        let function = row.named().nth(1).unwrap_or_default().to_owned();
        let key = (row.first.clone(), function);
        if rows.contains_key(&key) {
            findings.push(wrong(row.line, "a second row of one function"));
            continue;
        }
        rows.insert(
            key,
            Row {
                line: row.line,
                sites,
            },
        );
    }
    rows
}

/// The value of the optional column `key` that `row` has, written `<key>:
/// <value>`, where it has it.
fn keyed<'r>(row: &'r list::Row, key: &str) -> Option<&'r str> {
    row.keyed
        .iter()
        .find_map(|said| said.strip_prefix(key)?.strip_prefix(": "))
}

/// The pauses of a file marked as a debt of one list, by the function each
/// is in.
struct Marks<'debt> {
    /// The list whose marks are read.
    debt: &'debt Debt,
    /// How deep the place being read is in a test's code: above nought
    /// inside a test's file, `#[cfg(test)]` item or `#[test]` function.
    tests: usize,
    /// The inline modules around the place being read, the innermost last.
    modules: Vec<String>,
    /// The types and traits whose items are being read, the innermost last.
    owners: Vec<String>,
    /// The functions around the place being read, the innermost last.
    within: Vec<String>,
    /// Each mark inside a function: the function, and the mark's line.
    found: Vec<(String, usize)>,
    /// Each mark outside every function: its line and column.
    outside: Vec<(usize, usize)>,
    /// Each mark on a function itself: its line and column.
    on_functions: Vec<(usize, usize)>,
    /// Each mark in the other kind of code than the list's: its line and
    /// column.
    misplaced: Vec<(usize, usize)>,
    /// How many attributes give the list's debt's reason, of any lint.
    reasoned: usize,
}

impl Marks<'_> {
    /// `attribute`, where it marks a pause as a debt of the list, counted.
    fn mark(&mut self, attribute: &syn::Attribute) {
        match debt(attribute, self.debt.mark) {
            None => return,
            Some(pause) => {
                self.reasoned += 1;
                if !pause {
                    return;
                }
            }
        }
        let place = crate::syntax::place(attribute.pound_token.span);
        if (self.tests > 0) != self.debt.tests {
            self.misplaced.push(place);
            return;
        }
        match self.within.last() {
            Some(function) => self.found.push((function.clone(), place.0)),
            None => self.outside.push(place),
        }
    }

    /// `visit` within the function named `name`, carrying `attributes`:
    /// named by its place in its file (the module's docs), a test's code
    /// where it is a test or under `#[cfg(test)]`.
    fn within(
        &mut self,
        name: &syn::Ident,
        attributes: &[syn::Attribute],
        visit: impl FnOnce(&mut Self),
    ) {
        for attribute in attributes
            .iter()
            .filter(|attribute| is_marked(attribute, self.debt))
        {
            self.on_functions
                .push(crate::syntax::place(attribute.pound_token.span));
        }
        let named = if let Some(outer) = self.within.last() {
            format!("{outer}::{name}")
        } else {
            let mut parts = self.modules.clone();
            parts.extend(self.owners.last().cloned());
            parts.push(name.to_string());
            parts.join("::")
        };
        let tests = usize::from(is_test_item(attributes));
        self.tests += tests;
        self.within.push(named);
        visit(self);
        self.within.pop();
        self.tests -= tests;
    }

    /// `visit` within the items of the type or trait named `owner`, a test's
    /// code where `attributes` say so.
    fn owned(
        &mut self,
        owner: String,
        attributes: &[syn::Attribute],
        visit: impl FnOnce(&mut Self),
    ) {
        let tests = usize::from(is_test_item(attributes));
        self.tests += tests;
        self.owners.push(owner);
        visit(self);
        self.owners.pop();
        self.tests -= tests;
    }
}

impl<'ast> Visit<'ast> for Marks<'_> {
    fn visit_attribute(&mut self, attribute: &'ast syn::Attribute) {
        self.mark(attribute);
    }

    fn visit_item_mod(&mut self, module: &'ast syn::ItemMod) {
        let tests = usize::from(is_test_item(&module.attrs));
        self.tests += tests;
        self.modules.push(module.ident.to_string());
        syn::visit::visit_item_mod(self, module);
        self.modules.pop();
        self.tests -= tests;
    }

    fn visit_item_fn(&mut self, function: &'ast syn::ItemFn) {
        // A function inside a method is no method of the type.
        let owners = std::mem::take(&mut self.owners);
        self.within(&function.sig.ident, &function.attrs, |marks| {
            syn::visit::visit_item_fn(marks, function);
        });
        self.owners = owners;
    }

    fn visit_impl_item_fn(&mut self, function: &'ast syn::ImplItemFn) {
        self.within(&function.sig.ident, &function.attrs, |marks| {
            syn::visit::visit_impl_item_fn(marks, function);
        });
    }

    fn visit_trait_item_fn(&mut self, function: &'ast syn::TraitItemFn) {
        self.within(&function.sig.ident, &function.attrs, |marks| {
            syn::visit::visit_trait_item_fn(marks, function);
        });
    }

    fn visit_item_impl(&mut self, block: &'ast syn::ItemImpl) {
        let named = |path: &syn::Path| {
            path.segments
                .last()
                .map_or_else(String::new, |segment| segment.ident.to_string())
        };
        let own = match &*block.self_ty {
            syn::Type::Path(type_path) => named(&type_path.path),
            _ => String::new(),
        };
        let owner = match &block.trait_ {
            Some((implemented, _)) => format!("<{own} as {}>", named(implemented)),
            None => own,
        };
        self.owned(owner, &block.attrs, |marks| {
            syn::visit::visit_item_impl(marks, block);
        });
    }

    fn visit_item_trait(&mut self, block: &'ast syn::ItemTrait) {
        self.owned(block.ident.to_string(), &block.attrs, |marks| {
            syn::visit::visit_item_trait(marks, block);
        });
    }
}

/// Whether `attributes` make their item a test's: `#[test]`, or
/// `#[cfg(test)]`.
fn is_test_item(attributes: &[syn::Attribute]) -> bool {
    attributes.iter().any(|attribute| {
        attribute.path().is_ident("test")
            || (attribute.path().is_ident("cfg")
                && attribute
                    .parse_args::<syn::Ident>()
                    .is_ok_and(|predicate| predicate == "test"))
    })
}

/// Whether `attribute` expects `clippy::disallowed_methods` with a reason
/// that begins with `debt`'s mark.
fn is_marked(attribute: &syn::Attribute, debt: &Debt) -> bool {
    self::debt(attribute, debt.mark) == Some(true)
}

/// Where `attribute` gives a reason that begins with `mark`, whether it is
/// the expectation of `clippy::disallowed_methods`; none where it gives no
/// such reason.
fn debt(attribute: &syn::Attribute, mark: &str) -> Option<bool> {
    let Ok(nested) = attribute.parse_args_with(
        syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated,
    ) else {
        return None;
    };
    let lint = nested.iter().any(|meta| {
        matches!(meta, syn::Meta::Path(path)
            if path.segments.len() == 2
                && path.segments[0].ident == "clippy"
                && path.segments[1].ident == "disallowed_methods")
    });
    let debt = nested.iter().any(|meta| match meta {
        syn::Meta::NameValue(pair) if pair.path.is_ident("reason") => matches!(
            &pair.value,
            syn::Expr::Lit(syn::ExprLit { lit: syn::Lit::Str(reason), .. })
                if reason.value().starts_with(mark)
        ),
        _ => false,
    });
    debt.then(|| lint && attribute.path().is_ident("expect"))
}

/// A test file with one marked pause in `waits`.
const ONE_MARKED: &str = "fn waits() {\n    #[expect(clippy::disallowed_methods, reason = \"debt \
     (ci/pauses.tsv): a poll\")]\n    std::thread::sleep(D);\n}\n";

/// A program's file with one marked poll in `waits`.
const ONE_POLL: &str = "fn waits() {\n    #[expect(clippy::disallowed_methods, reason = \"debt \
     (ci/polls.tsv): a poll\")]\n    std::thread::sleep(D);\n}\n";

/// C-TEST-44.
pub(crate) const RULE: Rule = Rule {
    id: PAUSES.id,
    statement: "every pause of a test or a test kit marked as a debt has its row in ci/pauses.tsv, \
            and every row its marked pauses; no program's poll is marked so",
    verifies: &[],
    // A table matched to the tree (decision 0279's classes): the list
    // against the pauses the code marks, both ways.
    class: Class::Positive,
    reach: Reach::Tree,
    places: &["ci/pauses.tsv", "crates/"],
    set: Set::Lint,
    reads: Reads::Rust,
    check: check_pauses,
    breakers: Cases::of(&[
        Breaker {
            name: "a marked pause with no row",
            files: &[("crates/a/tests/t.rs", ONE_MARKED)],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/a/tests/t.rs",
                line: 2,
                says: "waits makes 1 pause(s) marked as a debt, and ci/pauses.tsv has no row for it",
            }]),
        },
        Breaker {
            name: "a row whose function marks no pause",
            files: &[
                (
                    "ci/pauses.tsv",
                    "# kind: exceptions\n# columns:\tpath\tfunction\t[sites:]\twhy\ncrates/a/tests/t.rs\twaits\tsites: 1\tuntil: 2027-03-22\trow: M0.171\ta poll\n",
                ),
                ("crates/a/tests/t.rs", "fn waits() {}\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/pauses.tsv",
                line: 3,
                says: "crates/a/tests/t.rs waits marks no pause as a debt: the row is paid, take it out",
            }]),
        },
        Breaker {
            name: "a row that counts otherwise than the code",
            files: &[
                (
                    "ci/pauses.tsv",
                    "# kind: exceptions\n# columns:\tpath\tfunction\t[sites:]\twhy\ncrates/a/tests/t.rs\twaits\tsites: 2\tuntil: 2027-03-22\trow: M0.171\ta poll\n",
                ),
                ("crates/a/tests/t.rs", ONE_MARKED),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/pauses.tsv",
                line: 3,
                says: "crates/a/tests/t.rs waits: the row says 2 pause(s), the code marks 1",
            }]),
        },
        Breaker {
            name: "a row of another function than the one marked",
            files: &[
                (
                    "ci/pauses.tsv",
                    "# kind: exceptions\n# columns:\tpath\tfunction\t[sites:]\twhy\ncrates/a/tests/t.rs\tother\tsites: 1\tuntil: 2027-03-22\trow: M0.171\ta poll\n",
                ),
                ("crates/a/tests/t.rs", ONE_MARKED),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/a/tests/t.rs",
                    line: 2,
                    says: "waits makes 1 pause(s) marked as a debt, and ci/pauses.tsv has no row for it",
                },
                Expected {
                    path: "ci/pauses.tsv",
                    line: 3,
                    says: "crates/a/tests/t.rs other marks no pause as a debt: the row is paid, take it out",
                },
            ]),
        },
        Breaker {
            name: "a row with no last day",
            files: &[
                (
                    "ci/pauses.tsv",
                    "# kind: exceptions\n# columns:\tpath\tfunction\t[sites:]\twhy\ncrates/a/tests/t.rs\twaits\tsites: 1\tuntil: 2027-02-30\trow: M0.171\ta poll\n",
                ),
                ("crates/a/tests/t.rs", ONE_MARKED),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "ci/pauses.tsv",
                    line: 3,
                    says: "no last day: a row is <path>, <function>, `sites: <n>`, `until: <YYYY-MM-DD>`, `row: M<milestone>.<item>` and what the pauses wait for, by tabs",
                },
                Expected {
                    path: "crates/a/tests/t.rs",
                    line: 2,
                    says: "waits makes 1 pause(s) marked as a debt, and ci/pauses.tsv has no row for it",
                },
            ]),
        },
        Breaker {
            name: "a row with no roadmap row",
            files: &[
                (
                    "ci/pauses.tsv",
                    "# kind: exceptions\n# columns:\tpath\tfunction\t[sites:]\twhy\ncrates/a/tests/t.rs\twaits\tsites: 1\tuntil: 2027-03-22\trow: 0.171\ta poll\n",
                ),
                ("crates/a/tests/t.rs", ONE_MARKED),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "ci/pauses.tsv",
                    line: 3,
                    says: "no roadmap row: a row is <path>, <function>, `sites: <n>`, `until: <YYYY-MM-DD>`, `row: M<milestone>.<item>` and what the pauses wait for, by tabs",
                },
                Expected {
                    path: "crates/a/tests/t.rs",
                    line: 2,
                    says: "waits makes 1 pause(s) marked as a debt, and ci/pauses.tsv has no row for it",
                },
            ]),
        },
        Breaker {
            name: "a row of five columns",
            files: &[
                (
                    "ci/pauses.tsv",
                    "# kind: exceptions\n# columns:\tpath\tfunction\t[sites:]\twhy\ncrates/a/tests/t.rs\twaits\tsites: 1\tuntil: 2027-03-22\trow: M0.171\n",
                ),
                ("crates/a/tests/t.rs", ONE_MARKED),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "ci/pauses.tsv",
                    line: 3,
                    says: "not each column: a row is <path>, <function>, `sites: <n>`, `until: <YYYY-MM-DD>`, `row: M<milestone>.<item>` and what the pauses wait for, by tabs",
                },
                Expected {
                    path: "crates/a/tests/t.rs",
                    line: 2,
                    says: "waits makes 1 pause(s) marked as a debt, and ci/pauses.tsv has no row for it",
                },
            ]),
        },
        Breaker {
            name: "a list whose header declares other columns",
            files: &[
                (
                    "ci/pauses.tsv",
                    "# kind: exceptions\n# columns:\tpath\tfunction\twhy\ncrates/a/tests/t.rs\twaits\tuntil: 2027-03-22\trow: M0.171\ta poll\n",
                ),
                ("crates/a/tests/t.rs", ONE_MARKED),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "ci/pauses.tsv",
                    line: 0,
                    says: "declares the columns `path function why`, where its reader reads `path function [sites:] why`",
                },
                Expected {
                    path: "crates/a/tests/t.rs",
                    line: 2,
                    says: "waits makes 1 pause(s) marked as a debt, and ci/pauses.tsv has no row for it: wait for the event instead, or add its row",
                },
            ]),
        },
        Breaker {
            name: "a mark outside every function",
            files: &[(
                "crates/a/tests/t.rs",
                "#[expect(clippy::disallowed_methods, reason = \"debt (ci/pauses.tsv): a \
                 poll\")]\nmod m {}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/a/tests/t.rs",
                line: 1,
                says: "a pause marked as a debt of ci/pauses.tsv outside a function",
            }]),
        },
        Breaker {
            name: "a file with a mark that does not parse",
            files: &[(
                "crates/a/tests/t.rs",
                "fn waits( { \"debt (ci/pauses.tsv): \"",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/a/tests/t.rs",
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
        Breaker {
            name: "a row that counts no pause",
            files: &[
                (
                    "ci/pauses.tsv",
                    "# kind: exceptions\n# columns:\tpath\tfunction\t[sites:]\twhy\ncrates/a/tests/t.rs\twaits\tsites: 0\tuntil: 2027-03-22\trow: M0.171\ta poll\n",
                ),
                ("crates/a/tests/t.rs", ONE_MARKED),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "ci/pauses.tsv",
                    line: 3,
                    says: "no count of pauses: a row is <path>, <function>, `sites: <n>`, `until: <YYYY-MM-DD>`, `row: M<milestone>.<item>` and what the pauses wait for, by tabs",
                },
                Expected {
                    path: "crates/a/tests/t.rs",
                    line: 2,
                    says: "waits makes 1 pause(s) marked as a debt, and ci/pauses.tsv has no row for it",
                },
            ]),
        },
        Breaker {
            name: "a row whose count is signed",
            files: &[
                (
                    "ci/pauses.tsv",
                    "# kind: exceptions\n# columns:\tpath\tfunction\t[sites:]\twhy\ncrates/a/tests/t.rs\twaits\tsites: +1\tuntil: 2027-03-22\trow: M0.171\ta poll\n",
                ),
                ("crates/a/tests/t.rs", ONE_MARKED),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "ci/pauses.tsv",
                    line: 3,
                    says: "no count of pauses: a row is <path>, <function>, `sites: <n>`, `until: <YYYY-MM-DD>`, `row: M<milestone>.<item>` and what the pauses wait for, by tabs",
                },
                Expected {
                    path: "crates/a/tests/t.rs",
                    line: 2,
                    says: "waits makes 1 pause(s) marked as a debt, and ci/pauses.tsv has no row for it",
                },
            ]),
        },
        Breaker {
            name: "a row with an empty reason",
            files: &[
                (
                    "ci/pauses.tsv",
                    "# kind: exceptions\n# columns:\tpath\tfunction\t[sites:]\twhy\ncrates/a/tests/t.rs\twaits\tsites: 1\tuntil: 2027-03-22\trow: M0.171\t \n",
                ),
                ("crates/a/tests/t.rs", ONE_MARKED),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "ci/pauses.tsv",
                    line: 3,
                    says: "an empty column: a row is <path>, <function>, `sites: <n>`, `until: <YYYY-MM-DD>`, `row: M<milestone>.<item>` and what the pauses wait for, by tabs",
                },
                Expected {
                    path: "crates/a/tests/t.rs",
                    line: 2,
                    says: "waits makes 1 pause(s) marked as a debt, and ci/pauses.tsv has no row for it",
                },
            ]),
        },
        Breaker {
            name: "a second row of one function",
            files: &[
                (
                    "ci/pauses.tsv",
                    "# kind: exceptions\n# columns:\tpath\tfunction\t[sites:]\twhy\ncrates/a/tests/t.rs\twaits\tsites: 1\tuntil: 2027-03-22\trow: M0.171\ta poll\ncrates/a/tests/t.rs\twaits\tsites: 1\tuntil: 2027-03-22\trow: M0.171\ta poll\n",
                ),
                ("crates/a/tests/t.rs", ONE_MARKED),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/pauses.tsv",
                line: 4,
                says: "a second row of one function: a row is <path>, <function>, `sites: <n>`, `until: <YYYY-MM-DD>`, `row: M<milestone>.<item>` and what the pauses wait for, by tabs",
            }]),
        },
        Breaker {
            name: "a whole function marked",
            files: &[
                (
                    "ci/pauses.tsv",
                    "# kind: exceptions\n# columns:\tpath\tfunction\t[sites:]\twhy\ncrates/a/tests/t.rs\twaits\tsites: 1\tuntil: 2027-03-22\trow: M0.171\ta poll\n",
                ),
                (
                    "crates/a/tests/t.rs",
                    "#[expect(clippy::disallowed_methods, reason = \"debt (ci/pauses.tsv): a poll\")]\nfn waits() {\n    std::thread::sleep(D);\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/a/tests/t.rs",
                line: 1,
                says: "a whole function marked as a debt of ci/pauses.tsv",
            }]),
        },
        Breaker {
            name: "a mark inside a macro's tokens",
            files: &[(
                "crates/a/tests/t.rs",
                "proptest! {\n    fn c_test_44_mark_in_the_tokens_of_a_macro() {\n        #[expect(clippy::disallowed_methods, reason = \"debt (ci/pauses.tsv): a poll\")]\n        std::thread::sleep(D);\n    }\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/a/tests/t.rs",
                line: 0,
                says: "in the text and 0 where the compiler reads attributes",
            }]),
        },
        Breaker {
            name: "a method's row named without its type",
            files: &[
                (
                    "ci/pauses.tsv",
                    "# kind: exceptions\n# columns:\tpath\tfunction\t[sites:]\twhy\ncrates/a/tests/t.rs\twaits\tsites: 1\tuntil: 2027-03-22\trow: M0.171\ta poll\n",
                ),
                (
                    "crates/a/tests/t.rs",
                    "struct S;\nimpl S {\n    fn waits(&self) {\n        #[expect(clippy::disallowed_methods, reason = \"debt (ci/pauses.tsv): a poll\")]\n        std::thread::sleep(D);\n    }\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/a/tests/t.rs",
                    line: 4,
                    says: "S::waits makes 1 pause(s) marked as a debt, and ci/pauses.tsv has no row",
                },
                Expected {
                    path: "ci/pauses.tsv",
                    line: 3,
                    says: "crates/a/tests/t.rs waits marks no pause as a debt: the row is paid, take it out",
                },
            ]),
        },
        Breaker {
            name: "two functions of one name in one file, one row for both",
            files: &[
                (
                    "ci/pauses.tsv",
                    "# kind: exceptions\n# columns:\tpath\tfunction\t[sites:]\twhy\ncrates/a/tests/t.rs\twaits\tsites: 2\tuntil: 2027-03-22\trow: M0.171\ta poll\n",
                ),
                (
                    "crates/a/tests/t.rs",
                    "fn waits() {\n    #[expect(clippy::disallowed_methods, reason = \"debt (ci/pauses.tsv): a poll\")]\n    std::thread::sleep(D);\n}\nmod inner {\n    fn waits() {\n        #[expect(clippy::disallowed_methods, reason = \"debt (ci/pauses.tsv): a poll\")]\n        std::thread::sleep(D);\n    }\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/a/tests/t.rs",
                    line: 7,
                    says: "inner::waits makes 1 pause(s) marked as a debt, and ci/pauses.tsv has no row",
                },
                Expected {
                    path: "ci/pauses.tsv",
                    line: 3,
                    says: "crates/a/tests/t.rs waits: the row says 2 pause(s), the code marks 1",
                },
            ]),
        },
        Breaker {
            name: "one method of two traits' implementations for one type, one row for both",
            files: &[
                (
                    "ci/pauses.tsv",
                    "# kind: exceptions\n# columns:\tpath\tfunction\t[sites:]\twhy\ncrates/a/tests/t.rs\tS::run\tsites: 2\tuntil: 2027-03-22\trow: M0.171\ta poll\n",
                ),
                (
                    "crates/a/tests/t.rs",
                    "struct S;\nimpl A for S {\n    fn run(&self) {\n        #[expect(clippy::disallowed_methods, reason = \"debt (ci/pauses.tsv): a poll\")]\n        std::thread::sleep(D);\n    }\n}\nimpl B for S {\n    fn run(&self) {\n        #[expect(clippy::disallowed_methods, reason = \"debt (ci/pauses.tsv): a poll\")]\n        std::thread::sleep(D);\n    }\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/a/tests/t.rs",
                    line: 4,
                    says: "<S as A>::run makes 1 pause(s) marked as a debt",
                },
                Expected {
                    path: "crates/a/tests/t.rs",
                    line: 10,
                    says: "<S as B>::run makes 1 pause(s) marked as a debt",
                },
                Expected {
                    path: "ci/pauses.tsv",
                    line: 3,
                    says: "crates/a/tests/t.rs S::run marks no pause as a debt: the row is paid, take it out",
                },
            ]),
        },
        Breaker {
            name: "a program's poll marked as a test's pause",
            files: &[
                (
                    "ci/pauses.tsv",
                    "# kind: exceptions\n# columns:\tpath\tfunction\t[sites:]\twhy\ncrates/a/src/lib.rs\twaits\tsites: 1\tuntil: 2027-03-22\trow: M0.171\ta poll\n",
                ),
                ("crates/a/src/lib.rs", ONE_MARKED),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/a/src/lib.rs",
                    line: 2,
                    says: "a program's poll marked as a debt of ci/pauses.tsv, which lists a test's pause",
                },
                Expected {
                    path: "ci/pauses.tsv",
                    line: 3,
                    says: "crates/a/src/lib.rs waits marks no pause as a debt: the row is paid, take it out",
                },
            ]),
        },
    ]),
    passers: Cases::of(&[
        Case {
            name: "a marked pause in a method, with its row",
            files: &[
                (
                    "ci/pauses.tsv",
                    "# kind: exceptions\n# columns:\tpath\tfunction\t[sites:]\twhy\ncrates/a/tests/t.rs\tS::waits\tsites: 2\tuntil: 2028-02-29\trow: M0.171\ta poll\n",
                ),
                (
                    "crates/a/tests/t.rs",
                    "struct S;\nimpl S {\n    fn waits(&self) {\n        \
                     #[expect(clippy::disallowed_methods, reason = \"debt (ci/pauses.tsv): \
                     a poll\")]\n        std::thread::sleep(D);\n        let _ = || {\n            \
                     #[expect(clippy::disallowed_methods, reason = \"debt (ci/pauses.tsv): \
                     a poll\")]\n            std::thread::sleep(D);\n        };\n    }\n}\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a pause whose reason is no debt, and another lint's expectation",
            files: &[(
                "crates/a/src/lib.rs",
                "fn paces() {\n    #[expect(clippy::disallowed_methods, reason = \"input \
                 pacing\")]\n    std::thread::sleep(D);\n    #[expect(dead_code, reason = \
                 \"debt (ci/pauses.tsv): not this lint\")]\n    fn unused() {}\n}\n",
            )],
            links: &[],
        },
        Case {
            name: "a trait's provided method, a trait's implementation and a function inside a \
                   method, each with its row",
            files: &[
                (
                    "ci/pauses.tsv",
                    "# kind: exceptions\n# columns:\tpath\tfunction\t[sites:]\twhy\ncrates/a/tests/t.rs\tWaits::waits\tsites: 1\tuntil: 2027-03-22\trow: M0.171\ta poll\ncrates/a/tests/t.rs\t<S as Waits>::waits\tsites: 1\tuntil: 2027-03-22\trow: M0.171\ta poll\ncrates/a/tests/t.rs\tS::outer::inner\tsites: 1\tuntil: 2027-03-22\trow: M0.171\ta poll\n",
                ),
                (
                    "crates/a/tests/t.rs",
                    "trait Waits {\n    fn waits(&self) {\n        #[expect(clippy::disallowed_methods, reason = \"debt (ci/pauses.tsv): a poll\")]\n        std::thread::sleep(D);\n    }\n}\nstruct S;\nimpl Waits for S {\n    fn waits(&self) {\n        #[expect(clippy::disallowed_methods, reason = \"debt (ci/pauses.tsv): a poll\")]\n        std::thread::sleep(D);\n    }\n}\nimpl S {\n    fn outer(&self) {\n        fn inner() {\n            #[expect(clippy::disallowed_methods, reason = \"debt (ci/pauses.tsv): a poll\")]\n            std::thread::sleep(D);\n        }\n    }\n}\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a library's test module and a test kit, each pause with its row, and a \
                   program's poll left to its own list",
            files: &[
                (
                    "ci/pauses.tsv",
                    "# kind: exceptions\n# columns:\tpath\tfunction\t[sites:]\twhy\ncrates/a/src/lib.rs\ttests::waits\tsites: 1\tuntil: 2027-03-22\trow: M0.171\ta poll\ncrates/a-testkit/src/lib.rs\twaits\tsites: 1\tuntil: 2027-03-22\trow: M0.171\ta poll\n",
                ),
                (
                    "crates/a/src/lib.rs",
                    "fn polls() {\n    #[expect(clippy::disallowed_methods, reason = \"debt (ci/polls.tsv): a poll\")]\n    std::thread::sleep(D);\n}\n#[cfg(test)]\nmod tests {\n    fn waits() {\n        #[expect(clippy::disallowed_methods, reason = \"debt (ci/pauses.tsv): a poll\")]\n        std::thread::sleep(D);\n    }\n}\n",
                ),
                ("crates/a-testkit/src/lib.rs", ONE_MARKED),
            ],
            links: &[],
        },
        Case {
            name: "no list and no mark",
            files: &[("crates/a/src/lib.rs", "fn f() {}\n")],
            links: &[],
        },
    ]),
};

/// C-CODE-44.
pub(crate) const POLLS_RULE: Rule = Rule {
    id: POLLS.id,
    statement: "every poll of a program marked as a debt has its row in ci/polls.tsv, naming the \
            work's owner, and every row its marked polls; no test's pause is marked so",
    verifies: &[],
    // A table matched to the tree, as C-TEST-44's.
    class: Class::Positive,
    reach: Reach::Tree,
    places: &["ci/polls.tsv", "crates/"],
    set: Set::Lint,
    reads: Reads::Rust,
    check: check_polls,
    breakers: Cases::of(&[
        Breaker {
            name: "a marked poll with no row",
            files: &[("crates/a/src/lib.rs", ONE_POLL)],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/a/src/lib.rs",
                line: 2,
                says: "waits makes 1 pause(s) marked as a debt, and ci/polls.tsv has no row for it",
            }]),
        },
        Breaker {
            name: "a row that names no owner",
            files: &[
                (
                    "ci/polls.tsv",
                    "# kind: exceptions\n# columns:\tpath\tfunction\t[sites:]\t[owner:]\twhy\ncrates/a/src/lib.rs\twaits\tsites: 1\towner: \tuntil: 2027-01-31\trow: M0.87\ta poll\n",
                ),
                ("crates/a/src/lib.rs", ONE_POLL),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "ci/polls.tsv",
                    line: 3,
                    says: "not each column: a row is <path>, <function>, `sites: <n>`, `owner: <the work's owner>`, `until: <YYYY-MM-DD>`, `row: M<milestone>.<item>` and what the pauses",
                },
                Expected {
                    path: "crates/a/src/lib.rs",
                    line: 2,
                    says: "waits makes 1 pause(s) marked as a debt, and ci/polls.tsv has no row for it",
                },
            ]),
        },
        Breaker {
            name: "a row without its owner's column",
            files: &[
                (
                    "ci/polls.tsv",
                    "# kind: exceptions\n# columns:\tpath\tfunction\t[sites:]\t[owner:]\twhy\ncrates/a/src/lib.rs\twaits\tsites: 1\tuntil: 2027-01-31\trow: M0.87\ta poll\n",
                ),
                ("crates/a/src/lib.rs", ONE_POLL),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "ci/polls.tsv",
                    line: 3,
                    says: "no owner: a row is <path>, <function>, `sites: <n>`, `owner: <the work's owner>`, `until: <YYYY-MM-DD>`, `row: M<milestone>.<item>` and what the pauses wait",
                },
                Expected {
                    path: "crates/a/src/lib.rs",
                    line: 2,
                    says: "waits makes 1 pause(s) marked as a debt, and ci/polls.tsv has no row for it",
                },
            ]),
        },
        Breaker {
            name: "a test's pause marked as a program's poll",
            files: &[
                (
                    "ci/polls.tsv",
                    "# kind: exceptions\n# columns:\tpath\tfunction\t[sites:]\t[owner:]\twhy\ncrates/a/src/lib.rs\ttests::waits\tsites: 1\towner: cirust6\tuntil: 2027-01-31\trow: M0.87\ta poll\n",
                ),
                (
                    "crates/a/src/lib.rs",
                    "#[cfg(test)]\nmod tests {\n    #[test]\n    fn waits() {\n        #[expect(clippy::disallowed_methods, reason = \"debt (ci/polls.tsv): a poll\")]\n        std::thread::sleep(D);\n    }\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/a/src/lib.rs",
                    line: 5,
                    says: "a test's pause marked as a debt of ci/polls.tsv, which lists a program's poll",
                },
                Expected {
                    path: "ci/polls.tsv",
                    line: 3,
                    says: "crates/a/src/lib.rs tests::waits marks no pause as a debt: the row is paid, take it out",
                },
            ]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "a program's poll with its row and its owner, beside a test's pause",
        files: &[
            (
                "ci/polls.tsv",
                "# kind: exceptions\n# columns:\tpath\tfunction\t[sites:]\t[owner:]\twhy\ncrates/a/src/lib.rs\twaits\tsites: 1\towner: cirust6\tuntil: 2027-01-31\trow: M0.87\ta poll\n",
            ),
            ("crates/a/src/lib.rs", ONE_POLL),
            ("crates/a/tests/t.rs", ONE_MARKED),
        ],
        links: &[],
    }]),
};

#[cfg(test)]
mod tests {
    use super::is_tests;
    use crate::day::Day;

    /// Boundary values of the calendar: the last day of each kind of month
    /// and the day after it, and February in a leap year by each of the
    /// Gregorian rules (oracle: the Gregorian calendar's rules).
    ///
    /// Verifies: C-TEST-44, C-CODE-44
    #[test]
    fn a_day_is_one_the_calendar_has() {
        for (day, is) in [
            ("2027-01-31", true),
            ("2027-04-30", true),
            ("2027-04-31", false),
            ("2027-02-28", true),
            ("2027-02-29", false),
            ("2028-02-29", true),
            ("2100-02-29", false),
            ("2000-02-29", true),
            ("2027-13-01", false),
            ("2027-00-10", false),
            ("2027-01-00", false),
            ("2027-1-01", false),
            ("27-01-01", false),
            ("2027-01-01-01", false),
            ("2027-0a-01", false),
        ] {
            assert_eq!(Day::written(day).is_some(), is, "{day}");
        }
    }

    /// Equivalence partitioning of the files: a crate's `tests/` and a test
    /// kit's are a test's whole; a crate's `src/`, a crate's directory
    /// named like a test's and a place outside `crates/` are not.
    ///
    /// Verifies: C-TEST-44, C-CODE-44
    #[test]
    fn a_file_is_a_test_s_by_its_crate_s_place() {
        for (path, is) in [
            ("crates/a/tests/t.rs", true),
            ("crates/atomos-testkit/src/run.rs", true),
            ("crates/atomos-desktop-testkit/src/harness.rs", true),
            ("crates/a/src/lib.rs", false),
            ("crates/tests/src/lib.rs", false),
            ("crates", false),
            ("fuzz/tests/t.rs", false),
            // After the move, each crate under its place.
            ("crates/foundation/atomos-a/tests/t.rs", true),
            ("crates/test/atomos-testkit/src/run.rs", true),
            (
                "crates/desktop/libraries/atomos-desktop-testkit/src/harness.rs",
                true,
            ),
            ("crates/desktop/apps/tests/atomos-a/src/lib.rs", false),
            ("crates/foundation/atomos-a/src/lib.rs", false),
        ] {
            assert_eq!(is_tests(path), is, "{path}");
        }
    }
}
