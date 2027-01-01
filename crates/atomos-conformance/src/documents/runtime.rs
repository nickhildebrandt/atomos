// SPDX-License-Identifier: Apache-2.0

//! The runtime part of the one catalogue (roadmap M7.18): the entries of
//! `atomos-catalogue`'s `runtime::entries`, each a check a running machine
//! judges itself by, and the messages of the journal's catalogue
//! (`atomos_journal::message`, decision 0256), each read as the compiler
//! reads them, by `syn`.
//!
//! - C-WARNINGS-2, after Kea's check of its messages (its
//!   `tools/check-messages.py`, run in its CI): every runtime entry and
//!   every message of the journal is raised at exactly one place -- one
//!   use of its constant in the code of a crate's `src/`, outside its own
//!   file and the tests -- and every identifier of the one catalogue, a
//!   finding's, a runtime entry's or a message's name, names one entry
//!   alone, as every message's 128-bit identifier does.
//! - C-WARNINGS-3, decision 0302's: every runtime entry has its check,
//!   which names an item of a category of `atomos status`, judges by a row
//!   of the one table of thresholds that holds vectors -- or, where it has
//!   no threshold, by its source's states or marks, saying why, what to
//!   do about a word the states do not name or why a reading without a
//!   mark is absent, with vectors -- says what to do at every problem
//!   state it names, and says
//!   what it means and what to do where its source cannot be read; and
//!   every crate a row of the table names as its reader reads the row in
//!   its code (REQ-OBSERVE-390).
//!
//! A use is a path in an expression, or a path among a macro's tokens,
//! that names the constant where it is declared: from its crate's root
//! (`atomos_journal::message::ACCESS_DECISION`, or `crate::` and `super::`
//! within that crate), by its module where the file imports that module
//! from there or lies in that crate (`message::ACCESS_DECISION`), or alone
//! where the file imports the constant, or its module's every name, from
//! there. A module of another crate of the same name names none of them. A
//! `use` itself, a comment and test code raise nothing; a constant or
//! module imported under another name is not followed, and its uses are
//! not counted, so that the rule says it raised nowhere rather than pass
//! a second raise.

use std::collections::{BTreeMap, BTreeSet};

use syn::visit::Visit;

use crate::secrets::is_tests;
use crate::syntax;
use crate::test_code::TestCode;
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The file of the runtime entries.
pub(super) const ENTRIES: &str = "crates/atomos-catalogue/src/runtime/entries.rs";

/// The one table of thresholds.
const ROWS: &str = "crates/atomos-catalogue/src/runtime/rows.rs";

/// The categories of `atomos status`.
const STATUS: &str = "crates/atomos-catalogue/src/status.rs";

/// The journal's catalogue of messages.
const MESSAGES: &str = "crates/atomos-journal/src/message.rs";

/// The id of the rule of raises and identifiers.
const RAISED_ID: &str = "C-WARNINGS-2";

/// The id of the rule of complete checks.
const CHECKS_ID: &str = "C-WARNINGS-3";

/// A constant of a catalogue: its name, its identifier and its line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Declared {
    /// Its constant's name.
    pub(super) name: String,
    /// Its identifier: an entry's, or a message's name.
    pub(super) id: String,
    /// The line it is declared on.
    pub(super) line: usize,
}

/// Each `static NAME: <ty> = ..` of `file`, with its struct where it is
/// made in place, `<ty> { .. }`.
fn statics<'f>(
    file: &'f syn::File,
    ty: &str,
) -> Vec<(&'f syn::Ident, Option<&'f syn::ExprStruct>)> {
    file.items
        .iter()
        .filter_map(|item| match item {
            syn::Item::Static(declared) => Some(declared),
            _ => None,
        })
        .filter(|declared| matches!(&*declared.ty, syn::Type::Path(path) if path.path.segments.last().is_some_and(|last| last.ident == ty)))
        .map(|declared| match &*declared.expr {
            syn::Expr::Struct(made) => (&declared.ident, Some(made)),
            _ => (&declared.ident, None),
        })
        .collect()
}

/// The field `name` of `made`.
fn field<'a>(made: &'a syn::ExprStruct, name: &str) -> Option<&'a syn::Expr> {
    made.fields
        .iter()
        .find(|value| matches!(&value.member, syn::Member::Named(member) if member == name))
        .map(|value| &value.expr)
}

/// A string literal's value.
fn string(expression: &syn::Expr) -> Option<String> {
    match expression {
        syn::Expr::Lit(syn::ExprLit {
            lit: syn::Lit::Str(text),
            ..
        }) => Some(text.value()),
        _ => None,
    }
}

/// The text of what to do `expression` holds: a string, or the text of an
/// `Action::said(<text>)` or `Action::run(<text>, <command>)` -- a remedy
/// whose command stands apart from its text (decision 0028, 2026-12-28).
fn remedy_text(expression: &syn::Expr) -> Option<String> {
    match expression {
        syn::Expr::Call(call) if is_named(&call.func, "said") || is_named(&call.func, "run") => {
            call.args.first().and_then(string)
        }
        other => string(other),
    }
}

/// `&<what>`'s `<what>`, or `what` itself.
fn referenced(expression: &syn::Expr) -> &syn::Expr {
    match expression {
        syn::Expr::Reference(reference) => &reference.expr,
        other => other,
    }
}

/// The struct `Some(&S { .. })` or `S { .. }` holds.
fn made(expression: &syn::Expr) -> Option<&syn::ExprStruct> {
    let inner = match expression {
        syn::Expr::Call(call) if is_named(&call.func, "Some") => call.args.first()?,
        other => other,
    };
    match referenced(inner) {
        syn::Expr::Struct(made) => Some(made),
        _ => None,
    }
}

/// Whether `expression` is a path whose last part is `name`.
fn is_named(expression: &syn::Expr, name: &str) -> bool {
    matches!(expression, syn::Expr::Path(path) if path.path.segments.last().is_some_and(|last| last.ident == name))
}

/// The runtime entries of `file`: each `static NAME: Entry = Entry { id:
/// "..", .. }`.
pub(super) fn runtime_entries(file: &syn::File) -> Vec<Declared> {
    statics(file, "Entry")
        .into_iter()
        .filter_map(|(name, made)| {
            let made = made?;
            Some(Declared {
                name: name.to_string(),
                id: string(field(made, "id")?)?,
                line: syntax::place(name.span()).0,
            })
        })
        .collect()
}

/// The messages of the journal's catalogue `file`: each `static NAME:
/// Message = Message { id: 0x.., name: "..", .. }`, with its 128-bit
/// identifier where it is one.
fn messages(file: &syn::File) -> Vec<(Declared, Option<u128>)> {
    statics(file, "Message")
        .into_iter()
        .filter_map(|(name, made)| {
            let made = made?;
            let number = match field(made, "id")? {
                syn::Expr::Lit(syn::ExprLit {
                    lit: syn::Lit::Int(number),
                    ..
                }) => number.base10_parse::<u128>().ok(),
                _ => None,
            };
            Some((
                Declared {
                    name: name.to_string(),
                    id: string(field(made, "name")?)?,
                    line: syntax::place(name.span()).0,
                },
                number,
            ))
        })
        .collect()
}

/// The file at `path` of `tree`, read, where it is there: a finding where
/// it is no Rust.
fn parsed(
    tree: &Tree,
    path: &str,
    rule: &'static str,
) -> Result<Option<std::rc::Rc<syn::File>>, Finding> {
    tree.file(path)
        .map(|bytes| syntax::read(path, bytes, rule))
        .transpose()
}

/// A catalogue whose constants the rule follows: its file, its crate as
/// Rust names it, and the module that declares them.
#[derive(Debug, Clone, Copy)]
struct Catalogue {
    /// Its file.
    file: &'static str,
    /// Its crate, as a path names it.
    krate: &'static str,
    /// The module that declares its constants.
    module: &'static str,
}

/// The runtime entries, then the journal's messages, then the rows of the
/// table of thresholds, whose readers C-WARNINGS-3 follows.
const CATALOGUES: [Catalogue; 3] = [
    Catalogue {
        file: ENTRIES,
        krate: "atomos_catalogue",
        module: "entries",
    },
    Catalogue {
        file: MESSAGES,
        krate: "atomos_journal",
        module: "message",
    },
    Catalogue {
        file: ROWS,
        krate: "atomos_catalogue",
        module: "rows",
    },
];

/// The place of the rows in [`CATALOGUES`].
const ROWS_CATALOGUE: usize = 2;

impl Catalogue {
    /// Whether the file at `path` lies in the catalogue's own crate.
    fn holds(self, path: &str) -> bool {
        path.strip_prefix("crates/")
            .and_then(|rest| rest.split_once('/'))
            .is_some_and(|(name, _)| name.replace('-', "_") == self.krate)
    }

    /// Whether `prefix`, a path written in the file at `path`, names the
    /// catalogue's module: from its crate's root, or from the file's own
    /// crate where that is the catalogue's.
    fn is_reached_by(self, prefix: &[String], path: &str) -> bool {
        prefix.len() > 1
            && prefix.last().is_some_and(|last| last == self.module)
            && match prefix.first().map(String::as_str) {
                Some("crate" | "super" | "self") => self.holds(path),
                first => first == Some(self.krate),
            }
    }
}

/// A constant of a catalogue: the catalogue's place in [`CATALOGUES`],
/// and its name.
type Constant = (usize, String);

/// What one file raises: every path that names a constant followed, and
/// what the file imports.
struct Uses<'a> {
    /// The file.
    path: &'a str,
    /// Each constant followed.
    followed: &'a BTreeSet<Constant>,
    /// Each constant a path names whole, with its line.
    named: Vec<(Constant, usize)>,
    /// Each constant a path names by its module alone, with its line: a
    /// use where the module is imported, or the file is of its crate.
    by_module: Vec<(Constant, usize)>,
    /// Each name a path names alone, with its line.
    alone: Vec<(String, usize)>,
    /// The constants a `use` imports.
    imported: BTreeSet<Constant>,
    /// The catalogues whose every name a `use` imports.
    globbed: BTreeSet<usize>,
    /// The catalogues whose module a `use` imports.
    modules: BTreeSet<usize>,
}

impl<'a> Uses<'a> {
    /// Nothing read yet of the file at `path`, which `followed` is looked
    /// for in.
    fn new(path: &'a str, followed: &'a BTreeSet<Constant>) -> Self {
        Self {
            path,
            followed,
            named: Vec::new(),
            by_module: Vec::new(),
            alone: Vec::new(),
            imported: BTreeSet::new(),
            globbed: BTreeSet::new(),
            modules: BTreeSet::new(),
        }
    }

    /// A path, each segment with its line.
    fn segments(&mut self, segments: &[(String, usize)]) {
        let Some(((name, line), before)) = segments.split_last() else {
            return;
        };
        if before.is_empty() {
            self.alone.push((name.clone(), *line));
            return;
        }
        let prefix: Vec<String> = before.iter().map(|(segment, _)| segment.clone()).collect();
        for (index, catalogue) in CATALOGUES.iter().enumerate() {
            let constant = (index, name.clone());
            if !self.followed.contains(&constant) {
                continue;
            }
            if catalogue.is_reached_by(&prefix, self.path) {
                self.named.push((constant, *line));
            } else if prefix == [catalogue.module] {
                self.by_module.push((constant, *line));
            }
        }
    }

    /// A `use` tree, under the path `prefix`.
    fn import(&mut self, tree: &syn::UseTree, prefix: &[String]) {
        match tree {
            syn::UseTree::Path(path) => {
                let mut longer = prefix.to_vec();
                longer.push(path.ident.to_string());
                self.import(&path.tree, &longer);
            }
            syn::UseTree::Name(name) => {
                let name = name.ident.to_string();
                let mut whole = prefix.to_vec();
                if name != "self" {
                    whole.push(name.clone());
                }
                for (index, catalogue) in CATALOGUES.iter().enumerate() {
                    if catalogue.is_reached_by(&whole, self.path) {
                        self.modules.insert(index);
                    } else if catalogue.is_reached_by(prefix, self.path) {
                        self.imported.insert((index, name.clone()));
                    }
                }
            }
            syn::UseTree::Glob(_) => {
                for (index, catalogue) in CATALOGUES.iter().enumerate() {
                    if catalogue.is_reached_by(prefix, self.path) {
                        self.globbed.insert(index);
                    }
                }
            }
            syn::UseTree::Group(group) => {
                for each in &group.items {
                    self.import(each, prefix);
                }
            }
            syn::UseTree::Rename(_) => {}
        }
    }

    /// The paths among a macro's tokens, nested groups among them: each run
    /// of words joined by `::`.
    fn words(&mut self, tokens: proc_macro2::TokenStream) {
        let mut run: Vec<(String, usize)> = Vec::new();
        let mut colons = 0;
        for token in tokens {
            match token {
                proc_macro2::TokenTree::Ident(word) => {
                    if colons != 2 && !run.is_empty() {
                        self.segments(&std::mem::take(&mut run));
                    }
                    colons = 0;
                    run.push((word.to_string(), syntax::place(word.span()).0));
                }
                proc_macro2::TokenTree::Punct(punct)
                    if punct.as_char() == ':' && colons < 2 && !run.is_empty() =>
                {
                    colons += 1;
                }
                other => {
                    if !run.is_empty() {
                        self.segments(&std::mem::take(&mut run));
                    }
                    colons = 0;
                    if let proc_macro2::TokenTree::Group(group) = other {
                        self.words(group.stream());
                    }
                }
            }
        }
        if !run.is_empty() {
            self.segments(&run);
        }
    }

    /// Every use the file makes, each constant with its line.
    fn raised(self) -> Vec<(Constant, usize)> {
        let Self {
            path,
            followed,
            mut named,
            by_module,
            alone,
            imported,
            globbed,
            modules,
        } = self;
        named.extend(
            by_module.into_iter().filter(|((index, _), _)| {
                modules.contains(index) || CATALOGUES[*index].holds(path)
            }),
        );
        for (name, line) in alone {
            for index in 0..CATALOGUES.len() {
                let constant = (index, name.clone());
                if followed.contains(&constant)
                    && (imported.contains(&constant) || globbed.contains(&index))
                {
                    named.push((constant, line));
                }
            }
        }
        named
    }
}

impl<'ast> Visit<'ast> for Uses<'_> {
    fn visit_item(&mut self, item: &'ast syn::Item) {
        if !is_tests(item) {
            syn::visit::visit_item(self, item);
        }
    }

    fn visit_impl_item_fn(&mut self, function: &'ast syn::ImplItemFn) {
        if !syntax::is_test(&function.attrs) {
            syn::visit::visit_impl_item_fn(self, function);
        }
    }

    fn visit_item_use(&mut self, used: &'ast syn::ItemUse) {
        self.import(&used.tree, &[]);
    }

    fn visit_expr_path(&mut self, path: &'ast syn::ExprPath) {
        let segments: Vec<(String, usize)> = path
            .path
            .segments
            .iter()
            .map(|segment| {
                (
                    segment.ident.to_string(),
                    syntax::place(segment.ident.span()).0,
                )
            })
            .collect();
        self.segments(&segments);
    }

    fn visit_macro(&mut self, invoked: &'ast syn::Macro) {
        self.words(invoked.tokens.clone());
    }
}

/// Every place of the crates' product, outside the catalogues' own files,
/// that uses a constant of `followed`: by constant, each place's file and
/// line, in their order.
fn raises(
    tree: &Tree,
    followed: &BTreeSet<Constant>,
) -> BTreeMap<Constant, BTreeSet<(String, usize)>> {
    let code = TestCode::of(tree);
    let mut raised: BTreeMap<Constant, BTreeSet<(String, usize)>> = BTreeMap::new();
    let sources = tree.under(&["crates/"]).filter(|(path, _)| {
        code.is_product(path) && CATALOGUES.iter().all(|catalogue| catalogue.file != *path)
    });
    // A file whose text names no constant followed raises none: it is not
    // parsed at all, which spares the rule nearly every file of the tree.
    let names: BTreeSet<&str> = followed.iter().map(|(_, name)| name.as_str()).collect();
    for (path, bytes) in sources {
        let text = String::from_utf8_lossy(bytes);
        if !names.iter().any(|name| text.contains(name)) {
            continue;
        }
        let Ok(file) = syntax::read(path, bytes, RAISED_ID) else {
            continue;
        };
        let mut uses = Uses::new(path, followed);
        uses.visit_file(&file);
        for (constant, line) in uses.raised() {
            raised
                .entry(constant)
                .or_default()
                .insert((path.to_owned(), line));
        }
    }
    raised
}

/// The rule of raises and identifiers.
pub(super) const RAISED: Rule = Rule {
    id: RAISED_ID,
    statement: "every runtime entry of the catalogue and every message of the journal's catalogue \
            is raised at exactly one place outside its file and the tests, and every identifier \
            of the one catalogue names one entry",
    verifies: &[],
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::Tree,
    places: &["crates/"],
    reads: Reads::Rust,
    check: check_raised,
    breakers: Cases::of(&[
        Breaker {
            name: "a message raised nowhere",
            files: &[(
                MESSAGES,
                "pub static A: Message = Message { id: 1, name: \"a\" };\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-journal/src/message.rs",
                line: 1,
                says: "\"a\" (A) is raised nowhere",
            }]),
        },
        Breaker {
            name: "a runtime entry raised at two places",
            files: &[
                (ENTRIES, "pub static A: Entry = Entry { id: \"a\" };\n"),
                (
                    "crates/atomos-node/src/lib.rs",
                    "use atomos_catalogue::runtime::entries::{self, A};\nfn f() { g(&A); }\nfn \
                     h() { g(&entries::A); }\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-catalogue/src/runtime/entries.rs",
                line: 1,
                says: "\"a\" (A) is raised at 2 places",
            }]),
        },
        Breaker {
            name: "an identifier of a runtime entry that a message names too",
            files: &[
                (ENTRIES, "pub static A: Entry = Entry { id: \"a\" };\n"),
                (
                    MESSAGES,
                    "pub static B: Message = Message { id: 1, name: \"a\" };\n",
                ),
                (
                    "crates/atomos-node/src/lib.rs",
                    "use atomos_catalogue::runtime::entries;\nuse atomos_journal::message;\nfn f() \
                     { g(&entries::A, &message::B); }\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-journal/src/message.rs",
                line: 1,
                says: "\"a\" names two entries of the one catalogue",
            }]),
        },
        Breaker {
            name: "a finding's identifier that a runtime entry takes",
            files: &[
                (
                    super::catalogue::CATALOGUE,
                    "entries! {\n    A = \"a\", S, H, C, None, \"t\";\n}\n",
                ),
                (ENTRIES, "pub static B: Entry = Entry { id: \"a\" };\n"),
                (
                    "crates/atomos-node/src/lib.rs",
                    "fn f() { g(&atomos_catalogue::runtime::entries::B); }\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-catalogue/src/runtime/entries.rs",
                line: 1,
                says: "\"a\" names two entries of the one catalogue",
            }]),
        },
        Breaker {
            name: "two messages of one 128-bit identifier",
            files: &[
                (
                    MESSAGES,
                    "pub static A: Message = Message { id: 0x7, name: \"a\" };\npub static B: \
                     Message = Message { id: 7, name: \"b\" };\n",
                ),
                (
                    "crates/atomos-node/src/lib.rs",
                    "fn f() { g(&atomos_journal::message::A, &atomos_journal::message::B); }\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-journal/src/message.rs",
                line: 2,
                says: "\"b\" (B) has the 128-bit identifier of another message",
            }]),
        },
        Breaker {
            name: "runtime entries that are no Rust",
            files: &[(ENTRIES, "pub static (\n")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-catalogue/src/runtime/entries.rs",
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
        Breaker {
            name: "messages that are no Rust",
            files: &[(MESSAGES, "pub static (\n")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-journal/src/message.rs",
                line: 0,
                says: "is no Rust the rule can read (line 1, column 12",
            }]),
        },
        Breaker {
            name: "a message made otherwise than in place, and one whose identifier is no number",
            files: &[
                (
                    MESSAGES,
                    "pub static A: Message = Message::new();\npub static B: Message = Message { \
                     id: ID, name: \"b\" };\n",
                ),
                (
                    "crates/atomos-node/src/lib.rs",
                    "use atomos_journal::message::{A, B};\nfn f() { g(&A, &B); }\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-journal/src/message.rs",
                    line: 1,
                    says: "A is no `Message { .. }` made in place, which the rule can read",
                },
                Expected {
                    path: "crates/atomos-journal/src/message.rs",
                    line: 2,
                    says: "\"b\" (B) has no 128-bit identifier written as a number",
                },
            ]),
        },
        Breaker {
            name: "a message raised only by another crate's module of its module's name",
            files: &[
                (
                    MESSAGES,
                    "pub static A: Message = Message { id: 1, name: \"a\" };\n",
                ),
                (
                    "crates/atomos-node/src/lib.rs",
                    "use atomos_ipp::message;\nfn f() { g(&atomos_ipp::message::A, &message::A); \
                     }\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-journal/src/message.rs",
                line: 1,
                says: "\"a\" (A) is raised nowhere",
            }]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "each raised once -- imported, by its module, whole in a macro, within its crate -- \
               tests, uses and other modules' names aside",
        files: &[
            (
                MESSAGES,
                "pub static A: Message = Message { id: 1, name: \"a\" };\npub static B: Message \
                 = Message { id: 2, name: \"b\" };\npub static E: Message = Message { id: 3, \
                 name: \"e\" };\npub static MESSAGES: &[&Message] = &[&A, &B, &E];\n",
            ),
            (
                ENTRIES,
                "pub static C: Entry = Entry { id: \"c\" };\npub static D: Entry = Entry { id: \
                 \"d\" };\n",
            ),
            (
                "crates/atomos-node/src/lib.rs",
                "use atomos_journal::message::{self, A};\nuse \
                 atomos_catalogue::runtime::entries::*;\n/// B and C.\nfn f() { g(&A); \
                 h(&message::B); say!(C); i(&other::D); j(&atomos_ipp::message::A); \
                 }\n#[cfg(test)]\nmod tests { fn t() { g(&A); } }\n",
            ),
            (
                "crates/atomos-node/tests/raised.rs",
                "fn t() { g(&entries::D); }\n",
            ),
            (
                "crates/atomos-node/src/tests.rs",
                "#![cfg(test)]\nfn t() { g(&entries::C); }\n",
            ),
            (
                "crates/atomos-node/src/probe.rs",
                "use atomos_journal::message::B;\nimpl Probe {\n    #[test]\n    fn t() { g(&B); \
                 }\n    fn u() {}\n}\n",
            ),
            ("crates/atomos-node/src/broken.rs", "fn A(\n"),
            (
                "crates/atomos-power/src/lib.rs",
                "fn f() { log!(level, x = atomos_catalogue::runtime::entries::D.id); }\n",
            ),
            (
                "crates/atomos-journal/src/system.rs",
                "use crate::message::E;\nfn f() { g(&E); }\n",
            ),
            // A module imported under another name, and a macro's tokens
            // of every shape -- a mark first, words side by side, groups
            // nested and last -- that name E's word without raising it.
            (
                "crates/atomos-net/src/lib.rs",
                "use atomos_ipp::message as said;\nfn f() { m!(&x::y, (k v), [w E]); }\n",
            ),
        ],
        links: &[],
    }]),
};

/// The rule's check: each identifier once, each runtime entry and message
/// raised once.
fn check_raised(tree: &Tree) -> Vec<Finding> {
    let mut findings = Vec::new();
    let finding = |path: &str, line: usize, message: String| Finding {
        path: path.to_owned(),
        line,
        column: 0,
        rule: RAISED_ID,
        message,
    };
    let (entries, journal) = match (
        parsed(tree, ENTRIES, RAISED_ID),
        parsed(tree, MESSAGES, RAISED_ID),
    ) {
        (Ok(entries), Ok(journal)) => (entries, journal),
        (Err(refused), _) | (_, Err(refused)) => return vec![refused],
    };
    // A constant of a catalogue's type made otherwise than in place is one
    // the rule cannot follow: said, never passed over.
    for (path, file, ty) in [
        (ENTRIES, entries.as_deref(), "Entry"),
        (MESSAGES, journal.as_deref(), "Message"),
    ] {
        let unread = file.map_or_else(Vec::new, |file| statics(file, ty));
        for (name, _) in unread.into_iter().filter(|(_, made)| made.is_none()) {
            findings.push(finding(
                path,
                syntax::place(name.span()).0,
                format!("{name} is no `{ty} {{ .. }}` made in place, which the rule can read"),
            ));
        }
    }
    let runtime = entries.as_deref().map_or_else(Vec::new, runtime_entries);
    let journal = journal.as_deref().map_or_else(Vec::new, messages);
    // The one space of identifiers: the findings', then the runtime
    // entries', then the messages' names.
    let mut seen: BTreeSet<String> = super::catalogue::identifiers(tree).into_iter().collect();
    let declared: Vec<(usize, &Declared)> = runtime
        .iter()
        .map(|entry| (0, entry))
        .chain(journal.iter().map(|(message, _)| (1, message)))
        .collect();
    let mut followed: BTreeSet<Constant> = BTreeSet::new();
    for (index, one) in &declared {
        if !seen.insert(one.id.clone()) {
            findings.push(finding(
                CATALOGUES[*index].file,
                one.line,
                format!("\"{}\" names two entries of the one catalogue", one.id),
            ));
        }
        followed.insert((*index, one.name.clone()));
    }
    let mut numbers = BTreeSet::new();
    for (message, number) in &journal {
        let said = match number {
            Some(number) if numbers.insert(*number) => continue,
            Some(_) => "has the 128-bit identifier of another message",
            None => "has no 128-bit identifier written as a number",
        };
        findings.push(finding(
            MESSAGES,
            message.line,
            format!("\"{}\" ({}) {said}", message.id, message.name),
        ));
    }
    let raised = raises(tree, &followed);
    for (index, one) in declared {
        let places: Vec<String> = raised
            .get(&(index, one.name.clone()))
            .into_iter()
            .flatten()
            .map(|(file, line)| format!("{file}:{line}"))
            .collect();
        let said = match places.as_slice() {
            [_] => continue,
            [] => format!("\"{}\" ({}) is raised nowhere", one.id, one.name),
            more => format!(
                "\"{}\" ({}) is raised at {} places: {}",
                one.id,
                one.name,
                more.len(),
                more.join(", ")
            ),
        };
        findings.push(finding(CATALOGUES[index].file, one.line, said));
    }
    findings
}

/// The rule of complete checks.
pub(super) const CHECKS: Rule = Rule {
    id: CHECKS_ID,
    statement: "every runtime entry has its check: an item of a category of status, a row of the \
            table of thresholds with vectors or a source's states or marks with why, with what is \
            beyond them and with vectors, a remedy at every problem state, what it means and what \
            to do where it cannot be read; and every crate a row names as its reader reads it",
    verifies: &[],
    class: Class::Positive,
    set: Set::Docs,
    reach: Reach::Tree,
    places: &["crates/"],
    reads: Reads::Rust,
    check: check_checks,
    breakers: Cases::of(&[
        Breaker {
            name: "an entry without its check",
            files: &[
                (STATUS, CATEGORIES),
                (
                    ENTRIES,
                    "pub static A: Entry = Entry { id: \"a\", check: None };\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-catalogue/src/runtime/entries.rs",
                line: 1,
                says: "\"a\" has no check",
            }]),
        },
        Breaker {
            name: "an item of no category, by a row the table does not hold",
            files: &[
                (STATUS, CATEGORIES),
                (
                    ROWS,
                    "pub static R: Threshold = Threshold { vectors: &[(Q, Fine)] };\n",
                ),
                (
                    ENTRIES,
                    "pub static A: Entry = Entry { id: \"a\", check: Some(&Check { item: \
                     \"pools.x\", rule: Rule::Bounds(&rows::S), explanation: \"e\", unreadable: \
                     \"u\" }) };\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-catalogue/src/runtime/entries.rs",
                    line: 1,
                    says: "\"a\" names the item \"pools.x\", whose first part is no category of status",
                },
                Expected {
                    path: "crates/atomos-catalogue/src/runtime/entries.rs",
                    line: 1,
                    says: "\"a\" judges by the row S, which the table of thresholds does not hold with vectors",
                },
            ]),
        },
        Breaker {
            name: "states without why, vectors or a problem state's remedy",
            files: &[
                (STATUS, CATEGORIES),
                (
                    ENTRIES,
                    "const U: &str = \"\";\npub static A: Entry = Entry { id: \"a\", check: \
                     Some(&Check { item: \"time\", rule: Rule::States(&States { because: \"\", \
                     states: &[State { word: \"x\", verdict: Fault, remedy: None }], vectors: \
                     &[] }), explanation: \"e\", unreadable: U }) };\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-catalogue/src/runtime/entries.rs",
                    line: 2,
                    says: "\"a\" judges by its source's states with no why and no vectors",
                },
                Expected {
                    path: "crates/atomos-catalogue/src/runtime/entries.rs",
                    line: 2,
                    says: "\"a\" says not what to do about a word it does not name",
                },
                Expected {
                    path: "crates/atomos-catalogue/src/runtime/entries.rs",
                    line: 2,
                    says: "\"a\" names the state \"x\" a problem and says no remedy for it",
                },
                Expected {
                    path: "crates/atomos-catalogue/src/runtime/entries.rs",
                    line: 2,
                    says: "\"a\" says no unreadable",
                },
            ]),
        },
        Breaker {
            name: "marks that say not why a reading without a mark is absent",
            files: &[
                (STATUS, CATEGORIES),
                (
                    ENTRIES,
                    "pub static A: Entry = Entry { id: \"a\", check: Some(&Check { item: \
                     \"hardware\", rule: Rule::Marks(&Marks { because: \"w\", unmarked: \"\", \
                     vectors: &[(M, Fine)] }), explanation: \"e\", unreadable: \"u\" }) };\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-catalogue/src/runtime/entries.rs",
                line: 1,
                says: "\"a\" says not why a reading without a mark is absent",
            }]),
        },
        Breaker {
            name: "a status without its categories",
            files: &[
                (STATUS, "pub enum Category {}\n"),
                (
                    ENTRIES,
                    "pub static A: Entry = Entry { id: \"a\", check: None };\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-catalogue/src/status.rs",
                line: 0,
                says: "names no category's word in `Category::word`",
            }]),
        },
        Breaker {
            name: "runtime entries that are no Rust",
            files: &[(STATUS, CATEGORIES), (ENTRIES, "pub static (\n")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-catalogue/src/runtime/entries.rs",
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
        Breaker {
            name: "checks whose rule or texts the rule cannot read",
            files: &[
                (STATUS, CATEGORIES),
                (
                    ENTRIES,
                    "pub static B: Entry = Entry { check: Some(&Check { item: \"time\", rule: \
                     RULE, explanation: concat!(\"e\"), unreadable: \"u\" }) };\npub static C: \
                     Entry = Entry { id: \"c\", check: Some(&Check { item: \"time\", rule: \
                     Rule::Bounds(), explanation: \"e\", unreadable: \"u\" }) };\npub static D: \
                     Entry = Entry { id: \"d\", check: Some(&Check { item: \"time\", rule: \
                     Rule::Bounds(&made()), explanation: \"e\", unreadable: \"u\" }) };\npub \
                     static E: Entry = Entry { id: \"e\", check: Some(&Check { item: \"time\", \
                     rule: Rule::States(&STATES), explanation: \"e\", unreadable: \"u\" }) \
                     };\npub static F: Entry = Entry { id: \"f\", check: Some(&Check { item: \
                     \"time\", explanation: \"e\", unreadable: \"u\" }) };\npub static G: Entry \
                     = Entry { id: \"g\", check: Some(&Check { item: \"time\", rule: \
                     Rule::States(&States { because: \"w\", states: &[ONLINE], unlisted: \"l\", vectors: &[(\"x\", \
                     Fine)] }), explanation: \"e\", unreadable: \"u\" }) };\npub static H: \
                     Entry = H;\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-catalogue/src/runtime/entries.rs",
                    line: 1,
                    says: "\"B\" judges by no rule",
                },
                Expected {
                    path: "crates/atomos-catalogue/src/runtime/entries.rs",
                    line: 1,
                    says: "\"B\" says no explanation",
                },
                Expected {
                    path: "crates/atomos-catalogue/src/runtime/entries.rs",
                    line: 2,
                    says: "\"c\" judges by no rule",
                },
                Expected {
                    path: "crates/atomos-catalogue/src/runtime/entries.rs",
                    line: 3,
                    says: "\"d\" judges by the row , which the table of thresholds does not hold with vectors",
                },
                Expected {
                    path: "crates/atomos-catalogue/src/runtime/entries.rs",
                    line: 4,
                    says: "\"e\" judges by no rule",
                },
                Expected {
                    path: "crates/atomos-catalogue/src/runtime/entries.rs",
                    line: 5,
                    says: "\"f\" judges by no rule",
                },
            ]),
        },
        Breaker {
            name: "rows naming readers that read them nowhere, or only in tests",
            files: &[
                (STATUS, CATEGORIES),
                (
                    ROWS,
                    "pub static R: Threshold = Threshold { vectors: &[(Q, Fine)], readers: \
                     &[Reader { name: \"atomos-node\", reads: \"r\" }, Reader { name: \
                     \"atomos-power\", reads: \"r\" }] };\npub static S: Threshold = Threshold { \
                     vectors: &[(Q, Fine)], readers: READERS };\npub static T: Threshold = \
                     Threshold { vectors: &[(Q, Fine)], readers: &[made()] };\n",
                ),
                (
                    ENTRIES,
                    "pub static A: Entry = Entry { id: \"a\", check: Some(&Check { item: \
                     \"time\", rule: Rule::Bounds(&rows::R), explanation: \"e\", unreadable: \
                     \"u\" }) };\n",
                ),
                (
                    "crates/atomos-node/src/lib.rs",
                    "fn f() { g(&atomos_catalogue::runtime::rows::S); }\n#[cfg(test)]\nmod tests \
                     {\n    fn t() { h(&atomos_catalogue::runtime::rows::R); }\n}\n",
                ),
                ("crates/atomos-power/src/lib.rs", "fn f() {}\n"),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: ROWS,
                    line: 1,
                    says: "R names atomos-node its reader, whose code reads it nowhere",
                },
                Expected {
                    path: ROWS,
                    line: 1,
                    says: "R names atomos-power its reader, whose code reads it nowhere",
                },
                Expected {
                    path: ROWS,
                    line: 2,
                    says: "S names a reader the rule cannot read",
                },
                Expected {
                    path: ROWS,
                    line: 3,
                    says: "T names a reader the rule cannot read",
                },
            ]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "a check by a row a crate reads too, one by states and one by marks",
        files: &[
            (STATUS, CATEGORIES),
            (
                ROWS,
                "pub static R: Threshold = Threshold { vectors: &[(Q, Fine)], readers: \
                 &[Reader { name: \"atomos-modules\", reads: \"r\" }] };\n",
            ),
            (
                "crates/atomos-modules/src/storage.rs",
                "use atomos_catalogue::runtime::rows;\nfn full() -> u8 { rows::R.x }\n",
            ),
            (
                ENTRIES,
                "const U: Action = Action::run(\"u\", \"atomos status storage\");\npub static \
                 A: Entry = Entry { id: \"a\", check: Some(&Check { item: \
                 \"storage.pool.<pool>\", rule: Rule::Bounds(&rows::R), explanation: \"e\", \
                 unreadable: U }) };\npub static B: Entry = Entry { id: \"b\", check: \
                 Some(&Check { item: \"time\", rule: Rule::States(&States { because: \"w\", \
                 states: &[State { word: \"x\", verdict: Fine, remedy: None }, State { word: \
                 \"y\", verdict: Fault, remedy: Some(Action::said(\"r\")) }], unlisted: \
                 Action::run(\"l\", \"atomos status time\"), vectors: &[(\"x\", Fine)] }), \
                 explanation: \"e\", unreadable: Action::said(\"u\") }) };\npub static C: \
                 Entry = Entry { id: \"c\", check: Some(&Check { item: \"hardware\", rule: \
                 Rule::Marks(&Marks { because: \"w\", unmarked: \"m\", vectors: &[(M, Fine)] \
                 }), explanation: \"e\", unreadable: \"u\" }) };\n",
            ),
        ],
        links: &[],
    }]),
};

/// A status file with three categories, as the breakers need it.
const CATEGORIES: &str = "impl Category {\n    pub fn word(self) -> &'static str {\n        match \
                          self {\n            Self::Storage => \"storage\",\n            \
                          Self::Time => \"time\",\n            Self::Hardware => \
                          \"hardware\",\n            Self::Build => BUILD,\n        }\n    }\n}\n";

/// The words of `Category::word` in `file`: every string its match says.
fn category_words(file: &syn::File) -> BTreeSet<String> {
    /// The strings of an expression's match arms, deep.
    struct Words(BTreeSet<String>);
    impl<'ast> Visit<'ast> for Words {
        fn visit_arm(&mut self, arm: &'ast syn::Arm) {
            if let Some(word) = string(&arm.body) {
                self.0.insert(word);
            }
            syn::visit::visit_arm(self, arm);
        }
    }
    let mut words = Words(BTreeSet::new());
    for item in &file.items {
        let syn::Item::Impl(block) = item else {
            continue;
        };
        let named =
            matches!(&*block.self_ty, syn::Type::Path(path) if path.path.is_ident("Category"));
        for inner in &block.items {
            if let syn::ImplItem::Fn(function) = inner
                && named
                && function.sig.ident == "word"
            {
                words.visit_impl_item_fn(function);
            }
        }
    }
    words.0
}

/// The rows of the table in `file` that hold vectors, by name.
fn rows_with_vectors(file: &syn::File) -> BTreeSet<String> {
    statics(file, "Threshold")
        .into_iter()
        .filter(|(_, made)| {
            made.is_some_and(|made| field(made, "vectors").is_some_and(has_elements))
        })
        .map(|(name, _)| name.to_string())
        .collect()
}

/// Whether `expression` is `&[..]` with an element at the least.
fn has_elements(expression: &syn::Expr) -> bool {
    matches!(referenced(expression), syn::Expr::Array(array) if !array.elems.is_empty())
}

/// A text of `check`: a string or a text of what to do ([`remedy_text`]), or a
/// constant of `file` that is one; none where it is empty.
fn text(file: &syn::File, expression: Option<&syn::Expr>) -> Option<String> {
    let expression = expression?;
    let text = remedy_text(expression).or_else(|| {
        let syn::Expr::Path(path) = expression else {
            return None;
        };
        file.items.iter().find_map(|item| match item {
            syn::Item::Const(constant) if path.path.is_ident(&constant.ident) => {
                remedy_text(&constant.expr)
            }
            _ => None,
        })
    })?;
    (!text.is_empty()).then_some(text)
}

/// What is wrong with the check of the runtime entry `id`, by its rule.
fn judged_by(id: &str, rule: &syn::Expr, rows: &BTreeSet<String>, problems: &mut Vec<String>) {
    let syn::Expr::Call(call) = rule else {
        problems.push(format!("\"{id}\" judges by no rule"));
        return;
    };
    let Some(argument) = call.args.first().map(referenced) else {
        problems.push(format!("\"{id}\" judges by no rule"));
        return;
    };
    if is_named(&call.func, "Bounds") {
        let row = match argument {
            syn::Expr::Path(path) => path.path.segments.last().map(|last| last.ident.to_string()),
            _ => None,
        }
        .unwrap_or_default();
        if !rows.contains(&row) {
            problems.push(format!(
                "\"{id}\" judges by the row {row}, which the table of thresholds does not hold \
                 with vectors"
            ));
        }
        return;
    }
    let source = if is_named(&call.func, "States") {
        "states"
    } else {
        "marks"
    };
    let syn::Expr::Struct(rule) = argument else {
        problems.push(format!("\"{id}\" judges by no rule"));
        return;
    };
    let why = field(rule, "because")
        .and_then(string)
        .is_some_and(|why| !why.is_empty());
    let vectors = field(rule, "vectors").is_some_and(has_elements);
    if !why || !vectors {
        problems.push(format!(
            "\"{id}\" judges by its source's {source} with {} and {}",
            if why { "its why" } else { "no why" },
            if vectors { "vectors" } else { "no vectors" }
        ));
    }
    // What its source says that the rule cannot judge: a word the states
    // do not name, or a reading that states no mark.
    let (beyond, said) = if source == "states" {
        ("unlisted", "what to do about a word it does not name")
    } else {
        ("unmarked", "why a reading without a mark is absent")
    };
    if field(rule, beyond)
        .and_then(remedy_text)
        .is_none_or(|text| text.is_empty())
    {
        problems.push(format!("\"{id}\" says not {said}"));
    }
    let Some(syn::Expr::Array(states)) = field(rule, "states").map(referenced) else {
        return;
    };
    for state in &states.elems {
        let syn::Expr::Struct(state) = state else {
            continue;
        };
        let fine = field(state, "verdict")
            .is_some_and(|verdict| is_named(verdict, "Fine") || is_named(verdict, "Notice"));
        let remedied = field(state, "remedy").is_some_and(|remedy| !is_named(remedy, "None"));
        if !fine && !remedied {
            let word = field(state, "word").and_then(string).unwrap_or_default();
            problems.push(format!(
                "\"{id}\" names the state \"{word}\" a problem and says no remedy for it"
            ));
        }
    }
}

/// The readers each row of `rows` names, by the row's constant and line:
/// each reader's crate as its `name` says it, or none for a reader the
/// rule cannot read -- not a `Reader { name: "..", .. }` made in place.
fn readers(rows: &syn::File) -> Vec<(String, usize, Option<String>)> {
    let mut named = Vec::new();
    for (constant, row) in statics(rows, "Threshold") {
        let Some(readers) = row.and_then(|row| field(row, "readers")) else {
            continue;
        };
        let line = syntax::place(constant.span()).0;
        let syn::Expr::Array(readers) = referenced(readers) else {
            named.push((constant.to_string(), line, None));
            continue;
        };
        for reader in &readers.elems {
            let name = made(reader)
                .and_then(|reader| field(reader, "name"))
                .and_then(string);
            named.push((constant.to_string(), line, name));
        }
    }
    named
}

/// What is wrong with the readers the rows of `rows` name: each crate
/// named that reads its row nowhere in its code -- outside its tests, as
/// C-WARNINGS-2 counts a raise -- and each reader the rule cannot read.
fn unread_rows(tree: &Tree, rows: &syn::File) -> Vec<Finding> {
    let readers = readers(rows);
    let followed: BTreeSet<Constant> = readers
        .iter()
        .map(|(constant, _, _)| (ROWS_CATALOGUE, constant.clone()))
        .collect();
    let read = raises(tree, &followed);
    readers
        .into_iter()
        .filter_map(|(constant, line, name)| {
            let message = match name {
                None => format!("{constant} names a reader the rule cannot read"),
                Some(name) => {
                    let own = format!("crates/{name}/src/");
                    let reads =
                        read.get(&(ROWS_CATALOGUE, constant.clone()))
                            .is_some_and(|places| {
                                places.iter().any(|(path, _)| path.starts_with(&own))
                            });
                    if reads {
                        return None;
                    }
                    format!("{constant} names {name} its reader, whose code reads it nowhere")
                }
            };
            Some(Finding {
                path: ROWS.to_owned(),
                line,
                column: 0,
                rule: CHECKS_ID,
                message,
            })
        })
        .collect()
}

/// The rule's check: each runtime entry's check whole.
fn check_checks(tree: &Tree) -> Vec<Finding> {
    let finding = |path: &str, line: usize, message: String| Finding {
        path: path.to_owned(),
        line,
        column: 0,
        rule: CHECKS_ID,
        message,
    };
    let (entries, status, rows) = match (
        parsed(tree, ENTRIES, CHECKS_ID),
        parsed(tree, STATUS, CHECKS_ID),
        parsed(tree, ROWS, CHECKS_ID),
    ) {
        (Ok(entries), Ok(status), Ok(rows)) => (entries, status, rows),
        (Err(refused), _, _) | (_, Err(refused), _) | (_, _, Err(refused)) => return vec![refused],
    };
    // A tree without the runtime entries has none to judge.
    let Some(entries) = entries else {
        return Vec::new();
    };
    let words = status.as_deref().map_or_else(BTreeSet::new, category_words);
    if words.is_empty() {
        return vec![finding(
            STATUS,
            0,
            "names no category's word in `Category::word`".to_owned(),
        )];
    }
    let mut findings = rows
        .as_deref()
        .map_or_else(Vec::new, |rows| unread_rows(tree, rows));
    let rows = rows
        .as_deref()
        .map_or_else(BTreeSet::new, rows_with_vectors);
    // An entry made otherwise than in place C-WARNINGS-2 says.
    let in_place = statics(&entries, "Entry")
        .into_iter()
        .filter_map(|(name, entry)| Some((name, entry?)));
    for (name, entry) in in_place {
        let line = syntax::place(name.span()).0;
        let id = field(entry, "id")
            .and_then(string)
            .unwrap_or_else(|| name.to_string());
        let Some(check) = field(entry, "check").and_then(made) else {
            findings.push(finding(ENTRIES, line, format!("\"{id}\" has no check")));
            continue;
        };
        let mut problems = Vec::new();
        let item = field(check, "item").and_then(string).unwrap_or_default();
        if !item
            .split('.')
            .next()
            .is_some_and(|first| words.contains(first))
        {
            problems.push(format!(
                "\"{id}\" names the item \"{item}\", whose first part is no category of status"
            ));
        }
        match field(check, "rule") {
            Some(rule) => judged_by(&id, rule, &rows, &mut problems),
            None => problems.push(format!("\"{id}\" judges by no rule")),
        }
        for said in ["explanation", "unreadable"] {
            if text(&entries, field(check, said)).is_none() {
                problems.push(format!("\"{id}\" says no {said}"));
            }
        }
        findings.extend(
            problems
                .into_iter()
                .map(|problem| finding(ENTRIES, line, problem)),
        );
    }
    findings
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{CHECKS, Constant, ENTRIES, MESSAGES, RAISED, ROWS, STATUS, Uses};
    use crate::Rule;

    /// What each of RAISED's breakers is found for, in its order: each
    /// finding by its file, its line and words its message says.
    const RAISED_FINDS: &[&[(&str, usize, &str)]] = &[
        &[(MESSAGES, 1, "\"a\" (A) is raised nowhere")],
        &[(
            ENTRIES,
            1,
            "\"a\" (A) is raised at 2 places: crates/atomos-node/src/lib.rs:2, \
                       crates/atomos-node/src/lib.rs:3",
        )],
        &[(MESSAGES, 1, "\"a\" names two entries of the one catalogue")],
        &[(ENTRIES, 1, "\"a\" names two entries of the one catalogue")],
        &[(
            MESSAGES,
            2,
            "\"b\" (B) has the 128-bit identifier of another message",
        )],
        &[(ENTRIES, 0, "is no Rust the rule can read")],
        &[(MESSAGES, 0, "is no Rust the rule can read")],
        &[
            (
                MESSAGES,
                1,
                "A is no `Message { .. }` made in place, which the rule can read",
            ),
            (
                MESSAGES,
                2,
                "\"b\" (B) has no 128-bit identifier written as a number",
            ),
        ],
        &[(MESSAGES, 1, "\"a\" (A) is raised nowhere")],
    ];

    /// What each of CHECKS's breakers is found for, in its order: each
    /// finding by its file, its line and words its message says.
    const CHECKS_FINDS: &[&[(&str, usize, &str)]] = &[
        &[(ENTRIES, 1, "\"a\" has no check")],
        &[
            (
                ENTRIES,
                1,
                "\"a\" names the item \"pools.x\", whose first part is no category",
            ),
            (
                ENTRIES,
                1,
                "\"a\" judges by the row S, which the table of thresholds does not hold \
                           with vectors",
            ),
        ],
        &[
            (
                ENTRIES,
                2,
                "\"a\" judges by its source's states with no why and no vectors",
            ),
            (
                ENTRIES,
                2,
                "\"a\" names the state \"x\" a problem and says no remedy for it",
            ),
            (
                ENTRIES,
                2,
                "\"a\" says not what to do about a word it does not name",
            ),
            (ENTRIES, 2, "\"a\" says no unreadable"),
        ],
        &[(
            ENTRIES,
            1,
            "\"a\" says not why a reading without a mark is absent",
        )],
        &[(STATUS, 0, "names no category's word")],
        &[(ENTRIES, 0, "is no Rust the rule can read")],
        &[
            (ENTRIES, 1, "\"B\" judges by no rule"),
            (ENTRIES, 1, "\"B\" says no explanation"),
            (ENTRIES, 2, "\"c\" judges by no rule"),
            (
                ENTRIES,
                3,
                "\"d\" judges by the row , which the table of thresholds does not hold",
            ),
            (ENTRIES, 4, "\"e\" judges by no rule"),
            (ENTRIES, 5, "\"f\" judges by no rule"),
        ],
        &[
            (
                ROWS,
                1,
                "R names atomos-node its reader, whose code reads it nowhere",
            ),
            (
                ROWS,
                1,
                "R names atomos-power its reader, whose code reads it nowhere",
            ),
            (ROWS, 2, "S names a reader the rule cannot read"),
            (ROWS, 3, "T names a reader the rule cannot read"),
        ],
    ];

    /// Holds each breaker of `rule` to its findings in `expected`: each
    /// found once, and no others.
    fn finds(rule: &Rule, expected: &[&[(&str, usize, &str)]]) {
        assert_eq!(rule.breakers.all().len(), expected.len(), "{}", rule.id);
        for (case, expected) in rule.breakers.all().iter().zip(expected) {
            let findings = (rule.check)(&case.tree());
            assert_eq!(
                findings.len(),
                expected.len(),
                "{}: {findings:?}",
                case.name
            );
            for (path, line, says) in *expected {
                let found = findings.iter().filter(|finding| {
                    finding.path == *path && finding.line == *line && finding.message.contains(says)
                });
                assert_eq!(found.count(), 1, "{}: {says} in {findings:?}", case.name);
            }
        }
    }

    /// Verifies: REQ-OBSERVE-373. Technique: partition. Oracle:
    /// specification -- each breaker's findings, written from the rule's
    /// messages, never taken from a run.
    #[test]
    fn each_breaker_of_the_raises_is_found_for_what_breaks_it() {
        finds(&RAISED, RAISED_FINDS);
    }

    /// Verifies: REQ-OBSERVE-369. Technique: partition. Oracle:
    /// specification -- each breaker's findings, written from the rule's
    /// messages, never taken from a run.
    #[test]
    fn each_breaker_of_the_checks_is_found_for_what_breaks_it() {
        finds(&CHECKS, CHECKS_FINDS);
    }

    /// Verifies: REQ-OBSERVE-373. Technique: boundary. Oracle:
    /// specification -- a path of no segment names no constant.
    #[test]
    fn a_path_of_no_segment_names_nothing() {
        let followed: BTreeSet<Constant> = BTreeSet::from([(0, "A".to_owned())]);
        let mut uses = Uses::new("crates/atomos-node/src/lib.rs", &followed);
        uses.segments(&[]);
        assert_eq!(uses.raised(), Vec::new());
    }
}
