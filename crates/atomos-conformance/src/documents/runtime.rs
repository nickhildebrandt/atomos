// SPDX-License-Identifier: Apache-2.0

//! The runtime part of the one catalogue (roadmap M7.18): the entries of
//! `atomos-catalogue`'s `runtime::entries`, each a check a running machine
//! judges itself by, and the journal's messages, each an entry of the one
//! catalogue declared in its program's file of `atomos_journal::message`
//! (decision 0256, amended 2026-12-29), each read as the compiler reads
//! them, by `syn`.
//!
//! - C-WARNINGS-2, after Kea's check of its messages (its
//!   `tools/check-messages.py`, run in its CI): every runtime entry and
//!   every message of the journal is raised at exactly one place -- one
//!   use of its constant in the code of a crate's `src/`, outside its own
//!   file and the tests --, without exception; an entry no code raises is
//!   a defect (§6a). A message one program says at several sites is said
//!   through one helper of that program's, and one several crates say or
//!   read through one function of its own file. The messages
//!   are read from each program's file
//!   of `crates/atomos-journal/src/message/`, from its one
//!   `messages! { .. }`; a catalogue the rule cannot read -- a file that is
//!   no Rust, a runtime entry not made in place, a program's file without
//!   its messages or with one whose identifier is no string, and a
//!   journal's catalogue with no program's file at all -- is refused, never
//!   passed over. That an identifier names one entry alone is no text the
//!   rule scans: the catalogue's own tests hold it over the entries
//!   themselves, one type (decision 0256, amended 2026-12-29).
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
//! that names the constant where it is declared, its first word read
//! through the file's own imports, a renamed one too: from its crate's
//! root (`atomos_journal::message::access::ACCESS_DECISION`), through a
//! module the file imports (`access::ACCESS_DECISION`,
//! `message::access::ACCESS_DECISION`), alone where the file imports the
//! constant or its module's every name, and, within the catalogue's own
//! crate, from `crate::`, by `super::` or `self::`, or by the path of its
//! modules there (`message::access::ACCESS_DECISION`). A module of another
//! crate of the same name names none of them. A `use` itself, a comment
//! and test code raise nothing.

use std::collections::{BTreeMap, BTreeSet};

use syn::visit::Visit;

use crate::secrets::is_tests;
use crate::syntax;
use crate::test_code::TestCode;
use crate::{Case, Class, Finding, Reach, Reads, Rule, Set, Tree};

/// The file of the runtime entries.
pub(super) const ENTRIES: &str = "crates/atomos-catalogue/src/runtime/entries.rs";

/// The one table of thresholds.
const ROWS: &str = "crates/atomos-catalogue/src/runtime/rows.rs";

/// The categories of `atomos status`.
const STATUS: &str = "crates/atomos-catalogue/src/status.rs";

/// The journal's messages: a file for each program that says them.
const MESSAGES: &str = "crates/atomos-journal/src/message/";

/// The files of [`MESSAGES`] that are no program's: the module's own, and
/// its macro's.
const NO_PROGRAM: [&str; 2] = ["mod.rs", "declaration.rs"];

/// The macro a program's file declares its messages with.
const DECLARATION: &str = "messages";

/// The word of [`DECLARATION`]'s last clause, `=> checks: [..];`, which
/// lists the runtime entries a program says beside its messages.
const CHECKS_CLAUSE: &str = "checks";

/// A program's file of the breakers and passers.
const DEMO: &str = "crates/atomos-journal/src/message/demo.rs";

/// The id of the rule of raises.
const RAISED_ID: &str = "C-WARNINGS-2";

/// The id of the rule of complete checks.
const CHECKS_ID: &str = "C-WARNINGS-3";

/// A constant of a catalogue: its name, its identifier and its line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Declared {
    /// Its constant's name.
    pub(super) name: String,
    /// Its identifier: an entry's or a message's.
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

/// The struct `Explanation::Check(&S { .. })` or `S { .. }` holds.
fn made(expression: &syn::Expr) -> Option<&syn::ExprStruct> {
    let inner = match expression {
        syn::Expr::Call(call) if is_named(&call.func, "Check") => call.args.first()?,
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
fn runtime_entries(file: &syn::File) -> Vec<Declared> {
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

/// The messages `file`, a program's file, declares in its one
/// `messages! { .. }` -- each `NAME = { id: "..", .. };`, and none for its
/// clause of the runtime entries it says, `=> checks: [..];` --, and what the
/// rule cannot read of them, each at its line: no such macro, a message it
/// cannot follow, or an `id` that is no string.
fn messages(file: &syn::File) -> (Vec<Declared>, Vec<(usize, String)>) {
    let mut declared = Vec::new();
    let mut unread = Vec::new();
    let invoked: Vec<&syn::Macro> = file
        .items
        .iter()
        .filter_map(|item| match item {
            syn::Item::Macro(invoked)
                if invoked
                    .mac
                    .path
                    .segments
                    .last()
                    .is_some_and(|last| last.ident == DECLARATION) =>
            {
                Some(&invoked.mac)
            }
            _ => None,
        })
        .collect();
    if invoked.is_empty() {
        unread.push((
            0,
            "declares no messages: a program's file holds them in one `messages! { .. }`"
                .to_owned(),
        ));
    }
    for invocation in invoked {
        let mut tokens = invocation.tokens.clone().into_iter();
        while let Some(token) = tokens.next() {
            match token {
                // A message's documentation, `#[doc = ".."]`: its group
                // follows.
                proc_macro2::TokenTree::Punct(mark) if mark.as_char() == '#' => {
                    tokens.next();
                }
                proc_macro2::TokenTree::Punct(end) if end.as_char() == ';' => {}
                // The checks of a running machine the program says, `=>
                // checks: [..];`: runtime entries, declared and raised where
                // they are, none of the program's.
                proc_macro2::TokenTree::Punct(arrow) if arrow.as_char() == '=' => {
                    let line = syntax::place(arrow.span()).0;
                    let clause = (tokens.next(), tokens.next(), tokens.next(), tokens.next());
                    if !matches!(
                        clause,
                        (
                            Some(proc_macro2::TokenTree::Punct(ref head)),
                            Some(proc_macro2::TokenTree::Ident(ref word)),
                            Some(proc_macro2::TokenTree::Punct(ref colon)),
                            Some(proc_macro2::TokenTree::Group(ref checks)),
                        ) if head.as_char() == '>'
                            && word == CHECKS_CLAUSE
                            && colon.as_char() == ':'
                            && checks.delimiter() == proc_macro2::Delimiter::Bracket
                    ) {
                        unread.push((
                            line,
                            "is no `=> checks: [..];` the rule can read".to_owned(),
                        ));
                        break;
                    }
                }
                proc_macro2::TokenTree::Ident(name) => {
                    let line = syntax::place(name.span()).0;
                    let body = match (tokens.next(), tokens.next()) {
                        (
                            Some(proc_macro2::TokenTree::Punct(equals)),
                            Some(proc_macro2::TokenTree::Group(body)),
                        ) if equals.as_char() == '='
                            && body.delimiter() == proc_macro2::Delimiter::Brace =>
                        {
                            body
                        }
                        _ => {
                            unread.push((
                                line,
                                format!("{name} is no `{name} = {{ .. }};` the rule can read"),
                            ));
                            break;
                        }
                    };
                    match identifier(body.stream()) {
                        Some(id) => declared.push(Declared {
                            name: name.to_string(),
                            id,
                            line,
                        }),
                        None => unread.push((
                            line,
                            format!(
                                "{name} has no `id` written as a string, which the rule can read"
                            ),
                        )),
                    }
                }
                other => {
                    unread.push((
                        syntax::place(other.span()).0,
                        "is no message of `messages! { .. }` the rule can read".to_owned(),
                    ));
                    break;
                }
            }
        }
    }
    (declared, unread)
}

/// The string a message's `id: ".."` holds, among the tokens of its body.
fn identifier(body: proc_macro2::TokenStream) -> Option<String> {
    let tokens: Vec<proc_macro2::TokenTree> = body.into_iter().collect();
    tokens.windows(3).find_map(|three| match three {
        [
            proc_macro2::TokenTree::Ident(field),
            proc_macro2::TokenTree::Punct(colon),
            proc_macro2::TokenTree::Literal(literal),
        ] if field == "id" && colon.as_char() == ':' => match syn::Lit::new(literal.clone()) {
            syn::Lit::Str(text) => Some(text.value()),
            _ => None,
        },
        _ => None,
    })
}

/// A catalogue whose constants the rule follows: its file, and the module
/// that declares them, by its path from its crate's root, the crate as Rust
/// names it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Catalogue {
    /// Its file.
    file: String,
    /// Its module's path: `atomos_journal`, `message`, `access`.
    module: Vec<String>,
}

impl Catalogue {
    /// The runtime entries'.
    fn runtime() -> Self {
        Self {
            file: ENTRIES.to_owned(),
            module: ["atomos_catalogue", "runtime", "entries"]
                .map(str::to_owned)
                .to_vec(),
        }
    }

    /// The rows of the table of thresholds', whose readers C-WARNINGS-3
    /// follows.
    fn rows() -> Self {
        Self {
            file: ROWS.to_owned(),
            module: ["atomos_catalogue", "runtime", "rows"]
                .map(str::to_owned)
                .to_vec(),
        }
    }

    /// The messages of the program whose file is `path`, beneath
    /// [`MESSAGES`]; none for a file that is no program's.
    fn program(path: &str) -> Option<Self> {
        let file = path.strip_prefix(MESSAGES)?;
        let program = file.strip_suffix(".rs")?;
        (!program.is_empty() && !program.contains('/') && !NO_PROGRAM.contains(&file)).then(|| {
            Self {
                file: path.to_owned(),
                module: ["atomos_journal", "message", program]
                    .map(str::to_owned)
                    .to_vec(),
            }
        })
    }

    /// Whether the file at `path` lies in the catalogue's own crate, flat
    /// or under its place ([`crate::domains::in_crate`]).
    fn holds(&self, path: &str) -> bool {
        crate::domains::in_crate(path)
            .is_some_and(|krate| self.module.first() == Some(&krate.folder.replace('-', "_")))
    }

    /// Whether `module`, a module's path as the file at `path` writes it,
    /// its first word read through the file's imports, is the catalogue's:
    /// whole from its crate's root; and, within its crate, from `crate`,
    /// by `super` or `self` ending in its module's name, or by the path of
    /// its modules there (`message::access`, `access`).
    fn is(&self, module: &[String], path: &str) -> bool {
        if module == self.module.as_slice() {
            return true;
        }
        if !self.holds(path) || module.last() != self.module.last() {
            return false;
        }
        let within = self.module.get(1..).unwrap_or_default();
        match module.first().map(String::as_str) {
            Some("crate") => module.get(1..) == Some(within),
            Some("super" | "self") => true,
            _ => within.ends_with(module),
        }
    }
}

/// A constant of a catalogue: the catalogue's place among those the rule
/// read, and its name.
type Constant = (usize, String);

/// What one file raises: every path written, read through what the file
/// imports.
struct Uses<'a> {
    /// The file.
    path: &'a str,
    /// The catalogues read.
    catalogues: &'a [Catalogue],
    /// Each constant followed.
    followed: &'a BTreeSet<Constant>,
    /// Their names, which a path must end in to name one.
    names: BTreeSet<&'a str>,
    /// What each name a `use` brings in stands for: the path it imports,
    /// whole -- under its own name or another.
    imported: BTreeMap<String, Vec<String>>,
    /// The modules a `use` imports every name of.
    globbed: Vec<Vec<String>>,
    /// Each path written: the words before its last, its last, and the
    /// line of its last.
    written: Vec<(Vec<String>, String, usize)>,
}

impl<'a> Uses<'a> {
    /// Nothing read yet of the file at `path`, which `followed`, constants
    /// of `catalogues`, is looked for in.
    fn new(path: &'a str, catalogues: &'a [Catalogue], followed: &'a BTreeSet<Constant>) -> Self {
        Self {
            path,
            catalogues,
            followed,
            names: followed.iter().map(|(_, name)| name.as_str()).collect(),
            imported: BTreeMap::new(),
            globbed: Vec::new(),
            written: Vec::new(),
        }
    }

    /// A path, each segment with its line.
    fn segments(&mut self, segments: &[(String, usize)]) {
        let Some(((name, line), before)) = segments.split_last() else {
            return;
        };
        self.written.push((
            before.iter().map(|(segment, _)| segment.clone()).collect(),
            name.clone(),
            *line,
        ));
    }

    /// A `use` tree, under the path `prefix`.
    fn import(&mut self, tree: &syn::UseTree, prefix: &[String]) {
        let whole = |name: &syn::Ident| {
            let mut whole = prefix.to_vec();
            if name != "self" {
                whole.push(name.to_string());
            }
            whole
        };
        match tree {
            syn::UseTree::Path(path) => {
                let mut longer = prefix.to_vec();
                longer.push(path.ident.to_string());
                self.import(&path.tree, &longer);
            }
            syn::UseTree::Name(name) => {
                // `use self;` alone names nothing.
                let whole = whole(&name.ident);
                self.imported
                    .extend(whole.last().cloned().map(|last| (last, whole.clone())));
            }
            syn::UseTree::Rename(renamed) => {
                self.imported
                    .insert(renamed.rename.to_string(), whole(&renamed.ident));
            }
            syn::UseTree::Glob(_) => self.globbed.push(prefix.to_vec()),
            syn::UseTree::Group(group) => {
                for each in &group.items {
                    self.import(each, prefix);
                }
            }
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

    /// The constants of the catalogue whose module is `module`, as the
    /// file writes it, named `name`, each followed.
    fn constants(&self, module: &[String], name: &str) -> Vec<Constant> {
        if !self.names.contains(name) {
            return Vec::new();
        }
        self.catalogues
            .iter()
            .enumerate()
            .map(|(index, _)| (index, name.to_owned()))
            .filter(|constant| self.followed.contains(constant))
            .filter(|(index, _)| self.catalogues[*index].is(module, self.path))
            .collect()
    }

    /// Every use the file makes, each constant with its line.
    fn raised(self) -> Vec<(Constant, usize)> {
        let mut named = Vec::new();
        for (before, name, line) in &self.written {
            let found = match before.split_first() {
                // A name alone: as imported, under its own name or another,
                // or from a module whose every name is.
                None => {
                    let mut found = self
                        .imported
                        .get(name)
                        .and_then(|whole| whole.split_last())
                        .map_or_else(Vec::new, |(last, module)| self.constants(module, last));
                    for module in &self.globbed {
                        found.extend(self.constants(module, name));
                    }
                    found
                }
                // A path: its first word read through the imports.
                Some((first, rest)) => {
                    let mut module = self
                        .imported
                        .get(first)
                        .cloned()
                        .unwrap_or_else(|| vec![first.clone()]);
                    module.extend(rest.iter().cloned());
                    self.constants(&module, name)
                }
            };
            named.extend(found.into_iter().map(|constant| (constant, *line)));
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
/// that uses a constant of `followed`, of `catalogues`: by constant, each
/// place's file and line, in their order.
fn raises(
    tree: &Tree,
    catalogues: &[Catalogue],
    followed: &BTreeSet<Constant>,
) -> BTreeMap<Constant, BTreeSet<(String, usize)>> {
    let code = TestCode::of(tree);
    let mut raised: BTreeMap<Constant, BTreeSet<(String, usize)>> = BTreeMap::new();
    let sources = tree.under(&["crates/"]).filter(|(path, _)| {
        code.is_product(path) && catalogues.iter().all(|catalogue| catalogue.file != *path)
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
        let mut uses = Uses::new(path, catalogues, followed);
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

/// One message of a program's file of the breakers and passers, `A`, on
/// its third line.
const ONE_MESSAGE: &str = "messages! {\n    /// A.\n    A = { id: \"a\", message_id: 0x1 };\n}\n";

/// The rule of raises.
pub(super) const RAISED: Rule = Rule {
    id: RAISED_ID,
    paragraph: "\u{a7}6a",
    holds: "every runtime entry of the catalogue and every message of the journal, read from each \
            program's file of its messages, is raised at exactly one place outside its file and \
            the tests, without exception; a catalogue the rule cannot read, and a journal with no program's file of \
            messages, is refused",
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::Tree,
    places: &["crates/", MESSAGES],
    reads: Reads::Rust,
    check: check_raised,
    breakers: &[
        Case {
            name: "a message raised nowhere",
            files: &[(DEMO, ONE_MESSAGE)],
            links: &[],
        },
        Case {
            name: "a runtime entry raised at two places, beside a message raised under another \
                   name",
            files: &[
                (ENTRIES, "pub static A: Entry = Entry { id: \"b\" };\n"),
                (DEMO, ONE_MESSAGE),
                (
                    "crates/atomos-node/src/lib.rs",
                    "use atomos_catalogue::runtime::entries::{self, A};\nuse \
                     atomos_journal::message::demo::A as Said;\nfn f() { g(&A); }\nfn h() { \
                     g(&entries::A); g(&Said); }\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a journal with no program's file of messages",
            files: &[
                (ENTRIES, "pub static A: Entry = Entry { id: \"a\" };\n"),
                (
                    "crates/atomos-node/src/lib.rs",
                    "fn f() { g(&atomos_catalogue::runtime::entries::A); }\n",
                ),
                (
                    "crates/atomos-journal/src/message/mod.rs",
                    "pub mod demo;\n",
                ),
                (
                    "crates/atomos-journal/src/message/declaration.rs",
                    "macro_rules! messages { () => {}; }\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a program's file without its messages",
            files: &[(DEMO, "pub static A: u8 = 1;\n")],
            links: &[],
        },
        Case {
            name: "messages whose identifier is no string, and ones the rule cannot follow",
            files: &[
                (
                    DEMO,
                    "messages! {\n    A = { id: ID, message_id: 0x1 };\n    C = { id: 7 };\n    B \
                     = ( id: \"b\" );\n}\n",
                ),
                (
                    "crates/atomos-journal/src/message/odd.rs",
                    "messages! { 7 }\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a clause of the checks a program says that the rule cannot read",
            files: &[(DEMO, "messages! {\n    => checks (A);\n}\n")],
            links: &[],
        },
        Case {
            name: "runtime entries that are no Rust",
            files: &[
                (ENTRIES, "pub static (\n"),
                (DEMO, ONE_MESSAGE),
                (
                    "crates/atomos-node/src/lib.rs",
                    "fn f() { g(&atomos_journal::message::demo::A); }\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a program's file that is no Rust",
            files: &[(DEMO, "messages! {\n")],
            links: &[],
        },
        Case {
            name: "a runtime entry made otherwise than in place",
            files: &[
                (ENTRIES, "pub static A: Entry = Entry::new();\n"),
                (DEMO, ONE_MESSAGE),
                (
                    "crates/atomos-node/src/lib.rs",
                    "fn f() { g(&atomos_journal::message::demo::A); }\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a message said at two places",
            files: &[
                (DEMO, ONE_MESSAGE),
                (
                    "crates/atomos-node/src/lib.rs",
                    "fn f() { g(&atomos_journal::message::demo::A); }\nfn h() { \
                     g(&atomos_journal::message::demo::A); }\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a message raised only by another crate's module of its program's name",
            files: &[
                (DEMO, ONE_MESSAGE),
                (
                    "crates/atomos-node/src/lib.rs",
                    "use atomos_ipp::demo;\nfn f() { g(&atomos_ipp::message::demo::A, &demo::A); \
                     }\n",
                ),
            ],
            links: &[],
        },
    ],
    passers: &[Case {
        name: "each raised -- whole, imported, under another name, by its module, through the \
               module of the messages, whole in a macro, within its crate --, once, tests, uses \
               and other modules' names aside",
        files: &[
            (
                DEMO,
                "messages! {\n    A = { id: \"a\" };\n    B = { id: \"b\" };\n    E = { id: \"e\" \
                 };\n    G = { id: \"g\" };\n    H = { id: \"h\" };\n    I = { id: \"i\" };\n    J \
                 = { id: \"j\" };\n    K = { id: \"k\" };\n    // The check the program says.\n    => \
                 checks: [atomos_catalogue::runtime::entries::C];\n}\n",
            ),
            (
                "crates/atomos-journal/src/message/mod.rs",
                "pub mod demo;\nfn f() { g(&demo::I); }\n",
            ),
            (
                "crates/atomos-journal/src/message/declaration.rs",
                "macro_rules! messages { () => {}; }\n",
            ),
            (
                ENTRIES,
                "pub static C: Entry = Entry { id: \"c\" };\npub static D: Entry = Entry { id: \
                 \"d\" };\n",
            ),
            (
                "crates/atomos-node/src/lib.rs",
                "use atomos_journal::message::demo::{self, A};\nuse \
                 atomos_catalogue::runtime::entries::*;\nuse atomos_journal::message;\n/// B and \
                 C.\nfn f() { g(&A); h(&demo::B); say!(C); i(&other::D); \
                 j(&atomos_ipp::message::demo::A); k(&message::demo::G); \
                 l(&atomos_journal::message::demo::K); }\n#[cfg(test)]\nmod tests { fn t() { \
                 g(&A); } }\n",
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
                "use atomos_journal::message::demo::B;\nimpl Probe {\n    #[test]\n    fn t() { \
                 g(&B); }\n    fn u() {}\n}\n",
            ),
            ("crates/atomos-node/src/broken.rs", "fn A(\n"),
            (
                "crates/atomos-power/src/lib.rs",
                "fn f() { log!(level, x = atomos_catalogue::runtime::entries::D.id); }\n",
            ),
            (
                "crates/atomos-journal/src/system.rs",
                "use crate::message::demo::E;\nfn f() { g(&E); g(&crate::message::demo::H); }\n",
            ),
            // A module of another crate imported under the name of the
            // messages', one of them imported under another, and a
            // macro's tokens of every shape -- a mark first, words side by
            // side, groups nested and last -- that name E's word without
            // raising it.
            (
                "crates/atomos-net/src/lib.rs",
                "use atomos_ipp::message as said;\nuse atomos_journal::message::demo as told;\nfn \
                 f() { m!(&x::y, (k v), [w E]); g(&told::J); g(&said::demo::A); }\n",
            ),
        ],
        links: &[],
    }],
};

/// The rule's check: each runtime entry and message raised once, and each
/// catalogue read whole.
fn check_raised(tree: &Tree) -> Vec<Finding> {
    let mut findings = Vec::new();
    let finding = |path: &str, line: usize, message: String| Finding {
        path: path.to_owned(),
        line,
        column: 0,
        rule: RAISED_ID,
        message,
    };
    let mut catalogues: Vec<Catalogue> = Vec::new();
    let mut declared: Vec<(usize, Declared)> = Vec::new();
    match parsed(tree, ENTRIES, RAISED_ID) {
        Err(refused) => findings.push(refused),
        Ok(None) => {}
        Ok(Some(file)) => {
            // A runtime entry made otherwise than in place is one the rule
            // cannot follow: said, never passed over.
            for (name, _) in statics(&file, "Entry")
                .into_iter()
                .filter(|(_, made)| made.is_none())
            {
                findings.push(finding(
                    ENTRIES,
                    syntax::place(name.span()).0,
                    format!("{name} is no `Entry {{ .. }}` made in place, which the rule can read"),
                ));
            }
            declared.extend(
                runtime_entries(&file)
                    .into_iter()
                    .map(|entry| (catalogues.len(), entry)),
            );
            catalogues.push(Catalogue::runtime());
        }
    }
    let programs: Vec<(Catalogue, &str, &[u8])> = tree
        .under(&[MESSAGES])
        .filter_map(|(path, bytes)| Some((Catalogue::program(path)?, path, bytes)))
        .collect();
    // A tree without the journal's module of messages holds no journal to
    // read; one with it and no program's file is a journal the rule cannot
    // read, never passed over.
    let module = format!("{MESSAGES}{}", NO_PROGRAM[0]);
    if programs.is_empty() && tree.file(&module).is_some() {
        findings.push(finding(
            MESSAGES,
            0,
            "holds no program's file of messages: the journal's catalogue is read from them, a \
             file for each program that says messages (`message::PROGRAMS`)"
                .to_owned(),
        ));
    }
    for (catalogue, path, bytes) in programs {
        let file = match syntax::read(path, bytes, RAISED_ID) {
            Ok(file) => file,
            Err(refused) => {
                findings.push(refused);
                continue;
            }
        };
        let (found, unread) = messages(&file);
        findings.extend(
            unread
                .into_iter()
                .map(|(line, problem)| finding(path, line, problem)),
        );
        declared.extend(found.into_iter().map(|message| (catalogues.len(), message)));
        catalogues.push(catalogue);
    }
    let followed: BTreeSet<Constant> = declared
        .iter()
        .map(|(index, one)| (*index, one.name.clone()))
        .collect();
    let raised = raises(tree, &catalogues, &followed);
    findings.extend(judged_raises(&catalogues, &declared, &raised));
    findings
}

/// The findings of each of `declared`, of `catalogues`, by its places in
/// `raised`: a runtime entry and a message of the journal each said at
/// exactly one place, without exception.
fn judged_raises(
    catalogues: &[Catalogue],
    declared: &[(usize, Declared)],
    raised: &BTreeMap<Constant, BTreeSet<(String, usize)>>,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (index, one) in declared {
        let places: Vec<String> = raised
            .get(&(*index, one.name.clone()))
            .into_iter()
            .flatten()
            .map(|(file, line)| format!("{file}:{line}"))
            .collect();
        let said = match places.as_slice() {
            [] => format!("\"{}\" ({}) is raised nowhere", one.id, one.name),
            [_] => continue,
            more => format!(
                "\"{}\" ({}) is raised at {} places: {}",
                one.id,
                one.name,
                more.len(),
                more.join(", ")
            ),
        };
        findings.push(Finding {
            path: catalogues[*index].file.clone(),
            line: one.line,
            column: 0,
            rule: RAISED_ID,
            message: said,
        });
    }
    findings
}

/// The rule of complete checks.
pub(super) const CHECKS: Rule = Rule {
    id: CHECKS_ID,
    paragraph: "\u{a7}6a",
    holds: "every runtime entry has its check: an item of a category of status, a row of the \
            table of thresholds with vectors or a source's states or marks with why, with what is \
            beyond them and with vectors, a remedy at every problem state, what it means and what \
            to do where it cannot be read; and every crate a row names as its reader reads it",
    class: Class::Positive,
    set: Set::Docs,
    reach: Reach::Tree,
    places: &["crates/"],
    reads: Reads::Rust,
    check: check_checks,
    breakers: &[
        Case {
            name: "an entry without its check",
            files: &[
                (STATUS, CATEGORIES),
                (
                    ENTRIES,
                    "pub static A: Entry = Entry { id: \"a\", explanation: Explanation::Written(&W) };\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "an item of no category, by a row the table does not hold",
            files: &[
                (STATUS, CATEGORIES),
                (
                    ROWS,
                    "pub static R: Threshold = Threshold { vectors: &[(Q, Fine)] };\n",
                ),
                (
                    ENTRIES,
                    "pub static A: Entry = Entry { id: \"a\", explanation: Explanation::Check(&Check { item: \
                     \"pools.x\", rule: Rule::Bounds(&rows::S), explanation: \"e\", unreadable: \
                     \"u\" }) };\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "states without why, vectors or a problem state's remedy",
            files: &[
                (STATUS, CATEGORIES),
                (
                    ENTRIES,
                    "const U: &str = \"\";\npub static A: Entry = Entry { id: \"a\", explanation: \
                     Explanation::Check(&Check { item: \"time\", rule: Rule::States(&States { because: \"\", \
                     states: &[State { word: \"x\", verdict: Fault, remedy: None }], vectors: \
                     &[] }), explanation: \"e\", unreadable: U }) };\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "marks that say not why a reading without a mark is absent",
            files: &[
                (STATUS, CATEGORIES),
                (
                    ENTRIES,
                    "pub static A: Entry = Entry { id: \"a\", explanation: Explanation::Check(&Check { item: \
                     \"hardware\", rule: Rule::Marks(&Marks { because: \"w\", unmarked: \"\", \
                     vectors: &[(M, Fine)] }), explanation: \"e\", unreadable: \"u\" }) };\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a status without its categories",
            files: &[
                (STATUS, "pub enum Category {}\n"),
                (
                    ENTRIES,
                    "pub static A: Entry = Entry { id: \"a\", explanation: Explanation::Written(&W) };\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "runtime entries that are no Rust",
            files: &[(STATUS, CATEGORIES), (ENTRIES, "pub static (\n")],
            links: &[],
        },
        Case {
            name: "checks whose rule or texts the rule cannot read",
            files: &[
                (STATUS, CATEGORIES),
                (
                    ENTRIES,
                    "pub static B: Entry = Entry { explanation: Explanation::Check(&Check { item: \"time\", rule: \
                     RULE, explanation: concat!(\"e\"), unreadable: \"u\" }) };\npub static C: \
                     Entry = Entry { id: \"c\", explanation: Explanation::Check(&Check { item: \"time\", rule: \
                     Rule::Bounds(), explanation: \"e\", unreadable: \"u\" }) };\npub static D: \
                     Entry = Entry { id: \"d\", explanation: Explanation::Check(&Check { item: \"time\", rule: \
                     Rule::Bounds(&made()), explanation: \"e\", unreadable: \"u\" }) };\npub \
                     static E: Entry = Entry { id: \"e\", explanation: Explanation::Check(&Check { item: \"time\", \
                     rule: Rule::States(&STATES), explanation: \"e\", unreadable: \"u\" }) \
                     };\npub static F: Entry = Entry { id: \"f\", explanation: Explanation::Check(&Check { item: \
                     \"time\", explanation: \"e\", unreadable: \"u\" }) };\npub static G: Entry \
                     = Entry { id: \"g\", explanation: Explanation::Check(&Check { item: \"time\", rule: \
                     Rule::States(&States { because: \"w\", states: &[ONLINE], unlisted: \"l\", vectors: &[(\"x\", \
                     Fine)] }), explanation: \"e\", unreadable: \"u\" }) };\npub static H: \
                     Entry = H;\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "states whose why, word beyond them and a problem state are constants of the \
                   file, empty and without a remedy",
            files: &[
                (STATUS, CATEGORIES),
                (
                    ENTRIES,
                    "const W: &str = \"\";\nconst L: &str = \"\";\nconst X: State = State { word: \
                     \"x\", verdict: Fault, remedy: None };\npub static A: Entry = Entry { id: \
                     \"a\", explanation: Explanation::Check(&Check { item: \"time\", rule: Rule::States(&States { \
                     because: W, states: &[X], unlisted: L, vectors: &[(\"x\", Fault)] }), \
                     explanation: \"e\", unreadable: \"u\" }) };\nconst Y: State = \
                     state();\npub static B: Entry = Entry { id: \"b\", explanation: Explanation::Check(&Check { item: \
                     \"time\", rule: Rule::States(&States { because: \"w\", states: &[Y], \
                     unlisted: \"l\", vectors: &[(\"x\", Fine)] }), explanation: \"e\", \
                     unreadable: \"u\" }) };\npub static C: Entry = Entry { id: \"c\", explanation: \
                     Explanation::Check(&Check { item: \"time\", rule: Rule::States(&States { because: \"w\", \
                     states: &[state()], unlisted: \"l\", vectors: &[(\"x\", Fine)] }), \
                     explanation: \"e\", unreadable: \"u\" }) };\n",
                ),
            ],
            links: &[],
        },
        Case {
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
                    "pub static A: Entry = Entry { id: \"a\", explanation: Explanation::Check(&Check { item: \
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
        },
    ],
    passers: &[Case {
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
                 A: Entry = Entry { id: \"a\", explanation: Explanation::Check(&Check { item: \
                 \"storage.pool.<pool>\", rule: Rule::Bounds(&rows::R), explanation: \"e\", \
                 unreadable: U }) };\npub static B: Entry = Entry { id: \"b\", explanation: \
                 Explanation::Check(&Check { item: \"time\", rule: Rule::States(&States { because: \"w\", \
                 states: &[State { word: \"x\", verdict: Fine, remedy: None }, State { word: \
                 \"y\", verdict: Fault, remedy: Some(Action::said(\"r\")) }], unlisted: \
                 Action::run(\"l\", \"atomos status time\"), vectors: &[(\"x\", Fine)] }), \
                 explanation: \"e\", unreadable: Action::said(\"u\") }) };\npub static C: \
                 Entry = Entry { id: \"c\", explanation: Explanation::Check(&Check { item: \"hardware\", rule: \
                 Rule::Marks(&Marks { because: \"w\", unmarked: \"m\", vectors: &[(M, Fine)] \
                 }), explanation: \"e\", unreadable: \"u\" }) };\nconst W: &str = \"w\";\nconst \
                 L: Action = Action::said(\"l\");\nconst CLEAR: State = State { word: \
                 \"clear\", verdict: Fine, remedy: None };\npub static D: Entry = Entry { id: \
                 \"d\", explanation: Explanation::Check(&Check { item: \"hardware\", rule: Rule::States(&States { \
                 because: W, states: &[CLEAR, State { word: \"y\", verdict: Fault, remedy: \
                 Some(Action::said(\"r\")) }], unlisted: L, vectors: &[(\"clear\", Fine)] }), \
                 explanation: \"e\", unreadable: U }) };\n",
            ),
        ],
        links: &[],
    }],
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

/// The struct a state of `file` is made as: in place, or a constant of the
/// file named by its path.
fn made_state<'a>(file: &'a syn::File, state: &'a syn::Expr) -> Option<&'a syn::ExprStruct> {
    match state {
        syn::Expr::Struct(made) => Some(made),
        syn::Expr::Path(path) => file.items.iter().find_map(|item| match item {
            syn::Item::Const(constant) if path.path.is_ident(&constant.ident) => {
                match constant.expr.as_ref() {
                    syn::Expr::Struct(made) => Some(made),
                    _ => None,
                }
            }
            _ => None,
        }),
        _ => None,
    }
}

/// What is wrong with the check of the runtime entry `id`, by its rule, its
/// texts and states read in place or from a constant of `entries`, their
/// file.
fn judged_by(
    entries: &syn::File,
    id: &str,
    rule: &syn::Expr,
    rows: &BTreeSet<String>,
    problems: &mut Vec<String>,
) {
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
    let why = text(entries, field(rule, "because")).is_some();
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
    if text(entries, field(rule, beyond)).is_none() {
        problems.push(format!("\"{id}\" says not {said}"));
    }
    let Some(syn::Expr::Array(states)) = field(rule, "states").map(referenced) else {
        return;
    };
    for state in &states.elems {
        let Some(state) = made_state(entries, state) else {
            problems.push(format!(
                "\"{id}\" names a state that is neither made in place nor a constant of its file"
            ));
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
    // The entries judge by the rows in their own file, which is no reader's.
    let catalogues = [Catalogue::rows(), Catalogue::runtime()];
    let followed: BTreeSet<Constant> = readers
        .iter()
        .map(|(constant, _, _)| (0, constant.clone()))
        .collect();
    let read = raises(tree, &catalogues, &followed);
    readers
        .into_iter()
        .filter_map(|(constant, line, name)| {
            let message = match name {
                None => format!("{constant} names a reader the rule cannot read"),
                Some(name) => {
                    // Its crate's `src/`, flat or in its place.
                    let own = |path: &str| {
                        crate::domains::in_crate(path).is_some_and(|krate| {
                            krate.folder == name && krate.within.starts_with("src/")
                        })
                    };
                    let reads = read
                        .get(&(0, constant.clone()))
                        .is_some_and(|places| places.iter().any(|(path, _)| own(path)));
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
        let Some(check) = field(entry, "explanation").and_then(made) else {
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
            Some(rule) => judged_by(&entries, &id, rule, &rows, &mut problems),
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

    use super::{CHECKS, Catalogue, Constant, DEMO, ENTRIES, MESSAGES, RAISED, ROWS, STATUS, Uses};
    use crate::Rule;

    /// What each of RAISED's breakers is found for, in its order: each
    /// finding by its file, its line and words its message says.
    const RAISED_FINDS: &[&[(&str, usize, &str)]] = &[
        &[(DEMO, 3, "\"a\" (A) is raised nowhere")],
        &[(
            ENTRIES,
            1,
            "\"b\" (A) is raised at 2 places: crates/atomos-node/src/lib.rs:3, \
                       crates/atomos-node/src/lib.rs:4",
        )],
        &[(MESSAGES, 0, "holds no program's file of messages")],
        &[(DEMO, 0, "declares no messages")],
        &[
            (
                DEMO,
                2,
                "A has no `id` written as a string, which the rule can read",
            ),
            (
                DEMO,
                3,
                "C has no `id` written as a string, which the rule can read",
            ),
            (DEMO, 4, "B is no `B = { .. };` the rule can read"),
            (
                "crates/atomos-journal/src/message/odd.rs",
                1,
                "is no message of `messages! { .. }` the rule can read",
            ),
        ],
        &[(DEMO, 2, "is no `=> checks: [..];` the rule can read")],
        &[(ENTRIES, 0, "is no Rust the rule can read")],
        &[(DEMO, 0, "is no Rust the rule can read")],
        &[(
            ENTRIES,
            1,
            "A is no `Entry { .. }` made in place, which the rule can read",
        )],
        &[(
            DEMO,
            3,
            "\"a\" (A) is raised at 2 places: crates/atomos-node/src/lib.rs:1, \
             crates/atomos-node/src/lib.rs:2",
        )],
        &[(DEMO, 3, "\"a\" (A) is raised nowhere")],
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
            (
                ENTRIES,
                6,
                "\"g\" names a state that is neither made in place nor a constant of its file",
            ),
        ],
        &[
            (
                ENTRIES,
                4,
                "\"a\" judges by its source's states with no why and vectors",
            ),
            (
                ENTRIES,
                4,
                "\"a\" says not what to do about a word it does not name",
            ),
            (
                ENTRIES,
                4,
                "\"a\" names the state \"x\" a problem and says no remedy for it",
            ),
            (
                ENTRIES,
                6,
                "\"b\" names a state that is neither made in place nor a constant of its file",
            ),
            (
                ENTRIES,
                7,
                "\"c\" names a state that is neither made in place nor a constant of its file",
            ),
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
        assert_eq!(rule.breakers.len(), expected.len(), "{}", rule.id);
        for (case, expected) in rule.breakers.iter().zip(expected) {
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

    /// Verifies: REQ-OBSERVE-369. Technique: partition of a crate's places.
    /// Oracle: the domains' layout (roadmap M3.82) -- a file of the
    /// catalogue's crate is its, flat or under its place, and a file of a
    /// domain's other crate or of no crate is not.
    #[test]
    fn a_catalogue_s_crate_holds_its_files_flat_or_under_its_place() {
        let entries = Catalogue::runtime();
        assert!(entries.holds("crates/atomos-catalogue/src/runtime/evaluate.rs"));
        assert!(entries.holds("crates/foundation/atomos-catalogue/src/runtime/evaluate.rs"));
        assert!(!entries.holds("crates/foundation/atomos-journal/src/lib.rs"));
        assert!(!entries.holds("docs/atomos-catalogue.md"));
    }

    /// Verifies: REQ-OBSERVE-373. Technique: boundary. Oracle:
    /// specification -- a path of no segment names no constant.
    #[test]
    fn a_path_of_no_segment_names_nothing() {
        let followed: BTreeSet<Constant> = BTreeSet::from([(0, "A".to_owned())]);
        let mut uses = Uses::new("crates/atomos-node/src/lib.rs", &[], &followed);
        uses.segments(&[]);
        assert_eq!(uses.raised(), Vec::new());
    }

    /// Verifies: REQ-OBSERVE-369. Technique: partition over where the
    /// reader's crate lies. Oracle: specification -- a row's reader that
    /// reads it in its code holds, its crate laid flat and as the move
    /// lays it, in a domain and in a component.
    #[test]
    fn a_row_s_reader_reads_it_in_its_crate_flat_or_in_its_place() {
        let passer = &CHECKS.passers[0];
        let reader = "crates/atomos-modules/src/storage.rs";
        assert!(passer.files.iter().any(|(path, _)| *path == reader));
        for place in crate::domains::CASE_PLACES {
            let mut tree = crate::Tree::new();
            for (path, text) in passer.files {
                let path = if *path == reader {
                    crate::domains::laid(place, path)
                } else {
                    (*path).to_owned()
                };
                tree.insert(path, text.as_bytes());
            }
            assert_eq!((CHECKS.check)(&tree), [], "{place}");
        }
    }
}
