// SPDX-License-Identifier: Apache-2.0

//! The runtime part of the one catalogue (roadmap M7.18): the entries of
//! `atomos-catalogue`'s `runtime::entries`, each a check a running machine
//! judges itself by, and the messages of the journal's catalogue
//! (`atomos_journal::message`, decision 0256), each read as the compiler
//! reads them, by `syn`.
//!
//! The journal's catalogue is a module of messages for each program,
//! `atomos_journal::message::<module>`, each declaring its messages in its
//! `messages!` -- `NAME = Message { id: 0x.., name: "..", .. };`, each with
//! its documentation -- and `message/mod.rs` naming every module in its
//! `PROGRAMS`, a `Program { .., messages: <module>::MESSAGES }` each. The
//! rule reads the modules `PROGRAMS` names and no other: a catalogue
//! without its `PROGRAMS`, a module `PROGRAMS` names whose file is not
//! there, a `Program` whose messages are no module's `MESSAGES`, and a
//! module that declares no message are each a finding, never a pass.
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
//!   what it means and what to do where its source cannot be read.
//!
//! A use is a path in an expression, or a path among a macro's tokens,
//! that names the constant where it is declared: from its crate's root
//! (`atomos_journal::message::access::ACCESS_DECISION`, or `crate::` and
//! `super::` within that crate); by the part of its module's path a `use`
//! of the file imports from there (`message::access::ACCESS_DECISION`
//! where the file imports `atomos_journal::message`, `access::ACCESS_DECISION`
//! where it imports `atomos_journal::message::access`), or by its module's
//! whole path where the file lies in that crate; or alone where the file
//! imports the constant, or its module's every name, from there. A module
//! of another crate of the same name names none of them. A `use` itself, a
//! comment and test code raise nothing; a constant or module imported
//! under another name is not followed, and its uses are not counted, so
//! that the rule says it raised nowhere rather than pass a second raise.

use std::collections::{BTreeMap, BTreeSet};

use syn::spanned::Spanned as _;
use syn::visit::Visit;

use crate::secrets::is_tests;
use crate::syntax;
use crate::test_code::TestCode;
use crate::{Case, Class, Finding, Reach, Rule, Set, Tree};

/// The file of the runtime entries.
pub(super) const ENTRIES: &str = "crates/atomos-catalogue/src/runtime/entries.rs";

/// The one table of thresholds.
const ROWS: &str = "crates/atomos-catalogue/src/runtime/rows.rs";

/// The categories of `atomos status`.
const STATUS: &str = "crates/atomos-catalogue/src/status.rs";

/// The journal's catalogue of messages: the module that names every module
/// of messages in its `PROGRAMS`.
const MESSAGES: &str = "crates/atomos-journal/src/message/mod.rs";

/// The directory of the journal's modules of messages, one for each
/// program.
const MESSAGE_MODULES: &str = "crates/atomos-journal/src/message/";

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

/// What a module of messages declares, as the rule reads its `messages!`.
#[derive(Debug, Default)]
struct Declarations {
    /// Each message made in place, with its 128-bit identifier where it is
    /// written as a number.
    read: Vec<(Declared, Option<u128>)>,
    /// Each message the rule cannot read -- made otherwise than in place,
    /// or without its name written -- by its constant's name and its line.
    unread: Vec<(String, usize)>,
    /// The line of each `messages!` whose tokens are no declarations.
    unparsed: Vec<usize>,
}

impl Declarations {
    /// Whether the module declares nothing at all, read or not.
    fn is_empty(&self) -> bool {
        self.read.is_empty() && self.unread.is_empty() && self.unparsed.is_empty()
    }
}

/// The declarations among the tokens of a `messages!`: each message's
/// outer attributes, its name, `=`, its expression and `;`, repeated.
fn parse_declarations(
    input: syn::parse::ParseStream<'_>,
) -> syn::Result<Vec<(syn::Ident, syn::Expr)>> {
    let mut declared = Vec::new();
    while !input.is_empty() {
        input.call(syn::Attribute::parse_outer)?;
        let name: syn::Ident = input.parse()?;
        input.parse::<syn::Token![=]>()?;
        let message: syn::Expr = input.parse()?;
        input.parse::<syn::Token![;]>()?;
        declared.push((name, message));
    }
    Ok(declared)
}

/// The messages of the module of messages `file`: each `NAME = Message {
/// id: 0x.., name: "..", .. };` of its `messages!`, with its 128-bit
/// identifier where it is one.
fn messages(file: &syn::File) -> Declarations {
    let mut declarations = Declarations::default();
    for item in &file.items {
        let syn::Item::Macro(invocation) = item else {
            continue;
        };
        if !invocation.mac.path.is_ident("messages") {
            continue;
        }
        let Ok(declared) = invocation.mac.parse_body_with(parse_declarations) else {
            declarations
                .unparsed
                .push(syntax::place(invocation.mac.bang_token.spans[0]).0);
            continue;
        };
        for (name, message) in declared {
            let line = syntax::place(name.span()).0;
            let made = match &message {
                syn::Expr::Struct(made) => {
                    field(made, "name").and_then(string).map(|id| (made, id))
                }
                _ => None,
            };
            let Some((made, id)) = made else {
                declarations.unread.push((name.to_string(), line));
                continue;
            };
            let number = match field(made, "id") {
                Some(syn::Expr::Lit(syn::ExprLit {
                    lit: syn::Lit::Int(number),
                    ..
                })) => number.base10_parse::<u128>().ok(),
                _ => None,
            };
            declarations.read.push((
                Declared {
                    name: name.to_string(),
                    id,
                    line,
                },
                number,
            ));
        }
    }
    declarations
}

/// The modules of messages the catalogue's `PROGRAMS` names, in its order:
/// each `Program`'s module, where its messages are that module's
/// `MESSAGES`, with the line of the `Program`; none where the file holds no
/// `static PROGRAMS = &[..]`.
fn programs(file: &syn::File) -> Option<Vec<(Option<String>, usize)>> {
    let declared = file.items.iter().find_map(|item| match item {
        syn::Item::Static(declared) if declared.ident == "PROGRAMS" => Some(declared),
        _ => None,
    })?;
    let syn::Expr::Array(programs) = referenced(&declared.expr) else {
        return None;
    };
    let named = programs.elems.iter().map(|program| {
        let module = match program {
            syn::Expr::Struct(made) => match field(made, "messages") {
                Some(syn::Expr::Path(messages)) => {
                    let segments: Vec<String> = messages
                        .path
                        .segments
                        .iter()
                        .map(|segment| segment.ident.to_string())
                        .collect();
                    match segments.as_slice() {
                        [module, last] if last == "MESSAGES" => Some(module.clone()),
                        _ => None,
                    }
                }
                _ => None,
            },
            _ => None,
        };
        (module, syntax::place(program.span()).0)
    });
    Some(named.collect())
}

/// A finding of C-WARNINGS-2's, at `line` of the file at `path`.
fn raised_finding(path: &str, line: usize, message: String) -> Finding {
    Finding {
        path: path.to_owned(),
        line,
        column: 0,
        rule: RAISED_ID,
        message,
    }
}

/// The journal's catalogue of messages, as the rule follows it.
struct Journal {
    /// Its modules of messages, in the order `PROGRAMS` names them, each
    /// with its catalogue and what it declares.
    modules: Vec<(Catalogue, Declarations)>,
    /// What keeps the rule from following the catalogue whole.
    findings: Vec<Finding>,
}

/// The journal's catalogue of messages in `tree`, read: the refusal alone
/// where its `message/mod.rs` is no Rust.
fn journal(tree: &Tree) -> Result<Journal, Finding> {
    let Some(index) = parsed(tree, MESSAGES, RAISED_ID)? else {
        let absent = "is not there: the journal's catalogue of messages is read from it";
        return Ok(Journal {
            modules: Vec::new(),
            findings: vec![raised_finding(MESSAGES, 0, absent.to_owned())],
        });
    };
    let Some(programs) = programs(&index) else {
        let unnamed =
            "names no module of messages in a `static PROGRAMS = &[..]` the rule can read";
        return Ok(Journal {
            modules: Vec::new(),
            findings: vec![raised_finding(MESSAGES, 0, unnamed.to_owned())],
        });
    };
    let mut modules = Vec::new();
    let mut findings = Vec::new();
    for (module, line) in programs {
        let Some(module) = module else {
            findings.push(raised_finding(
                MESSAGES,
                line,
                "names a program whose messages are no module's `MESSAGES`, which the rule can \
                 follow"
                    .to_owned(),
            ));
            continue;
        };
        let read = [
            format!("{MESSAGE_MODULES}{module}.rs"),
            format!("{MESSAGE_MODULES}{module}/mod.rs"),
        ]
        .into_iter()
        .find_map(|path| tree.file(&path).map(|bytes| (path, bytes)));
        let Some((path, bytes)) = read else {
            findings.push(raised_finding(
                MESSAGES,
                line,
                format!("names the module of messages {module}, whose file is not there"),
            ));
            continue;
        };
        let declarations = match syntax::read(&path, bytes, RAISED_ID) {
            Ok(file) => messages(&file),
            Err(refused) => {
                findings.push(refused);
                continue;
            }
        };
        if declarations.is_empty() {
            findings.push(raised_finding(
                &path,
                0,
                format!("declares no message in a `messages!`, though `PROGRAMS` names {module}"),
            ));
        }
        modules.push((Catalogue::messages(&module, path), declarations));
    }
    Ok(Journal { modules, findings })
}

/// What of the catalogues the rule cannot follow, said rather than passed
/// over: each runtime entry of `entries` and each message of `modules`
/// made otherwise than in place, and each `messages!` that is no
/// declarations.
fn unread(entries: Option<&syn::File>, modules: &[(Catalogue, Declarations)]) -> Vec<Finding> {
    let mut findings = Vec::new();
    let unread = entries.map_or_else(Vec::new, |file| statics(file, "Entry"));
    for (name, _) in unread.into_iter().filter(|(_, made)| made.is_none()) {
        findings.push(raised_finding(
            ENTRIES,
            syntax::place(name.span()).0,
            format!("{name} is no `Entry {{ .. }}` made in place, which the rule can read"),
        ));
    }
    for (catalogue, declarations) in modules {
        for (name, line) in &declarations.unread {
            findings.push(raised_finding(
                &catalogue.file,
                *line,
                format!(
                    "{name} is no `Message {{ name: \"..\", .. }}` made in place, which the rule \
                     can read"
                ),
            ));
        }
        for line in &declarations.unparsed {
            findings.push(raised_finding(
                &catalogue.file,
                *line,
                "holds a `messages!` that is no `NAME = Message { .. };` repeated, which the rule \
                 can read"
                    .to_owned(),
            ));
        }
    }
    findings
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
/// Rust names it, and the path of the module that declares them.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Catalogue {
    /// Its file.
    file: String,
    /// Its crate, as a path names it.
    krate: &'static str,
    /// The path of the module that declares its constants, as far as the
    /// rule reads it: the segments a path from the crate's root ends with.
    module: Vec<String>,
}

impl Catalogue {
    /// The runtime entries, of `atomos_catalogue`'s `entries`.
    fn entries() -> Self {
        Self {
            file: ENTRIES.to_owned(),
            krate: "atomos_catalogue",
            module: vec!["entries".to_owned()],
        }
    }

    /// The journal's module of messages `module`, `atomos_journal`'s
    /// `message::<module>`, in the file at `file`.
    fn messages(module: &str, file: String) -> Self {
        Self {
            file,
            krate: "atomos_journal",
            module: vec!["message".to_owned(), module.to_owned()],
        }
    }

    /// Whether the file at `path` lies in the catalogue's own crate.
    fn holds(&self, path: &str) -> bool {
        path.strip_prefix("crates/")
            .and_then(|rest| rest.split_once('/'))
            .is_some_and(|(name, _)| name.replace('-', "_") == self.krate)
    }

    /// Whether `prefix`, a path written in the file at `path`, names the
    /// first `depth` segments of the catalogue's module: from its crate's
    /// root, or from the file's own crate where that is the catalogue's.
    fn is_reached_by(&self, prefix: &[String], depth: usize, path: &str) -> bool {
        prefix.len() > depth
            && self
                .module
                .get(..depth)
                .is_some_and(|module| prefix.ends_with(module))
            && match prefix.first().map(String::as_str) {
                Some("crate" | "super" | "self") => self.holds(path),
                first => first == Some(self.krate),
            }
    }

    /// The depth of the catalogue's module a `use` imports for `prefix` to
    /// name the module: where `prefix` is the rest of the module's path
    /// from the segment at that depth on -- 1 for the module's whole path,
    /// its length for its last segment alone.
    fn imported_depth(&self, prefix: &[String]) -> Option<usize> {
        (1..=self.module.len()).find(|depth| self.module.get(depth - 1..) == Some(prefix))
    }
}

/// A constant of a catalogue: the catalogue's place among those the rule
/// follows, and its name.
type Constant = (usize, String);

/// The constants the rule follows, by name: the places of the catalogues
/// that declare each.
type Followed = BTreeMap<String, Vec<usize>>;

/// What one file raises: every path that names a constant followed, and
/// what the file imports.
struct Uses<'a> {
    /// The file.
    path: &'a str,
    /// The catalogues followed, in their places.
    catalogues: &'a [Catalogue],
    /// Each constant followed.
    followed: &'a Followed,
    /// Each constant a path names whole, with its line.
    named: Vec<(Constant, usize)>,
    /// Each constant a path names by a part of its module's path, with the
    /// depth of the module a `use` imports for it
    /// ([`Catalogue::imported_depth`]) and its line: a use where that
    /// module is imported, or the path is the module's whole and the file
    /// is of its crate.
    by_module: Vec<(Constant, usize, usize)>,
    /// Each name a path names alone, with its line.
    alone: Vec<(String, usize)>,
    /// The constants a `use` imports.
    imported: BTreeSet<Constant>,
    /// The catalogues whose every name a `use` imports.
    globbed: BTreeSet<usize>,
    /// The modules of the catalogues a `use` imports, each by its
    /// catalogue's place and its depth.
    modules: BTreeSet<(usize, usize)>,
}

impl<'a> Uses<'a> {
    /// Nothing read yet of the file at `path`, which the constants
    /// `followed` of `catalogues` are looked for in.
    fn new(path: &'a str, catalogues: &'a [Catalogue], followed: &'a Followed) -> Self {
        Self {
            path,
            catalogues,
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
        let Some(indices) = self.followed.get(name) else {
            return;
        };
        let prefix: Vec<String> = before.iter().map(|(segment, _)| segment.clone()).collect();
        for &index in indices {
            let Some(catalogue) = self.catalogues.get(index) else {
                continue;
            };
            let constant = (index, name.clone());
            if catalogue.is_reached_by(&prefix, catalogue.module.len(), self.path) {
                self.named.push((constant, *line));
            } else if let Some(depth) = catalogue.imported_depth(&prefix) {
                self.by_module.push((constant, depth, *line));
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
                for (index, catalogue) in self.catalogues.iter().enumerate() {
                    let deepest = catalogue.module.len();
                    let modules: Vec<(usize, usize)> = (1..=deepest)
                        .filter(|depth| catalogue.is_reached_by(&whole, *depth, self.path))
                        .map(|depth| (index, depth))
                        .collect();
                    if !modules.is_empty() {
                        self.modules.extend(modules);
                    } else if catalogue.is_reached_by(prefix, deepest, self.path) {
                        self.imported.insert((index, name.clone()));
                    }
                }
            }
            // Every name of a module: the constants of the catalogue's own,
            // or the module one segment deeper on its path.
            syn::UseTree::Glob(_) => {
                for (index, catalogue) in self.catalogues.iter().enumerate() {
                    let deepest = catalogue.module.len();
                    if catalogue.is_reached_by(prefix, deepest, self.path) {
                        self.globbed.insert(index);
                    }
                    for depth in 1..deepest {
                        if catalogue.is_reached_by(prefix, depth, self.path) {
                            self.modules.insert((index, depth + 1));
                        }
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
            catalogues,
            followed,
            mut named,
            by_module,
            alone,
            imported,
            globbed,
            modules,
        } = self;
        let reached = |index: usize, depth: usize| {
            modules.contains(&(index, depth))
                || (depth == 1
                    && catalogues
                        .get(index)
                        .is_some_and(|catalogue| catalogue.holds(path)))
        };
        named.extend(
            by_module
                .into_iter()
                .filter(|((index, _), depth, _)| reached(*index, *depth))
                .map(|(constant, _, line)| (constant, line)),
        );
        for (name, line) in alone {
            for &index in followed.get(&name).into_iter().flatten() {
                let constant = (index, name.clone());
                if imported.contains(&constant) || globbed.contains(&index) {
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
/// that uses a constant `followed` of `catalogues`: by constant, each
/// place's file and line, in their order.
fn raises(
    tree: &Tree,
    catalogues: &[Catalogue],
    followed: &Followed,
) -> BTreeMap<Constant, BTreeSet<(String, usize)>> {
    let code = TestCode::of(tree);
    let mut raised: BTreeMap<Constant, BTreeSet<(String, usize)>> = BTreeMap::new();
    let sources = tree.under(&["crates/"]).filter(|(path, _)| {
        code.is_product(path) && catalogues.iter().all(|catalogue| catalogue.file != *path)
    });
    // A file none of whose words names a constant followed raises none: it
    // is not parsed at all, which spares the rule nearly every file of the
    // tree. Its words are read once, in a pass over its text.
    let is_word = |character: char| character.is_ascii_alphanumeric() || character == '_';
    for (path, bytes) in sources {
        let text = String::from_utf8_lossy(bytes);
        if !text
            .split(|character: char| !is_word(character))
            .any(|word| followed.contains_key(word))
        {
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

/// The rule of raises and identifiers.
pub(super) const RAISED: Rule = Rule {
    id: RAISED_ID,
    paragraph: "\u{a7}6a",
    holds: "every runtime entry of the catalogue and every message of the journal's catalogue \
            is raised at exactly one place outside its file and the tests, and every identifier \
            of the one catalogue names one entry",
    class: Class::Positive,
    set: Set::Docs,
    reach: Reach::Tree,
    // The catalogue of messages too, which the rule finds absent where the
    // tree does not hold it.
    places: &["crates/", MESSAGES],
    check: check_raised,
    breakers: &[
        Case {
            name: "a message raised nowhere",
            files: &[(MESSAGES, PROGRAM_A), (MODULE_A, MESSAGE_A)],
            links: &[],
        },
        Case {
            name: "a message raised twice, by its whole path from its crate's root",
            files: &[
                (MESSAGES, PROGRAM_A),
                (MODULE_A, MESSAGE_A),
                (
                    "crates/atomos-node/src/lib.rs",
                    "fn f() { g(&atomos_journal::message::a::A); }\nfn h() { \
                     g(&atomos_journal::message::a::A); }\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a message raised twice, by its module's path where `message` is imported",
            files: &[
                (MESSAGES, PROGRAM_A),
                (MODULE_A, MESSAGE_A),
                (
                    "crates/atomos-node/src/lib.rs",
                    "use atomos_journal::message;\nfn f() { g(&message::a::A); }\nfn h() { \
                     g(&message::a::A); }\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a message raised twice, by its module where the module is imported",
            files: &[
                (MESSAGES, PROGRAM_A),
                (MODULE_A, MESSAGE_A),
                (
                    "crates/atomos-node/src/lib.rs",
                    "use atomos_journal::message::a;\nfn f() { g(&a::A); }\nfn h() { g(&a::A); }\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a message raised twice, alone where its module's every name is imported",
            files: &[
                (MESSAGES, PROGRAM_A),
                (MODULE_A, MESSAGE_A),
                (
                    "crates/atomos-node/src/lib.rs",
                    "use atomos_journal::message::a::*;\nfn f() { g(&A); }\nfn h() { g(&A); }\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a message raised twice within its crate",
            files: &[
                (MESSAGES, PROGRAM_A),
                (MODULE_A, MESSAGE_A),
                (
                    "crates/atomos-journal/src/system.rs",
                    "fn f() { g(&crate::message::a::A); }\nfn h() { g(&message::a::A); }\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a message raised twice among a macro's tokens",
            files: &[
                (MESSAGES, PROGRAM_A),
                (MODULE_A, MESSAGE_A),
                (
                    "crates/atomos-node/src/lib.rs",
                    "use atomos_journal::message::a;\nfn f() { say!(a::A); }\nfn h() { \
                     say!(level, atomos_journal::message::a::A); }\n",
                ),
            ],
            links: &[],
        },
        Case {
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
        },
        Case {
            name: "an identifier of a runtime entry that a message names too",
            files: &[
                (ENTRIES, "pub static A: Entry = Entry { id: \"a\" };\n"),
                (MESSAGES, PROGRAM_A),
                (
                    MODULE_A,
                    "messages! {\n    B = Message { id: 1, name: \"a\" };\n}\n",
                ),
                (
                    "crates/atomos-node/src/lib.rs",
                    "use atomos_catalogue::runtime::entries;\nuse atomos_journal::message;\nfn f() \
                     { g(&entries::A, &message::a::B); }\n",
                ),
            ],
            links: &[],
        },
        Case {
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
        },
        Case {
            name: "two messages of one 128-bit identifier, in two modules",
            files: &[
                (MESSAGES, PROGRAMS_A_B),
                (
                    MODULE_A,
                    "messages! {\n    A = Message { id: 0x7, name: \"a\" };\n}\n",
                ),
                (
                    MODULE_B,
                    "messages! {\n    B = Message { id: 7, name: \"b\" };\n}\n",
                ),
                (
                    "crates/atomos-node/src/lib.rs",
                    "fn f() { g(&atomos_journal::message::a::A, &atomos_journal::message::b::B); \
                     }\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "runtime entries that are no Rust",
            files: &[(ENTRIES, "pub static (\n")],
            links: &[],
        },
        Case {
            name: "a catalogue of messages that is no Rust",
            files: &[(MESSAGES, "pub static (\n")],
            links: &[],
        },
        Case {
            name: "a module of messages that is no Rust",
            files: &[(MESSAGES, PROGRAM_A), (MODULE_A, "messages! {\n")],
            links: &[],
        },
        Case {
            name: "a message made otherwise than in place, one without its name, and one whose \
                   identifier is no number",
            files: &[
                (MESSAGES, PROGRAM_A),
                (
                    MODULE_A,
                    "messages! {\n    A = Message::new();\n    B = Message { id: ID, name: \"b\" \
                     };\n    C = Message { id: 3, name: NAME };\n}\n",
                ),
                (
                    "crates/atomos-node/src/lib.rs",
                    "use atomos_journal::message::a::{A, B, C};\nfn f() { g(&A, &B, &C); }\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a `messages!` whose tokens are no declarations",
            files: &[
                (MESSAGES, PROGRAM_A),
                (MODULE_A, "messages! {\n    A: Message;\n}\n"),
            ],
            links: &[],
        },
        Case {
            name: "a message raised only by another crate's module of its module's name",
            files: &[
                (MESSAGES, PROGRAM_A),
                (MODULE_A, MESSAGE_A),
                (
                    "crates/atomos-node/src/lib.rs",
                    "use atomos_ipp::message;\nfn f() { g(&atomos_ipp::message::a::A, \
                     &message::a::A); }\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a catalogue of messages without its `PROGRAMS`",
            files: &[(MESSAGES, "pub static OTHERS: &[Program] = &[];\n")],
            links: &[],
        },
        Case {
            name: "a module of messages whose file is not there, and a program whose messages are \
                   no module's",
            files: &[(
                MESSAGES,
                "pub static PROGRAMS: &[Program] = &[\n    Program { name: \"atomos-a\", \
                 messages: a::MESSAGES },\n    Program { name: \"atomos-b\", messages: ALL \
                 },\n];\n",
            )],
            links: &[],
        },
        Case {
            name: "a module of messages that declares none",
            files: &[(MESSAGES, PROGRAM_A), (MODULE_A, "messages! {}\n")],
            links: &[],
        },
    ],
    passers: &[Case {
        name: "each raised once -- whole, by its module's path or its module where imported, \
               alone where imported or its module's every name is, among a macro's tokens, \
               within its crate -- tests, uses and other modules' names aside",
        files: &[
            (MESSAGES, PROGRAMS_A_B),
            (
                MODULE_A,
                "messages! {\n    /// A.\n    A = Message { id: 0x1, name: \"a\", finding: None \
                 };\n    B = Message { id: 2, name: \"b\" };\n    C = Message { id: 3, name: \
                 \"c\" };\n    D = Message { id: 4, name: \"d\" };\n    E = Message { id: 5, \
                 name: \"e\" };\n    F = Message { id: 6, name: \"f\" };\n}\n",
            ),
            (
                MODULE_B,
                "messages! {\n    G = Message { id: 7, name: \"g\" };\n    J = Message { id: 8, \
                 name: \"j\" };\n}\n",
            ),
            (
                ENTRIES,
                "pub static H: Entry = Entry { id: \"h\" };\npub static I: Entry = Entry { id: \
                 \"i\" };\n",
            ),
            (
                "crates/atomos-node/src/lib.rs",
                "use atomos_journal::message::{self, a::B};\nuse atomos_journal::message::a;\nuse \
                 atomos_catalogue::runtime::entries::*;\n/// A and C.\nfn f() { \
                 g(&atomos_journal::message::a::A); h(&B); i(&a::C); say!(message::a::D); \
                 j(&message::b::G); k(&other::a::A); l(&atomos_ipp::message::a::A); say!(H); \
                 }\n#[cfg(test)]\nmod tests { fn t() { g(&B); } }\n",
            ),
            (
                "crates/atomos-node/tests/raised.rs",
                "fn t() { g(&atomos_journal::message::a::E); }\n",
            ),
            (
                "crates/atomos-node/src/tests.rs",
                "#![cfg(test)]\nfn t() { g(&entries::I); }\n",
            ),
            (
                "crates/atomos-node/src/probe.rs",
                "use atomos_journal::message::a::B;\nimpl Probe {\n    #[test]\n    fn t() { \
                 g(&B); }\n    fn u() {}\n}\n",
            ),
            ("crates/atomos-node/src/broken.rs", "fn A(\n"),
            (
                "crates/atomos-power/src/lib.rs",
                "use atomos_journal::message::*;\nfn f() { log!(level, x = \
                 atomos_catalogue::runtime::entries::I.id); g(&a::E); }\n",
            ),
            (
                "crates/atomos-journal/src/system.rs",
                "use crate::message::a::F;\nfn f() { g(&F); h(&crate::message::b::J); }\n",
            ),
        ],
        links: &[],
    }],
};

/// The module of messages `a` of the breakers and the passer.
const MODULE_A: &str = "crates/atomos-journal/src/message/a.rs";

/// The module of messages `b` of the breakers and the passer.
const MODULE_B: &str = "crates/atomos-journal/src/message/b.rs";

/// A catalogue of messages whose `PROGRAMS` names the module `a`, as the
/// breakers need it.
const PROGRAM_A: &str = "pub static PROGRAMS: &[Program] = &[Program { name: \"atomos-a\", \
                         messages: a::MESSAGES }];\n";

/// A catalogue of messages whose `PROGRAMS` names the modules `a` and `b`.
const PROGRAMS_A_B: &str = "pub static PROGRAMS: &[Program] = &[\n    Program { name: \
                            \"atomos-a\", messages: a::MESSAGES },\n    Program { name: \
                            \"atomos-b\", messages: b::MESSAGES },\n];\n";

/// A module of messages that declares one, `A` named "a", on its third
/// line, as the breakers need it.
const MESSAGE_A: &str = "messages! {\n    /// A.\n    A = Message { id: 1, name: \"a\" };\n}\n";

/// The rule's check: each identifier once, each runtime entry and message
/// raised once.
fn check_raised(tree: &Tree) -> Vec<Finding> {
    let entries = match parsed(tree, ENTRIES, RAISED_ID) {
        Ok(entries) => entries,
        Err(refused) => return vec![refused],
    };
    let Journal {
        modules,
        mut findings,
    } = match journal(tree) {
        Ok(read) => read,
        Err(refused) => return vec![refused],
    };
    findings.extend(unread(entries.as_deref(), &modules));
    let runtime = entries.as_deref().map_or_else(Vec::new, runtime_entries);
    // The catalogues followed: the runtime entries, then each module of
    // messages in the order `PROGRAMS` names them.
    let (journal, declarations): (Vec<Catalogue>, Vec<Declarations>) = modules.into_iter().unzip();
    let catalogues: Vec<Catalogue> = std::iter::once(Catalogue::entries())
        .chain(journal)
        .collect();
    let messages: Vec<(usize, &Declared, Option<u128>)> = declarations
        .iter()
        .enumerate()
        .flat_map(|(at, module)| {
            module
                .read
                .iter()
                .map(move |(message, number)| (at + 1, message, *number))
        })
        .collect();
    // The one space of identifiers: the findings', then the runtime
    // entries', then the messages' names.
    let mut seen: BTreeSet<String> = super::catalogue::identifiers(tree).into_iter().collect();
    let declared: Vec<(usize, &Declared)> = runtime
        .iter()
        .map(|entry| (0, entry))
        .chain(
            messages
                .iter()
                .map(|(index, message, _)| (*index, *message)),
        )
        .collect();
    let file_of = |index: usize| {
        catalogues
            .get(index)
            .map_or("", |catalogue| catalogue.file.as_str())
    };
    let mut followed = Followed::new();
    for (index, one) in &declared {
        if !seen.insert(one.id.clone()) {
            findings.push(raised_finding(
                file_of(*index),
                one.line,
                format!("\"{}\" names two entries of the one catalogue", one.id),
            ));
        }
        followed.entry(one.name.clone()).or_default().push(*index);
    }
    // The 128-bit identifiers, one space over every module of messages.
    let mut numbers = BTreeSet::new();
    for (index, message, number) in &messages {
        let said = match number {
            Some(number) if numbers.insert(*number) => continue,
            Some(_) => "has the 128-bit identifier of another message",
            None => "has no 128-bit identifier written as a number",
        };
        findings.push(raised_finding(
            file_of(*index),
            message.line,
            format!("\"{}\" ({}) {said}", message.id, message.name),
        ));
    }
    let raised = raises(tree, &catalogues, &followed);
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
        findings.push(raised_finding(file_of(index), one.line, said));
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
            to do where it cannot be read",
    class: Class::Positive,
    set: Set::Docs,
    reach: Reach::Tree,
    places: &["crates/"],
    check: check_checks,
    breakers: &[
        Case {
            name: "an entry without its check",
            files: &[
                (STATUS, CATEGORIES),
                (
                    ENTRIES,
                    "pub static A: Entry = Entry { id: \"a\", check: None };\n",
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
                    "pub static A: Entry = Entry { id: \"a\", check: Some(&Check { item: \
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
                    "const U: &str = \"\";\npub static A: Entry = Entry { id: \"a\", check: \
                     Some(&Check { item: \"time\", rule: Rule::States(&States { because: \"\", \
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
                    "pub static A: Entry = Entry { id: \"a\", check: Some(&Check { item: \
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
                    "pub static A: Entry = Entry { id: \"a\", check: None };\n",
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
        },
    ],
    passers: &[Case {
        name: "a check by a row, one by states and one by marks",
        files: &[
            (STATUS, CATEGORIES),
            (
                ROWS,
                "pub static R: Threshold = Threshold { vectors: &[(Q, Fine)] };\n",
            ),
            (
                ENTRIES,
                "const U: &str = \"u\";\npub static A: Entry = Entry { id: \"a\", check: \
                 Some(&Check { item: \"storage.pool.<pool>\", rule: Rule::Bounds(&rows::R), \
                 explanation: \"e\", unreadable: U }) };\npub static B: Entry = Entry { id: \
                 \"b\", check: Some(&Check { item: \"time\", rule: Rule::States(&States { \
                 because: \"w\", states: &[State { word: \"x\", verdict: Fine, remedy: None }, \
                 State { word: \"y\", verdict: Fault, remedy: Some(\"r\") }], unlisted: \"l\", \
                 vectors: &[(\"x\", Fine)] }), explanation: \"e\", unreadable: \"u\" }) };\npub static C: Entry = \
                 Entry { id: \"c\", check: Some(&Check { item: \"hardware\", rule: \
                 Rule::Marks(&Marks { because: \"w\", unmarked: \"m\", vectors: &[(M, Fine)] }), explanation: \
                 \"e\", unreadable: \"u\" }) };\n",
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

/// A text of `check`: a string, or a constant of `file` that is one; none
/// where it is empty.
fn text(file: &syn::File, expression: Option<&syn::Expr>) -> Option<String> {
    let expression = expression?;
    let said = string(expression).or_else(|| {
        let syn::Expr::Path(path) = expression else {
            return None;
        };
        file.items.iter().find_map(|item| match item {
            syn::Item::Const(constant) if path.path.is_ident(&constant.ident) => {
                string(&constant.expr)
            }
            _ => None,
        })
    })?;
    (!said.is_empty()).then_some(said)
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
        .and_then(string)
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
    let rows = rows
        .as_deref()
        .map_or_else(BTreeSet::new, rows_with_vectors);
    let mut findings = Vec::new();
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
    use std::collections::BTreeMap;

    use super::{
        CHECKS, Catalogue, ENTRIES, Followed, MESSAGES, MODULE_A, MODULE_B, RAISED, STATUS, Uses,
    };
    use crate::Rule;

    /// The catalogue of messages is not there.
    const ABSENT: &str = "is not there: the journal's catalogue of messages is read from it";

    /// What each of RAISED's breakers is found for, in its order: each
    /// finding by its file, its line and words its message says.
    const RAISED_FINDS: &[&[(&str, usize, &str)]] = &[
        &[(MODULE_A, 3, "\"a\" (A) is raised nowhere")],
        &[(
            MODULE_A,
            3,
            "\"a\" (A) is raised at 2 places: crates/atomos-node/src/lib.rs:1, \
             crates/atomos-node/src/lib.rs:2",
        )],
        &[(
            MODULE_A,
            3,
            "\"a\" (A) is raised at 2 places: crates/atomos-node/src/lib.rs:2, \
             crates/atomos-node/src/lib.rs:3",
        )],
        &[(
            MODULE_A,
            3,
            "\"a\" (A) is raised at 2 places: crates/atomos-node/src/lib.rs:2, \
             crates/atomos-node/src/lib.rs:3",
        )],
        &[(
            MODULE_A,
            3,
            "\"a\" (A) is raised at 2 places: crates/atomos-node/src/lib.rs:2, \
             crates/atomos-node/src/lib.rs:3",
        )],
        &[(
            MODULE_A,
            3,
            "\"a\" (A) is raised at 2 places: crates/atomos-journal/src/system.rs:1, \
             crates/atomos-journal/src/system.rs:2",
        )],
        &[(
            MODULE_A,
            3,
            "\"a\" (A) is raised at 2 places: crates/atomos-node/src/lib.rs:2, \
             crates/atomos-node/src/lib.rs:3",
        )],
        &[
            (
                ENTRIES,
                1,
                "\"a\" (A) is raised at 2 places: crates/atomos-node/src/lib.rs:2, \
                 crates/atomos-node/src/lib.rs:3",
            ),
            (MESSAGES, 0, ABSENT),
        ],
        &[(MODULE_A, 2, "\"a\" names two entries of the one catalogue")],
        &[
            (ENTRIES, 1, "\"a\" names two entries of the one catalogue"),
            (MESSAGES, 0, ABSENT),
        ],
        &[(
            MODULE_B,
            2,
            "\"b\" (B) has the 128-bit identifier of another message",
        )],
        &[(ENTRIES, 0, "is no Rust the rule can read")],
        &[(MESSAGES, 0, "is no Rust the rule can read")],
        &[(MODULE_A, 0, "is no Rust the rule can read")],
        &[
            (
                MODULE_A,
                2,
                "A is no `Message { name: \"..\", .. }` made in place, which the rule can read",
            ),
            (
                MODULE_A,
                3,
                "\"b\" (B) has no 128-bit identifier written as a number",
            ),
            (
                MODULE_A,
                4,
                "C is no `Message { name: \"..\", .. }` made in place, which the rule can read",
            ),
        ],
        &[(
            MODULE_A,
            1,
            "holds a `messages!` that is no `NAME = Message { .. };` repeated",
        )],
        &[(MODULE_A, 3, "\"a\" (A) is raised nowhere")],
        &[(
            MESSAGES,
            0,
            "names no module of messages in a `static PROGRAMS = &[..]`",
        )],
        &[
            (
                MESSAGES,
                2,
                "names the module of messages a, whose file is not there",
            ),
            (
                MESSAGES,
                3,
                "names a program whose messages are no module's `MESSAGES`",
            ),
        ],
        &[(
            MODULE_A,
            0,
            "declares no message in a `messages!`, though `PROGRAMS` names a",
        )],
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

    /// Verifies: REQ-OBSERVE-373. Technique: boundary. Oracle:
    /// specification -- a path of no segment names no constant.
    #[test]
    fn a_path_of_no_segment_names_nothing() {
        let catalogues = [Catalogue::entries()];
        let followed: Followed = BTreeMap::from([("A".to_owned(), vec![0])]);
        let mut uses = Uses::new("crates/atomos-node/src/lib.rs", &catalogues, &followed);
        uses.segments(&[]);
        assert_eq!(uses.raised(), Vec::new());
    }
}
