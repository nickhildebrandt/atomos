// SPDX-License-Identifier: Apache-2.0

//! C-STATE-1 (CONTRIBUTING §3, "A state is set once"; §11e, "What runs by
//! itself"; §7a rule 17): every call that changes the machine's persistent
//! state is granted by its class, and a program does by itself only what
//! the owner's closed list names.
//!
//! The construction is Clippy's: `disallowed-methods` refuses each function
//! of [`CHANGES`] -- a file's mode, its owner, an extended attribute, a
//! pool's or a dataset's state -- everywhere but in the files the owner
//! table grants it (§7a rule 17), and each granted call lifts the refusal
//! by an `#[expect]` (or an `allow`, under a `cfg_attr` too) whose reason
//! begins with one closed class (`Grant`):
//!
//! - `made here: ` -- the thing the code just made, at its one moment to be
//!   given its owner, mode and properties;
//! - `act <act>: ` -- one of the owner's acts ([`atomos_programs::Act`]), by
//!   its word, which the crate of the file -- a program's -- declares in its
//!   `acts`;
//! - `a person's command: ` -- an atomos command run on a person's own
//!   order;
//! - `a test's breaker: ` -- what a program only a test's image carries
//!   ([`atomos_programs::only_in_tests`]) breaks or puts back on a test's
//!   order, in that program's crate alone;
//! - `the image's tree: ` -- the build laying a tree;
//! - `applied configuration: ` -- the act that applies a changed
//!   configuration, recorded where the facility records it, which the crate
//!   of the file -- a program's -- declares in its `changes`;
//! - `debt (ci/repairs.tsv): ` -- a repair at every start, login or timer
//!   that ships today, its function's row in [`LIST`], which the crate of the
//!   file -- a program's -- declares in its `changes`.
//!
//! The rule holds (class P, positive: each table is what the code says,
//! both ways):
//!
//! - CONTRIBUTING's table "What runs by itself" and the act list: each row
//!   one act's, its first column the act's words and its second naming the
//!   act's decisions, and each act one row;
//! - each function of [`CHANGES`] a `method` row of the owner table, and
//!   each `method` row whose reason names this rule a function of
//!   [`CHANGES`];
//! - in each file a row of [`CHANGES`] grants, every lift of
//!   `clippy::disallowed_methods` begins its reason with a class -- but one
//!   in a file granted another row too, where what it stands on (the file,
//!   an item, a statement, an arm) names that row's function and none of
//!   [`CHANGES`], which says why in its own words; a path is read through
//!   the file's imports as the owner table's rule reads it
//!   (`owners::Reading`), a macro's tokens alike;
//! - the acts and the changes a program's crate declares are those its
//!   code's grants hold, outside its tests, both ways; an act, an applied
//!   configuration and a debt stand in a program's crate alone, and never in
//!   a test's code, whose change is the test's own making;
//! - each function that makes a debt has its row in [`LIST`] with their
//!   number (`sites:`), and each row its debts;
//! - each repair at every start a module writes as text -- a tmpfiles.d(5)
//!   line on a persistent place in a file no member of the typed register
//!   of debts covers, a unit's `StateDirectory=` of a place the state model
//!   keeps, a unit that runs `systemd-tmpfiles --create` as it starts over
//!   a configuration that sets a mode, a user or a group without the `:`
//!   that keeps a place there as it is -- has its row
//!   in [`LIST`], keyed by the module and the file (`<module>:<file>`, a `*`
//!   for a part of its name, a unit's instance or a person's service), as
//!   the module's golden copies hold what it writes; and each such row,
//!   and the row of a shell's command a module writes, its repair in a file
//!   of its module's goldens.
//!
//! A row has its last day and its roadmap row; that they are due and that
//! the list only shrinks are the lists' own rule's (C-LISTS-1 and
//! C-LISTS-2).
//!
//! What it cannot see, said: a method called on a value -- `.set(..)` --
//! whose type Clippy resolves and a syntax tree does not, is read by its
//! name alone: in a file of a crate that is or links the row's crate, a
//! lift over a method of a type's row of [`CHANGES`] by its name says its
//! class, whatever the value's type. A macro of the file's
//! own is read where it is defined, not where it is called. A shell's
//! command a module writes is read by no grammar: its row is held to stand
//! in its file, but a new one is found by its review, until its program is
//! ported onto the libraries' calls (the pools' and the backup's ports),
//! each then a grant. And what a module writes only in a configuration its
//! goldens have no case of is not read.

use std::collections::{BTreeMap, BTreeSet};

use atomos_programs::{Act, Change};
use syn::visit::Visit;

use crate::{Case, Class, Finding, Reach, Reads, Rule, Set, Tree, owners, syntax};

/// The rule's id (decision 0279).
const ID: &str = "C-STATE-1";

/// The functions that change persistent state: each a `method` row of the
/// owner table, granted by its class.
pub const CHANGES: &[&str] = &[
    "std::fs::set_permissions",
    "std::fs::File::set_permissions",
    "std::os::unix::fs::chown",
    "std::os::unix::fs::fchown",
    "std::os::unix::fs::lchown",
    "atomos_syscall::fs::setxattr",
    "atomos_syscall::fs::lsetxattr",
    "atomos_syscall::fs::removexattr",
    "atomos_syscall::fs::lremovexattr",
    "atomos_zfs::Zfs::create",
    "atomos_zfs::Zfs::make",
    "atomos_zfs::dataset::Dataset::set",
    "atomos_zfs::pool::Pool::scrub",
    "atomos_zfs::Zfs::allow",
    "atomos_zfs::Zfs::hold",
    "atomos_zfs::Zfs::release",
    "atomos_zfs::Zfs::destroy_snapshot",
    "atomos_zfs::Zfs::destroy_bookmark",
    "atomos_zfs::Zfs::rename",
    "atomos_zfs::pool::Pool::attach",
    "atomos_zfs::pool::Pool::replace",
    "atomos_zfs::pool::Pool::detach",
    "atomos_zfs::pool::Pool::online",
    "atomos_zfs::pool::Pool::offline",
];

/// The list of the repairs that ship today.
pub const LIST: &str = "ci/repairs.tsv";

/// What the line holds already of a repair a module writes as text, which
/// [`LIST`] states no row of: the files a member of the typed register of
/// debts covers (`atomos_config::repairs::RepairDebt`, whose debt
/// `ci/repair-debts.tsv` holds) and the state directories the state model
/// keeps nowhere (`atomos_config::state::REBUILT`), which systemd makes
/// again at every start with nothing kept in them -- written by
/// atomos-config's test from both, as this crate links neither.
pub const SETTLED: &str = "ci/repairs-settled.tsv";

/// The book whose table lists the owner's acts.
const BOOK: &str = "CONTRIBUTING.md";

/// The heading of the section that holds the table.
const SECTION: &str = "## \u{a7}11e ";

/// The table's head.
const HEAD: &str = "| What runs by itself | Decided |";

/// The section of the book that holds the owner's acts, as the rule reads
/// it: its heading, the table's head and a row an act -- its words and its
/// decisions -- in the order of [`Act::ALL`]. A tree's book the rule passes
/// holds it so; a test's index is made with it.
#[must_use]
pub fn section() -> String {
    use std::fmt::Write as _;
    let mut written = format!("{SECTION}What runs by itself\n\n{HEAD}\n| --- | --- |\n");
    for act in Act::ALL {
        let _ = writeln!(
            written,
            "| {} | {} |",
            act.said(),
            act.decisions().join(", ")
        );
    }
    written
}

/// What a debt's reason begins with.
const DEBT: &str = "debt (ci/repairs.tsv): ";

/// The classes a grant's reason begins with, but an act's, by their words.
const CLASSES: [(&str, Grant); 6] = [
    ("made here: ", Grant::MadeHere),
    ("a person's command: ", Grant::PersonsCommand),
    ("a test's breaker: ", Grant::TestsBreaker),
    ("the image's tree: ", Grant::ImagesTree),
    ("applied configuration: ", Grant::Applied),
    (DEBT, Grant::Debt),
];

/// The class of a grant of a change of persistent state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Grant {
    /// The thing the code just made.
    MadeHere,
    /// One of the owner's acts.
    Act(Act),
    /// An atomos command run on a person's own order.
    PersonsCommand,
    /// What a program only a test's image carries breaks, or puts back, on
    /// a test's order.
    TestsBreaker,
    /// The build laying a tree.
    ImagesTree,
    /// The act that applies a changed configuration.
    Applied,
    /// A repair that ships today, listed.
    Debt,
}

impl Grant {
    /// The class `reason` begins with, where it begins with one and says
    /// why after it.
    #[must_use]
    fn of(reason: &str) -> Option<Self> {
        let (grant, why) = if let Some(rest) = reason.strip_prefix("act ") {
            let (word, why) = rest.split_once(": ")?;
            (Self::Act(Act::named(word)?), why)
        } else {
            CLASSES
                .iter()
                .find_map(|(class, grant)| reason.strip_prefix(class).map(|why| (*grant, why)))?
        };
        (!why.trim().is_empty()).then_some(grant)
    }

    /// Whether only a program's own code may hold it, declared by its crate.
    fn declared(self) -> bool {
        matches!(self, Self::Act(_) | Self::Applied | Self::Debt)
    }

    /// The change a program's crate declares for it, where it is one.
    fn change(self) -> Option<Change> {
        match self {
            Self::Applied => Some(Change::AppliedConfiguration),
            Self::Debt => Some(Change::Debt),
            _ => None,
        }
    }
}

/// The classes, as a finding names them.
fn classes() -> String {
    let mut said: Vec<String> = CLASSES
        .iter()
        .map(|(class, _)| format!("`{class}`"))
        .collect();
    said.insert(1, "`act <act>: `".to_owned());
    said.join(", ")
}

/// A lift of `clippy::disallowed_methods`, as the rule reads it.
#[derive(Debug, Clone)]
struct Lift {
    /// Its line and column.
    place: (usize, usize),
    /// Its reason, where it gives one as a literal.
    reason: Option<String>,
    /// The function it stands in, named by its place in its file; empty
    /// outside every function.
    function: String,
    /// What it stands on names -- the file, an item, a statement, an arm --
    /// where it stands on one the reader follows; else what its function
    /// names.
    named: Option<BTreeSet<Named>>,
    /// Whether it stands in a test's code.
    tests: bool,
}

/// A name a file's code calls or writes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Named {
    /// A path, as its words.
    Path(Vec<String>),
    /// A method called on a value, `.set(..)`, by its name: its type is
    /// Clippy's to resolve, not a syntax tree's.
    Method(String),
}

/// What a file holds that the rule reads.
#[derive(Debug, Default)]
struct Read {
    /// Its lifts.
    lifts: Vec<Lift>,
    /// What each function names, by the function: the file's own outside
    /// every function under the empty name.
    paths: BTreeMap<String, BTreeSet<Named>>,
    /// Its imports, read as the owner table's rule reads them.
    reading: owners::Reading,
}

/// The reader of a file: its lifts, its functions and their paths.
struct Reader {
    /// The inline modules around the place being read.
    modules: Vec<String>,
    /// The types and traits whose items are being read.
    owners: Vec<String>,
    /// The functions around the place being read.
    within: Vec<String>,
    /// How deep the place is in a test's code.
    tests: usize,
    /// Every name, in the order read, so that what an attribute stands on
    /// is a run of them.
    sequence: Vec<Named>,
    /// What is read.
    read: Read,
}

impl Reader {
    /// `visit` within the function `name`, carrying `attributes`.
    fn within(
        &mut self,
        name: &syn::Ident,
        attributes: &[syn::Attribute],
        visit: impl FnOnce(&mut Self),
    ) {
        let named = if let Some(outer) = self.within.last() {
            format!("{outer}::{name}")
        } else {
            let mut parts = self.modules.clone();
            parts.extend(self.owners.last().cloned());
            parts.push(name.to_string());
            parts.join("::")
        };
        let tests = usize::from(syntax::is_test(attributes));
        self.tests += tests;
        self.within.push(named);
        self.node(attributes, |reader| {
            // The function's own attributes stand in it.
            for attribute in attributes {
                reader.attribute(attribute);
            }
            visit(reader);
        });
        self.within.pop();
        self.tests -= tests;
    }

    /// `visit` over what `attributes` stand on: each lift among them is
    /// given the paths read meanwhile.
    fn node(&mut self, attributes: &[syn::Attribute], visit: impl FnOnce(&mut Self)) {
        let places: Vec<(usize, usize)> = attributes
            .iter()
            .filter(|attribute| lifted(attribute).is_some())
            .map(|attribute| syntax::place(attribute.pound_token.span))
            .collect();
        let (start, first) = (self.sequence.len(), self.read.lifts.len());
        visit(self);
        if places.is_empty() {
            return;
        }
        let named: BTreeSet<Named> = self.sequence.iter().skip(start).cloned().collect();
        for lift in self.read.lifts.iter_mut().skip(first) {
            if places.contains(&lift.place) {
                lift.named = Some(named.clone());
            }
        }
    }

    /// `named`, kept for the function the place is in.
    fn named(&mut self, named: Named) {
        self.read
            .paths
            .entry(self.within.last().cloned().unwrap_or_default())
            .or_default()
            .insert(named.clone());
        self.sequence.push(named);
    }

    /// `visit` within the type or trait `owner`.
    fn owned(
        &mut self,
        owner: String,
        attributes: &[syn::Attribute],
        visit: impl FnOnce(&mut Self),
    ) {
        let tests = usize::from(syntax::is_test(attributes));
        self.tests += tests;
        self.owners.push(owner);
        visit(self);
        self.owners.pop();
        self.tests -= tests;
    }

    /// `attribute`, where it lifts `clippy::disallowed_methods`, read.
    fn attribute(&mut self, attribute: &syn::Attribute) {
        if let Some(said) = lifted(attribute) {
            self.read.lifts.push(Lift {
                place: syntax::place(attribute.pound_token.span),
                reason: said.reason(),
                function: self.within.last().cloned().unwrap_or_default(),
                named: None,
                tests: self.tests > 0,
            });
        }
    }
}

impl<'ast> Visit<'ast> for Reader {
    fn visit_attribute(&mut self, attribute: &'ast syn::Attribute) {
        self.attribute(attribute);
    }

    fn visit_path(&mut self, path: &'ast syn::Path) {
        let words: Vec<String> = path
            .segments
            .iter()
            .map(|segment| segment.ident.to_string())
            .collect();
        self.named(Named::Path(words));
        syn::visit::visit_path(self, path);
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        self.named(Named::Method(call.method.to_string()));
        syn::visit::visit_expr_method_call(self, call);
    }

    fn visit_file(&mut self, file: &'ast syn::File) {
        // A lift of the file's own, `#![expect(..)]`, stands on all of it.
        self.node(&file.attrs, |reader| syn::visit::visit_file(reader, file));
    }

    fn visit_macro(&mut self, called: &'ast syn::Macro) {
        syn::visit::visit_macro(self, called);
        self.tokens(called.tokens.clone());
    }

    fn visit_stmt(&mut self, statement: &'ast syn::Stmt) {
        let attributes: &[syn::Attribute] = match statement {
            syn::Stmt::Local(local) => &local.attrs,
            syn::Stmt::Macro(called) => &called.attrs,
            syn::Stmt::Expr(expression, _) => expression_attributes(expression),
            syn::Stmt::Item(_) => &[],
        };
        self.node(attributes, |reader| {
            syn::visit::visit_stmt(reader, statement);
        });
    }

    fn visit_arm(&mut self, arm: &'ast syn::Arm) {
        self.node(&arm.attrs, |reader| syn::visit::visit_arm(reader, arm));
    }

    fn visit_item(&mut self, item: &'ast syn::Item) {
        let attributes: &[syn::Attribute] = match item {
            syn::Item::Const(constant) => &constant.attrs,
            syn::Item::Impl(block) => &block.attrs,
            syn::Item::Mod(module) => &module.attrs,
            syn::Item::Static(fixed) => &fixed.attrs,
            syn::Item::Trait(block) => &block.attrs,
            // A function's are its own (`within`).
            _ => &[],
        };
        self.node(attributes, |reader| syn::visit::visit_item(reader, item));
    }

    fn visit_item_mod(&mut self, module: &'ast syn::ItemMod) {
        let tests = usize::from(syntax::is_test(&module.attrs));
        self.tests += tests;
        self.modules.push(module.ident.to_string());
        syn::visit::visit_item_mod(self, module);
        self.modules.pop();
        self.tests -= tests;
    }

    fn visit_item_fn(&mut self, function: &'ast syn::ItemFn) {
        let owners = std::mem::take(&mut self.owners);
        self.within(&function.sig.ident, &function.attrs, |reader| {
            reader.visit_signature(&function.sig);
            reader.visit_block(&function.block);
        });
        self.owners = owners;
    }

    fn visit_impl_item_fn(&mut self, function: &'ast syn::ImplItemFn) {
        self.within(&function.sig.ident, &function.attrs, |reader| {
            reader.visit_signature(&function.sig);
            reader.visit_block(&function.block);
        });
    }

    fn visit_trait_item_fn(&mut self, function: &'ast syn::TraitItemFn) {
        self.within(&function.sig.ident, &function.attrs, |reader| {
            reader.visit_signature(&function.sig);
            if let Some(block) = &function.default {
                reader.visit_block(block);
            }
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
        self.owned(owner, &block.attrs, |reader| {
            syn::visit::visit_item_impl(reader, block);
        });
    }

    fn visit_item_trait(&mut self, block: &'ast syn::ItemTrait) {
        self.owned(block.ident.to_string(), &block.attrs, |reader| {
            syn::visit::visit_item_trait(reader, block);
        });
    }
}

impl Reader {
    /// The paths among a macro's `tokens`: words joined by `::`, but a name
    /// a method or a field is called by, after a `.`.
    fn tokens(&mut self, tokens: proc_macro2::TokenStream) {
        let trees: Vec<proc_macro2::TokenTree> = tokens.into_iter().collect();
        let mut index = 0;
        while let Some(tree) = trees.get(index) {
            match tree {
                proc_macro2::TokenTree::Group(group) => self.tokens(group.stream()),
                proc_macro2::TokenTree::Ident(method)
                    if index > 0 && syntax::is_punct_of(trees.get(index - 1), '.') =>
                {
                    self.named(Named::Method(method.to_string()));
                }
                proc_macro2::TokenTree::Ident(first) => {
                    let mut words = vec![first.to_string()];
                    while syntax::is_punct_of(trees.get(index + 1), ':')
                        && syntax::is_punct_of(trees.get(index + 2), ':')
                        && let Some(proc_macro2::TokenTree::Ident(next)) = trees.get(index + 3)
                    {
                        words.push(next.to_string());
                        index += 3;
                    }
                    self.named(Named::Path(words));
                }
                _ => {}
            }
            index += 1;
        }
    }
}

/// The attributes an expression standing as a statement carries: syn
/// gives those of an assignment, an operation and a cast to its left
/// operand.
fn expression_attributes(expression: &syn::Expr) -> &[syn::Attribute] {
    match expression {
        syn::Expr::Assign(assigned) => expression_attributes(&assigned.left),
        syn::Expr::Binary(operation) => expression_attributes(&operation.left),
        syn::Expr::Cast(cast) => expression_attributes(&cast.expr),
        syn::Expr::Await(awaited) => &awaited.attrs,
        syn::Expr::Block(block) => &block.attrs,
        syn::Expr::Break(broken) => &broken.attrs,
        syn::Expr::Call(call) => &call.attrs,
        syn::Expr::ForLoop(looped) => &looped.attrs,
        syn::Expr::Field(field) => &field.attrs,
        syn::Expr::If(branch) => &branch.attrs,
        syn::Expr::Index(indexed) => &indexed.attrs,
        syn::Expr::Loop(looped) => &looped.attrs,
        syn::Expr::Macro(called) => &called.attrs,
        syn::Expr::Match(matched) => &matched.attrs,
        syn::Expr::MethodCall(call) => &call.attrs,
        syn::Expr::Paren(inner) => &inner.attrs,
        syn::Expr::Path(path) => &path.attrs,
        syn::Expr::Return(returned) => &returned.attrs,
        syn::Expr::Try(tried) => &tried.attrs,
        syn::Expr::Unary(operation) => &operation.attrs,
        syn::Expr::Unsafe(block) => &block.attrs,
        syn::Expr::While(looped) => &looped.attrs,
        _ => &[],
    }
}

/// What a lift of `clippy::disallowed_methods` says of why.
enum Said {
    /// The literal its `reason` gives.
    Reason(String),
    /// No `reason`.
    Nothing,
}

impl Said {
    /// The reason, where one is given.
    fn reason(self) -> Option<String> {
        match self {
            Self::Reason(reason) => Some(reason),
            Self::Nothing => None,
        }
    }
}

/// Where `attribute` lifts `clippy::disallowed_methods` -- an `expect` or an
/// `allow`, under a `cfg_attr` too --, what it says of why.
fn lifted(attribute: &syn::Attribute) -> Option<Said> {
    let path = attribute.path();
    if !(path.is_ident("expect") || path.is_ident("allow") || path.is_ident("cfg_attr")) {
        return None;
    }
    let nested = attribute
        .parse_args_with(syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated)
        .ok()?;
    lifted_in(&nested)
}

/// [`lifted`] of the list an attribute holds.
fn lifted_in(nested: &syn::punctuated::Punctuated<syn::Meta, syn::Token![,]>) -> Option<Said> {
    let mut names_the_lint = false;
    let mut reason = None;
    for meta in nested {
        match meta {
            syn::Meta::Path(path)
                if path.segments.len() == 2
                    && path.segments[0].ident == "clippy"
                    && path.segments[1].ident == "disallowed_methods" =>
            {
                names_the_lint = true;
            }
            syn::Meta::NameValue(pair) if pair.path.is_ident("reason") => {
                if let syn::Expr::Lit(syn::ExprLit {
                    lit: syn::Lit::Str(said),
                    ..
                }) = &pair.value
                {
                    reason = Some(said.value());
                }
            }
            // `cfg_attr(<predicate>, expect(...))`: the lift it stands for.
            syn::Meta::List(list)
                if list.path.is_ident("expect") || list.path.is_ident("allow") =>
            {
                if let Ok(inner) = list.parse_args_with(
                    syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated,
                ) && let Some(found) = lifted_in(&inner)
                {
                    return Some(found);
                }
            }
            _ => {}
        }
    }
    names_the_lint.then(|| reason.map_or(Said::Nothing, Said::Reason))
}

/// The file at `path`, read; or the finding that it cannot be.
fn read_file(path: &str, bytes: &[u8]) -> Result<Read, Finding> {
    let file = syntax::read(path, bytes, ID)?;
    let in_tests = crate::domains::in_crate(path).is_some_and(|krate| {
        krate.folder.ends_with("testkit")
            || ["tests/", "benches/", "examples/"]
                .iter()
                .any(|place| krate.within.starts_with(place))
            || krate.within.ends_with("/tests.rs")
    }) || path.starts_with("fuzz/");
    let mut reader = Reader {
        modules: Vec::new(),
        owners: Vec::new(),
        within: Vec::new(),
        tests: usize::from(in_tests),
        sequence: Vec::new(),
        read: Read {
            reading: owners::Reading::of(path, &file),
            ..Read::default()
        },
    };
    reader.visit_file(&file);
    Ok(reader.read)
}

/// A finding of the rule.
fn found(path: &str, (line, column): (usize, usize), message: String) -> Finding {
    Finding {
        path: path.to_owned(),
        line,
        column,
        rule: ID,
        message,
    }
}

/// Every place in `tree` that breaks C-STATE-1.
fn check(tree: &Tree) -> Vec<Finding> {
    let mut findings = acts_against_the_table(tree);
    let Some(bytes) = tree.file(owners::TABLE) else {
        findings.push(found(
            owners::TABLE,
            (0, 0),
            "is not there: the functions that change persistent state are granted by its rows"
                .to_owned(),
        ));
        return findings;
    };
    let (table, _) = owners::read(&String::from_utf8_lossy(bytes));
    let granted = granted(tree, &table, &mut findings);
    let mut lifts: BTreeMap<String, Read> = BTreeMap::new();
    for (path, other_rows) in &granted {
        let Some(bytes) = tree.file(path) else {
            continue;
        };
        match read_file(path, bytes) {
            Ok(read) => {
                classed(
                    (path, &linked(tree, path)),
                    &read,
                    other_rows,
                    &mut findings,
                );
                lifts.insert(path.clone(), read);
            }
            Err(unread) => findings.push(unread),
        }
    }
    declared(tree, &lifts, &mut findings);
    let rows = tree
        .file(LIST)
        .map_or_default(|bytes| rows(bytes, &mut findings));
    debts(&rows.calls, &lifts, &mut findings);
    let settled = settled(tree, &mut findings);
    texts(tree, &rows.texts, &settled, &mut findings);
    findings
}

/// Each file a row of [`CHANGES`] grants, with the paths of the other
/// `method` rows that grant it; a function of [`CHANGES`] with no row, and
/// a row that grants a function by this rule's reason that is none of
/// [`CHANGES`], each a finding.
fn granted(
    tree: &Tree,
    table: &owners::Table,
    findings: &mut Vec<Finding>,
) -> BTreeMap<String, Vec<Vec<String>>> {
    let mut files: BTreeMap<String, Vec<Vec<String>>> = BTreeMap::new();
    let owners_of = |row: &owners::Row| -> Vec<String> {
        let mut named = Vec::new();
        for owner in &row.owners {
            match owner.split_once(':') {
                Some((list, column))
                    if list
                        .rsplit_once('.')
                        .is_some_and(|(_, extension)| extension == "tsv") =>
                {
                    if let Some(text) = tree.file(list) {
                        named.extend(
                            crate::lists::column(&String::from_utf8_lossy(text), column)
                                .unwrap_or_default()
                                .into_iter()
                                .map(|(_, file)| file),
                        );
                    }
                }
                _ => named.push(owner.clone()),
            }
        }
        named
    };
    for change in CHANGES {
        match table
            .rows
            .iter()
            .find(|row| row.kind == owners::Kind::Method && row.item == *change)
        {
            Some(row) => {
                for file in owners_of(row) {
                    files.entry(file).or_default();
                }
            }
            None => findings.push(found(
                owners::TABLE,
                (0, 0),
                format!(
                    "has no `method` row of {change}, which changes persistent state: it is \
                     granted by its class (\u{a7}3, \"A state is set once\")"
                ),
            )),
        }
    }
    for row in table
        .rows
        .iter()
        .filter(|row| row.kind == owners::Kind::Method && !CHANGES.contains(&row.item.as_str()))
    {
        if row.reason.contains(ID) {
            findings.push(found(
                owners::TABLE,
                (row.line, 0),
                format!(
                    "grants {} by {ID}'s reason, and it is none of the functions the rule \
                     classes the lifts of: add it to atomos_conformance::state::CHANGES, or a \
                     lift of it says no class",
                    row.item
                ),
            ));
        }
        for file in owners_of(row) {
            if let Some(others) = files.get_mut(&file) {
                others.push(row.item.split("::").map(str::to_owned).collect());
            }
        }
    }
    files
}

/// Whether `named` names the function `row`: a path by the file's
/// imports, as the owner table's rule reads it; a method called on a value
/// by its name, where the row's is a type's method of the standard library
/// or of a crate in `linked` -- the file's own crate and those it links --
/// as Clippy resolves a row only where its crate is a dependency
/// (`where-depended`): `.create(true)` of `OpenOptions` names no pool's
/// creation in a crate that cannot call one.
fn names(
    named: &Named,
    row: &[String],
    reading: &owners::Reading,
    linked: &BTreeSet<String>,
) -> bool {
    match named {
        Named::Path(words) => reading.names(words, row),
        Named::Method(method) => {
            row.len() > 1
                && row[row.len() - 2].starts_with(|first: char| first.is_ascii_uppercase())
                && row.last() == Some(method)
                && row
                    .first()
                    .is_some_and(|first| first == "std" || linked.contains(first))
        }
    }
}

/// The crates whose items a file of `tree` at `path` may call, each by the
/// name its paths begin with: its own crate's and every crate its
/// manifest's `[dependencies]` names.
/// None for a file in no crate, or in one whose manifest is not there or
/// is not read: there only the standard library's rows are named so.
fn linked(tree: &Tree, path: &str) -> BTreeSet<String> {
    let read = crate::domains::in_crate(path)
        .and_then(|krate| tree.file(&format!("{}/Cargo.toml", krate.directory)))
        .and_then(|bytes| {
            atomos_cargo_workspace::manifest::read(&String::from_utf8_lossy(bytes)).ok()
        })
        .unwrap_or_default();
    read.name
        .iter()
        .chain(&read.linked)
        .map(|name| name.replace('-', "_"))
        .collect()
}

/// Every lift of the file at `path`, granted a row of [`CHANGES`] and the
/// rows `others`, held to begin its reason with a class.
fn classed(
    (path, linked): (&str, &BTreeSet<String>),
    read: &Read,
    others: &[Vec<String>],
    findings: &mut Vec<Finding>,
) {
    for lift in &read.lifts {
        if lift.reason.as_deref().and_then(Grant::of).is_some() {
            continue;
        }
        let paths = lift
            .named
            .as_ref()
            .or_else(|| read.paths.get(&lift.function));
        let changes: Vec<Vec<String>> = CHANGES
            .iter()
            .map(|change| change.split("::").map(str::to_owned).collect())
            .collect();
        let naming = |rows: &[Vec<String>]| {
            paths.is_some_and(|paths| {
                paths.iter().any(|named| {
                    rows.iter()
                        .any(|row| names(named, row, &read.reading, linked))
                })
            })
        };
        if !others.is_empty() && naming(others) && !naming(&changes) {
            continue;
        }
        findings.push(found(
            path,
            lift.place,
            format!(
                "lifts clippy::disallowed_methods in a file the owner table grants a change of \
                 persistent state, and its reason begins with no class: begin it with one of {} \
                 (\u{a7}3, \"A state is set once\")",
                classes()
            ),
        ));
    }
}

/// What a crate's manifest declares that the rule reads.
#[derive(Debug, Default)]
struct Facts {
    /// Whether it is a program's.
    program: bool,
    /// Whether its program is one only a test's image carries
    /// ([`atomos_programs::only_in_tests`]).
    only_in_tests: bool,
    /// Its acts, each by its word.
    acts: Vec<String>,
    /// Its changes, each by its word.
    changes: Vec<String>,
}

/// The crate's facts a manifest at `path` of `tree` declares.
fn facts(tree: &Tree, path: &str) -> Option<Facts> {
    let text = String::from_utf8_lossy(tree.file(path)?).into_owned();
    let manifest = atomos_cargo_workspace::manifest::read(&text).ok()?;
    let words = |key: &str| match manifest.program.get(key) {
        Some(atomos_cargo_workspace::manifest::Fact::Texts(words)) => words.clone(),
        _ => Vec::new(),
    };
    let program = manifest.program.contains_key("role");
    Some(Facts {
        program,
        only_in_tests: program
            && atomos_programs::only_in_tests()
                .iter()
                .any(|tested| manifest.name.as_deref() == Some(tested.package)),
        acts: words("acts"),
        changes: words("changes"),
    })
}

/// The finding of a test's breaker at `place` of `path`, in `krate`, no
/// program only a test's image carries.
fn unbroken(
    path: &str,
    place: (usize, usize),
    krate: Option<crate::domains::InCrate<'_>>,
) -> Finding {
    found(
        path,
        place,
        format!(
            "grants a test's breaker in {}, which is no program only a test's image carries \
             ({}): what a program a release ships changes is classed by who asks for it",
            krate.map_or(path, |krate| krate.directory),
            atomos_programs::only_in_tests()
                .map(|tested| tested.package)
                .join(", ")
        ),
    )
}

/// The grants of each program's code held to what its crate declares, both
/// ways; and a grant a crate must declare in a library's or a test's code,
/// a finding.
fn declared(tree: &Tree, lifts: &BTreeMap<String, Read>, findings: &mut Vec<Finding>) {
    let mut held: BTreeMap<String, (BTreeSet<String>, BTreeSet<String>)> = BTreeMap::new();
    for (path, read) in lifts {
        let krate = crate::domains::in_crate(path);
        let manifest = krate.map(|krate| format!("{}/Cargo.toml", krate.directory));
        let declares = manifest
            .as_deref()
            .and_then(|manifest| facts(tree, manifest))
            .unwrap_or_default();
        let program = declares.program;
        for lift in &read.lifts {
            let Some(grant) = lift.reason.as_deref().and_then(Grant::of) else {
                continue;
            };
            if grant == Grant::TestsBreaker && !declares.only_in_tests {
                findings.push(unbroken(path, lift.place, krate));
                continue;
            }
            if !grant.declared() {
                continue;
            }
            if lift.tests {
                findings.push(found(
                    path,
                    lift.place,
                    "grants a test's code an act, an applied configuration or a debt: what a \
                     test changes is its own making, `made here: `"
                        .to_owned(),
                ));
                continue;
            }
            let (true, Some(manifest)) = (program, manifest.as_ref()) else {
                findings.push(found(
                    path,
                    lift.place,
                    format!(
                        "grants an act, an applied configuration or a debt in {}, which \
                         declares no program: what a program does by itself is its own crate's, \
                         declared there",
                        krate.map_or(path.as_str(), |krate| krate.directory)
                    ),
                ));
                continue;
            };
            let entry = held.entry(manifest.clone()).or_default();
            match grant {
                Grant::Act(act) => {
                    entry.0.insert(act.word().to_owned());
                }
                _ => {
                    entry
                        .1
                        .extend(grant.change().map(|change| change.word().to_owned()));
                }
            }
        }
    }
    for (path, _) in tree
        .under(&["crates/"])
        .filter(|(path, _)| crate::domains::is_crate_manifest(path))
    {
        let Some(Facts { acts, changes, .. }) = facts(tree, path) else {
            continue;
        };
        let (granted_acts, granted_changes) = held.remove(path).unwrap_or_default();
        for (key, declared, granted) in [
            ("acts", acts, granted_acts),
            ("changes", changes, granted_changes),
        ] {
            let declared: BTreeSet<String> = declared.into_iter().collect();
            for word in declared.difference(&granted) {
                findings.push(found(
                    path,
                    (0, 0),
                    format!(
                        "declares `{word}` in its `{key}`, and no grant of its code outside its \
                         tests is of it: take it out, or it says what the code does not do"
                    ),
                ));
            }
            for word in granted.difference(&declared) {
                findings.push(found(
                    path,
                    (0, 0),
                    format!(
                        "its code outside its tests holds a grant of `{word}`, which its \
                         `[package.metadata.atomos]` does not declare in its `{key}`"
                    ),
                ));
            }
        }
    }
}

/// A row of the list of a call's debt.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Row {
    /// Its line, from one.
    line: usize,
    /// How many debts its function makes.
    sites: usize,
}

/// The rows of the list, each read by its kind.
#[derive(Debug, Default)]
struct Rows {
    /// A call's: by file and function.
    calls: BTreeMap<(String, String), Row>,
    /// A text's ([`Written`]): by its place, `<module>:<file>`, and what
    /// repairs, each with its line.
    texts: BTreeMap<(String, String), usize>,
}

/// Whether `place`, a row's first column, is a text's: `<module>:<file>`,
/// the file the module writes named from the root.
fn is_text(place: &str) -> bool {
    place
        .split_once(":/")
        .is_some_and(|(module, _)| !module.is_empty() && !module.contains('/'))
}

/// The list's rows; each row not of its form, a finding.
fn rows(bytes: &[u8], findings: &mut Vec<Finding>) -> Rows {
    let mut read = Rows::default();
    for (index, written) in String::from_utf8_lossy(bytes).lines().enumerate() {
        let line = index + 1;
        if written.is_empty() || written.starts_with('#') {
            continue;
        }
        let mut wrong = |why: &str| {
            findings.push(found(
                LIST,
                (line, 0),
                format!(
                    "{why}: a row is <place>, <what>, `sites: <n>` of the debts a call's \
                     function makes (none for a text's, `<module>:<file>`), `owner: <the \
                     carrier>`, `until: <YYYY-MM-DD>`, `row: M<milestone>.<item>` and what the \
                     repair is, by tabs"
                ),
            ));
        };
        let mut columns: Vec<&str> = written.split('\t').collect();
        let text = columns.first().copied().is_some_and(is_text);
        if text && columns.iter().any(|column| column.starts_with("sites: ")) {
            wrong("a count of debts in a text's row");
            continue;
        }
        // The owner's grant of a debt (`granted:`), which the lists' rule
        // reads, may stand before why.
        let width = if text { 6 } else { 7 };
        let granted = (columns.len() == width + 1).then(|| columns.remove(width - 1));
        if granted.is_some_and(|granted| !granted.starts_with("granted: ")) {
            wrong("a column between the roadmap row and why that is no grant");
            continue;
        }
        let (path, function, kept, owner, until, row, why) = match columns.as_slice() {
            [path, function, owner, until, row, why] if text => {
                (*path, *function, None, *owner, *until, *row, *why)
            }
            [path, function, kept, owner, until, row, why] if !text => {
                (*path, *function, Some(*kept), *owner, *until, *row, *why)
            }
            _ => {
                wrong("not each column");
                continue;
            }
        };
        let sites = kept.and_then(|kept| {
            kept.strip_prefix("sites: ").and_then(|written| {
                written
                    .parse::<usize>()
                    .ok()
                    .filter(|count| *count > 0 && count.to_string() == written)
            })
        });
        if !text && sites.is_none() {
            wrong("no count of debts");
            continue;
        }
        if owner
            .strip_prefix("owner: ")
            .is_none_or(|name| name.trim().is_empty())
        {
            wrong("no owner");
            continue;
        }
        if !until.starts_with("until: ") || !row.starts_with("row: ") {
            wrong("no last day or no roadmap row");
            continue;
        }
        if why.trim().is_empty() || path.is_empty() || function.is_empty() {
            wrong("an empty column");
            continue;
        }
        let key = (path.to_owned(), function.to_owned());
        if read.calls.contains_key(&key) || read.texts.contains_key(&key) {
            wrong("a second row of one function or one text");
            continue;
        }
        match sites {
            Some(sites) => {
                read.calls.insert(key, Row { line, sites });
            }
            None => {
                read.texts.insert(key, line);
            }
        }
    }
    read
}

/// The debts the code makes held to the list's rows, both ways.
fn debts(
    rows: &BTreeMap<(String, String), Row>,
    lifts: &BTreeMap<String, Read>,
    findings: &mut Vec<Finding>,
) {
    let mut made: BTreeMap<(String, String), (usize, (usize, usize))> = BTreeMap::new();
    for (path, read) in lifts {
        for lift in read.lifts.iter().filter(|lift| {
            !lift.tests && lift.reason.as_deref().and_then(Grant::of) == Some(Grant::Debt)
        }) {
            made.entry((path.clone(), lift.function.clone()))
                .and_modify(|(count, _)| *count += 1)
                .or_insert((1, lift.place));
        }
    }
    for ((path, function), (count, place)) in &made {
        match rows.get(&(path.clone(), function.clone())) {
            Some(row) if row.sites == *count => {}
            Some(row) => findings.push(found(
                LIST,
                (row.line, 0),
                format!(
                    "{path} {function}: the row says {} debt(s), the code makes {count}",
                    row.sites
                ),
            )),
            None => findings.push(found(
                path,
                *place,
                format!(
                    "{function} makes {count} debt(s) of {LIST}, which has no row for it: set the \
                     state where it arises instead, or the row is the owner's to grant"
                ),
            )),
        }
    }
    for ((path, function), row) in rows {
        if !made.contains_key(&(path.clone(), function.clone())) {
            findings.push(found(
                LIST,
                (row.line, 0),
                format!("{path} {function} makes no debt: the row is paid, take it out"),
            ));
        }
    }
}

/// Where the modules' golden copies lie: what each module writes, for each
/// case, a file at a time under a line `== <path>  <kind>, <mode>, <owner>`.
const GOLDENS: &str = "crates/atomos-modules/tests/golden/";

/// The directories systemd-tmpfiles reads a module's lines from.
const TMPFILES: [&str; 2] = ["/etc/tmpfiles.d/", "/usr/lib/tmpfiles.d/"];

/// The places that do not outlast a run of the machine, made anew as it
/// starts: a tmpfiles.d(5) line there sets nothing that is kept.
const VOLATILE: [&str; 5] = ["/run/", "/tmp/", "/dev/", "/proc/", "/sys/"];

/// The directive by which systemd makes a unit's state directory again
/// where it is missing and gives it the unit's user and mode at every
/// start (systemd.exec(5)).
const STATE_DIRECTORY: &str = "StateDirectory=";

/// What a row names a unit's run of systemd-tmpfiles(8) at its every start
/// by, where a line of the configuration it runs sets what it finds again
/// ([`creates`]).
const CREATES: &str = "systemd-tmpfiles --create";

/// What [`SETTLED`] says the line holds already.
#[derive(Debug, Default)]
struct Settled {
    /// The files a member of the typed register of debts covers, absolute.
    files: BTreeSet<String>,
    /// The state directories kept nowhere, as `StateDirectory=` names one.
    rebuilt: BTreeSet<String>,
}

/// What [`SETTLED`] says: a row of a file, `debt: <member>` beside it, or
/// of a directory, `rebuilt` beside it; a row of neither form, a finding.
fn settled(tree: &Tree, findings: &mut Vec<Finding>) -> Settled {
    let mut settled = Settled::default();
    let Some(bytes) = tree.file(SETTLED) else {
        return settled;
    };
    for (index, written) in String::from_utf8_lossy(bytes).lines().enumerate() {
        if written.is_empty() || written.starts_with('#') {
            continue;
        }
        let mut fields = written.split('\t');
        match (fields.next(), fields.next()) {
            (Some(file), Some(debt)) if file.starts_with('/') && debt.starts_with("debt: ") => {
                settled.files.insert(file.to_owned());
            }
            (Some(directory), Some("rebuilt")) if !directory.starts_with('/') => {
                settled.rebuilt.insert(directory.to_owned());
            }
            _ => findings.push(found(
                SETTLED,
                (index + 1, 0),
                "is neither a file a typed debt covers (`debt: <member>`) nor a directory kept \
                 nowhere (`rebuilt`): write the list again from atomos-config's test"
                    .to_owned(),
            )),
        }
    }
    settled
}

/// A file a module writes, as its goldens hold it.
#[derive(Debug, Clone)]
struct Written {
    /// The golden copy that holds it, and the line of its head there.
    golden: (String, usize),
    /// Its text.
    text: String,
}

/// Every file each module writes, by the module and the file, as each case
/// of its goldens holds it.
fn written(tree: &Tree) -> BTreeMap<(String, String), Vec<Written>> {
    let mut files: BTreeMap<(String, String), Vec<Written>> = BTreeMap::new();
    for (path, bytes) in tree.under(&[GOLDENS]) {
        let Some((module, _)) = path
            .strip_prefix(GOLDENS)
            .and_then(|case| case.split_once('/'))
        else {
            continue;
        };
        let mut file: Option<(String, Written)> = None;
        for (index, line) in String::from_utf8_lossy(bytes).lines().enumerate() {
            if let Some(head) = line.strip_prefix("== ") {
                take_in(&mut files, module, file.take());
                let named = head.split_once("  ").map_or(head, |(named, _)| named);
                file = Some((
                    named.to_owned(),
                    Written {
                        golden: (path.to_owned(), index + 1),
                        text: String::new(),
                    },
                ));
            } else if let Some((_, written)) = file.as_mut() {
                written.text.push_str(line);
                written.text.push('\n');
            }
        }
        take_in(&mut files, module, file);
    }
    files
}

/// `file`, where there is one, taken into `files` as one of `module`'s.
fn take_in(
    files: &mut BTreeMap<(String, String), Vec<Written>>,
    module: &str,
    file: Option<(String, Written)>,
) {
    if let Some((named, written)) = file {
        files
            .entry((module.to_owned(), named))
            .or_default()
            .push(written);
    }
}

/// The repairs at every start `text`, the file `file` a module writes,
/// makes as text, each by what a row names it with: the type of a
/// tmpfiles.d(5) line on a persistent place, a unit's [`STATE_DIRECTORY`]
/// naming a place the state model keeps -- none that `settled` says the
/// line holds already: a file of a typed debt's, a directory kept nowhere.
fn repairs(file: &str, text: &str, settled: &Settled) -> BTreeSet<String> {
    let mut made = BTreeSet::new();
    if settled.files.contains(file) {
        return made;
    }
    let tmpfiles = TMPFILES.iter().any(|directory| file.starts_with(directory));
    for line in text.lines() {
        if tmpfiles {
            let mut fields = line.split_whitespace();
            if let (Some(kind), Some(place)) = (fields.next(), fields.next())
                && !kind.starts_with('#')
                && !VOLATILE.iter().any(|volatile| place.starts_with(volatile))
            {
                made.insert(kind.chars().take(1).collect());
            }
        } else if file.contains("/systemd/")
            && let Some(directories) = line.strip_prefix(STATE_DIRECTORY)
            // `name:link` names its link as well; the place is the name's.
            && directories.split_whitespace().any(|directory| {
                !settled
                    .rebuilt
                    .contains(directory.split(':').next().unwrap_or(directory))
            })
        {
            made.insert(STATE_DIRECTORY.to_owned());
        }
    }
    made
}

/// Whether the unit `text` runs systemd-tmpfiles(8) to create as it
/// starts -- `ExecStart=`, `ExecStartPre=`, `ExecStartPost=` -- over a
/// configuration, read by its path from `configured`, a line of which sets
/// what it finds again ([`sets`]).
fn creates(text: &str, configured: &dyn Fn(&str) -> Option<String>) -> bool {
    text.lines().any(|line| {
        let Some((key, command)) = line.split_once('=') else {
            return false;
        };
        let mut words = command.split_whitespace();
        let program = words
            .next()
            .unwrap_or_default()
            .trim_start_matches(['-', '@', ':', '+', '!']);
        let words: Vec<&str> = words.collect();
        key.starts_with("ExecStart")
            && program.rsplit('/').next() == Some("systemd-tmpfiles")
            && words.contains(&"--create")
            && words
                .iter()
                .filter(|word| !word.starts_with('-'))
                .any(|path| configured(path).is_some_and(|lines| lines.lines().any(sets)))
    })
}

/// Whether the tmpfiles.d(5) `line` sets a mode, a user or a group on a
/// place that outlives a start whether the place is there or not: one of
/// the three written without the `:` by which systemd, since 256, gives it
/// to a place it creates alone, leaving one there as it is.
fn sets(line: &str) -> bool {
    let fields: Vec<&str> = line.split_whitespace().collect();
    fields.len() > 2
        && !fields[0].starts_with('#')
        && !VOLATILE
            .iter()
            .any(|volatile| fields[1].starts_with(volatile))
        && fields[2..fields.len().min(5)]
            .iter()
            .any(|field| *field != "-" && !field.starts_with(':'))
}

/// Whether `file` is one the place `pattern` names: the same path, or one
/// its one `*` stands for a part of (a unit's instance, a person's service).
fn matches(pattern: &str, file: &str) -> bool {
    match pattern.split_once('*') {
        Some((before, after)) => {
            file.len() >= before.len() + after.len()
                && file.starts_with(before)
                && file.ends_with(after)
        }
        None => pattern == file,
    }
}

/// Whether the row of the place `pattern` naming `what` stands for the
/// repair a file holds: for a repair the rule reads (a tmpfiles.d line's
/// type, [`STATE_DIRECTORY`]), the one it makes; for a shell's command,
/// its words in the file's text.
fn holds(file: &str, text: &str, what: &str, settled: &Settled) -> bool {
    let made = repairs(file, text, settled);
    made.contains(what) || (made.is_empty() && what.contains(' ') && text.contains(what))
}

/// The repairs the modules write as text held to the list's rows of a
/// text, both ways: each a tmpfiles.d(5) line on a persistent place or a
/// unit's [`STATE_DIRECTORY`] in a module's goldens has its row, and each
/// row its repair in a file of its module's goldens.
fn texts(
    tree: &Tree,
    rows: &BTreeMap<(String, String), usize>,
    settled: &Settled,
    findings: &mut Vec<Finding>,
) {
    let files = written(tree);
    let covered = |module: &str, file: &str, what: &str| {
        rows.keys().any(|(place, named)| {
            named == what
                && place
                    .split_once(':')
                    .is_some_and(|(of, pattern)| of == module && matches(pattern, file))
        })
    };
    // A file of the same case of a module's goldens, by its path.
    let configured = |golden: &str, path: &str| {
        files
            .iter()
            .filter(|((_, named), _)| named == path)
            .flat_map(|(_, cases)| cases)
            .find(|case| case.golden.0 == golden)
            .map(|case| case.text.clone())
    };
    for ((module, file), cases) in &files {
        let mut said = BTreeSet::new();
        for case in cases {
            let mut made = repairs(file, &case.text, settled);
            if file.contains("/systemd/")
                && creates(&case.text, &|path| configured(&case.golden.0, path))
            {
                made.insert(CREATES.to_owned());
            }
            for what in made {
                if covered(module, file, &what) || !said.insert(what.clone()) {
                    continue;
                }
                findings.push(found(
                    &case.golden.0,
                    (case.golden.1, 0),
                    format!(
                        "{module} writes {file}, which repairs at every start ({what}) what \
                         persists, and {LIST} has no row of it: set the state where it arises \
                         instead, or the row `{module}:{file}`, `{what}` is the owner's to grant"
                    ),
                ));
            }
        }
    }
    for ((place, what), line) in rows {
        // A text's place is `<module>:<file>` (`is_text`).
        let (module, pattern) = place.split_once(':').unwrap_or_default();
        let held = files.iter().any(|((of, file), cases)| {
            of == module
                && matches(pattern, file)
                && cases
                    .iter()
                    .any(|case| holds(file, &case.text, what, settled))
        });
        if !held {
            findings.push(found(
                LIST,
                (*line, 0),
                format!(
                    "{place} {what}: no golden copy of the module {module} writes it so: the row \
                     is paid, take it out"
                ),
            ));
        }
    }
}

/// The book's table "What runs by itself" held to the act list, both ways.
fn acts_against_the_table(tree: &Tree) -> Vec<Finding> {
    let Some(bytes) = tree.file(BOOK) else {
        return vec![found(
            BOOK,
            (0, 0),
            "is not there: its table \"What runs by itself\" is the owner's list of acts"
                .to_owned(),
        )];
    };
    let text = String::from_utf8_lossy(bytes);
    let mut lines = text.lines().enumerate();
    let in_section = lines
        .by_ref()
        .find(|(_, line)| line.starts_with(SECTION))
        .is_some();
    let head = in_section
        .then(|| lines.by_ref().find(|(_, line)| *line == HEAD))
        .flatten();
    let Some((head, _)) = head else {
        return vec![found(
            BOOK,
            (0, 0),
            format!("holds no table headed {HEAD:?} in \u{a7}11e: the owner's list of acts"),
        )];
    };
    let mut findings = Vec::new();
    let mut matched = BTreeSet::new();
    for (index, line) in lines.skip(1).take_while(|(_, line)| line.starts_with('|')) {
        let cells: Vec<&str> = line.trim_matches('|').split(" | ").map(str::trim).collect();
        let [act_said, decided] = cells.as_slice() else {
            findings.push(found(
                BOOK,
                (index + 1, 0),
                "is a row of the table of acts that is not two columns".to_owned(),
            ));
            continue;
        };
        match Act::ALL.into_iter().find(|act| act.said() == *act_said) {
            Some(act) => {
                if !matched.insert(act) {
                    findings.push(found(
                        BOOK,
                        (index + 1, 0),
                        format!("is a second row of the act {}", act.word()),
                    ));
                }
                for decision in act.decisions() {
                    if !decided.contains(decision) {
                        findings.push(found(
                            BOOK,
                            (index + 1, 0),
                            format!(
                                "is the row of the act {}, whose decision {decision} its second \
                                 column does not name",
                                act.word()
                            ),
                        ));
                    }
                }
            }
            None => findings.push(found(
                BOOK,
                (index + 1, 0),
                format!(
                    "is a row of the owner's acts that no act of atomos_programs::Act says: \
                     {act_said:?} -- an act is added to both, with his decision"
                ),
            )),
        }
    }
    for act in Act::ALL.into_iter().filter(|act| !matched.contains(act)) {
        findings.push(found(
            BOOK,
            (head + 1, 0),
            format!(
                "has no row of the act {}, which atomos_programs::Act holds: {:?}",
                act.word(),
                act.said()
            ),
        ));
    }
    findings
}

/// The book's table of acts, as a case writes it: every act's row.
const TABLE: &str = "# The book\n\n## \u{a7}11e Departures\n\n\
     | What runs by itself | Decided |\n\
     | --- | --- |\n\
     | ZFS heals a block from its second copy | 04:23, D-20261223-0423-2 |\n\
     | A hot spare the project names is taken into use, and reported | 04:23, \
     D-20261223-0423-2; 05:21, D-20261223-0521 |\n\
     | A staged update is applied, and rolled back after a start that failed | 04:23, \
     D-20261223-0423-2 |\n\
     | The boot partition heals itself, by one proper and thoroughly tested method, and every \
     healing is reported | 04:28, D-20261223-0428 |\n\
     | \"A virtual machine's disk repairs small damage by itself at start and logs it\" | 07:00, \
     D-20261223-0700 |\n\
     | A restart restores the network's plan after a change by hand, which needs an \
     administrator's rights and is allowed; nothing watches in between to restore it, and \
     whether watching is worth it is being evaluated | 06:59, D-20261223-0659-5 |\n\n\
     After it.\n";

/// The owner table of a case: every function of [`CHANGES`] granted to
/// `crates/a/src/lib.rs` -- a mode to the test daemon's `crates/t/src/lib.rs`
/// too, the binding's to none --, and a pause granted to the same file.
const OWNERS: &str = "method\tstd::fs::set_permissions\tcrates/a/src/lib.rs,crates/t/src/lib.rs\t\
     everywhere\tchanges a mode\n\
     method\tstd::fs::File::set_permissions\tcrates/a/src/lib.rs\teverywhere\tchanges a mode\n\
     method\tstd::os::unix::fs::chown\tcrates/a/src/lib.rs\teverywhere\tchanges an owner\n\
     method\tstd::os::unix::fs::fchown\tcrates/a/src/lib.rs\teverywhere\tchanges an owner\n\
     method\tstd::os::unix::fs::lchown\tcrates/a/src/lib.rs\teverywhere\tchanges an owner\n\
     method\tatomos_syscall::fs::setxattr\tcrates/a/src/lib.rs\twhere-depended\tchanges an \
     attribute\n\
     method\tatomos_syscall::fs::lsetxattr\tcrates/a/src/lib.rs\twhere-depended\tchanges an \
     attribute\n\
     method\tatomos_syscall::fs::removexattr\tcrates/a/src/lib.rs\twhere-depended\tchanges an \
     attribute\n\
     method\tatomos_syscall::fs::lremovexattr\tcrates/a/src/lib.rs\twhere-depended\tchanges \
     an attribute\n\
     method\tatomos_zfs::Zfs::create\t-\twhere-depended\tmakes a pool\n\
     method\tatomos_zfs::Zfs::make\t-\twhere-depended\tmakes a dataset\n\
     method\tatomos_zfs::dataset::Dataset::set\t-\twhere-depended\tsets a property\n\
     method\tatomos_zfs::pool::Pool::scrub\t-\twhere-depended\theals\n\
     method\tatomos_zfs::Zfs::allow\t-\twhere-depended\tdelegates\n\
     method\tatomos_zfs::Zfs::hold\t-\twhere-depended\tholds\n\
     method\tatomos_zfs::Zfs::release\t-\twhere-depended\treleases\n\
     method\tatomos_zfs::Zfs::destroy_snapshot\t-\twhere-depended\tdestroys\n\
     method\tatomos_zfs::Zfs::destroy_bookmark\t-\twhere-depended\tdestroys\n\
     method\tatomos_zfs::Zfs::rename\t-\twhere-depended\trenames\n\
     method\tatomos_zfs::pool::Pool::attach\t-\twhere-depended\tattaches\n\
     method\tatomos_zfs::pool::Pool::replace\t-\twhere-depended\treplaces\n\
     method\tatomos_zfs::pool::Pool::detach\t-\twhere-depended\tdetaches\n\
     method\tatomos_zfs::pool::Pool::online\t-\twhere-depended\tbrings online\n\
     method\tatomos_zfs::pool::Pool::offline\t-\twhere-depended\ttakes offline\n\
     method\tstd::thread::sleep\tcrates/a/src/lib.rs\teverywhere\twaits\n";

/// A program's crate that declares an act and both changes.
const PROGRAM: &str = "[package]\nname = \"atomos-a\"\n\n[package.metadata.atomos]\n\
     role = \"service\"\nacts = [\"staged-update\"]\n\
     changes = [\"applied-configuration\", \"debt\"]\n";

/// A library's crate.
const LIBRARY: &str = "[package]\nname = \"atomos-a\"\n";

/// A program's code with a grant of every class, a pause beside them -- in
/// a function of its own, and beside a change its own lift grants -- and a
/// test's own change.
const CODE: &str = "fn made() {\n    #[expect(clippy::disallowed_methods, reason = \"made here: \
     just made\")]\n    std::fs::set_permissions(P, M);\n}\n\
     fn applied() {\n    #[expect(clippy::disallowed_methods, reason = \"applied configuration: \
     once a change\")]\n    std::fs::set_permissions(P, M);\n}\n\
     fn updated() {\n    #[expect(clippy::disallowed_methods, reason = \"act staged-update: \
     the update's\")]\n    std::fs::set_permissions(P, M);\n}\n\
     fn repaired() {\n    #[expect(clippy::disallowed_methods, reason = \"debt (ci/repairs.tsv): \
     again\")]\n    std::fs::set_permissions(P, M);\n}\n\
     fn waits() {\n    #[expect(clippy::disallowed_methods, reason = \"a backoff\")]\n    \
     std::thread::sleep(D);\n}\n\
     fn backs_off() {\n    #[expect(clippy::disallowed_methods, reason = \"a backoff\")]\n    \
     std::thread::sleep(D);\n    #[expect(clippy::disallowed_methods, reason = \"made here: \
     just made\")]\n    std::fs::set_permissions(P, M);\n}\n\
     #[cfg(test)]\nmod tests {\n    #[test]\n    fn closed() {\n        \
     #[expect(clippy::disallowed_methods, reason = \"made here: the test's\")]\n        \
     std::fs::set_permissions(P, M);\n    }\n}\n";

/// The list of a case: the one debt's row, and a row of each kind of
/// repair the module of [`GOLDEN`] writes as text.
const REPAIRS: &str = "# kind: exceptions\n# columns:\tplace\twhat\t[sites:]\t[owner:]\twhy\n\
     crates/a/src/lib.rs\trepaired\tsites: 1\towner: b\tuntil: 2027-01-15\trow: M1.1\tagain\n\
     m:/etc/tmpfiles.d/m.conf\td\towner: b\tuntil: 2027-01-31\trow: M1.1\tits owner again\n\
     m:/etc/systemd/system/m@*.service\tStateDirectory=\towner: b\tuntil: 2027-01-31\t\
     row: M1.1\tits state's owner again\n\
     m:/usr/lib/atomos/m\trm -rf\towner: b\tuntil: 2027-01-31\trow: M1.1\tmade again\n";

/// Where the module `m`'s golden copy of a case lies.
const GOLDEN_CASE: &str = "crates/atomos-modules/tests/golden/m/case.txt";

/// What the module `m` writes in a case: a tmpfiles.d line on a persistent
/// place beside one on a volatile place, a unit's instance that keeps its
/// state in `StateDirectory=`, and a shell's repair.
const GOLDEN: &str = "== /etc/tmpfiles.d/m.conf  file, 0644, 0:0\n\
     d /var/lib/m 0700 m m -\nd /run/m 0700 m m -\n\
     == /etc/systemd/system/m@one.service  file, 0644, 0:0\nStateDirectory=m\n\
     == /usr/lib/atomos/m  file, 0755, 0:0\n#!/bin/sh\nrm -rf -- /var/lib/m/x\n";

/// Where the module `n`'s golden copy of a case lies.
const GOLDEN_UNIT: &str = "crates/atomos-modules/tests/golden/n/case.txt";

/// What the module `n` writes in a case: a unit that runs
/// systemd-tmpfiles(8) as it starts over a configuration that gives a
/// place outside `/run` its mode and owner whether it is there or not. The
/// unit's line alone, as [`GOLDEN`]'s: the rule reads a unit's lines, not
/// its sections, and a section's header is the unit module's to write.
const CREATING: &str = "== /etc/n/places.conf  file, 0644, 0:0\n\
     d /home/n 0700 n n -\nd /run/n 0700 n n -\n\
     == /etc/systemd/system/n.service  file, 0644, 0:0\n\
     ExecStart=/usr/bin/systemd-tmpfiles --create /etc/n/places.conf\n";

/// [`CREATING`] with each mode, user and group given a place it creates
/// alone (`:`), and a comment.
const CREATED: &str = "== /etc/n/places.conf  file, 0644, 0:0\n# Its places.\n\
     d /home/n :0700 :n :n -\n\
     == /etc/systemd/system/n.service  file, 0644, 0:0\n\
     ExecStart=-/usr/bin/systemd-tmpfiles --create --prefix=/home/n /etc/n/places.conf\n";

/// Where the module `k`'s golden copy of a case lies.
const GOLDEN_SETTLED: &str = "crates/atomos-modules/tests/golden/k/case.txt";

/// What the module `k` writes in a case: a tmpfiles.d line on a persistent
/// place in a file a typed debt covers, and a unit whose state directory,
/// and its link, the state model keeps nowhere.
const SETTLING: &str = "== /etc/tmpfiles.d/k.conf  file, 0644, 0:0\n\
     d /var/lib/k 0700 k k -\n\
     == /etc/systemd/system/k.service  file, 0644, 0:0\nStateDirectory=k k:l\n";

/// What the line holds already of [`SETTLING`]'s repairs.
const SETTLED_LIST: &str = "# kind: data\n# columns:\tplace\tsettled\twhy\n\
     /etc/tmpfiles.d/k.conf\tdebt: K\tits own\nk\trebuilt\tnone kept\n";

/// The test daemon's crate: the one program only a test's image carries.
const TESTD: &str = "[package]\nname = \"atomos-testd\"\n\n[package.metadata.atomos]\n\
     role = \"service\"\n";

/// The test daemon's code: a mode it breaks on a test's order.
const BREAKER: &str = "fn f() {\n    #[expect(clippy::disallowed_methods, reason = \"a test's \
     breaker: a test asked\")]\n    std::fs::set_permissions(P, M);\n}\n";

/// C-STATE-1.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    paragraph: "\u{a7}3",
    holds: "every call that changes persistent state is granted by its class; a program's acts \
            and changes are what its crate declares, both ways, the acts the owner's table's; \
            every debt has its row of ci/repairs.tsv, and every row its debts; every repair a \
            module writes as text has its row, and every such row its repair",
    // Tables matched to the tree (decision 0279's classes): the act list
    // against the book, the declarations against the grants, the list of
    // repairs against the debts, each both ways.
    class: Class::Positive,
    reach: Reach::Tree,
    places: &[BOOK, owners::TABLE, LIST, SETTLED, "crates/", "fuzz/"],
    set: Set::Lint,
    reads: Reads::Rust,
    check,
    breakers: &[
        Case {
            name: "a change granted with no class",
            files: &[
                (BOOK, TABLE),
                (owners::TABLE, OWNERS),
                ("crates/a/Cargo.toml", LIBRARY),
                (
                    "crates/a/src/lib.rs",
                    "fn f() {\n    #[expect(clippy::disallowed_methods, reason = \"because\")]\n    \
                     std::fs::set_permissions(P, M);\n}\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a change under another name, in a macro, beside a pause",
            files: &[
                (BOOK, TABLE),
                (owners::TABLE, OWNERS),
                ("crates/a/Cargo.toml", LIBRARY),
                (
                    "crates/a/src/lib.rs",
                    "use std::fs::set_permissions as moded;\n\
                     fn f() {\n    #[expect(clippy::disallowed_methods, reason = \"a backoff\")]\n    \
                     std::thread::sleep(D);\n    \
                     #[expect(clippy::disallowed_methods, reason = \"a backoff too\")]\n    \
                     assert!(moded(P, M).is_ok());\n}\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "an act its program's crate does not declare",
            files: &[
                (BOOK, TABLE),
                (owners::TABLE, OWNERS),
                (
                    "crates/a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\n\n\
                  [package.metadata.atomos]\nrole = \"service\"\n",
                ),
                (
                    "crates/a/src/lib.rs",
                    "fn f() {\n    #[expect(clippy::disallowed_methods, reason = \"act hot-spare: \
                     the spare\")]\n    std::fs::set_permissions(P, M);\n}\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "an act declared that no grant holds",
            files: &[
                (BOOK, TABLE),
                (owners::TABLE, OWNERS),
                (
                    "crates/a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\n\n\
                  [package.metadata.atomos]\nrole = \"service\"\nacts = [\"hot-spare\"]\n",
                ),
                (
                    "crates/a/src/lib.rs",
                    "fn f() {\n    #[expect(clippy::disallowed_methods, reason = \"made here: \
                     new\")]\n    std::fs::set_permissions(P, M);\n}\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "an applied configuration in a library",
            files: &[
                (BOOK, TABLE),
                (owners::TABLE, OWNERS),
                ("crates/a/Cargo.toml", LIBRARY),
                (
                    "crates/a/src/lib.rs",
                    "fn f() {\n    #[expect(clippy::disallowed_methods, reason = \"applied \
                     configuration: once\")]\n    std::fs::set_permissions(P, M);\n}\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "an act in a test's code",
            files: &[
                (BOOK, TABLE),
                (owners::TABLE, OWNERS),
                (
                    "crates/a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\n\n\
                  [package.metadata.atomos]\nrole = \"service\"\n",
                ),
                (
                    "crates/a/src/lib.rs",
                    "#[cfg(test)]\nmod tests {\n    #[test]\n    fn f() {\n        \
                     #[expect(clippy::disallowed_methods, reason = \"act hot-spare: x\")]\n        \
                     std::fs::set_permissions(P, M);\n    }\n}\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a debt with no row, and a row whose function makes none",
            files: &[
                (BOOK, TABLE),
                (owners::TABLE, OWNERS),
                (
                    "crates/a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\n\n\
                  [package.metadata.atomos]\nrole = \"service\"\nchanges = [\"debt\"]\n",
                ),
                (
                    "crates/a/src/lib.rs",
                    "fn other() {\n    #[expect(clippy::disallowed_methods, reason = \"debt \
                     (ci/repairs.tsv): again\")]\n    std::fs::set_permissions(P, M);\n}\n",
                ),
                (LIST, REPAIRS),
            ],
            links: &[],
        },
        Case {
            name: "an act of the list the book's table lacks",
            files: &[
                (
                    BOOK,
                    "## \u{a7}11e Departures\n\n| What runs by itself | Decided |\n| --- | --- \
                  |\n| ZFS heals a block from its second copy | 04:23 |\n",
                ),
                (owners::TABLE, OWNERS),
            ],
            links: &[],
        },
        Case {
            name: "a row of the book's table no act says",
            files: &[
                (
                    BOOK,
                    "## \u{a7}11e Departures\n\n| What runs by itself | Decided |\n| --- | --- \
                  |\n| The disk is mended at every start | 04:23 |\n",
                ),
                (owners::TABLE, OWNERS),
            ],
            links: &[],
        },
        Case {
            name: "a test's breaker in a program a release ships",
            files: &[
                (BOOK, TABLE),
                (owners::TABLE, OWNERS),
                ("crates/a/Cargo.toml", LIBRARY),
                ("crates/a/src/lib.rs", BREAKER),
            ],
            links: &[],
        },
        Case {
            name: "a row of the owner table by the rule's reason that is none of its functions",
            files: &[
                (BOOK, TABLE),
                (
                    owners::TABLE,
                    "method\tstd::fs::rename\tcrates/a/src/lib.rs\teverywhere\tmoves a file \
                  (C-STATE-1)\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a module's repair written as text with no row",
            files: &[
                (BOOK, TABLE),
                (owners::TABLE, OWNERS),
                (
                    GOLDEN_CASE,
                    "== /etc/tmpfiles.d/m.conf  file, 0644, 0:0\nz /srv/m 0700 m m -\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a unit that sets its places' modes again at every start",
            files: &[
                (BOOK, TABLE),
                (owners::TABLE, OWNERS),
                (GOLDEN_UNIT, CREATING),
            ],
            links: &[],
        },
        Case {
            name: "a row of a repair its module writes no more",
            files: &[
                (BOOK, TABLE),
                (owners::TABLE, OWNERS),
                (
                    GOLDEN_CASE,
                    "== /etc/tmpfiles.d/m.conf  file, 0644, 0:0\nd /run/m 0700 m m -\n",
                ),
                (
                    LIST,
                    "# kind: exceptions\n# columns:\tplace\twhat\t[sites:]\t[owner:]\twhy\n\
                  m:/etc/tmpfiles.d/m.conf\td\towner: b\tuntil: 2027-01-31\trow: M1.1\tagain\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a row of a repair the line holds already",
            files: &[
                (BOOK, TABLE),
                (owners::TABLE, OWNERS),
                (GOLDEN_SETTLED, SETTLING),
                (SETTLED, SETTLED_LIST),
                (
                    LIST,
                    "# kind: exceptions\n# columns:\tplace\twhat\t[sites:]\t[owner:]\twhy\n\
                  k:/etc/systemd/system/k.service\tStateDirectory=\towner: b\t\
                  until: 2027-01-31\trow: M1.1\tagain\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a change of persistent state the owner table has no row of",
            files: &[
                (BOOK, TABLE),
                (
                    owners::TABLE,
                    "method\tstd::thread::sleep\tcrates/a/src/lib.rs\teverywhere\t\
                  waits\n",
                ),
            ],
            links: &[],
        },
    ],
    passers: &[Case {
        name: "a grant of every class, declared and listed, beside a pause, and each repair \
               written as text listed",
        files: &[
            (BOOK, TABLE),
            (owners::TABLE, OWNERS),
            ("crates/a/Cargo.toml", PROGRAM),
            ("crates/a/src/lib.rs", CODE),
            ("crates/t/Cargo.toml", TESTD),
            ("crates/t/src/lib.rs", BREAKER),
            (GOLDEN_CASE, GOLDEN),
            (GOLDEN_UNIT, CREATED),
            (GOLDEN_SETTLED, SETTLING),
            (SETTLED, SETTLED_LIST),
            (LIST, REPAIRS),
        ],
        links: &[],
    }],
};

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use super::{
        Act, BOOK, BREAKER, CODE, CREATED, GOLDEN, GOLDEN_CASE, GOLDEN_UNIT, Grant, LIST, OWNERS,
        PROGRAM, REPAIRS, SETTLED, Settled, TABLE, TESTD, Tree, acts_against_the_table, check,
        holds, matches, read_file, repairs, section, settled, written,
    };
    use crate::owners;

    /// The tree of the rule's passer, `changed` written over it.
    fn tree(changed: &[(&str, &str)]) -> Tree {
        let mut tree = Tree::new();
        for (path, text) in [
            (BOOK, TABLE),
            (owners::TABLE, OWNERS),
            ("crates/a/Cargo.toml", PROGRAM),
            ("crates/a/src/lib.rs", CODE),
            ("crates/t/Cargo.toml", TESTD),
            ("crates/t/src/lib.rs", BREAKER),
            (GOLDEN_CASE, GOLDEN),
            (GOLDEN_UNIT, CREATED),
            (LIST, REPAIRS),
        ]
        .into_iter()
        .chain(changed.iter().copied())
        {
            tree.insert(path, text);
        }
        tree
    }

    /// The messages of `tree`'s findings.
    fn said(tree: &Tree) -> Vec<String> {
        check(tree)
            .into_iter()
            .map(|finding| format!("{}:{} {}", finding.path, finding.line, finding.message))
            .collect()
    }

    /// Requirement: a row of the list of repairs is each of its columns in
    /// its form, the owner's grant beside them where it is given, and one
    /// row a function (\u{a7}3, "A state is set once"). Technique: equivalence
    /// partitioning -- a row of each form it can break. Oracle: the row's
    /// form as the list's head and the rule's finding say it.
    #[test]
    fn a_row_of_the_list_is_read_only_in_its_form() {
        let head = "# kind: exceptions\n# columns:\tplace\twhat\t[sites:]\t[owner:]\twhy\n";
        let row = "crates/a/src/lib.rs\trepaired\tsites: 1\towner: b\tuntil: 2027-01-15\trow: M1.1";
        for (written, says) in [
            ("crates/a/src/lib.rs\trepaired\tagain", "not each column"),
            (&format!("{row}\tgiven: Q-1\tagain") as &str, "no grant"),
            (
                "crates/a/src/lib.rs\trepaired\tsites: 01\towner: b\tuntil: x\trow: y\tagain",
                "no count of debts",
            ),
            (
                "crates/a/src/lib.rs\trepaired\tsites: 1\towner: \tuntil: x\trow: y\tagain",
                "no owner",
            ),
            (
                "crates/a/src/lib.rs\trepaired\tsites: 1\towner: b\tthe 15th\trow: y\tagain",
                "no last day",
            ),
            (&format!("{row}\t ") as &str, "an empty column"),
            (
                &format!("{row}\tagain\n{row}\tagain") as &str,
                "a second row of one function or one text",
            ),
            // A text's row has no count, and is no call's.
            (
                "m:/etc/tmpfiles.d/m.conf\td\tsites: 1\towner: b\tuntil: x\trow: y\tagain",
                "a count of debts in a text's row",
            ),
            (
                "crates/a/src/lib.rs\trepaired\towner: b\tuntil: x\trow: y\tagain",
                "not each column",
            ),
        ] {
            let list = format!("{head}{written}\n");
            let found = said(&tree(&[(LIST, &list)]));
            assert!(
                found.iter().any(|message| message.contains(says)),
                "{says}: {found:?}"
            );
        }
        // The owner's grant may stand before why, a call's and a text's.
        let mut texts = String::new();
        for (front, why) in REPAIRS
            .lines()
            .skip(3)
            .filter_map(|text| text.rsplit_once('\t'))
        {
            let _ = writeln!(texts, "{front}\tgranted: Q-1\t{why}");
        }
        let list = format!("{head}{row}\tgranted: Q-1\tagain\n{texts}");
        assert_eq!(said(&tree(&[(LIST, &list)])), Vec::<String>::new());
        // A row whose count is not the code's.
        let list = format!(
            "{head}{}\n",
            row.replace("sites: 1", "sites: 2") + "\tagain"
        );
        let found = said(&tree(&[(LIST, &list)]));
        assert!(
            found
                .iter()
                .any(|message| message.contains("the row says 2 debt(s), the code makes 1")),
            "{found:?}"
        );
    }

    /// Requirement: the book's table of acts is each act once, each row two
    /// columns (\u{a7}11e). Technique: equivalence partitioning -- no book, a
    /// row of three columns, an act's row twice. Oracle: the table's form.
    #[test]
    fn the_book_s_table_is_each_act_once_in_two_columns() {
        assert!(
            acts_against_the_table(&Tree::new())[0]
                .message
                .contains("is not there")
        );
        let section = section();
        let first = section.lines().nth(4).expect("a row");
        for (book, says) in [
            (format!("{section}| a | b | c |\n"), "not two columns"),
            (format!("{section}{first}\n"), "a second row of the act"),
        ] {
            let mut tree = Tree::new();
            tree.insert(BOOK, book);
            let found = acts_against_the_table(&tree);
            assert!(
                found.iter().any(|finding| finding.message.contains(says)),
                "{found:?}"
            );
        }
    }

    /// Requirement: every lift in a file granted a change of persistent
    /// state is read, however it is written -- by `cfg_attr`, with no
    /// reason, on a cast, an `unsafe` block or a closure, by a ledger's
    /// grant -- and a file or a manifest that does not read is said
    /// (\u{a7}3). Technique: equivalence partitioning of the forms. Oracle:
    /// the class each lift must say.
    #[test]
    fn every_form_of_a_lift_is_read() {
        let lifted = "fn f() {\n\
            #[cfg_attr(test, expect(clippy::disallowed_methods, reason = \"made here: x\"))]\n\
            std::fs::set_permissions(P, M);\n\
            #[expect(clippy::disallowed_methods)]\n    std::fs::set_permissions(P, M);\n\
            #[expect(clippy::disallowed_methods, reason = \"a cast\")]\n    \
            std::fs::set_permissions(P, M) as u8;\n\
            #[expect(clippy::disallowed_methods, reason = \"a block\")]\n    \
            unsafe { std::fs::set_permissions(P, M) };\n\
            #[expect(clippy::disallowed_methods, reason = \"a closure\")]\n    \
            || std::fs::set_permissions(P, M);\n\
            #[expect(clippy::disallowed_methods, reason = 1)]\n    std::fs::set_permissions(P, M);\n\
            #[cfg_attr(test, expect(dead_code))]\n    let _ = 1;\n\
            #[expect(clippy::disallowed_methods, reason = \"debt (ci/repairs.tsv): once\")]\n    \
            std::fs::set_permissions(P, M);\n\
            #[expect(clippy::disallowed_methods, reason = \"debt (ci/repairs.tsv): twice\")]\n    \
            std::fs::set_permissions(P, M);\n}\n";
        let read = read_file("crates/b/src/lib.rs", lifted.as_bytes()).expect("read");
        assert_eq!(read.lifts.len(), 8);
        assert_eq!(read.lifts[5].reason, None);
        assert_eq!(read.lifts[0].reason.as_deref(), Some("made here: x"));
        assert_eq!(read.lifts[1].reason, None);
        let owners = OWNERS.replace(
            "method\tstd::fs::set_permissions\tcrates/a/src/lib.rs",
            "method\tstd::fs::set_permissions\tcrates/a/src/lib.rs,ci/b.tsv:path,ci/none.tsv:path",
        );
        let ledger = "# kind: data\n# columns:\tpath\twhy\ncrates/b/src/lib.rs\tits\ncrates/c/src/lib.rs\tits\n";
        let found = said(&tree(&[
            (owners::TABLE, &owners),
            ("ci/b.tsv", ledger),
            ("crates/b/src/lib.rs", lifted),
            ("crates/c/src/lib.rs", "fn {"),
            ("crates/c/Cargo.toml", "[package"),
        ]));
        let unclassed = found
            .iter()
            .filter(|message| {
                message.starts_with("crates/b/src/lib.rs") && message.contains("no class")
            })
            .count();
        assert_eq!(unclassed, 5, "{found:?}");
        // Two debts of one function, on no row of the list.
        assert!(
            found
                .iter()
                .any(|message| message.contains("makes 2 debt(s)")),
            "{found:?}"
        );
        assert!(
            found
                .iter()
                .any(|message| message.starts_with("crates/c/src/lib.rs")),
            "{found:?}"
        );
        assert_eq!(Grant::MadeHere.change(), None);
    }

    /// Requirement: a method called on a value names a row of [`CHANGES`]
    /// by its name only in a file of a crate that is or links the row's
    /// crate, as Clippy resolves a `where-depended` row only there: a
    /// pause's lift over `.create(true)` of a file's options says no class
    /// in a crate that cannot make a pool (\u{a7}3, "A state is set once").
    /// Technique: equivalence partitioning -- the crate that links the
    /// binding and the one that does not. Oracle: Clippy's
    /// `disallowed-methods`, which resolves a method by its value's type.
    #[test]
    fn a_method_names_a_change_only_where_its_crate_is_linked() {
        let code = format!(
            "{CODE}fn opened() {{\n    #[expect(clippy::disallowed_methods, reason = \"a \
             backoff\")]\n    std::thread::sleep(options.create(true));\n}}\n"
        );
        let unclassed = |manifest: &str| {
            said(&tree(&[
                ("crates/a/Cargo.toml", manifest),
                ("crates/a/src/lib.rs", &code),
            ]))
            .into_iter()
            .filter(|message| message.contains("no class"))
            .count()
        };
        assert_eq!(unclassed(PROGRAM), 0);
        let linking = format!("{PROGRAM}\n[dependencies]\natomos-zfs = {{ workspace = true }}\n");
        assert_eq!(unclassed(&linking), 1);
    }

    /// Requirement: a repair at every start a module writes as text is read
    /// by its form -- a tmpfiles.d(5) line on a persistent place by its
    /// type, a unit's `StateDirectory=`, a shell's command by its words --
    /// from the module's goldens, and a row's place names the files its one
    /// `*` stands for a part of (\u{a7}3, "A state is set once").
    /// Technique: equivalence partitioning -- each form and each that is
    /// none, a place with and without its `*`. Oracle: tmpfiles.d(5)'s
    /// grammar and systemd.exec(5)'s `StateDirectory=`.
    #[test]
    fn a_repair_written_as_text_is_read_by_its_form() {
        let none = Settled::default();
        let tmpfiles = "# a comment\nd /var/lib/m 0700 m m -\nz! /srv/m 0700 m m -\n\
                        d /run/m 0700 m m -\nL /tmp/m - - - - /x\n\n";
        assert_eq!(
            repairs("/usr/lib/tmpfiles.d/m.conf", tmpfiles, &none),
            std::collections::BTreeSet::from(["d", "z"].map(str::to_owned))
        );
        assert!(repairs("/etc/m.conf", tmpfiles, &none).is_empty());
        let unit = "StateDirectory=m\n";
        assert_eq!(
            repairs("/usr/lib/systemd/user/m.service.d/m.conf", unit, &none),
            std::collections::BTreeSet::from(["StateDirectory=".to_owned()])
        );
        assert!(repairs("/etc/m/m.conf", unit, &none).is_empty());
        assert!(matches(
            "/etc/systemd/system/m@*.service",
            "/etc/systemd/system/m@one.service"
        ));
        assert!(!matches(
            "/etc/systemd/system/m@*.service",
            "/etc/systemd/system/m.service"
        ));
        assert!(!matches("/a*a", "/a"));
        assert!(matches("/usr/lib/atomos/m", "/usr/lib/atomos/m"));
        // A shell's command by its words, never a word alone, and never in
        // a file whose repairs the rule reads.
        let script = "#!/bin/sh\nzfs allow -u m create p\n";
        assert!(holds("/usr/lib/atomos/m", script, "zfs allow", &none));
        assert!(!holds("/usr/lib/atomos/m", script, "zfs", &none));
        assert!(!holds("/usr/lib/atomos/m", script, "rm -rf", &none));
        assert!(!holds(
            "/etc/tmpfiles.d/m.conf",
            "d /var/lib/m 0700 m m -\n",
            "0700 m",
            &none
        ));
        // Two cases of one module, and a file of another module.
        let mut tree = Tree::new();
        tree.insert(GOLDEN_CASE, GOLDEN);
        tree.insert(
            "crates/atomos-modules/tests/golden/m/other.txt",
            "== /etc/tmpfiles.d/m.conf  file, 0644, 0:0\nd /var/lib/n 0700 n n -\n",
        );
        tree.insert(
            "crates/atomos-modules/tests/golden/n/case.txt",
            "a line before every file\n== /usr/lib/atomos/n\n#!/bin/sh\n",
        );
        tree.insert(
            "crates/atomos-modules/tests/golden/loose.txt",
            "== /x  file\n",
        );
        let files = written(&tree);
        let keys: Vec<(&str, &str)> = files
            .keys()
            .map(|(module, file)| (module.as_str(), file.as_str()))
            .collect();
        assert_eq!(
            keys,
            [
                ("m", "/etc/systemd/system/m@one.service"),
                ("m", "/etc/tmpfiles.d/m.conf"),
                ("m", "/usr/lib/atomos/m"),
                ("n", "/usr/lib/atomos/n"),
            ]
        );
        let tmpfiles = &files[&("m".to_owned(), "/etc/tmpfiles.d/m.conf".to_owned())];
        assert_eq!(tmpfiles.len(), 2);
        assert_eq!(tmpfiles[0].golden, (GOLDEN_CASE.to_owned(), 1));
        assert_eq!(tmpfiles[1].text, "d /var/lib/n 0700 n n -\n");
        // Each finding once a module and a file, however many its cases;
        // a row of a module's repair in another module's file holds
        // nothing.
        let list = "# kind: exceptions\n# columns:\tplace\twhat\t[sites:]\t[owner:]\twhy\n\
                    n:/etc/tmpfiles.d/m.conf\td\towner: b\tuntil: 2027-01-31\trow: M1.1\tx\n\
                    crates/a/src/lib.rs\trepaired\tsites: 1\towner: b\tuntil: 2027-01-15\t\
                    row: M1.1\tagain\n";
        let found = said(&tree_of(&tree, list));
        let unlisted: Vec<&String> = found
            .iter()
            .filter(|message| message.contains("has no row of it"))
            .collect();
        assert_eq!(unlisted.len(), 2, "{found:?}");
        assert!(
            found
                .iter()
                .any(|message| message.contains("n:/etc/tmpfiles.d/m.conf d: no golden copy")),
            "{found:?}"
        );
    }

    /// Requirement: what the line holds already of a repair a module
    /// writes as text -- a file a typed debt covers, a state directory the
    /// state model keeps nowhere -- needs no row, and a row of it none of
    /// its repairs (\u{a7}3, "A state is set once"). Technique: equivalence
    /// partitioning -- each kind of row, a row of neither, a directory kept
    /// beside one kept nowhere. Oracle: the list's form as its generator
    /// writes it.
    #[test]
    fn what_the_line_holds_already_of_a_repair_needs_no_row() {
        let mut findings = Vec::new();
        let mut tree = Tree::new();
        tree.insert(
            SETTLED,
            "# kind: data\n/usr/lib/tmpfiles.d/m.conf\tdebt: M\tits own\nm\trebuilt\tnone kept\n\
             n\tkept\tx\n/n\trebuilt\tx\nm\tdebt: M\tx\n",
        );
        let settled = settled(&tree, &mut findings);
        let lines: Vec<(usize, &str)> = findings
            .iter()
            .map(|finding| (finding.line, finding.path.as_str()))
            .collect();
        assert_eq!(lines, [(4, SETTLED), (5, SETTLED), (6, SETTLED)]);
        assert!(
            repairs(
                "/usr/lib/tmpfiles.d/m.conf",
                "d /var/lib/m 0700 m m -\n",
                &settled
            )
            .is_empty()
        );
        assert!(
            repairs(
                "/etc/systemd/system/m.service",
                "StateDirectory=m:l\n",
                &settled
            )
            .is_empty()
        );
        assert_eq!(
            repairs(
                "/etc/systemd/system/m.service",
                "StateDirectory=m n\n",
                &settled
            ),
            std::collections::BTreeSet::from(["StateDirectory=".to_owned()])
        );
        assert!(!holds(
            "/etc/systemd/system/m.service",
            "StateDirectory=m\n",
            "StateDirectory=",
            &settled
        ));
    }

    /// The tree of the rule's passer with the goldens of `goldens` and the
    /// list `list` in place of the passer's.
    fn tree_of(goldens: &Tree, list: &str) -> Tree {
        let mut tree = tree(&[(LIST, list)]);
        for (path, bytes) in goldens.under(&[""]) {
            tree.insert(path, bytes);
        }
        tree
    }

    /// Requirement: a grant's reason begins with one closed class and says
    /// why after it (§3, "A state is set once"). Technique: equivalence
    /// partitioning -- each class, an act of the list and one of none, a
    /// class with nothing after it, and a reason of no class. Oracle: the
    /// classes as CONTRIBUTING §3 lists them.
    #[test]
    fn a_reason_is_read_as_its_class_only_where_it_says_why_after_it() {
        for (reason, grant) in [
            ("made here: just made", Some(Grant::MadeHere)),
            (
                "act self-healing: a scrub",
                Some(Grant::Act(Act::SelfHealing)),
            ),
            ("a person's command: atomos x", Some(Grant::PersonsCommand)),
            ("a test's breaker: a test asked", Some(Grant::TestsBreaker)),
            ("the image's tree: laid", Some(Grant::ImagesTree)),
            ("applied configuration: once", Some(Grant::Applied)),
            ("debt (ci/repairs.tsv): again", Some(Grant::Debt)),
            ("act repair: again", None),
            ("act self-healing a scrub", None),
            ("made here: ", None),
            ("made here", None),
            ("because", None),
        ] {
            assert_eq!(Grant::of(reason), grant, "{reason}");
        }
    }

    /// Requirement: the rule's own table of acts is the book's (the case's
    /// passer holds it). Technique: equivalence with the repository's book.
    /// Oracle: CONTRIBUTING.md's table, as this crate's book reads it.
    #[test]
    fn the_book_s_table_of_acts_is_every_act_s() {
        let book = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../CONTRIBUTING.md"
        ))
        .expect("the book");
        let mut tree = Tree::new();
        tree.insert(BOOK, book);
        assert_eq!(acts_against_the_table(&tree), Vec::new());
        // The section a test's index is made with is the book's in form.
        let mut tree = Tree::new();
        tree.insert(BOOK, section().into_bytes());
        assert_eq!(acts_against_the_table(&tree), Vec::new());
    }
}
