// SPDX-License-Identifier: Apache-2.0

//! Each lift of `clippy::disallowed_methods` in a file, one by one: its
//! place, its reason, the function it stands in, whether it is a test's,
//! and what it stands on -- the paths and methods named on the item, the
//! statement, the expression or the arm that carries it.
//!
//! Where [`super::lifted`] asks what a file's lifts cover together, the
//! rules that hold a lift's reason to a closed class ask it of each lift:
//! a reason says why the one call under it is kept, so the call is read
//! from what the lift stands on, never from the file. C-TEST-44 and
//! C-CODE-44 (`crate::pauses`) read their pauses so; a path is read through
//! the file's imports as the owner table's rule reads it
//! ([`super::Reading`]), a macro's tokens alike.
//!
//! A test's code is a crate's `tests/`, `benches/` or `examples/`, as the
//! test code's rules place them, a test kit's (a crate whose folder's name
//! ends in `testkit`), a module file `tests.rs`, and whatever stands under
//! `#[test]` or `#[cfg(test)]` (`syntax::is_test`).
//!
//! What it cannot see, said: a method called on a value -- `.set(..)` -- is
//! named by its name alone, its type Clippy's to resolve. An attribute
//! written in a macro's tokens is read as a lift standing on the tokens
//! after it up to the next `;` among them -- before a function the macro
//! writes out, to the tokens' end. A lift on an expression the reader does
//! not follow (a closure's, a field's) stands on its function's names and
//! claims none of them from a lift around it. A lift on a call of a macro
//! the file defines by `macro_rules!` stands on what each of its
//! definitions names, too, as Clippy reads the code the call writes out --
//! every arm's, and the macros those call, wherever in the file they are
//! defined. Each errs towards reading too much, never too little: a pause
//! it reads too widely is asked a class it has, never let through without
//! one.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use syn::visit::Visit;

use super::Reading;
use crate::{Finding, syntax};

/// The lint whose lifts are read.
const LINT: &str = "disallowed_methods";

/// A lift of `clippy::disallowed_methods`, as a file writes it.
#[derive(Debug, Clone)]
pub(crate) struct Lift {
    /// Its line and column.
    pub(crate) place: (usize, usize),
    /// Its reason, where it gives one as a literal.
    pub(crate) reason: Option<String>,
    /// The function it stands in, named by its place in its file -- its
    /// inline modules, its type (`<Type as Trait>` in a trait's
    /// implementation) and, inside another function, that one's name;
    /// empty outside every function.
    pub(crate) function: String,
    /// Whether it is the function's own attribute, standing on all of it.
    pub(crate) on_function: bool,
    /// Whether it is written in a macro's tokens, standing on what the
    /// tokens hold up to the next `;` among them.
    pub(crate) in_tokens: bool,
    /// What it stands on names, where it stands on an item, a statement or
    /// an arm the reader follows; else none, and its function's names stand
    /// for it.
    named: Option<BTreeSet<Named>>,
    /// Whether it stands in a test's code.
    pub(crate) tests: bool,
}

/// A name a file's code calls or writes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Named {
    /// A path, as its words.
    Path(Vec<String>),
    /// A method called on a value, `.set(..)`, by its name: its type is
    /// Clippy's to resolve, not a syntax tree's.
    Method(String),
    /// A macro called, by its last word: what the file's own definitions
    /// of it name is named where it is called.
    Called(String),
}

/// A file's lifts, and what it takes to read what each stands on.
#[derive(Debug, Default)]
pub(crate) struct Lifts {
    /// Each lift, in the order written.
    pub(crate) each: Vec<Lift>,
    /// What each function names, by the function: the file's own outside
    /// every function under the empty name.
    paths: BTreeMap<String, BTreeSet<Named>>,
    /// The reason of every attribute that gives one, of any lint: what a
    /// rule counts against the reasons it finds in the file's text.
    pub(crate) reasons: Vec<String>,
    /// Its imports, read as the owner table's rule reads them.
    reading: Reading,
}

impl Lifts {
    /// Whether `lift` stands on a name of the function whose path is
    /// `row`, its words: a path read through the file's imports, a method
    /// called on a value by its name where the row's is a type's method.
    pub(crate) fn names(&self, lift: &Lift, row: &[String]) -> bool {
        lift.named
            .as_ref()
            .or_else(|| self.paths.get(&lift.function))
            .is_some_and(|named| {
                named.iter().any(|name| match name {
                    Named::Path(words) => self.reading.names(words, row),
                    Named::Method(method) => {
                        row.len() > 1
                            && row[row.len() - 2]
                                .starts_with(|first: char| first.is_ascii_uppercase())
                            && row.last() == Some(method)
                    }
                    Named::Called(_) => false,
                })
            })
    }
}

/// The lifts of the Rust file at `path`, of `bytes`; or `rule`'s finding
/// that it cannot be read.
pub(crate) fn read(path: &str, bytes: &[u8], rule: &'static str) -> Result<Lifts, Finding> {
    let file = syntax::read(path, bytes, rule)?;
    let mut reader = Reader {
        modules: Vec::new(),
        owners: Vec::new(),
        within: Vec::new(),
        tests: usize::from(is_tests(path)),
        sequence: Vec::new(),
        claimed: Vec::new(),
        macros: BTreeMap::new(),
        read: Lifts {
            reading: Reading::of(path, &file),
            ..Lifts::default()
        },
    };
    reader.visit_file(&file);
    Ok(reader.finished())
}

/// Whether the file at `path` is a test's as a whole: a crate's `tests/`,
/// `benches/` or `examples/` (`test_code::is_beside_the_source`), a test
/// kit's -- a crate whose folder's name ends in `testkit`
/// ([`crate::domains::in_crate`]) --, or a module file `tests.rs`.
pub(crate) fn is_tests(path: &str) -> bool {
    crate::test_code::is_beside_the_source(path)
        || crate::domains::in_crate(path).is_some_and(|krate| {
            krate.folder.ends_with("testkit") || krate.within.ends_with("/tests.rs")
        })
}

/// The reader of a file: its lifts, its functions and their names.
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
    /// The runs of [`Self::sequence`] a lift stands on, each claimed when
    /// its lift is read: Clippy holds a call to the innermost lift around
    /// it, so an outer lift stands on none of an inner one's.
    claimed: Vec<Range<usize>>,
    /// Each macro the file defines by `macro_rules!`, by its name, with the
    /// runs of [`Self::sequence`] its definitions hold.
    macros: BTreeMap<String, Vec<Range<usize>>>,
    /// What is read.
    read: Lifts,
}

impl Reader {
    /// What is read, each lift's names and each function's with what the
    /// file's own macros they call name: the names of each definition of
    /// each, and of the macros those call, to the last.
    fn finished(mut self) -> Lifts {
        let defined: BTreeMap<&str, Vec<&Named>> = self
            .macros
            .iter()
            .map(|(name, runs)| {
                let named = runs
                    .iter()
                    .flat_map(|run| self.sequence.get(run.clone()).unwrap_or_default())
                    .collect();
                (name.as_str(), named)
            })
            .collect();
        let written_out = |named: &mut BTreeSet<Named>| {
            let mut called: Vec<String> = named
                .iter()
                .filter_map(|name| match name {
                    Named::Called(macro_name) => Some(macro_name.clone()),
                    _ => None,
                })
                .collect();
            let mut followed = BTreeSet::new();
            while let Some(macro_name) = called.pop() {
                if !followed.insert(macro_name.clone()) {
                    continue;
                }
                for name in defined.get(macro_name.as_str()).into_iter().flatten() {
                    if let Named::Called(inner) = name {
                        called.push(inner.clone());
                    }
                    named.insert((*name).clone());
                }
            }
        };
        for lift in &mut self.read.each {
            lift.named.iter_mut().for_each(written_out);
        }
        self.read.paths.values_mut().for_each(written_out);
        self.read
    }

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
            // The function's own attributes stand in it, on all of it.
            for attribute in attributes {
                reader.attribute(attribute, true);
            }
            visit(reader);
        });
        self.within.pop();
        self.tests -= tests;
    }

    /// `visit` over what `attributes` stand on: each lift among them is
    /// given the names read meanwhile.
    fn node(&mut self, attributes: &[syn::Attribute], visit: impl FnOnce(&mut Self)) {
        let places: Vec<(usize, usize)> = attributes
            .iter()
            .filter(|attribute| lifted(&attribute.meta).is_some())
            .map(|attribute| syntax::place(attribute.pound_token.span))
            .collect();
        let (start, first) = (self.sequence.len(), self.read.each.len());
        visit(self);
        if places.is_empty() {
            return;
        }
        let named = self.stood_on(start);
        for lift in self.read.each.iter_mut().skip(first) {
            if places.contains(&lift.place) {
                lift.named = Some(named.clone());
            }
        }
    }

    /// What a lift whose names begin at `start` stands on: the names read
    /// since, but those an inner lift claimed; the run claimed for it.
    fn stood_on(&mut self, start: usize) -> BTreeSet<Named> {
        let end = self.sequence.len();
        let inner: Vec<Range<usize>> = self
            .claimed
            .iter()
            .filter(|run| run.start >= start)
            .cloned()
            .collect();
        self.claimed.push(start..end);
        (start..end)
            .filter(|index| !inner.iter().any(|run| run.contains(index)))
            .filter_map(|index| self.sequence.get(index).cloned())
            .collect()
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

    /// `attribute` read: its reason kept, and, where it lifts
    /// `clippy::disallowed_methods`, the lift -- a function's own where
    /// `on_function`.
    fn attribute(&mut self, attribute: &syn::Attribute, on_function: bool) {
        self.meta(
            &attribute.meta,
            syntax::place(attribute.pound_token.span),
            on_function,
            false,
        );
    }

    /// An attribute's `meta`, at `place`, read: its reason kept, and, where
    /// it lifts `clippy::disallowed_methods`, the lift -- a function's own
    /// where `on_function`, one of a macro's tokens where `in_tokens`.
    fn meta(
        &mut self,
        meta: &syn::Meta,
        place: (usize, usize),
        on_function: bool,
        in_tokens: bool,
    ) {
        self.read.reasons.extend(reason_of(meta));
        if let Some(Lifting { reason }) = lifted(meta) {
            self.read.each.push(Lift {
                place,
                reason,
                function: self.within.last().cloned().unwrap_or_default(),
                on_function,
                in_tokens,
                named: None,
                tests: self.tests > 0,
            });
        }
    }

    /// The paths among a macro's `tokens`: words joined by `::`, but a name
    /// a method or a field is called by, after a `.`; and each attribute
    /// among them, `#[..]` or `#![..]`, a lift standing on the tokens after
    /// it up to the next `;`.
    fn tokens(&mut self, tokens: proc_macro2::TokenStream) {
        let trees: Vec<proc_macro2::TokenTree> = tokens.into_iter().collect();
        // The lifts written among these tokens that stand open, each with
        // where its names begin.
        let mut open: Vec<(usize, usize)> = Vec::new();
        let mut index = 0;
        while let Some(tree) = trees.get(index) {
            match tree {
                proc_macro2::TokenTree::Punct(pound) if pound.as_char() == '#' => {
                    let inner = usize::from(syntax::is_punct_of(trees.get(index + 1), '!'));
                    if let Some(proc_macro2::TokenTree::Group(group)) = trees.get(index + 1 + inner)
                        && group.delimiter() == proc_macro2::Delimiter::Bracket
                    {
                        if let Ok(meta) = syn::parse2::<syn::Meta>(group.stream()) {
                            let lifts = self.read.each.len();
                            self.meta(&meta, syntax::place(pound.span()), false, true);
                            if self.read.each.len() > lifts {
                                open.push((lifts, self.sequence.len()));
                            }
                        }
                        index += 1 + inner;
                    }
                }
                proc_macro2::TokenTree::Punct(end) if end.as_char() == ';' => {
                    self.close(&mut open);
                }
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
                    if syntax::is_punct_of(trees.get(index + 1), '!')
                        && let Some(last) = words.last()
                    {
                        self.named(Named::Called(last.clone()));
                    }
                    self.named(Named::Path(words));
                }
                _ => {}
            }
            index += 1;
        }
        self.close(&mut open);
    }

    /// Each lift of `open` given the names read since it was written: the
    /// last written first, the innermost, and lifts written together one
    /// run.
    fn close(&mut self, open: &mut Vec<(usize, usize)>) {
        let mut stood: Option<(usize, BTreeSet<Named>)> = None;
        for (lift, start) in std::mem::take(open).into_iter().rev() {
            let named = match &stood {
                Some((at, named)) if *at == start => named.clone(),
                _ => {
                    let named = self.stood_on(start);
                    stood = Some((start, named.clone()));
                    named
                }
            };
            // The lift was read before it was opened: it is there.
            for written in self.read.each.iter_mut().skip(lift).take(1) {
                written.named = Some(named.clone());
            }
        }
    }
}

impl<'ast> Visit<'ast> for Reader {
    fn visit_attribute(&mut self, attribute: &'ast syn::Attribute) {
        self.attribute(attribute, false);
    }

    fn visit_path(&mut self, path: &'ast syn::Path) {
        let words: Vec<String> = path
            .segments
            .iter()
            .map(|segment| syntax::unraw(&segment.ident))
            .collect();
        self.named(Named::Path(words));
        syn::visit::visit_path(self, path);
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        self.named(Named::Method(syntax::unraw(&call.method)));
        syn::visit::visit_expr_method_call(self, call);
    }

    fn visit_file(&mut self, file: &'ast syn::File) {
        // A lift of the file's own, `#![expect(..)]`, stands on all of it.
        self.node(&file.attrs, |reader| syn::visit::visit_file(reader, file));
    }

    fn visit_macro(&mut self, called: &'ast syn::Macro) {
        // The call's last segment, which a parsed path always has.
        for last in called.path.segments.iter().rev().take(1) {
            self.named(Named::Called(syntax::unraw(&last.ident)));
        }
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
        let start = self.sequence.len();
        self.node(attributes, |reader| syn::visit::visit_item(reader, item));
        if let syn::Item::Macro(definition) = item
            && let Some(name) = &definition.ident
        {
            self.macros
                .entry(syntax::unraw(name))
                .or_default()
                .push(start..self.sequence.len());
        }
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
        // A function inside a method is no method of the type.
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

/// An attribute's list, `name(a, b = "c", ...)`, read as metas.
fn nested(meta: &syn::Meta) -> Option<syn::punctuated::Punctuated<syn::Meta, syn::Token![,]>> {
    let syn::Meta::List(list) = meta else {
        return None;
    };
    list.parse_args_with(syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated)
        .ok()
}

/// The reason a literal `reason = "..."` of an attribute's `meta` gives, of
/// any lint, under a `cfg_attr` too.
fn reason_of(meta: &syn::Meta) -> Option<String> {
    nested(meta).and_then(|nested| reason_in(&nested))
}

/// [`reason_of`] of the list an attribute holds.
fn reason_in(nested: &syn::punctuated::Punctuated<syn::Meta, syn::Token![,]>) -> Option<String> {
    nested.iter().find_map(|meta| match meta {
        syn::Meta::NameValue(pair) if pair.path.is_ident("reason") => match &pair.value {
            syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(said),
                ..
            }) => Some(said.value()),
            _ => None,
        },
        syn::Meta::List(list) => list
            .parse_args_with(
                syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated,
            )
            .ok()
            .and_then(|inner| reason_in(&inner)),
        _ => None,
    })
}

/// A lift of `clippy::disallowed_methods`, as its attribute writes it.
struct Lifting {
    /// The reason it gives, if any.
    reason: Option<String>,
}

/// Where an attribute's `meta` lifts `clippy::disallowed_methods` -- an
/// `expect` or an `allow`, under a `cfg_attr` too --, the reason it gives,
/// if any.
fn lifted(meta: &syn::Meta) -> Option<Lifting> {
    let path = meta.path();
    if !(path.is_ident("expect") || path.is_ident("allow") || path.is_ident("cfg_attr")) {
        return None;
    }
    lifted_in(&nested(meta)?)
}

/// [`lifted`] of the list an attribute holds.
fn lifted_in(nested: &syn::punctuated::Punctuated<syn::Meta, syn::Token![,]>) -> Option<Lifting> {
    let mut names_the_lint = false;
    for meta in nested {
        match meta {
            syn::Meta::Path(path)
                if path.segments.len() == 2
                    && path.segments[0].ident == "clippy"
                    && path.segments[1].ident == LINT =>
            {
                names_the_lint = true;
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
    names_the_lint.then(|| Lifting {
        reason: reason_in(nested),
    })
}

#[cfg(test)]
mod tests {
    use super::{is_tests, read};

    /// A lift as a case reads it: its reason, its function, whether it is
    /// the function's own and a test's, and whether it names the pause and
    /// the method.
    type Seen<'a> = (Option<&'a str>, &'a str, bool, bool, bool, bool);

    /// The pause's path, as the owner table writes it.
    fn sleep() -> Vec<String> {
        ["std", "thread", "sleep"].map(str::to_owned).to_vec()
    }

    /// Equivalence partitioning of what a lift stands on: a statement's
    /// lift names what the statement calls, and not its neighbour's; a
    /// function's own lift names all its body; a lift under `cfg_attr` is
    /// read; a renamed import is read through; a method of a type by its
    /// name; an expression's lift that the reader does not follow stands on
    /// its function's names (oracle: Clippy's own reach, an attribute
    /// lifting the lint for all it stands on).
    /// Verifies: C-TEST-44, C-CODE-44
    #[test]
    fn a_lift_names_what_it_stands_on() {
        let file = "use std::thread::sleep as rest;\n\
            fn two() {\n    #[expect(clippy::disallowed_methods, reason = \"a\")]\n    rest(D);\n    \
            #[expect(clippy::disallowed_methods, reason = \"b\")]\n    other(D);\n}\n\
            #[cfg_attr(test, expect(clippy::disallowed_methods, reason = \"c\"))]\n\
            fn whole() {\n    std::thread::sleep(D);\n}\n\
            fn set() {\n    #[expect(clippy::disallowed_methods)]\n    value.set(1);\n}\n\
            fn inner() {\n    let x = (#[expect(clippy::disallowed_methods, reason = \"e\")] \
            std::thread::sleep(D));\n}\n";
        let lifts = read("crates/a/src/lib.rs", file.as_bytes(), "C-CODE-44").expect("read");
        let set = ["atomos_zfs", "Dataset", "set"].map(str::to_owned).to_vec();
        let seen: Vec<Seen<'_>> = lifts
            .each
            .iter()
            .map(|lift| {
                (
                    lift.reason.as_deref(),
                    lift.function.as_str(),
                    lift.on_function,
                    lift.tests,
                    lifts.names(lift, &sleep()),
                    lifts.names(lift, &set),
                )
            })
            .collect();
        assert_eq!(
            seen,
            [
                (Some("a"), "two", false, false, true, false),
                (Some("b"), "two", false, false, false, false),
                (Some("c"), "whole", true, false, true, false),
                (None, "set", false, false, false, true),
                (Some("e"), "inner", false, false, true, false),
            ]
        );
        assert_eq!(lifts.reasons, ["a", "b", "c", "e"]);
    }

    /// Partition of nested lifts: a function's own lift stands on what its
    /// body names outside the lifts within it, a lift on a statement on
    /// what the statement names, and two lifts written together in a
    /// macro's tokens on one run (oracle: rustc's lint levels, which hold a
    /// lint to the innermost attribute around it, so that an outer
    /// expectation is met by what an inner one leaves).
    /// Verifies: C-TEST-44, C-CODE-44
    #[test]
    fn an_outer_lift_stands_on_none_of_an_inner_one_s() {
        let file = "#[expect(clippy::disallowed_methods, reason = \"o\")]\nfn main() {\n    \
            std::process::Command::new(P);\n    \
            #[expect(clippy::disallowed_methods, reason = \"i\")]\n    \
            std::thread::sleep(D);\n    run! {\n        \
            #[expect(clippy::disallowed_methods, reason = \"a\")]\n        \
            #[expect(clippy::disallowed_methods, reason = \"b\")]\n        \
            std::thread::sleep(D);\n    }\n}\n";
        let lifts = read("crates/a/src/main.rs", file.as_bytes(), "C-CODE-44").expect("read");
        let command = ["std", "process", "Command", "new"]
            .map(str::to_owned)
            .to_vec();
        let seen: Vec<(Option<&str>, bool, bool)> = lifts
            .each
            .iter()
            .map(|lift| {
                (
                    lift.reason.as_deref(),
                    lifts.names(lift, &sleep()),
                    lifts.names(lift, &command),
                )
            })
            .collect();
        assert_eq!(
            seen,
            [
                (Some("o"), false, true),
                (Some("i"), true, false),
                (Some("a"), true, false),
                (Some("b"), true, false),
            ]
        );
    }

    /// A lift on a statement that is an `unsafe` block stands on what the
    /// block names, and its neighbour on its own (oracle: Clippy's reach,
    /// an attribute lifting the lint for the statement it stands on).
    /// Verifies: C-TEST-44, C-CODE-44
    #[test]
    fn a_lift_on_an_unsafe_block_names_what_the_block_names() {
        let file = "fn waits() {\n    #[expect(clippy::disallowed_methods, reason = \"s\")]\n    \
            unsafe { std::thread::sleep(D) };\n    \
            #[expect(clippy::disallowed_methods, reason = \"o\")]\n    other(D);\n}\n";
        let lifts = read("crates/a/src/lib.rs", file.as_bytes(), "C-CODE-44").expect("read");
        let seen: Vec<(Option<&str>, bool)> = lifts
            .each
            .iter()
            .map(|lift| (lift.reason.as_deref(), lifts.names(lift, &sleep())))
            .collect();
        assert_eq!(seen, [(Some("s"), true), (Some("o"), false)]);
    }

    /// Equivalence partitioning of the statements a lift is written on: an
    /// expression statement of each kind syn gives attributes, those it
    /// gives an assignment's, an operation's and a cast's left operand
    /// among them; a static, a trait's provided method, a method of an impl
    /// for a type that is no path, a match arm and a macro's tokens with a
    /// method called in them -- each lift standing on its own statement,
    /// its neighbour on none of it; and a closure's lift, which no
    /// statement carries, standing on its function's names (oracle:
    /// Clippy's reach, an attribute lifting the lint for the node it is
    /// written on).
    /// Verifies: C-TEST-44, C-CODE-44
    #[test]
    fn a_lift_stands_on_the_statement_of_each_kind_it_is_written_on() {
        const KINDS: [&str; 18] = [
            "assign", "binary", "cast", "await", "block", "break", "for", "field", "if", "index",
            "loop", "match", "method", "paren", "return", "try", "unary", "while",
        ];
        const STATEMENTS: [&str; 18] = [
            "x = std::thread::sleep(D);",
            "m!(std::thread::sleep(D)) + 1;",
            "std::thread::sleep(D) as ();",
            "f(std::thread::sleep(D)).await;",
            "{ std::thread::sleep(D) }",
            "break std::thread::sleep(D);",
            "for _ in v { std::thread::sleep(D); }",
            "std::thread::sleep(D).0;",
            "if c { std::thread::sleep(D); }",
            "v[std::thread::sleep(D)];",
            "loop { std::thread::sleep(D); }",
            "match v { _ => std::thread::sleep(D) }",
            "v.wait(std::thread::sleep(D));",
            "(std::thread::sleep(D));",
            "return std::thread::sleep(D);",
            "std::thread::sleep(D)?;",
            "!std::thread::sleep(D);",
            "while c { std::thread::sleep(D); }",
        ];
        let lift = |reason: &str| {
            format!("#[expect(clippy::disallowed_methods, reason = \"{reason}\")]\n")
        };
        let mut file = String::from("fn each() {\n    loop {\n");
        for (kind, statement) in KINDS.iter().zip(STATEMENTS) {
            file.push_str(&lift(kind));
            file.push_str(statement);
            file.push('\n');
        }
        file.push_str(&lift("neighbour"));
        file.push_str("other(D);\n    }\n}\n");
        file.push_str(&lift("static"));
        file.push_str(
            "static S: fn(D) = std::thread::sleep;\ntrait T {\n    fn bare();\n    fn given() {\n",
        );
        file.push_str(&lift("trait"));
        file.push_str("std::thread::sleep(D);\n    }\n}\nimpl T for [u8] {\n    fn bare() {\n        match v {\n");
        file.push_str(&lift("arm"));
        file.push_str("_ => std::thread::sleep(D),\n            _ => other(D),\n        }\n    }\n}\nfn tokens() {\n    run! {\n");
        file.push_str(&lift("tokens"));
        file.push_str("x.wait(1);\n        other(D);\n    }\n}\nfn closure() {\n");
        file.push_str(&lift("closure"));
        file.push_str("|| other(D);\n    std::thread::sleep(D);\n}\n");
        let lifts = read("crates/a/src/lib.rs", file.as_bytes(), "C-CODE-44").expect("read");
        let wait = ["a", "Waiter", "wait"].map(str::to_owned).to_vec();
        let seen: Vec<(Option<&str>, &str, bool, bool)> = lifts
            .each
            .iter()
            .map(|lift| {
                (
                    lift.reason.as_deref(),
                    lift.function.as_str(),
                    lifts.names(lift, &sleep()),
                    lifts.names(lift, &wait),
                )
            })
            .collect();
        let mut expected: Vec<(Option<&str>, &str, bool, bool)> = KINDS
            .iter()
            .map(|kind| (Some(*kind), "each", true, *kind == "method"))
            .collect();
        expected.extend([
            (Some("neighbour"), "each", false, false),
            (Some("static"), "", true, false),
            (Some("trait"), "T::given", true, false),
            (Some("arm"), "< as T>::bare", true, false),
            (Some("tokens"), "tokens", false, true),
            (Some("closure"), "closure", true, false),
        ]);
        assert_eq!(seen, expected);
    }

    /// Equivalence partitioning of the reasons kept: every attribute's that
    /// gives one, of any lint and in any place -- an `expect` and an `allow`
    /// of another lint, one under a `cfg_attr`, a module's and a macro's
    /// tokens' -- and none of an attribute without one or of a reason that
    /// is no literal, while only the lifts of `clippy::disallowed_methods`
    /// are lifts (oracle: a rule counts the reasons a file's text writes
    /// against those the reader reads, so each written one must be read).
    /// Verifies: C-TEST-44, C-CODE-44
    #[test]
    fn every_attribute_s_reason_is_kept_and_only_the_lint_s_are_lifts() {
        let file = "#[expect(dead_code, reason = \"d\")]\nfn unused() {}\n\
            #[cfg_attr(test, allow(unused_imports, reason = \"u\"))]\nmod m {}\n\
            #[derive(Debug)]\nstruct S;\n\
            fn waits() {\n    #[allow(clippy::too_many_lines, reason = \"l\")]\n    \
            let _ = 1;\n    #[expect(clippy::disallowed_methods, reason = R)]\n    \
            std::thread::sleep(D);\n    run! {\n        \
            #[expect(clippy::needless_return, reason = \"t\")]\n        x();\n    }\n}\n";
        let lifts = read("crates/a/src/lib.rs", file.as_bytes(), "C-CODE-44").expect("read");
        assert_eq!(lifts.reasons, ["d", "u", "l", "t"]);
        let seen: Vec<(Option<&str>, &str)> = lifts
            .each
            .iter()
            .map(|lift| (lift.reason.as_deref(), lift.function.as_str()))
            .collect();
        assert_eq!(seen, [(None, "waits")]);
    }

    /// Equivalence partitioning of a lift written in a macro's tokens: it
    /// stands on the tokens after it up to the next `;`, an inner one
    /// (`#![..]`) alike, and neither a `#` before no brackets nor brackets
    /// that hold no attribute are a lift (oracle:
    /// an attribute among a statement macro's tokens stands on the
    /// statement it comes before, as the macro writes it out).
    /// Verifies: C-TEST-44, C-CODE-44
    #[test]
    fn a_lift_among_a_macro_s_tokens_names_what_follows_it() {
        let file = "fn m() {\n    proptest! {\n        \
            #[expect(clippy::disallowed_methods, reason = \"t\")]\n        \
            std::thread::sleep(D);\n        \
            #![expect(clippy::disallowed_methods, reason = \"u\")]\n        other(D);\n        \
            # word;\n        #[1 + 2] y;\n        #[expect(clippy::disallowed_methods, reason = \"v\")]\n        \
            std::thread::sleep(D)\n    }\n}\n";
        let lifts = read("crates/a/tests/t.rs", file.as_bytes(), "C-TEST-44").expect("read");
        let seen: Vec<(Option<&str>, &str, bool, bool)> = lifts
            .each
            .iter()
            .map(|lift| {
                (
                    lift.reason.as_deref(),
                    lift.function.as_str(),
                    lift.in_tokens,
                    lifts.names(lift, &sleep()),
                )
            })
            .collect();
        assert_eq!(
            seen,
            [
                (Some("t"), "m", true, true),
                (Some("u"), "m", true, false),
                (Some("v"), "m", true, true),
            ]
        );
        assert_eq!(lifts.reasons, ["t", "u", "v"]);
    }

    /// Equivalence partitioning of a lift on a call of a macro: of one the
    /// file defines, which stands on what its definition names; of one
    /// whose definition calls another of the file's, to the last; of one
    /// defined after its call; of one called among another macro's tokens;
    /// of one the file does not define, which stands on its call alone; and
    /// a lift no statement carries, standing on its function's names with
    /// the macros they call (oracle: Clippy reads the code a macro writes
    /// out, so a lift on its call is met by a pause in its definition).
    /// Verifies: C-TEST-44, C-CODE-44
    #[test]
    fn a_lift_on_a_call_of_the_file_s_own_macro_names_what_it_writes_out() {
        let file = "macro_rules! settle {\n    () => { std::thread::sleep(D) };\n    \
            ($d:expr) => { other($d) };\n}\n\
            macro_rules! outer {\n    () => { settle!() };\n}\n\
            fn waits() {\n    #[expect(clippy::disallowed_methods, reason = \"a\")]\n    \
            settle!();\n    #[expect(clippy::disallowed_methods, reason = \"b\")]\n    \
            outer!();\n    #[expect(clippy::disallowed_methods, reason = \"c\")]\n    \
            later!();\n    #[expect(clippy::disallowed_methods, reason = \"d\")]\n    \
            elsewhere!();\n    run! {\n        \
            #[expect(clippy::disallowed_methods, reason = \"e\")]\n        settle!();\n    \
            }\n}\n\
            fn closure() {\n    #[expect(clippy::disallowed_methods, reason = \"f\")]\n    \
            || other(D);\n    outer!();\n}\n\
            macro_rules! later {\n    () => { std::thread::park_timeout(D) };\n}\n";
        let lifts = read("crates/a/tests/t.rs", file.as_bytes(), "C-TEST-44").expect("read");
        let park = ["std", "thread", "park_timeout"]
            .map(str::to_owned)
            .to_vec();
        let seen: Vec<(Option<&str>, bool, bool)> = lifts
            .each
            .iter()
            .map(|lift| {
                (
                    lift.reason.as_deref(),
                    lifts.names(lift, &sleep()),
                    lifts.names(lift, &park),
                )
            })
            .collect();
        assert_eq!(
            seen,
            [
                (Some("a"), true, false),
                (Some("b"), true, false),
                (Some("c"), false, true),
                (Some("d"), false, false),
                (Some("e"), true, false),
                (Some("f"), true, false),
            ]
        );
    }

    /// Partition of the places a lift is a test's in: a test's file, a
    /// `#[cfg(test)]` module and a `#[test]` function, against a program's
    /// function beside them.
    /// Verifies: C-TEST-44, C-CODE-44
    #[test]
    fn a_lift_is_a_test_s_where_its_code_is() {
        let file = "fn program() {\n    #[expect(clippy::disallowed_methods, reason = \"p\")]\n    \
            std::thread::sleep(D);\n}\n#[cfg(test)]\nmod tests {\n    fn helper() {\n        \
            #[expect(clippy::disallowed_methods, reason = \"h\")]\n        std::thread::sleep(D);\n    \
            }\n}\n#[test]\nfn case() {\n    #[expect(clippy::disallowed_methods, reason = \"t\")]\n    \
            std::thread::sleep(D);\n}\n";
        let lifts = read("crates/a/src/lib.rs", file.as_bytes(), "C-CODE-44").expect("read");
        let seen: Vec<(&str, bool)> = lifts
            .each
            .iter()
            .map(|lift| (lift.function.as_str(), lift.tests))
            .collect();
        assert_eq!(
            seen,
            [("program", false), ("tests::helper", true), ("case", true)]
        );
        let whole = read("crates/a/tests/t.rs", file.as_bytes(), "C-TEST-44").expect("read");
        assert!(whole.each.iter().all(|lift| lift.tests));
    }

    /// Equivalence partitioning of the files: a crate's `tests/`,
    /// `benches/` and `examples/`, a test kit's, a module file `tests.rs`
    /// and a fuzz target's are a test's whole; a crate's `src/`, a crate's
    /// directory named like a test's and a place outside `crates/` and
    /// `fuzz/` are not.
    /// Verifies: C-TEST-44, C-CODE-44
    #[test]
    fn a_file_is_a_test_s_by_its_place() {
        for (path, is) in [
            ("crates/a/tests/t.rs", true),
            ("crates/a/benches/b.rs", true),
            ("crates/a/examples/e.rs", true),
            ("crates/a/src/reader/tests.rs", true),
            ("crates/atomos-testkit/src/run.rs", true),
            ("crates/atomos-desktop-testkit/src/harness.rs", true),
            // No crate's: the rules read the crates alone.
            ("fuzz/targets/read.rs", false),
            ("crates/a/src/lib.rs", false),
            ("crates/a/src/tests_of.rs", false),
            ("crates/tests/src/lib.rs", false),
            ("crates", false),
            ("ci/tests/t.rs", false),
            // After the move, each crate under its place.
            ("crates/foundation/atomos-a/tests/t.rs", true),
            ("crates/test/atomos-testkit/src/run.rs", true),
            (
                "crates/desktop/libraries/atomos-desktop-testkit/src/harness.rs",
                true,
            ),
            ("crates/foundation/atomos-a/benches/b.rs", true),
            ("crates/foundation/atomos-a/src/reader/tests.rs", true),
            ("crates/desktop/apps/tests/atomos-a/src/lib.rs", false),
            ("crates/foundation/atomos-a/src/lib.rs", false),
        ] {
            assert_eq!(is_tests(path), is, "{path}");
        }
    }

    /// A file that does not parse is the rule's finding, not a panic.
    /// Verifies: C-TEST-44
    #[test]
    fn a_file_that_does_not_parse_is_a_finding() {
        let unread = read("crates/a/tests/t.rs", b"fn waits( {", "C-TEST-44");
        assert!(unread.is_err());
    }
}
