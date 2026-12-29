// SPDX-License-Identifier: Apache-2.0

//! §5d rule 27 places: a journal line is said from the place that says the
//! thing, not from a helper it passes through (decision 0256 §3, amended
//! 2026-12-28). The journal's limit counts entries by the line of the
//! source that made them; a line that loses its place on the way is said
//! from the helper's, whose one share the loudest of its callers spends
//! for every other -- train U's compositor lost "stopping, as SIGTERM
//! asked" and every step of its end so, to a debug record said through the
//! same call (2026-12-27).
//!
//! The construction is atomos-journal's: an entry takes its place where it
//! is made (`Entry::new`, `#[track_caller]`) and keeps it; a line said
//! later is a `Deferred`, which keeps it too; a part handed a journal says
//! through its `say`, which hands the caller's place on through a `&mut
//! dyn Journal`. [`RULE`] holds the rest of the code to it, in every
//! crate's code outside its tests:
//!
//! - a function that passes on a line its caller made carries
//!   `#[track_caller]`: one whose body hands a parameter that holds a text
//!   (`str`, `String`, `Cow`, anything printable, a container of them or
//!   a conversion to one -- `impl Into<String>`, `impl AsRef<str>` --,
//!   written so or as a type parameter's bounds) as it is -- borrowed,
//!   dereferenced, a field of it, `as_str`, `into` and the like, or a
//!   binding made so -- as the text of a maker (`say`
//!   with three arguments, a function's or a journal's, `Entry::new` or
//!   `Deferred::new`, the first naming a priority, the second the
//!   catalogue's message; or `Entry::unidentified` with two), or as a
//!   helper's
//!   parameter that is a line; or one that writes a printable parameter
//!   (`impl Display`, `dyn Display`, `impl ToString`, `fmt::Arguments`)
//!   into a `format!` or `format_args!` handed so -- the program's name
//!   before the caller's line, the cause after it. The helpers are found as
//!   the workspace's call graph is, to its fixed point, the callee matched
//!   by its name and its number of arguments: a function called by its path
//!   among the functions of the crate the path names -- written out through
//!   the file's imports, its caller's own crate where it names none of the
//!   workspace's -- a method called on `self` among its file's. The
//!   parameters that hold a text of a tracked function that makes a line
//!   in its own body are lines whatever its body does with them: its
//!   attribute says it hands its caller's place on with them
//!   (`atomos_desktop_kit::journal::failed`); one tracked for its panics
//!   alone says no line. A function that
//!   writes a sentence of its own about its caller's values -- a name, a
//!   count, an error, a path, a value said by its `Display` -- is the place
//!   that says that sentence, and keeps its own place: the attribute would
//!   make one place of all it says. A call inside a closure or an `async`
//!   block is the closure's own place, which no attribute can hand on, and
//!   no call of the function's -- nor is an `async` function's body, a
//!   future on which the attribute does nothing: a tracked function that
//!   makes a line in a closure -- `Option::then(|| Deferred::new(..))` --
//!   says it from there, a finding;
//! - no function value takes a priority: a `Fn`, `FnMut` or `FnOnce`
//!   bound, or a function pointer, among whose inputs is a `Priority` --
//!   called through one, a `#[track_caller]` function names the standard
//!   library's line or its own (measured with rustc 1.101, 2026-12-28), and
//!   a closure carries no attribute;
//! - no line is kept as a pair of a `Priority` and its text (`String`,
//!   `&str`, `Cow`), nor as a triple with the catalogue's `Message` beside
//!   them: it is a `Deferred`, which keeps its place.
//!
//! atomos-journal's own types are the construction, and only its helpers
//! and the lines it makes in closures are read. A crate's unit tests in a
//! file of their own (`tests.rs`, or beneath a `tests/` directory under
//! `src/`, §5d rule 29) are tests, read by their place.
//!
//! A file the rule cannot read is a finding (fail closed). What it cannot
//! see, said: a helper reached through a name another function of its
//! crate has too, whose calls are taken for the helper's -- the attribute
//! then asked of more than needs it, never of less; a method called on
//! another receiver than `self`; a caller's text passed
//! on through another call's result or a format that adds nothing,
//! where no tracked function takes it; a line handed to
//! a macro of the crate's own (`say!`), whose tokens are not read but for a
//! format's; a type parameter of the `impl` a method is in; a tuple whose type
//! the compiler infers, written nowhere; and a line kept with more than its
//! message beside it in a tuple -- the trial generator's line and exit
//! code, written to the kernel's log, which keeps no place -- which review
//! holds.

use std::collections::{BTreeMap, BTreeSet};

use proc_macro2::{TokenStream, TokenTree};
use syn::visit::{self, Visit};

use crate::domains::in_crate;
use crate::syntax::{self, is_production, is_test};
use crate::{Case, Class, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-HELPERS-6";

/// The crates the rule reads: every one.
const PLACES: &[&str] = &["crates/"];

/// The traits whose parenthesised inputs make a function value.
const FUNCTION_TRAITS: &[&str] = &["Fn", "FnMut", "FnOnce"];

/// The types and traits of a parameter that holds anything printable: a
/// line's words to be written into a format, not a name or a value.
const PRINTABLE: &[&str] = &["Arguments", "Display", "ToString"];

/// The types of a parameter that holds a text, beside the printable ones:
/// a line handed on as it is.
const TEXTS_HELD: &[&str] = &["str", "String", "Cow"];

/// The crate whose makers take the place: its own types and returns are the
/// construction.
const JOURNAL_CRATE: &str = "crates/atomos-journal/";

/// The macros that write a text of their arguments.
const FORMATS: &[&str] = &["format", "format_args"];

/// The methods that hand on the value they are called on as it is: a
/// borrow, a copy, a conversion.
const PASSING: &[&str] = &[
    "as_deref", "as_ref", "as_str", "borrow", "clone", "into", "to_owned",
];

/// What a helper without the attribute is told.
const TRACK: &str = "passes on a journal line its caller made without #[track_caller], so every \
                     caller's line is said from here, one share for all: give it #[track_caller] \
                     (decision 0256 \u{a7}3, amended 2026-12-28)";

/// What a function value that takes a priority is told.
const VALUE: &str = "is a function value that takes a journal line's priority, which says every \
                     line from one place: hand a journal (`&mut dyn atomos_journal::Journal`) and \
                     call its `say` where the line is said (decision 0256 \u{a7}3, amended \
                     2026-12-28)";

/// What a line made in a closure of a tracked function is told.
const CLOSED: &str = "makes a journal line inside a closure of a #[track_caller] function, which \
                      says it from the closure's place: the attribute does not reach a closure; \
                      make the line in the function's own body";

/// What a line kept as a tuple is told.
const TUPLE: &str = "keeps a journal line as a priority and its text, which lose the place that \
                     made it: keep an `atomos_journal::entry::Deferred` (decision 0256 \u{a7}3, \
                     amended 2026-12-28)";

/// Whom a call in a function's body reaches with its caller's words.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Callee {
    /// One of atomos-journal's makers of an entry, with the place of its
    /// text among its arguments.
    Maker(usize),
    /// A function of that name, called by its path with so many
    /// arguments: a free or an associated function of the crate the path
    /// names by its first word -- as the file's imports write it out --
    /// where that is a crate of the workspace, of the caller's own
    /// otherwise.
    Function(Option<String>, String, usize),
    /// A method of that name, called on `self` with so many arguments
    /// beside it: one of the same file's.
    Method(String, usize),
}

/// A function of the crates' code outside the tests, as the fixed point
/// reads it.
#[derive(Debug)]
struct Function {
    /// Its crate's directory.
    krate: String,
    /// Its file.
    path: String,
    /// Its name.
    name: String,
    /// Where its name stands.
    place: (usize, usize),
    /// How many parameters it takes beside its receiver.
    arity: usize,
    /// Whether it takes a receiver: a method.
    method: bool,
    /// Whether it carries `#[track_caller]`.
    tracked: bool,
    /// Its parameters that hold a text where it is tracked and makes a line
    /// in its own body: lines, its attribute saying it hands its caller's
    /// place on with them.
    texts: Parameters,
    /// Every call in its body that hands on what its caller handed it.
    calls: Vec<Call>,
}

/// What a file's imports name: each name it takes, with the path it
/// stands for, written out.
type Uses = BTreeMap<String, Vec<String>>;

/// Notes in `uses` every name `tree`, under `prefix`, imports.
fn imported(tree: &syn::UseTree, prefix: &mut Vec<String>, uses: &mut Uses) {
    match tree {
        syn::UseTree::Path(path) => {
            prefix.push(path.ident.to_string());
            imported(&path.tree, prefix, uses);
            prefix.pop();
        }
        syn::UseTree::Name(name) => {
            let mut path = prefix.clone();
            path.push(name.ident.to_string());
            uses.insert(name.ident.to_string(), path);
        }
        syn::UseTree::Rename(rename) => {
            let mut path = prefix.clone();
            path.push(rename.ident.to_string());
            uses.insert(rename.rename.to_string(), path);
        }
        syn::UseTree::Group(group) => {
            for tree in &group.items {
                imported(tree, prefix, uses);
            }
        }
        syn::UseTree::Glob(_) => {}
    }
}

/// Every import of `file`, at any depth of its modules.
fn uses_of(file: &syn::File) -> Uses {
    struct Imports(Uses);
    impl<'ast> Visit<'ast> for Imports {
        fn visit_item_use(&mut self, item: &'ast syn::ItemUse) {
            imported(&item.tree, &mut Vec::new(), &mut self.0);
        }
    }
    let mut imports = Imports(Uses::new());
    imports.visit_file(file);
    imports.0
}

/// The name of the crate a call's path begins with, written out through
/// `uses`: none for one that begins with `crate`, `self`, `super` or a
/// single word.
fn named_crate(names: &[String], uses: &Uses) -> Option<String> {
    let first = names.first()?;
    let written: Vec<&String> = match uses.get(first) {
        Some(path) => path.iter().chain(names.iter().skip(1)).collect(),
        None => names.iter().collect(),
    };
    match written.as_slice() {
        [first, _, ..] if !["crate", "self", "super", "Self"].contains(&first.as_str()) => {
            Some((*first).clone())
        }
        _ => None,
    }
}

/// The parameters of a function, by their places among its parameters
/// beside its receiver.
type Parameters = BTreeSet<usize>;

/// The names a function's body holds what its caller handed in, each with
/// the parameters it holds.
type Names = BTreeMap<String, Parameters>;

/// A call in a function's body that hands on what its caller handed.
#[derive(Debug)]
struct Call {
    /// Whom it calls.
    callee: Callee,
    /// Each argument that hands on a parameter, by its place among the
    /// arguments beside the receiver, with the parameters it hands on.
    arguments: Vec<(usize, Parameters)>,
}

/// Whether `attributes` hold `#[track_caller]`.
fn is_tracked(attributes: &[syn::Attribute]) -> bool {
    attributes
        .iter()
        .any(|attribute| attribute.path().is_ident("track_caller"))
}

/// Every name `pattern` binds.
fn bound(pattern: &syn::Pat, names: &mut BTreeSet<String>) {
    struct Binder<'n>(&'n mut BTreeSet<String>);
    impl<'ast> Visit<'ast> for Binder<'_> {
        fn visit_pat_ident(&mut self, ident: &'ast syn::PatIdent) {
            self.0.insert(ident.ident.to_string());
            visit::visit_pat_ident(self, ident);
        }
    }
    Binder(names).visit_pat(pattern);
}

/// The parameters `expression` is as it is: one of `names`, borrowed,
/// dereferenced, in parentheses, a field of it, or handed on by one of
/// [`PASSING`]; none where it is anything else.
fn as_is(expression: &syn::Expr, names: &Names) -> Parameters {
    match expression {
        syn::Expr::Path(path) if path.qself.is_none() => path
            .path
            .get_ident()
            .and_then(|ident| names.get(&ident.to_string()))
            .cloned()
            .unwrap_or_default(),
        syn::Expr::Reference(reference) => as_is(&reference.expr, names),
        syn::Expr::Unary(unary) if matches!(unary.op, syn::UnOp::Deref(_)) => {
            as_is(&unary.expr, names)
        }
        syn::Expr::Paren(inner) => as_is(&inner.expr, names),
        syn::Expr::Field(field) => as_is(&field.base, names),
        syn::Expr::MethodCall(call)
            if call.args.is_empty() && PASSING.iter().any(|method| call.method == method) =>
        {
            as_is(&call.receiver, names)
        }
        _ => Parameters::new(),
    }
}

/// Whether `ty`, a parameter's, is one of `names` -- behind references,
/// as a path's last name or a bound of an `impl` or a `dyn` -- or holds one,
/// where `within` says so: an element of a slice or an array, a type
/// argument of a container's.
fn is_of(ty: &syn::Type, names: &[&str], within: bool) -> bool {
    match ty {
        syn::Type::Reference(reference) => is_of(&reference.elem, names, within),
        syn::Type::Paren(inner) => is_of(&inner.elem, names, within),
        syn::Type::Slice(slice) => within && is_of(&slice.elem, names, within),
        syn::Type::Array(array) => within && is_of(&array.elem, names, within),
        syn::Type::Path(path) => path
            .path
            .segments
            .last()
            .is_some_and(|segment| is_segment_of(segment, names, within)),
        syn::Type::ImplTrait(bounds) => is_bounded(&bounds.bounds, names, within),
        syn::Type::TraitObject(bounds) => is_bounded(&bounds.bounds, names, within),
        _ => false,
    }
}

/// Whether `segment`, a path's last, is one of `names`, or holds one where
/// `within` says so: a container's element, or what a conversion makes --
/// `Vec<String>`, `impl Into<String>`, `impl AsRef<str>`.
fn is_segment_of(segment: &syn::PathSegment, names: &[&str], within: bool) -> bool {
    names.iter().any(|text| segment.ident == text)
        || within
            && matches!(&segment.arguments, syn::PathArguments::AngleBracketed(arguments)
            if arguments.args.iter().any(|argument| {
                matches!(argument, syn::GenericArgument::Type(inner)
                    if is_of(inner, names, within))
            }))
}

/// Whether one of `bounds`, an `impl`'s, a `dyn`'s or a type parameter's,
/// is one of `names`, or holds one where `within` says so.
fn is_bounded<'b>(
    bounds: impl IntoIterator<Item = &'b syn::TypeParamBound>,
    names: &[&str],
    within: bool,
) -> bool {
    bounds.into_iter().any(|bound| {
        matches!(bound, syn::TypeParamBound::Trait(bound)
        if bound.path.segments.last().is_some_and(|segment| {
            is_segment_of(segment, names, within)
        }))
    })
}

/// The bounds of the type parameter of `generics` that `ty`, a
/// parameter's, names -- `T` of `fn tell<T: Display>(text: &T)`, its own
/// bounds and the `where` clause's; none where it names none.
fn generic_bounds<'g>(
    ty: &syn::Type,
    generics: &'g syn::Generics,
) -> Option<Vec<&'g syn::TypeParamBound>> {
    let ident = match ty {
        syn::Type::Reference(reference) => {
            return generic_bounds(&reference.elem, generics);
        }
        syn::Type::Path(path) if path.qself.is_none() => path.path.get_ident()?,
        _ => return None,
    };
    let parameter = generics
        .type_params()
        .find(|parameter| parameter.ident == *ident)?;
    let mut bounds: Vec<&syn::TypeParamBound> = parameter.bounds.iter().collect();
    for predicate in generics
        .where_clause
        .iter()
        .flat_map(|clause| &clause.predicates)
    {
        if let syn::WherePredicate::Type(predicate) = predicate
            && matches!(&predicate.bounded_ty, syn::Type::Path(path)
                if path.qself.is_none() && path.path.is_ident(ident))
        {
            bounds.extend(&predicate.bounds);
        }
    }
    Some(bounds)
}

/// Whether `ty`, a parameter's, holds a line handed on as it is: a text,
/// or anything printable, or a container of them.
fn is_text_type(ty: &syn::Type) -> bool {
    is_of(ty, TEXTS_HELD, true) || is_of(ty, PRINTABLE, true)
}

/// Whether `ty`, a parameter's, is anything printable, whose words a
/// format writes into a line.
fn is_printable_type(ty: &syn::Type) -> bool {
    is_of(ty, PRINTABLE, false)
}

/// The parameters `tokens`, a macro's, name of `names`: as a word, or as
/// a name a format string captures (`{name}`, `{name:?}`).
fn tokens_name(tokens: TokenStream, names: &Names) -> Parameters {
    let mut found = Parameters::new();
    for token in tokens {
        match token {
            TokenTree::Ident(word) => {
                found.extend(names.get(&word.to_string()).into_iter().flatten());
            }
            TokenTree::Group(group) => found.extend(tokens_name(group.stream(), names)),
            TokenTree::Literal(literal) => {
                if let Some(text) = syntax::string_value_of(&TokenTree::Literal(literal)) {
                    for name in captures(&text) {
                        found.extend(names.get(name).into_iter().flatten());
                    }
                }
            }
            TokenTree::Punct(_) => {}
        }
    }
    found
}

/// The names a format string captures: what follows each `{` that is no
/// `{{`, up to its `}` or `:`, where it is a name.
fn captures(text: &str) -> Vec<&str> {
    let mut names = Vec::new();
    let mut rest = text;
    while let Some(at) = rest.find('{') {
        let after = &rest[at + 1..];
        if let Some(escaped) = after.strip_prefix('{') {
            rest = escaped;
            continue;
        }
        let name = after.split(['}', ':']).next().unwrap_or_default();
        if !name.is_empty()
            && name
                .chars()
                .all(|character| character.is_ascii_alphanumeric() || character == '_')
            && !name.starts_with(|first: char| first.is_ascii_digit())
        {
            names.push(name);
        }
        rest = after;
    }
    names
}

/// The parameters of `texts` that `expression` -- borrowed, in
/// parentheses -- writes, where it is a `format!` or `format_args!`.
fn writes_any(expression: &syn::Expr, texts: &Names) -> Parameters {
    match expression {
        syn::Expr::Reference(reference) => writes_any(&reference.expr, texts),
        syn::Expr::Paren(inner) => writes_any(&inner.expr, texts),
        syn::Expr::Macro(called)
            if called
                .mac
                .path
                .segments
                .last()
                .is_some_and(|segment| FORMATS.iter().any(|format| segment.ident == format)) =>
        {
            tokens_name(called.mac.tokens.clone(), texts)
        }
        _ => Parameters::new(),
    }
}

/// Whether `expression`, a maker's first argument, names a priority: a
/// `Priority`, or a name that holds `priority`.
fn names_a_priority(expression: &syn::Expr) -> bool {
    struct Finder(bool);
    impl<'ast> Visit<'ast> for Finder {
        fn visit_ident(&mut self, ident: &'ast proc_macro2::Ident) {
            let word = ident.to_string();
            if word == "Priority" || word.to_ascii_lowercase().contains("priority") {
                self.0 = true;
            }
        }
    }
    let mut finder = Finder(false);
    finder.visit_expr(expression);
    finder.0
}

/// Whether a method call of `name` with `arguments` is a journal's `say`:
/// a priority, the catalogue's message and the text.
fn is_said(name: &str, arguments: &[&syn::Expr]) -> bool {
    name == "say"
        && arguments.len() == 3
        && arguments
            .first()
            .is_some_and(|first| names_a_priority(first))
}

/// The callee a call by `path` with `arguments` reaches, the file's
/// imports `uses`: a maker, or a function by its crate and its name.
fn path_callee(path: &syn::Path, arguments: &[&syn::Expr], uses: &Uses) -> Option<Callee> {
    let names: Vec<String> = path
        .segments
        .iter()
        .map(|segment| segment.ident.to_string())
        .collect();
    let last = names.last()?;
    let prioritised = arguments
        .first()
        .is_some_and(|first| names_a_priority(first));
    let maker = prioritised
        && match (names.as_slice(), arguments.len()) {
            ([.., said], 3) if said == "say" => true,
            ([.., kind, new], 3) => new == "new" && (kind == "Entry" || kind == "Deferred"),
            ([.., kind, unidentified], 2) => kind == "Entry" && unidentified == "unidentified",
            _ => false,
        };
    Some(if maker {
        // The text is a maker's last argument.
        Callee::Maker(arguments.len() - 1)
    } else {
        Callee::Function(named_crate(&names, uses), last.clone(), arguments.len())
    })
}

/// The reader of a function's body: the calls that hand on what its caller
/// handed, the bindings made of it followed in the order they are made.
struct Body<'u> {
    /// The file's imports.
    uses: &'u Uses,
    /// The names of the parameters that hold a text, and every binding
    /// made of one as it is or of a printable one written into a format.
    handed: Names,
    /// The names of the printable parameters, and every binding made of
    /// one as it is or written into a format.
    texts: Names,
    /// Every name a binding of the body took: a closure called by one is
    /// no function of the crate.
    locals: BTreeSet<String>,
    /// The calls found.
    calls: Vec<Call>,
}

impl Body<'_> {
    /// The parameters `argument` hands on: one as it is, or a text of the
    /// caller's written into a format.
    fn hands(&self, argument: &syn::Expr) -> Parameters {
        let mut handed = as_is(argument, &self.handed);
        handed.extend(writes_any(argument, &self.texts));
        handed
    }

    /// Notes the call of `callee` with `arguments`, each that hands on what
    /// the caller handed by its place.
    fn call(&mut self, callee: Option<Callee>, arguments: &[&syn::Expr]) {
        let Some(callee) = callee else {
            return;
        };
        let arguments: Vec<(usize, Parameters)> = arguments
            .iter()
            .enumerate()
            .map(|(at, argument)| (at, self.hands(argument)))
            .filter(|(_, handed)| !handed.is_empty())
            .collect();
        if !arguments.is_empty() {
            self.calls.push(Call { callee, arguments });
        }
    }

    /// Takes the names `pattern` binds as holding what `source` holds of
    /// the caller's, and as nothing of it where it holds none: a binding
    /// shadows the name it takes.
    fn bind(&mut self, pattern: &syn::Pat, source: &syn::Expr) {
        let mut text = as_is(source, &self.texts);
        text.extend(writes_any(source, &self.texts));
        let mut handed = as_is(source, &self.handed);
        handed.extend(text.iter().copied());
        let mut names = BTreeSet::new();
        bound(pattern, &mut names);
        for name in names {
            if text.is_empty() {
                self.texts.remove(&name);
            } else {
                self.texts.insert(name.clone(), text.clone());
            }
            if handed.is_empty() {
                self.handed.remove(&name);
            } else {
                self.handed.insert(name.clone(), handed.clone());
            }
            self.locals.insert(name);
        }
    }
}

impl<'ast> Visit<'ast> for Body<'_> {
    fn visit_local(&mut self, local: &'ast syn::Local) {
        if let Some(init) = &local.init {
            self.bind(&local.pat, &init.expr);
        }
        visit::visit_local(self, local);
    }

    fn visit_expr_for_loop(&mut self, looped: &'ast syn::ExprForLoop) {
        self.bind(&looped.pat, &looped.expr);
        visit::visit_expr_for_loop(self, looped);
    }

    fn visit_expr_let(&mut self, matched: &'ast syn::ExprLet) {
        self.bind(&matched.pat, &matched.expr);
        visit::visit_expr_let(self, matched);
    }

    fn visit_expr_match(&mut self, matched: &'ast syn::ExprMatch) {
        for arm in &matched.arms {
            self.bind(&arm.pat, &matched.expr);
        }
        visit::visit_expr_match(self, matched);
    }

    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let syn::Expr::Path(path) = &*call.func {
            let local = path
                .path
                .get_ident()
                .is_some_and(|ident| self.locals.contains(&ident.to_string()));
            let arguments: Vec<&syn::Expr> = call.args.iter().collect();
            let callee = path_callee(&path.path, &arguments, self.uses).filter(|_| !local);
            self.call(callee, &arguments);
        }
        visit::visit_expr_call(self, call);
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        let name = call.method.to_string();
        let on_self =
            matches!(&*call.receiver, syn::Expr::Path(path) if path.path.is_ident("self"));
        let arguments: Vec<&syn::Expr> = call.args.iter().collect();
        let callee = if is_said(&name, &arguments) {
            Some(Callee::Maker(arguments.len() - 1))
        } else {
            on_self.then(|| Callee::Method(name, call.args.len()))
        };
        self.call(callee, &arguments);
        visit::visit_expr_method_call(self, call);
    }

    fn visit_expr_closure(&mut self, _: &'ast syn::ExprClosure) {}

    fn visit_expr_async(&mut self, _: &'ast syn::ExprAsync) {}

    fn visit_item(&mut self, _: &'ast syn::Item) {}
}

/// The reader of a file: its functions outside the tests, and every type
/// that takes a priority as a function value's input or keeps a line as a
/// tuple.
struct Reader<'p> {
    path: &'p str,
    /// The file's imports.
    uses: Uses,
    functions: Vec<Function>,
    places: Vec<(usize, usize, &'static str)>,
}

impl Reader<'_> {
    /// Reads a function of `signature`, with `attributes` and `block`.
    fn function(
        &mut self,
        signature: &syn::Signature,
        attributes: &[syn::Attribute],
        block: &syn::Block,
    ) {
        let (name, inputs) = (&signature.ident, &signature.inputs);
        let (mut handed, mut texts) = (Names::new(), Names::new());
        let mut lines = Parameters::new();
        let mut arity = 0;
        let method = inputs
            .iter()
            .any(|input| matches!(input, syn::FnArg::Receiver(_)));
        for input in inputs {
            if let syn::FnArg::Typed(typed) = input {
                let mut names = BTreeSet::new();
                bound(&typed.pat, &mut names);
                let (printable, text) = match generic_bounds(&typed.ty, &signature.generics) {
                    Some(bounds) => (
                        is_bounded(bounds.iter().copied(), PRINTABLE, false),
                        is_bounded(bounds.iter().copied(), TEXTS_HELD, true)
                            || is_bounded(bounds.iter().copied(), PRINTABLE, true),
                    ),
                    None => (is_printable_type(&typed.ty), is_text_type(&typed.ty)),
                };
                for name in names {
                    if printable {
                        texts.insert(name.clone(), Parameters::from([arity]));
                    }
                    if text {
                        handed.insert(name, Parameters::from([arity]));
                        lines.insert(arity);
                    }
                }
                arity += 1;
            }
        }
        let tracked = is_tracked(attributes);
        // A tracked function that makes a line in its own body hands its
        // caller's place on with its texts; one tracked for its panics
        // alone, or for a line it makes elsewhere, does not.
        let makes = tracked && self.makers(block);
        if !makes {
            lines.clear();
        }
        let mut body = Body {
            uses: &self.uses,
            handed,
            texts,
            locals: BTreeSet::new(),
            calls: Vec::new(),
        };
        // An `async` function's body is a future, said from its own place:
        // `#[track_caller]` does nothing on it, as on an `async` block.
        if !body.handed.is_empty() && signature.asyncness.is_none() {
            body.visit_block(block);
        }
        self.functions.push(Function {
            krate: in_crate(self.path)
                .map_or(self.path, |krate| krate.directory)
                .to_owned(),
            path: self.path.to_owned(),
            name: name.to_string(),
            place: syntax::place(name.span()),
            arity,
            method,
            tracked,
            texts: lines,
            calls: body.calls,
        });
    }

    /// Whether `block`, a tracked function's, makes a line in its own
    /// body; and notes each line it makes inside a closure or an `async`
    /// block: said from the closure's place, which the attribute does not
    /// reach.
    fn makers(&mut self, block: &syn::Block) -> bool {
        struct Closed<'r> {
            uses: &'r Uses,
            depth: usize,
            makes: bool,
            places: Vec<(usize, usize, &'static str)>,
        }
        impl Closed<'_> {
            fn made(&mut self, span: proc_macro2::Span) {
                if self.depth > 0 {
                    let (line, column) = syntax::place(span);
                    self.places.push((line, column, CLOSED));
                } else {
                    self.makes = true;
                }
            }
        }
        impl<'ast> Visit<'ast> for Closed<'_> {
            fn visit_expr_closure(&mut self, closure: &'ast syn::ExprClosure) {
                self.depth += 1;
                visit::visit_expr_closure(self, closure);
                self.depth -= 1;
            }
            fn visit_expr_async(&mut self, block: &'ast syn::ExprAsync) {
                self.depth += 1;
                visit::visit_expr_async(self, block);
                self.depth -= 1;
            }
            fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
                if let syn::Expr::Path(path) = &*call.func {
                    let arguments: Vec<&syn::Expr> = call.args.iter().collect();
                    if matches!(
                        path_callee(&path.path, &arguments, self.uses),
                        Some(Callee::Maker(_))
                    ) && let Some(last) = path.path.segments.last()
                    {
                        self.made(last.ident.span());
                    }
                }
                visit::visit_expr_call(self, call);
            }
            fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
                let arguments: Vec<&syn::Expr> = call.args.iter().collect();
                if is_said(&call.method.to_string(), &arguments) {
                    self.made(call.method.span());
                }
                visit::visit_expr_method_call(self, call);
            }
            fn visit_item(&mut self, _: &'ast syn::Item) {}
        }
        let mut closed = Closed {
            uses: &self.uses,
            depth: 0,
            makes: false,
            places: Vec::new(),
        };
        closed.visit_block(block);
        self.places.extend(closed.places);
        closed.makes
    }
}

/// Whether `ty` names a `Priority`, anywhere within it.
fn names_priority(ty: &syn::Type) -> bool {
    struct Finder(bool);
    impl<'ast> Visit<'ast> for Finder {
        fn visit_path_segment(&mut self, segment: &'ast syn::PathSegment) {
            if segment.ident == "Priority" {
                self.0 = true;
            }
            visit::visit_path_segment(self, segment);
        }
    }
    let mut finder = Finder(false);
    finder.visit_type(ty);
    finder.0
}

/// Whether `ty` is a line's text: a `String`, a `str` behind a reference,
/// or a `Cow`.
fn is_text(ty: &syn::Type) -> bool {
    match ty {
        syn::Type::Reference(reference) => is_text(&reference.elem),
        syn::Type::Path(path) => path
            .path
            .segments
            .last()
            .is_some_and(|segment| TEXTS_HELD.iter().any(|text| segment.ident == text)),
        _ => false,
    }
}

/// Whether `ty` is the catalogue's message, behind a reference.
fn is_message(ty: &syn::Type) -> bool {
    match ty {
        syn::Type::Reference(reference) => is_message(&reference.elem),
        syn::Type::Path(path) => path
            .path
            .segments
            .last()
            .is_some_and(|segment| segment.ident == "Message"),
        _ => false,
    }
}

impl<'ast> Visit<'ast> for Reader<'_> {
    fn visit_item_fn(&mut self, function: &'ast syn::ItemFn) {
        if is_test(&function.attrs) {
            return;
        }
        self.function(&function.sig, &function.attrs, &function.block);
        visit::visit_item_fn(self, function);
    }

    fn visit_impl_item_fn(&mut self, function: &'ast syn::ImplItemFn) {
        if is_test(&function.attrs) {
            return;
        }
        self.function(&function.sig, &function.attrs, &function.block);
        visit::visit_impl_item_fn(self, function);
    }

    fn visit_trait_item_fn(&mut self, function: &'ast syn::TraitItemFn) {
        if is_test(&function.attrs) {
            return;
        }
        if let Some(block) = &function.default {
            self.function(&function.sig, &function.attrs, block);
        }
        visit::visit_trait_item_fn(self, function);
    }

    fn visit_item_mod(&mut self, module: &'ast syn::ItemMod) {
        if !is_test(&module.attrs) {
            visit::visit_item_mod(self, module);
        }
    }

    fn visit_item_impl(&mut self, block: &'ast syn::ItemImpl) {
        if !is_test(&block.attrs) {
            visit::visit_item_impl(self, block);
        }
    }

    fn visit_path_segment(&mut self, segment: &'ast syn::PathSegment) {
        if FUNCTION_TRAITS.iter().any(|name| segment.ident == name)
            && let syn::PathArguments::Parenthesized(arguments) = &segment.arguments
            && arguments
                .inputs
                .iter()
                .any(|input| names_priority(&input.ty))
        {
            let (line, column) = syntax::place(segment.ident.span());
            self.places.push((line, column, VALUE));
        }
        visit::visit_path_segment(self, segment);
    }

    fn visit_type_fn_ptr(&mut self, function: &'ast syn::TypeFnPtr) {
        if function
            .inputs
            .iter()
            .any(|input| names_priority(&input.ty))
        {
            let (line, column) = syntax::place(function.fn_token.span);
            self.places.push((line, column, VALUE));
        }
        visit::visit_type_fn_ptr(self, function);
    }

    fn visit_type_tuple(&mut self, tuple: &'ast syn::TypeTuple) {
        let priority = tuple.elems.iter().any(|element| {
            matches!(element, syn::Type::Path(path)
                if path.path.segments.last().is_some_and(|segment| segment.ident == "Priority"))
        });
        // A pair, or a triple with the catalogue's message beside the two.
        let beside = match tuple.elems.len() {
            2 => true,
            3 => tuple.elems.iter().any(is_message),
            _ => false,
        };
        if priority && beside && tuple.elems.iter().any(is_text) {
            let (line, column) = syntax::place(tuple.paren_token.span.open());
            self.places.push((line, column, TUPLE));
        }
        visit::visit_type_tuple(self, tuple);
    }
}

/// The helpers among `functions`, those of every crate, to the fixed
/// point: those whose parameter a call hands on where its callee takes a
/// line -- a maker's text, or a helper's parameter that is a line, the
/// helper found by its name and as many arguments as it takes: a function
/// called by its path among the functions of the crate the path names (its
/// caller's own, or another of the workspace), a method called on `self`
/// among its file's methods. The parameters that hold a text of a tracked
/// function that makes a line in its own body are lines from the start:
/// its attribute says it hands its caller's place on with them, whatever
/// its body does with them.
fn helpers(functions: &[Function]) -> Vec<&Function> {
    type Key<'f> = (&'f str, &'f str, &'f str, usize, bool);
    let mut named: BTreeMap<Key<'_>, Vec<usize>> = BTreeMap::new();
    // Each crate by the name a path calls it by: its directory's last
    // part, its dashes underscores.
    let mut crates: BTreeMap<String, &str> = BTreeMap::new();
    for (at, function) in functions.iter().enumerate() {
        // A method is found within its file, a function within its crate.
        let file = if function.method {
            function.path.as_str()
        } else {
            ""
        };
        named
            .entry((
                &function.krate,
                file,
                &function.name,
                function.arity,
                function.method,
            ))
            .or_default()
            .push(at);
        let folder = function.krate.rsplit('/').next().unwrap_or_default();
        crates.insert(folder.replace('-', "_"), &function.krate);
    }
    let mut lines: Vec<Parameters> = functions
        .iter()
        .map(|function| function.texts.clone())
        .collect();
    loop {
        let mut grew = false;
        for (at, function) in functions.iter().enumerate() {
            for call in &function.calls {
                let callees = match &call.callee {
                    Callee::Maker(_) => None,
                    Callee::Function(krate, name, arity) => {
                        let krate = krate
                            .as_ref()
                            .and_then(|krate| crates.get(krate).copied())
                            .unwrap_or(function.krate.as_str());
                        named.get(&(krate, "", name.as_str(), *arity, false))
                    }
                    Callee::Method(name, arity) => named.get(&(
                        function.krate.as_str(),
                        function.path.as_str(),
                        name.as_str(),
                        *arity,
                        true,
                    )),
                };
                let taking: Parameters = match &call.callee {
                    Callee::Maker(text) => Parameters::from([*text]),
                    Callee::Function(..) | Callee::Method(..) => callees
                        .into_iter()
                        .flatten()
                        .flat_map(|callee| lines[*callee].iter().copied())
                        .collect(),
                };
                for (place, handed) in &call.arguments {
                    if taking.contains(place) {
                        let before = lines[at].len();
                        lines[at].extend(handed.iter().copied());
                        grew |= lines[at].len() > before;
                    }
                }
            }
        }
        if !grew {
            break;
        }
    }
    functions
        .iter()
        .zip(lines)
        .filter_map(|(function, lines)| (!lines.is_empty()).then_some(function))
        .collect()
}

/// Whether `path` is a module of a crate's unit tests in a file of its
/// own -- `tests.rs`, or a file under a `tests/` directory beneath `src/`
/// -- which its parent declares `#[cfg(test)]` (§5d rule 29).
fn is_tests_module(path: &str) -> bool {
    let within = syntax::within_crate(path);
    within.starts_with("src/") && (within.ends_with("/tests.rs") || within.contains("/tests/"))
}

/// Every place in the crates' code outside the tests that loses a journal
/// line's place.
fn check(tree: &Tree) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut functions: Vec<Function> = Vec::new();
    for (path, bytes) in tree.under(PLACES) {
        if !is_production(path) || is_tests_module(path) {
            continue;
        }
        let file = match syntax::read(path, bytes, ID) {
            Ok(file) => file,
            Err(unread) => {
                findings.push(unread);
                continue;
            }
        };
        let mut reader = Reader {
            path,
            uses: uses_of(&file),
            functions: Vec::new(),
            places: Vec::new(),
        };
        reader.visit_file(&file);
        if path.starts_with(JOURNAL_CRATE) {
            // Its types are the construction; a line it makes in a closure
            // loses its place as any crate's does.
            reader.places.retain(|(_, _, message)| *message == CLOSED);
        }
        findings.extend(
            reader
                .places
                .into_iter()
                .map(|(line, column, message)| Finding {
                    path: path.to_owned(),
                    line,
                    column,
                    rule: ID,
                    message: message.to_owned(),
                }),
        );
        functions.extend(reader.functions);
    }
    findings.extend(
        helpers(&functions)
            .into_iter()
            .filter(|function| !function.tracked)
            .map(|function| Finding {
                path: function.path.clone(),
                line: function.place.0,
                column: function.place.1,
                rule: ID,
                message: format!("{} {TRACK}", function.name),
            }),
    );
    findings.sort_by(|one, other| {
        (&one.path, one.line, one.column).cmp(&(&other.path, other.line, other.column))
    });
    findings
}

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    paragraph: "\u{a7}5d rule 27 places",
    holds: "a journal line is said from the place that says the thing, its place kept through \
            every helper it passes",
    // A construction (decision 0279): the place is taken where an entry is
    // made and travels with it; this holds the rest of the code to the
    // helpers that hand it on.
    class: Class::Construction,
    set: Set::Lint,
    reach: Reach::Tree,
    places: PLACES,
    reads: Reads::Rust,
    check,
    breakers: &[
        Case {
            name: "a wrapper without the attribute",
            files: &[(
                "crates/atomos-alpha/src/journal.rs",
                "pub fn say(priority: Priority, text: &str) {\n    atomos_journal::say(priority, &M, text);\n}\n",
            )],
            links: &[],
        },
        Case {
            name: "a wrapper over another crate's helper",
            files: &[
                (
                    "crates/atomos-beta/src/journal.rs",
                    "#[track_caller]\npub fn failed(priority: Priority, what: &str, error: &dyn Error) {\n    \
                     say(priority, &M, &failure(what, error));\n}\n",
                ),
                (
                    "crates/atomos-alpha/src/window.rs",
                    "use atomos_beta::journal;\nfn fail(&self, what: &str, error: &Error) {\n    \
                     journal::failed(Priority::Warning, what, error);\n}\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a tracked function that makes its line in a closure",
            files: &[(
                "crates/atomos-alpha/src/lib.rs",
                "#[track_caller]\nfn accepted(&mut self, socket: &str) -> Option<Deferred> {\n    \
                 (self.failed > 0).then(|| Deferred::new(Priority::Info, &M, format!(\"{socket}: again\")))\n}\n",
            )],
            links: &[],
        },
        Case {
            name: "a helper whose text is a conversion to one",
            files: &[(
                "crates/atomos-alpha/src/lib.rs",
                "fn note(&mut self, text: impl Into<String>) {\n    \
                 self.said.push(Deferred::new(Priority::Info, &M, text));\n}\n",
            )],
            links: &[],
        },
        Case {
            name: "a helper whose text is a type parameter bounded printable",
            files: &[(
                "crates/atomos-alpha/src/lib.rs",
                "fn tell<T>(journal: &mut dyn Journal, what: &T)\nwhere\n    T: Display,\n{\n    \
                 journal.say(Priority::Notice, &M, &format!(\"atomos-alpha: {what}\"));\n}\n",
            )],
            links: &[],
        },
        Case {
            name: "a helper that hands its caller's text on through a binding",
            files: &[(
                "crates/atomos-alpha/src/lib.rs",
                "fn warned(&mut self, journal: &mut dyn Journal, text: String) {\n    \
                 let line = text.as_str();\n    journal.say(Priority::Warning, &M, &*line);\n}\n",
            )],
            links: &[],
        },
        Case {
            name: "a helper that writes its caller's text into a binding and says it",
            files: &[(
                "crates/atomos-alpha/src/lib.rs",
                "fn refused(what: impl Display) {\n    let line = format!(\"{what} was refused\");\n    \
                 say(Priority::Warning, &M, &line);\n}\n",
            )],
            links: &[],
        },
        Case {
            name: "a helper that says each of its caller's lines",
            files: &[(
                "crates/atomos-alpha/src/lib.rs",
                "fn told(lines: &[String]) {\n    for line in lines {\n        \
                 let text = line.as_str();\n        \
                 atomos_journal::record(&Entry::new(Priority::Info, &M, text));\n    }\n}\n",
            )],
            links: &[],
        },
        Case {
            name: "a method that keeps its caller's words as a deferred line",
            files: &[(
                "crates/atomos-alpha/src/lib.rs",
                "impl Session {\n    fn tell(&mut self, priority: Priority, text: String) {\n        \
                 self.said.push(Deferred::new(priority, &M, text));\n    }\n}\n",
            )],
            links: &[],
        },
        Case {
            name: "a function that hands its caller's words to a helper in another file",
            files: &[
                (
                    "crates/atomos-alpha/src/journal.rs",
                    "#[track_caller]\npub fn warn(text: &str) {\n    \
                     atomos_journal::record(&Entry::new(Priority::Warning, &M, text));\n}\n",
                ),
                (
                    "crates/atomos-alpha/src/ending.rs",
                    "fn step(what: &String) {\n    crate::journal::warn(what.as_str());\n}\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a program's say over a handed journal that names the program before the line",
            files: &[(
                "crates/atomos-alpha/src/program.rs",
                "pub fn say(journal: &mut dyn Journal, priority: Priority, text: impl std::fmt::Display) {\n    \
                 journal.record(&Entry::new(priority, &M, &format!(\"atomos-alpha: {text}\")));\n}\n",
            )],
            links: &[],
        },
        Case {
            name: "a function that writes its caller's words after its own into a helper",
            files: &[
                (
                    "crates/atomos-alpha/src/program.rs",
                    "#[track_caller]\npub fn say(journal: &mut dyn Journal, priority: Priority, text: impl std::fmt::Display) {\n    \
                     journal.record(&Entry::new(priority, &M, &format!(\"atomos-alpha: {text}\")));\n}\n",
                ),
                (
                    "crates/atomos-alpha/src/bluetooth.rs",
                    "fn failed(journal: &mut dyn Journal, what: &dyn Display, error: Error) {\n    \
                     crate::program::say(journal, Priority::Warning, format_args!(\"Bluetooth: {what}{}\", said(&error)));\n}\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a function value that takes a priority",
            files: &[(
                "crates/atomos-alpha/src/lib.rs",
                "pub fn serve(say: impl FnMut(Priority, &str)) {}\n",
            )],
            links: &[],
        },
        Case {
            name: "a shared function value in a type alias",
            files: &[(
                "crates/atomos-alpha/src/lib.rs",
                "pub type Say<'a> = &'a (dyn Fn(atomos_journal::Priority, &str) + Sync);\n",
            )],
            links: &[],
        },
        Case {
            name: "a function pointer that takes a priority",
            files: &[(
                "crates/atomos-alpha/src/lib.rs",
                "struct Told { say: fn(Priority, String) }\n",
            )],
            links: &[],
        },
        Case {
            name: "lines kept as tuples",
            files: &[(
                "crates/atomos-alpha/src/lib.rs",
                "struct Screen { said: Vec<(Priority, String)> }\n\
                 fn accepted() -> Option<(Priority, &'static str)> { None }\n\
                 pub type Said = (Priority, &'static message::Message, String);\n",
            )],
            links: &[],
        },
        Case {
            name: "a trait's default method that says its caller's text",
            files: &[(
                "crates/atomos-alpha/src/lib.rs",
                "trait Told {\n    fn tell(&mut self, text: &str) {\n        \
                 say(Priority::Info, &M, (text));\n    }\n}\n",
            )],
            links: &[],
        },
        Case {
            name: "a file that does not parse",
            files: &[("crates/atomos-alpha/src/lib.rs", "fn {")],
            links: &[],
        },
    ],
    passers: &[Case {
        name: "helpers with the attribute, lines of their own, closures, journals handed, \
               deferred lines and the tests",
        files: &[
            (
                "crates/atomos-alpha/src/journal.rs",
                "#[track_caller]\npub fn say(priority: Priority, text: &str) {\n    \
                 atomos_journal::say(priority, &M, text);\n}\n\
                 #[track_caller]\nfn tell(&mut self, text: String) {\n    \
                 self.said.push(Deferred::new(Priority::Info, &M, text));\n}\n",
            ),
            (
                "crates/atomos-alpha/src/lib.rs",
                "fn ending(&mut self, journal: &mut dyn Journal) {\n    \
                 journal.say(Priority::Info, &M, &format!(\"{} ended\", self.name));\n    \
                 for line in self.take_said() {\n        journal.record(&line.entry());\n    }\n}\n\
                 fn each(items: &[u32]) {\n    \
                 items.iter().for_each(|item| say(Priority::Info, &M, &item.to_string()));\n}\n\
                 fn later(text: String) {\n    \
                 std::thread::spawn(async move { say(Priority::Info, &M, &text) });\n}\n\
                 fn record(&self, journal: &mut dyn Journal) {\n    record.say(journal);\n}\n\
                 fn ended(error: &Error, path: &Path) {\n    \
                 say(Priority::Warning, &M, &format!(\"{} could not be read: {error}\", path.display()));\n}\n\
                 fn tell(priority: Priority, count: u32) {\n    \
                 say(priority, &M, &format!(\"{count} left\"));\n    say(priority, &M, \"done\");\n}\n\
                 fn counted(count: usize) -> usize {\n    count.saturating_add(1)\n}\n\
                 fn uses_counted(count: usize) {\n    let _ = counted(count);\n}\n\
                 fn worded(priority: Priority) -> &'static str { priority.word() }\n\
                 fn read_chain(context: &Context) {\n    unread.say(offset, context);\n}\n\
                 fn serve(serving: Serving) {\n    let serving = format!(\"serving {}\", serving.name);\n    \
                 say(Priority::Info, &M, &serving);\n}\n\
                 fn rejoined(why: &str) {\n    \
                 let say = |priority: Priority, _: &Message, text: &str| kept.push((priority, text.len()));\n    \
                 say(Priority::Warning, &M, why);\n}\n\
                 fn linked(device: &str, error: Error) {\n    \
                 say(Priority::Error, &M, format_args!(\"saying {device}'s link: {error}\"));\n}\n\
                 struct Kept { said: Vec<Deferred>, pairs: Vec<(Priority, u32)>, \
                 sizes: Vec<(Priority, [u8; 2])>, told: Vec<(Priority, String, i32)> }\n\
                 fn later_bound(text: &str) {\n    let line;\n    line = 1;\n}\n\
                 trait Told {\n    #[cfg(test)]\n    fn told(text: &str) { say(Priority::Info, &M, text); }\n}\n\
                 fn sends(send: impl FnMut(&Deferred)) {}\n\
                 macro_rules! saying { ($text:expr) => { say(Priority::Info, &M, $text) }; }\n",
            ),
            (
                "crates/atomos-alpha/src/test_free.rs",
                "#[cfg(test)]\nmod tests {\n    fn helper(text: &str) { say(Priority::Info, &M, text); }\n    \
                 type Lines = Vec<(Priority, String)>;\n}\n\
                 #[test]\nfn told(text: &str) { say(Priority::Info, &M, text); }\n",
            ),
            (
                "crates/atomos-alpha/src/tracked.rs",
                "use atomos_beta::journal;\n\
                 #[track_caller]\nfn ended(&self, text: &str) {\n    \
                 let tidy = |count: u32| count + 1;\n    say(Priority::Info, &M, text);\n}\n\
                 fn quiet(error: &Error) {\n    \
                 journal::failed(Priority::Info, \"the cache could not be read\", error);\n}\n\
                 fn opened(path: &str) -> String {\n    std::fs::read_to_string(path)\n}\n\
                 async fn run(&self, message: &str) {\n    \
                 journal::failed(Priority::Warning, message, &error);\n}\n",
            ),
            (
                "crates/atomos-beta/src/journal.rs",
                "#[track_caller]\npub fn failed(priority: Priority, what: &str, error: &dyn Error) {\n    \
                 say(priority, &M, &failure(what, error));\n}\n",
            ),
            (
                "crates/atomos-alpha/src/input/tests.rs",
                "fn lines_said(reader: &mut Reader) -> Vec<(Priority, String)> { vec![] }\n",
            ),
            (
                "crates/atomos-journal/src/entry.rs",
                "pub fn parts(&self) -> (Priority, &str) { (self.priority, &self.text) }\n",
            ),
            (
                "crates/atomos-alpha/tests/journal.rs",
                "fn helper(text: &str) { say(Priority::Info, &M, text); }\n\
                 type Lines = Vec<(Priority, String)>;\n\
                 fn hand(say: impl FnMut(Priority, &str)) {}\n",
            ),
        ],
        links: &[],
    }],
};

#[cfg(test)]
mod tests {
    use super::RULE;
    use crate::Tree;

    /// A finding names the helper at its name, and the way instead;
    /// the chain of the call graph found in the order the crate's files
    /// lie (oracle: the rule's text, decision 0256 §3 amended 2026-12-28).
    #[test]
    fn a_finding_names_the_helper_at_its_name_and_the_attribute_it_needs() {
        let mut tree = Tree::new();
        tree.insert(
            "crates/atomos-alpha/src/lib.rs",
            b"\nfn told(what: &str) {\n    crate::step(what);\n}\n\n\
              fn step(text: &str) {\n    say(Priority::Info, &M, text);\n}\n"
                .to_vec(),
        );
        let found = (RULE.check)(&tree);
        let places: Vec<(usize, usize)> = found
            .iter()
            .map(|finding| (finding.line, finding.column))
            .collect();
        assert_eq!(places, [(2, 4), (6, 4)], "{found:?}");
        assert!(
            found[0]
                .message
                .starts_with("told passes on a journal line")
        );
        assert!(found[1].message.contains("give it #[track_caller]"));
    }

    /// The names a format string captures, by equivalence class: a name, one
    /// with a format, positions and escapes, which are none.
    #[test]
    fn a_format_string_captures_only_its_names() {
        assert_eq!(
            super::captures("{what} and {why:?}, {0} {} {{literal}} {1x}"),
            ["what", "why"]
        );
    }
}
