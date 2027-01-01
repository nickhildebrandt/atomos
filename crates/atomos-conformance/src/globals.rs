// SPDX-License-Identifier: Apache-2.0

//! §5d rule 54, a view's state is no global: no global with interior
//! mutability in the crates of the user interface library, the crates on
//! its runtime and the other crates of their components (the desktop's
//! rulebook R4.3 rule 1; decision 0393; frameworks §7 rule 2).
//!
//! A view is a non-capturing function of its scope's props and its
//! context, and the context records every read, so that a scope runs again
//! when, and only when, what it read changed. That is the construction. A
//! global with interior mutability is state the runtime cannot see: a view
//! that reads it goes stale unseen in a release build, and the debug
//! build's second run finds it only on a path a test exercises. This rule
//! holds every crate it could be written in to the construction.
//!
//! [`RULE`]: the crates it reads are those decision 0393 point 4 names as
//! the library's ([`LIBRARY`]); every member whose build links
//! `atomos-view`, directly or through another member that does -- an app
//! on `atomos-application` among them; and every other crate of the
//! component of such a member, its place in the domain table
//! (`desktop/apps/<app>`) -- an app's model crate, which a view reads
//! through. A crate that names the runtime only for its tests is none of
//! them. Of each, the Rust its product compiles and its examples show --
//! under `src/`, its build script and `examples/`, outside the files and
//! items the crate's one reading of test code takes for a test's
//! ([`TestCode`], [`crate::secrets::is_tests`]) -- in its syntax tree, and
//! in the tokens of every macro it invokes or defines. It fails:
//!
//! - a `static` whose type names a cell, a lock, a value set once or an
//!   atomic ([`HOLDERS`], a name beginning `Atomic`), at any depth of the
//!   type -- an argument, an array's element, a reference's target -- but a
//!   function pointer's parameters and `PhantomData`'s, which hold no
//!   value; or a type the crate defines (a struct's, an enum's or a
//!   union's field, an alias) that does, to any depth. A name is read as
//!   its file imports it, renamed or not, and a name the crate defines as
//!   its definition, unless a path from another crate writes it -- one
//!   that begins with `::` or at a segment that is no module the crate
//!   declares;
//! - a `static mut`, of any type;
//! - a `static` in a macro's tokens whose type a macro's variable writes,
//!   which no reading of the definition can judge;
//! - every `static` `thread_local!` or `lazy_static!` declares, by any
//!   path, such a macro where it declares none, and an import or a path
//!   that names either, under which it could be written by another name.
//!
//! A `const`, a `static` of plain data, and the tests are left alone. No
//! list admits a global: what the library keeps beside a view's state is
//! owned by a value -- a runtime's identity is an allocation of its own,
//! held by the runtime and its handles -- never by the process. A file the
//! rule cannot read is a finding too (fail closed).
//!
//! What it reads, it reads by name: a type of another crate that holds a
//! cell behind a name of its own, a global reached through a function of a
//! crate outside these, a `static` a foreign macro writes into its
//! expansion, a name a glob imports and a trait object's hidden type it
//! cannot see. Clippy's `disallowed-macros` cannot hold these crates alone:
//! Clippy reads one configuration, the nearest `clippy.toml` above a
//! crate's manifest, never two merged, and §7a rule 17 refuses every
//! configuration but the root's, whose row would refuse `thread_local!` in
//! every crate of the workspace; and no list of Clippy's says "a `static`
//! whose type holds this", which `disallowed-types` would refuse wherever
//! the type is named. So the refusal is this rule's alone. The debug
//! build's check of the runtime (`Checking::Twice`) finds what it cannot,
//! on a path a test exercises.

use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use proc_macro2::{Delimiter, Span, TokenStream, TokenTree};
use syn::visit::{self, Visit};

use crate::secrets::is_tests;
use crate::syntax::{self, is_punct_of, is_rust, is_test, within_crate};
use crate::test_code::TestCode;
use crate::workspace::{self, Member, Workspace};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-GLOBALS-1";

/// What the rule reads: the workspace's manifests and crates.
const PLACES: &[&str] = &["Cargo.toml", "crates/"];

/// The view runtime, whose dependents the rule reads.
const RUNTIME: &str = "atomos-view";

/// The library's crates, as decision 0393 point 4 names them: those below
/// the runtime too, which do not link it.
const LIBRARY: [&str; 17] = [
    "atomos-application",
    "atomos-components",
    "atomos-display",
    "atomos-editing",
    "atomos-font-index",
    "atomos-gallery",
    "atomos-icon-pack",
    "atomos-layout",
    "atomos-media-host",
    "atomos-renderer",
    "atomos-scene",
    "atomos-semantics",
    "atomos-source",
    "atomos-style",
    "atomos-text",
    "atomos-view",
    "atomos-view-testkit",
];

/// The types that hold a value their owner changes through a shared
/// reference, by their names: the standard library's cells, locks, values
/// set once and thread-local keys, and those of the crates the workspace
/// links -- `parking_lot`'s and `lock_api`'s locks, `once_cell`'s values set
/// once, `thread_local`'s per-thread value. An atomic is every name
/// beginning [`ATOMIC`].
const HOLDERS: [&str; 25] = [
    "Cell",
    "FairMutex",
    "LazyCell",
    "LazyLock",
    "Lazy",
    "LocalKey",
    "Mutex",
    "Once",
    "OnceBool",
    "OnceBox",
    "OnceCell",
    "OnceLock",
    "OnceNonZeroUsize",
    "OnceRef",
    "RawFairMutex",
    "RawMutex",
    "RawReentrantMutex",
    "RawRwLock",
    "RefCell",
    "ReentrantLock",
    "ReentrantMutex",
    "RwLock",
    "SyncUnsafeCell",
    "ThreadLocal",
    "UnsafeCell",
];

/// How every atomic's name begins: the standard library's, and
/// `portable-atomic`'s and crossbeam's alike.
const ATOMIC: &str = "Atomic";

/// The macros that declare a global with interior mutability, whatever
/// type it is of.
const MACROS: [&str; 2] = ["lazy_static", "thread_local"];

/// The first segments of a path that names an item of the crate itself.
const OWN: [&str; 4] = ["crate", "self", "super", "Self"];

/// What a finding says after what it found.
const INSTEAD: &str = "a view reads state only through its context, which records the read so \
                       that its scope runs again when the state changes, and a global it reads \
                       leaves the screen stale unseen (the desktop's rulebook R4.3 rule 1): keep \
                       the state in a model the runtime owns and read it through the view's \
                       context, and what no view reads in a value that owns it";

/// Whether the type named `name` holds a value changed through a shared
/// reference.
fn is_holder(name: &str) -> bool {
    HOLDERS.contains(&name) || name.starts_with(ATOMIC)
}

/// Why a crate is read: of the library, on its runtime, or of a component
/// on it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Held {
    /// One of [`LIBRARY`].
    Library,
    /// A member whose build links the runtime.
    OnTheRuntime,
    /// Another crate of the component, by its place, of a member on the
    /// runtime.
    Component(String),
}

impl Held {
    /// The crate's part, as a finding says it.
    fn said(&self) -> String {
        match self {
            Self::Library => "a crate of the user interface library (decision 0393)".to_owned(),
            Self::OnTheRuntime => "a crate on the view runtime, atomos-view".to_owned(),
            Self::Component(place) => {
                format!("a crate of {place}, a component on the view runtime, atomos-view")
            }
        }
    }
}

/// Every member the rule reads, with why, in the order of their names: the
/// library's, those whose build links the runtime, to the fixed point, and
/// the other crates of their components.
fn held(workspace: &Workspace) -> Vec<(&Member, Held)> {
    let mut on: BTreeSet<&str> = BTreeSet::from([RUNTIME]);
    loop {
        let more: Vec<&str> = workspace
            .members
            .iter()
            .filter(|member| !on.contains(member.name.as_str()))
            .filter(|member| {
                workspace
                    .edges(member)
                    .iter()
                    .any(|(_, linked)| on.contains(linked.name.as_str()))
            })
            .map(|member| member.name.as_str())
            .collect();
        if more.is_empty() {
            break;
        }
        on.extend(more);
    }
    let is_library = |member: &Member| LIBRARY.contains(&member.name.as_str());
    // The components on the runtime: the places, `<domain>/<group>/<component>`,
    // of its members outside the library.
    let components: BTreeSet<String> = workspace
        .members
        .iter()
        .filter(|member| on.contains(member.name.as_str()) && !is_library(member))
        .filter_map(Member::place)
        .filter(|place| place.component().is_some())
        .map(|place| place.to_string())
        .collect();
    workspace
        .members
        .iter()
        .filter_map(|member| {
            if is_library(member) {
                return Some((member, Held::Library));
            }
            if on.contains(member.name.as_str()) {
                return Some((member, Held::OnTheRuntime));
            }
            member
                .place()
                .map(|place| place.to_string())
                .filter(|place| components.contains(place))
                .map(|place| (member, Held::Component(place)))
        })
        .collect()
}

/// A name a type is written with: the last segment of its path, and the
/// segment its path begins at where that may be another crate's --
/// `std` of `std::cell::Cell`, `grid` of `grid::Cell` -- or `::` for a path
/// that begins with it; none for a name written alone or under `crate`,
/// `self`, `super` or `Self`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Word {
    /// The name.
    name: String,
    /// The segment its path begins at, where it may be another crate's.
    root: Option<String>,
}

impl Word {
    /// Whether another crate's path writes it: one that begins with `::`,
    /// or at a segment that is no module of the crate's own, `modules`.
    fn is_foreign(&self, modules: &BTreeSet<String>) -> bool {
        self.root
            .as_ref()
            .is_some_and(|root| !modules.contains(root))
    }
}

/// The segment a path whose first segment is `first`, of `length`
/// segments, leading `::` or not, begins at where it may be another
/// crate's ([`Word::root`]).
fn root_of(first: &str, length: usize, leading: bool) -> Option<String> {
    if leading {
        Some("::".to_owned())
    } else {
        (length > 1 && !OWN.contains(&first)).then(|| first.to_owned())
    }
}

/// The names a file imports, each by the name the file writes it under,
/// with the name it is of and whether another crate's path imports it:
/// `use std::sync::Mutex as Lock;` imports `Mutex` under `Lock`. A glob
/// imports no name the rule reads.
#[derive(Clone, Default)]
struct Imports(BTreeMap<String, Word>);

impl Imports {
    /// The imports of `tree`, under the path `prefix` with its leading
    /// `::`.
    fn read(&mut self, tree: &syn::UseTree, prefix: &mut Vec<String>, leading: bool) {
        match tree {
            syn::UseTree::Path(path) => {
                prefix.push(syntax::unraw(&path.ident));
                self.read(&path.tree, prefix, leading);
                prefix.pop();
            }
            syn::UseTree::Name(name) => self.import(&name.ident, &name.ident, prefix, leading),
            syn::UseTree::Rename(renamed) => {
                self.import(&renamed.rename, &renamed.ident, prefix, leading);
            }
            syn::UseTree::Group(group) => {
                for each in &group.items {
                    self.read(each, prefix, leading);
                }
            }
            syn::UseTree::Glob(_) => {}
        }
    }

    /// `of`, imported under `under` by the path `prefix`, with its leading
    /// `::` or not.
    fn import(&mut self, under: &syn::Ident, of: &syn::Ident, prefix: &[String], leading: bool) {
        let first = prefix.first().map_or("", String::as_str);
        let word = Word {
            name: syntax::unraw(of),
            root: root_of(first, prefix.len() + 1, leading),
        };
        self.0.insert(syntax::unraw(under), word);
    }

    /// `word` as the file imports it: the name it is of where the file
    /// writes it alone under an imported name.
    fn resolve(&self, word: Word) -> Word {
        match self.0.get(&word.name) {
            Some(imported) if word.root.is_none() => imported.clone(),
            _ => word,
        }
    }
}

impl<'ast> Visit<'ast> for Imports {
    fn visit_item_use(&mut self, used: &'ast syn::ItemUse) {
        self.read(&used.tree, &mut Vec::new(), used.leading_colon.is_some());
    }
}

/// The imports of `file`, wherever its `use` items stand.
fn imports_of(file: &syn::File) -> Imports {
    let mut imports = Imports::default();
    imports.visit_file(file);
    imports
}

/// Every name the identifiers of `tokens` write a path's segment with, at
/// any depth, each with whether another crate's path writes it.
fn token_words(tokens: TokenStream, words: &mut BTreeSet<Word>) {
    let tokens: Vec<TokenTree> = tokens.into_iter().collect();
    let mut first = String::new();
    let mut length = 0_usize;
    let mut leading = false;
    for (at, token) in tokens.iter().enumerate() {
        match token {
            TokenTree::Ident(name) => {
                let joined = at >= 2
                    && is_punct_of(tokens.get(at - 1), ':')
                    && is_punct_of(tokens.get(at - 2), ':');
                if joined && length > 0 {
                    length += 1;
                } else {
                    first = syntax::unraw(name);
                    length = 1;
                    leading = joined;
                }
                words.insert(Word {
                    name: syntax::unraw(name),
                    root: root_of(&first, length, leading),
                });
            }
            TokenTree::Group(group) => token_words(group.stream(), words),
            TokenTree::Punct(_) | TokenTree::Literal(_) => {}
        }
    }
}

/// The names a type is written with: its paths' last segments, their
/// arguments' and a macro's tokens among them -- but a function pointer's
/// parameters and result and `PhantomData`'s argument, of which a value
/// holds none.
#[derive(Default)]
struct Names(BTreeSet<Word>);

impl<'ast> Visit<'ast> for Names {
    fn visit_path(&mut self, path: &'ast syn::Path) {
        let first = path
            .segments
            .first()
            .map_or_default(|segment| syntax::unraw(&segment.ident));
        if let Some(last) = path.segments.last()
            && last.ident != "PhantomData"
        {
            self.0.insert(Word {
                name: syntax::unraw(&last.ident),
                root: root_of(&first, path.segments.len(), path.leading_colon.is_some()),
            });
            visit::visit_path(self, path);
        }
    }

    fn visit_type_fn_ptr(&mut self, _: &'ast syn::TypeFnPtr) {}

    fn visit_macro(&mut self, invoked: &'ast syn::Macro) {
        token_words(invoked.tokens.clone(), &mut self.0);
    }
}

/// The names `written` -- a type, the fields of one -- is written with.
fn names_of(written: impl FnOnce(&mut Names)) -> BTreeSet<Word> {
    let mut names = Names::default();
    written(&mut names);
    names.0
}

/// The types a crate's product defines, each by its name with the names
/// its fields or its alias are written with, as their file imports them:
/// two of one name are read as one, the stricter reading.
#[derive(Default)]
struct Defined {
    /// Each type by its name.
    types: BTreeMap<String, BTreeSet<Word>>,
    /// The modules the crate declares, by their names: a path that begins
    /// at one is the crate's own.
    modules: BTreeSet<String>,
    /// The imports of the file being read.
    imports: Imports,
}

impl Defined {
    /// `name` defined with `names`, as the file imports them.
    fn define(&mut self, name: &syn::Ident, names: BTreeSet<Word>) {
        let resolved: Vec<Word> = names
            .into_iter()
            .map(|word| self.imports.resolve(word))
            .collect();
        self.types
            .entry(syntax::unraw(name))
            .or_default()
            .extend(resolved);
    }

    /// Each defined type that holds a holder, with the holder it reaches
    /// first: directly, or through another defined type, to the fixed
    /// point.
    fn holders(&self) -> BTreeMap<String, String> {
        let mut held: BTreeMap<String, String> = BTreeMap::new();
        loop {
            let more: Vec<(String, String)> = self
                .types
                .iter()
                .filter(|(name, _)| !held.contains_key(*name))
                .filter_map(|(name, names)| {
                    reached(names, self, &held).map(|holder| (name.clone(), holder))
                })
                .collect();
            if more.is_empty() {
                return held;
            }
            held.extend(more);
        }
    }
}

/// The holder `names` reach: a holder of their own first -- one another
/// crate's path writes, or one the crate does not define, its definitions
/// and modules being `defined`'s -- then one a type of the crate's own
/// holds, of `held`.
fn reached(
    names: &BTreeSet<Word>,
    defined: &Defined,
    held: &BTreeMap<String, String>,
) -> Option<String> {
    let foreign = |word: &Word| word.is_foreign(&defined.modules);
    names
        .iter()
        .find(|word| {
            is_holder(&word.name) && (foreign(word) || !defined.types.contains_key(&word.name))
        })
        .map(|word| word.name.clone())
        .or_else(|| {
            names.iter().filter(|word| !foreign(word)).find_map(|word| {
                held.get(&word.name)
                    .map(|holder| format!("{}, which holds {holder}", word.name))
            })
        })
}

impl<'ast> Visit<'ast> for Defined {
    fn visit_item(&mut self, item: &'ast syn::Item) {
        if !is_tests(item) {
            visit::visit_item(self, item);
        }
    }

    fn visit_impl_item_fn(&mut self, function: &'ast syn::ImplItemFn) {
        if !is_test(&function.attrs) {
            visit::visit_impl_item_fn(self, function);
        }
    }

    fn visit_item_mod(&mut self, module: &'ast syn::ItemMod) {
        self.modules.insert(syntax::unraw(&module.ident));
        visit::visit_item_mod(self, module);
    }

    fn visit_item_struct(&mut self, item: &'ast syn::ItemStruct) {
        let names = names_of(|names| {
            for field in &item.fields {
                names.visit_type(&field.ty);
            }
        });
        self.define(&item.ident, names);
        visit::visit_item_struct(self, item);
    }

    fn visit_item_enum(&mut self, item: &'ast syn::ItemEnum) {
        let names = names_of(|names| {
            for field in item.variants.iter().flat_map(|variant| &variant.fields) {
                names.visit_type(&field.ty);
            }
        });
        self.define(&item.ident, names);
        visit::visit_item_enum(self, item);
    }

    fn visit_item_union(&mut self, item: &'ast syn::ItemUnion) {
        let names = names_of(|names| {
            for field in &item.fields.named {
                names.visit_type(&field.ty);
            }
        });
        self.define(&item.ident, names);
        visit::visit_item_union(self, item);
    }

    fn visit_item_type(&mut self, item: &'ast syn::ItemType) {
        let names = names_of(|names| names.visit_type(&item.ty));
        self.define(&item.ident, names);
        visit::visit_item_type(self, item);
    }
}

/// A global the rule refuses: its name, its place, and what it is.
struct Global {
    /// Its name as written: a static's, or a macro's.
    name: String,
    /// Where it is written.
    span: Span,
    /// What it is, as a finding says it after its name.
    what: String,
}

/// A `static` written in a macro's tokens.
struct Declared {
    /// Its name as written, a macro's variable with its `$`.
    name: String,
    /// Where its name is written.
    span: Span,
    /// Whether it is a `static mut`.
    mutable: bool,
    /// Whether a macro's variable writes its type, or a part of it.
    variable: bool,
    /// The names its type is written with.
    names: BTreeSet<Word>,
}

/// The tokens of a `static`'s type, from `tokens[start]` to the `=` or
/// `;` that ends it outside the angles of its generics.
fn type_tokens(tokens: &[TokenTree], start: usize) -> (TokenStream, usize) {
    let mut angles = 0_usize;
    let mut end = start;
    while let Some(token) = tokens.get(end) {
        if let TokenTree::Punct(punct) = token {
            let after_minus = end > start && is_punct_of(tokens.get(end - 1), '-');
            match punct.as_char() {
                '<' => angles += 1,
                '>' if !after_minus => angles = angles.saturating_sub(1),
                ';' => break,
                '=' if angles == 0 => break,
                _ => {}
            }
        }
        end += 1;
    }
    (tokens[start..end].iter().cloned().collect(), end)
}

/// Whether `tokens` hold a macro's variable, `$`, at any depth.
fn holds_variable(tokens: TokenStream) -> bool {
    tokens.into_iter().any(|token| match token {
        TokenTree::Punct(punct) => punct.as_char() == '$',
        TokenTree::Group(group) => holds_variable(group.stream()),
        TokenTree::Ident(_) | TokenTree::Literal(_) => false,
    })
}

/// The `static` whose keyword is `tokens[at]`, where it declares one: its
/// `mut` or `ref`, its name, a `:` and its type. A lifetime's `'static`
/// declares nothing.
fn declaration(tokens: &[TokenTree], at: usize) -> Option<(Declared, usize)> {
    if at > 0 && is_punct_of(tokens.get(at - 1), '\'') {
        return None;
    }
    let mut next = at + 1;
    let mut mutable = false;
    if let Some(TokenTree::Ident(word)) = tokens.get(next)
        && (word == "mut" || word == "ref")
    {
        mutable = word == "mut";
        next += 1;
    }
    let (name, span) = match tokens.get(next)? {
        TokenTree::Ident(name) => (syntax::unraw(name), name.span()),
        TokenTree::Punct(dollar) if dollar.as_char() == '$' => {
            let TokenTree::Ident(variable) = tokens.get(next + 1)? else {
                return None;
            };
            next += 1;
            (format!("${variable}"), dollar.span())
        }
        TokenTree::Group(_) | TokenTree::Punct(_) | TokenTree::Literal(_) => return None,
    };
    next += 1;
    if !is_punct_of(tokens.get(next), ':') || is_punct_of(tokens.get(next + 1), ':') {
        return None;
    }
    let (written, end) = type_tokens(tokens, next + 1);
    let variable = holds_variable(written.clone());
    let mut names = BTreeSet::new();
    token_words(written, &mut names);
    Some((
        Declared {
            name,
            span,
            mutable,
            variable,
            names,
        },
        end,
    ))
}

/// Whether `tokens[at]` opens an attribute that makes what follows a
/// test's: `#` and its brackets, `#[cfg(test)]`.
fn opens_a_test_attribute(tokens: &[TokenTree], at: usize) -> bool {
    is_punct_of(tokens.get(at), '#')
        && matches!(tokens.get(at + 1), Some(TokenTree::Group(body))
            if body.delimiter() == Delimiter::Bracket
                && syntax::is_test_attribute_of(body.stream()))
}

/// The reader of a crate's product file: every global it refuses.
struct Reader<'a> {
    /// The types and modules the crate defines.
    defined: &'a Defined,
    /// The types the crate defines that hold a holder, each with the
    /// holder it reaches.
    holders: &'a BTreeMap<String, String>,
    /// The file's imports.
    imports: &'a Imports,
    /// What it found.
    found: Vec<Global>,
}

impl Reader<'_> {
    /// The static `name` at `span`, of the type written with `names`,
    /// `mutable` or not: refused where it is mutable or its type holds a
    /// holder.
    fn judge(&mut self, name: String, span: Span, mutable: bool, names: BTreeSet<Word>) {
        let names: BTreeSet<Word> = names
            .into_iter()
            .map(|word| self.imports.resolve(word))
            .collect();
        let what = if mutable {
            Some("a mutable global, a static mut".to_owned())
        } else {
            reached(&names, self.defined, self.holders).map(|holder| {
                format!("a global with interior mutability, a static whose type holds {holder}")
            })
        };
        if let Some(what) = what {
            self.found.push(Global { name, span, what });
        }
    }

    /// Every global `tokens` declare -- a macro's, invoked or defined --
    /// each `static` refused whatever its type where `within` names the
    /// macro that declares it, and by its type elsewhere. A test's
    /// attribute marks the one item it stands on, to its `;` or its body,
    /// the first brace group after it: a `static` it stands on, or one in
    /// that body, is a test's, and the item after it the product's.
    fn tokens(&mut self, tokens: TokenStream, within: Option<&str>) {
        let tokens: Vec<TokenTree> = tokens.into_iter().collect();
        let mut tested = false;
        let mut at = 0;
        while let Some(token) = tokens.get(at) {
            match token {
                TokenTree::Punct(_) if opens_a_test_attribute(&tokens, at) => {
                    tested = true;
                    at += 2;
                    continue;
                }
                TokenTree::Punct(end) if end.as_char() == ';' => tested = false,
                TokenTree::Ident(word) if word == "static" => {
                    if let Some((declared, end)) = declaration(&tokens, at) {
                        if !tested {
                            self.declared(declared, within);
                        }
                        tested = false;
                        at = end;
                        continue;
                    }
                }
                TokenTree::Ident(word) if MACROS.iter().any(|name| word == name) => {
                    let name = syntax::unraw(word);
                    let pathed = at >= 2
                        && is_punct_of(tokens.get(at - 1), ':')
                        && is_punct_of(tokens.get(at - 2), ':');
                    match (tokens.get(at + 1), tokens.get(at + 2)) {
                        (Some(TokenTree::Punct(bang)), Some(TokenTree::Group(body)))
                            if bang.as_char() == '!' =>
                        {
                            self.invoked(&name, word.span(), body.stream());
                            at += 3;
                            continue;
                        }
                        _ if pathed => self.found.push(Global {
                            span: word.span(),
                            what: "a macro that declares a global, named here by its path"
                                .to_owned(),
                            name,
                        }),
                        _ => {}
                    }
                }
                // The body of an item under a test's attribute is the test's,
                // and ends what the attribute marks: the item it stands on.
                TokenTree::Group(group) if group.delimiter() == Delimiter::Brace && tested => {
                    tested = false;
                }
                TokenTree::Group(group) => self.tokens(group.stream(), within),
                TokenTree::Ident(_) | TokenTree::Punct(_) | TokenTree::Literal(_) => {}
            }
            at += 1;
        }
    }

    /// The `static` `declared` in a macro's tokens, `within` the macro of
    /// [`MACROS`] that declares it or none.
    fn declared(&mut self, declared: Declared, within: Option<&str>) {
        let Declared {
            name,
            span,
            mutable,
            variable,
            names,
        } = declared;
        match within {
            Some(declaring) => self.found.push(Global {
                name,
                span,
                what: format!("a global {declaring}! declares"),
            }),
            None if variable && !mutable => self.found.push(Global {
                name,
                span,
                what: "a global whose type a macro's variable writes, which no reading of the \
                       macro can judge"
                    .to_owned(),
            }),
            None => self.judge(name, span, mutable, names),
        }
    }

    /// The macro `name`, one of [`MACROS`], invoked at `span` with `body`:
    /// each `static` it declares, or the macro itself where it declares
    /// none.
    fn invoked(&mut self, name: &str, span: Span, body: TokenStream) {
        let before = self.found.len();
        self.tokens(body, Some(name));
        if self.found.len() == before {
            self.found.push(Global {
                name: name.to_owned(),
                span,
                what: "a macro that declares a global, invoked here declaring none".to_owned(),
            });
        }
    }

    /// The import of `imported`, where it names one of [`MACROS`].
    fn imported(&mut self, imported: &proc_macro2::Ident) {
        let name = syntax::unraw(imported);
        if MACROS.contains(&name.as_str()) {
            self.found.push(Global {
                span: imported.span(),
                what: "a macro that declares a global, imported here, under which it is \
                       written by any name"
                    .to_owned(),
                name,
            });
        }
    }
}

impl<'ast> Visit<'ast> for Reader<'_> {
    fn visit_item(&mut self, item: &'ast syn::Item) {
        if !is_tests(item) {
            visit::visit_item(self, item);
        }
    }

    fn visit_impl_item_fn(&mut self, function: &'ast syn::ImplItemFn) {
        if !is_test(&function.attrs) {
            visit::visit_impl_item_fn(self, function);
        }
    }

    fn visit_impl_item_const(&mut self, constant: &'ast syn::ImplItemConst) {
        if !is_test(&constant.attrs) {
            visit::visit_impl_item_const(self, constant);
        }
    }

    fn visit_trait_item_fn(&mut self, function: &'ast syn::TraitItemFn) {
        if !is_test(&function.attrs) {
            visit::visit_trait_item_fn(self, function);
        }
    }

    fn visit_item_static(&mut self, item: &'ast syn::ItemStatic) {
        let names = names_of(|names| names.visit_type(&item.ty));
        let mutable = matches!(item.mutability, syn::StaticMutability::Mut(_));
        self.judge(
            syntax::unraw(&item.ident),
            item.ident.span(),
            mutable,
            names,
        );
        visit::visit_item_static(self, item);
    }

    fn visit_macro(&mut self, invoked: &'ast syn::Macro) {
        // A macro is named by the last segment of its path, however long.
        if let Some(segment) = invoked.path.segments.last()
            && let Some(refused) = MACROS
                .iter()
                .find(|refused| syntax::unraw(&segment.ident) == **refused)
        {
            self.invoked(refused, segment.ident.span(), invoked.tokens.clone());
        } else {
            self.tokens(invoked.tokens.clone(), None);
        }
    }

    fn visit_use_name(&mut self, name: &'ast syn::UseName) {
        self.imported(&name.ident);
    }

    fn visit_use_rename(&mut self, renamed: &'ast syn::UseRename) {
        self.imported(&renamed.ident);
    }
}

/// Whether the rule reads the file at `path`: a crate's product, or Rust
/// of its `examples/`, which show how an app is written.
fn is_read(tree: &Tree, path: &str) -> bool {
    is_rust(path)
        && (TestCode::of(tree).is_product(path) || within_crate(path).starts_with("examples/"))
}

/// Every global with interior mutability in the library's crates, the
/// crates on its runtime and their components'.
fn check(tree: &Tree) -> Vec<Finding> {
    let workspace = workspace::read(tree);
    let mut findings = Vec::new();
    for (member, why) in held(&workspace) {
        let directory = format!("{}/", member.directory);
        let places = [directory.as_str()];
        let files: Vec<(&str, Rc<syn::File>, Imports)> =
            syntax::parsed(tree, &places, is_read, ID, &mut findings)
                .into_iter()
                .map(|(path, file)| {
                    let imports = imports_of(&file);
                    (path, file, imports)
                })
                .collect();
        let mut defined = Defined::default();
        for (_, file, imports) in &files {
            defined.imports = imports.clone();
            defined.visit_file(file);
        }
        let holders = defined.holders();
        for (path, file, imports) in &files {
            let mut reader = Reader {
                defined: &defined,
                holders: &holders,
                imports,
                found: Vec::new(),
            };
            reader.visit_file(file);
            for global in reader.found {
                let (line, column) = syntax::place(global.span);
                findings.push(Finding {
                    path: (*path).to_owned(),
                    line,
                    column,
                    rule: ID,
                    message: format!(
                        "{} is {}, in {}, {}: {INSTEAD}",
                        global.name,
                        global.what,
                        member.name,
                        why.said()
                    ),
                });
            }
        }
    }
    findings
}

/// The root of a workspace of the runtime alone.
const VIEW_ALONE: (&str, &str) = (
    "Cargo.toml",
    "[workspace]\nmembers = [\"crates/atomos-view\"]\n",
);

/// A workspace of the runtime, a crate of the library below it, one on it,
/// an app on that one with its model and a crate of its component moved
/// into its place, a program of none of them, a crate that names the
/// runtime for its tests alone, and a model of an app on GTK.
const WORKSPACE: [(&str, &str); 10] = [
    (
        "Cargo.toml",
        "[workspace]\nmembers = [\"crates/atomos-view\", \"crates/atomos-scene\", \
         \"crates/atomos-application\", \"crates/atomos-calculator\", \"crates/atomos-cli\", \
         \"crates/atomos-checker\", \"crates/atomos-calculator-model\", \
         \"crates/desktop/apps/calculator/atomos-calculator-answers\", \
         \"crates/atomos-clocks-model\"]\n",
    ),
    (
        "crates/atomos-view/Cargo.toml",
        "[package]\nname = \"atomos-view\"\n",
    ),
    (
        "crates/atomos-scene/Cargo.toml",
        "[package]\nname = \"atomos-scene\"\n",
    ),
    (
        "crates/atomos-application/Cargo.toml",
        "[package]\nname = \"atomos-application\"\n[dependencies]\n\
         atomos-view = { workspace = true }\n",
    ),
    (
        "crates/atomos-calculator/Cargo.toml",
        "[package]\nname = \"atomos-calculator\"\n\n[package.metadata.atomos]\n\
         domain = \"desktop/apps/calculator\"\n\n[dependencies]\n\
         atomos-application.workspace = true\n",
    ),
    (
        "crates/atomos-cli/Cargo.toml",
        "[package]\nname = \"atomos-cli\"\n",
    ),
    (
        "crates/atomos-checker/Cargo.toml",
        "[package]\nname = \"atomos-checker\"\n[dev-dependencies]\n\
         atomos-view = { workspace = true }\n",
    ),
    (
        "crates/atomos-calculator-model/Cargo.toml",
        "[package]\nname = \"atomos-calculator-model\"\n\n[package.metadata.atomos]\n\
         domain = \"desktop/apps/calculator\"\n",
    ),
    (
        "crates/desktop/apps/calculator/atomos-calculator-answers/Cargo.toml",
        "[package]\nname = \"atomos-calculator-answers\"\n",
    ),
    (
        "crates/atomos-clocks-model/Cargo.toml",
        "[package]\nname = \"atomos-clocks-model\"\n\n[package.metadata.atomos]\n\
         domain = \"desktop/apps/clocks\"\n",
    ),
];

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "no global with interior mutability stands in the user interface library's crates, \
            the crates on its runtime and their components'",
    verifies: &[],
    // A construction (decision 0279): the runtime's state, read through the
    // view's context, is the one way a view reads, and no global bypasses
    // it.
    class: Class::Construction,
    set: Set::Lint,
    // Which crates are read rests on their manifests, and a static's type
    // on what the rest of its crate defines.
    reach: Reach::Tree,
    places: PLACES,
    reads: Reads::Rust,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a static of a lock in a crate of the library below the runtime",
            files: &[
                WORKSPACE[0],
                WORKSPACE[2],
                (
                    "crates/atomos-scene/src/lib.rs",
                    "static CACHE: std::sync::Mutex<Vec<u8>> = Mutex::new(Vec::new());\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-scene/src/lib.rs",
                line: 1,
                says: "CACHE is a global with interior mutability, a static whose type holds Mutex, in atomos-scene, a crate of the user interface library (decision 0393): a view",
            }]),
        },
        Breaker {
            name: "an atomic in an app on the runtime through another crate",
            files: &[
                WORKSPACE[0],
                WORKSPACE[1],
                WORKSPACE[3],
                WORKSPACE[4],
                (
                    "crates/atomos-calculator/src/main.rs",
                    "static COUNT: AtomicU32 = AtomicU32::new(0);\nfn main() {}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-calculator/src/main.rs",
                line: 1,
                says: "COUNT is a global with interior mutability, a static whose type holds AtomicU32, in atomos-calculator, a crate on the view runtime, atomos-view: a view reads",
            }]),
        },
        Breaker {
            name: "thread_local! by its whole path, declaring a cell",
            files: &[
                VIEW_ALONE,
                WORKSPACE[1],
                (
                    "crates/atomos-view/src/lib.rs",
                    "std::thread_local! {\n    static TICKS: Cell<u32> = const { Cell::new(0) };\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-view/src/lib.rs",
                line: 2,
                says: "TICKS is a global thread_local! declares, in atomos-view, a crate of the user interface library (decision 0393): a view reads state only through its context,",
            }]),
        },
        Breaker {
            name: "a static nested in a function, in a method and in a trait's method",
            files: &[
                VIEW_ALONE,
                WORKSPACE[1],
                (
                    "crates/atomos-view/src/scope.rs",
                    "fn f() {\n    static SEEN: OnceLock<u8> = OnceLock::new();\n}\n\
                     impl S {\n    fn g() {\n        static LAST: LazyLock<u8> = LazyLock::new(h);\n    }\n}\n\
                     trait T {\n    fn h() {\n        static RUNS: AtomicUsize = AtomicUsize::new(0);\n    }\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-view/src/scope.rs",
                    line: 2,
                    says: "SEEN is a global with interior mutability, a static whose type holds OnceLock, in atomos-view, a crate of the user interface library (decision 0393): a view",
                },
                Expected {
                    path: "crates/atomos-view/src/scope.rs",
                    line: 6,
                    says: "LAST is a global with interior mutability, a static whose type holds LazyLock, in atomos-view, a crate of the user interface library (decision 0393): a view",
                },
                Expected {
                    path: "crates/atomos-view/src/scope.rs",
                    line: 11,
                    says: "RUNS is a global with interior mutability, a static whose type holds AtomicUsize, in atomos-view, a crate of the user interface library (decision 0393): a view",
                },
            ]),
        },
        Breaker {
            name: "a static mut of plain data, and a static of a lock a macro writes its type \
                   with",
            files: &[
                VIEW_ALONE,
                WORKSPACE[1],
                (
                    "crates/atomos-view/src/lib.rs",
                    "static mut COUNT: u32 = 0;\n\
                     static HIDDEN: shared!(std::sync::Mutex<u8>) = make();\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-view/src/lib.rs",
                    line: 1,
                    says: "COUNT is a mutable global, a static mut, in atomos-view, a crate of the user interface library (decision 0393): a view reads state only through its context,",
                },
                Expected {
                    path: "crates/atomos-view/src/lib.rs",
                    line: 2,
                    says: "HIDDEN is a global with interior mutability, a static whose type holds Mutex, in atomos-view, a crate of the user interface library (decision 0393): a view",
                },
            ]),
        },
        Breaker {
            name: "statics of types the crate defines in another file, each holding a cell \
                   through an alias, a struct, an enum's variant, a union's field, an import \
                   under another name or a path through the crate's own module",
            files: &[
                VIEW_ALONE,
                WORKSPACE[1],
                (
                    "crates/atomos-view/src/model.rs",
                    "pub type Inner = Vec<RwLock<u8>>;\npub struct Registry(Inner);\n\
                     pub enum Slot {\n    Empty,\n    Held { registry: Registry },\n}\n\
                     pub union Word {\n    whole: u64,\n    cell: ManuallyDrop<Cell<u8>>,\n}\n",
                ),
                (
                    "crates/atomos-view/src/lib.rs",
                    "static REGISTRY: Registry = Registry(Vec::new());\n\
                     static SLOT: Slot = Slot::Empty;\nstatic WORD: Word = Word { whole: 0 };\n\
                     use crate::model::Registry as Store;\nstatic STORE: Store = make();\n\
                     mod model;\nstatic VIA: model::Registry = make();\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-view/src/lib.rs",
                    line: 1,
                    says: "REGISTRY is a global with interior mutability, a static whose type holds Registry, which holds Inner, which holds RwLock, in atomos-view, a crate of the user",
                },
                Expected {
                    path: "crates/atomos-view/src/lib.rs",
                    line: 2,
                    says: "SLOT is a global with interior mutability, a static whose type holds Slot, which holds Registry, which holds Inner, which holds RwLock, in atomos-view, a crate",
                },
                Expected {
                    path: "crates/atomos-view/src/lib.rs",
                    line: 3,
                    says: "WORD is a global with interior mutability, a static whose type holds Word, which holds Cell, in atomos-view, a crate of the user interface library (decision",
                },
                Expected {
                    path: "crates/atomos-view/src/lib.rs",
                    line: 5,
                    says: "STORE is a global with interior mutability, a static whose type holds Registry, which holds Inner, which holds RwLock, in atomos-view, a crate of the user",
                },
                Expected {
                    path: "crates/atomos-view/src/lib.rs",
                    line: 7,
                    says: "VIA is a global with interior mutability, a static whose type holds Registry, which holds Inner, which holds RwLock, in atomos-view, a crate of the user",
                },
            ]),
        },
        Breaker {
            name: "thread_local imported under another name, and lazy_static! declaring a value \
                   set once",
            files: &[
                VIEW_ALONE,
                WORKSPACE[1],
                (
                    "crates/atomos-view/src/lib.rs",
                    "use std::thread_local as local;\nuse lazy_static::{lazy_static};\n\
                     lazy_static! {\n    pub static ref NAMES: Vec<u8> = Vec::new();\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-view/src/lib.rs",
                    line: 1,
                    says: "thread_local is a macro that declares a global, imported here, under which it is written by any name, in atomos-view, a crate of the user interface library",
                },
                Expected {
                    path: "crates/atomos-view/src/lib.rs",
                    line: 2,
                    says: "lazy_static is a macro that declares a global, imported here, under which it is written by any name, in atomos-view, a crate of the user interface library",
                },
                Expected {
                    path: "crates/atomos-view/src/lib.rs",
                    line: 4,
                    says: "NAMES is a global lazy_static! declares, in atomos-view, a crate of the user interface library (decision 0393): a view reads state only through its context,",
                },
            ]),
        },
        Breaker {
            name: "a macro whose body writes a static of an atomic, one whose static's type a \
                   variable writes, a macro's tokens that invoke thread_local! or name it by its \
                   path, and thread_local! declaring nothing",
            files: &[
                VIEW_ALONE,
                WORKSPACE[1],
                (
                    "crates/atomos-view/src/lib.rs",
                    "macro_rules! counter {\n    ($name:ident) => {\n        \
                     static $name: AtomicU64 = AtomicU64::new(0);\n    };\n}\n\
                     wrapped! { std::thread_local! { static X: u8 = 0; } }\n\
                     named!(std::thread_local);\nthread_local! {}\n\
                     macro_rules! global {\n    ($n:ident, $t:ty, $e:expr) => {\n        \
                     static $n: $t = $e;\n    };\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-view/src/lib.rs",
                    line: 3,
                    says: "$name is a global with interior mutability, a static whose type holds AtomicU64, in atomos-view, a crate of the user interface library (decision 0393): a view",
                },
                Expected {
                    path: "crates/atomos-view/src/lib.rs",
                    line: 6,
                    says: "X is a global thread_local! declares, in atomos-view, a crate of the user interface library (decision 0393): a view reads state only through its context, which",
                },
                Expected {
                    path: "crates/atomos-view/src/lib.rs",
                    line: 7,
                    says: "thread_local is a macro that declares a global, named here by its path, in atomos-view, a crate of the user interface library (decision 0393): a view reads",
                },
                Expected {
                    path: "crates/atomos-view/src/lib.rs",
                    line: 8,
                    says: "thread_local is a macro that declares a global, invoked here declaring none, in atomos-view, a crate of the user interface library (decision 0393): a view",
                },
                Expected {
                    path: "crates/atomos-view/src/lib.rs",
                    line: 11,
                    says: "$n is a global whose type a macro's variable writes, which no reading of the macro can judge, in atomos-view, a crate of the user interface library (decision",
                },
            ]),
        },
        Breaker {
            name: "a file of the library that does not parse",
            files: &[
                VIEW_ALONE,
                WORKSPACE[1],
                ("crates/atomos-view/src/lib.rs", "fn f( {\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-view/src/lib.rs",
                line: 0,
                says: "is no Rust the rule can read (line 1, column 7: cannot parse string into token stream; the compiler refuses it too)",
            }]),
        },
        Breaker {
            name: "holders imported under other names, and one of the standard library's imported \
                   where the crate defines a plain type of that name",
            files: &[
                VIEW_ALONE,
                WORKSPACE[1],
                (
                    "crates/atomos-view/src/grid.rs",
                    "pub struct Cell {\n    width: u8,\n}\n",
                ),
                (
                    "crates/atomos-view/src/lib.rs",
                    "use std::sync::Mutex as Lock;\nuse std::sync::atomic::{AtomicU64 as Count};\n\
                     use std::cell::Cell;\nstatic STATE: Lock<u8> = Lock::new(0);\n\
                     static NEXT: Count = Count::new(0);\nstatic SHARED: Cell<u8> = make();\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-view/src/lib.rs",
                    line: 4,
                    says: "STATE is a global with interior mutability, a static whose type holds Mutex, in atomos-view, a crate of the user interface library (decision 0393): a view",
                },
                Expected {
                    path: "crates/atomos-view/src/lib.rs",
                    line: 5,
                    says: "NEXT is a global with interior mutability, a static whose type holds AtomicU64, in atomos-view, a crate of the user interface library (decision 0393): a view",
                },
                Expected {
                    path: "crates/atomos-view/src/lib.rs",
                    line: 6,
                    says: "SHARED is a global with interior mutability, a static whose type holds Cell, in atomos-view, a crate of the user interface library (decision 0393): a view",
                },
            ]),
        },
        Breaker {
            name: "globals in an app's model and in a crate moved into its component's place",
            files: &[
                WORKSPACE[0],
                WORKSPACE[1],
                WORKSPACE[3],
                WORKSPACE[4],
                WORKSPACE[7],
                WORKSPACE[8],
                (
                    "crates/atomos-calculator-model/src/lib.rs",
                    "static CACHE: OnceLock<Vec<u8>> = OnceLock::new();\n",
                ),
                (
                    "crates/desktop/apps/calculator/atomos-calculator-answers/src/lib.rs",
                    "static mut LAST: u8 = 0;\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/desktop/apps/calculator/atomos-calculator-answers/src/lib.rs",
                    line: 1,
                    says: "LAST is a mutable global, a static mut, in atomos-calculator-answers, a crate of desktop/apps/calculator, a component on the view runtime, atomos-view: a view",
                },
                Expected {
                    path: "crates/atomos-calculator-model/src/lib.rs",
                    line: 1,
                    says: "CACHE is a global with interior mutability, a static whose type holds OnceLock, in atomos-calculator-model, a crate of desktop/apps/calculator, a component on",
                },
            ]),
        },
        Breaker {
            name: "statics of a macro's tokens after an item a test's attribute stands on, its \
                   body ended",
            files: &[
                VIEW_ALONE,
                WORKSPACE[1],
                (
                    "crates/atomos-view/src/lib.rs",
                    "macro_rules! counters {\n    () => {\n        #[cfg(test)]\n        \
                     fn probe() {}\n        static COUNT: AtomicU64 = AtomicU64::new(0);\n        \
                     #[cfg(test)]\n        struct Probe {}\n        static mut LAST: u8 = 0;\n    \
                     };\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-view/src/lib.rs",
                    line: 5,
                    says: "COUNT is a global with interior mutability, a static whose type holds AtomicU64, in atomos-view, a crate of the user interface library (decision 0393): a view",
                },
                Expected {
                    path: "crates/atomos-view/src/lib.rs",
                    line: 8,
                    says: "LAST is a mutable global, a static mut, in atomos-view, a crate of the user interface library (decision 0393): a view reads state only through its context,",
                },
            ]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "constants, statics of plain data, a lifetime's 'static, the tests, a crate outside \
               the library, one on the runtime for its tests alone, and an app's model on GTK",
        files: &[
            WORKSPACE[0],
            WORKSPACE[1],
            WORKSPACE[2],
            WORKSPACE[3],
            WORKSPACE[4],
            WORKSPACE[5],
            WORKSPACE[6],
            WORKSPACE[7],
            WORKSPACE[8],
            WORKSPACE[9],
            (
                "crates/atomos-view/src/lib.rs",
                "const ZERO: Cell<u8> = Cell::new(0);\nstatic NAMES: &[&str] = &[\"a\"];\n\
                 static TABLE: [(u8, &'static str); 1] = [(1, \"one\")];\n\
                 static GUARDED: Guard = Guard(0);\npub struct Guard(u8);\n\
                 fn f() -> &'static str {\n    \"x\"\n}\n\
                 macro_rules! table {\n    () => {\n        \
                 static T: [u8; 2] = [1, 2];\n        \
                 static Z: u8;\n        \
                 static F: fn() -> u8 = one;\n        \
                 static I: Box<dyn Iterator<Item = u8>> = make();\n    };\n}\n\
                 shapes!(&'static str, static \"x\", static ::x, static X::Y, static X, \
                 static $($rest)*, static);\n\
                 wrapped! {\n    #[cfg(test)]\n    static PROBE: AtomicU8 = AtomicU8::new(0);\n    \
                 static PLAIN: u8 = 0;\n    #[cfg(test)]\n    mod probes {\n        \
                 static P: AtomicU8 = AtomicU8::new(0);\n    }\n}\n\
                 named!(thread_local);\nuse std::cell::Cell;\n\
                 #[cfg(test)]\nmod world;\nimpl S {\n    #[cfg(test)]\n    fn helper() {\n        \
                 static N: AtomicU8 = AtomicU8::new(0);\n    }\n    #[cfg(test)]\n    \
                 const C: u8 = {\n        static S: AtomicU8 = AtomicU8::new(0);\n        0\n    };\n}\n\
                 trait Probe {\n    #[cfg(test)]\n    fn probe() {\n        \
                 static P: AtomicU8 = AtomicU8::new(0);\n    }\n}\n\
                 #[cfg(test)]\nmod tests {\n    pub struct Guard(Mutex<u8>);\n    \
                 thread_local! {\n        static RAN: Cell<bool> = const { Cell::new(false) };\n    }\n    \
                 static HITS: AtomicU32 = AtomicU32::new(0);\n}\n",
            ),
            (
                "crates/atomos-view/src/world.rs",
                "static WORLD: Mutex<u8> = Mutex::new(0);\n",
            ),
            (
                "crates/atomos-view/tests/checks.rs",
                "thread_local! {\n    static TICKS: Cell<u32> = const { Cell::new(0) };\n}\n",
            ),
            (
                "crates/atomos-view/benches/flush.rs",
                "static COUNT: AtomicU32 = AtomicU32::new(0);\nfn main() {}\n",
            ),
            (
                "crates/atomos-view/examples/counter.rs",
                "static NAMES: [&str; 1] = [\"one\"];\nfn main() {}\n",
            ),
            (
                "crates/atomos-scene/src/grid.rs",
                "pub struct Cell {\n    width: u8,\n}\npub struct Shared(std::sync::Mutex<u8>);\n",
            ),
            (
                "crates/atomos-scene/src/lib.rs",
                "pub enum Primitive {\n    Rectangle(u8),\n}\nstatic EMPTY: [Primitive; 0] = [];\n\
                 static CELLS: [Cell; 0] = [];\nstatic COMMANDS: [fn(&Shared); 0] = [];\n\
                 mod grid;\nstatic GRID: [grid::Cell; 0] = [];\n\
                 use grid::Cell as GridCell;\nstatic MORE: [GridCell; 0] = [];\n\
                 static MARK: PhantomData<Mutex<u8>> = PhantomData;\n\
                 use std::{self, sync::*};\nuse ::core::cell;\n",
            ),
            (
                "crates/atomos-cli/src/main.rs",
                "static COUNT: AtomicU32 = AtomicU32::new(0);\n\
                 thread_local! {\n    static LAST: Cell<u8> = const { Cell::new(0) };\n}\nfn main() {}\n",
            ),
            (
                "crates/atomos-checker/src/lib.rs",
                "static COUNT: AtomicU32 = AtomicU32::new(0);\n",
            ),
            (
                "crates/atomos-checker/tests/view.rs",
                "thread_local! {\n    static SEEN: Cell<u8> = const { Cell::new(0) };\n}\n",
            ),
            (
                "crates/atomos-clocks-model/src/lib.rs",
                "static COUNT: AtomicU32 = AtomicU32::new(0);\n",
            ),
        ],
        links: &[],
    }]),
};

#[cfg(test)]
mod tests {
    use super::{HOLDERS, RULE, VIEW_ALONE, WORKSPACE};
    use crate::Tree;

    /// The findings of the breaker `index`, each as its reader is told it.
    fn said(index: usize) -> Vec<String> {
        (RULE.check)(&RULE.breakers.all()[index].tree())
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    /// The findings of the breaker `index`, each by its place and the
    /// global's name, the first word it says.
    fn placed(index: usize) -> Vec<(String, usize, usize, String)> {
        (RULE.check)(&RULE.breakers.all()[index].tree())
            .into_iter()
            .map(|finding| {
                let name = finding
                    .message
                    .split_once(' ')
                    .map_or_else(String::new, |(name, _)| name.to_owned());
                (finding.path, finding.line, finding.column, name)
            })
            .collect()
    }

    /// What the findings of the breaker `index` say each global is: their
    /// messages up to the crate's name.
    fn what(index: usize) -> Vec<String> {
        (RULE.check)(&RULE.breakers.all()[index].tree())
            .into_iter()
            .map(|finding| {
                finding
                    .message
                    .split_once(", in ")
                    .map_or_else(String::new, |(what, _)| what.to_owned())
            })
            .collect()
    }

    /// Verifies: R4.3. Technique: partition (a crate of the library, a
    /// crate on the runtime, a crate of a component on it). Oracle:
    /// specification -- the rule's message, which names the item, its
    /// crate's part and what to do; the place is the finding's.
    #[test]
    fn a_finding_names_the_global_its_crate_and_the_view_s_context() {
        let instead = "a view reads state only through its context, which records the read so \
                       that its scope runs again when the state changes, and a global it reads \
                       leaves the screen stale unseen (the desktop's rulebook R4.3 rule 1): keep \
                       the state in a model the runtime owns and read it through the view's \
                       context, and what no view reads in a value that owns it (C-GLOBALS-1)";
        assert_eq!(
            said(0),
            [format!(
                "crates/atomos-scene/src/lib.rs:1:8: CACHE is a global with interior \
                 mutability, a static whose type holds Mutex, in atomos-scene, a crate of the \
                 user interface library (decision 0393): {instead}"
            )]
        );
        assert_eq!(
            said(1),
            [format!(
                "crates/atomos-calculator/src/main.rs:1:8: COUNT is a global with interior \
                 mutability, a static whose type holds AtomicU32, in atomos-calculator, a crate \
                 on the view runtime, atomos-view: {instead}"
            )]
        );
        assert_eq!(
            said(10),
            [
                format!(
                    "crates/desktop/apps/calculator/atomos-calculator-answers/src/lib.rs:1:12: \
                     LAST is a mutable global, a static mut, in atomos-calculator-answers, a \
                     crate of desktop/apps/calculator, a component on the view runtime, \
                     atomos-view: {instead}"
                ),
                format!(
                    "crates/atomos-calculator-model/src/lib.rs:1:8: CACHE is a global with \
                     interior mutability, a static whose type holds OnceLock, in \
                     atomos-calculator-model, a crate of desktop/apps/calculator, a component on \
                     the view runtime, atomos-view: {instead}"
                ),
            ]
        );
    }

    /// Verifies: R4.3. Technique: partition (each refused form: a macro by
    /// its path, a static in a function, a method and a trait's method, a
    /// static mut, a type a macro writes, a type of the crate's own, an
    /// import, a macro's tokens, a static after an item a test's attribute
    /// stands on, a file that does not parse).
    /// Oracle: specification -- each global at the place of its name.
    #[test]
    fn each_refused_form_is_found_at_its_name() {
        let at =
            |path: &str, line, column, name: &str| (path.to_owned(), line, column, name.to_owned());
        let view = "crates/atomos-view/src/lib.rs";
        let scope = "crates/atomos-view/src/scope.rs";
        assert_eq!(placed(2), [at(view, 2, 12, "TICKS")]);
        assert_eq!(
            placed(3),
            [
                at(scope, 2, 12, "SEEN"),
                at(scope, 6, 16, "LAST"),
                at(scope, 11, 16, "RUNS"),
            ]
        );
        assert_eq!(
            placed(4),
            [at(view, 1, 12, "COUNT"), at(view, 2, 8, "HIDDEN")]
        );
        assert_eq!(
            placed(5),
            [
                at(view, 1, 8, "REGISTRY"),
                at(view, 2, 8, "SLOT"),
                at(view, 3, 8, "WORD"),
                at(view, 5, 8, "STORE"),
                at(view, 7, 8, "VIA"),
            ]
        );
        assert_eq!(
            placed(6),
            [
                at(view, 1, 10, "thread_local"),
                at(view, 2, 19, "lazy_static"),
                at(view, 4, 20, "NAMES"),
            ]
        );
        assert_eq!(
            placed(7),
            [
                at(view, 3, 16, "$name"),
                at(view, 6, 40, "X"),
                at(view, 7, 13, "thread_local"),
                at(view, 8, 1, "thread_local"),
                at(view, 11, 16, "$n"),
            ]
        );
        // A file it cannot read is found as a whole.
        assert_eq!(placed(8), [at(view, 0, 0, "is")]);
        assert_eq!(
            placed(11),
            [at(view, 5, 16, "COUNT"), at(view, 8, 20, "LAST")]
        );
        assert_eq!(
            placed(9),
            [
                at(view, 4, 8, "STATE"),
                at(view, 5, 8, "NEXT"),
                at(view, 6, 8, "SHARED"),
            ]
        );
    }

    /// Verifies: R4.3. Technique: partition (an alias, a struct, an enum's
    /// variant, a union's field, an import under another name, a path
    /// through the crate's own module; a macro, an import and a path that
    /// name `thread_local`, a type a variable writes).
    /// Oracle: specification -- what each global is, through every type of
    /// the crate's own on the way.
    #[test]
    fn each_global_is_said_for_what_it_is() {
        let prefix = "a global with interior mutability, a static whose type holds";
        assert_eq!(
            what(5),
            [
                format!("REGISTRY is {prefix} Registry, which holds Inner, which holds RwLock"),
                format!(
                    "SLOT is {prefix} Slot, which holds Registry, which holds Inner, which holds \
                     RwLock"
                ),
                format!("WORD is {prefix} Word, which holds Cell"),
                format!("STORE is {prefix} Registry, which holds Inner, which holds RwLock"),
                format!("VIA is {prefix} Registry, which holds Inner, which holds RwLock"),
            ]
        );
        assert_eq!(
            what(7),
            [
                format!("$name is {prefix} AtomicU64"),
                "X is a global thread_local! declares".to_owned(),
                "thread_local is a macro that declares a global, named here by its path".to_owned(),
                "thread_local is a macro that declares a global, invoked here declaring none"
                    .to_owned(),
                "$n is a global whose type a macro's variable writes, which no reading of the \
                 macro can judge"
                    .to_owned(),
            ]
        );
        assert_eq!(
            what(6)[0],
            "thread_local is a macro that declares a global, imported here, under which it is \
             written by any name"
        );
        assert_eq!(
            what(9),
            [
                format!("STATE is {prefix} Mutex"),
                format!("NEXT is {prefix} AtomicU64"),
                format!("SHARED is {prefix} Cell"),
            ]
        );
    }

    /// Verifies: R4.3. Technique: exhaustive over the types the rule's
    /// paragraph and the brief name, written here, and three of the
    /// atomics. Oracle: specification -- a static of each in a crate of the
    /// library is found by its name, and one of plain data is not.
    #[test]
    fn a_static_of_each_named_holder_is_refused_and_of_plain_data_is_not() {
        let named = [
            "Cell",
            "RefCell",
            "UnsafeCell",
            "OnceCell",
            "LazyCell",
            "Mutex",
            "RwLock",
            "OnceLock",
            "LazyLock",
            "Once",
            "LocalKey",
            "ThreadLocal",
            "AtomicBool",
            "AtomicUsize",
            "AtomicPtr",
        ];
        for holder in named {
            assert!(
                HOLDERS.contains(&holder) || holder.starts_with("Atomic"),
                "{holder}"
            );
        }
        for holder in named.into_iter().chain(["Grid"]) {
            let mut tree = Tree::new();
            for (path, text) in [VIEW_ALONE, WORKSPACE[1]] {
                tree.insert(path, text);
            }
            tree.insert(
                "crates/atomos-view/src/lib.rs",
                format!("static GLOBAL: {holder}<u8> = make();\n"),
            );
            let found = (RULE.check)(&tree);
            if holder == "Grid" {
                assert_eq!(found, [], "{holder}");
            } else {
                assert_eq!(found.len(), 1, "{holder}: {found:?}");
                assert!(
                    found[0].message.starts_with(&format!(
                        "GLOBAL is a global with interior mutability, a static whose type holds \
                         {holder}, "
                    )),
                    "{holder}: {found:?}"
                );
            }
        }
    }
}
