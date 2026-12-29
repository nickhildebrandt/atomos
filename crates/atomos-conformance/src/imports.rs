// SPDX-License-Identifier: Apache-2.0

//! A Rust file's imports, read once and resolved scope by scope: every rule
//! that asks what a path in the code names asks it here, and is answered
//! with the path in full (REQ-CI-6169).
//!
//! A `use` declaration is a tree -- a path, a group of trees, a name, a
//! rename, a glob -- and [`leaves`] is the one walk of it: each name it
//! binds with the path it binds the name to, `self` in a group read as the
//! module above it, and each glob with the module it reads. [`Imports`]
//! lays those leaves into the scopes the compiler reads them in: the file's
//! module, each inline module -- which sees nothing of the module around
//! it but by `super` -- and each block that declares an item -- a
//! function's body, a closure's, a `const`'s -- which sees its own names
//! and every name of the scopes around it, its own first. Beside each
//! scope's imports stand the names its items declare, and an `extern
//! crate`'s name, renamed or not.
//!
//! A path is then resolved where it is written ([`Imports::resolve`], or
//! [`Imports::resolve_words`] for the words of a macro's tokens): its first
//! word read in the innermost scope that holds its place -- `crate` from the
//! crate's root, `self` and `super` from the scope's module, a name a `use`
//! binds as that `use` names it, which is itself resolved where the `use`
//! stands (an import of an import, a module imported under another name),
//! a name an item of the scope declares from the scope's module -- and the
//! rest of its words after it. A path written from the root (`::std`), or
//! whose first word nothing in scope binds -- a crate's name, the
//! prelude's, `Self` -- is answered as written, with every module a glob in
//! scope reads ([`By::Written`]): which of them, if any, brings the name
//! only the compiler knows, and a rule that cannot decide says so. A full
//! path within the file's crate begins with `crate` and goes on through
//! the modules from its root ([`module_of`] says where a file lies); one of
//! another crate begins with that crate's name.
//!
//! What the reader cannot see, said: a `use` inside a macro's body, which
//! is no syntax tree; what a glob brings and what another file
//! re-exports, both of which are another file's to say; a module a
//! `#[path]` attribute moves; a `use` that names the same word in two
//! namespaces, a type and a value, of which the reader keeps the first; a
//! name a block's glob may bring which a scope around the block binds too,
//! read as that binding; and a `use` whose first word only a glob brings,
//! read from that word as written.

use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use proc_macro2::{Ident, Span};
use syn::visit::{self, Visit};

use crate::{Tree, syntax};

/// How many imports of imports a path is followed through before it is
/// answered as written: more than any chain the workspace writes, and a
/// bound to a cycle (`use a as b; use b as a;`), which the compiler refuses.
const FOLLOWED: usize = 8;

/// The word a full path within the file's crate begins with.
const ROOT: &str = "crate";

/// What one leaf of a `use` tree binds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Bound {
    /// A name -- the path's last word, or the name a rename gives it (`_`
    /// where it binds no name, `use Trait as _`).
    Name(Ident),
    /// Every name of the module the path is: a glob, `::*`.
    Glob,
}

/// One leaf of a `use` tree: the path it imports, as written below the
/// tree's root, and what it binds.
#[derive(Debug, Clone)]
pub struct Leaf {
    /// The path's words: `self` in a group stands for the module above it,
    /// and is no word of it.
    pub path: Vec<Ident>,
    /// What the leaf binds.
    pub bound: Bound,
}

impl Leaf {
    /// The path's words, each as the compiler reads it: `r#type` as
    /// `type`.
    #[must_use]
    pub fn words(&self) -> Vec<String> {
        self.path.iter().map(syntax::unraw).collect()
    }

    /// The name the leaf binds, as the compiler reads it; none for a glob.
    #[must_use]
    pub fn name(&self) -> Option<String> {
        match &self.bound {
            Bound::Name(name) => Some(syntax::unraw(name)),
            Bound::Glob => None,
        }
    }
}

/// Every leaf of `tree`, in the order it is written: the one walk of a
/// `use` tree.
#[must_use]
pub fn leaves(tree: &syn::UseTree) -> Vec<Leaf> {
    let mut found = Vec::new();
    walk(tree, &mut Vec::new(), &mut found);
    found
}

/// The leaves of `tree`, below the words `above`, into `found`.
fn walk(tree: &syn::UseTree, above: &mut Vec<Ident>, found: &mut Vec<Leaf>) {
    match tree {
        syn::UseTree::Path(path) => {
            above.push(path.ident.clone());
            walk(&path.tree, above, found);
            above.pop();
        }
        // `{self}` in a group is the module above it, by its last word; a
        // `self` with nothing above it is no module, and kept as written.
        syn::UseTree::Name(name) => {
            let bound = if name.ident == "self" {
                above.last().cloned().unwrap_or_else(|| name.ident.clone())
            } else {
                name.ident.clone()
            };
            let mut path = above.clone();
            if name.ident != "self" || above.is_empty() {
                path.push(name.ident.clone());
            }
            found.push(Leaf {
                path,
                bound: Bound::Name(bound),
            });
        }
        syn::UseTree::Rename(rename) => {
            let mut path = above.clone();
            if rename.ident != "self" || above.is_empty() {
                path.push(rename.ident.clone());
            }
            found.push(Leaf {
                path,
                bound: Bound::Name(rename.rename.clone()),
            });
        }
        syn::UseTree::Glob(_) => found.push(Leaf {
            path: above.clone(),
            bound: Bound::Glob,
        }),
        syn::UseTree::Group(group) => {
            for each in &group.items {
                walk(each, above, found);
            }
        }
    }
}

/// The module the file at `path` of `tree` is, from its crate's root,
/// without the root's `crate`: `src/lib.rs`, `src/main.rs`, a program of
/// `src/bin/`, a file of `tests/`, `benches/` or `examples/` that is a
/// target, a build script and a file of no crate are a root, of no module;
/// `src/a/mod.rs` and `src/a.rs` are `a`, `src/a/b.rs` is `a::b`. A
/// directory of `src/bin/`, and one of `tests/`, `benches/` or `examples/`
/// that holds a `main.rs`, is a target whose root that is, its other files
/// its modules (`tests/one/two.rs` beside `tests/one/main.rs` is `two`);
/// any other directory there is a module its targets declare
/// (`tests/common/mod.rs` is `common`, `tests/common/two.rs`
/// `common::two`).
#[must_use]
pub fn module_of(tree: &Tree, path: &str) -> Vec<String> {
    let within = syntax::within_crate(path);
    let Some(below) = within.strip_suffix(".rs") else {
        return Vec::new();
    };
    let mut words: Vec<&str> = below.split('/').collect();
    match words.first().copied() {
        Some("src") => {
            words.remove(0);
            if words.first() == Some(&"bin") {
                // `src/bin/<program>.rs`, or `src/bin/<program>/...`.
                words.drain(..words.len().min(2));
            }
        }
        Some(targets @ ("tests" | "benches" | "examples")) => {
            words.remove(0);
            let crate_root = &path[..path.len() - within.len()];
            if words.len() > 1
                && (words[1..] == ["main"]
                    || tree.holds(&format!("{crate_root}{targets}/{}/main.rs", words[0])))
            {
                words.remove(0);
            } else if words.len() == 1 {
                return Vec::new();
            }
        }
        _ => return Vec::new(),
    }
    if words.len() == 1 && matches!(words[0], "lib" | "main") {
        return Vec::new();
    }
    if words.last() == Some(&"mod") {
        words.pop();
    }
    words.into_iter().map(str::to_owned).collect()
}

/// How a resolved path's first word was found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum By {
    /// A `use` or an `extern crate` of a scope that sees the place bound it.
    Import,
    /// `crate`, `self` or `super`, or a name an item of a scope that sees
    /// the place declares: the path is the crate's own.
    Module,
    /// Nothing in scope binds it: the path is as written -- from the root,
    /// a crate's, the prelude's, `Self` -- unless a glob in scope brings
    /// its first word; each module a glob in scope reads, in full.
    Written {
        /// The modules the globs in scope read, the innermost scope's
        /// first: one list for each scope, shared by every path of it.
        globs: Rc<[Vec<String>]>,
    },
}

/// A path resolved where it is written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved {
    /// The path in full: `crate` and the modules from the crate's root, or
    /// a crate's name first; as written where nothing in scope binds its
    /// first word.
    pub path: Vec<String>,
    /// How its first word was found.
    pub by: By,
}

impl Resolved {
    /// Every path it may be: the path, and where a glob may bring its
    /// first word, that glob's module before it.
    #[must_use]
    pub fn readings(&self) -> Vec<Vec<String>> {
        let mut readings = vec![self.path.clone()];
        if let By::Written { globs } = &self.by {
            for glob in globs.iter() {
                readings.push(glob.iter().chain(&self.path).cloned().collect());
            }
        }
        readings
    }

    /// Whether the path's first word is the crate's own module, an item or
    /// an import of the file's: anything but a path as written.
    #[must_use]
    pub fn is_bound(&self) -> bool {
        !matches!(self.by, By::Written { .. })
    }
}

/// A path a scope binds a name to, as written where it binds it.
#[derive(Debug, Clone)]
struct Binding {
    /// Its words.
    words: Vec<String>,
    /// Whether it is written from the root, `::a::b`, or is an `extern
    /// crate`'s, a crate by its name.
    global: bool,
}

/// One scope of a file: its module or an inline module, or a block that
/// declares an item.
#[derive(Debug)]
struct Scope {
    /// Where it begins, as a line and a column.
    from: (usize, usize),
    /// Where it ends.
    to: (usize, usize),
    /// The scope around it whose names it sees: a block's; none for a
    /// module, which sees nothing around it but by `super`.
    outer: Option<usize>,
    /// The module it is in, from the crate's root, `crate` first.
    module: Vec<String>,
    /// The scope of that module: itself for a module's, the module's
    /// around it for a block's.
    home: usize,
    /// For a module's scope, the scope of the module around it in the
    /// file, where there is one: what its `super` is.
    above: Option<usize>,
    /// Each inline module an item of the scope declares, with its scope.
    modules: BTreeMap<String, usize>,
    /// Each name a `use` or an `extern crate` binds, with its path.
    bound: BTreeMap<String, Binding>,
    /// Each name an item of the scope declares.
    declared: BTreeSet<String>,
    /// The module each glob reads, as written.
    globs: Vec<Binding>,
}

impl Scope {
    /// A scope of `module`, whose own scope is `home` and the one around it
    /// `above`, from `from` to `to`, seeing `outer`'s names.
    fn new(
        (from, to): ((usize, usize), (usize, usize)),
        outer: Option<usize>,
        module: Vec<String>,
        (home, above): (usize, Option<usize>),
    ) -> Self {
        Self {
            from,
            to,
            outer,
            module,
            home,
            above,
            modules: BTreeMap::new(),
            bound: BTreeMap::new(),
            declared: BTreeSet::new(),
            globs: Vec::new(),
        }
    }

    /// What `items` bind and declare, laid into the scope.
    fn take<'i>(&mut self, items: impl IntoIterator<Item = &'i syn::Item>) {
        for item in items {
            match item {
                syn::Item::Use(used) => {
                    let global = used.leading_colon.is_some();
                    for leaf in leaves(&used.tree) {
                        let words = leaf.words();
                        match leaf.name() {
                            // A glob, read whole.
                            None => self.globs.push(Binding { words, global }),
                            // `as _` and a lone `self` bind no name.
                            Some(name) if name == "_" || name == "self" => {}
                            Some(name) => {
                                self.bound.entry(name).or_insert(Binding { words, global });
                            }
                        }
                    }
                }
                syn::Item::ExternCrate(declared) => {
                    let name = declared
                        .rename
                        .as_ref()
                        .map_or(&declared.ident, |(_, rename)| rename);
                    let name = syntax::unraw(name);
                    if name != "_" {
                        self.bound.entry(name).or_insert(Binding {
                            words: vec![syntax::unraw(&declared.ident)],
                            global: true,
                        });
                    }
                }
                syn::Item::ForeignMod(foreign) => {
                    for each in &foreign.items {
                        let name = match each {
                            syn::ForeignItem::Fn(function) => &function.sig.ident,
                            syn::ForeignItem::Static(value) => &value.ident,
                            syn::ForeignItem::Type(ty) => &ty.ident,
                            _ => continue,
                        };
                        self.declared.insert(syntax::unraw(name));
                    }
                }
                other => {
                    if let Some(name) = declared_name(other) {
                        self.declared.insert(syntax::unraw(name));
                    }
                }
            }
        }
    }

    /// Whether the place `at` lies within the scope.
    fn holds(&self, at: (usize, usize)) -> bool {
        self.from <= at && at <= self.to
    }
}

/// The name `item` declares in the type or the value namespace, where it
/// declares one a path can begin with.
fn declared_name(item: &syn::Item) -> Option<&Ident> {
    match item {
        syn::Item::Const(item) => Some(&item.ident),
        syn::Item::Enum(item) => Some(&item.ident),
        syn::Item::Fn(item) => Some(&item.sig.ident),
        syn::Item::Mod(item) => Some(&item.ident),
        syn::Item::Static(item) => Some(&item.ident),
        syn::Item::Struct(item) => Some(&item.ident),
        syn::Item::Trait(item) => Some(&item.ident),
        syn::Item::TraitAlias(item) => Some(&item.ident),
        syn::Item::Type(item) => Some(&item.ident),
        syn::Item::Union(item) => Some(&item.ident),
        _ => None,
    }
}

/// The place where `span` starts, as a line and a column.
fn start(span: Span) -> (usize, usize) {
    let at = span.start();
    (at.line, at.column)
}

/// The place where `span` ends.
fn end(span: Span) -> (usize, usize) {
    let at = span.end();
    (at.line, at.column)
}

/// The scopes of a file, laid while it is read.
struct Laying {
    /// The scopes, each before those within it.
    scopes: Vec<Scope>,
    /// The scope being read.
    current: usize,
}

impl Laying {
    /// A scope within `braces` holding `items`, read by `visit`: an inline
    /// module's of the name `module`, or where it is none a block's, which
    /// sees the names of the scope around it.
    fn within<'i>(
        &mut self,
        braces: &syn::token::Brace,
        module: Option<String>,
        items: impl IntoIterator<Item = &'i syn::Item>,
        visit: impl FnOnce(&mut Self),
    ) {
        let at = self.scopes.len();
        let around = &self.scopes[self.current];
        let place = (start(braces.span.open()), end(braces.span.close()));
        let mut scope = match &module {
            Some(name) => {
                let mut path = around.module.clone();
                path.push(name.clone());
                Scope::new(place, None, path, (at, Some(around.home)))
            }
            None => Scope::new(
                place,
                Some(self.current),
                around.module.clone(),
                (around.home, None),
            ),
        };
        scope.take(items);
        if let Some(name) = module {
            self.scopes[self.current].modules.insert(name, at);
        }
        self.scopes.push(scope);
        let around = std::mem::replace(&mut self.current, at);
        visit(self);
        self.current = around;
    }
}

impl<'ast> Visit<'ast> for Laying {
    fn visit_item_mod(&mut self, module: &'ast syn::ItemMod) {
        let Some((braces, items)) = &module.content else {
            return;
        };
        let name = syntax::unraw(&module.ident);
        self.within(braces, Some(name), items, |laying| {
            visit::visit_item_mod(laying, module);
        });
    }

    fn visit_block(&mut self, block: &'ast syn::Block) {
        let items = block.stmts.iter().filter_map(|statement| match statement {
            syn::Stmt::Item(item) => Some(item),
            _ => None,
        });
        if items.clone().next().is_none() {
            visit::visit_block(self, block);
            return;
        }
        self.within(&block.brace_token, None, items, |laying| {
            visit::visit_block(laying, block);
        });
    }
}

/// A file's imports, laid into its scopes: what a path written anywhere in
/// it names.
#[derive(Debug)]
pub struct Imports {
    /// The scopes, the file's module first, each before those within it.
    scopes: Vec<Scope>,
    /// For each scope, the modules the globs it sees read, in full: its
    /// own first, then those of the scopes around it it sees.
    globbed: Vec<Rc<[Vec<String>]>>,
    /// No glob: what a path written from the root sees.
    none: Rc<[Vec<String>]>,
}

impl Imports {
    /// The imports of `file`, whose module is `module` from its crate's
    /// root ([`module_of`]).
    #[must_use]
    pub fn of(file: &syn::File, module: &[String]) -> Self {
        let mut root = Scope::new(
            ((0, 0), (usize::MAX, usize::MAX)),
            None,
            std::iter::once(ROOT.to_owned())
                .chain(module.iter().cloned())
                .collect(),
            (0, None),
        );
        root.take(&file.items);
        let mut laying = Laying {
            scopes: vec![root],
            current: 0,
        };
        laying.visit_file(file);
        let mut imports = Self {
            scopes: laying.scopes,
            globbed: Vec::new(),
            none: Rc::from(Vec::new()),
        };
        // Each glob resolved once, where it stands; a scope stands after
        // the scopes around it.
        for at in 0..imports.scopes.len() {
            let scope = &imports.scopes[at];
            let mut globs: Vec<Vec<String>> = scope
                .globs
                .iter()
                .map(|glob| {
                    imports
                        .resolved(at, &glob.words, glob.global, 1, false)
                        .path
                })
                .collect();
            if let Some(outer) = scope.outer {
                globs.extend(imports.globbed[outer].iter().cloned());
            }
            imports.globbed.push(Rc::from(globs));
        }
        imports
    }

    /// The imports of `file`, read at `path` of `tree` as the module its
    /// place makes it ([`module_of`]): [`Imports::laid`].
    #[must_use]
    pub fn at(tree: &Tree, path: &str, file: &syn::File) -> Rc<Self> {
        Self::laid(tree, path, file, &module_of(tree, path))
    }

    /// The imports of `file`, read at `path` of `tree` as a file of
    /// `module`: laid once for every rule of a run that asks for them of
    /// that module, where `file` is the run's own reading of `path`, and
    /// anew otherwise.
    #[must_use]
    pub fn laid(tree: &Tree, path: &str, file: &syn::File, module: &[String]) -> Rc<Self> {
        syntax::imports(tree, (path, module), file, || Self::of(file, module))
    }

    /// What `path`, written where it stands, names.
    #[must_use]
    pub fn resolve(&self, path: &syn::Path) -> Resolved {
        let words: Vec<String> = path
            .segments
            .iter()
            .map(|segment| syntax::unraw(&segment.ident))
            .collect();
        let at = path
            .segments
            .first()
            .map_or_else(Span::call_site, |first| first.ident.span());
        self.resolved(
            self.scope_at(at),
            &words,
            path.leading_colon.is_some(),
            0,
            true,
        )
    }

    /// Whether a `use` or an `extern crate` of any scope of the file binds
    /// `name`: where none does, a path that begins with it is no import's,
    /// wherever it stands, and a rule may spare resolving it.
    #[must_use]
    pub fn binds(&self, name: &str) -> bool {
        self.scopes
            .iter()
            .any(|scope| scope.bound.contains_key(name))
    }

    /// What the path of `words`, whose first word stands at `at` -- a
    /// path among a macro's tokens -- names.
    #[must_use]
    pub fn resolve_words(&self, at: Span, words: &[String]) -> Resolved {
        self.resolve_written(at, words, false)
    }

    /// What the path of `words`, whose first word stands at `at`, names:
    /// written from the root (`::a::b`) where `global` says so.
    #[must_use]
    pub fn resolve_written(&self, at: Span, words: &[String], global: bool) -> Resolved {
        self.resolved(self.scope_at(at), words, global, 0, true)
    }

    /// What the path of `words`, whose first word stands at the line and
    /// column `at`, names: [`Self::resolve_words`] for a place kept apart
    /// from its span.
    #[must_use]
    pub fn resolve_words_at(&self, at: (usize, usize), words: &[String]) -> Resolved {
        self.resolved(self.scope_holding(at), words, false, 0, true)
    }

    /// What the path a `use`'s `leaf` imports names, read as the `use`
    /// reads it where it stands -- written from the root where `global`,
    /// the `use`'s `::`, says so. A leaf's own name never binds its own
    /// first word: `use log::log;` imports the crate `log`'s `log`, not
    /// itself again (`log::log::log`), as a path in the code that names
    /// `log` reads it.
    #[must_use]
    pub fn resolve_leaf(&self, leaf: &Leaf, global: bool) -> Resolved {
        let words = leaf.words();
        let at = leaf.path.first().map_or_else(Span::call_site, Ident::span);
        let own = leaf.name().is_some_and(|name| words.first() == Some(&name));
        self.resolve_written(at, &words, global || own)
    }

    /// The innermost scope that holds `at`: the file's own where it has no
    /// other, its place not looked up.
    fn scope_at(&self, at: Span) -> usize {
        self.scope_holding(start(at))
    }

    /// The innermost scope that holds the line and column `at`: the
    /// file's own where it has no other.
    fn scope_holding(&self, at: (usize, usize)) -> usize {
        if self.scopes.len() == 1 {
            return 0;
        }
        // Each scope stands before those within it, and two that hold one
        // place are one within the other: the last that holds it is the
        // innermost.
        self.scopes
            .iter()
            .rposition(|scope| scope.holds(at))
            .unwrap_or(0)
    }

    /// `words`, written in the scope `scope` -- from the root where
    /// `global` -- resolved, `depth` imports deep; with the globs in scope
    /// where `globbed` asks for them.
    fn resolved(
        &self,
        scope: usize,
        words: &[String],
        global: bool,
        depth: usize,
        globbed: bool,
    ) -> Resolved {
        let written = |globs: &Rc<[Vec<String>]>| Resolved {
            path: words.to_vec(),
            by: By::Written {
                globs: Rc::clone(globs),
            },
        };
        let Some((first, rest)) = words.split_first() else {
            return written(&self.none);
        };
        if global || first == "Self" || depth > FOLLOWED {
            return written(&self.none);
        }
        let module = &self.scopes[scope].module;
        let within = |base: &[String], rest: &[String]| Resolved {
            path: base.iter().chain(rest).cloned().collect(),
            by: By::Module,
        };
        match first.as_str() {
            ROOT => return within(&[], words),
            "self" => {
                return self
                    .through(self.scopes[scope].home, rest, depth)
                    .unwrap_or_else(|| within(module, rest));
            }
            "super" => {
                let ups = words.iter().take_while(|word| *word == "super").count();
                // A module of the file around this one, where `super`
                // reaches one.
                let mut above = Some(self.scopes[scope].home);
                for _ in 0..ups {
                    above = above
                        .and_then(|at| self.scopes[at].above)
                        .map(|at| self.scopes[at].home);
                }
                if let Some(found) = above.and_then(|at| self.through(at, &words[ups..], depth)) {
                    return found;
                }
                // The root, `crate`, has no module above it.
                return if ups < module.len() {
                    within(&module[..module.len() - ups], &words[ups..])
                } else {
                    written(&self.none)
                };
            }
            _ => {}
        }
        let mut seen = Some(scope);
        while let Some(at) = seen {
            let here = &self.scopes[at];
            if let Some(binding) = here.bound.get(first) {
                return self.imported(at, binding, first, rest, depth);
            }
            if here.declared.contains(first) {
                let inline = here.modules.get(first);
                return inline
                    .and_then(|inner| self.through(*inner, rest, depth))
                    .unwrap_or_else(|| within(&here.module, words));
            }
            seen = here.outer;
        }
        match self.globbed.get(scope) {
            Some(globs) if globbed => written(globs),
            _ => written(&self.none),
        }
    }

    /// The path `binding` -- of the scope `at`, which binds `name` -- read
    /// where it stands, and `rest` after it, `depth` imports deep.
    fn imported(
        &self,
        at: usize,
        binding: &Binding,
        name: &str,
        rest: &[String],
        depth: usize,
    ) -> Resolved {
        // `use log::log;` reads its own first word as the crate.
        let global = binding.global || binding.words.first().is_some_and(|first| first == name);
        let mut imported = self.resolved(at, &binding.words, global, depth + 1, false);
        imported.path.extend(rest.iter().cloned());
        imported.by = By::Import;
        imported
    }

    /// The path `words` within the module of the scope `module`, an inline
    /// module of the file or the file's own, where it reaches a name a `use`
    /// of such a module binds -- a re-export the file declares itself,
    /// `m::Command` after `mod m { pub use std::process::Command; }` --
    /// read as that `use` names it, `depth` imports deep.
    fn through(&self, module: usize, words: &[String], depth: usize) -> Option<Resolved> {
        let (next, after) = words.split_first()?;
        let here = &self.scopes[module];
        if let Some(binding) = here.bound.get(next) {
            return Some(self.imported(module, binding, next, after, depth));
        }
        // Each module deeper takes a word of the path: the walk ends with
        // it, and only an import followed counts against [`FOLLOWED`].
        let inner = here.modules.get(next)?;
        self.through(*inner, after, depth)
    }
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use proptest::prelude::*;

    use super::{By, Imports, Leaf, Resolved, leaves, module_of};
    use crate::Tree;

    /// The words of `path`, split at `::`.
    fn words(path: &str) -> Vec<String> {
        path.split("::").map(str::to_owned).collect()
    }

    /// What the path written at the marker `PROBE` of `source`, the file
    /// of module `module`, resolves to: the probe is the call `PROBE(..)`'s
    /// one argument, a path.
    fn probed(source: &str, module: &[&str]) -> Resolved {
        let file = syn::parse_file(source).expect("a file");
        let module: Vec<String> = module.iter().map(|word| (*word).to_owned()).collect();
        let imports = Imports::of(&file, &module);
        let mut calls = Calls {
            imports: &imports,
            found: Vec::new(),
        };
        syn::visit::Visit::visit_file(&mut calls, &file);
        calls
            .found
            .into_iter()
            .find_map(|(marker, resolved)| (marker == "PROBE").then_some(resolved))
            .expect("a probe")
    }

    /// A path resolved through an import or a module, in full.
    fn full(path: &str, by: By) -> Resolved {
        Resolved {
            path: words(path),
            by,
        }
    }

    /// A path answered as written, with the globs in scope.
    fn written(path: &str, globs: &[&str]) -> Resolved {
        Resolved {
            path: words(path),
            by: By::Written {
                globs: globs.iter().map(|glob| words(glob)).collect(),
            },
        }
    }

    /// Each case's probe, in its source in a file of its module, resolved
    /// as expected: the full path the compiler resolves it to.
    fn resolves_each(cases: &[(&str, &[&str], Resolved)]) {
        for (source, module, expected) in cases {
            assert_eq!(&probed(source, module), expected, "{source}");
        }
    }

    /// Verifies: REQ-CI-6169. Technique: syntax. Oracle: specification.
    #[test]
    fn each_production_of_a_use_tree_resolves_a_path_to_its_full_path() {
        // Each production of a `use` tree once -- a name, a rename of an item
        // and of a module, a group, `self` in a group, a glob -- and `crate`,
        // `super` and `self` before it.
        resolves_each(&[
            (
                "use a::b::C;\nfn f() { PROBE(C) }",
                &[],
                full("a::b::C", By::Import),
            ),
            (
                "use a::b::C as D;\nfn f() { PROBE(D) }",
                &[],
                full("a::b::C", By::Import),
            ),
            (
                "use a::b as m;\nfn f() { PROBE(m::C) }",
                &[],
                full("a::b::C", By::Import),
            ),
            (
                "use a::{b::C, d::E};\nfn f() { PROBE(E) }",
                &[],
                full("a::d::E", By::Import),
            ),
            (
                "use a::{b::{self, C}};\nfn f() { PROBE(b::X) }",
                &[],
                full("a::b::X", By::Import),
            ),
            (
                "use a::b::{self as m};\nfn f() { PROBE(m::X) }",
                &[],
                full("a::b::X", By::Import),
            ),
            (
                "use a::b::*;\nfn f() { PROBE(X) }",
                &[],
                written("X", &["a::b"]),
            ),
            (
                "use a::b::*;\nfn f() { PROBE(std::X) }",
                &[],
                written("std::X", &["a::b"]),
            ),
            (
                "use crate::x::Y;\nfn f() { PROBE(Y) }",
                &["p"],
                full("crate::x::Y", By::Import),
            ),
            (
                "use super::Y;\nfn f() { PROBE(Y) }",
                &["p", "q"],
                full("crate::p::Y", By::Import),
            ),
            (
                "use self::inner::Y;\nfn f() { PROBE(Y) }",
                &["p"],
                full("crate::p::inner::Y", By::Import),
            ),
            (
                "use super::*;\nfn f() { PROBE(Y) }",
                &["p", "q"],
                written("Y", &["crate::p"]),
            ),
        ]);
    }

    /// Verifies: REQ-CI-6169. Technique: syntax. Oracle: specification.
    #[test]
    fn each_other_way_a_name_is_bound_resolves_a_path_to_its_full_path() {
        // An import of an import, an `extern crate`, a path from the root,
        // a crate imported by its own name, a raw word, and `as _`.
        resolves_each(&[
            (
                "use a::b;\nuse b::C;\nfn f() { PROBE(C) }",
                &[],
                full("a::b::C", By::Import),
            ),
            (
                "extern crate a as b;\nfn f() { PROBE(b::X) }",
                &[],
                full("a::X", By::Import),
            ),
            (
                "use ::a::b;\nfn f() { PROBE(b::X) }",
                &[],
                full("a::b::X", By::Import),
            ),
            (
                "use a::b;\nfn f() { PROBE(::b::X) }",
                &[],
                written("b::X", &[]),
            ),
            (
                "use x::x;\nfn f() { PROBE(x::Y) }",
                &[],
                full("x::x::Y", By::Import),
            ),
            (
                "use r#a::r#type;\nfn f() { PROBE(r#type) }",
                &[],
                full("a::type", By::Import),
            ),
            (
                "use a::B as _;\nfn f() { PROBE(B) }",
                &[],
                written("B", &[]),
            ),
            (
                "extern crate a as _;\nfn f() { g(); PROBE(a::X) }",
                &[],
                written("a::X", &[]),
            ),
        ]);
    }

    /// Verifies: REQ-CI-6169. Technique: syntax. Oracle: specification.
    #[test]
    fn each_scope_resolves_a_path_as_the_imports_it_sees() {
        // A function's body sees its own imports and the module's; an inline
        // module none of the module around it; a block that declares an item
        // is a scope of its own; `crate`, `self` and `super` read the module.
        resolves_each(&[
            (
                "fn f() { use a::B; PROBE(B) }",
                &[],
                full("a::B", By::Import),
            ),
            (
                "fn f() { PROBE(B) }\nfn g() { use a::B; }",
                &[],
                written("B", &[]),
            ),
            (
                "use a::B;\nmod m { fn f() { PROBE(B) } }",
                &[],
                written("B", &[]),
            ),
            (
                "mod m { use a::B; }\nfn f() { PROBE(B) }",
                &[],
                written("B", &[]),
            ),
            (
                "use a::B;\nfn f() { use c::B; PROBE(B) }",
                &[],
                full("c::B", By::Import),
            ),
            (
                "use a::B;\nfn f() { fn g() {} PROBE(B) }",
                &[],
                full("a::B", By::Import),
            ),
            (
                "use a::*;\nfn f() { use c::*; fn g() {} PROBE(B) }",
                &[],
                written("B", &["c", "a"]),
            ),
            (
                "mod x;\nfn f() { PROBE(x::Y) }",
                &["p"],
                full("crate::p::x::Y", By::Module),
            ),
            (
                "mod m { fn f() { PROBE(self::Y) } }",
                &["p"],
                full("crate::p::m::Y", By::Module),
            ),
            (
                "mod m { fn f() { PROBE(super::Y) } }",
                &["p"],
                full("crate::p::Y", By::Module),
            ),
            (
                "fn f() { PROBE(super::super::Y) }",
                &["p", "q"],
                full("crate::Y", By::Module),
            ),
            ("fn f() { PROBE(super::Y) }", &[], written("super::Y", &[])),
            (
                "fn f() { PROBE(crate::a::Y) }",
                &["p"],
                full("crate::a::Y", By::Module),
            ),
            ("fn f() { PROBE(Self::Y) }", &[], written("Self::Y", &[])),
            (
                "fn f() { PROBE(std::fs::read) }",
                &[],
                written("std::fs::read", &[]),
            ),
        ]);
    }

    /// Verifies: REQ-CI-6169. Technique: syntax. Oracle: specification.
    #[test]
    fn a_re_export_of_the_file_s_own_resolves_a_path_to_its_full_path() {
        // A constant's block and an `extern` block's items; a re-export the
        // file declares itself, through its inline modules, `self` and
        // `super`; an item of an inline module; a cycle, which the compiler
        // refuses, ends where the following does.
        resolves_each(&[
            (
                "const C: u8 = { use a::B; PROBE(B) };",
                &[],
                full("a::B", By::Import),
            ),
            (
                "extern \"C\" { fn x(); }\nfn f() { PROBE(x) }",
                &[],
                full("crate::x", By::Module),
            ),
            (
                "extern \"C\" { static S: u8; m!(); }\nfn f() { PROBE(S) }",
                &[],
                full("crate::S", By::Module),
            ),
            (
                "extern \"C\" { type T; }\nfn f() { PROBE(T) }",
                &[],
                full("crate::T", By::Module),
            ),
            // A re-export the file declares itself, through its inline
            // modules, `self` and `super`; an item of an inline module.
            (
                "mod m { pub use std::process::Command; }\nfn f() { PROBE(m::Command::new) }",
                &[],
                full("std::process::Command::new", By::Import),
            ),
            (
                "mod m { pub mod n { pub use a::B; } }\nfn f() { PROBE(self::m::n::B) }",
                &["p"],
                full("a::B", By::Import),
            ),
            (
                "use a::B;\nmod m { fn f() { PROBE(super::B) } }",
                &[],
                full("a::B", By::Import),
            ),
            (
                "mod m { fn f() {} }\nfn g() { PROBE(m::f) }",
                &["p"],
                full("crate::p::m::f", By::Module),
            ),
            (
                "use std::fs;\nfn f() { PROBE(self::fs::read) }",
                &[],
                full("std::fs::read", By::Import),
            ),
            // A cycle, which the compiler refuses, ends where the
            // following does.
            (
                "use a as b;\nuse b as a;\nfn f() { PROBE(a::X) }",
                &[],
                full("b::X", By::Import),
            ),
        ]);
    }

    /// Verifies: REQ-CI-6169. Technique: syntax. Oracle: specification.
    #[test]
    fn a_use_tree_s_leaves_are_each_path_it_imports_with_what_it_binds() {
        let file: syn::ItemUse =
            syn::parse_str("use a::{b::{self, c as d}, e::*, self as f, r#g as _};")
                .expect("a use");
        let read: Vec<(Vec<String>, Option<String>)> = leaves(&file.tree)
            .iter()
            .map(|leaf| (leaf.words(), leaf.name()))
            .collect();
        let owned = |path: &str, name: Option<&str>| (words(path), name.map(str::to_owned));
        assert_eq!(
            read,
            [
                owned("a::b", Some("b")),
                owned("a::b::c", Some("d")),
                owned("a::e", None),
                owned("a", Some("f")),
                owned("a::g", Some("_")),
            ]
        );
        // A lone `self` is kept as written.
        let lone: syn::ItemUse = syn::parse_str("use self;").expect("a use");
        let read: Vec<_> = leaves(&lone.tree).iter().map(Leaf::words).collect();
        assert_eq!(read, [words("self")]);
    }

    /// Verifies: REQ-CI-6169. Technique: partition. Oracle: specification.
    #[test]
    fn a_file_s_module_is_read_from_its_place_in_its_crate() {
        let mut tree = Tree::new();
        tree.insert("crates/atomos-a/tests/one/main.rs", "");
        for (path, module) in [
            ("crates/atomos-a/src/lib.rs", ""),
            ("crates/atomos-a/src/main.rs", ""),
            ("crates/atomos-a/src/a.rs", "a"),
            ("crates/atomos-a/src/a/mod.rs", "a"),
            ("crates/atomos-a/src/a/b.rs", "a::b"),
            ("crates/atomos-a/src/bin/run.rs", ""),
            ("crates/atomos-a/src/bin/run/main.rs", ""),
            ("crates/atomos-a/src/bin/run/held.rs", "held"),
            ("crates/atomos-a/tests/one.rs", ""),
            ("crates/atomos-a/tests/one/main.rs", ""),
            ("crates/atomos-a/tests/common/mod.rs", "common"),
            ("crates/atomos-a/tests/common/two.rs", "common::two"),
            ("crates/atomos-a/tests/one/two.rs", "two"),
            ("crates/atomos-a/tests/one/two/mod.rs", "two"),
            ("crates/atomos-a/benches/one/main.rs", ""),
            ("crates/atomos-a/examples/one.rs", ""),
            ("crates/atomos-a/build.rs", ""),
            ("crates/atomos-a/src/data.txt", ""),
            ("fuzz/targets/read.rs", ""),
        ] {
            let expected: Vec<String> = if module.is_empty() {
                Vec::new()
            } else {
                words(module)
            };
            assert_eq!(module_of(&tree, path), expected, "{path}");
        }
    }

    /// Verifies: REQ-CI-6169. Technique: partition -- a leaf whose name is
    /// its own first word, a rename, a leaf through another `use`'s
    /// binding, a glob through one, a `use` from the root. Oracle:
    /// specification -- a leaf resolves as its `use` imports it, its own
    /// name never read as its first word.
    #[test]
    fn a_use_s_leaf_resolves_as_its_use_imports_it() {
        let file = syn::parse_file(
            "use log::log;\nuse a::b as c;\nuse c::{d, e::*};\nuse ::c::f;\nfn g() {}\n",
        )
        .expect("a file");
        let imports = Imports::of(&file, &[]);
        let read: Vec<Resolved> = file
            .items
            .iter()
            .filter_map(|item| match item {
                syn::Item::Use(used) => Some(
                    leaves(&used.tree)
                        .iter()
                        .map(|leaf| imports.resolve_leaf(leaf, used.leading_colon.is_some()))
                        .collect::<Vec<_>>(),
                ),
                _ => None,
            })
            .flatten()
            .collect();
        assert_eq!(
            read,
            [
                written("log::log", &[]),
                written("a::b", &["a::b::e"]),
                full("a::b::d", By::Import),
                full("a::b::e", By::Import),
                written("c::f", &[]),
            ]
        );
        // What any scope binds, and nothing else.
        let scoped = syn::parse_file("use a::b;\nfn f() { use c::d as e; }\n").expect("a file");
        let imports = Imports::of(&scoped, &[]);
        assert_eq!(
            ["b", "e", "d", "a", "f"].map(|name| imports.binds(name)),
            [true, true, false, false, false]
        );
    }

    /// Verifies: REQ-CI-6169. Technique: partition. Oracle: specification.
    #[test]
    fn a_path_s_readings_are_it_and_each_glob_before_it() {
        let globbed = written("X", &["a::b", "c"]);
        assert_eq!(
            globbed.readings(),
            [words("X"), words("a::b::X"), words("c::X")]
        );
        assert!(!globbed.is_bound());
        let imported = full("a::X", By::Import);
        assert_eq!(imported.readings(), [words("a::X")]);
        assert!(imported.is_bound());
        // A path of no words is answered as written, by nothing.
        let file = syn::parse_file("use a::*;").expect("a file");
        let imports = Imports::of(&file, &[]);
        assert_eq!(
            imports.resolve_words(proc_macro2::Span::call_site(), &[]),
            Resolved {
                path: Vec::new(),
                by: By::Written {
                    globs: Vec::new().into(),
                },
            }
        );
    }

    /// One import a generated file declares: the crate it is from, the
    /// modules below, the item, how it is written, and where.
    #[derive(Debug, Clone)]
    struct Declared {
        /// The crate and the modules, then the item.
        path: Vec<String>,
        /// How it is written: 0 by its name, 1 renamed, 2 its module
        /// renamed, 3 in a group with `self`, 4 through an import of its
        /// module.
        form: usize,
        /// Where: 0 the file, 1 a function's body, 2 an inline module.
        scope: usize,
    }

    /// An import's path: a crate of the workspace, one module or two, an
    /// item.
    fn declared() -> impl Strategy<Value = Declared> {
        (
            prop::sample::select(vec!["atomos_a", "atomos_b", "std"]),
            prop::collection::vec(prop::sample::select(vec!["m", "n", "o"]), 1..3),
            prop::sample::select(vec!["Item", "CONSTANT", "function"]),
            0_usize..5,
            0_usize..3,
        )
            .prop_map(|(krate, modules, item, form, scope)| Declared {
                path: std::iter::once(krate.to_owned())
                    .chain(modules.into_iter().map(str::to_owned))
                    .chain(std::iter::once(item.to_owned()))
                    .collect(),
                form,
                scope,
            })
    }

    /// The `use` items that bring `declared` in as `name`, and the path
    /// the code writes for it.
    fn written_for(declared: &Declared, name: &str) -> (String, String) {
        let path = declared.path.join("::");
        let (module, item) = declared.path.split_at(declared.path.len() - 1);
        let module = module.join("::");
        let item = &item[0];
        match declared.form {
            0 => (format!("use {path} as {name};"), name.to_owned()),
            1 => (
                format!("use {module}::{{{item} as {name}}};"),
                name.to_owned(),
            ),
            2 => (
                format!("use {module} as {name};"),
                format!("{name}::{item}"),
            ),
            3 => (
                format!("use {module}::{{self as {name}, {item}}};"),
                format!("{name}::{item}"),
            ),
            _ => (
                format!("use {module} as {name}_module;\nuse {name}_module::{item} as {name};"),
                name.to_owned(),
            ),
        }
    }

    /// The words a generated `use` tree begins with, and below them.
    const ROOTS: [&str; 3] = ["x", "crate", "super"];
    /// The modules a generated `use` tree goes through.
    const SEGMENTS: [&str; 3] = ["a", "b", "c"];

    /// A generated `use` tree, below its first two words.
    #[derive(Debug, Clone)]
    enum Shape {
        /// A module, then the tree below it.
        Path(usize, Box<Shape>),
        /// An item, by a name of its own.
        Name,
        /// An item imported under a name of its own.
        Rename,
        /// Every name of the module above.
        Glob,
        /// A group of trees and `self`s.
        Group(Vec<Member>),
    }

    /// One member of a generated group.
    #[derive(Debug, Clone)]
    enum Member {
        /// A tree.
        Tree(Shape),
        /// `self`: the module above, by its last word.
        Itself,
        /// `self as name`: the module above, under a name of its own.
        ItselfAs,
    }

    /// A generated `use` tree of nested paths and groups, `self` and
    /// `self as` among a group's members.
    fn shape() -> impl Strategy<Value = Shape> {
        let leaf = prop_oneof![Just(Shape::Name), Just(Shape::Rename), Just(Shape::Glob)];
        leaf.prop_recursive(4, 24, 4, |inner| {
            prop_oneof![
                (0..SEGMENTS.len(), inner.clone())
                    .prop_map(|(at, below)| Shape::Path(at, Box::new(below))),
                prop::collection::vec(
                    prop_oneof![
                        3 => inner.prop_map(Member::Tree),
                        1 => Just(Member::Itself),
                        1 => Just(Member::ItselfAs),
                    ],
                    1..4,
                )
                .prop_map(Shape::Group),
            ]
        })
    }

    /// What `shape`, below the words `above`, is written as, into `text`,
    /// and the leaves the generator built it of, into `built`: each path
    /// with the name it binds, a glob's with none; `names` the names given
    /// so far, each a name of its own.
    fn printed(
        shape: &Shape,
        above: &mut Vec<String>,
        names: &mut usize,
        text: &mut String,
        built: &mut Vec<(Vec<String>, Option<String>)>,
    ) {
        // The next name of its own, with the original a rename gives it.
        fn named(names: &mut usize) -> (String, String) {
            *names += 1;
            (format!("o{names}"), format!("n{names}"))
        }
        match shape {
            Shape::Path(at, below) => {
                text.push_str(SEGMENTS[*at]);
                text.push_str("::");
                above.push(SEGMENTS[*at].to_owned());
                printed(below, above, names, text, built);
                above.pop();
            }
            Shape::Name => {
                let (_, name) = named(names);
                text.push_str(&name);
                let mut path = above.clone();
                path.push(name.clone());
                built.push((path, Some(name)));
            }
            Shape::Rename => {
                let (original, name) = named(names);
                text.push_str(&original);
                text.push_str(" as ");
                text.push_str(&name);
                let mut path = above.clone();
                path.push(original);
                built.push((path, Some(name)));
            }
            Shape::Glob => {
                text.push('*');
                built.push((above.clone(), None));
            }
            Shape::Group(members) => {
                text.push('{');
                for (at, member) in members.iter().enumerate() {
                    if at > 0 {
                        text.push_str(", ");
                    }
                    match member {
                        Member::Tree(below) => printed(below, above, names, text, built),
                        Member::Itself => {
                            text.push_str("self");
                            built.push((above.clone(), above.last().cloned()));
                        }
                        Member::ItselfAs => {
                            let (_, name) = named(names);
                            text.push_str("self as ");
                            text.push_str(&name);
                            built.push((above.clone(), Some(name)));
                        }
                    }
                }
                text.push('}');
            }
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-CI-6169. Technique: property -- generated `use`
        /// trees of nested paths and groups, renames, globs, `self` and
        /// `self as` deep in a group, from a crate's name, `crate` or
        /// `super`. Oracle: model -- the generator's own leaves: the walk
        /// gives them in their order, and each name a leaf gives resolves
        /// to the leaf's path, from the crate's root for `crate` and
        /// `super`; a name none gives reads every glob's module.
        #[test]
        fn a_generated_use_tree_resolves_as_the_generator_built_it(
            root in 0..ROOTS.len(),
            segment in 0..SEGMENTS.len(),
            below in shape(),
        ) {
            let mut text = String::new();
            let mut built = Vec::new();
            let mut above = vec![ROOTS[root].to_owned(), SEGMENTS[segment].to_owned()];
            printed(&below, &mut above, &mut 0, &mut text, &mut built);
            let probed: Vec<&String> = built
                .iter()
                .filter_map(|(_, name)| name.as_ref().filter(|name| name.starts_with('n')))
                .collect();
            let mut probes = String::new();
            for name in &probed {
                write!(probes, "PROBE({name}); ").expect("a string takes any text");
            }
            let import = format!("use {}::{}::{text};", ROOTS[root], SEGMENTS[segment]);
            let source = format!("{import}\nfn probe() {{ {probes}PROBE(unbound); }}\n");
            let file = syn::parse_file(&source).expect("a generated file");
            let used: syn::ItemUse = syn::parse_str(&import).expect("a generated use");
            let walked: Vec<(Vec<String>, Option<String>)> = leaves(&used.tree)
                .iter()
                .map(|leaf| (leaf.words(), leaf.name()))
                .collect();
            prop_assert_eq!(&walked, &built, "{}", source);
            // `crate` and `super`, from the module `m`, are the crate's
            // root; a crate's name stands as written.
            let from_root = |words: &[String]| -> Vec<String> {
                let first = if root == 0 { ROOTS[0] } else { "crate" };
                std::iter::once(first.to_owned()).chain(words[1..].iter().cloned()).collect()
            };
            let imports = Imports::of(&file, &["m".to_owned()]);
            let mut calls = Calls {
                imports: &imports,
                found: Vec::new(),
            };
            syn::visit::Visit::visit_file(&mut calls, &file);
            prop_assert_eq!(calls.found.len(), probed.len() + 1, "{}", source);
            for (name, (_, resolved)) in probed.iter().zip(&calls.found) {
                let (path, _) = built
                    .iter()
                    .find(|(_, bound)| bound.as_ref() == Some(*name))
                    .expect("a leaf of the name");
                let expected = Resolved {
                    path: from_root(path),
                    by: By::Import,
                };
                prop_assert_eq!(resolved, &expected, "{}", source);
            }
            let globs: Vec<Vec<String>> = built
                .iter()
                .filter(|(_, name)| name.is_none())
                .map(|(path, _)| from_root(path))
                .collect();
            let unbound = calls.found.last().map(|(_, resolved)| resolved);
            prop_assert_eq!(
                unbound,
                Some(&Resolved {
                    path: vec!["unbound".to_owned()],
                    by: By::Written { globs: globs.into() },
                }),
                "{}",
                source
            );
        }

        /// Verifies: REQ-CI-6169. Technique: property. Oracle: invariant.
        #[test]
        fn a_generated_file_resolves_every_path_as_its_imports_were_written(
            imports in prop::collection::vec(declared(), 1..6),
        ) {
            // Each import is written in its form and scope, and probed in
            // the same scope by the path that names it: the probe resolves
            // to the import's path, and a probe of its name from a scope
            // that does not see the import resolves to nothing bound.
            let mut source = String::new();
            for (at, declared) in imports.iter().enumerate() {
                let name = format!("name_{at}");
                let (used, path) = written_for(declared, &name);
                let probe = format!("PROBE_{at}({path});");
                let blind = format!("BLIND_{at}({name});");
                let laid = match declared.scope {
                    0 => write!(
                        source,
                        "{used}\nfn probe_{at}() {{ {probe} }}\nmod blind_{at} {{ fn f() {{ {blind} }} }}\n"
                    ),
                    1 => write!(
                        source,
                        "fn probe_{at}() {{ {used}\n{probe} }}\nfn blind_{at}() {{ {blind} }}\n"
                    ),
                    _ => write!(
                        source,
                        "mod inner_{at} {{ {used}\nfn probe() {{ {probe} }} }}\nfn blind_{at}() {{ {blind} }}\n"
                    ),
                };
                laid.expect("a string takes any text");
            }
            let file = syn::parse_file(&source).expect("a generated file");
            let resolver = Imports::of(&file, &["here".to_owned()]);
            let mut calls = Calls {
                imports: &resolver,
                found: Vec::new(),
            };
            syn::visit::Visit::visit_file(&mut calls, &file);
            prop_assert_eq!(calls.found.len(), 2 * imports.len(), "{}", source);
            for (marker, resolved) in &calls.found {
                let (kind, at) = marker.split_once('_').expect("a marker");
                let at: usize = at.parse().expect("an index");
                if kind == "PROBE" {
                    prop_assert_eq!(&resolved.path, &imports[at].path, "{}", source);
                    prop_assert_eq!(&resolved.by, &By::Import, "{}", source);
                } else {
                    prop_assert!(!resolved.is_bound(), "{}: {:?}", source, resolved);
                }
            }
        }
    }

    /// Each call of a marker -- `PROBE`, `PROBE_<n>`, `BLIND_<n>` -- with
    /// its one argument's path as `imports` resolve it.
    struct Calls<'i> {
        imports: &'i Imports,
        found: Vec<(String, Resolved)>,
    }

    impl<'ast> syn::visit::Visit<'ast> for Calls<'_> {
        fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
            if let syn::Expr::Path(function) = &*call.func
                && let Some(marker) = function.path.get_ident()
                && let Some(syn::Expr::Path(argument)) = call.args.first()
            {
                self.found
                    .push((marker.to_string(), self.imports.resolve(&argument.path)));
            }
            syn::visit::visit_expr_call(self, call);
        }
    }
}
