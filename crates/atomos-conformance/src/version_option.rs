// SPDX-License-Identifier: Apache-2.0

//! Whether a program a member builds answers `--version` (decision 0068),
//! for C-MANIFEST-1's part of it ([`crate::manifests`], §5d rule 2): by
//! linking [`VERSION`], or by making its application through the desktop
//! kit's [`APPLICATION`], read in its code as the compiler reads it.

use crate::Tree;
use crate::manifests::{ROOT, SHAPE, package_name};

/// The crate that answers `--version` for every program (decision 0068).
pub(crate) const VERSION: &str = "atomos-version";

/// Whether the facts of `manifest`'s program -- its
/// `[package.metadata.atomos]` -- say it is one an image may carry (a
/// `role`) or one installed as a command line, and so one that answers
/// `--version` by [`VERSION`]: not a tool of the workspace's own.
pub(crate) fn answers_its_version(manifest: &toml::Table) -> bool {
    let facts = manifest
        .get("package")
        .and_then(|package| package.get("metadata"))
        .and_then(|metadata| metadata.get("atomos"));
    facts.is_some_and(|facts| {
        facts.get("role").is_some()
            || facts.get("host").and_then(toml::Value::as_str) == Some("command-line")
    })
}

/// The licence of a program that may not link [`VERSION`]: GPL-2.0-only,
/// the atomos Shell's, fish's, which takes in no code under Apache-2.0,
/// every crate of atomos's licence (D-20261223-0532; the coordinator's
/// ruling 4 of 2026-12-29).
pub(crate) const FORBIDS_THE_VERSION: &str = "GPL-2.0-only";

/// The form every program's version line is held to, read as data.
pub(crate) const FORM: &str = "ci/release-identity.ere";

/// Whether `manifest`'s own licence, its `[package]`'s `license`, forbids
/// it to link [`VERSION`]: such a program states the same line from the
/// same variables itself, held by a test to [`VERSION`]'s form.
pub(crate) fn may_not_link_the_version(manifest: &toml::Table) -> bool {
    manifest
        .get("package")
        .and_then(|package| package.get("license"))
        .and_then(toml::Value::as_str)
        == Some(FORBIDS_THE_VERSION)
}

/// Whether a test of the member in `directory` holds the line it states
/// to [`FORM`]: a Rust file of its `src/` or `tests/` that holds a
/// `#[test]` and names the form. That the test reads the line the program
/// says, and from the variables [`VERSION`] reads, review holds.
pub(crate) fn tests_its_line(tree: &Tree, directory: &str) -> bool {
    let places = [format!("{directory}src/"), format!("{directory}tests/")];
    let places: Vec<&str> = places.iter().map(String::as_str).collect();
    tree.under(&places).any(|(path, bytes)| {
        let text = String::from_utf8_lossy(bytes);
        crate::syntax::is_rust(path) && text.contains("#[test]") && text.contains(FORM)
    })
}

/// Whether `manifest`'s `[dependencies]` hold the package `package`, under
/// its own name or renamed.
pub(crate) fn links(manifest: &toml::Table, package: &str) -> bool {
    manifest
        .get("dependencies")
        .and_then(toml::Value::as_table)
        .is_some_and(|dependencies| {
            dependencies.iter().any(|(name, entry)| {
                entry
                    .get("package")
                    .and_then(toml::Value::as_str)
                    .unwrap_or(name)
                    == package
            })
        })
}

/// The desktop's kit, whose `program::application` answers `--version` by
/// [`VERSION`] for the program whose application it makes (decision 0068).
pub(crate) const KIT: &str = "atomos-desktop-kit";

/// The path of the kit's module that holds [`PROGRAM`] and
/// [`APPLICATION`], as a `use` names it.
const KIT_PROGRAM: [&str; 2] = ["atomos_desktop_kit", "program"];

/// The kit's type of a desktop program.
const PROGRAM: &str = "Program";

/// The kit's function that makes a program's application, with the
/// option `--version` every app's has.
const APPLICATION: &str = "application";

/// How many functions of its own a program's start is followed through
/// before it reaches the kit's [`APPLICATION`]: a bound, so that a call
/// back into a function already followed ends.
pub(crate) const CALLS_FOLLOWED: usize = 4;

/// How far a program's start was followed toward the kit's
/// [`APPLICATION`] ([`makes_the_kits_application`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reached {
    /// It calls it.
    Kit,
    /// It calls it nowhere the rule can follow.
    Not,
    /// It was followed through [`CALLS_FOLLOWED`] functions of its own
    /// without reaching it, and calls more: the rule follows no further,
    /// and so cannot say the program has no `--version`.
    Limit,
}

impl Reached {
    /// What two starts or two calls reached together: the kit where either
    /// does, the bound where either was cut off by it.
    fn either(self, other: Self) -> Self {
        match (self, other) {
            (Self::Kit, _) | (_, Self::Kit) => Self::Kit,
            (Self::Limit, _) | (_, Self::Limit) => Self::Limit,
            (Self::Not, Self::Not) => Self::Not,
        }
    }
}

/// Whether every program `manifest` -- the member at `path`, read as
/// `read` -- builds makes its application by the kit's [`APPLICATION`], as
/// the compiler reads its code: its `main` ends in a call of a function of
/// a module of the crate's library, which calls -- itself or through at
/// most [`CALLS_FOLLOWED`] functions of that module, in closures too --
/// the kit's [`APPLICATION`] with a `static` of the kit's [`PROGRAM`] the
/// module declares. A program is each `[[bin]]`'s `path`, or
/// `src/main.rs` where none names one. A call is read where it is written,
/// not whether every start takes it: one in a branch counts as made, a
/// limit of reading the source the rule's text states.
pub(crate) fn makes_the_kits_application(tree: &Tree, path: &str, read: &toml::Table) -> Reached {
    let directory = path.strip_suffix(ROOT).unwrap_or(path);
    let library = read
        .get("lib")
        .and_then(|lib| lib.get("name"))
        .and_then(toml::Value::as_str)
        .map_or_else(
            || package_name(read).unwrap_or_default().replace('-', "_"),
            str::to_owned,
        );
    let mut programs: Vec<String> =
        read.get("bin")
            .and_then(toml::Value::as_array)
            .map_or_else(Vec::new, |bins| {
                bins.iter()
                    .filter_map(|bin| bin.get("path").and_then(toml::Value::as_str))
                    .map(|program| format!("{directory}{program}"))
                    .collect()
            });
    if programs.is_empty() {
        programs.push(format!("{directory}src/main.rs"));
    }
    let reached: Vec<Reached> = programs
        .iter()
        .map(|program| started(tree, directory, &library, program))
        .collect();
    if reached.iter().all(|each| *each == Reached::Kit) {
        Reached::Kit
    } else if reached.contains(&Reached::Limit) {
        Reached::Limit
    } else {
        Reached::Not
    }
}

/// How far the start of the program at `program`, of the member in
/// `directory` whose library is `library`, reaches toward the kit's
/// [`APPLICATION`] ([`makes_the_kits_application`]).
fn started(tree: &Tree, directory: &str, library: &str, program: &str) -> Reached {
    let Some(file) = rust(tree, program) else {
        return Reached::Not;
    };
    let Some(called) = file.items.iter().find_map(|item| match item {
        syn::Item::Fn(function) if function.sig.ident == "main" => tail(&function.block),
        _ => None,
    }) else {
        return Reached::Not;
    };
    let syn::Expr::Call(call) = called else {
        return Reached::Not;
    };
    let syn::Expr::Path(function) = &*call.func else {
        return Reached::Not;
    };
    let segments = segments_of(&function.path);
    let [crate_name, modules @ .., function] = &segments[..] else {
        return Reached::Not;
    };
    if *crate_name != library || modules.is_empty() {
        return Reached::Not;
    }
    let module = format!("{directory}src/{}", modules.join("/"));
    [format!("{module}.rs"), format!("{module}/mod.rs")]
        .iter()
        .find_map(|place| rust(tree, place))
        .map_or(Reached::Not, |module| {
            reaches_the_kits_application(&module, function, CALLS_FOLLOWED)
        })
}

/// The file at `path` in `tree` read as Rust, where it is there and reads.
fn rust(tree: &Tree, path: &str) -> Option<std::rc::Rc<syn::File>> {
    tree.file(path)
        .and_then(|bytes| crate::syntax::read(path, bytes, SHAPE).ok())
}

/// The expression `block` ends in, the value it gives.
fn tail(block: &syn::Block) -> Option<&syn::Expr> {
    match block.stmts.last() {
        Some(syn::Stmt::Expr(expression, None)) => Some(expression),
        _ => None,
    }
}

/// The names of `path`'s segments, in order.
fn segments_of(path: &syn::Path) -> Vec<String> {
    path.segments
        .iter()
        .map(|segment| segment.ident.to_string())
        .collect()
}

/// Whether the function `name` of `module` calls the kit's
/// [`APPLICATION`] with a reference to a `static` of the kit's [`PROGRAM`]
/// the module declares, itself or through the functions of the module it
/// calls, `left` more at most.
fn reaches_the_kits_application(module: &syn::File, name: &str, left: usize) -> Reached {
    let Some(body) = function_of(module, name) else {
        return Reached::Not;
    };
    let mut calls = Calls {
        module,
        kits: false,
        own: Vec::new(),
    };
    syn::visit::Visit::visit_block(&mut calls, body);
    if calls.kits {
        return Reached::Kit;
    }
    let followed = calls
        .own
        .iter()
        .filter(|next| function_of(module, next).is_some());
    if left == 0 {
        return if followed.peekable().peek().is_some() {
            Reached::Limit
        } else {
            Reached::Not
        };
    }
    followed.fold(Reached::Not, |reached, next| {
        reached.either(reaches_the_kits_application(module, next, left - 1))
    })
}

/// The body of the function `name` of `module`, where it declares one.
fn function_of<'a>(module: &'a syn::File, name: &str) -> Option<&'a syn::Block> {
    module.items.iter().find_map(|item| match item {
        syn::Item::Fn(function) if function.sig.ident == name => Some(&*function.block),
        _ => None,
    })
}

/// What a function's body calls, read by [`reaches_the_kits_application`].
struct Calls<'a> {
    /// The module the function is of.
    module: &'a syn::File,
    /// Whether it calls the kit's [`APPLICATION`] with a `static` of the
    /// kit's [`PROGRAM`].
    kits: bool,
    /// The functions it calls or hands on by a name alone: the module's
    /// own, where it declares them.
    own: Vec<String>,
}

impl<'ast> syn::visit::Visit<'ast> for Calls<'_> {
    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let syn::Expr::Path(function) = &*call.func {
            let segments = segments_of(&function.path);
            match &segments[..] {
                [alone] => self.own.push(alone.clone()),
                [.., module, last]
                    if last == APPLICATION && self.is_the_kits(module, &segments) =>
                {
                    self.kits |= call
                        .args
                        .first()
                        .is_some_and(|program| is_a_kits_static(self.module, program));
                }
                _ => {}
            }
        }
        syn::visit::visit_expr_call(self, call);
    }

    /// A function of the module named alone where a value is -- handed to
    /// what calls it, as `PROGRAM.run(application)` hands the kit's run
    /// the function that makes the application -- is followed as a call.
    fn visit_expr_path(&mut self, named: &'ast syn::ExprPath) {
        if let Some(alone) = named.path.get_ident() {
            self.own.push(alone.to_string());
        }
        syn::visit::visit_expr_path(self, named);
    }
}

impl Calls<'_> {
    /// Whether `segments`, a call's path whose next to last is `module`,
    /// names the kit's module: written out by the kit's path, or by the
    /// name a `use` of the module brings it in by.
    fn is_the_kits(&self, module: &str, segments: &[String]) -> bool {
        match segments {
            [path @ .., _] if path == KIT_PROGRAM => true,
            [_, _] => {
                module == KIT_PROGRAM[1]
                    && self.module.items.iter().any(|item| match item {
                        syn::Item::Use(used) => brings_in(&used.tree, &mut Vec::new(), None),
                        _ => false,
                    })
            }
            _ => false,
        }
    }
}

/// Whether `argument`, in `module`, is a reference to a `static` of the
/// kit's [`PROGRAM`] the module declares.
fn is_a_kits_static(module: &syn::File, argument: &syn::Expr) -> bool {
    let syn::Expr::Reference(reference) = argument else {
        return false;
    };
    let syn::Expr::Path(named) = &*reference.expr else {
        return false;
    };
    named.path.get_ident().is_some_and(|program| {
        module.items.iter().any(|item| {
            matches!(item, syn::Item::Static(declared)
                if declared.ident == *program && is_the_kits_program(module, &declared.ty))
        })
    })
}

/// Whether `ty`, in `module`, is the kit's [`PROGRAM`]: written out by the
/// kit's path, or by the name a `use` of `module` brings it in by.
fn is_the_kits_program(module: &syn::File, ty: &syn::Type) -> bool {
    let syn::Type::Path(written) = ty else {
        return false;
    };
    let segments = segments_of(&written.path);
    match &segments[..] {
        [alone] if alone == PROGRAM => module.items.iter().any(|item| match item {
            syn::Item::Use(used) => brings_in(&used.tree, &mut Vec::new(), Some(PROGRAM)),
            _ => false,
        }),
        // A type path has a segment at least.
        _ => segments
            .split_last()
            .is_some_and(|(last, path)| last == PROGRAM && path == KIT_PROGRAM),
    }
}

/// Whether the `use` tree `used`, beneath the path `above`, brings in
/// under its own name the item `named` of the kit's module -- or, where
/// `named` is `None`, the kit's module itself, by its path or by `self`.
fn brings_in(used: &syn::UseTree, above: &mut Vec<String>, named: Option<&str>) -> bool {
    match used {
        syn::UseTree::Path(path) => {
            above.push(path.ident.to_string());
            let brought = brings_in(&path.tree, above, named);
            above.pop();
            brought
        }
        syn::UseTree::Name(name) => match named {
            Some(item) => name.ident == item && above == &KIT_PROGRAM,
            None => {
                (name.ident == KIT_PROGRAM[1] && above == &KIT_PROGRAM[..1])
                    || (name.ident == "self" && above == &KIT_PROGRAM)
            }
        },
        syn::UseTree::Group(group) => group.items.iter().any(|item| brings_in(item, above, named)),
        syn::UseTree::Rename(_) | syn::UseTree::Glob(_) => false,
    }
}
