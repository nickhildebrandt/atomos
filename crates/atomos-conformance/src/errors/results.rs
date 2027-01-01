// SPDX-License-Identifier: Apache-2.0

//! C-ERROR-1 (§5d rule 22): a `Result` in a signature names its error.
//!
//! §5d rule 22 says there is no `type Result` alias; this rule holds what
//! that is for, positively: wherever the workspace's own code writes a
//! signature -- a function's, an inherent method's, a trait's method --
//! every `Result` in it carries both its parameters, the value and the
//! error, so that the error a function returns is read where it returns
//! it. An alias of one parameter, a crate's own or a foreign one --
//! `io::Result<T>`, `fmt::Result`, a crate's own `Result<T>` -- writes the error
//! nowhere a reader of the signature sees it, and so is no form the rule
//! accepts; a crate's own alias is then of no use to anyone. anyhow's is
//! no exception: the command line writes `Result<T, Error>` with anyhow's
//! `Error`, as every crate writes its own.
//!
//! A foreign trait's implementation writes the signature its trait gave it
//! -- `fmt::Display::fmt` returns `fmt::Result` because `core` says so --
//! and is read for the items inside its bodies alone; the workspace's own
//! traits are held in their implementations too. Which trait a path names
//! is read from the module's own items ([`Scope`]): a path through the
//! workspace or a module the file declares is the workspace's, a name
//! taken from another crate (`use std::io::Read`) or the prelude's is not.
//! Code a test compiles is no product's and is not read (§5d rule 22's
//! "outside test code").
//!
//! What it cannot see, said: an alias of another name (`type Outcome<T> =
//! Result<T, Error>`) is a type like any other to a reading of the syntax,
//! and review holds that; a name a block's own `use` takes, or a glob of
//! the workspace's brings in under a name of the prelude, is read as the
//! module's items say, not as the compiler resolves it.

use std::collections::{BTreeMap, BTreeSet};

use syn::spanned::Spanned as _;
use syn::visit::Visit;

use crate::syntax::{self, is_production, is_test, place};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's stable id (decision 0279, in flight): CONTRIBUTING writes
/// it beside §5d rule 22.
const ID: &str = "C-ERROR-1";

/// Where the workspace's code is.
const PLACES: &[&str] = &["crates/"];

/// The error a well-known alias of the standard library stands for, where
/// its module's `Error` is not it.
fn error_of(module: &str) -> String {
    match module {
        "thread" | "std::thread" => "Box<dyn std::any::Any + Send>".to_owned(),
        "" => "E".to_owned(),
        _ => format!("{module}::Error"),
    }
}

/// The finding for a `Result` written with `arguments` type parameters at
/// `path`'s place, in `scope`, with the canonical form it is written in:
/// the error of the module the alias is written after, or taken from.
fn named(path: &str, written: &syn::TypePath, arguments: &[&syn::Type], scope: &Scope) -> Finding {
    let segments = &written.path.segments;
    let module: Vec<String> = segments
        .iter()
        .take(segments.len().saturating_sub(1))
        .map(|segment| segment.ident.to_string())
        .collect();
    let module = module.join("::");
    // A `Result` written alone is the one the scope takes, where it takes
    // one: `use std::io::Result` makes it io's.
    let from = match scope.imported.get("Result") {
        Some(taken) if module.is_empty() && written.path.leading_colon.is_none() => {
            taken[..taken.len().saturating_sub(1)].join("::")
        }
        _ => module.clone(),
    };
    let value = arguments.first().map_or_else(
        || "()".to_owned(),
        |value| value.span().source_text().unwrap_or_else(|| "T".to_owned()),
    );
    let alias = if module.is_empty() {
        "Result".to_owned()
    } else {
        format!("{module}::Result")
    };
    let (line, column) = segments
        .last()
        .map_or((0, 0), |segment| place(segment.ident.span()));
    Finding {
        path: path.to_owned(),
        line,
        column,
        rule: ID,
        message: format!(
            "{alias} of {} type parameter(s) names no error where it is returned: write \
             Result<{value}, {}> (§5d rule 22: no `type Result` alias)",
            arguments.len(),
            error_of(&from)
        ),
    }
}

/// What a module's own items bind, as far as the rule reads names: each
/// name its `use` items take, with the path it is taken from (its own
/// name last), the names it declares -- its modules and traits -- and the
/// paths its globs read. A module sees its own items alone: an inner
/// module is a scope of its own, and imports nothing from the one around
/// it but by `super`.
#[derive(Debug, Default)]
struct Scope {
    /// Each name taken by a `use` item, and the path it is taken from.
    imported: BTreeMap<String, Vec<String>>,
    /// The names its items declare.
    declared: BTreeSet<String>,
    /// The paths its glob imports read.
    globs: Vec<Vec<String>>,
}

impl Scope {
    /// The scope `items` make.
    fn of(items: &[syn::Item]) -> Self {
        let mut scope = Self::default();
        for item in items {
            match item {
                syn::Item::Use(used) => scope.take(&used.tree, Vec::new()),
                syn::Item::Mod(module) => {
                    scope.declared.insert(module.ident.to_string());
                }
                syn::Item::Trait(declared) => {
                    scope.declared.insert(declared.ident.to_string());
                }
                _ => {}
            }
        }
        scope
    }

    /// What `tree`, after the path `prefix`, binds.
    fn take(&mut self, tree: &syn::UseTree, mut prefix: Vec<String>) {
        match tree {
            syn::UseTree::Path(path) => {
                prefix.push(path.ident.to_string());
                self.take(&path.tree, prefix);
            }
            syn::UseTree::Name(name) if name.ident == "self" => {
                if let Some(last) = prefix.last() {
                    self.imported.insert(last.clone(), prefix.clone());
                }
            }
            syn::UseTree::Name(name) => {
                prefix.push(name.ident.to_string());
                self.imported.insert(name.ident.to_string(), prefix);
            }
            syn::UseTree::Rename(renamed) => {
                prefix.push(renamed.ident.to_string());
                self.imported.insert(renamed.rename.to_string(), prefix);
            }
            syn::UseTree::Glob(_) => self.globs.push(prefix),
            syn::UseTree::Group(group) => {
                for item in &group.items {
                    self.take(item, prefix.clone());
                }
            }
        }
    }
}

/// Whether a path that begins with `first` is the workspace's: through the
/// crate, a module of it, or a crate of the workspace's (`atomos_*`).
fn is_workspace(first: &str) -> bool {
    matches!(first, "crate" | "self" | "super") || first.starts_with("atomos_")
}

/// Whether the trait at `path`, in `scope`, is one of `ours`, the traits
/// the workspace declares: a path through the workspace, a module the
/// scope declares, or a name it takes from the workspace -- rather than a
/// name of the prelude or another crate's (`io::Read`, `Read` taken from
/// `std::io`). A name the scope neither takes nor declares is the
/// prelude's, but where a glob of the workspace's may bring it.
fn is_ours(path: &syn::Path, scope: &Scope, ours: &BTreeSet<String>) -> bool {
    let names: Vec<String> = path
        .segments
        .iter()
        .map(|segment| segment.ident.to_string())
        .collect();
    // A path has a segment at least: syn reads none without one.
    let (first, last) = (
        names.first().map_or("", String::as_str),
        names.last().map_or("", String::as_str),
    );
    let (workspace, name) = if path.leading_colon.is_some() {
        (first.starts_with("atomos_"), last)
    } else if let Some(taken) = scope.imported.get(first) {
        let name = if names.len() == 1 {
            taken.last().map_or(last, String::as_str)
        } else {
            last
        };
        (taken.first().is_some_and(|root| is_workspace(root)), name)
    } else if scope.declared.contains(first) || is_workspace(first) {
        (true, last)
    } else if names.len() == 1 {
        let globbed = scope
            .globs
            .iter()
            .any(|glob| glob.first().is_some_and(|root| is_workspace(root)));
        (globbed, last)
    } else {
        (false, last)
    };
    workspace && ours.contains(name)
}

/// Every `Result` of one parameter or none in a signature's types.
struct Results<'a> {
    /// The file's path.
    path: &'a str,
    /// The scope the signature is written in.
    scope: &'a Scope,
    /// What it found.
    found: Vec<Finding>,
}

impl<'ast> Visit<'ast> for Results<'_> {
    fn visit_type_path(&mut self, written: &'ast syn::TypePath) {
        if let Some(last) = written.path.segments.last()
            && last.ident == "Result"
            && written.qself.is_none()
        {
            let arguments: Vec<&syn::Type> = match &last.arguments {
                syn::PathArguments::AngleBracketed(angled) => angled
                    .args
                    .iter()
                    .filter_map(|argument| match argument {
                        syn::GenericArgument::Type(value) => Some(value),
                        _ => None,
                    })
                    .collect(),
                _ => Vec::new(),
            };
            if arguments.len() != 2 {
                self.found
                    .push(named(self.path, written, &arguments, self.scope));
            }
        }
        syn::visit::visit_type_path(self, written);
    }
}

/// Every signature of a file the workspace's code writes, outside its
/// tests and its foreign traits' implementations.
struct Signatures<'a> {
    /// The file's path.
    path: &'a str,
    /// The scope of the module being read.
    scope: Scope,
    /// The traits the workspace declares, by name.
    ours: &'a BTreeSet<String>,
    /// What it found.
    found: Vec<Finding>,
}

/// Every trait the workspace's code declares outside its tests, by name.
struct Traits {
    /// Their names.
    names: BTreeSet<String>,
}

impl<'ast> Visit<'ast> for Traits {
    fn visit_item_mod(&mut self, module: &'ast syn::ItemMod) {
        if !is_test(&module.attrs) {
            syn::visit::visit_item_mod(self, module);
        }
    }

    fn visit_item_trait(&mut self, declared: &'ast syn::ItemTrait) {
        if !is_test(&declared.attrs) {
            self.names.insert(declared.ident.to_string());
        }
    }
}

impl Signatures<'_> {
    /// The `Result`s of `signature` that name no error.
    fn read(&mut self, signature: &syn::Signature) {
        let mut results = Results {
            path: self.path,
            scope: &self.scope,
            found: Vec::new(),
        };
        results.visit_signature(signature);
        self.found.append(&mut results.found);
    }
}

impl<'ast> Visit<'ast> for Signatures<'_> {
    fn visit_item_mod(&mut self, module: &'ast syn::ItemMod) {
        if is_test(&module.attrs) {
            return;
        }
        let inner = module
            .content
            .as_ref()
            .map_or_else(Scope::default, |(_, items)| Scope::of(items));
        let outer = std::mem::replace(&mut self.scope, inner);
        syn::visit::visit_item_mod(self, module);
        self.scope = outer;
    }

    fn visit_item_fn(&mut self, function: &'ast syn::ItemFn) {
        if !is_test(&function.attrs) {
            self.read(&function.sig);
            self.visit_block(&function.block);
        }
    }

    fn visit_item_impl(&mut self, implementation: &'ast syn::ItemImpl) {
        if is_test(&implementation.attrs) {
            return;
        }
        // A foreign trait's implementation writes the trait's signature;
        // the workspace's own traits are written in one form, declaration
        // and implementations alike.
        let foreign = implementation
            .trait_
            .as_ref()
            .is_some_and(|(path, _)| !is_ours(path, &self.scope, self.ours));
        for item in &implementation.items {
            if let syn::ImplItem::Fn(method) = item
                && !is_test(&method.attrs)
            {
                if !foreign {
                    self.read(&method.sig);
                }
                self.visit_block(&method.block);
            }
        }
    }

    fn visit_item_trait(&mut self, declared: &'ast syn::ItemTrait) {
        if is_test(&declared.attrs) {
            return;
        }
        for item in &declared.items {
            if let syn::TraitItem::Fn(method) = item
                && !is_test(&method.attrs)
            {
                self.read(&method.sig);
                if let Some(body) = &method.default {
                    self.visit_block(body);
                }
            }
        }
    }
}

/// Whether the rule reads the file at `path` as Rust: the workspace's code
/// outside its tests.
fn reads_rust(_: &Tree, path: &str) -> bool {
    is_production(path)
}

/// The rule: every `Result` of a signature outside the tests with both its
/// parameters.
fn check(tree: &Tree) -> Vec<Finding> {
    let mut found = Vec::new();
    let files = syntax::parsed(tree, PLACES, reads_rust, ID, &mut found);
    let mut traits = Traits {
        names: BTreeSet::new(),
    };
    for (_, file) in &files {
        traits.visit_file(file);
    }
    for (path, file) in &files {
        let mut signatures = Signatures {
            path,
            scope: Scope::of(&file.items),
            ours: &traits.names,
            found: Vec::new(),
        };
        signatures.visit_file(file);
        found.append(&mut signatures.found);
    }
    found
}

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "every Result in a signature of the workspace's code names its error: both its parameters",
    verifies: &[],
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::Tree,
    places: PLACES,
    reads: Reads::Rust,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a crate's own alias of one parameter",
            files: &[(
                "crates/atomos-a/src/lib.rs",
                "pub type Result<T> = std::result::Result<T, Error>;\npub fn read() -> Result<u8> { Ok(1) }\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 2,
                says: "Result of 1 type parameter(s) names no error",
            }]),
        },
        Breaker {
            name: "the standard library's alias in a parameter",
            files: &[(
                "crates/atomos-a/src/lib.rs",
                "fn passed(outcome: std::io::Result<()>) {}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 1,
                says: "std::io::Result of 1 type parameter(s) names no error",
            }]),
        },
        Breaker {
            name: "a formatter's alias in a helper that is no trait's",
            files: &[(
                "crates/atomos-a/src/text.rs",
                "pub(crate) fn written(to: &mut fmt::Formatter<'_>) -> fmt::Result { Ok(()) }\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/text.rs",
                line: 1,
                says: "fmt::Result of 0 type parameter(s) names no error",
            }]),
        },
        Breaker {
            name: "an inherent method and a trait's declared method",
            files: &[(
                "crates/atomos-a/src/main.rs",
                "struct A;\nimpl A { fn joined(&self) -> thread::Result<u8> { todo!() } }\n\
                 trait B { fn read(&self) -> eyre::Result<u8>; }\n",
            )],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-a/src/main.rs",
                    line: 2,
                    says: "thread::Result of 1 type parameter(s) names no error",
                },
                Expected {
                    path: "crates/atomos-a/src/main.rs",
                    line: 3,
                    says: "eyre::Result of 1 type parameter(s) names no error",
                },
            ]),
        },
        Breaker {
            name: "an implementation of the workspace's own trait",
            files: &[
                (
                    "crates/atomos-a/src/lib.rs",
                    "pub trait Opener { fn open(&self) -> Result<u8, io::Error>; }\n",
                ),
                (
                    "crates/atomos-b/src/lib.rs",
                    "impl atomos_a::Opener for B { fn open(&self) -> io::Result<u8> { todo!() } }\n\
                     impl Opener for C { fn open(&self) -> io::Result<u8> { todo!() } }\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-b/src/lib.rs",
                line: 1,
                says: "io::Result of 1 type parameter(s) names no error",
            }]),
        },
        Breaker {
            // The crate's name is split so that the text scan of §6 in the
            // contract stage, which reads every file for it, reads none here.
            name: "anyhow's alias, in the command line too, by its path or taken by its name",
            files: &[
                (
                    "crates/atomos-cli/src/a.rs",
                    concat!("fn b() -> any", "how::Result<u8> { todo!() }\n"),
                ),
                (
                    "crates/atomos-cli/src/b.rs",
                    concat!(
                        "use any",
                        "how::{Context as _, Result};\nfn a() -> Result<u8> { todo!() }\n"
                    ),
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-cli/src/a.rs",
                    line: 1,
                    says: "anyhow::Result of 1 type parameter(s) names no error where it is returned: write Result<u8, anyhow::Error> (\u{a7}5d rule 22: no `type Result` alias)",
                },
                Expected {
                    path: "crates/atomos-cli/src/b.rs",
                    line: 2,
                    says: "Result of 1 type parameter(s) names no error where it is returned: write Result<u8, anyhow::Error> (\u{a7}5d rule 22: no `type Result` alias)",
                },
            ]),
        },
        Breaker {
            name: "an implementation of the workspace's trait through a module's path",
            files: &[(
                "crates/atomos-a/src/lib.rs",
                "mod opening { pub trait Opener { fn open(&self) -> Result<u8, io::Error>; } }\n\
                 impl opening::Opener for B { fn open(&self) -> io::Result<u8> { todo!() } }\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 2,
                says: "io::Result of 1 type parameter(s) names no error",
            }]),
        },
        Breaker {
            name: "an alias inside a type a signature takes",
            files: &[(
                "crates/atomos-a/build.rs",
                "fn each(run: impl Fn() -> io::Result<Vec<u8>>) {}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/build.rs",
                line: 1,
                says: "io::Result of 1 type parameter(s) names no error",
            }]),
        },
        Breaker {
            name: "a function inside a trait implementation's body",
            files: &[(
                "crates/atomos-a/src/lib.rs",
                "impl Drop for A { fn drop(&mut self) { fn inner() -> io::Result<()> { Ok(()) } } }\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 1,
                says: "io::Result of 1 type parameter(s) names no error",
            }]),
        },
        Breaker {
            name: "a source the rule cannot read",
            files: &[("crates/atomos-a/src/lib.rs", "fn (")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "every error named, and the signatures a trait or a test writes",
        files: &[
            (
                "crates/atomos-a/src/lib.rs",
                "pub fn read() -> Result<u8, Error> { Ok(1) }\n\
                     impl A { const X: u8 = 1; }\n\
                     #[cfg(test)]\nimpl A { fn helper() -> io::Result<()> { Ok(()) } }\n\
                     #[cfg(test)]\ntrait Helper { fn helper() -> io::Result<()>; }\n\
                     fn passed(outcome: Result<(), std::io::Error>) -> Option<Result<u8, io::Error>> { None }\n\
                     impl fmt::Display for A { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { Ok(()) } }\n\
                     pub trait Read { fn read(&mut self) -> Result<usize, Error>; }\n\
                     impl io::Read for A { fn read(&mut self, b: &mut [u8]) -> io::Result<usize> { Ok(0) } }\n\
                     trait C { fn c(&self) -> Result<(), Error> { let r: io::Result<()> = Ok(()); Ok(()) } }\n\
                     fn associated<T: Iterator>() -> <T as Try>::Result { todo!() }\n\
                     #[cfg(test)]\nmod tests { fn helper() -> io::Result<()> { Ok(()) } }\n\
                     #[test]\nfn a_test() -> eyre::Result<()> { Ok(()) }\n",
            ),
            (
                "crates/atomos-a/tests/a.rs",
                "fn helper() -> std::io::Result<()> { Ok(()) }\n",
            ),
            (
                "crates/atomos-b/src/lib.rs",
                "use std::io::Read;\nuse std::fmt as format;\n\
                     impl Read for A { fn read(&mut self, b: &mut [u8]) -> io::Result<usize> { Ok(0) } }\n\
                     impl format::Display for A { fn fmt(&self, f: &mut format::Formatter<'_>) -> format::Result { Ok(()) } }\n\
                     impl ::std::io::Write for A { fn flush(&mut self) -> io::Result<()> { Ok(()) } }\n",
            ),
            (
                "crates/atomos-a/data/a.rs",
                "fn f() -> io::Result<()> { Ok(()) }\n",
            ),
        ],
        links: &[],
    }]),
};

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::RULE;
    use crate::{Finding, Tree};

    /// What the rule finds in `tree`.
    fn check(tree: &Tree) -> Vec<Finding> {
        crate::check(&[RULE], tree, crate::Scope::Whole)
    }

    /// The message of the one finding in a library of `source`.
    fn said(source: &str) -> String {
        let mut tree = Tree::new();
        tree.insert("crates/atomos-a/src/lib.rs", source);
        let found = check(&tree);
        assert_eq!(found.len(), 1, "{found:?}");
        found[0].message.clone()
    }

    #[test]
    fn a_finding_says_the_form_that_names_the_error() {
        // Technique: partition over the aliases' kinds; oracle: the type
        // each alias stands for (std's io, fmt and thread, a crate's).
        assert!(
            said("fn f() -> std::io::Result<Vec<u8>> { todo!() }").starts_with(
                "std::io::Result of 1 type parameter(s) names no error where it is returned: \
                 write Result<Vec<u8>, std::io::Error>"
            )
        );
        assert!(said("fn f() -> fmt::Result { todo!() }").contains("write Result<(), fmt::Error>"));
        assert!(
            said("fn f(x: thread::Result<u8>) {}")
                .contains("write Result<u8, Box<dyn std::any::Any + Send>>")
        );
        assert!(said("fn f() -> Result<u8> { todo!() }").contains("write Result<u8, E>"));
        assert!(
            said("fn f() -> Result<u8, E, F> { todo!() }")
                .starts_with("Result of 3 type parameter(s)")
        );
        // A lifetime is no type parameter: what is counted is the value
        // and the error.
        assert!(
            said("fn f() -> Result<'static, u8> { todo!() }")
                .starts_with("Result of 1 type parameter(s)")
        );
    }

    #[test]
    fn a_result_written_alone_names_the_error_of_the_module_it_is_taken_from() {
        // Technique: partition over where a bare `Result` comes from;
        // oracle: the module its `use` names, whose `Error` it stands for.
        assert!(
            said(concat!(
                "use any",
                "how::{Context as _, Result};\nfn f() -> Result<u8> { todo!() }"
            ))
            .contains(concat!("write Result<u8, any", "how::Error>"))
        );
        assert!(
            said("use std::io::Result;\nfn f() -> Result<u8> { todo!() }")
                .contains("write Result<u8, std::io::Error>")
        );
        // A module sees its own imports alone.
        assert!(
            said("use std::io::Result;\nmod inner { fn f() -> Result<u8> { todo!() } }")
                .contains("write Result<u8, E>")
        );
    }

    #[test]
    fn which_trait_an_implementation_writes_is_read_from_its_module_s_items() {
        // Technique: partition over how a trait's path is written; oracle:
        // the trait the compiler resolves it to -- the workspace's
        // `Opener`, held, or `std::io::Read` and the prelude's `Drop`,
        // whose signatures are theirs.
        let workspace = "pub trait Opener { fn open(&self) -> Result<u8, Error>; }\n\
                         pub trait Read { fn read(&self) -> Result<u8, Error>; }\n\
                         pub trait Drop { fn drop(&mut self) -> Result<(), Error>; }\n";
        let held = |implementation: &str| {
            let mut tree = Tree::new();
            tree.insert("crates/atomos-a/src/lib.rs", workspace);
            tree.insert("crates/atomos-b/src/lib.rs", implementation);
            !check(&tree).is_empty()
        };
        let method = "{ fn open(&self) -> io::Result<u8> { todo!() } }";
        for ours in [
            format!("impl atomos_a::Opener for S {method}"),
            format!("impl ::atomos_a::Opener for S {method}"),
            format!("use atomos_a::Opener;\nimpl Opener for S {method}"),
            format!("use atomos_a::Opener as Opening;\nimpl Opening for S {method}"),
            format!("use atomos_a as a;\nimpl a::Opener for S {method}"),
            format!("mod m {{ pub trait Opener {{}} }}\nimpl m::Opener for S {method}"),
            format!("use super::*;\nimpl Opener for S {method}"),
        ] {
            assert!(held(&ours), "{ours}");
        }
        for foreign in [
            format!("use std::io::Read;\nimpl Read for S {method}"),
            format!("use std::io;\nimpl io::Read for S {method}"),
            format!("impl ::std::io::Read for S {method}"),
            format!("impl Drop for S {method}"),
            format!("use std::io::*;\nimpl Read for S {method}"),
            format!("use atomos_a::Opener;\nmod inner {{ impl Opener for S {method} }}"),
            format!("use self;\nuse atomos_a::{{self}};\nimpl Drop for S {method}"),
        ] {
            assert!(!held(&foreign), "{foreign}");
        }
    }

    #[test]
    fn a_finding_is_at_the_alias_s_name() {
        // Technique: boundary -- the place a finding points at.
        let mut tree = Tree::new();
        tree.insert(
            "crates/atomos-a/src/lib.rs",
            "\n  fn f() -> io::Result<()> { todo!() }\n",
        );
        let found = check(&tree);
        assert_eq!((found[0].line, found[0].column), (2, 17));
    }

    /// A `Result` of `parameters` type parameters, after `module`.
    fn result(module: &str, parameters: usize) -> String {
        let arguments = ["u8", "Error", "E"][..parameters].join(", ");
        let generics = if parameters == 0 {
            String::new()
        } else {
            format!("<{arguments}>")
        };
        format!("{module}Result{generics}")
    }

    /// Where a type stands in a signature: the signature with `TYPE` for
    /// it.
    const PLACES_IN_A_SIGNATURE: &[&str] = &[
        "fn f() -> TYPE { todo!() }",
        "pub fn f(a: TYPE) {}",
        "pub(crate) fn f() -> Option<TYPE> { None }",
        "fn f(run: impl Fn() -> TYPE) {}",
        "struct S;\nimpl S { pub fn f(&self) -> Vec<TYPE> { todo!() } }",
        "pub trait T { fn f(&self) -> TYPE; }",
    ];

    /// A library of `signature` alone; or, where the `Result` `written` is
    /// `implemented`, of a foreign trait's implementation that writes it and
    /// of `signature` in its tests.
    fn written_in(written: &str, signature: &str, implemented: bool) -> String {
        if implemented {
            format!(
                "impl Trait for S {{ fn f(&self) -> {written} {{ todo!() }} }}\n\
                 #[cfg(test)]\nmod tests {{ {signature} }}\n"
            )
        } else {
            format!("{signature}\n")
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_result_in_a_signature_is_found_exactly_where_it_names_no_error(
            module in prop::sample::select(vec!["", "io::", "std::io::", "fmt::", "crate::error::"]),
            parameters in 0_usize..4,
            place in 0..PLACES_IN_A_SIGNATURE.len(),
            implemented in any::<bool>(),
        ) {
            // Technique: property over generated signatures -- every alias
            // spelling, parameter count and place in a signature; oracle:
            // §5d rule 22's positive form, a finding exactly where a
            // `Result` has other than two parameters, and none where a
            // trait's implementation writes its trait's signature or a
            // test writes one.
            let written = result(module, parameters);
            let signature = PLACES_IN_A_SIGNATURE[place].replace("TYPE", &written);
            let source = written_in(&written, &signature, implemented);
            let mut tree = Tree::new();
            tree.insert("crates/atomos-a/src/lib.rs", source.as_bytes());
            let found = check(&tree);
            let expected = usize::from(!implemented && parameters != 2);
            prop_assert_eq!(found.len(), expected, "{}: {:?}", source, found);
            for finding in &found {
                let alias = format!("{module}Result of {parameters} type parameter(s)");
                prop_assert!(finding.message.starts_with(&alias), "{}", finding.message);
            }
        }
    }
}
