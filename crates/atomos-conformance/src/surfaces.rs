// SPDX-License-Identifier: Apache-2.0

//! §5d rule 11: an item has one public path.
//!
//! A library declares its surface in `lib.rs`: a module is `pub`, and its
//! path is part of the item's name, or it is private and its items are
//! re-exported from the module that declares it -- never both for one
//! item. A crate does not re-export another workspace crate's items: a
//! caller depends on the crate that owns them. A foreign type in a public
//! signature is re-exported once, at the crate root, with a comment saying
//! why. So, of every `pub use` outside the tests, each path it names:
//!
//! - one into the crate -- by `crate::`, `self::`, `super::` or a child
//!   module's name -- in a module a caller can reach, of an item whose own
//!   module a caller can reach too, is a second path (in a library only);
//! - one of another workspace crate's, a crate with a `src/lib.rs` or
//!   `src/main.rs` under `crates/`, is that crate's item;
//! - one of any other crate but `std`, `core` and `alloc` is a foreign
//!   item: below the crate root it is a finding, and at the root it is one
//!   without a comment on the line above it, past its attributes.
//!
//! The modules are walked from each crate's `src/lib.rs` and `src/main.rs`
//! as rustc walks them -- `mod name;` to `name.rs` or `name/mod.rs` in the
//! module's directory, inline modules in place -- and a module or an
//! import the tests alone compile (`#[cfg(test)]`, as
//! [`is_test`](crate::syntax) reads it) is not read. A module declared
//! twice -- under two `cfg`s, or a second time the compiler refuses -- is
//! one module: an inline one's items are each read, and a module's file is
//! read once, so that the walk is linear in the files however often they
//! are declared. A module is public where it and every module above it is
//! `pub`, under any of its declarations, whichever the file was read
//! under; `pub(crate)` and its kind are not. A symbolic link to a Rust file -- a crate's root, a module's file
//! -- is a finding as every rule that reads Rust finds one: the compiler
//! follows it, and the rule does not.
//!
//! It ports the shell's `check_public_surfaces`, which read the modules by
//! regular expressions over the text with its comments and literals
//! masked; the paths it judged are judged alike. It differs where the text
//! is not the syntax tree: a `cfg` that holds only in a test build however
//! it is written, `all(test, unix)`, is a test's, where the shell knew
//! `cfg(test)` alone; and what the shell passed silently is a finding --
//! a source that is no Rust the compiler reads, a `mod name;` whose file is
//! neither of rustc's two, a `#[path]` module, which the rule does not
//! follow, and a tree with no crate root to read.
//!
//! What it cannot see, said: an item that is public under two paths
//! through a glob of a module, a `pub use` a macro expands to, and an
//! import that names an item of its own module by its bare name, which
//! this reading takes for a foreign crate's, as the shell's did.

use std::collections::{BTreeMap, BTreeSet};

use syn::ext::IdentExt;

use crate::syntax::{is_test, place, read};
use crate::unsafety::links;
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-SURFACE-1";

/// What the rule reads: the crates.
const PLACES: &[&str] = &["crates/"];

/// The crates a `pub use` of which is no re-export of a foreign item.
const STANDARD: [&str; 3] = ["std", "core", "alloc"];

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "a crate re-exports no item that is public by its own module's path too, no other \
            workspace crate's item, and a foreign one only at its root, under a comment saying why",
    verifies: &["REQ-CI-49"],
    // Measurement 0182 classes this a rule scan, with no construction:
    // clippy's `pub_use` refuses every re-export. It is held as positive
    // (decision 0279): it states what a crate's surface is -- each public
    // item of a library has exactly one public path, the one its surface
    // declares -- against an oracle, the crate's modules walked as rustc
    // walks them.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::Tree,
    places: PLACES,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "an item re-exported at the root of a library whose module is public",
            files: &[
                (
                    "crates/atomos-alpha/src/lib.rs",
                    "pub mod digest;\npub use digest::Digest;\n",
                ),
                ("crates/atomos-alpha/src/digest.rs", "pub struct Digest;\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/lib.rs",
                line: 2,
                says: "re-exports digest::Digest, which is public as atomos_alpha::digest::Digest \
                       too",
            }]),
        },
        Breaker {
            name: "another workspace crate's item re-exported",
            files: &[
                (
                    "crates/atomos-alpha/src/lib.rs",
                    "pub use atomos_beta::Thing;\n",
                ),
                ("crates/atomos-beta/src/lib.rs", "pub struct Thing;\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/lib.rs",
                line: 1,
                says: "re-exports atomos_beta::Thing, another workspace crate's item",
            }]),
        },
        Breaker {
            name: "a foreign item re-exported below the root",
            files: &[
                ("crates/atomos-alpha/src/lib.rs", "pub mod a;\n"),
                (
                    "crates/atomos-alpha/src/a/mod.rs",
                    "pub use serde::Serialize;\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/a/mod.rs",
                line: 1,
                says: "re-exports serde::Serialize below the crate root",
            }]),
        },
        Breaker {
            name: "a foreign item re-exported at the root with no comment saying why",
            files: &[(
                "crates/atomos-alpha/src/lib.rs",
                "// A comment, and then another line.\nconst A: u8 = 0;\n#[doc(inline)]\n\
                 pub use serde::Serialize;\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/lib.rs",
                line: 4,
                says: "re-exports serde::Serialize at the root with no comment saying why",
            }]),
        },
        Breaker {
            name: "a second path by super, in an inline module, through a group",
            files: &[(
                "crates/atomos-alpha/src/lib.rs",
                "pub mod outer {\n    pub mod inner { pub struct A; }\n    pub mod other {\n        \
                 pub use super::{inner::A as B};\n    }\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/lib.rs",
                line: 4,
                says: "re-exports super::inner::A, which is public as \
                       atomos_alpha::outer::inner::A too",
            }]),
        },
        Breaker {
            name: "a second path by crate and by self, through a glob",
            files: &[
                (
                    "crates/atomos-alpha/src/lib.rs",
                    "pub mod a;\npub mod b;\npub use self::a::*;\n",
                ),
                ("crates/atomos-alpha/src/a.rs", "pub struct A;\n"),
                ("crates/atomos-alpha/src/b.rs", "pub use crate::a::A;\n"),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-alpha/src/b.rs",
                    line: 1,
                    says: "re-exports crate::a::A, which is public as atomos_alpha::a::A too",
                },
                Expected {
                    path: "crates/atomos-alpha/src/lib.rs",
                    line: 3,
                    says: "re-exports self::a::*, which is public as atomos_alpha::a::* too",
                },
            ]),
        },
        Breaker {
            name: "a binary's foreign re-export below its root, and another crate's item",
            files: &[
                ("crates/atomos-alpha/src/main.rs", "mod a;\nfn main() {}\n"),
                (
                    "crates/atomos-alpha/src/a.rs",
                    "pub use clap::Parser;\npub use atomos_beta::B;\n",
                ),
                ("crates/atomos-beta/src/main.rs", "fn main() {}\n"),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-alpha/src/a.rs",
                    line: 1,
                    says: "re-exports clap::Parser below the crate root",
                },
                Expected {
                    path: "crates/atomos-alpha/src/a.rs",
                    line: 2,
                    says: "re-exports atomos_beta::B, another workspace crate's item",
                },
            ]),
        },
        Breaker {
            name: "a module whose file is neither of rustc's two",
            files: &[("crates/atomos-alpha/src/lib.rs", "pub mod gone;\n")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/lib.rs",
                line: 1,
                says: "declares the module gone, whose file is neither",
            }]),
        },
        Breaker {
            name: "a module by a path attribute",
            files: &[
                (
                    "crates/atomos-alpha/src/lib.rs",
                    "#[path = \"elsewhere.rs\"]\npub mod a;\n",
                ),
                ("crates/atomos-alpha/src/elsewhere.rs", "pub struct A;\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/lib.rs",
                line: 2,
                says: "declares the module a by a path attribute",
            }]),
        },
        Breaker {
            name: "a module that is no Rust",
            files: &[
                ("crates/atomos-alpha/src/lib.rs", "pub mod a;\n"),
                ("crates/atomos-alpha/src/a.rs", "fn f( {\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/a.rs",
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
        Breaker {
            name: "a crate root that is no Rust",
            files: &[("crates/atomos-alpha/src/lib.rs", "pub use {\n")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/lib.rs",
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
        Breaker {
            name: "no crate root to read",
            files: &[(
                "crates/atomos-alpha/src/a.rs",
                "pub use serde::Serialize;\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/",
                line: 0,
                says: "holds no crate root, src/lib.rs or src/main.rs, to read",
            }]),
        },
        Breaker {
            name: "a crate root and a module's file that are symbolic links",
            files: &[("crates/atomos-alpha/src/main.rs", "mod a;\nfn main() {}\n")],
            links: &[
                "crates/atomos-alpha/src/a.rs",
                "crates/atomos-beta/src/lib.rs",
            ],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-alpha/src/a.rs",
                    line: 0,
                    says: "is a symbolic link",
                },
                Expected {
                    path: "crates/atomos-beta/src/lib.rs",
                    line: 0,
                    says: "is a symbolic link",
                },
            ]),
        },
        Breaker {
            name: "a foreign re-export in the first of two modules cfg declares alike, which the \
                   second hid",
            files: &[(
                "crates/atomos-alpha/src/lib.rs",
                "#[cfg(unix)]\npub mod imp { pub use serde::Serialize; }\n\
                 #[cfg(not(unix))]\npub mod imp { pub struct Serialize; }\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/lib.rs",
                line: 2,
                says: "re-exports serde::Serialize below the crate root",
            }]),
        },
        Breaker {
            name: "second paths into and within a module whose file was read under a private \
                   declaration before a public one, and under a public one before a private one",
            files: &[
                (
                    "crates/atomos-alpha/src/lib.rs",
                    "#[cfg(not(feature = \"x\"))]\nmod imp;\n#[cfg(feature = \"x\")]\npub mod imp;\n\
                     pub use crate::imp::inner::T;\n",
                ),
                ("crates/atomos-alpha/src/imp.rs", "pub mod inner;\n"),
                (
                    "crates/atomos-alpha/src/imp/inner.rs",
                    "pub mod deep;\npub use deep::D;\npub struct T;\n",
                ),
                (
                    "crates/atomos-alpha/src/imp/inner/deep.rs",
                    "pub struct D;\n",
                ),
                (
                    "crates/atomos-beta/src/lib.rs",
                    "#[cfg(feature = \"x\")]\npub mod imp;\n#[cfg(not(feature = \"x\"))]\nmod imp;\n\
                     pub use crate::imp::inner::T;\n",
                ),
                ("crates/atomos-beta/src/imp.rs", "pub mod inner;\n"),
                (
                    "crates/atomos-beta/src/imp/inner.rs",
                    "pub mod deep;\npub use deep::D;\npub struct T;\n",
                ),
                (
                    "crates/atomos-beta/src/imp/inner/deep.rs",
                    "pub struct D;\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-alpha/src/imp/inner.rs",
                    line: 2,
                    says: "re-exports deep::D, which is public as \
                           atomos_alpha::imp::inner::deep::D too",
                },
                Expected {
                    path: "crates/atomos-alpha/src/lib.rs",
                    line: 5,
                    says: "re-exports crate::imp::inner::T, which is public as \
                           atomos_alpha::imp::inner::T too",
                },
                Expected {
                    path: "crates/atomos-beta/src/imp/inner.rs",
                    line: 2,
                    says: "re-exports deep::D, which is public as \
                           atomos_beta::imp::inner::deep::D too",
                },
                Expected {
                    path: "crates/atomos-beta/src/lib.rs",
                    line: 5,
                    says: "re-exports crate::imp::inner::T, which is public as \
                           atomos_beta::imp::inner::T too",
                },
            ]),
        },
    ]),
    passers: Cases::of(&[
        Case {
            name: "one path for each item: a public module's items by it, a private module's \
                   re-exported, a foreign one at the root under its comment",
            files: &[
                (
                    "crates/atomos-alpha/src/lib.rs",
                    "//! The crate.\n\npub mod digest;\nmod sparse;\nmod r#type;\n\n\
                     pub use sparse::{Sink, Source as Origin};\npub use crate::r#type::Kind;\n\
                     // A caller names a span by this crate's path.\n#[doc(inline)]\n\
                     pub use atomos_yaml_foreign::Spanned;\npub use std::fmt::Display;\n\
                     pub use ::core::num::NonZero;\npub(crate) use digest::Digest;\n\
                     #[cfg(test)]\npub use digest::Digest as Tested;\n\
                     #[cfg(test)]\nmod tests;\n\
                     fn f() { pub use digest::Digest; }\n\
                     pub mod public {\n    mod hidden { pub struct H; }\n    pub use self::hidden::H;\n}\n",
                ),
                ("crates/atomos-alpha/src/digest.rs", "pub struct Digest;\n"),
                (
                    "crates/atomos-alpha/src/sparse/mod.rs",
                    "pub struct Sink;\npub struct Source;\nmod deep;\npub use deep::D;\n",
                ),
                ("crates/atomos-alpha/src/sparse/deep.rs", "pub struct D;\n"),
                ("crates/atomos-alpha/src/type.rs", "pub struct Kind;\n"),
                (
                    "crates/atomos-alpha/tests/a.rs",
                    "pub use atomos_beta::B;\n",
                ),
                (
                    "crates/atomos-alpha/src/unreached.rs",
                    "pub use atomos_beta::B;\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a binary re-exports its own modules' items, and a library a crate-visible module's",
            files: &[
                (
                    "crates/atomos-alpha/src/main.rs",
                    "pub mod a;\npub use a::A;\nfn main() {}\n",
                ),
                ("crates/atomos-alpha/src/a.rs", "pub struct A;\n"),
                (
                    "crates/atomos-beta/src/lib.rs",
                    "mod inner;\npub(crate) mod shared;\npub use inner::I;\npub use shared::S;\n",
                ),
                ("crates/atomos-beta/src/inner.rs", "pub struct I;\n"),
                ("crates/atomos-beta/src/shared.rs", "pub struct S;\n"),
            ],
            links: &[],
        },
    ]),
};

/// A module of a crate, as the walk from its root found it.
#[derive(Debug, Default)]
struct Module {
    /// Its path from the crate's root, by its modules' names.
    path: Vec<String>,
    /// Whether a caller can reach it: it and every module above it are
    /// `pub`, in a library; [`reached`] sets it once the walk is done.
    public: bool,
    /// Whether any of its declarations is `pub`: its visibility is the
    /// most public of its declarations, in whatever order they are read.
    declared_public: bool,
    /// Its modules, by their names, but the tests'.
    children: BTreeMap<String, Module>,
    /// Its re-exports, each path a `pub use` names, but the tests'.
    exports: Vec<Export>,
    /// Whether a `mod name;` of it was walked: its file is read once,
    /// however often it is declared.
    file_walked: bool,
}

/// One path a `pub use` names.
#[derive(Debug)]
struct Export {
    /// The file the `pub use` is in.
    file: String,
    /// The line and column of its `pub`.
    at: (usize, usize),
    /// The path's segments as written, a glob's `*` its last.
    segments: Vec<String>,
    /// Whether a comment is on the line above its `pub`, past its
    /// attributes.
    commented: bool,
}

/// What is wrong with one path a `pub use` names.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Wrong {
    /// The item is public by its own module's path too, which this is.
    Twice(String),
    /// It is another workspace crate's.
    Workspace,
    /// It is a foreign crate's, below the root.
    Foreign,
    /// It is a foreign crate's, at the root, with no comment saying why.
    Unsaid,
}

impl Wrong {
    /// What a finding says of the re-export of `named`.
    fn said(&self, named: &str) -> String {
        match self {
            Self::Twice(public) => format!(
                "re-exports {named}, which is public as {public} too: an item has one public \
                 path; drop the re-export and call it by its module, or make the module private"
            ),
            Self::Workspace => format!(
                "re-exports {named}, another workspace crate's item: a caller depends on the \
                 crate that owns it and names it there"
            ),
            Self::Foreign => format!(
                "re-exports {named} below the crate root: a foreign type in a public signature \
                 is re-exported once, at the crate root, with a comment saying why"
            ),
            Self::Unsaid => format!(
                "re-exports {named} at the root with no comment saying why: say above it why a \
                 caller needs the foreign type through this crate"
            ),
        }
    }
}

/// Whether a comment is on the line above `line`, from one, of a file's
/// `lines`, past the attributes' lines between: the line, trimmed, begins
/// with `//`.
fn commented(lines: &[&str], line: usize) -> bool {
    lines[..line.saturating_sub(1).min(lines.len())]
        .iter()
        .rev()
        .map(|above| above.trim())
        .find(|above| !above.starts_with("#["))
        .is_some_and(|above| above.starts_with("//"))
}

/// The paths `tree` names, each prefixed by `above`: a group's each, a
/// rename's by its original name, a glob's ending in `*`.
fn flattened(tree: &syn::UseTree, above: &mut Vec<String>, paths: &mut Vec<Vec<String>>) {
    let ended = |above: &[String], last: String| {
        let mut path = above.to_vec();
        path.push(last);
        path
    };
    match tree {
        syn::UseTree::Path(path) => {
            above.push(path.ident.unraw().to_string());
            flattened(&path.tree, above, paths);
            above.pop();
        }
        syn::UseTree::Name(name) => paths.push(ended(above, name.ident.unraw().to_string())),
        syn::UseTree::Rename(rename) => {
            paths.push(ended(above, rename.ident.unraw().to_string()));
        }
        syn::UseTree::Glob(_) => paths.push(ended(above, "*".to_owned())),
        syn::UseTree::Group(group) => {
            for each in &group.items {
                flattened(each, above, paths);
            }
        }
    }
}

/// A file the walk reads.
struct Source<'a> {
    /// The tree.
    tree: &'a Tree,
    /// The file's path.
    file: &'a str,
    /// The file's lines, split once.
    lines: Vec<&'a str>,
}

/// The modules and re-exports of `items`, of `source`, into `module`,
/// whose directory -- where its `mod name;` files are -- is `directory`;
/// every place it cannot read into `findings`.
fn walk(
    source: &Source<'_>,
    items: &[syn::Item],
    module: &mut Module,
    directory: &str,
    findings: &mut Vec<Finding>,
) {
    for item in items {
        match item {
            syn::Item::Mod(declared) if !is_test(&declared.attrs) => {
                let name = declared.ident.unraw().to_string();
                let path = [module.path.as_slice(), std::slice::from_ref(&name)].concat();
                let public = matches!(declared.vis, syn::Visibility::Public(_));
                let beneath = format!("{directory}/{name}");
                let child = module
                    .children
                    .entry(name.clone())
                    .or_insert_with(|| Module {
                        path,
                        ..Module::default()
                    });
                child.declared_public |= public;
                if let Some((_, inline)) = &declared.content {
                    walk(source, inline, child, &beneath, findings);
                } else if !child.file_walked {
                    child.file_walked = true;
                    let unread = |message: String| {
                        let (line, column) = place(declared.ident.span());
                        Finding {
                            path: source.file.to_owned(),
                            line,
                            column,
                            rule: ID,
                            message,
                        }
                    };
                    if declared
                        .attrs
                        .iter()
                        .any(|attribute| attribute.path().is_ident("path"))
                    {
                        findings.push(unread(format!(
                            "declares the module {name} by a path attribute, which the rule does \
                             not follow: name the module's file by the module's name"
                        )));
                    } else {
                        let candidates = [
                            format!("{directory}/{name}.rs"),
                            format!("{beneath}/mod.rs"),
                        ];
                        // The first of the two the tree holds, as rustc
                        // looks: a file, or a symbolic link, which `links`
                        // finds, and which is no module's absence.
                        match candidates.iter().find_map(|candidate| {
                            source
                                .tree
                                .file(candidate)
                                .map(|bytes| Some((candidate, bytes)))
                                .or_else(|| is_link(source.tree, candidate).then_some(None))
                        }) {
                            Some(Some((file, bytes))) => {
                                walked(source.tree, file, bytes, child, &beneath, findings);
                            }
                            Some(None) => {}
                            None => findings.push(unread(format!(
                                "declares the module {name}, whose file is neither {} nor {} in \
                                 the tree: the compiler would not find it either",
                                candidates[0], candidates[1]
                            ))),
                        }
                    }
                }
            }
            syn::Item::Use(syn::ItemUse {
                attrs,
                vis: syn::Visibility::Public(public),
                tree,
                ..
            }) if !is_test(attrs) => {
                let at = place(public.span);
                let commented = commented(&source.lines, at.0);
                let mut paths = Vec::new();
                flattened(tree, &mut Vec::new(), &mut paths);
                module
                    .exports
                    .extend(paths.into_iter().map(|segments| Export {
                        file: source.file.to_owned(),
                        at,
                        segments,
                        commented,
                    }));
            }
            _ => {}
        }
    }
}

/// The file at `file`, read, walked into `module` ([`walk`]); or the
/// finding that it is no Rust the rule can read.
fn walked(
    tree: &Tree,
    file: &str,
    bytes: &[u8],
    module: &mut Module,
    directory: &str,
    findings: &mut Vec<Finding>,
) {
    match read(file, bytes, ID) {
        Ok(syntax) => {
            let text = String::from_utf8_lossy(bytes);
            let source = Source {
                tree,
                file,
                lines: text.split('\n').collect(),
            };
            walk(&source, &syntax.items, module, directory, findings);
        }
        Err(unread) => findings.push(unread),
    }
}

/// The module at `path` beneath `top`, by its modules' names.
fn find<'a>(top: &'a Module, path: &[String]) -> Option<&'a Module> {
    path.iter()
        .try_fold(top, |module, name| module.children.get(name))
}

/// Which modules beneath `top` a caller can reach, each [`Module::public`]
/// where its parent is and it is declared `pub`: a pass from the root once
/// the whole tree is walked, since a module's file is read under its first
/// declaration, which need not be its most public one.
fn reached(top: &mut Module) {
    let mut pending = vec![top];
    while let Some(module) = pending.pop() {
        let public = module.public;
        for child in module.children.values_mut() {
            child.public = public && child.declared_public;
            pending.push(child);
        }
    }
}

/// Every module of `top`, itself first.
fn modules(top: &Module) -> Vec<&Module> {
    let mut all = vec![top];
    let mut at = 0;
    while let Some(module) = all.get(at) {
        all.extend(module.children.values());
        at += 1;
    }
    all
}

/// A crate, as the rule judges its re-exports.
struct Judged<'a> {
    /// Its root module.
    top: &'a Module,
    /// Its name, as a path names it.
    name: &'a str,
    /// Whether it is a library: a binary's surface is no caller's.
    library: bool,
    /// The workspace's crates, as a path names them.
    workspace: &'a BTreeSet<String>,
}

impl Judged<'_> {
    /// What is wrong with `export`, of `module`; none where nothing is.
    fn judged(&self, module: &Module, export: &Export) -> Option<Wrong> {
        let (first, rest) = export.segments.split_first()?;
        let absolute = match first.as_str() {
            "crate" => rest.to_vec(),
            "self" => [module.path.as_slice(), rest].concat(),
            "super" => {
                let up = export
                    .segments
                    .iter()
                    .take_while(|segment| *segment == "super")
                    .count();
                let kept = module.path.len().saturating_sub(up);
                [&module.path[..kept], &export.segments[up..]].concat()
            }
            child if module.children.contains_key(child) => {
                [module.path.as_slice(), &export.segments].concat()
            }
            other if self.workspace.contains(other) => return Some(Wrong::Workspace),
            other if STANDARD.contains(&other) => return None,
            _ if !module.path.is_empty() => return Some(Wrong::Foreign),
            _ if !export.commented => return Some(Wrong::Unsaid),
            _ => return None,
        };
        if !self.library || !module.public {
            return None;
        }
        let owner = find(self.top, &absolute[..absolute.len().saturating_sub(1)])?;
        (owner.public && owner.path != module.path).then(|| {
            let public: Vec<&str> = std::iter::once(self.name)
                .chain(absolute.iter().map(String::as_str))
                .collect();
            Wrong::Twice(public.join("::"))
        })
    }
}

/// Whether `tree` holds a symbolic link at `path`.
fn is_link(tree: &Tree, path: &str) -> bool {
    tree.links_under(&[path]).any(|link| link == path)
}

/// The crate a root's path is of, and whether it is a library's root:
/// `crates/<name>/src/lib.rs` or `src/main.rs`.
fn root(path: &str) -> Option<(&str, bool)> {
    let (name, within) = path.strip_prefix("crates/")?.split_once('/')?;
    match within {
        "src/lib.rs" => Some((name, true)),
        "src/main.rs" => Some((name, false)),
        _ => None,
    }
}

/// Every place in `tree` that breaks the rule.
fn check(tree: &Tree) -> Vec<Finding> {
    let mut findings = links(tree, PLACES, ID);
    let roots: Vec<(&str, &[u8], &str, bool)> = tree
        .under(PLACES)
        .filter_map(|(path, bytes)| root(path).map(|(name, library)| (path, bytes, name, library)))
        .collect();
    if roots.is_empty() {
        findings.push(Finding {
            path: "crates/".to_owned(),
            line: 0,
            column: 0,
            rule: ID,
            message: "holds no crate root, src/lib.rs or src/main.rs, to read: nothing to read is \
                      no pass"
                .to_owned(),
        });
        return findings;
    }
    // A crate whose root is a symbolic link is a workspace crate still: a
    // re-export of its item is another crate's, not a foreign one.
    let workspace: BTreeSet<String> = roots
        .iter()
        .map(|(_, _, name, _)| *name)
        .chain(
            tree.links_under(PLACES)
                .filter_map(|link| Some(root(link)?.0)),
        )
        .map(|name| name.replace('-', "_"))
        .collect();
    for (path, bytes, name, library) in &roots {
        let mut top = Module {
            public: *library,
            ..Module::default()
        };
        let directory = path.rsplit_once('/').map_or("", |(directory, _)| directory);
        walked(tree, path, bytes, &mut top, directory, &mut findings);
        reached(&mut top);
        let name = name.replace('-', "_");
        let judge = Judged {
            top: &top,
            name: &name,
            library: *library,
            workspace: &workspace,
        };
        for module in modules(&top) {
            for export in &module.exports {
                if let Some(wrong) = judge.judged(module, export) {
                    findings.push(Finding {
                        path: export.file.clone(),
                        line: export.at.0,
                        column: export.at.1,
                        rule: ID,
                        message: wrong.said(&export.segments.join("::")),
                    });
                }
            }
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use atomos_testkit::timeout::Timeout;

    use super::{RULE, commented, root};
    use crate::Tree;

    /// The findings of the breaker `case`, as they are said.
    fn said(case: usize) -> Vec<String> {
        let mut said: Vec<String> = (RULE.check)(&RULE.breakers.all()[case].tree())
            .iter()
            .map(ToString::to_string)
            .collect();
        said.sort();
        said
    }

    /// Verifies: REQ-CI-49. Technique: partition. Oracle: specification.
    /// Each kind of re-export the rule refuses is said at its `pub`, with
    /// the path it names and, for a second path, the first.
    #[test]
    fn each_kind_of_re_export_is_said_at_its_place() {
        assert_eq!(
            said(0),
            [
                "crates/atomos-alpha/src/lib.rs:2:1: re-exports digest::Digest, which is public as \
                 atomos_alpha::digest::Digest too: an item has one public path; drop the \
                 re-export and call it by its module, or make the module private (C-SURFACE-1)"
            ]
        );
        assert_eq!(
            said(1),
            [
                "crates/atomos-alpha/src/lib.rs:1:1: re-exports atomos_beta::Thing, another \
                 workspace crate's item: a caller depends on the crate that owns it and names it \
                 there (C-SURFACE-1)"
            ]
        );
        assert_eq!(
            said(2),
            [
                "crates/atomos-alpha/src/a/mod.rs:1:1: re-exports serde::Serialize below the crate \
                 root: a foreign type in a public signature is re-exported once, at the crate \
                 root, with a comment saying why (C-SURFACE-1)"
            ]
        );
        assert_eq!(
            said(3),
            [
                "crates/atomos-alpha/src/lib.rs:4:1: re-exports serde::Serialize at the root with \
                 no comment saying why: say above it why a caller needs the foreign type through \
                 this crate (C-SURFACE-1)"
            ]
        );
        let by_super = said(4);
        assert_eq!(by_super.len(), 1);
        assert!(
            by_super[0].starts_with(
                "crates/atomos-alpha/src/lib.rs:4:9: re-exports super::inner::A, which is public \
                 as atomos_alpha::outer::inner::A too"
            ),
            "{by_super:?}"
        );
        let by_crate = said(5);
        assert_eq!(by_crate.len(), 2, "{by_crate:?}");
        assert!(by_crate[0].starts_with(
            "crates/atomos-alpha/src/b.rs:1:1: re-exports crate::a::A, which is public as \
             atomos_alpha::a::A too"
        ));
        assert!(by_crate[1].starts_with(
            "crates/atomos-alpha/src/lib.rs:3:1: re-exports self::a::*, which is public as \
             atomos_alpha::a::* too"
        ));
        let binary = said(6);
        assert_eq!(binary.len(), 2, "{binary:?}");
        assert!(binary[0].contains("re-exports clap::Parser below the crate root"));
        assert!(binary[1].contains("re-exports atomos_beta::B, another workspace crate's item"));
    }

    /// Verifies: REQ-CI-49. Technique: partition. Oracle: specification.
    /// What the rule cannot read is a finding at its place, never a pass:
    /// a module's file absent, a path attribute, a file that is no Rust,
    /// and a tree with no crate root.
    #[test]
    fn what_the_rule_cannot_read_is_a_finding() {
        assert_eq!(
            said(7),
            [
                "crates/atomos-alpha/src/lib.rs:1:9: declares the module gone, whose file is \
                 neither crates/atomos-alpha/src/gone.rs nor crates/atomos-alpha/src/gone/mod.rs \
                 in the tree: the compiler would not find it either (C-SURFACE-1)"
            ]
        );
        assert_eq!(
            said(8),
            [
                "crates/atomos-alpha/src/lib.rs:2:9: declares the module a by a path attribute, \
                 which the rule does not follow: name the module's file by the module's name \
                 (C-SURFACE-1)"
            ]
        );
        assert!(said(9)[0].starts_with("crates/atomos-alpha/src/a.rs:0:0: is no Rust"));
        assert!(said(10)[0].starts_with("crates/atomos-alpha/src/lib.rs:0:0: is no Rust"));
        assert_eq!(
            said(11),
            [
                "crates/:0:0: holds no crate root, src/lib.rs or src/main.rs, to read: nothing to \
                 read is no pass (C-SURFACE-1)"
            ]
        );
    }

    /// Verifies: REQ-CI-49. Technique: boundary. Oracle: specification.
    /// The comment that says why is on the line above, past the attributes'
    /// lines alone; a blank line, code or the file's start is none.
    #[test]
    fn a_comment_is_the_line_above_past_the_attributes() {
        let commented =
            |text: &str, line: usize| commented(&text.split('\n').collect::<Vec<&str>>(), line);
        let text = "// Why.\n#[doc(inline)]\n#[cfg(unix)]\npub use a::B;\n\npub use c::D;\n";
        assert!(commented(text, 4));
        assert!(!commented(text, 6));
        assert!(!commented("pub use a::B;\n", 1));
        assert!(!commented("#[doc(inline)]\npub use a::B;\n", 2));
        assert!(commented("    /// Why.\npub use a::B;\n", 2));
        assert!(!commented("x", 9), "a line past the text's end");
    }

    /// Verifies: REQ-CI-49. Technique: partition. Oracle: specification.
    /// A crate's root is its `src/lib.rs`, a library's, or its
    /// `src/main.rs`, a binary's; no other file is.
    #[test]
    fn a_crate_root_is_its_lib_or_its_main() {
        assert_eq!(root("crates/atomos-a/src/lib.rs"), Some(("atomos-a", true)));
        assert_eq!(
            root("crates/atomos-a/src/main.rs"),
            Some(("atomos-a", false))
        );
        assert_eq!(root("crates/atomos-a/src/a/lib.rs"), None);
        assert_eq!(root("crates/atomos-a/src/bin/main.rs"), None);
        assert_eq!(root("crates/atomos-a/lib.rs"), None);
        assert_eq!(root("fuzz/src/lib.rs"), None);
        assert_eq!(root("crates/atomos-a"), None);
    }

    /// Verifies: REQ-CI-49. Technique: partition. Oracle: specification.
    /// A symbolic link, a crate's root or a module's file, is said as a
    /// link, which the compiler follows and the rule does not -- never as a
    /// module whose file the compiler would not find; and a module declared
    /// twice is read under both declarations.
    #[test]
    fn a_link_is_said_as_one_and_a_module_declared_twice_is_read_whole() {
        let linked = said(12);
        assert_eq!(linked.len(), 2, "{linked:?}");
        assert!(linked[0].starts_with("crates/atomos-alpha/src/a.rs:0:0: is a symbolic link"));
        assert!(linked[1].starts_with("crates/atomos-beta/src/lib.rs:0:0: is a symbolic link"));
        let twice = said(13);
        assert_eq!(twice.len(), 1, "{twice:?}");
        assert!(twice[0].starts_with(
            "crates/atomos-alpha/src/lib.rs:2:15: re-exports serde::Serialize below the crate root"
        ));
        let mut tree = Tree::new();
        tree.insert(
            "crates/atomos-alpha/src/lib.rs",
            "pub use atomos_beta::B;\n",
        );
        tree.insert_link("crates/atomos-beta/src/lib.rs");
        let found = (RULE.check)(&tree);
        assert_eq!(found.len(), 2, "{found:?}");
        assert!(
            found[1]
                .message
                .contains("re-exports atomos_beta::B, another workspace crate's item"),
            "{found:?}"
        );
    }

    /// Verifies: REQ-CI-49. Technique: equivalence partitioning over the
    /// order of a module's private and public `cfg` alternatives. Oracle:
    /// specification -- a module is public under any of its declarations,
    /// so the modules its file declares are reached whichever declaration
    /// the file was read under, and the second paths into and within them
    /// are said alike in both orders.
    #[test]
    fn a_module_public_under_a_later_declaration_reaches_its_files_modules() {
        let twice = |file: &str, line: usize, named: &str, public: &str| {
            format!(
                "{file}:{line}:1: re-exports {named}, which is public as {public} too: an item has \
                 one public path; drop the re-export and call it by its module, or make the \
                 module private (C-SURFACE-1)"
            )
        };
        let mut expected = Vec::new();
        for name in ["alpha", "beta"] {
            let file = format!("crates/atomos-{name}/src");
            expected.push(twice(
                &format!("{file}/imp/inner.rs"),
                2,
                "deep::D",
                &format!("atomos_{name}::imp::inner::deep::D"),
            ));
            expected.push(twice(
                &format!("{file}/lib.rs"),
                5,
                "crate::imp::inner::T",
                &format!("atomos_{name}::imp::inner::T"),
            ));
        }
        assert_eq!(said(14), expected);
    }

    /// Verifies: REQ-CI-49. Technique: stress. Oracle: specification.
    /// The walk is linear in the files and their re-exports: 20 `mod a;`
    /// in each of six nested files (20^6 walks, read again each time) and
    /// 20,000 paths of `pub use` (each splitting the file into its lines)
    /// are answered within a bound, a module's absent file said once.
    #[test]
    fn the_walk_is_linear_however_often_a_module_is_declared() {
        let mut tree = Tree::new();
        let mut file = "crates/atomos-alpha/src/lib.rs".to_owned();
        for depth in 0..6 {
            tree.insert(file.clone(), "mod a;\n".repeat(20));
            file = format!("crates/atomos-alpha/src/{}a.rs", "a/".repeat(depth));
        }
        tree.insert(
            "crates/atomos-beta/src/lib.rs",
            format!(
                "mod gone;\nmod gone;\n{}pub use std::{{{}}};\n",
                "pub use std::a;\n".repeat(10_000),
                "a, ".repeat(10_000)
            ),
        );
        let started = Instant::now();
        let found = (RULE.check)(&tree);
        assert!(started.elapsed() < Timeout::Answer.duration());
        let said: Vec<(&str, usize)> = found
            .iter()
            .map(|finding| (finding.path.as_str(), finding.line))
            .collect();
        assert_eq!(
            said,
            [
                ("crates/atomos-alpha/src/a/a/a/a/a.rs", 1),
                ("crates/atomos-beta/src/lib.rs", 1)
            ]
        );
    }
}
