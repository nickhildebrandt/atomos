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
//!
//! The same walk is the one reader of a library's public items
//! ([`public_items`]), which rules over a crate's surface read: each item a
//! caller can name, by the path it names it by.

use std::collections::{BTreeMap, BTreeSet};

use syn::ext::IdentExt;

use crate::syntax::{is_test, place, read};
use crate::unsafety::links;
use crate::{Case, Class, Finding, Rule, Set, Tree};

/// The paragraph.
const PARAGRAPH: &str = "\u{a7}5d rule 11";

/// What the rule reads: the crates.
const PLACES: &[&str] = &["crates/"];

/// The crates a `pub use` of which is no re-export of a foreign item.
const STANDARD: [&str; 3] = ["std", "core", "alloc"];

/// The rule.
pub(crate) const RULE: Rule = Rule {
    paragraph: PARAGRAPH,
    holds: "a crate re-exports no item that is public by its own module's path too, no other \
            workspace crate's item, and a foreign one only at its root, under a comment saying why",
    // Measurement 0182 classes this a rule scan, with no construction:
    // clippy's `pub_use` refuses every re-export. It is held as positive
    // (decision 0279): it states what a crate's surface is -- each public
    // item of a library has exactly one public path, the one its surface
    // declares -- against an oracle, the crate's modules walked as rustc
    // walks them.
    class: Class::Positive,
    set: Set::Lint,
    places: PLACES,
    check,
    breakers: &[
        Case {
            name: "an item re-exported at the root of a library whose module is public",
            files: &[
                (
                    "crates/atomos-alpha/src/lib.rs",
                    "pub mod digest;\npub use digest::Digest;\n",
                ),
                ("crates/atomos-alpha/src/digest.rs", "pub struct Digest;\n"),
            ],
            links: &[],
        },
        Case {
            name: "another workspace crate's item re-exported",
            files: &[
                (
                    "crates/atomos-alpha/src/lib.rs",
                    "pub use atomos_beta::Thing;\n",
                ),
                ("crates/atomos-beta/src/lib.rs", "pub struct Thing;\n"),
            ],
            links: &[],
        },
        Case {
            name: "a foreign item re-exported below the root",
            files: &[
                ("crates/atomos-alpha/src/lib.rs", "pub mod a;\n"),
                (
                    "crates/atomos-alpha/src/a/mod.rs",
                    "pub use serde::Serialize;\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a foreign item re-exported at the root with no comment saying why",
            files: &[(
                "crates/atomos-alpha/src/lib.rs",
                "// A comment, and then another line.\nconst A: u8 = 0;\n#[doc(inline)]\n\
                 pub use serde::Serialize;\n",
            )],
            links: &[],
        },
        Case {
            name: "a second path by super, in an inline module, through a group",
            files: &[(
                "crates/atomos-alpha/src/lib.rs",
                "pub mod outer {\n    pub mod inner { pub struct A; }\n    pub mod other {\n        \
                 pub use super::{inner::A as B};\n    }\n}\n",
            )],
            links: &[],
        },
        Case {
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
        },
        Case {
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
        },
        Case {
            name: "a module whose file is neither of rustc's two",
            files: &[("crates/atomos-alpha/src/lib.rs", "pub mod gone;\n")],
            links: &[],
        },
        Case {
            name: "a module by a path attribute",
            files: &[
                (
                    "crates/atomos-alpha/src/lib.rs",
                    "#[path = \"elsewhere.rs\"]\npub mod a;\n",
                ),
                ("crates/atomos-alpha/src/elsewhere.rs", "pub struct A;\n"),
            ],
            links: &[],
        },
        Case {
            name: "a module that is no Rust",
            files: &[
                ("crates/atomos-alpha/src/lib.rs", "pub mod a;\n"),
                ("crates/atomos-alpha/src/a.rs", "fn f( {\n"),
            ],
            links: &[],
        },
        Case {
            name: "a crate root that is no Rust",
            files: &[("crates/atomos-alpha/src/lib.rs", "pub use {\n")],
            links: &[],
        },
        Case {
            name: "no crate root to read",
            files: &[(
                "crates/atomos-alpha/src/a.rs",
                "pub use serde::Serialize;\n",
            )],
            links: &[],
        },
        Case {
            name: "a crate root and a module's file that are symbolic links",
            files: &[("crates/atomos-alpha/src/main.rs", "mod a;\nfn main() {}\n")],
            links: &[
                "crates/atomos-alpha/src/a.rs",
                "crates/atomos-beta/src/lib.rs",
            ],
        },
        Case {
            name: "a foreign re-export in the first of two modules cfg declares alike, which the \
                   second hid",
            files: &[(
                "crates/atomos-alpha/src/lib.rs",
                "#[cfg(unix)]\npub mod imp { pub use serde::Serialize; }\n\
                 #[cfg(not(unix))]\npub mod imp { pub struct Serialize; }\n",
            )],
            links: &[],
        },
        Case {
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
        },
    ],
    passers: &[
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
    ],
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
    /// The items it declares `pub`, but the tests'.
    items: Vec<Declared>,
}

/// What a public item is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ItemKind {
    /// A module.
    Module,
    /// A function.
    Function,
    /// A function of an inherent `impl` block, named `<Type>::<name>`.
    Method,
    /// A constant, of a module or of an inherent `impl` block.
    Constant,
    /// A static.
    Static,
    /// A structure.
    Struct,
    /// An enumeration.
    Enum,
    /// A union.
    Union,
    /// A trait.
    Trait,
    /// A type alias.
    Type,
    /// A `macro_rules!` macro exported at the crate's root.
    Macro,
}

/// An item a module declares `pub`.
#[derive(Debug, Clone)]
struct Declared {
    /// Its name: `<Type>::<name>` for a method or constant of an inherent
    /// `impl` block.
    name: String,
    /// What it is.
    kind: ItemKind,
    /// The file it is declared in.
    file: String,
    /// The line of its name, from one.
    line: usize,
}

/// An item a caller of a library can name.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublicItem {
    /// The path a caller names it by, from the crate's name:
    /// `atomos_qr::decode::read`, `atomos_qr::Grid::new`.
    pub path: String,
    /// What it is.
    pub kind: ItemKind,
    /// The file it is declared in, from the repository's root.
    pub file: String,
    /// The line of its name, from one.
    pub line: usize,
}

/// Why a library's public items could not be read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unwalked {
    /// The directory holds no `src/lib.rs`.
    #[error("{0} holds no src/lib.rs: only a library has public items")]
    Rootless(String),
    /// A file of the walk could not be read, or a module's file found.
    #[error("{} of its files could not be read: {}", .0.len(), .0.iter().map(ToString::to_string).collect::<Vec<_>>().join("; "))]
    Unread(Vec<Finding>),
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

/// The module `declared` declares in `module`, of `source`, walked into
/// its child -- its items inline, or its file beneath `directory` -- and
/// named among `module`'s items where it is `pub`.
fn walk_module(
    source: &Source<'_>,
    declared: &syn::ItemMod,
    module: &mut Module,
    directory: &str,
    findings: &mut Vec<Finding>,
) {
    let name = declared.ident.unraw().to_string();
    let path = [module.path.as_slice(), std::slice::from_ref(&name)].concat();
    let public = matches!(declared.vis, syn::Visibility::Public(_));
    let beneath = format!("{directory}/{name}");
    if public {
        module.items.push(Declared {
            name: name.clone(),
            kind: ItemKind::Module,
            file: source.file.to_owned(),
            line: place(declared.ident.span()).0,
        });
    }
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
                rule: PARAGRAPH,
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
                walk_module(source, declared, module, directory, findings);
            }
            syn::Item::Impl(block) if block.trait_.is_none() && !is_test(&block.attrs) => {
                declared_methods(source.file, block, &mut module.items);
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
            other => {
                if let Some((name, kind)) = declared(other) {
                    let (line, _) = place(name.span());
                    module.items.push(Declared {
                        name: name.unraw().to_string(),
                        kind,
                        file: source.file.to_owned(),
                        line,
                    });
                }
            }
        }
    }
}

/// The name and kind of `item` where it is public and no test's: declared
/// `pub`, or a `macro_rules!` macro exported by `#[macro_export]`.
fn declared(item: &syn::Item) -> Option<(&syn::Ident, ItemKind)> {
    let public = |visibility: &syn::Visibility, attributes: &[syn::Attribute]| {
        matches!(visibility, syn::Visibility::Public(_)) && !is_test(attributes)
    };
    match item {
        syn::Item::Fn(function) if public(&function.vis, &function.attrs) => {
            Some((&function.sig.ident, ItemKind::Function))
        }
        syn::Item::Const(constant) if public(&constant.vis, &constant.attrs) => {
            Some((&constant.ident, ItemKind::Constant))
        }
        syn::Item::Static(value) if public(&value.vis, &value.attrs) => {
            Some((&value.ident, ItemKind::Static))
        }
        syn::Item::Struct(structure) if public(&structure.vis, &structure.attrs) => {
            Some((&structure.ident, ItemKind::Struct))
        }
        syn::Item::Enum(enumeration) if public(&enumeration.vis, &enumeration.attrs) => {
            Some((&enumeration.ident, ItemKind::Enum))
        }
        syn::Item::Union(union) if public(&union.vis, &union.attrs) => {
            Some((&union.ident, ItemKind::Union))
        }
        syn::Item::Trait(declared) if public(&declared.vis, &declared.attrs) => {
            Some((&declared.ident, ItemKind::Trait))
        }
        syn::Item::Type(alias) if public(&alias.vis, &alias.attrs) => {
            Some((&alias.ident, ItemKind::Type))
        }
        syn::Item::Macro(syn::ItemMacro {
            ident: Some(name),
            attrs,
            ..
        }) if attrs
            .iter()
            .any(|attribute| attribute.path().is_ident("macro_export"))
            && !is_test(attrs) =>
        {
            Some((name, ItemKind::Macro))
        }
        _ => None,
    }
}

/// The public functions and constants of the inherent `impl` block
/// `block`, of `file`, into `items`, each named `<Type>::<name>` by the last
/// segment of the type's path; a block of a type that is no path names none.
fn declared_methods(file: &str, block: &syn::ItemImpl, items: &mut Vec<Declared>) {
    let owner = match &*block.self_ty {
        syn::Type::Path(implemented) => implemented.path.segments.last(),
        _ => None,
    };
    let Some(owner) = owner else {
        return;
    };
    let owner = owner.ident.unraw().to_string();
    for item in &block.items {
        let (name, kind) = match item {
            syn::ImplItem::Fn(function)
                if matches!(function.vis, syn::Visibility::Public(_))
                    && !is_test(&function.attrs) =>
            {
                (&function.sig.ident, ItemKind::Method)
            }
            syn::ImplItem::Const(constant)
                if matches!(constant.vis, syn::Visibility::Public(_))
                    && !is_test(&constant.attrs) =>
            {
                (&constant.ident, ItemKind::Constant)
            }
            _ => continue,
        };
        items.push(Declared {
            name: format!("{owner}::{}", name.unraw()),
            kind,
            file: file.to_owned(),
            line: place(name.span()).0,
        });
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
    match read(file, bytes, PARAGRAPH) {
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
        let (first, _) = export.segments.split_first()?;
        let absolute = match inward(module, &export.segments) {
            Some(absolute) => absolute,
            None if self.workspace.contains(first) => return Some(Wrong::Workspace),
            None if STANDARD.contains(&first.as_str()) => return None,
            None if !module.path.is_empty() => return Some(Wrong::Foreign),
            None if !export.commented => return Some(Wrong::Unsaid),
            None => return None,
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

/// The path from the crate's root that `segments`, a path a `pub use` of
/// `module` names, names, where it names one of the crate's own: by
/// `crate::`, `self::`, `super::` or a child module's name.
fn inward(module: &Module, segments: &[String]) -> Option<Vec<String>> {
    let (first, rest) = segments.split_first()?;
    match first.as_str() {
        "crate" => Some(rest.to_vec()),
        "self" => Some([module.path.as_slice(), rest].concat()),
        "super" => {
            let up = segments
                .iter()
                .take_while(|segment| *segment == "super")
                .count();
            let kept = module.path.len().saturating_sub(up);
            Some([&module.path[..kept], &segments[up..]].concat())
        }
        child if module.children.contains_key(child) => {
            Some([module.path.as_slice(), segments].concat())
        }
        _ => None,
    }
}

/// Every item a caller of the library in `directory` -- `crates/<name>` --
/// can name: each item declared `pub` in a module a caller can reach, and
/// each of the crate's own items a reachable module re-exports, under the
/// re-export's path (a glob's every public item of its module), with its
/// inherent `impl` blocks' public functions and constants; `#[macro_export]`
/// macros at the root. Sorted by path. Read by the walk rule 11 reads
/// modules with, so that what it cannot see is the same: a `pub use` a
/// macro expands to, and an item a rename re-exports, which is named by its
/// own name. A method is named by its type's name as the `impl` block
/// writes it.
///
/// # Errors
///
/// [`Unwalked`]: no `src/lib.rs`, or a file the walk could not read.
pub fn public_items(tree: &Tree, directory: &str) -> Result<Vec<PublicItem>, Unwalked> {
    let root = format!("{directory}/src/lib.rs");
    let bytes = tree
        .file(&root)
        .ok_or_else(|| Unwalked::Rootless(directory.to_owned()))?;
    let mut top = Module {
        public: true,
        ..Module::default()
    };
    let mut findings = Vec::new();
    walked(
        tree,
        &root,
        bytes,
        &mut top,
        &format!("{directory}/src"),
        &mut findings,
    );
    if !findings.is_empty() {
        return Err(Unwalked::Unread(findings));
    }
    reached(&mut top);
    let name = directory
        .rsplit('/')
        .next()
        .unwrap_or(directory)
        .replace('-', "_");
    let named = |module: &[String], item: &Declared, as_named: &str| PublicItem {
        path: std::iter::once(name.as_str())
            .chain(module.iter().map(String::as_str))
            .chain(std::iter::once(as_named))
            .collect::<Vec<_>>()
            .join("::"),
        kind: item.kind,
        file: item.file.clone(),
        line: item.line,
    };
    let mut items = BTreeSet::new();
    for module in modules(&top).into_iter().filter(|module| module.public) {
        for item in &module.items {
            let at: &[String] = if item.kind == ItemKind::Macro {
                &[]
            } else {
                &module.path
            };
            items.insert(named(at, item, &item.name));
        }
        for export in &module.exports {
            // A path into the crate whose module the walk read; a foreign
            // crate's item is no item of this surface.
            let resolved = inward(module, &export.segments).and_then(|absolute| {
                let (last, owner) = absolute.split_last()?;
                Some((last.clone(), find(&top, owner)?))
            });
            let Some((last, owner)) = resolved else {
                continue;
            };
            for item in &owner.items {
                let exported =
                    last == "*" || item.name == last || item.name.starts_with(&format!("{last}::"));
                if exported {
                    items.insert(named(&module.path, item, &item.name));
                }
            }
        }
    }
    Ok(items.into_iter().collect())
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
    let mut findings = links(tree, PLACES, PARAGRAPH);
    let roots: Vec<(&str, &[u8], &str, bool)> = tree
        .under(PLACES)
        .filter_map(|(path, bytes)| root(path).map(|(name, library)| (path, bytes, name, library)))
        .collect();
    if roots.is_empty() {
        findings.push(Finding {
            path: "crates/".to_owned(),
            line: 0,
            column: 0,
            rule: PARAGRAPH,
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
                        rule: PARAGRAPH,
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

    use super::{ItemKind, RULE, Unwalked, commented, public_items, root};
    use crate::Tree;

    /// A library of every kind of item, public and not, in a module of its
    /// file, an inline one and a private one it re-exports from.
    fn library() -> Tree {
        let mut tree = Tree::new();
        tree.insert(
            "crates/atomos-x/src/lib.rs",
            b"pub mod shapes;\nmod hidden;\npub use hidden::{Opened, open};\npub use crate::hidden::glob::*;\n// A foreign item, no item of this surface.\npub use std::fmt::Write;\n\
              pub(crate) fn internal() {}\nfn private() {}\npub const LIMIT: u8 = 1;\npub static NAME: &str = \"x\";\n\
              pub type Alias = u8;\npub union Bits { a: u8 }\npub trait Read {}\npub enum Way { A }\n\
              #[macro_export]\nmacro_rules! said { () => {}; }\nmacro_rules! local { () => {}; }\n\
              #[cfg(test)]\nmod tests {\n    pub fn helper() {}\n}\n",
        );
        tree.insert(
            "crates/atomos-x/src/shapes.rs",
            b"pub struct Square;\nimpl Square {\n    pub fn new() -> Self { Self }\n    pub const SIDES: u8 = 4;\n    fn area(&self) {}\n}\n\
              impl Read for Square {}\nimpl dyn Read {\n    pub fn erased() {}\n}\npub fn draw() {}\npub mod inner {\n    pub fn deep() {}\n}\nmod closed {\n    pub fn unseen() {}\n}\n",
        );
        tree.insert(
            "crates/atomos-x/src/hidden.rs",
            b"pub struct Opened;\nimpl Opened {\n    pub fn close(self) {}\n}\npub fn open() {}\npub fn kept() {}\npub mod glob {\n    pub fn globbed() {}\n}\n",
        );
        tree
    }

    /// Verifies: REQ-CI-639 (the one reader of a library's public items).
    /// Technique: partition, each kind of item, each visibility, a public,
    /// a private and an inline module, a re-export by name and by glob, a
    /// test module. Oracle: specification (the Reference's visibility
    /// rules: an item a caller can name is `pub` in a module whose every
    /// ancestor is `pub`, or re-exported from one; `#[macro_export]` puts a
    /// macro at the root).
    #[test]
    fn every_item_a_caller_can_name_is_read_by_its_path() {
        let items = public_items(&library(), "crates/atomos-x").expect("read");
        let said: Vec<(&str, ItemKind)> = items
            .iter()
            .map(|item| (item.path.as_str(), item.kind))
            .collect();
        assert_eq!(
            said,
            [
                ("atomos_x::Alias", ItemKind::Type),
                ("atomos_x::Bits", ItemKind::Union),
                ("atomos_x::LIMIT", ItemKind::Constant),
                ("atomos_x::NAME", ItemKind::Static),
                ("atomos_x::Opened", ItemKind::Struct),
                ("atomos_x::Opened::close", ItemKind::Method),
                ("atomos_x::Read", ItemKind::Trait),
                ("atomos_x::Way", ItemKind::Enum),
                ("atomos_x::globbed", ItemKind::Function),
                ("atomos_x::open", ItemKind::Function),
                ("atomos_x::said", ItemKind::Macro),
                ("atomos_x::shapes", ItemKind::Module),
                ("atomos_x::shapes::Square", ItemKind::Struct),
                ("atomos_x::shapes::Square::SIDES", ItemKind::Constant),
                ("atomos_x::shapes::Square::new", ItemKind::Method),
                ("atomos_x::shapes::draw", ItemKind::Function),
                ("atomos_x::shapes::inner", ItemKind::Module),
                ("atomos_x::shapes::inner::deep", ItemKind::Function),
            ]
        );
        let new = items
            .iter()
            .find(|item| item.path == "atomos_x::shapes::Square::new")
            .expect("the method");
        assert_eq!(
            (new.file.as_str(), new.line),
            ("crates/atomos-x/src/shapes.rs", 3)
        );
    }

    /// Verifies: REQ-CI-639. Technique: partition, a binary's directory,
    /// a module whose file is missing. Oracle: specification (only a
    /// library has public items; a walk that cannot read a module reads
    /// no surface).
    #[test]
    fn a_tree_the_walk_cannot_read_is_the_reader_s_error() {
        let mut tree = Tree::new();
        tree.insert("crates/atomos-y/src/main.rs", b"fn main() {}\n");
        assert_eq!(
            public_items(&tree, "crates/atomos-y"),
            Err(Unwalked::Rootless("crates/atomos-y".to_owned()))
        );
        tree.insert("crates/atomos-z/src/lib.rs", b"pub mod gone;\n");
        let unread = public_items(&tree, "crates/atomos-z").expect_err("no module file");
        assert!(
            matches!(&unread, Unwalked::Unread(findings) if findings.len() == 1),
            "{unread:?}"
        );
        let said = atomos_error::said(&unread);
        assert!(
            said.starts_with("1 of its files could not be read: "),
            "{said}"
        );
    }

    /// The findings of the breaker `case`, as they are said.
    fn said(case: usize) -> Vec<String> {
        let mut said: Vec<String> = (RULE.check)(&RULE.breakers[case].tree())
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
                 re-export and call it by its module, or make the module private (\u{a7}5d rule 11)"
            ]
        );
        assert_eq!(
            said(1),
            [
                "crates/atomos-alpha/src/lib.rs:1:1: re-exports atomos_beta::Thing, another \
                 workspace crate's item: a caller depends on the crate that owns it and names it \
                 there (\u{a7}5d rule 11)"
            ]
        );
        assert_eq!(
            said(2),
            [
                "crates/atomos-alpha/src/a/mod.rs:1:1: re-exports serde::Serialize below the crate \
                 root: a foreign type in a public signature is re-exported once, at the crate \
                 root, with a comment saying why (\u{a7}5d rule 11)"
            ]
        );
        assert_eq!(
            said(3),
            [
                "crates/atomos-alpha/src/lib.rs:4:1: re-exports serde::Serialize at the root with \
                 no comment saying why: say above it why a caller needs the foreign type through \
                 this crate (\u{a7}5d rule 11)"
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
                 in the tree: the compiler would not find it either (\u{a7}5d rule 11)"
            ]
        );
        assert_eq!(
            said(8),
            [
                "crates/atomos-alpha/src/lib.rs:2:9: declares the module a by a path attribute, \
                 which the rule does not follow: name the module's file by the module's name \
                 (\u{a7}5d rule 11)"
            ]
        );
        assert!(said(9)[0].starts_with("crates/atomos-alpha/src/a.rs:0:0: is no Rust"));
        assert!(said(10)[0].starts_with("crates/atomos-alpha/src/lib.rs:0:0: is no Rust"));
        assert_eq!(
            said(11),
            [
                "crates/:0:0: holds no crate root, src/lib.rs or src/main.rs, to read: nothing to \
                 read is no pass (\u{a7}5d rule 11)"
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
                 module private (\u{a7}5d rule 11)"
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
