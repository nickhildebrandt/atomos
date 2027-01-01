// SPDX-License-Identifier: Apache-2.0

//! §5d rule 11: an item has one public path.
//!
//! A library declares its surface in `lib.rs`: a module is `pub`, and its
//! path is part of the item's name, or it is private and its items are
//! re-exported from the module that declares it -- never both for one
//! item. A crate does not re-export another workspace crate's items: a
//! caller depends on the crate that owns them. A foreign type in a public
//! signature is re-exported once, at the crate root, with a comment saying
//! why.
//!
//! The rule states what a library's surface is (class P, decision 0279):
//! **every item and every module a caller can name has exactly one public
//! path**, against an oracle -- the crate's modules walked as rustc walks
//! them, and its public paths counted:
//!
//! - first, the paths its declarations give: each module that is `pub`
//!   under every module above it, and each `pub` item of such a module, by
//!   its module's path;
//! - then every `pub use` and `pub extern crate` of each module a caller
//!   reaches, the shortest paths first and in the order written, each a
//!   path of what it names: by `crate::`, `self::`, `super::` or a child
//!   module's name, followed through the re-exports it names to what they
//!   name; a module re-exported gives its items and its public modules a
//!   path beneath its new one, and a glob gives every public name of its
//!   module one, a glob of a module a caller reaches already a second path
//!   for each;
//! - what is named and declared nowhere the walk read -- a `pub use` a
//!   macro writes, an item under another `cfg` -- is public in its module
//!   where that module is another one a caller reaches, since the compiler
//!   re-exports nothing private.
//!
//! An item's or a module's first path is the one it keeps; each re-export
//! through which it has another is a finding, said at its `pub` with the
//! path the item is public by. So the rule finds every re-export the port
//! of the shell's `check_public_surfaces` found -- an item re-exported from
//! a module a caller reaches too -- and what that reading could not see:
//! an item of a private module re-exported at two places, an item
//! re-exported in its own module under another name, a module re-exported
//! whole whose items are public already, a chain of re-exports, a glob of
//! a private module. Of every other `pub use`, each path it names:
//!
//! - one of another workspace crate's, a crate with a `src/lib.rs` or
//!   `src/main.rs` under `crates/`, is that crate's item;
//! - one of any other crate but `std`, `core` and `alloc` is a foreign
//!   item: below the crate root it is a finding, and at the root it is one
//!   without a comment on the line above it, past its attributes; and in a
//!   library, one beneath a foreign path a module a caller reaches
//!   re-exports too -- an item of a foreign module re-exported beside the
//!   module -- is a second path.
//!
//! A binary's surface is no caller's: only its re-exports of other crates
//! are judged. The modules are walked from each crate's `src/lib.rs` and
//! `src/main.rs` as rustc walks them -- `mod name;` to `name.rs` or
//! `name/mod.rs` in the module's directory, inline modules in place -- and
//! a module, an item or an import the tests alone compile (`#[cfg(test)]`,
//! as [`is_test`](crate::syntax) reads it) is not read. A module declared
//! twice -- under two `cfg`s, or a second time the compiler refuses -- is
//! one module: an inline one's items are each read, and a module's file is
//! read once, so that the walk is linear in the files however often they
//! are declared. A module is `pub` where any of its declarations is;
//! `pub(crate)` and its kind are not. A symbolic link to a Rust file -- a
//! crate's root, a module's file -- is a finding as every rule that reads
//! Rust finds one: the compiler follows it, and the rule does not. What the
//! shell passed silently is a finding -- a source that is no Rust the
//! compiler reads, a `mod name;` whose file is neither of rustc's two, a
//! `#[path]` module, which the rule does not follow, and a tree with no
//! crate root to read.
//!
//! What it cannot see, said: a `pub use` a macro expands to, a macro's
//! path (`#[macro_export]`), an enum's variants re-exported, and an import
//! that names an item of its own module by its bare name, which this
//! reading takes for a foreign crate's, as the shell's did. rustdoc's JSON,
//! which would list each item's paths, is nightly's alone (§2; decision
//! 0279 §3).
//!
//! The same walk is the one reader of a library's public items
//! ([`public_items`]), which rules over a crate's surface read: each item a
//! caller can name, by the path it names it by.

use std::collections::{BTreeMap, BTreeSet};

use syn::ext::IdentExt;

use crate::syntax::{is_test, place, read};
use crate::unsafety::links;
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The paragraph.
const ID: &str = "C-SURFACE-1";

/// What the rule reads: the crates.
const PLACES: &[&str] = &["crates/"];

/// The crates a `pub use` of which is no re-export of a foreign item.
const STANDARD: [&str; 3] = ["std", "core", "alloc"];

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "every item and module of a library has exactly one public path, a crate re-exports \
            no other workspace crate's item, and a foreign one only at its root, under a comment \
            saying why",
    verifies: &["REQ-CI-49"],
    // Measurement 0182 classed the port a rule scan, with no construction:
    // clippy's `pub_use` refuses every re-export. It is positive (decision
    // 0279): it counts each item's public paths against an oracle, the
    // crate's modules walked as rustc walks them, and holds the count to
    // one; rustdoc's JSON, which would count them, is nightly's alone.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::Tree,
    places: PLACES,
    reads: Reads::Rust,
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
                says: "re-exports digest::Digest, which is public as atomos_alpha::digest::Digest too",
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
                says: "re-exports super::inner::A, which is public as atomos_alpha::outer::inner::A too",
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
                    says: "re-exports deep::D, which is public as atomos_alpha::imp::inner::deep::D too",
                },
                Expected {
                    path: "crates/atomos-alpha/src/lib.rs",
                    line: 5,
                    says: "re-exports crate::imp::inner::T, which is public as atomos_alpha::imp::inner::T too",
                },
                Expected {
                    path: "crates/atomos-beta/src/imp/inner.rs",
                    line: 2,
                    says: "re-exports deep::D, which is public as atomos_beta::imp::inner::deep::D too",
                },
                Expected {
                    path: "crates/atomos-beta/src/lib.rs",
                    line: 5,
                    says: "re-exports crate::imp::inner::T, which is public as atomos_beta::imp::inner::T too",
                },
            ]),
        },
        Breaker {
            name: "an item of a private module re-exported at two public paths",
            files: &[(
                "crates/atomos-alpha/src/lib.rs",
                "mod p { pub struct X; }\npub use p::X;\npub mod q {\n    pub use super::p::X;\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/lib.rs",
                line: 4,
                says: "re-exports super::p::X, which is public as atomos_alpha::X too",
            }]),
        },
        Breaker {
            name: "an item re-exported in its own public module under another name",
            files: &[(
                "crates/atomos-alpha/src/lib.rs",
                "pub mod a {\n    pub struct A;\n    pub use self::A as B;\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/lib.rs",
                line: 3,
                says: "re-exports self::A, which is public as atomos_alpha::a::A too",
            }]),
        },
        Breaker {
            name: "a module no caller reaches re-exported whole, an item of which is re-exported \
                   too",
            files: &[(
                "crates/atomos-alpha/src/lib.rs",
                "mod w { pub mod p { pub struct X; } }\npub use w::p::X;\npub use w::p as q;\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/lib.rs",
                line: 3,
                says: "re-exports w::p, through which atomos_alpha::q::X is a second public path of",
            }]),
        },
        Breaker {
            name: "a public module's item re-exported through a private module's re-export",
            files: &[(
                "crates/atomos-alpha/src/lib.rs",
                "pub mod b { pub struct Y; }\nmod p { pub use crate::b::Y; }\npub use p::Y;\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/lib.rs",
                line: 3,
                says: "re-exports p::Y, which is public as atomos_alpha::b::Y too",
            }]),
        },
        Breaker {
            name: "a glob of a private module, an item of which is public already",
            files: &[(
                "crates/atomos-alpha/src/lib.rs",
                "mod p { pub struct X; }\npub use p::X;\npub mod q {\n    pub use super::p::*;\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/lib.rs",
                line: 4,
                says: "re-exports super::p::*, through which atomos_alpha::q::X is a second public path of",
            }]),
        },
        Breaker {
            name: "another workspace crate re-exported whole",
            files: &[
                (
                    "crates/atomos-alpha/src/lib.rs",
                    "pub extern crate atomos_beta;\n",
                ),
                ("crates/atomos-beta/src/lib.rs", "pub struct B;\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/lib.rs",
                line: 1,
                says: "re-exports atomos_beta, another workspace crate's item",
            }]),
        },
        Breaker {
            name: "a foreign item re-exported at the root beside the foreign module that holds \
                   it, re-exported too",
            files: &[(
                "crates/atomos-alpha/src/lib.rs",
                "// Its vocabulary.\npub use serde::de;\n// One word of it.\n\
                 pub use serde::de::Error;\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/lib.rs",
                line: 4,
                says: "re-exports serde::de::Error, which is public as atomos_alpha::de::Error too: an item has one public path; drop the re-export and call it by its module, or make",
            }]),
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
        Case {
            name: "one path for each item: a chain of private re-exports, a private module \
                   re-exported whole, a glob of one, the same item under two cfgs, two items \
                   at one path under two, globs that go round, and two traits re-exported as \
                   `_`, which gives no path",
            files: &[(
                "crates/atomos-alpha/src/lib.rs",
                "mod p { pub struct Y; }\nmod r { pub use super::p::Y; }\npub use r::Y;\n\
                 mod mm { pub mod m { pub struct M; pub mod inner { pub struct I; } } }\n\
                 pub use mm::m as n;\n\
                 mod g { pub struct G; pub mod h { pub struct H; } pub use super::p2::Z; }\n\
                 mod p2 { pub struct Z; }\npub use g::*;\n\
                 #[cfg(unix)]\npub use self::k::K;\n#[cfg(not(unix))]\npub use self::k::K;\n\
                 mod k { pub struct K; }\n\
                 #[cfg(unix)]\nmod u { pub struct U; }\n#[cfg(not(unix))]\nmod w { pub struct U; }\n\
                 #[cfg(unix)]\npub use u::U;\n#[cfg(not(unix))]\npub use w::U;\n\
                 mod c1 { pub use super::c2::*; pub struct C1; }\n\
                 mod c2 { pub use super::c1::*; pub struct C2; }\npub use c1::*;\n\
                 pub mod ext { pub trait Ext {} pub trait More {} }\n\
                 pub use ext::Ext as _;\npub use ext::More as _;\n",
            )],
            links: &[],
        },
    ]),
};

/// A module of a crate, as the walk from its root found it.
#[derive(Debug, Default)]
struct Module {
    /// Its path from the crate's root, by its modules' names.
    path: Vec<String>,
    /// Whether any of its declarations is `pub`: its visibility is the
    /// most public of its declarations, in whatever order they are read.
    declared_public: bool,
    /// Its modules, by their names, but the tests'.
    children: BTreeMap<String, Module>,
    /// The names of the items it declares `pub`, but the tests': each a
    /// struct, an enum, a union, a function, a constant, a static, a trait,
    /// a trait's alias or a type's alias.
    items: BTreeSet<String>,
    /// Its re-exports, each path a `pub use` or a `pub extern crate`
    /// names, but the tests'.
    exports: Vec<Export>,
    /// Whether a `mod name;` of it was walked: its file is read once,
    /// however often it is declared.
    file_walked: bool,
    /// The items it declares `pub`, but the tests', each with its kind and
    /// place, for [`public_items`]: its public modules, its items, its
    /// inherent `impl` blocks' public functions and constants, and its
    /// `#[macro_export]` macros.
    declared: Vec<Declared>,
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
    /// The name it is public by: its last segment, or its rename; none for
    /// a glob.
    alias: Option<String>,
    /// Whether a comment is on the line above its `pub`, past its
    /// attributes.
    commented: bool,
}

/// What is wrong with one path a `pub use` names.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Wrong {
    /// What it names is public by another path, which this is.
    Twice(String),
    /// Through it, a public path (the first) is a second one of an item
    /// public by another (the second): a module re-exported, or a glob's
    /// item.
    Through(String, String),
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
            Self::Through(second, public) => format!(
                "re-exports {named}, through which {second} is a second public path of \
                 {public}: an item has one public path; drop one of the two, or make the module \
                 private"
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

/// The paths `tree` names, each prefixed by `above`, with the name each
/// is public by: a group's each, `self` in a group the path above it, a
/// rename's by its original name and its new one, a glob's ending in `*`,
/// by none.
fn flattened(
    tree: &syn::UseTree,
    above: &mut Vec<String>,
    paths: &mut Vec<(Vec<String>, Option<String>)>,
) {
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
        // `{self}` in a group names the path above it, by its last name.
        syn::UseTree::Name(name) if name.ident == "self" && !above.is_empty() => {
            paths.push((above.clone(), above.last().cloned()));
        }
        syn::UseTree::Name(name) => {
            let name = name.ident.unraw().to_string();
            paths.push((ended(above, name.clone()), Some(name)));
        }
        syn::UseTree::Rename(rename) if rename.ident == "self" && !above.is_empty() => {
            paths.push((above.clone(), Some(rename.rename.unraw().to_string())));
        }
        syn::UseTree::Rename(rename) => paths.push((
            ended(above, rename.ident.unraw().to_string()),
            Some(rename.rename.unraw().to_string()),
        )),
        syn::UseTree::Glob(_) => paths.push((ended(above, "*".to_owned()), None)),
        syn::UseTree::Group(group) => {
            for each in &group.items {
                flattened(each, above, paths);
            }
        }
    }
}

/// The name of `item` where it is an item a path names and is declared
/// `pub`, outside the tests: a struct, an enum, a union, a function, a
/// constant, a static, a trait, a trait's alias or a type's alias.
fn public_item(item: &syn::Item) -> Option<String> {
    let (attributes, visibility, name) = match item {
        syn::Item::Const(item) => (&item.attrs, &item.vis, &item.ident),
        syn::Item::Enum(item) => (&item.attrs, &item.vis, &item.ident),
        syn::Item::Fn(item) => (&item.attrs, &item.vis, &item.sig.ident),
        syn::Item::Static(item) => (&item.attrs, &item.vis, &item.ident),
        syn::Item::Struct(item) => (&item.attrs, &item.vis, &item.ident),
        syn::Item::Trait(item) => (&item.attrs, &item.vis, &item.ident),
        syn::Item::TraitAlias(item) => (&item.attrs, &item.vis, &item.ident),
        syn::Item::Type(item) => (&item.attrs, &item.vis, &item.ident),
        syn::Item::Union(item) => (&item.attrs, &item.vis, &item.ident),
        _ => return None,
    };
    (matches!(visibility, syn::Visibility::Public(_)) && !is_test(attributes))
        .then(|| name.unraw().to_string())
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
                walk_module(source, declared, module, directory, findings);
            }
            syn::Item::Use(syn::ItemUse {
                attrs,
                vis: syn::Visibility::Public(public),
                tree,
                ..
            }) if !is_test(attrs) => {
                let mut paths = Vec::new();
                flattened(tree, &mut Vec::new(), &mut paths);
                exported(source, module, public.span, paths);
            }
            syn::Item::ExternCrate(syn::ItemExternCrate {
                attrs,
                vis: syn::Visibility::Public(public),
                ident,
                rename,
                ..
            }) if !is_test(attrs) => {
                let named = ident.unraw().to_string();
                let alias = rename
                    .as_ref()
                    .map_or_else(|| named.clone(), |(_, alias)| alias.unraw().to_string());
                exported(
                    source,
                    module,
                    public.span,
                    vec![(vec![named], Some(alias))],
                );
            }
            syn::Item::Impl(block) if block.trait_.is_none() && !is_test(&block.attrs) => {
                declared_methods(source.file, block, &mut module.declared);
            }
            other => {
                if let Some(name) = public_item(other) {
                    module.items.insert(name);
                }
                if let Some((name, kind)) = declared(other) {
                    module.declared.push(Declared {
                        name: name.unraw().to_string(),
                        kind,
                        file: source.file.to_owned(),
                        line: place(name.span()).0,
                    });
                }
            }
        }
    }
}

/// The module `declared` declares in `module`, of `source`, walked into
/// its child -- its items inline, or its file beneath `directory` -- and
/// named among what `module` declares where it is `pub`; every place it
/// cannot read into `findings`.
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
        module.declared.push(Declared {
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

/// The re-exports of `paths`, each with the name it is public by, of
/// `source`'s `pub` at `public` into `module`.
fn exported(
    source: &Source<'_>,
    module: &mut Module,
    public: proc_macro2::Span,
    paths: Vec<(Vec<String>, Option<String>)>,
) {
    let at = place(public);
    let commented = commented(&source.lines, at.0);
    module
        .exports
        .extend(paths.into_iter().map(|(segments, alias)| Export {
            file: source.file.to_owned(),
            at,
            segments,
            alias,
            commented,
        }));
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

/// Every module of `top` a caller can reach, itself first: each declared
/// `pub` beneath a module a caller reaches. A module's visibility is the
/// most public of its declarations, whichever its file was read under.
fn reachable(top: &Module) -> Vec<&Module> {
    let mut all = vec![top];
    let mut at = 0;
    while let Some(module) = all.get(at) {
        all.extend(
            module
                .children
                .values()
                .filter(|child| child.declared_public),
        );
        at += 1;
    }
    all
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

/// The most re-exports one name is followed through to what it names: a
/// chain longer than this is a cycle, which the compiler refuses.
const MOST_LINKS: usize = 64;

/// What a public path leads to: an item or a module, each by where it is
/// declared, whatever path it is public by.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Named {
    /// The module at the path, by its modules' names.
    Module(Vec<String>),
    /// The item of the name in the module at the path.
    Item(Vec<String>, String),
}

/// What one path of a `pub use` names, resolved in the crate.
enum Target<'a> {
    /// A module.
    Module(&'a Module),
    /// An item of a module, `declared` where the module declares it `pub`;
    /// where it does not -- a `pub use` a macro writes, an item under a
    /// `cfg` the walk did not read -- the compiler still refuses a
    /// re-export of what is not public, so it is public in its module.
    Item {
        /// The module the path names it in.
        owner: &'a Module,
        /// Its name there.
        name: String,
        /// Whether the module declares it `pub`.
        declared: bool,
    },
    /// Every public name of a module, by a glob.
    Glob(&'a Module),
}

/// The re-export a path comes through, and whether that re-export names
/// what the path leads to itself, or a module or a glob around it.
#[derive(Debug, Clone, Copy)]
struct Via<'a> {
    /// The re-export.
    export: &'a Export,
    /// Whether it names what the path leads to itself.
    direct: bool,
}

impl Via<'_> {
    /// The same re-export, for what lies in a module or a glob it names.
    fn indirect(self) -> Self {
        Self {
            direct: false,
            ..self
        }
    }
}

/// The public paths of one library's items: each item's first path, and
/// every `pub use` through which an item has a second.
struct Surface<'a> {
    /// The crate's root module.
    top: &'a Module,
    /// The crate's name, as a path names it.
    name: &'a str,
    /// The first public path of each item and module reached, by its
    /// modules' and its own names, beneath the crate's.
    first: BTreeMap<Named, Vec<String>>,
    /// The modules whose re-exports are still to be read, each with its
    /// public path, the shortest paths first, then in the order reached.
    pending: BTreeMap<(usize, usize), (&'a Module, Vec<String>)>,
    /// How many modules were ever pending: the order among paths of one
    /// length.
    reached: usize,
    /// The modules a glob of the re-export being read has read, each once.
    globbed: BTreeSet<Vec<String>>,
    /// Each re-export through which an item has a second public path, with
    /// what is wrong: the first such path it makes.
    twice: BTreeMap<(&'a str, (usize, usize), String), Wrong>,
}

impl<'a> Surface<'a> {
    /// The public paths of the library whose root is `top`: every module a
    /// caller reaches by its declarations' `pub` alone, its items by their
    /// modules' paths; then every re-export of every module a caller
    /// reaches, the shortest paths first, each adding a path to what it
    /// names -- its first, or a second.
    fn of(top: &'a Module, name: &'a str) -> Self {
        let mut surface = Self {
            top,
            name,
            first: BTreeMap::new(),
            pending: BTreeMap::new(),
            reached: 0,
            globbed: BTreeSet::new(),
            twice: BTreeMap::new(),
        };
        surface.first.insert(Named::Module(Vec::new()), Vec::new());
        surface.publish(top, &[], None);
        while let Some((_, (module, path))) = surface.pending.pop_first() {
            for export in &module.exports {
                if let Some(target) = surface.resolved(module, export, 0) {
                    surface.globbed.clear();
                    let via = Via {
                        export,
                        direct: true,
                    };
                    surface.place(module, &target, &path, export.alias.as_ref(), via);
                }
            }
        }
        surface
    }

    /// `module`, whose first path is `path`: its items and its public
    /// modules public by theirs beneath it, and its re-exports pending; one
    /// public by another path already has a second through `via`.
    fn publish(&mut self, module: &'a Module, path: &[String], via: Option<Via<'a>>) {
        let within = via.map(Via::indirect);
        for item in &module.items {
            let placed = [path, std::slice::from_ref(item)].concat();
            self.first_path(
                Named::Item(module.path.clone(), item.clone()),
                &placed,
                within,
            );
        }
        for (name, child) in &module.children {
            let placed = [path, std::slice::from_ref(name)].concat();
            if child.declared_public
                && self.first_path(Named::Module(child.path.clone()), &placed, within)
            {
                self.publish(child, &placed, within);
            }
        }
        self.pending
            .insert((path.len(), self.reached), (module, path.to_vec()));
        self.reached += 1;
    }

    /// `named` public by `placed`: whether that is its first path, which it
    /// keeps; where it has another, `placed` is a second, through `via`.
    fn first_path(&mut self, named: Named, placed: &[String], via: Option<Via<'a>>) -> bool {
        if let Some(first) = self.first.get(&named).cloned() {
            self.compared(&first, placed, via);
            false
        } else {
            self.first.insert(named, placed.to_vec());
            true
        }
    }

    /// `placed` beside `first`, a path of the same item: a second path,
    /// through `via`, where the two differ. A declaration's path, through
    /// no re-export, is always a first.
    fn compared(&mut self, first: &[String], placed: &[String], via: Option<Via<'a>>) {
        if first != placed
            && let Some(via) = via
        {
            let key = (
                via.export.file.as_str(),
                via.export.at,
                via.export.segments.join("::"),
            );
            let wrong = if via.direct {
                Wrong::Twice(self.public(first))
            } else {
                Wrong::Through(self.public(placed), self.public(first))
            };
            self.twice.entry(key).or_insert(wrong);
        }
    }

    /// `target`, which a re-export of `module` names, public beneath
    /// `beneath` by `name`, or by each of its names for a glob. A name of
    /// `_` gives no path: the re-export brings a trait's methods into
    /// scope, and nothing can name what it re-exports by it.
    fn place(
        &mut self,
        module: &'a Module,
        target: &Target<'a>,
        beneath: &[String],
        name: Option<&String>,
        via: Via<'a>,
    ) {
        if name.is_some_and(|name| name == "_") {
            return;
        }
        let placed = [beneath, name.map_or_default(std::slice::from_ref)].concat();
        match target {
            Target::Glob(globbed) => self.place_glob(module, globbed, beneath, via),
            Target::Module(named) => {
                let at = Named::Module(named.path.clone());
                if let Some(assumed) = self.assumed(module, &named.path, &at) {
                    self.compared(&assumed, &placed, Some(via));
                } else if self.first_path(at, &placed, Some(via)) {
                    self.publish(named, &placed, Some(via));
                }
            }
            Target::Item {
                owner,
                name,
                declared,
            } => {
                let at = Named::Item(owner.path.clone(), name.clone());
                let path = [owner.path.as_slice(), std::slice::from_ref(name)].concat();
                match (!declared)
                    .then(|| self.assumed(module, &path, &at))
                    .flatten()
                {
                    Some(assumed) => self.compared(&assumed, &placed, Some(via)),
                    None => {
                        self.first_path(at, &placed, Some(via));
                    }
                }
            }
        }
    }

    /// The path of `named`, declared at `path`, where it has no first path
    /// yet and a re-export of `module` names it in another module a caller
    /// reaches: that module's path and its name, since the compiler
    /// re-exports nothing private -- a module a declaration of the walk's
    /// does not make `pub`, an item it does not show (a `pub use` a macro
    /// writes, an item under a `cfg` it did not read).
    fn assumed(&self, module: &Module, path: &[String], named: &Named) -> Option<Vec<String>> {
        let (name, within) = path.split_last()?;
        if self.first.contains_key(named) || within == module.path.as_slice() {
            return None;
        }
        let parent = self.first.get(&Named::Module(within.to_vec()))?;
        Some([parent.as_slice(), std::slice::from_ref(name)].concat())
    }

    /// The names a glob of `globbed`, which a re-export of `module` names,
    /// makes public beneath `beneath`: a module a caller reaches already is
    /// a second path for each of its names, said once; one it does not
    /// reach, each of its items, public modules and re-exports, a glob of it
    /// read in turn, each module once for the re-export.
    fn place_glob(
        &mut self,
        module: &'a Module,
        globbed: &'a Module,
        beneath: &[String],
        via: Via<'a>,
    ) {
        if globbed.path == module.path || !self.globbed.insert(globbed.path.clone()) {
            return;
        }
        if let Some(first) = self.first.get(&Named::Module(globbed.path.clone())) {
            let glob = |path: &[String]| [path, &["*".to_owned()]].concat();
            let (first, placed) = (glob(first), glob(beneath));
            self.compared(&first, &placed, Some(via));
            return;
        }
        let within = via.indirect();
        for item in &globbed.items {
            let placed = [beneath, std::slice::from_ref(item)].concat();
            self.first_path(
                Named::Item(globbed.path.clone(), item.clone()),
                &placed,
                Some(within),
            );
        }
        for (name, child) in &globbed.children {
            if child.declared_public {
                self.place(globbed, &Target::Module(child), beneath, Some(name), within);
            }
        }
        for inner in &globbed.exports {
            if let Some(target) = self.resolved(globbed, inner, 0) {
                self.place(globbed, &target, beneath, inner.alias.as_ref(), within);
            }
        }
    }

    /// The module `name` names in `module`: a module of its own, or one a
    /// re-export of it names by that name, `links` of them followed so far.
    fn stepped(&self, module: &'a Module, name: &String, links: usize) -> Option<&'a Module> {
        module.children.get(name).or_else(|| {
            (links < MOST_LINKS)
                .then(|| {
                    module
                        .exports
                        .iter()
                        .filter(|export| export.alias.as_ref() == Some(name))
                        .find_map(|export| match self.resolved(module, export, links + 1) {
                            Some(Target::Module(named)) => Some(named),
                            _ => None,
                        })
                })
                .flatten()
        })
    }

    /// `path` as a caller writes it, beneath the crate's name.
    fn public(&self, path: &[String]) -> String {
        std::iter::once(self.name)
            .chain(path.iter().map(String::as_str))
            .collect::<Vec<&str>>()
            .join("::")
    }

    /// What `export`, of `module`, names in the crate, followed through the
    /// re-exports it names, `links` of them so far; none where it names
    /// another crate's, or no module of this one.
    fn resolved(&self, module: &'a Module, export: &Export, links: usize) -> Option<Target<'a>> {
        let absolute = absolute(module, &export.segments)?;
        // `crate` alone, or `self` at the root: the crate's root module.
        let Some((last, within)) = absolute.split_last() else {
            return Some(Target::Module(self.top));
        };
        let owner = within
            .iter()
            .try_fold(self.top, |module, name| self.stepped(module, name, links))?;
        if last == "*" {
            return Some(Target::Glob(owner));
        }
        if let Some(child) = owner.children.get(last) {
            return Some(Target::Module(child));
        }
        let declared = owner.items.contains(last);
        if !declared && links < MOST_LINKS {
            let through = owner
                .exports
                .iter()
                .filter(|inner| inner.alias.as_ref() == Some(last))
                .find_map(|inner| self.resolved(owner, inner, links + 1));
            if through.is_some() {
                return through;
            }
        }
        Some(Target::Item {
            owner,
            name: last.clone(),
            declared,
        })
    }
}

/// The path from the crate's root that `segments`, written in `module`,
/// names: by `crate::`, `self::`, `super::` or a module of `module`'s; none
/// where it names another crate's.
fn absolute(module: &Module, segments: &[String]) -> Option<Vec<String>> {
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

/// Whether `export`, of `module`, names a foreign crate's item: none of
/// the crate's own, the workspace's or the standard library's.
fn is_foreign(module: &Module, export: &Export, workspace: &BTreeSet<String>) -> bool {
    absolute(module, &export.segments).is_none()
        && export
            .segments
            .first()
            .is_some_and(|first| !workspace.contains(first) && !STANDARD.contains(&first.as_str()))
}

/// The public path of the foreign `export` as the re-export of a foreign
/// module above it makes it, `modules` the foreign paths the library
/// `name`'s reached modules re-export, each with the path of the module
/// that does; none where none is above it.
fn beneath(name: &str, export: &Export, modules: &[(&[String], &[String])]) -> Option<String> {
    let (prefix, at) = modules.iter().find(|(prefix, _)| {
        prefix.len() < export.segments.len()
            && export.segments.starts_with(prefix)
            && prefix.last().is_some_and(|last| last != "*")
    })?;
    let below = export.segments.get(prefix.len() - 1..)?;
    let public: Vec<&str> = std::iter::once(name)
        .chain(at.iter().map(String::as_str))
        .chain(below.iter().map(String::as_str))
        .collect();
    Some(public.join("::"))
}

/// What is wrong with `export`, of `module`, as another crate's item:
/// another workspace crate's, a foreign one below the root, or one at the
/// root without its comment; none where it is the crate's own or the
/// standard library's.
fn foreign(module: &Module, export: &Export, workspace: &BTreeSet<String>) -> Option<Wrong> {
    if absolute(module, &export.segments).is_some() {
        return None;
    }
    let first = export.segments.first()?;
    if workspace.contains(first) {
        Some(Wrong::Workspace)
    } else if STANDARD.contains(&first.as_str()) {
        None
    } else if !module.path.is_empty() {
        Some(Wrong::Foreign)
    } else if !export.commented {
        Some(Wrong::Unsaid)
    } else {
        None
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
    let mut top = Module::default();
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
    for module in reachable(&top) {
        for item in &module.declared {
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
            let resolved = absolute(module, &export.segments).and_then(|absolute| {
                let (last, owner) = absolute.split_last()?;
                let owner = owner
                    .iter()
                    .try_fold(&top, |module, name| module.children.get(name))?;
                Some((last.clone(), owner))
            });
            let Some((last, owner)) = resolved else {
                continue;
            };
            for item in &owner.declared {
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

/// The crate a root's path is of, by its folder's name, and whether it is
/// a library's root: `src/lib.rs` or `src/main.rs` of the crate's
/// directory ([`crate::domains::in_crate`]).
fn root(path: &str) -> Option<(&str, bool)> {
    let krate = crate::domains::in_crate(path)?;
    match krate.within {
        "src/lib.rs" => Some((krate.folder, true)),
        "src/main.rs" => Some((krate.folder, false)),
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
        let mut top = Module::default();
        let directory = path.rsplit_once('/').map_or("", |(directory, _)| directory);
        walked(tree, path, bytes, &mut top, directory, &mut findings);
        let name = name.replace('-', "_");
        let mut said = |file: &str, at: (usize, usize), named: &str, wrong: &Wrong| {
            findings.push(Finding {
                path: file.to_owned(),
                line: at.0,
                column: at.1,
                rule: ID,
                message: wrong.said(named),
            });
        };
        // A library's foreign modules re-exported where a caller reaches
        // them: an item beneath one, re-exported too, is public twice.
        let reached = if *library {
            reachable(&top)
        } else {
            Vec::new()
        };
        let above: Vec<(&[String], &[String])> = reached
            .iter()
            .flat_map(|module| {
                module
                    .exports
                    .iter()
                    .filter(|export| is_foreign(module, export, &workspace))
                    .map(|export| (export.segments.as_slice(), module.path.as_slice()))
            })
            .collect();
        for module in modules(&top) {
            let caller_reaches = reached.iter().any(|other| std::ptr::eq(*other, module));
            for export in &module.exports {
                let wrong = caller_reaches
                    .then(|| beneath(&name, export, &above))
                    .flatten()
                    .filter(|_| is_foreign(module, export, &workspace))
                    .map(Wrong::Twice)
                    .or_else(|| foreign(module, export, &workspace));
                if let Some(wrong) = wrong {
                    said(&export.file, export.at, &export.segments.join("::"), &wrong);
                }
            }
        }
        // A binary's surface is no caller's: its items' paths are its own.
        if *library {
            for ((file, at, named), wrong) in Surface::of(&top, &name).twice {
                said(file, at, &named, &wrong);
            }
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;
    use std::time::Instant;

    use atomos_testkit::timeout::Timeout;
    use proptest::prelude::*;

    use super::{
        ItemKind, Module, RULE, Unwalked, absolute, commented, public_items, root, walked,
    };
    use crate::{Finding, Tree};

    /// A library of every kind of item, public and not, in a module of its
    /// file, an inline one and a private one it re-exports from.
    fn every_kind() -> Tree {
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
        let items = public_items(&every_kind(), "crates/atomos-x").expect("read");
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

    /// Verifies: REQ-CI-49. Technique: boundary. Oracle: specification
    /// (finding 10 of wlbackend's review: atomos-wayland-server re-exported
    /// wayland-backend's `protocol` and `protocol::WEnum` both). An item of
    /// a foreign module re-exported beside the module is public by two
    /// paths; the module re-exported alone is not.
    #[test]
    fn a_foreign_item_re_exported_beside_its_foreign_module_is_a_second_path() {
        assert_eq!(
            said(21),
            [
                "crates/atomos-alpha/src/lib.rs:4:1: re-exports serde::de::Error, which is public \
                 as atomos_alpha::de::Error too: an item has one public path; drop the re-export \
                 and call it by its module, or make the module private (C-SURFACE-1)"
            ]
        );
        let mut alone = Tree::new();
        alone.insert(
            "crates/atomos-alpha/src/lib.rs",
            "// Its vocabulary.\npub use serde::de;\n// A word of another module.\n\
             pub use serde::Serialize;\n",
        );
        assert_eq!((RULE.check)(&alone), Vec::<Finding>::new());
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
        // After the move, the crate's directory under its place.
        assert_eq!(
            root("crates/foundation/atomos-a/src/lib.rs"),
            Some(("atomos-a", true))
        );
        assert_eq!(
            root("crates/desktop/apps/clocks/atomos-a/src/main.rs"),
            Some(("atomos-a", false))
        );
        assert_eq!(root("crates/foundation/atomos-a/src/a/lib.rs"), None);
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

    /// Verifies: REQ-CI-49. Technique: partition -- each way a second
    /// public path comes about that the port could not see. Oracle:
    /// specification (§5d rule 11: an item has one public path) -- each is
    /// said at the re-export that makes the second path, with the first.
    #[test]
    fn each_second_path_the_port_could_not_see_is_said_with_the_first() {
        let twice = |line: usize, column: usize, named: &str, public: &str| {
            format!(
                "crates/atomos-alpha/src/lib.rs:{line}:{column}: re-exports {named}, which is \
                 public as {public} too: an item has one public path; drop the re-export and call \
                 it by its module, or make the module private (C-SURFACE-1)"
            )
        };
        let through = |line: usize, column: usize, named: &str, second: &str, public: &str| {
            format!(
                "crates/atomos-alpha/src/lib.rs:{line}:{column}: re-exports {named}, through which \
                 {second} is a second public path of {public}: an item has one public path; drop \
                 one of the two, or make the module private (C-SURFACE-1)"
            )
        };
        assert_eq!(said(15), [twice(4, 5, "super::p::X", "atomos_alpha::X")]);
        assert_eq!(said(16), [twice(3, 5, "self::A", "atomos_alpha::a::A")]);
        assert_eq!(
            said(17),
            [through(
                3,
                1,
                "w::p",
                "atomos_alpha::q::X",
                "atomos_alpha::X"
            )]
        );
        assert_eq!(said(18), [twice(3, 1, "p::Y", "atomos_alpha::b::Y")]);
        assert_eq!(
            said(19),
            [through(
                4,
                5,
                "super::p::*",
                "atomos_alpha::q::X",
                "atomos_alpha::X"
            )]
        );
        assert_eq!(
            said(20),
            [
                "crates/atomos-alpha/src/lib.rs:1:1: re-exports atomos_beta, another workspace \
                 crate's item: a caller depends on the crate that owns it and names it there \
                 (C-SURFACE-1)"
            ]
        );
    }

    /// What the rule says of `lib.rs`'s re-export at `line` and `column`,
    /// `rest` naming it and its paths.
    fn crate_says(line: usize, column: usize, rest: &str) -> String {
        format!(
            "crates/atomos-alpha/src/lib.rs:{line}:{column}: re-exports {rest}: an item has one \
             public path; {} (C-SURFACE-1)",
            if rest.contains("through which") {
                "drop one of the two, or make the module private"
            } else {
                "drop the re-export and call it by its module, or make the module private"
            }
        )
    }

    /// Verifies: REQ-CI-49. Technique: partition -- each way a glob or a
    /// renaming reaches a path: a module renamed in a group, `{self as b}`;
    /// an item renamed and then named as if a module; a glob of a private
    /// module that makes its public module public; one that makes its
    /// re-export public; one whose re-export names another crate's, which
    /// has no path of this one; and re-exports as `_`, directly and through
    /// a glob, which give none. Oracle: specification (§5d rule 11), each said
    /// where the second path is made, or nothing.
    #[test]
    fn each_way_a_glob_or_a_renaming_reaches_a_path_is_counted_once() {
        for (text, expected) in [
            (
                "mod w { pub mod a { pub struct X; } }\npub use w::a::{self as b};\n\
                 pub use w::a::X as Y;\n",
                vec![crate_says(
                    3,
                    1,
                    "w::a::X, which is public as atomos_alpha::b::X too",
                )],
            ),
            (
                "mod w { pub struct S; }\npub use w::S as z;\npub mod b { pub use crate::z::X; }\n",
                Vec::new(),
            ),
            (
                "mod w { pub mod p { pub struct X; } }\npub use w::*;\npub use w::p::X;\n",
                vec![crate_says(
                    3,
                    1,
                    "w::p::X, which is public as atomos_alpha::p::X too",
                )],
            ),
            ("mod w { pub use std::fmt; }\npub use w::*;\n", Vec::new()),
            (
                "pub mod ext { pub trait Ext {} pub trait More {} }\npub use ext::Ext as _;\n\
                 pub use ext::More as _;\nmod w { pub use crate::ext::Ext as _; }\npub use w::*;\n",
                Vec::new(),
            ),
            (
                "mod w { mod inner { pub struct Y; } pub use self::inner::Y; }\npub use w::*;\n\
                 pub use w::Y as Z;\n",
                vec![crate_says(
                    3,
                    1,
                    "w::Y, which is public as atomos_alpha::Y too",
                )],
            ),
        ] {
            assert_eq!(library(text), expected, "{text}");
        }
    }

    /// Verifies: REQ-CI-49. Technique: partition -- each way a path is
    /// reached: a private module named public by a module a caller reaches
    /// (which the compiler refuses, E0603, and the rule reads as the
    /// compiler would have it), an item no declaration shows, a module
    /// re-exported whole whose public module is public already, a module
    /// re-exported by `{self}`, a path through a module's re-exported name, a
    /// glob within a glob of a module a caller reaches, a glob of its own
    /// module, the crate's root re-exported, and a chain of re-exports that
    /// goes round. Oracle: specification (§5d rule 11), each said where the
    /// second path is made, or nothing.
    #[test]
    fn each_way_a_path_is_reached_is_counted_once() {
        for (text, expected) in [
            (
                "pub mod a { mod hidden {} }\npub use a::hidden as h;\n",
                vec![crate_says(
                    2,
                    1,
                    "a::hidden, which is public as atomos_alpha::a::hidden too",
                )],
            ),
            (
                "pub mod a { m!(); }\npub use a::Made;\n",
                vec![crate_says(
                    2,
                    1,
                    "a::Made, which is public as atomos_alpha::a::Made too",
                )],
            ),
            ("pub mod a { pub use self::Made as Mine; }\n", Vec::new()),
            (
                "mod w { pub mod p { pub mod b { pub struct B; } } }\npub use w::p::b;\n\
                 pub use w::p as q;\n",
                vec![crate_says(
                    3,
                    1,
                    "w::p, through which atomos_alpha::q::b is a second public path of \
                     atomos_alpha::b",
                )],
            ),
            (
                "mod w { pub mod a { pub struct X; } }\npub use w::a::{self};\npub use w::a::X;\n",
                vec![crate_says(
                    3,
                    1,
                    "w::a::X, which is public as atomos_alpha::a::X too",
                )],
            ),
            (
                "mod w { pub mod a { pub struct X; } }\npub use w::a as z;\n\
                 pub mod b { pub use crate::z::X; }\n",
                vec![crate_says(
                    3,
                    13,
                    "crate::z::X, which is public as atomos_alpha::z::X too",
                )],
            ),
            (
                "pub mod a { pub struct A; }\nmod g { pub use crate::a::*; }\npub use g::*;\n",
                vec![crate_says(
                    3,
                    1,
                    "g::*, through which atomos_alpha::* is a second public path of \
                     atomos_alpha::a::*",
                )],
            ),
            ("pub mod a { pub use self::*; pub struct A; }\n", Vec::new()),
            (
                "pub use crate as alpha;\n",
                vec![crate_says(
                    1,
                    1,
                    "crate, which is public as atomos_alpha too",
                )],
            ),
            (
                "mod a { pub use crate::b::X; }\nmod b { pub use crate::a::X; }\npub use a::X;\n",
                Vec::new(),
            ),
        ] {
            assert_eq!(library(text), expected, "{text}");
        }
    }

    /// Verifies: REQ-CI-49. Technique: partition -- each kind of item a
    /// path names: a constant, an enum, a function, a static, a struct, a
    /// trait, a trait's alias, a type's alias and a union, each `pub` in a
    /// public module and re-exported at the root; and one of each kept to
    /// the tests or not `pub`, which has no path. Oracle: specification
    /// (§5d rule 11) -- each declared item is counted, its second path
    /// said.
    #[test]
    fn every_kind_of_item_has_its_paths_counted() {
        let kinds = [
            ("C", "pub const C: u8 = 0;"),
            ("E", "pub enum E {}"),
            ("F", "pub fn F() {}"),
            ("S", "pub static S: u8 = 0;"),
            ("T", "pub struct T;"),
            ("R", "pub trait R {}"),
            ("A", "pub trait A = R;"),
            ("Y", "pub type Y = u8;"),
            ("U", "pub union U { a: u8 }"),
        ];
        for (name, item) in kinds {
            let text = format!("pub mod m {{ {item} }}\npub use m::{name};\n");
            let found = library(&text);
            assert_eq!(found.len(), 1, "{text}: {found:?}");
            assert!(
                found[0].contains(&format!("which is public as atomos_alpha::m::{name} too")),
                "{found:?}"
            );
        }
        let top = walked_library(
            "pub mod m { pub(crate) struct P; #[cfg(test)] pub struct Q; pub struct T; }\n",
        );
        let module = &top.children["m"];
        assert_eq!(module.items.iter().collect::<Vec<_>>(), ["T"]);
    }

    /// The findings of a library whose `lib.rs` is `text`, as they are
    /// said.
    fn library(text: &str) -> Vec<String> {
        let mut tree = Tree::new();
        tree.insert("crates/atomos-alpha/src/lib.rs", text);
        (RULE.check)(&tree)
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    /// The root module of a library whose `lib.rs` is `text`, walked.
    fn walked_library(text: &str) -> Module {
        let tree = Tree::new();
        let mut top = Module::default();
        let mut findings = Vec::new();
        walked(
            &tree,
            "crates/atomos-alpha/src/lib.rs",
            text.as_bytes(),
            &mut top,
            "crates/atomos-alpha/src",
            &mut findings,
        );
        assert_eq!(findings, []);
        top
    }

    /// The module at `path` beneath `top`, by its modules' names, as the
    /// port walked them.
    fn find<'a>(top: &'a Module, path: &[String]) -> Option<&'a Module> {
        path.iter()
            .try_fold(top, |module, name| module.children.get(name))
    }

    /// Whether the port of the shell's `check_public_surfaces` found a
    /// second path in the library whose root is `top`: a `pub use`, in a
    /// module a caller reaches by its declarations, of a path through
    /// modules into another module a caller reaches -- the oracle the
    /// rule is held to find at least.
    fn port_finds(top: &Module) -> bool {
        let mut reached = vec![top];
        let mut at = 0;
        while let Some(module) = reached.get(at) {
            reached.extend(
                module
                    .children
                    .values()
                    .filter(|child| child.declared_public),
            );
            at += 1;
        }
        let public = |path: &[String]| reached.iter().any(|module| module.path == path);
        reached.iter().any(|module| {
            module.exports.iter().any(|export| {
                absolute(module, &export.segments)
                    .and_then(|path| {
                        let within = &path[..path.len().saturating_sub(1)];
                        find(top, within).map(|owner| owner.path.clone())
                    })
                    .is_some_and(|owner| public(&owner) && owner != module.path)
            })
        })
    }

    /// A library of `modules` inline at its root, each `(public, inner,
    /// items)` -- the module `m<n>`, `pub` or not, holding `inner`, a
    /// module `pub` or not of one item, and its items `I<k>` -- and
    /// `exports`, each `pub use` of a module at its root or in `m<n>` by its
    /// prefix, its path and its rename.
    fn written(modules: &[(bool, Option<bool>, u8)], exports: &[(usize, String)]) -> String {
        let mut text = String::new();
        for (number, (public, inner, items)) in modules.iter().enumerate() {
            let mut body = String::new();
            for item in 0..*items {
                write!(body, "pub struct I{item}; ").expect("written");
            }
            if let Some(inner) = inner {
                let visibility = if *inner { "pub " } else { "" };
                write!(body, "{visibility}mod inner {{ pub struct J; }} ").expect("written");
            }
            for (place, export) in exports {
                if *place == number + 1 {
                    write!(body, "{export} ").expect("written");
                }
            }
            let visibility = if *public { "pub " } else { "" };
            writeln!(text, "{visibility}mod m{number} {{ {body}}}").expect("written");
        }
        for (place, export) in exports {
            if *place == 0 {
                writeln!(text, "{export}").expect("written");
            }
        }
        text
    }

    /// A `pub use` a generated library may write in a module at its root
    /// or one level below: by `crate::`, `self::` or `super::`, of a
    /// module, its inner module, an item or a glob of either, renamed or
    /// not.
    fn an_export() -> impl Strategy<Value = (usize, String)> {
        (
            0..4_usize,
            prop::sample::select(vec!["crate::", "self::", "super::"]),
            0..3_usize,
            prop::sample::select(vec!["", "inner::", "inner::J", "I0", "I1", "*", "inner::*"]),
            prop::option::of(prop::sample::select(vec!["A", "B", "I0"])),
        )
            .prop_map(|(place, prefix, module, rest, rename)| {
                let path = format!("{prefix}m{module}::{rest}");
                let path = path.trim_end_matches("::").to_owned();
                let rename = rename
                    .filter(|_| !path.ends_with('*'))
                    .map_or_default(|rename| format!(" as {rename}"));
                (place, format!("pub use {path}{rename};"))
            })
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-49. Technique: property, metamorphic against
        /// the port. Oracle: the port's reading of a second path -- a
        /// re-export of an item whose own module a caller reaches -- which
        /// the rule finds at least, over libraries of modules public and
        /// private, items, and re-exports of every form.
        #[test]
        fn every_library_the_port_found_a_second_path_in_is_found(
            modules in prop::collection::vec(
                (any::<bool>(), prop::option::of(any::<bool>()), 0..3_u8),
                3,
            ),
            exports in prop::collection::vec(an_export(), 0..5),
        ) {
            let text = written(&modules, &exports);
            let top = walked_library(&text);
            if port_finds(&top) {
                let found = library(&text);
                prop_assert!(
                    found.iter().any(|finding| finding.contains("public path")),
                    "{}\n{:?}",
                    text,
                    found
                );
            }
        }

        /// Verifies: REQ-CI-49. Technique: property. Oracle: specification
        /// -- a library each of whose items has one public path by
        /// construction, its own module's where that is public, one
        /// re-export where it is not, passes; a second re-export of any one
        /// of its items is found.
        #[test]
        fn one_path_an_item_passes_and_a_second_is_found(
            modules in prop::collection::vec((any::<bool>(), 1..3_u8), 1..4),
            site in any::<prop::sample::Index>(),
            twice in any::<prop::sample::Index>(),
        ) {
            let shape: Vec<(bool, Option<bool>, u8)> =
                modules.iter().map(|(public, items)| (*public, None, *items)).collect();
            let mut exports = Vec::new();
            let public: Vec<usize> = modules
                .iter()
                .enumerate()
                .filter(|(_, (public, _))| *public)
                .map(|(number, _)| number + 1)
                .collect();
            let mut items = Vec::new();
            for (number, (is_public, count)) in modules.iter().enumerate() {
                for item in 0..*count {
                    items.push((number, item));
                    if !is_public {
                        // One re-export, at the root or in a public module,
                        // under a name of its own.
                        let sites: Vec<usize> = std::iter::once(0).chain(public.iter().copied()).collect();
                        let place = sites[site.index(sites.len())];
                        exports.push((place, format!("pub use crate::m{number}::I{item} as R{number}x{item};")));
                    }
                }
            }
            let text = written(&shape, &exports);
            prop_assert_eq!(library(&text), Vec::<String>::new(), "{}", text);
            let (number, item) = items[twice.index(items.len())];
            exports.push((0, format!("pub use crate::m{number}::I{item} as Second;")));
            let text = written(&shape, &exports);
            prop_assert_eq!(library(&text).len(), 1, "{}", text);
        }
    }
}
