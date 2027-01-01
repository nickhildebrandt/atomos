// SPDX-License-Identifier: Apache-2.0

//! §5d rules 5 and 13, the crates' documentation in their code: every
//! source file says what it holds, and every item visible beyond its module
//! what it is.
//!
//! [`MODULE_DOCS`] (§5d rule 5): every Rust file of a crate's `src/` opens
//! with its `//!` -- after the SPDX line and the plain comments beneath it,
//! an adopted file's provenance, and before any code: its first token is
//! the `//!`'s. `missing_docs` cannot see this: it asks for a module's doc
//! only where the module is exported. A file another `include!`s by its
//! path, where rustc refuses an inner doc, says what it holds in a plain
//! `// ` comment after its first line and before its code instead, and is
//! held to that. The includes are read from every Rust file of the crates,
//! a build script's and a test's too, each path from the including file's
//! directory. The first line is the SPDX line's, which the licence headers'
//! check holds.
//!
//! [`ITEM_DOCS`] (§5d rule 13): every item of a crate's `src/` that is
//! visible beyond its module -- `pub`, `pub(crate)`, `pub(super)`,
//! `pub(in ..)`, but `pub(self)` -- carries a doc, a `///` or a `#[doc =
//! ..]`: a function, a struct, an enum, a union, a trait, a type, a const, a
//! static, an inline module (whose `//!` inside counts), and each of them
//! an inherent `impl` or an `extern` block holds; and a `macro_rules!` its
//! file re-exports with a `pub(..) use` or marks `#[macro_export]`, at any
//! visibility. `missing_docs` holds only what a crate exports, and
//! clippy's `missing_docs_in_private_items` every private item too; no lint
//! draws the line at the module, so this does. A field is no item, a `mod
//! name;` is [`MODULE_DOCS`]'s, and the tests -- an item under `#[test]` or
//! `#[cfg(test)]`, and all it holds -- are none of it.
//!
//! [`MODULE_DOCS`] reads a file's tokens, as the compiler lexes them, read
//! flat ([`crate::flat`]), with its text; [`ITEM_DOCS`] its syntax tree.
//! The ported shell checks read the text with its comments and literals blanked by regular expressions, and
//! the rules differ where the text was not the code: `check_module_docs`
//! took a block comment above the `//!` for code, read only an `include!`
//! that began its line, and skipped the first line whatever it held, where
//! a `//!` on it is read; `check_item_docs` read an item only where it began
//! its line -- never after an attribute on the same line, `#[must_use] pub
//! fn` --, read a `#[doc(hidden)]` as a doc, which says nothing, held an
//! item under `#[cfg(test)]` outside a test module, and read the lines of a
//! macro's body without a `$` as items, which are none until the macro
//! expands them. An item a macro writes is the macro's to document, and not
//! read. Where they cannot read, they say so: a file that does not lex or
//! parse, a symbolic link among the crates' files, and a tree with no Rust
//! of the crates at all, which is no pass.

use std::collections::BTreeSet;

use syn::visit::Visit;

use crate::flat::{Stream, Token};
use crate::secrets::is_tests;
use crate::syntax::{self, is_punct, is_rust, is_test, lexed, place, within_crate};
use crate::unsafety::{links, streams, unread};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The id of [`MODULE_DOCS`] (decision 0279).
const MODULE_ID: &str = "C-RUSTDOC-1";

/// The id of [`ITEM_DOCS`] (decision 0279).
const ITEM_ID: &str = "C-RUSTDOC-2";

/// The crates the rules read.
const PLACES: &[&str] = &["crates/"];

/// What a file of `src/` without its `//!` is told.
const UNSAID: &str = "has no //! after its SPDX line: say, in a //! after the SPDX line and \
                      before any code, what the file holds and why it is a module of its own";

/// What a file another includes, which says what it holds in no plain
/// comment or in an inner doc, is told.
const INCLUDED: &str = "is included with include! and says what it holds in no plain comment: \
                        write it as a // comment after the SPDX line, since rustc refuses an \
                        inner doc in an included file";

/// §5d rule 5.
pub(crate) const MODULE_DOCS: Rule = Rule {
    id: MODULE_ID,
    statement: "every file of a crate's src/ opens with its //!, or, included, with a plain comment",
    verifies: &["REQ-CI-37"],
    // Positive (decision 0279; measurement 0182 classes the check so):
    // every source file says what it holds.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::Tree,
    places: PLACES,
    reads: Reads::Tokens,
    check: module_docs,
    breakers: Cases::of(&[
        Breaker {
            name: "a file of src without its //!",
            files: &[(
                "crates/atomos-a/src/plan.rs",
                "// SPDX-License-Identifier: Apache-2.0\n\nuse std::fs;\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/plan.rs",
                line: 0,
                says: "has no //! after its SPDX line",
            }]),
        },
        Breaker {
            name: "an inner attribute before the //!",
            files: &[(
                "crates/atomos-a/src/lib.rs",
                "// SPDX-License-Identifier: Apache-2.0\n\n#![forbid(unsafe_code)]\n//! A crate.\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 0,
                says: "has no //! after its SPDX line",
            }]),
        },
        Breaker {
            name: "an outer doc, and an inner doc attribute, in the //!'s place",
            files: &[
                (
                    "crates/atomos-a/src/plan.rs",
                    "// SPDX-License-Identifier: Apache-2.0\n\n/// A function.\nfn f() {}\n",
                ),
                (
                    "crates/atomos-a/src/run.rs",
                    "// SPDX-License-Identifier: Apache-2.0\n\n#![doc = \"Runs.\"]\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-a/src/plan.rs",
                    line: 0,
                    says: "has no //! after its SPDX line",
                },
                Expected {
                    path: "crates/atomos-a/src/run.rs",
                    line: 0,
                    says: "has no //! after its SPDX line",
                },
            ]),
        },
        Breaker {
            name: "a file of nothing but its SPDX line",
            files: &[(
                "crates/atomos-a/src/plan.rs",
                "// SPDX-License-Identifier: Apache-2.0\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/plan.rs",
                line: 0,
                says: "has no //! after its SPDX line",
            }]),
        },
        Breaker {
            name: "an included file with an inner doc",
            files: &[
                (
                    "crates/atomos-a/src/lib.rs",
                    "// SPDX-License-Identifier: Apache-2.0\n\n//! A crate.\n\n\
                     mod reach { include!(\"reach.rs\"); }\n",
                ),
                (
                    "crates/atomos-a/src/reach.rs",
                    "// SPDX-License-Identifier: Apache-2.0\n\n//! Reaches.\nfn f() {}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/reach.rs",
                line: 0,
                says: "is included with include! and says what it holds in no plain comment",
            }]),
        },
        Breaker {
            name: "a file a build script and a test include that says nothing",
            files: &[
                (
                    "crates/atomos-a/build.rs",
                    "fn main() {}\ninclude!(\"src/reach.rs\");\n",
                ),
                (
                    "crates/atomos-a/tests/reach.rs",
                    "mod reach { include!(\"../src/./reach.rs\",); }\n",
                ),
                (
                    "crates/atomos-a/src/reach.rs",
                    "// SPDX-License-Identifier: Apache-2.0\n//\n///Reaches.\nfn f() {}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/reach.rs",
                line: 0,
                says: "is included with include! and says what it holds in no plain comment",
            }]),
        },
        Breaker {
            name: "a Rust file that does not lex",
            files: &[("crates/atomos-a/tests/plan.rs", "fn f() { \"open }")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/tests/plan.rs",
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
        Breaker {
            name: "a symbolic link to a Rust file",
            files: &[("crates/atomos-a/build.rs", "fn main() {}")],
            links: &["crates/atomos-a/src/linked.rs"],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/linked.rs",
                line: 0,
                says: "is a symbolic link",
            }]),
        },
        Breaker {
            name: "no Rust file of the crates to read",
            files: &[("crates/atomos-a/Cargo.toml", "[package]\n")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/",
                line: 0,
                says: "holds no Rust file to read",
            }]),
        },
    ]),
    passers: Cases::of(&[
        Case {
            name: "files that open with their //!, after the SPDX line and a provenance",
            files: &[
                (
                    "crates/atomos-a/src/lib.rs",
                    "// SPDX-License-Identifier: Apache-2.0\n\n//! A crate.\n\n\
                     #![forbid(unsafe_code)]\nmod reach;\n",
                ),
                (
                    "crates/atomos-a/src/adopted.rs",
                    "// SPDX-License-Identifier: MIT\n// Adopted from a crate, 2026-12-20.\n//\n\
                     /* Its own header. */\n//! What it holds.\nfn f() {}\n",
                ),
                (
                    "crates/atomos-a/src/bom.rs",
                    "\u{feff}// SPDX-License-Identifier: Apache-2.0\n//! Its own.\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "an included file that says what it holds in a plain comment",
            files: &[
                (
                    "crates/atomos-a/src/lib.rs",
                    "// SPDX-License-Identifier: Apache-2.0\n\n//! A crate.\n\n\
                     mod reach { include!(\"reach.rs\"); }\n\
                     include!(concat!(env!(\"OUT_DIR\"), \"/epochs.rs\"));\n",
                ),
                (
                    "crates/atomos-a/src/reach.rs",
                    "// SPDX-License-Identifier: Apache-2.0\n\n// Which modules a module \
                     reaches, included by the crate and its build script.\n\nfn f() {}\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "files outside src, which need none",
            files: &[
                ("crates/atomos-a/build.rs", "fn main() {}\n"),
                ("crates/atomos-a/tests/plan.rs", "use atomos_a as _;\n"),
                ("crates/atomos-a/data/plan.txt", "plan\n"),
            ],
            links: &[],
        },
    ]),
};

/// §5d rule 13.
pub(crate) const ITEM_DOCS: Rule = Rule {
    id: ITEM_ID,
    statement: "every item of a crate's src/ visible beyond its module carries a doc",
    verifies: &["REQ-CI-35"],
    // Positive (decision 0279; measurement 0182 classes the check so):
    // every item a caller beyond its module reaches says what it is.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::File {
        kinds: &["rs"],
        context: &[],
    },
    places: PLACES,
    reads: Reads::Rust,
    check: item_docs,
    breakers: Cases::of(&[
        Breaker {
            name: "a public function without its doc",
            files: &[("crates/atomos-a/src/plan.rs", "pub fn plan() {}\n")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/plan.rs",
                line: 1,
                says: "has no /// on fn plan",
            }]),
        },
        Breaker {
            name: "an item after an attribute on its line",
            files: &[(
                "crates/atomos-a/src/plan.rs",
                "#[derive(Debug)] pub(crate) struct Plan;\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/plan.rs",
                line: 1,
                says: "has no /// on struct Plan",
            }]),
        },
        Breaker {
            name: "every kind of item, each at a visibility beyond its module",
            files: &[(
                "crates/atomos-a/src/plan.rs",
                "pub(super) enum E { A }\npub(in crate::a) union U { a: u8 }\n\
                 pub(crate) trait T {}\npub type A = u8;\npub const C: u8 = 0;\n\
                 pub static S: u8 = 0;\npub unsafe extern \"C\" fn x() {}\n\
                 pub(crate) mod m {}\n",
            )],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-a/src/plan.rs",
                    line: 1,
                    says: "has no /// on enum E",
                },
                Expected {
                    path: "crates/atomos-a/src/plan.rs",
                    line: 2,
                    says: "has no /// on union U",
                },
                Expected {
                    path: "crates/atomos-a/src/plan.rs",
                    line: 3,
                    says: "has no /// on trait T",
                },
                Expected {
                    path: "crates/atomos-a/src/plan.rs",
                    line: 4,
                    says: "has no /// on type A",
                },
                Expected {
                    path: "crates/atomos-a/src/plan.rs",
                    line: 5,
                    says: "has no /// on const C",
                },
                Expected {
                    path: "crates/atomos-a/src/plan.rs",
                    line: 6,
                    says: "has no /// on static S",
                },
                Expected {
                    path: "crates/atomos-a/src/plan.rs",
                    line: 7,
                    says: "has no /// on fn x",
                },
                Expected {
                    path: "crates/atomos-a/src/plan.rs",
                    line: 8,
                    says: "has no /// on mod m",
                },
            ]),
        },
        Breaker {
            name: "the items an inherent impl and an extern block hold",
            files: &[(
                "crates/atomos-a/src/plan.rs",
                "/// A plan.\npub struct Plan;\n\
                 impl Plan { pub fn new() -> Self { Self } pub(crate) const N: u8 = 0; }\n\
                 unsafe extern \"C\" { pub fn getpid() -> i32; pub static errno: i32; }\n",
            )],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-a/src/plan.rs",
                    line: 3,
                    says: "has no /// on fn new",
                },
                Expected {
                    path: "crates/atomos-a/src/plan.rs",
                    line: 3,
                    says: "has no /// on const N",
                },
                Expected {
                    path: "crates/atomos-a/src/plan.rs",
                    line: 4,
                    says: "has no /// on fn getpid",
                },
                Expected {
                    path: "crates/atomos-a/src/plan.rs",
                    line: 4,
                    says: "has no /// on static errno",
                },
            ]),
        },
        Breaker {
            name: "an exported macro, and one its file re-exports",
            files: &[(
                "crates/atomos-a/src/plan.rs",
                "#[macro_export]\nmacro_rules! said { () => {} }\n\
                 macro_rules! named { () => {} }\npub(crate) use named;\n",
            )],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-a/src/plan.rs",
                    line: 2,
                    says: "has no /// on macro said",
                },
                Expected {
                    path: "crates/atomos-a/src/plan.rs",
                    line: 3,
                    says: "has no /// on macro named",
                },
            ]),
        },
        Breaker {
            name: "a doc that hides the item, and a doc a cfg_attr applies",
            files: &[(
                "crates/atomos-a/src/plan.rs",
                "#[doc(hidden)]\npub fn plan() {}\n#[cfg_attr(doc, doc = \"Runs.\")]\npub fn run() {}\n",
            )],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-a/src/plan.rs",
                    line: 2,
                    says: "has no /// on fn plan",
                },
                Expected {
                    path: "crates/atomos-a/src/plan.rs",
                    line: 4,
                    says: "has no /// on fn run",
                },
            ]),
        },
        Breaker {
            name: "items in a function's body and in code outside the tests",
            files: &[(
                "crates/atomos-a/src/plan.rs",
                "fn f() { pub struct Inner; }\n#[cfg(not(test))]\nmod m { pub fn g() {} }\n",
            )],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-a/src/plan.rs",
                    line: 1,
                    says: "has no /// on struct Inner",
                },
                Expected {
                    path: "crates/atomos-a/src/plan.rs",
                    line: 3,
                    says: "has no /// on fn g",
                },
            ]),
        },
        Breaker {
            name: "a Rust file that does not parse",
            files: &[("crates/atomos-a/src/plan.rs", "pub fn {")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/plan.rs",
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
        Breaker {
            name: "a symbolic link to a Rust file",
            files: &[("crates/atomos-a/build.rs", "fn main() {}")],
            links: &["crates/atomos-a/src/linked.rs"],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/linked.rs",
                line: 0,
                says: "is a symbolic link",
            }]),
        },
        Breaker {
            name: "no Rust file of the crates to read",
            files: &[("crates/atomos-a/Cargo.toml", "[package]\n")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/",
                line: 0,
                says: "holds no Rust file to read",
            }]),
        },
    ]),
    passers: Cases::of(&[
        Case {
            name: "items documented in every way",
            files: &[(
                "crates/atomos-a/src/plan.rs",
                "/// A plan.\n#[derive(Debug)]\npub struct Plan { pub steps: u8 }\n\
                 #[must_use]\n/** Runs. */\npub fn run() {}\n#[doc = \"A kind.\"]\npub enum Kind { A }\n\
                 pub mod inner {\n    //! What it holds.\n}\n\
                 #[doc = include_str!(\"plan.md\")]\npub(crate) const N: u8 = 0;\n\
                 /// Said.\n#[macro_export]\nmacro_rules! said { () => {} }\n",
            )],
            links: &[],
        },
        Case {
            name: "what is no item visible beyond its module",
            files: &[(
                "crates/atomos-a/src/plan.rs",
                "fn private() {}\npub(self) fn own() {}\npub(in self) struct Own;\nmod reach;\n\
                 use std::io;\npub use std::fs;\npub(crate) use crate::reach::{Reach as R, *};\n\
                 struct S { pub x: u8 }\n/// A trait.\npub trait T { fn f(); }\n\
                 impl T for S { fn f() {} }\nimpl S { fn g() {} m!(); }\n\
                 macro_rules! inner { () => {} }\nthread_local! { pub static X: u8 = 0; }\n\
                 extern \"C\" { fn getpid() -> i32; m!(); }\n",
            )],
            links: &[],
        },
        Case {
            name: "the tests, and files outside src",
            files: &[
                (
                    "crates/atomos-a/src/plan.rs",
                    "#[cfg(test)]\nmod tests { pub fn helper() {} }\n\
                     #[cfg(test)]\npub(crate) fn fixture() {}\n#[test]\nfn plan() { pub struct S; }\n\
                     #[cfg(test)]\nimpl S { pub fn new() {} }\n\
                     /// S.\npub struct S;\nimpl S { #[cfg(test)] pub fn made() {} }\n",
                ),
                ("crates/atomos-a/tests/plan.rs", "pub fn helper() {}\n"),
                ("crates/atomos-a/build.rs", "pub fn main() {}\n"),
            ],
            links: &[],
        },
    ]),
};

/// A place that breaks a rule in a file: its line, its column, and what is
/// wrong there.
type Place = (usize, usize, String);

/// `path`'s directory joined with `included`, a path an `include!` names,
/// `.` and `..` resolved: the file it includes, from the repository's root.
fn resolved(path: &str, included: &str) -> String {
    let mut parts: Vec<&str> = path.split('/').collect();
    parts.pop();
    for part in included.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            _ => parts.push(part),
        }
    }
    parts.join("/")
}

/// The paths `tokens`, a file's, include with `include!("..")`: each a
/// literal text, read from the file's directory.
fn includes(path: &str, tokens: Stream<'_>, into: &mut BTreeSet<String>) {
    for stream in streams(tokens) {
        for at in 0..stream.len() {
            if let Token::Ident(word) = &stream[at]
                && word == "include"
                && is_punct(stream.get(at + 1), '!')
                && let Some(Token::Group(arguments)) = stream.get(at + 2)
                // Its first argument, one string literal and nothing else.
                && let [Token::Literal(included)] = arguments
                    .stream()
                    .into_iter()
                    .take_while(|token| !is_punct(Some(token), ','))
                    .collect::<Vec<_>>()
                    .as_slice()
                && let Some(included) = included.value()
            {
                into.insert(resolved(path, included));
            }
        }
    }
}

/// What a file of `src/`, of `text` and `tokens`, breaks of §5d rule 5,
/// where it is `included` or not.
fn opened(text: &str, tokens: Stream<'_>, included: bool) -> Option<&'static str> {
    let first = tokens.into_iter().next();
    let inner = first.as_ref().is_some_and(|token| {
        is_punct(Some(token), '#')
            && text
                .get(token.span().byte_range().start..)
                .is_some_and(|from| from.starts_with("//!"))
    });
    if !included {
        return (!inner).then_some(UNSAID);
    }
    // The lines after the first and before the code: one of them a plain
    // comment that says what the file holds.
    let code = first.map_or(usize::MAX, |token| place(token.span()).0);
    let said = text
        .split('\n')
        .enumerate()
        .skip(1)
        .take_while(|(index, _)| index + 1 < code)
        .any(|(_, line)| line.trim().starts_with("// "));
    (inner || !said).then_some(INCLUDED)
}

/// Every file of a crate's `src/` that does not open with its `//!`, or,
/// included, with its plain comment.
fn module_docs(tree: &Tree) -> Vec<Finding> {
    let mut findings = links(tree, PLACES, MODULE_ID);
    findings.extend(unread(tree, MODULE_ID));
    let mut read = Vec::new();
    let mut included = BTreeSet::new();
    for (path, bytes) in tree.under(PLACES) {
        if !is_rust(path) {
            continue;
        }
        match lexed(path, bytes, MODULE_ID) {
            Err(unlexed) => findings.push(unlexed),
            Ok((text, tokens)) => {
                includes(path, tokens.stream(), &mut included);
                read.push((path, text, tokens));
            }
        }
    }
    for (path, text, tokens) in read {
        if !within_crate(path).starts_with("src/") {
            continue;
        }
        if let Some(message) = opened(text, tokens.stream(), included.contains(path)) {
            findings.push(Finding {
                path: path.to_owned(),
                line: 0,
                column: 0,
                rule: MODULE_ID,
                message: message.to_owned(),
            });
        }
    }
    findings
}

/// Whether `visibility` reaches beyond its module: any but the inherited
/// and `pub(self)`.
fn is_beyond(visibility: &syn::Visibility) -> bool {
    match visibility {
        syn::Visibility::Public(_) => true,
        syn::Visibility::Restricted(restricted) => !restricted.path.is_ident("self"),
        syn::Visibility::Inherited => false,
    }
}

/// Whether `attributes` document what they are on: a `doc = ..`, written
/// as a `///`, a `/** */`, a `//!` inside or as the attribute.
fn is_documented(attributes: &[syn::Attribute]) -> bool {
    attributes
        .iter()
        .any(|attribute| matches!(&attribute.meta, syn::Meta::NameValue(pair) if pair.path.is_ident("doc")))
}

/// The names a file's `pub(..) use`s give, at any visibility beyond the
/// module: what a `macro_rules!` of the same name is re-exported by.
#[derive(Debug, Default)]
struct Exported {
    /// The names.
    names: BTreeSet<String>,
}

impl Exported {
    /// The last names of `tree`, a `use`'s: each name, the name a rename
    /// gives a new one for, and each of a group's.
    fn named(&mut self, tree: &syn::UseTree) {
        match tree {
            syn::UseTree::Path(path) => self.named(&path.tree),
            syn::UseTree::Name(name) => {
                self.names.insert(name.ident.to_string());
            }
            syn::UseTree::Rename(rename) => {
                self.names.insert(rename.ident.to_string());
            }
            syn::UseTree::Group(group) => group.items.iter().for_each(|tree| self.named(tree)),
            syn::UseTree::Glob(_) => {}
        }
    }
}

impl<'ast> Visit<'ast> for Exported {
    fn visit_item_use(&mut self, item: &'ast syn::ItemUse) {
        if is_beyond(&item.vis) {
            self.named(&item.tree);
        }
    }
}

/// The items of a file visible beyond their modules without a doc, read.
struct Undocumented {
    /// The names the file's `use`s re-export ([`Exported`]).
    exported: BTreeSet<String>,
    /// The places that break the rule.
    places: Vec<Place>,
}

impl Undocumented {
    /// The item `kind` named `name`, of `attributes`, judged where it is
    /// visible beyond its module.
    fn judge(
        &mut self,
        kind: &str,
        name: &syn::Ident,
        attributes: &[syn::Attribute],
        beyond: bool,
    ) {
        if beyond && !is_documented(attributes) {
            let (line, column) = place(name.span());
            self.places.push((
                line,
                column,
                format!(
                    "has no /// on {kind} {name}, which is visible beyond its module: say in a /// \
                     what it is or does, and why a caller beyond the module needs it"
                ),
            ));
        }
    }
}

impl<'ast> Visit<'ast> for Undocumented {
    fn visit_item(&mut self, item: &'ast syn::Item) {
        if is_tests(item) {
            return;
        }
        let judged = match item {
            syn::Item::Const(item) => {
                Some(("const", &item.ident, &item.attrs, is_beyond(&item.vis)))
            }
            syn::Item::Enum(item) => Some(("enum", &item.ident, &item.attrs, is_beyond(&item.vis))),
            syn::Item::Fn(item) => Some(("fn", &item.sig.ident, &item.attrs, is_beyond(&item.vis))),
            syn::Item::Mod(item) => Some((
                "mod",
                &item.ident,
                &item.attrs,
                item.content.is_some() && is_beyond(&item.vis),
            )),
            syn::Item::Static(item) => {
                Some(("static", &item.ident, &item.attrs, is_beyond(&item.vis)))
            }
            syn::Item::Struct(item) => {
                Some(("struct", &item.ident, &item.attrs, is_beyond(&item.vis)))
            }
            syn::Item::Trait(item) => {
                Some(("trait", &item.ident, &item.attrs, is_beyond(&item.vis)))
            }
            syn::Item::Type(item) => Some(("type", &item.ident, &item.attrs, is_beyond(&item.vis))),
            syn::Item::Union(item) => {
                Some(("union", &item.ident, &item.attrs, is_beyond(&item.vis)))
            }
            syn::Item::Macro(syn::ItemMacro {
                attrs,
                ident: Some(ident),
                mac,
                ..
            }) if mac.path.is_ident("macro_rules") => {
                let exported = self.exported.contains(&ident.to_string())
                    || attrs
                        .iter()
                        .any(|attribute| attribute.path().is_ident("macro_export"));
                Some(("macro", ident, attrs, exported))
            }
            _ => None,
        };
        if let Some((kind, name, attributes, beyond)) = judged {
            self.judge(kind, name, attributes, beyond);
        }
        syn::visit::visit_item(self, item);
    }

    fn visit_impl_item(&mut self, item: &'ast syn::ImplItem) {
        let (kind, name, attributes, visibility) = match item {
            syn::ImplItem::Const(item) => ("const", &item.ident, &item.attrs, &item.vis),
            syn::ImplItem::Fn(item) => ("fn", &item.sig.ident, &item.attrs, &item.vis),
            syn::ImplItem::Type(item) => ("type", &item.ident, &item.attrs, &item.vis),
            _ => return,
        };
        if is_test(attributes) {
            return;
        }
        self.judge(kind, name, attributes, is_beyond(visibility));
        syn::visit::visit_impl_item(self, item);
    }

    fn visit_foreign_item(&mut self, item: &'ast syn::ForeignItem) {
        let (kind, name, attributes, visibility) = match item {
            syn::ForeignItem::Fn(item) => ("fn", &item.sig.ident, &item.attrs, &item.vis),
            syn::ForeignItem::Static(item) => ("static", &item.ident, &item.attrs, &item.vis),
            syn::ForeignItem::Type(item) => ("type", &item.ident, &item.attrs, &item.vis),
            _ => return,
        };
        self.judge(kind, name, attributes, is_beyond(visibility));
    }
}

/// Every item of a crate's `src/` visible beyond its module without a doc.
fn item_docs(tree: &Tree) -> Vec<Finding> {
    let mut findings = links(tree, PLACES, ITEM_ID);
    findings.extend(unread(tree, ITEM_ID));
    for (path, bytes) in tree.under(PLACES) {
        if !is_rust(path) || !within_crate(path).starts_with("src/") {
            continue;
        }
        match syntax::read(path, bytes, ITEM_ID) {
            Err(unparsed) => findings.push(unparsed),
            Ok(file) => {
                let mut exported = Exported::default();
                exported.visit_file(&file);
                let mut reader = Undocumented {
                    exported: exported.names,
                    places: Vec::new(),
                };
                reader.visit_file(&file);
                findings.extend(
                    reader
                        .places
                        .into_iter()
                        .map(|(line, column, message)| Finding {
                            path: path.to_owned(),
                            line,
                            column,
                            rule: ITEM_ID,
                            message,
                        }),
                );
            }
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::{ITEM_DOCS, MODULE_DOCS, resolved};
    use crate::{Rule, Tree};

    /// What `rule` finds in a tree of `files`, said as the driver says it.
    fn found(rule: &Rule, files: &[(&str, &str)]) -> Vec<String> {
        let mut tree = Tree::new();
        for (path, text) in files {
            tree.insert(*path, *text);
        }
        let mut found: Vec<String> = (rule.check)(&tree)
            .iter()
            .map(ToString::to_string)
            .collect();
        found.sort();
        found
    }

    /// What each breaker of each rule is found for: its name, and how each
    /// of its findings' messages starts.
    const FOUND_FOR: &[(&str, &str)] = &[
        (
            "a file of src without its //!",
            "has no //! after its SPDX line",
        ),
        (
            "an inner attribute before the //!",
            "has no //! after its SPDX line",
        ),
        (
            "an outer doc, and an inner doc attribute, in the //!'s place",
            "has no //! after its SPDX line",
        ),
        (
            "a file of nothing but its SPDX line",
            "has no //! after its SPDX line",
        ),
        (
            "an included file with an inner doc",
            "is included with include! and says what it holds in no plain comment",
        ),
        (
            "a file a build script and a test include that says nothing",
            "is included with include! and says what it holds in no plain comment",
        ),
        (
            "a Rust file that does not lex",
            "is no Rust the rule can read",
        ),
        ("a symbolic link to a Rust file", "is a symbolic link"),
        (
            "no Rust file of the crates to read",
            "holds no Rust file to read",
        ),
        ("a public function without its doc", "has no /// on fn plan"),
        (
            "an item after an attribute on its line",
            "has no /// on struct Plan",
        ),
        (
            "every kind of item, each at a visibility beyond its module",
            "has no /// on ",
        ),
        (
            "the items an inherent impl and an extern block hold",
            "has no /// on ",
        ),
        (
            "an exported macro, and one its file re-exports",
            "has no /// on macro ",
        ),
        (
            "a doc that hides the item, and a doc a cfg_attr applies",
            "has no /// on fn ",
        ),
        (
            "items in a function's body and in code outside the tests",
            "has no /// on ",
        ),
        (
            "a Rust file that does not parse",
            "is no Rust the rule can read",
        ),
        ("a symbolic link to a Rust file", "is a symbolic link"),
        (
            "no Rust file of the crates to read",
            "holds no Rust file to read",
        ),
    ];

    /// Verifies: REQ-CI-35, REQ-CI-37. Technique: partition. Oracle:
    /// specification.
    /// Each breaker of each rule -- a class of what §5d rules 5 and 13
    /// refuse -- is found for what it breaks, and not for being unread.
    #[test]
    fn each_breaker_is_found_for_what_it_breaks_not_for_being_unread() {
        let breakers: Vec<_> = [MODULE_DOCS, ITEM_DOCS]
            .iter()
            .flat_map(|rule| {
                rule.breakers
                    .all()
                    .iter()
                    .map(move |breaker| (rule, breaker))
            })
            .collect();
        assert_eq!(breakers.len(), FOUND_FOR.len());
        for ((rule, breaker), (name, starts)) in breakers.into_iter().zip(FOUND_FOR) {
            assert_eq!(breaker.name, *name);
            let found = (rule.check)(&breaker.tree());
            assert!(
                !found.is_empty()
                    && found
                        .iter()
                        .all(|finding| finding.message.starts_with(starts)),
                "{name}: {found:?}"
            );
        }
    }

    /// Verifies: REQ-CI-37. Technique: partition. Oracle: specification.
    /// A file is found as a whole, and told what to write; an included one
    /// for its own form, wherever it is included from.
    #[test]
    fn a_file_without_its_module_doc_is_found_as_a_whole() {
        assert_eq!(
            found(
                &MODULE_DOCS,
                &MODULE_DOCS.breakers.all()[0]
                    .files
                    .iter()
                    .copied()
                    .chain(MODULE_DOCS.breakers.all()[5].files.iter().copied())
                    .collect::<Vec<_>>()
            ),
            [
                "crates/atomos-a/src/plan.rs:0:0: has no //! after its SPDX line: say, in a //! \
                 after the SPDX line and before any code, what the file holds and why it is a \
                 module of its own (C-RUSTDOC-1)",
                "crates/atomos-a/src/reach.rs:0:0: is included with include! and says what it \
                 holds in no plain comment: write it as a // comment after the SPDX line, since \
                 rustc refuses an inner doc in an included file (C-RUSTDOC-1)",
            ]
        );
        // A comment on the first line, the SPDX line's place, says nothing
        // of what an included file holds; one after its code says it too
        // late.
        let included = |text: &'static str| {
            found(
                &MODULE_DOCS,
                &[
                    (
                        "crates/atomos-a/src/lib.rs",
                        "//! A crate.\nmod a { include!(\"a.rs\"); }\n",
                    ),
                    ("crates/atomos-a/src/a.rs", text),
                ],
            )
            .len()
        };
        assert_eq!(included("// What it holds.\nfn f() {}\n"), 1);
        assert_eq!(included("// SPDX\nfn f() {}\n// What it holds.\n"), 1);
        assert_eq!(included("// SPDX\n// What it holds.\n"), 0);
        assert_eq!(included("// SPDX\n//No space.\nfn f() {}\n"), 1);
    }

    /// Verifies: REQ-CI-35. Technique: partition. Oracle: specification.
    /// An undocumented item is found at its name, its kind and name said;
    /// each kind of item, at each visibility beyond its module, once.
    #[test]
    fn an_undocumented_item_is_found_at_its_name_by_its_kind() {
        let said = |case: usize| found(&ITEM_DOCS, ITEM_DOCS.breakers.all()[case].files);
        assert_eq!(
            said(1),
            [
                "crates/atomos-a/src/plan.rs:1:36: has no /// on struct Plan, which is visible \
              beyond its module: say in a /// what it is or does, and why a caller beyond the \
              module needs it (C-RUSTDOC-2)"
            ]
        );
        let kinds = |case: usize| -> Vec<String> {
            said(case)
                .iter()
                .map(|finding| {
                    let after = finding.split("has no /// on ").nth(1).expect("an item's");
                    after
                        .split(',')
                        .next()
                        .expect("its kind and name")
                        .to_owned()
                })
                .collect()
        };
        assert_eq!(
            kinds(2),
            [
                "enum E", "union U", "trait T", "type A", "const C", "static S", "fn x", "mod m"
            ]
        );
        assert_eq!(kinds(3), ["fn new", "const N", "fn getpid", "static errno"]);
        assert_eq!(kinds(4), ["macro said", "macro named"]);
        assert_eq!(kinds(5), ["fn plan", "fn run"]);
        assert_eq!(kinds(6), ["struct Inner", "fn g"]);
        // An extern block's type, and an inherent impl's.
        let mut tree = Tree::new();
        tree.insert(
            "crates/atomos-a/src/plan.rs",
            "unsafe extern \"C\" { pub type Opaque; }\n/// S.\npub struct S;\nimpl S { pub type T = u8; }\n",
        );
        let found: Vec<String> = (ITEM_DOCS.check)(&tree)
            .into_iter()
            .map(|finding| finding.message)
            .collect();
        assert_eq!(found.len(), 2, "{found:?}");
        assert!(
            found[0].starts_with("has no /// on type Opaque"),
            "{found:?}"
        );
        assert!(found[1].starts_with("has no /// on type T"), "{found:?}");
    }

    /// Verifies: REQ-CI-37. Technique: partition. Oracle: specification.
    /// An `include!`'s path is the compiler's: from the including file's
    /// directory, `.`, `..` and an empty segment resolved.
    #[test]
    fn an_included_path_is_resolved_from_the_including_file_s_directory() {
        assert_eq!(
            resolved("crates/a/src/lib.rs", "reach.rs"),
            "crates/a/src/reach.rs"
        );
        assert_eq!(
            resolved("crates/a/build.rs", "src/reach.rs"),
            "crates/a/src/reach.rs"
        );
        assert_eq!(
            resolved("crates/a/tests/t.rs", "../src/./reach.rs"),
            "crates/a/src/reach.rs"
        );
        assert_eq!(
            resolved("crates/a/src/lib.rs", "x//y.rs"),
            "crates/a/src/x/y.rs"
        );
    }
}
