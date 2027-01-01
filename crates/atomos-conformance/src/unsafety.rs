// SPDX-License-Identifier: Apache-2.0

//! §3: `unsafe` only in the binding crates' `raw` modules and the one
//! test-only module ([`TEST_ALLOWLIST`]), each use under a `// SAFETY:`
//! comment, the lint lifted exactly once on each, and every other crate
//! forbidding it.
//!
//! Every crate root -- a `src/lib.rs` or `src/main.rs` -- carries
//! `#![forbid(unsafe_code)]`, but the roots of the binding crates (§3's
//! table, decision 0422, read from [`crate::bindings`]; §15.1), which
//! carry `#![deny(unsafe_code)]`: `forbid` cannot be lifted from inside
//! the crate, and each holds one module that must lift it
//! (Q-004). `deny` can be lifted anywhere, so the strength `forbid` would
//! give is this rule's: the lint is lifted only on the allowed sites -- the
//! exceptions' `raw.rs`, or the `mod.rs` of a `raw/` directory -- and once
//! on each; `unsafe` is written only in the exceptions' modules, each use
//! under a block of `//` comments that holds a `// SAFETY:` one; and a lift
//! no `unsafe` uses, or an `unsafe` nothing lifts the lint for, is found
//! too.
//!
//! The rule reads a file's tokens, as the compiler lexes them: an `unsafe`
//! is the keyword, never the word in a comment or a string, and is seen
//! inside a macro's body; an attribute is read wherever it stands, a lift
//! counted per attribute -- `allow` or `expect`, alone or among other
//! lints, or under a `cfg_attr`. The ported shell stage read lines with
//! regular expressions instead, and differs where it read the text and not
//! the code: it counted the word in a string (`"is unsafe code"`) or in a
//! block comment, and a lift written in a comment; it lost an `unsafe` after
//! a `//` inside a string on its line, and one after a minus, `-unsafe {`,
//! which it took for a hyphen's; it took `#![forbid(unsafe_code)]` from a
//! comment's line or an inline module and refused it among other lints,
//! `#![forbid(unsafe_code, missing_docs)]`; and it counted two lifts on one
//! line as one. What it read of the `// SAFETY:` comments, which are no
//! tokens, it reads as it did: the lines directly above a use's.
//!
//! It reads the Rust of the workspace's crates and of the fuzz project's
//! targets, where all of the repository's is; the stage read `*.rs`
//! anywhere. Where it cannot read, it says so: a file that does not lex, a
//! symbolic link among the sources -- to a Rust file, to a directory of
//! them, or to any file a `#[path]` names -- which the compiler follows and
//! the rule does not, and a tree with no Rust of the crates at all, which
//! is no pass.

use std::collections::BTreeMap;

use crate::flat::{Delimiter, Spacing, Stream, Token};
use crate::syntax::{is_punct, is_rust, lexed, place};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-UNSAFE-1";

/// Where the repository's Rust is: the workspace's crates, and the fuzz
/// project's targets, every file its manifest builds.
const PLACES: &[&str] = crate::RUST_SOURCES;

/// Where `unsafe` may be written: each binding crate's `raw` module, a
/// file, or every file under a directory -- an entry ending in `/` --, as
/// the table of binding crates names it ([`crate::bindings::CRATES`],
/// decision 0422): the one list every stage that judges `unsafe` reads, so
/// that a crate granted there is granted here. The C library's crate
/// atomos-syscall-process holds part of atomos-syscall's exception, moved
/// there with its SAFETY comments unchanged (decision 0200), and atomos-pam
/// the part that links Linux-PAM (decision 0039, roadmap M4.131): each a row
/// of its own. Adding a crate there is a visible diff.
fn allowlist() -> &'static [String] {
    static LIST: std::sync::LazyLock<Vec<String>> = std::sync::LazyLock::new(|| {
        crate::bindings::CRATES
            .iter()
            .map(crate::bindings::BindingCrate::module)
            .collect()
    });
    &LIST
}

/// The one test-only exception (§3): atomos-wayland's differential test's
/// binding of libwayland-server, a module of that test's tree that loads
/// the library with `dlopen(3)` -- no dependency of a shipped crate (the
/// coordinator's grant of 2026-12-27 under the owner's D-20261227-1526-33;
/// roadmap M22.5). It lifts the lint in its own file, as a binding crate's
/// `raw` module does; it is of no crate's root, so no root of
/// [`deny_roots`] goes with it. Adding a path here is a visible diff.
pub(crate) const TEST_ALLOWLIST: &[&str] =
    &["crates/atomos-wayland/tests/wire_refusals/libwayland.rs"];

/// The crate roots that carry `deny` in place of `forbid`, the binding
/// crates' (the table's): a crate that holds a `raw` module cannot carry
/// `forbid` and still hold it, `forbid` being deliberately not liftable from
/// inside the crate (Q-004). This rule supplies the strength the attribute
/// would have had.
fn deny_roots() -> &'static [String] {
    static LIST: std::sync::LazyLock<Vec<String>> = std::sync::LazyLock::new(|| {
        crate::bindings::CRATES
            .iter()
            .map(crate::bindings::BindingCrate::root)
            .collect()
    });
    &LIST
}

/// The levels that lift a lint.
const LIFTS: &[&str] = &["allow", "expect"];

/// The characters a line's leading space is made of: the shell's
/// `[[:space:]]` within a line.
const SPACE: [char; 5] = [' ', '\t', '\u{b}', '\u{c}', '\r'];

/// What a root without `forbid` is told.
const UNFORBIDDEN: &str = "must carry #![forbid(unsafe_code)]: add it at the crate root; only the \
                           binding crates of \u{a7}3's table (decision 0422) are exempt, and they \
                           use deny";

/// What an exception's root without `deny` is told.
const UNDENIED: &str = "must carry #![deny(unsafe_code)] (Q-004)";

/// What a file that lifts the lint off the allowed sites is told.
const LIFTED_ELSEWHERE: &str = "lifts the unsafe lint (\u{a7}3 permits that only on the `raw` \
                                module of a binding crate of its table -- its raw.rs, or its \
                                raw/mod.rs --, decision 0422): a call into a C library belongs \
                                in the raw module of the crate that binds it, a system call in \
                                atomos-syscall's (or atomos-syscall-process's, beneath it), and \
                                the test-only binding of libwayland-server in atomos-wayland's \
                                tests/wire_refusals/libwayland.rs, not here";

/// What an `unsafe` outside the exceptions' modules is told.
const OUTSIDE: &str = "uses unsafe outside the binding crates' raw modules and the one test-only \
                       module (\u{a7}3, \u{a7}15)";

/// What an `unsafe` without a `// SAFETY:` comment above it is told.
const UNJUSTIFIED: &str = "unsafe without a preceding // SAFETY: comment: state the precondition, \
                           why it holds, and what happens if it is violated";

/// What the first `unsafe` is told where nothing lifts the lint.
const UNLIFTED: &str = "unsafe is used but nothing lifts the lint: the allowlisted module needs \
                        its justified #[allow(unsafe_code)]"; // the attribute named as §3 words it

/// What the first lift is told where no `unsafe` uses it.
const UNUSED: &str = "the unsafe lint is lifted but no unsafe code uses it: remove the allow; an \
                      exception that is not exercised is one nobody notices being used later";

/// What a symbolic link among the Rust is told.
const LINKED: &str = "is a symbolic link, which the compiler follows and the rule does not: what \
                      it points at would be compiled unread; write the file itself";

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "unsafe only in the binding crates' raw modules, each use under a // SAFETY: \
            comment, the lint lifted exactly once on each, every other crate root forbidding it \
            and the binding crates' denying it",
    verifies: &["REQ-CI-28", "C-EXCEPTIONS-1"],
    // A security invariant (measurement 0182): no unaudited unsafe code,
    // the property of §3 itself.
    class: Class::Security,
    set: Set::Unsafe,
    reach: Reach::Tree,
    places: PLACES,
    reads: Reads::Tokens,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a crate root without forbid",
            files: &[("crates/atomos-a/src/lib.rs", "pub fn f() {}")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 0,
                says: "must carry #![forbid(unsafe_code)]",
            }]),
        },
        Breaker {
            name: "an exception's root that forbids rather than denies",
            files: &[(
                "crates/atomos-graphics/src/lib.rs",
                "#![forbid(unsafe_code)]\nmod raw;",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-graphics/src/lib.rs",
                line: 0,
                says: "must carry #![deny(unsafe_code)]",
            }]),
        },
        Breaker {
            name: "unsafe outside the exceptions' modules",
            files: &[
                (
                    "crates/atomos-a/src/lib.rs",
                    "#![forbid(unsafe_code)]\n// SAFETY: none holds.\nfn f() { unsafe {} }",
                ),
                (
                    "crates/atomos-graphics/src/raw/mod.rs",
                    "#![allow(unsafe_code)]\n// SAFETY: it holds.\nunsafe fn g() {}",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 3,
                says: "uses unsafe outside the binding crates' raw modules and the one test-only module (\u{a7}3, \u{a7}15)",
            }]),
        },
        Breaker {
            name: "unsafe in a macro's body outside the exceptions' modules",
            files: &[
                (
                    "fuzz/targets/a.rs",
                    "// SAFETY: none holds.\nm! { unsafe { f() } }",
                ),
                (
                    "crates/atomos-graphics/src/raw/mod.rs",
                    "#![allow(unsafe_code)]\n// SAFETY: it holds.\nunsafe fn g() {}",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "fuzz/targets/a.rs",
                line: 2,
                says: "uses unsafe outside the binding crates' raw modules and the one test-only module (\u{a7}3, \u{a7}15)",
            }]),
        },
        Breaker {
            name: "unsafe without a SAFETY comment above it",
            files: &[(
                "crates/atomos-graphics/src/raw/mod.rs",
                "#![allow(unsafe_code)]\n// It holds.\nunsafe fn g() {}",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-graphics/src/raw/mod.rs",
                line: 3,
                says: "unsafe without a preceding // SAFETY: comment",
            }]),
        },
        Breaker {
            name: "a SAFETY comment parted from its use by a line of code",
            files: &[
                (
                    "crates/atomos-syscall/src/raw/io.rs",
                    "// SAFETY: it holds.\nconst A: u8 = 0;\nunsafe fn g() {}",
                ),
                (
                    "crates/atomos-syscall/src/raw/mod.rs",
                    "#![allow(unsafe_code)]\nmod io;", // a fixture: the lint lifted as §3 words it
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-syscall/src/raw/io.rs",
                line: 3,
                says: "unsafe without a preceding // SAFETY: comment",
            }]),
        },
        Breaker {
            name: "the lint lifted outside the allowed sites",
            files: &[(
                "crates/atomos-a/src/plan.rs",
                "#[allow(unsafe_code)]\n// SAFETY: it holds.\nunsafe fn g() {}",
            )],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-a/src/plan.rs",
                    line: 1,
                    says: "lifts the unsafe lint",
                },
                Expected {
                    path: "crates/atomos-a/src/plan.rs",
                    line: 3,
                    says: "uses unsafe outside the binding crates' raw modules and the one test-only module (\u{a7}3, \u{a7}15)",
                },
            ]),
        },
        Breaker {
            name: "the lint lifted under a cfg_attr outside the allowed sites",
            files: &[
                (
                    "crates/atomos-a/src/plan.rs",
                    "#[cfg_attr(unix, expect(dead_code, unsafe_code))]\nfn g() {}",
                ),
                (
                    "crates/atomos-graphics/src/raw/mod.rs",
                    "#![allow(unsafe_code)]\n// SAFETY: it holds.\nunsafe fn g() {}",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/plan.rs",
                line: 1,
                says: "lifts the unsafe lint",
            }]),
        },
        Breaker {
            name: "the lint lifted on a module's file of a raw directory",
            files: &[
                (
                    "crates/atomos-syscall/src/raw/io.rs",
                    "#![allow(unsafe_code)]\n// SAFETY: it holds.\nunsafe fn g() {}",
                ),
                (
                    "crates/atomos-syscall/src/raw/mod.rs",
                    "#![allow(unsafe_code)]\nmod io;", // a fixture: the lint lifted as §3 words it
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-syscall/src/raw/io.rs",
                line: 1,
                says: "lifts the unsafe lint",
            }]),
        },
        Breaker {
            name: "two lifts in one file",
            files: &[(
                "crates/atomos-graphics/src/raw/mod.rs",
                "#![allow(unsafe_code)]\n#[allow(unsafe_code)]\n// SAFETY: it holds.\nunsafe \
                 fn g() {}",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-graphics/src/raw/mod.rs",
                line: 2,
                says: "allow(unsafe_code) attributes (\u{a7}3 permits exactly one)",
            }]),
        },
        Breaker {
            name: "unsafe that nothing lifts the lint for",
            files: &[(
                "crates/atomos-graphics/src/raw/mod.rs",
                "// SAFETY: it holds.\nunsafe fn g() {}",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-graphics/src/raw/mod.rs",
                line: 2,
                says: "unsafe is used but nothing lifts the lint",
            }]),
        },
        Breaker {
            name: "a lift that no unsafe uses",
            files: &[(
                "crates/atomos-graphics/src/raw/mod.rs",
                "#![allow(unsafe_code)]\nfn g() {}", // a fixture: the lint lifted as §3 words it
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-graphics/src/raw/mod.rs",
                line: 1,
                says: "the unsafe lint is lifted but no unsafe code uses it",
            }]),
        },
        Breaker {
            name: "a Rust file that does not lex",
            files: &[("crates/atomos-a/src/plan.rs", "fn f() { \"open }")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/plan.rs",
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
        Breaker {
            name: "a symbolic link to a Rust file, to a directory of them, and to any file",
            files: &[("crates/atomos-a/build.rs", "fn main() {}")],
            links: &[
                "crates/atomos-a/src/linked.rs",
                "crates/atomos-a/src/sys",
                "crates/atomos-a/src/data.txt",
            ],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-a/src/data.txt",
                    line: 0,
                    says: "is a symbolic link",
                },
                Expected {
                    path: "crates/atomos-a/src/linked.rs",
                    line: 0,
                    says: "is a symbolic link",
                },
                Expected {
                    path: "crates/atomos-a/src/sys",
                    line: 0,
                    says: "is a symbolic link",
                },
            ]),
        },
        Breaker {
            name: "no Rust file of the crates to read",
            files: &[("fuzz/targets/read.rs", "fn main() {}")],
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
            name: "an exception's module that lifts the lint once for its justified uses",
            files: &[
                (
                    "crates/atomos-graphics/src/lib.rs",
                    "//! Mesa.\n#![deny(unsafe_code)]\nmod raw;",
                ),
                (
                    "crates/atomos-graphics/src/raw/mod.rs",
                    "#![allow(unsafe_code)] // \u{a7}3, decision 0113.\n\n// SAFETY: GR-1 holds: \
                     the display is open,\n// as the caller made it.\nunsafe extern \"C\" { fn \
                     eglGetError() -> i32; }\nfn f() -> i32 {\n    // SAFETY: no precondition.\n    \
                     unsafe { eglGetError() }\n}",
                ),
                (
                    "crates/atomos-a/src/main.rs",
                    "#![forbid(unsafe_code)]\nfn main() {}",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a raw directory lifted once on its mod.rs",
            files: &[
                (
                    "crates/atomos-syscall/src/raw/mod.rs",
                    "#![allow(unsafe_code)]\nmod io;", // a fixture: the lint lifted as §3 words it
                ),
                (
                    "crates/atomos-syscall/src/raw/io.rs",
                    "/// Reads.\n///\n/// SAFETY: the descriptor is open.\npub unsafe fn read() {}",
                ),
            ],
            links: &[],
        },
        Case {
            name: "the word in comments, strings and names that are not the keyword",
            files: &[(
                "crates/atomos-a/src/lib.rs",
                "#![forbid(unsafe_code, missing_docs)]\n//! Nothing unsafe.\n/* unsafe */\nconst \
                 A: &str = \"is unsafe code\";\nconst B: &str = \"force-unsafe-io\";\n#[deny(\
                 unsafe_op_in_unsafe_fn)]\nfn r#unsafe_name() {}",
            )],
            links: &[],
        },
        Case {
            name: "an exception's root that denies and lifts nothing",
            files: &[(
                "crates/atomos-giac/src/lib.rs",
                "#![deny(unsafe_code)]\nfn f() {}",
            )],
            links: &[],
        },
        Case {
            name: "files that are no Rust",
            files: &[
                ("crates/atomos-a/data/plan.txt", "unsafe { }"),
                ("crates/atomos-a/build.rs", "fn main() {}"),
            ],
            links: &[],
        },
    ]),
};

/// Every stream of `tokens`, a file's read flat, each as its tokens in
/// order: the file's own first, then each group's within it, at any depth
/// -- read without recursing, however deep the groups nest.
pub(crate) fn streams(tokens: Stream<'_>) -> Vec<Vec<Token<'_>>> {
    let mut open = vec![tokens];
    let mut streams = Vec::new();
    while let Some(stream) = open.pop() {
        let tokens: Vec<Token<'_>> = stream.into_iter().collect();
        for token in &tokens {
            if let Token::Group(group) = token {
                open.push(group.stream());
            }
        }
        streams.push(tokens);
    }
    streams
}

/// Every stream of `tokens`, syn's of a macro or an attribute within a
/// syntax tree, as [`streams`] reads a file's flat tokens.
pub(crate) fn streams_of(tokens: proc_macro2::TokenStream) -> Vec<Vec<proc_macro2::TokenTree>> {
    let mut open = vec![tokens];
    let mut streams = Vec::new();
    while let Some(stream) = open.pop() {
        let tokens: Vec<proc_macro2::TokenTree> = stream.into_iter().collect();
        for token in &tokens {
            if let proc_macro2::TokenTree::Group(group) = token {
                open.push(group.stream());
            }
        }
        streams.push(tokens);
    }
    streams
}

/// The attribute that starts at `at` of `stream`, if one does: whether it
/// is an inner one, `#![...]`, and the tokens within its brackets.
pub(crate) fn attribute<'a>(stream: &[Token<'a>], at: usize) -> Option<(bool, Vec<Token<'a>>)> {
    let bracketed = |token: Option<&Token<'a>>| match token {
        Some(Token::Group(group)) if group.delimiter() == Delimiter::Bracket => {
            Some(group.stream().into_iter().collect())
        }
        _ => None,
    };
    if !is_punct(stream.get(at), '#') {
        return None;
    }
    if is_punct(stream.get(at + 1), '!') {
        return bracketed(stream.get(at + 2)).map(|body| (true, body));
    }
    bracketed(stream.get(at + 1)).map(|body| (false, body))
}

/// Whether `stream` holds a path's separator, `::`, at `at`.
pub(crate) fn is_separator(stream: &[Token<'_>], at: usize) -> bool {
    matches!(
        stream.get(at),
        Some(Token::Punct(punct)) if punct.as_char() == ':' && punct.spacing() == Spacing::Joint
    ) && is_punct(stream.get(at + 1), ':')
}

/// Whether `body`, an attribute's or a `cfg_attr`'s part, sets the lint
/// `unsafe_code` at one of `levels`: `forbid(unsafe_code)`,
/// `allow(missing_docs, unsafe_code)`.
fn sets(body: &[Token<'_>], levels: &[&str]) -> bool {
    match body {
        [Token::Ident(level), Token::Group(lints), ..] => {
            levels.iter().any(|name| level == name)
                && lints.delimiter() == Delimiter::Parenthesis
                && lints
                    .stream()
                    .into_iter()
                    .any(|lint| matches!(&lint, Token::Ident(name) if name == "unsafe_code"))
        }
        _ => false,
    }
}

/// Whether `body`, an attribute's, lifts the lint: `allow` or `expect` of
/// `unsafe_code`, or a `cfg_attr` that holds one at any depth.
fn lifts(body: &[Token<'_>]) -> bool {
    match body {
        [Token::Ident(name), Token::Group(parts), ..]
            if name == "cfg_attr" && parts.delimiter() == Delimiter::Parenthesis =>
        {
            streams(parts.stream())
                .iter()
                .any(|stream| (0..stream.len()).any(|at| sets(&stream[at..], LIFTS)))
        }
        _ => sets(body, LIFTS),
    }
}

/// What one Rust file holds that the rule counts.
#[derive(Debug, Default)]
struct Counted {
    /// Each line an `unsafe` is written on, and the column of its first.
    uses: BTreeMap<usize, usize>,
    /// Where each attribute that lifts the lint starts, in order.
    lifts: Vec<(usize, usize)>,
    /// Whether the file's own inner attributes forbid the lint.
    forbids: bool,
    /// Whether the file's own inner attributes deny the lint.
    denies: bool,
}

/// What `tokens`, a file's, hold that the rule counts.
fn counted(tokens: Stream<'_>) -> Counted {
    let mut counted = Counted::default();
    for (index, stream) in streams(tokens).iter().enumerate() {
        for (at, token) in stream.iter().enumerate() {
            if let Token::Ident(ident) = token
                && ident == "unsafe"
            {
                let (line, column) = place(ident.span());
                counted
                    .uses
                    .entry(line)
                    .and_modify(|first| *first = column.min(*first))
                    .or_insert(column);
            }
            let Some((inner, body)) = attribute(stream, at) else {
                continue;
            };
            if lifts(&body) {
                counted.lifts.push(place(token.span()));
            }
            // The file's own stream, the first, is the crate root's.
            if inner && index == 0 {
                counted.forbids |= sets(&body, &["forbid"]);
                counted.denies |= sets(&body, &["deny"]);
            }
        }
    }
    counted.lifts.sort_unstable();
    counted
}

/// Whether `path` is a crate's root: a `src/lib.rs` or a `src/main.rs`.
fn is_crate_root(path: &str) -> bool {
    ["src/lib.rs", "src/main.rs"].iter().any(|root| {
        path.strip_suffix(root)
            .is_some_and(|above| above.is_empty() || above.ends_with('/'))
    })
}

/// The file [`exception_crates`] reads its list from, by its path from the
/// repository's root: the table of binding crates (decision 0422) -- a
/// change to it changes which crates the sanitizers' jobs build, which
/// their check in stages 2 and 3 holds a change to
/// (`atomos_ci::sanitizers::checked`, REQ-CI-6198).
pub const EXCEPTION_SOURCE: &str = "crates/atomos-conformance/src/bindings.rs";

/// The binding crates, by their names, in the order of their table
/// ([`crate::bindings::CRATES`], decision 0422) -- the crates whose
/// `unsafe` and whose C libraries the sanitizers' runs test (decision 0259
/// §10; roadmap M0.135), read from the one list that grants it.
#[must_use]
pub fn exception_crates() -> Vec<&'static str> {
    crate::bindings::CRATES
        .iter()
        .map(crate::bindings::BindingCrate::name)
        .collect()
}

/// The entries that may hold `unsafe`: [`allowlist`], then
/// [`TEST_ALLOWLIST`].
fn allowed() -> impl Iterator<Item = &'static str> {
    allowlist()
        .iter()
        .map(String::as_str)
        .chain(TEST_ALLOWLIST.iter().copied())
}

/// Whether `path` may hold `unsafe`: a file of [`allowlist`] or
/// [`TEST_ALLOWLIST`], or one under a directory of it.
fn is_allowlisted(path: &str) -> bool {
    allowed().any(|entry| {
        if entry.ends_with('/') {
            path.starts_with(entry)
        } else {
            path == entry
        }
    })
}

/// Whether `path` may lift the lint: a file of [`allowlist`] or
/// [`TEST_ALLOWLIST`], or the `mod.rs` of a directory of it, whose inner
/// attribute covers the files under it.
fn is_allow_site(path: &str) -> bool {
    allowed().any(|entry| {
        if entry.ends_with('/') {
            path.strip_prefix(entry) == Some("mod.rs")
        } else {
            path == entry
        }
    })
}

/// Whether the block of `//` lines directly above line `line` (from one)
/// of `lines` holds a `// SAFETY:` comment -- a justification worth reading
/// is often three lines long, and one required on the line just before
/// would push towards the terse ones.
fn is_justified(lines: &[&str], line: usize) -> bool {
    lines
        .iter()
        .take(line.saturating_sub(1))
        .rev()
        .take_while(|text| text.trim_start_matches(SPACE).starts_with("//"))
        .any(|text| {
            text.match_indices('/').any(|(at, _)| {
                text[at..]
                    .strip_prefix("//")
                    .is_some_and(|after| after.trim_start_matches(SPACE).starts_with("SAFETY:"))
            })
        })
}

/// A finding of the rule at `path`, at `line` and `column`.
fn finding(path: &str, (line, column): (usize, usize), message: &str) -> Finding {
    Finding {
        path: path.to_owned(),
        line,
        column,
        rule: ID,
        message: message.to_owned(),
    }
}

/// What the file at `path`, of `text` and `counted`, breaks of the rule by
/// itself.
fn file(path: &str, text: &str, counted: &Counted) -> Vec<Finding> {
    let mut findings = Vec::new();
    if is_crate_root(path) {
        if deny_roots().iter().any(|root| root == path) {
            if !counted.denies {
                findings.push(finding(path, (0, 0), UNDENIED));
            }
        } else if !counted.forbids {
            findings.push(finding(path, (0, 0), UNFORBIDDEN));
        }
    }
    if let Some(&first) = counted.lifts.first() {
        if !is_allow_site(path) {
            findings.push(finding(path, first, LIFTED_ELSEWHERE));
        } else if let Some(&second) = counted.lifts.get(1) {
            let message = format!(
                "carries {} allow(unsafe_code) attributes (\u{a7}3 permits exactly one)",
                counted.lifts.len()
            );
            findings.push(finding(path, second, &message));
        }
    }
    let allowlisted = is_allowlisted(path);
    let lines: Vec<&str> = if allowlisted && !counted.uses.is_empty() {
        text.split('\n').collect()
    } else {
        Vec::new()
    };
    for (&line, &column) in &counted.uses {
        if !allowlisted {
            findings.push(finding(path, (line, column), OUTSIDE));
        } else if !is_justified(&lines, line) {
            findings.push(finding(path, (line, column), UNJUSTIFIED));
        }
    }
    findings
}

/// The finding that `tree` holds no Rust file of the crates for `rule` to
/// read, where it holds none: nothing to read is no pass (D8).
pub(crate) fn unread(tree: &Tree, rule: &'static str) -> Option<Finding> {
    let crates = tree.holds_any(&["crates/"], is_rust);
    (!crates).then(|| Finding {
        path: "crates/".to_owned(),
        line: 0,
        column: 0,
        rule,
        message: "holds no Rust file to read: nothing to read is no pass".to_owned(),
    })
}

/// Every symbolic link under `places`, or that is one of them or stands
/// above one, found for `rule`: the compiler follows a link to a Rust file,
/// one to a directory -- a module beneath it, or every crate beneath it --
/// and one to any file a `#[path]` names alike, and no rule reads what it
/// points at.
pub(crate) fn links(tree: &Tree, places: &[&str], rule: &'static str) -> Vec<Finding> {
    tree.links_under(&[""])
        .filter(|link| {
            places.iter().any(|place| {
                link.starts_with(place)
                    || place
                        .strip_prefix(*link)
                        .is_some_and(|below| below.starts_with('/'))
            })
        })
        .map(|link| Finding {
            path: link.to_owned(),
            line: 0,
            column: 0,
            rule,
            message: LINKED.to_owned(),
        })
        .collect()
}

/// Every symbolic link among the repository's Rust, as the rule finds it:
/// below the crates' and the fuzz targets' sources, or one of those places
/// itself or above it.
pub(crate) fn linked(tree: &Tree) -> Vec<Finding> {
    links(tree, PLACES, ID)
}

/// Every place in `tree` that breaks the rule: each file by itself, and the
/// tree's uses against its lifts.
fn check(tree: &Tree) -> Vec<Finding> {
    let mut findings = linked(tree);
    findings.extend(unread(tree, ID));
    // The first use and the first lift of the tree, by path and place.
    let mut first_use = None;
    let mut first_lift = None;
    for (path, bytes) in tree.under(PLACES) {
        if !is_rust(path) {
            continue;
        }
        let (text, tokens) = match lexed(path, bytes, ID) {
            Ok(lexed) => lexed,
            Err(unread) => {
                findings.push(unread);
                continue;
            }
        };
        let counted = counted(tokens.stream());
        findings.extend(file(path, text, &counted));
        if first_use.is_none() {
            first_use = counted
                .uses
                .first_key_value()
                .map(|(&line, &column)| (path, (line, column)));
        }
        if first_lift.is_none() {
            first_lift = counted.lifts.first().map(|&place| (path, place));
        }
    }
    // The lift is required only once something needs it: deny with no lift
    // and no use is a correct state too.
    match (first_use, first_lift) {
        (Some((path, place)), None) => findings.push(finding(path, place, UNLIFTED)),
        (None, Some((path, place))) => findings.push(finding(path, place, UNUSED)),
        _ => {}
    }
    findings
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{
        EXCEPTION_SOURCE, ID, LIFTED_ELSEWHERE, LINKED, OUTSIDE, RULE, TEST_ALLOWLIST, UNDENIED,
        UNFORBIDDEN, UNJUSTIFIED, UNLIFTED, UNUSED, allowlist, check, counted, deny_roots,
        is_allow_site, is_allowlisted, is_crate_root, is_justified, lexed,
    };
    use crate::Tree;

    /// Verifies: REQ-CI-6198. Technique: scenario -- the file this crate's
    /// list is in. Oracle: the crate's own sources -- the path the list's
    /// file is named by is that of the table of binding crates
    /// ([`crate::bindings::CRATES`]), from the repository's root.
    #[test]
    fn the_exceptions_list_is_named_by_the_file_it_is_in() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/bindings.rs");
        assert!(path.is_file(), "{}", path.display());
        assert!(path.ends_with(EXCEPTION_SOURCE), "{}", path.display());
    }

    /// A finding, shortly: its path, line, column and message.
    type Place = (String, usize, usize, String);

    /// Each finding of `files`: its path, line, column and message.
    fn found(files: &[(&str, &str)]) -> Vec<Place> {
        let mut tree = Tree::new();
        for (path, text) in files {
            tree.insert(*path, text.as_bytes());
        }
        check(&tree)
            .into_iter()
            .map(|finding| (finding.path, finding.line, finding.column, finding.message))
            .collect()
    }

    /// The finding at `path`, `line` and `column` that says `message`.
    fn at(path: &str, line: usize, column: usize, message: &str) -> Place {
        (path.to_owned(), line, column, message.to_owned())
    }

    /// What `source` holds that the rule counts: the lines of its uses,
    /// how many lifts, and whether it forbids and denies the lint.
    fn read(source: &str) -> (Vec<usize>, usize, bool, bool) {
        let (_, tokens) = lexed("a.rs", source.as_bytes(), "\u{a7}3").expect("Rust");
        let counted = counted(tokens.stream());
        (
            counted.uses.keys().copied().collect(),
            counted.lifts.len(),
            counted.forbids,
            counted.denies,
        )
    }

    /// Verifies: REQ-CI-28. Technique: equivalence partitioning over where
    /// a link stands to the crates' and the fuzz targets' sources --
    /// beneath them, one of them, above one, beside them with a name they
    /// begin with, elsewhere. Oracle: specification -- the compiler and
    /// rustfmt follow the first three, each a finding of the rule's.
    #[test]
    fn a_link_beneath_at_or_above_the_sources_is_found_and_none_beside() {
        let mut tree = Tree::new();
        for link in [
            "crates",
            "crates/atomos-a/src/sys",
            "fuzz",
            "fuzz/targets",
            "fuzzy",
            "crates-old",
            "docs/linked",
        ] {
            tree.insert_link(link);
        }
        let found: Vec<(String, &str)> = crate::linked_sources(&tree)
            .into_iter()
            .map(|finding| (finding.path, finding.rule))
            .collect();
        assert_eq!(
            found,
            ["crates", "crates/atomos-a/src/sys", "fuzz", "fuzz/targets"]
                .map(|link| (link.to_owned(), ID))
        );
    }

    // Partition by the kind of finding (§3's five requirements, the stage's
    // eight messages, and the three the port adds); oracle: §3, and the
    // shell stage's wording.
    #[test]
    fn each_breaker_is_found_for_what_it_breaks_where_it_breaks_it() {
        // Each path once, so that the move, which makes them longer, lays
        // out no call anew.
        let raw = "crates/atomos-graphics/src/raw/mod.rs";
        let graphics = "crates/atomos-graphics/src/lib.rs";
        let io = "crates/atomos-syscall/src/raw/io.rs";
        let plan = "crates/atomos-a/src/plan.rs";
        let expected: &[(&str, Vec<Place>)] = &[
            (
                "a crate root without forbid",
                vec![at("crates/atomos-a/src/lib.rs", 0, 0, UNFORBIDDEN)],
            ),
            (
                "an exception's root that forbids rather than denies",
                vec![at(graphics, 0, 0, UNDENIED)],
            ),
            (
                "unsafe outside the exceptions' modules",
                vec![at("crates/atomos-a/src/lib.rs", 3, 10, OUTSIDE)],
            ),
            (
                "unsafe in a macro's body outside the exceptions' modules",
                vec![at("fuzz/targets/a.rs", 2, 6, OUTSIDE)],
            ),
            (
                "unsafe without a SAFETY comment above it",
                vec![at(raw, 3, 1, UNJUSTIFIED)],
            ),
            (
                "a SAFETY comment parted from its use by a line of code",
                vec![at(io, 3, 1, UNJUSTIFIED)],
            ),
            (
                "the lint lifted outside the allowed sites",
                vec![at(plan, 1, 1, LIFTED_ELSEWHERE), at(plan, 3, 1, OUTSIDE)],
            ),
            (
                "the lint lifted under a cfg_attr outside the allowed sites",
                vec![at(plan, 1, 1, LIFTED_ELSEWHERE)],
            ),
            (
                "the lint lifted on a module's file of a raw directory",
                vec![at(io, 1, 1, LIFTED_ELSEWHERE)],
            ),
            (
                "two lifts in one file",
                vec![at(
                    raw,
                    2,
                    1,
                    "carries 2 allow(unsafe_code) attributes (\u{a7}3 permits exactly one)",
                )],
            ),
            (
                "unsafe that nothing lifts the lint for",
                vec![at(raw, 2, 1, UNLIFTED)],
            ),
            ("a lift that no unsafe uses", vec![at(raw, 1, 1, UNUSED)]),
            (
                "a Rust file that does not lex",
                vec![at(
                    plan,
                    0,
                    0,
                    "is no Rust the rule can read (line 1, column 10: cannot parse string into \
                     token stream; the compiler refuses it too)",
                )],
            ),
            (
                "a symbolic link to a Rust file, to a directory of them, and to any file",
                vec![
                    at("crates/atomos-a/src/data.txt", 0, 0, LINKED),
                    at("crates/atomos-a/src/linked.rs", 0, 0, LINKED),
                    at("crates/atomos-a/src/sys", 0, 0, LINKED),
                ],
            ),
            (
                "no Rust file of the crates to read",
                vec![at(
                    "crates/",
                    0,
                    0,
                    "holds no Rust file to read: nothing to read is no pass",
                )],
            ),
        ];
        assert_eq!(expected.len(), RULE.breakers.all().len());
        for (name, findings) in expected {
            let breaker = RULE
                .breakers
                .all()
                .iter()
                .find(|breaker| breaker.name == *name)
                .expect("a breaker of the name");
            let mut found: Vec<_> = check(&breaker.tree())
                .into_iter()
                .map(|finding| (finding.path, finding.line, finding.column, finding.message))
                .collect();
            found.sort();
            assert_eq!(&found, findings, "{name}");
        }
    }

    // Partition of where the letters `unsafe` stand; oracle: Rust's
    // lexer, by which only the keyword is a token of that name.
    #[test]
    fn the_keyword_is_read_from_the_tokens_and_the_word_elsewhere_is_not() {
        let source = "unsafe fn a() {}\nm! { unsafe { b() } }\nconst C: i32 = -unsafe { c() };\n\
                      unsafe impl Send for S {} unsafe extern \"C\" {}\n// unsafe\n/* unsafe\n \
                      unsafe */\n/// unsafe\nconst D: &str = \"unsafe\";\nconst E: &str = \
                      r#\"is unsafe code\"#;\nfn unsafe_name() {}\nfn r#unsafe() {}\n\
                      #[deny(unsafe_op_in_unsafe_fn)]\nfn f() {}\n";
        assert_eq!(read(source).0, [1, 2, 3, 4]);
    }

    #[test]
    fn a_line_with_two_uses_is_one_finding_at_the_first() {
        // Boundary: the legacy's finding is the line's; the column is the
        // first use's.
        let findings = found(&[
            (
                "crates/atomos-a/src/lib.rs",
                "#![forbid(unsafe_code)]\nfn f() { unsafe { unsafe {} } }",
            ),
            (
                "crates/atomos-graphics/src/raw/mod.rs",
                "#![allow(unsafe_code)]", // a fixture: the lint lifted as §3 words it
            ),
        ]);
        assert_eq!(findings, [at("crates/atomos-a/src/lib.rs", 2, 10, OUTSIDE)]);
    }

    // Each deliberate difference from the shell stage, which read the
    // text's lines with regular expressions: the input that shows it, and
    // the answer §3 gives, which is the tokens'.
    #[test]
    fn the_differences_from_the_line_reading_stage_are_the_code_s_answers() {
        let root = ("crates/atomos-a/src/lib.rs", "#![forbid(unsafe_code)]");
        let site = (
            "crates/atomos-graphics/src/raw/mod.rs",
            "#![allow(unsafe_code)]\n// SAFETY: x.\nunsafe fn g() {}",
        );
        let plan = "crates/atomos-a/src/plan.rs";
        // The stage found the word in a string and in a block comment as a
        // use outside the exceptions; neither is code.
        assert_eq!(
            found(&[
                root,
                site,
                (plan, "const A: &str = \"is unsafe code\";\n/* is unsafe */")
            ]),
            []
        );
        // The stage cut a line at the `//` of a string, and lost the use
        // after it.
        assert_eq!(
            found(&[
                root,
                site,
                (plan, "const A: &str = \"a//b\"; fn f() { unsafe {} }")
            ]),
            [at(plan, 1, 34, OUTSIDE)]
        );
        // The stage took a minus beside the word for a hyphen's; in code
        // it negates an unsafe block.
        assert_eq!(
            found(&[root, site, (plan, "const A: i32 = -unsafe { f() };")]),
            [at(plan, 1, 17, OUTSIDE)]
        );
        // The stage refused forbid among other lints; it forbids.
        assert_eq!(
            found(&[(
                "crates/atomos-a/src/lib.rs",
                "#![forbid(unsafe_code, missing_docs)]"
            )]),
            []
        );
        // The stage took forbid from any line that starts with it: an
        // inline module's, or a block comment's, which forbid nothing at
        // the root.
        for text in [
            "mod inner {\n    #![forbid(unsafe_code)]\n}",
            "/*\n#![forbid(unsafe_code)]\n*/",
            "const A: &str = \"\n#![forbid(unsafe_code)]\";",
        ] {
            assert_eq!(
                found(&[("crates/atomos-a/src/lib.rs", text)]),
                [at("crates/atomos-a/src/lib.rs", 0, 0, UNFORBIDDEN)],
                "{text}"
            );
        }
        // The stage counted lines, so two lifts on one were one.
        assert_eq!(
            found(&[(
                "crates/atomos-graphics/src/raw/mod.rs",
                "#![allow(unsafe_code)] #[allow(unsafe_code)] mod m {}\n// SAFETY: x.\nunsafe fn g() {}"
            )]),
            [at(
                "crates/atomos-graphics/src/raw/mod.rs",
                1,
                24,
                "carries 2 allow(unsafe_code) attributes (\u{a7}3 permits exactly one)"
            )]
        );
        // The stage counted a lift written in a comment.
        assert_eq!(
            found(&[root, (plan, "// #[allow(unsafe_code)]\nfn f() {}")]),
            []
        );
    }

    // Boundary values of the block of comments above a use; oracle: §3's
    // "a `// SAFETY:` comment directly above", as the stage walked it.
    #[test]
    fn a_safety_comment_is_read_from_the_block_of_comments_directly_above() {
        let justified: &[(&[&str], usize)] = &[
            (&["// SAFETY: a", "unsafe"], 2),
            (&["// SAFETY: a", "// more", "//", "unsafe"], 4),
            (&["/// SAFETY: a doc comment", "unsafe"], 2),
            (&["\t//SAFETY:a", "unsafe"], 2),
            (&["// x // SAFETY: y", "unsafe"], 2),
            (&["// SAFETY: a\r", "unsafe\r"], 2),
            (&["fn f() {", "    // SAFETY: a", "    unsafe {}"], 3),
        ];
        for (lines, line) in justified {
            assert!(is_justified(lines, *line), "{lines:?}");
        }
        let unjustified: &[(&[&str], usize)] = &[
            (&["unsafe"], 1),
            (&["// SAFETY: a", "", "unsafe"], 3),
            (&["// SAFETY: a", "x;", "unsafe"], 3),
            (&["// not SAFETY: a", "unsafe"], 2),
            (&["// safety: a", "unsafe"], 2),
            (&["/* SAFETY: a */", "unsafe"], 2),
            (&["unsafe {} // SAFETY: after"], 1),
            (&["x; // SAFETY: on code's line", "unsafe"], 2),
        ];
        for (lines, line) in unjustified {
            assert!(!is_justified(lines, *line), "{lines:?}");
        }
    }

    // Partition of paths against the allow-list's two kinds of entry;
    // oracle: §3's list of modules and their sites.
    #[test]
    fn the_allow_list_holds_its_files_and_directories_and_lifts_on_their_sites() {
        for path in [
            "crates/atomos-syscall/src/raw/io.rs",
            "crates/atomos-syscall/src/raw/mod.rs",
            "crates/atomos-syscall/src/raw/deep/io.rs",
            "crates/atomos-syscall-process/src/raw/process.rs",
            "crates/atomos-graphics/src/raw/mod.rs",
            "crates/atomos-textdomain/src/raw.rs",
            "crates/atomos-multiprecision/src/raw.rs",
            "crates/atomos-giac/src/raw.rs",
            "crates/atomos-pam/src/raw/ffi.rs",
        ] {
            assert!(is_allowlisted(path), "{path}");
        }
        for path in [
            "crates/atomos-syscall/src/raw.rs",
            "crates/atomos-syscall/src/rawer/io.rs",
            "crates/atomos-textdomain/src/raw/io.rs",
            "crates/atomos-graphics/src/lib.rs",
            "crates/atomos-image/src/raw.rs",
        ] {
            assert!(!is_allowlisted(path), "{path}");
        }
        for path in [
            "crates/atomos-syscall/src/raw/mod.rs",
            "crates/atomos-syscall-process/src/raw/mod.rs",
            "crates/atomos-giac/src/raw.rs",
            "crates/atomos-pam/src/raw/mod.rs",
        ] {
            assert!(is_allow_site(path), "{path}");
        }
        for path in [
            "crates/atomos-syscall/src/raw/io.rs",
            "crates/atomos-syscall/src/raw/deep/mod.rs",
            "crates/atomos-syscall/src/mod.rs",
        ] {
            assert!(!is_allow_site(path), "{path}");
        }
        // Each binding crate's root is a crate root the rule reads.
        assert!(deny_roots().iter().all(|root| is_crate_root(root)));
    }

    /// Verifies: REQ-CI-791. Technique: equivalence partitioning -- a
    /// crate of one path and of a directory alike. Oracle: CONTRIBUTING §3's
    /// table of binding crates -- the C library's crate and OpenSSL's among
    /// the exceptions' crates, atomos-textdomain's module a file and
    /// atomos-zfs' a directory.
    #[test]
    fn the_exceptions_crates_are_the_table_s_and_their_modules_its_files_and_directories() {
        let named = super::exception_crates();
        assert!(named.contains(&"atomos-syscall") && named.contains(&"atomos-openssl"));
        assert!(allowlist().contains(&"crates/atomos-textdomain/src/raw.rs".to_owned()));
        assert!(allowlist().contains(&"crates/atomos-zfs/src/raw/".to_owned()));
    }

    /// Verifies: REQ-CI-24. Technique: partition -- the test-only module, a
    /// file beside it, and its crate's root. Oracle: specification (§3,
    /// the coordinator's grant of 2026-12-27): the module of the test tree
    /// alone may hold `unsafe` and lift the lint; its crate's root is no
    /// exception's, so it still forbids.
    #[test]
    fn the_test_only_module_alone_of_its_crate_holds_unsafe_and_its_root_forbids() {
        let module = "crates/atomos-wayland/tests/wire_refusals/libwayland.rs";
        assert_eq!(TEST_ALLOWLIST, [module]);
        assert!(is_allowlisted(module) && is_allow_site(module));
        assert!(!is_crate_root(module));
        for beside in [
            "crates/atomos-wayland/tests/wire_refusals.rs",
            "crates/atomos-wayland/tests/wire_refusals/other.rs",
            "crates/atomos-wayland/src/lib.rs",
        ] {
            assert!(
                !is_allowlisted(beside) && !is_allow_site(beside),
                "{beside}"
            );
        }
        assert!(!deny_roots().contains(&"crates/atomos-wayland/src/lib.rs".to_owned()));
        assert_eq!(
            found(&[
                (
                    "crates/atomos-wayland/src/lib.rs",
                    "#![forbid(unsafe_code)]\npub fn f() {}",
                ),
                (
                    module,
                    "#![allow(unsafe_code)]\n// SAFETY: LW-1 holds.\nfn g() { unsafe {} }",
                ),
            ]),
            Vec::<Place>::new()
        );
    }

    #[test]
    fn a_crate_root_is_a_src_lib_rs_or_main_rs_at_any_depth() {
        // Partition by the path's last two components; oracle: Cargo's
        // default targets, as the stage's `/src/(lib|main)\.rs$` read them.
        for path in [
            "crates/atomos-a/src/lib.rs",
            "crates/atomos-a/src/main.rs",
            "src/lib.rs",
            "a/b/src/main.rs",
        ] {
            assert!(is_crate_root(path), "{path}");
        }
        for path in [
            "crates/atomos-a/src/bin/main.rs",
            "crates/atomos-a/mysrc/lib.rs",
            "crates/atomos-a/src/lib.rs.orig",
            "crates/atomos-a/src/xlib.rs",
            "fuzz/targets/main.rs",
        ] {
            assert!(!is_crate_root(path), "{path}");
        }
    }

    // Partition of the attributes that set the lint, by level, place and
    // spelling; oracle: the lint levels of the Rust reference, and the
    // stage's "allow or expect, alone or among other lints, with a reason
    // or without, or under a cfg_attr".
    #[test]
    fn a_lift_is_counted_in_every_spelling_and_a_level_is_read_at_the_root() {
        for lift in [
            "#[allow(unsafe_code)]",  // a fixture: the lint lifted as §3 words it
            "#![allow(unsafe_code)]", // a fixture: the lint lifted as §3 words it
            "#[expect(unsafe_code, reason = \"x\")]",
            "#[allow(missing_docs, unsafe_code, reason = \"x\")]",
            "#[cfg_attr(unix, allow(unsafe_code))]",
            "#[cfg_attr(unix, cfg_attr(test, expect(unsafe_code)))]",
            "#[cfg_attr(all(unix, test), allow(dead_code), allow(unsafe_code))]",
            "m! { #[allow(unsafe_code)] fn f() {} }", // a fixture: the lint lifted as §3 words it
        ] {
            assert_eq!(read(lift).1, 1, "{lift}");
        }
        for other in [
            "#[deny(unsafe_code)]",
            "#[allow(unsafe_op_in_unsafe_fn, reason = \"x\")]",
            "#[allow(clippy::unsafe_removed_from_name, reason = \"x\")]",
            "#[cfg_attr(unix, deny(unsafe_code))]",
            "#[cfg_attr = \"allow(unsafe_code)\"]",
            "#[cfg_attr[unix, allow(unsafe_code)]]",
            "#[allow]",
            "#[allow[unsafe_code]]",
            "# allow(unsafe_code)",
            "#!allow(unsafe_code)",
            "#",
        ] {
            assert_eq!(read(other).1, 0, "{other}");
        }
        assert!(read("#![forbid(unsafe_code)]").2);
        assert!(read("#![deny(unsafe_code)]").3);
        assert!(!read("#[forbid(unsafe_code)] fn f() {}").2);
        assert!(!read("#![deny(missing_docs)]").3);
    }

    // State: the tree's uses against its lifts -- none of either, uses
    // alone, lifts alone; oracle: §3 ("exactly one", and an exception
    // nobody uses is found).
    #[test]
    fn the_tree_s_uses_and_lifts_are_held_to_each_other_at_the_first_of_each() {
        let root = ("crates/atomos-giac/src/lib.rs", "#![deny(unsafe_code)]");
        assert_eq!(found(&[root]), []);
        assert_eq!(
            found(&[
                root,
                (
                    "crates/atomos-giac/src/raw.rs",
                    "// SAFETY: x.\nfn f() {}\n// SAFETY: y.\nunsafe fn g() {}"
                ),
                (
                    "crates/atomos-graphics/src/raw/mod.rs",
                    "// SAFETY: x.\nunsafe fn h() {}"
                ),
            ]),
            [at("crates/atomos-giac/src/raw.rs", 4, 1, UNLIFTED)]
        );
        assert_eq!(
            found(&[
                root,
                (
                    "crates/atomos-graphics/src/raw/mod.rs",
                    "\n#![allow(unsafe_code)]" // a fixture: the lint lifted as §3 words it
                ),
                (
                    "crates/atomos-giac/src/raw.rs",
                    "\n\n#![allow(unsafe_code)]" // a fixture: the lint lifted as §3 words it
                ),
            ]),
            [at("crates/atomos-giac/src/raw.rs", 3, 1, UNUSED)]
        );
        // A use outside the exceptions is a use all the same: found, and
        // with nothing lifted, the lift is missed too.
        assert_eq!(
            found(&[root, ("fuzz/targets/a.rs", "fn main() { unsafe {} }")]),
            [
                at("fuzz/targets/a.rs", 1, 13, OUTSIDE),
                at("fuzz/targets/a.rs", 1, 13, UNLIFTED)
            ]
        );
    }

    #[test]
    fn a_file_that_is_no_text_is_no_rust_and_a_byte_order_mark_is_read_past() {
        let finding = lexed("a.rs", &[0xff], "\u{a7}3").expect_err("no text");
        assert!(
            finding.message.contains("invalid utf-8"),
            "{}",
            finding.message
        );
        assert_eq!(read("\u{feff}unsafe fn f() {}").0, [1]);
        // The rule reads only Rust files.
        assert_eq!(
            found(&[
                root_forbidding(),
                ("crates/atomos-a/data/unsafe.txt", "unsafe {}")
            ]),
            []
        );
    }

    /// A crate root that forbids the lint.
    fn root_forbidding() -> (&'static str, &'static str) {
        ("crates/atomos-a/src/lib.rs", "#![forbid(unsafe_code)]")
    }

    /// The lines of `text` the shell stage found an unsafe use on, and of
    /// those the ones it found no `// SAFETY:` comment above: the stage's
    /// own expressions, as the oracle of the property below.
    fn stage(text: &str) -> (Vec<usize>, Vec<usize>) {
        let keyword = regex::Regex::new(r#"(^|[^[:alnum:]_"-])unsafe([^[:alnum:]_"-]|$)"#)
            .expect("the stage's expression");
        let comment = regex::Regex::new(r"^[[:space:]]*//").expect("an expression");
        let safety = regex::Regex::new(r"//[[:space:]]*SAFETY:").expect("an expression");
        let lines: Vec<&str> = text.split('\n').collect();
        let mut uses = Vec::new();
        let mut unjustified = Vec::new();
        for (index, line) in lines.iter().enumerate() {
            let code = line.split("//").next().unwrap_or_default();
            if !keyword.is_match(code) {
                continue;
            }
            uses.push(index + 1);
            let above: String = lines[..index]
                .iter()
                .rev()
                .take_while(|above| comment.is_match(above))
                .copied()
                .collect();
            if !safety.is_match(&above) {
                unjustified.push(index + 1);
            }
        }
        (uses, unjustified)
    }

    /// Lines of code and comments without a string or a block comment,
    /// where the stage's reading and the tokens' agree.
    const LINES: &[&str] = &[
        "// SAFETY: it holds.",
        "// a note",
        "/// SAFETY: a doc comment's.",
        "",
        "fn f() {}",
        "unsafe fn g() {}",
        "    let x = unsafe { y() };",
        "unsafe impl Send for S {}",
        "m! { unsafe {} }",
        "let unsafe_name = 1;",
        "#[deny(unsafe_op_in_unsafe_fn)]",
        "// unsafe, in a comment",
        "x; // SAFETY: on a line of code",
    ];

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        // Differential against the stage's own expressions over files of
        // the lines where both read alike: the same uses, and the same
        // uses found without a SAFETY comment.
        #[test]
        fn the_uses_and_their_justification_are_the_stage_s_where_it_read_code(
            picks in proptest::collection::vec(0..LINES.len(), 0..24),
        ) {
            let text: String = picks.iter().map(|pick| LINES[*pick]).collect::<Vec<_>>().join("\n");
            let (uses, unjustified) = stage(&text);
            prop_assert_eq!(read(&text).0, uses.clone());
            let source = format!("#![allow(unsafe_code)]\n{text}"); // a fixture: the lint lifted as §3 words it
            let found: Vec<usize> = found(&[("crates/atomos-graphics/src/raw/mod.rs", &source)])
                .into_iter()
                .filter(|(_, _, _, message)| message == UNJUSTIFIED)
                .map(|(_, line, _, _)| line - 1)
                .collect();
            prop_assert_eq!(found, unjustified);
        }

        // Metamorphic: the word written into comments and strings between
        // any two lines changes nothing the rule finds.
        #[test]
        fn the_word_in_comments_and_strings_changes_no_finding(
            picks in proptest::collection::vec(0..LINES.len(), 0..16),
            at in 0usize..16,
        ) {
            let mut lines: Vec<&str> = picks.iter().map(|pick| LINES[*pick]).collect();
            let original = lines.join("\n");
            lines.insert(at.min(lines.len()), "/* unsafe */ const W: &str = \"unsafe { }\";");
            let changed = lines.join("\n");
            let path = "crates/atomos-a/src/plan.rs";
            let strip = |findings: Vec<Place>| -> Vec<String> {
                findings.into_iter().map(|(_, _, _, message)| message).collect()
            };
            prop_assert_eq!(
                strip(found(&[root_forbidding(), (path, &original)])),
                strip(found(&[root_forbidding(), (path, &changed)]))
            );
        }
    }
}
