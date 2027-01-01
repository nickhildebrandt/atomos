// SPDX-License-Identifier: Apache-2.0

//! What atomos's Rust names of an upstream it adopted in part (C-ADOPTED-1,
//! CONTRIBUTING §5d rule 47; roadmap M22.5), read from the manifests and
//! the Rust a commit holds.
//!
//! wayland-backend's server half is adopted as `atomos-wayland-server`,
//! and wayland-backend stays a dependency for the rest: its vocabulary
//! (`protocol`), which both sides of the generated protocol code are
//! written in, and its client side (`client`, with the `smallvec` its
//! messages are held in), until roadmap M22.132 makes both atomos's own.
//! Its own server half stays compiled with it -- the unbounded queue of
//! the descriptors a client sends, its `unsafe` --, reachable as
//! `wayland_backend::rs::server` and, re-exported, `wayland_backend::server`:
//! a second server beside the adopted one, without its bounds.
//!
//! The rule matches the tree to a table (class P, decision 0279): the
//! modules of wayland-backend that atomos's Rust names are exactly
//! [`NAMED`]. A module named that the table does not list is found where
//! it is named, and a row of the table that no Rust names any longer is
//! found at this file, whose table follows the code. A tree whose Rust
//! names no module of wayland-backend has nothing to match, as the
//! workspace has none once roadmap M22.132 has taken wayland-backend out.
//!
//! The Rust is read as tokens -- a macro's body too, comments and literals
//! not, a raw identifier (`r#rs`) by its word -- so that each way to name
//! a module is seen: the path `wayland_backend::<module>`; a group under
//! `wayland_backend::`, each element read at the group's own depth, a
//! group within it as one more such group. Each way that would hide what
//! is named is found itself: a glob (`wayland_backend::*`), a macro's
//! metavariable (`wayland_backend::$module`), the crate imported under
//! another name (`wayland_backend as backend`, `extern crate`,
//! `wayland_backend::{self as backend}`), and a manifest that depends on
//! the package under another key, by which its Rust would name it unseen --
//! read by atomos-cargo's model of a manifest, the one reader of Cargo's
//! files (`atomos_cargo_workspace::manifest::renamed`), in every table of
//! dependencies. A file whose text never says `wayland_backend` is not
//! lexed: a path of
//! the crate says it, and so does each alias, where it is made.
//!
//! A manifest that model cannot read, or a Rust file that says `wayland_backend`
//! and that no lexer reads, is a finding (fail closed). What the rule
//! cannot see, said: a name a macro assembles from pieces (`paste`'s
//! `[<r s>]`), which no crate of the workspace depends on.

use std::collections::{BTreeMap, BTreeSet};

use crate::flat::{Delimiter, Span, Stream, Token};
use crate::manifests;
use crate::syntax::{self, is_punct};
use crate::unsafety::streams;
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-ADOPTED-1";

/// The upstream adopted in part, by its package's name.
const PACKAGE: &str = "wayland-backend";

/// The upstream as Rust names it, and as a raw identifier.
const CRATE: (&str, &str) = ("wayland_backend", "r#wayland_backend");

/// The modules of [`PACKAGE`] that atomos's Rust names: the one table
/// C-ADOPTED-1 matches the tree to. Not `rs`, `server` or `sys`: the
/// server half is `atomos-wayland-server`'s own (roadmap M22.5).
pub(crate) const NAMED: &[&str] = &[
    // The client side, which the generated client code is written over
    // until roadmap M22.132.
    "client",
    // The vocabulary both sides share, `atomos_wayland_server::protocol`,
    // until roadmap M22.132.
    "protocol", // The vector a message's arguments are held in.
    "smallvec",
];

/// This file, where a row no Rust names is found.
const OWN: &str = "crates/atomos-conformance/src/upstreams.rs";

/// The root manifest.
const ROOT: &str = "Cargo.toml";

/// The fuzz targets' manifest.
const FUZZ: &str = "fuzz/Cargo.toml";

/// The places whose Rust the rule reads: every crate's, and the fuzz
/// targets'.
const RUST: &[&str] = &["crates/", "fuzz/targets/"];

/// A finding of the rule at `path`.
fn finding(path: &str, (line, column): (usize, usize), message: String) -> Finding {
    Finding {
        path: path.to_owned(),
        line,
        column,
        rule: ID,
        message,
    }
}

/// What a place of the Rust names of [`PACKAGE`].
enum Named {
    /// A module, by its word, where its name is.
    Module(String, Span),
    /// A name that would hide the modules it reaches, said as the finding
    /// says it, where it is.
    Hidden(&'static str, Span),
}

/// Whether `token` is the identifier `word` or its raw form.
fn is_word(token: Option<&Token<'_>>, (word, raw): (&str, &str)) -> bool {
    matches!(token, Some(Token::Ident(ident)) if *ident == word || *ident == raw)
}

/// Whether `token` is the keyword `keyword`, which no raw identifier is.
fn is_keyword(token: Option<&Token<'_>>, keyword: &str) -> bool {
    matches!(token, Some(Token::Ident(ident)) if *ident == keyword)
}

/// What the element of a path under `wayland_backend::` that begins with
/// `first`, `second` after it, names; a group's elements read as one more
/// group, through `groups`.
fn element<'a>(
    first: &Token<'a>,
    second: Option<&Token<'a>>,
    groups: &mut Vec<Stream<'a>>,
    named: &mut Vec<Named>,
) {
    match first {
        Token::Group(group) if group.delimiter() == Delimiter::Brace => {
            groups.push(group.stream());
        }
        Token::Ident(ident) if *ident == "self" => {
            if is_keyword(second, "as") {
                named.push(Named::Hidden("an alias", ident.span()));
            }
        }
        Token::Ident(ident) => named.push(Named::Module(syntax::unraw(ident), ident.span())),
        Token::Punct(punct) if punct.as_char() == '*' => {
            named.push(Named::Hidden("a glob", punct.span()));
        }
        Token::Punct(punct) if punct.as_char() == '$' => {
            named.push(Named::Hidden("a macro's metavariable", punct.span()));
        }
        other => named.push(Named::Hidden(
            "a token that is no module's name",
            other.span(),
        )),
    }
}

/// What a group under `wayland_backend::` names: each element at its own
/// depth, a group within it read as one more -- without recursion, however
/// deep they nest.
fn grouped(group: Stream<'_>, named: &mut Vec<Named>) {
    let mut groups = vec![group];
    while let Some(stream) = groups.pop() {
        let tokens: Vec<Token<'_>> = stream.into_iter().collect();
        for (index, token) in tokens.iter().enumerate() {
            let begins = index == 0 || is_punct(tokens.get(index - 1), ',');
            if begins && !is_punct(Some(token), ',') {
                element(token, tokens.get(index + 1), &mut groups, named);
            }
        }
    }
}

/// What `tokens` name of [`PACKAGE`], every group read, a macro's body
/// among them.
fn named(tokens: Stream<'_>) -> Vec<Named> {
    let mut named = Vec::new();
    for stream in streams(tokens) {
        for (index, token) in stream.iter().enumerate() {
            if !is_word(Some(token), CRATE) {
                continue;
            }
            let next = stream.get(index + 1);
            if is_keyword(next, "as") {
                named.push(Named::Hidden("an alias", token.span()));
            } else if is_punct(next, ':') && is_punct(stream.get(index + 2), ':') {
                match stream.get(index + 3) {
                    Some(Token::Group(group)) if group.delimiter() == Delimiter::Brace => {
                        grouped(group.stream(), &mut named);
                    }
                    Some(after) => {
                        let mut groups = Vec::new();
                        element(after, stream.get(index + 4), &mut groups, &mut named);
                    }
                    None => {}
                }
            }
        }
    }
    named
}

/// The dependencies the manifest at `path` renames with `package`, by the
/// key each is declared under, read by atomos-cargo's model of a manifest
/// ([`atomos_cargo_workspace::manifest::renamed`]), where the tree has the file; what
/// cannot be read pushed to `found`.
fn renames(tree: &Tree, path: &str, found: &mut Vec<Finding>) -> Option<BTreeMap<String, String>> {
    let bytes = tree.file(path)?;
    let Ok(text) = std::str::from_utf8(bytes) else {
        found.push(finding(path, (0, 0), format!("{path} is no UTF-8")));
        return None;
    };
    atomos_cargo_workspace::manifest::renamed(text)
        .map_err(|unread| {
            found.push(finding(
                path,
                (unread.line(), 0),
                format!("{path} cannot be read: {}", atomos_error::said(&unread)),
            ));
        })
        .ok()
}

/// Every manifest that declares [`PACKAGE`] under another key than its
/// own, by which its Rust would name the crate unseen: each crate's, the
/// root's -- whose `[workspace.dependencies]` every crate inherits from --
/// and the fuzz targets', in each of its tables of dependencies.
fn renamed(tree: &Tree, found: &mut Vec<Finding>) {
    let mut manifests = manifests::crate_manifests(tree);
    manifests.extend([ROOT, FUZZ]);
    for path in manifests {
        let Some(renames) = renames(tree, path, found) else {
            continue;
        };
        for (key, package) in renames {
            if package == PACKAGE && key.replace('-', "_") != CRATE.0 {
                found.push(finding(
                    path,
                    (0, 0),
                    format!(
                        "depends on {PACKAGE} under the key `{key}`, by which its Rust would \
                         name the crate unseen: depend on it under its own name (roadmap M22.5)"
                    ),
                ));
            }
        }
    }
}

/// C-ADOPTED-1: the modules of [`PACKAGE`] atomos's Rust names are
/// [`NAMED`].
fn matched(tree: &Tree) -> Vec<Finding> {
    let mut found = Vec::new();
    renamed(tree, &mut found);
    let mut seen = BTreeSet::new();
    for (path, bytes) in tree.under(RUST) {
        // A file whose text never says the crate's name names no module of
        // it, and makes no alias that could hide one.
        if !syntax::is_rust(path)
            || !bytes
                .windows(CRATE.0.len())
                .any(|window| window == CRATE.0.as_bytes())
        {
            continue;
        }
        let tokens = match syntax::lexed(path, bytes, ID) {
            Ok((_, tokens)) => tokens,
            Err(unread) => {
                found.push(unread);
                continue;
            }
        };
        for place in named(tokens.stream()) {
            match place {
                Named::Module(module, _) if NAMED.contains(&module.as_str()) => {
                    seen.insert(module);
                }
                Named::Module(module, span) => found.push(finding(
                    path,
                    syntax::place(span),
                    format!(
                        "names {PACKAGE}'s `{module}`: atomos's Rust names of it {} alone -- its \
                         server half, `rs::server` (re-exported as `server`), is \
                         atomos-wayland-server's own, which bounds what a client sends \
                         (roadmap M22.5)",
                        NAMED.join(", ")
                    ),
                )),
                Named::Hidden(how, span) => found.push(finding(
                    path,
                    syntax::place(span),
                    format!(
                        "names {PACKAGE} through {how}, which hides the modules it reaches: \
                         name each by its path, one of {} (roadmap M22.5)",
                        NAMED.join(", ")
                    ),
                )),
            }
        }
    }
    if !seen.is_empty() {
        for row in NAMED {
            if !seen.contains(*row) {
                found.push(finding(
                    OWN,
                    (0, 0),
                    format!(
                        "lists {PACKAGE}'s `{row}`, which no Rust of the tree names any longer: \
                         the table follows the code (roadmap M22.132)"
                    ),
                ));
            }
        }
    }
    found
}

/// A workspace that inherits the upstream under its own name.
const WORKSPACE: (&str, &str) = (
    ROOT,
    "[workspace]\nmembers = [\"crates/*\"]\n\n[workspace.dependencies]\nwayland-backend = \"0.3.17\"\n",
);

/// A crate that depends on it as the workspace says.
const DEPENDENT: (&str, &str) = (
    "crates/atomos-wayland-protocols/Cargo.toml",
    "[package]\nname = \"atomos-wayland-protocols\"\n\n[dependencies]\nwayland-backend = { workspace = true }\n",
);

/// Rust that names every module of the table, each by its path.
const EVERY_ROW: (&str, &str) = (
    "crates/atomos-wayland-protocols/src/lib.rs",
    "use wayland_backend::client::ObjectId;\nuse wayland_backend::protocol::Message;\nuse wayland_backend::smallvec::SmallVec;\n",
);

/// The C-ADOPTED-1 rule.
pub(crate) const WAYLAND_BACKEND: Rule = Rule {
    id: ID,
    statement: "the modules of wayland-backend that atomos's Rust names are exactly client, protocol and smallvec: its server half is atomos-wayland-server's own (roadmap M22.5)",
    verifies: &[],
    // A table of three rows matched to the tree (decision 0279).
    class: Class::Positive,
    set: Set::Deps,
    // A row no Rust names any longer is a finding of the tree as a whole,
    // said at the table (OWN), which is one of the rule's places.
    reach: Reach::Tree,
    places: &[ROOT, "crates/", FUZZ, "fuzz/targets/", OWN],
    reads: Reads::Tokens,
    check: matched,
    breakers: Cases::of(&[
        Breaker {
            name: "a crate naming the server half by its path",
            files: &[
                WORKSPACE,
                DEPENDENT,
                EVERY_ROW,
                (
                    "crates/atomos-wayland-protocols/src/server.rs",
                    "use wayland_backend::rs::server::Backend;\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-wayland-protocols/src/server.rs",
                line: 1,
                says: "names wayland-backend's `rs`: atomos's Rust names of it client, protocol, smallvec alone -- its server half, `rs::server` (re-exported as `server`), is",
            }]),
        },
        Breaker {
            name: "a crate naming the server half by its re-export",
            files: &[(
                "crates/atomos-a/src/lib.rs",
                "fn f() { let _ = wayland_backend::server::Backend::<()>::new; }\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 1,
                says: "names wayland-backend's `server`: atomos's Rust names of it client, protocol, smallvec alone -- its server half, `rs::server` (re-exported as `server`), is",
            }]),
        },
        Breaker {
            name: "a crate naming it in a group",
            files: &[(
                "crates/atomos-a/src/lib.rs",
                "use wayland_backend::{protocol::Message, rs::server};\n",
            )],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-a/src/lib.rs",
                    line: 1,
                    says: "names wayland-backend's `rs`: atomos's Rust names of it client, protocol, smallvec alone -- its server half, `rs::server` (re-exported as `server`), is",
                },
                Expected {
                    path: "crates/atomos-conformance/src/upstreams.rs",
                    line: 0,
                    says: "lists wayland-backend's `client`, which no Rust of the tree names any longer: the table follows the code (roadmap M22.132)",
                },
                Expected {
                    path: "crates/atomos-conformance/src/upstreams.rs",
                    line: 0,
                    says: "lists wayland-backend's `smallvec`, which no Rust of the tree names any longer: the table follows the code (roadmap M22.132)",
                },
            ]),
        },
        Breaker {
            name: "a crate naming it in a group within a group",
            files: &[(
                "crates/atomos-a/src/lib.rs",
                "use wayland_backend::{protocol::{Argument, Message}, {rs::server::Handle}};\n",
            )],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-a/src/lib.rs",
                    line: 1,
                    says: "names wayland-backend's `rs`: atomos's Rust names of it client, protocol, smallvec alone -- its server half, `rs::server` (re-exported as `server`), is",
                },
                Expected {
                    path: "crates/atomos-conformance/src/upstreams.rs",
                    line: 0,
                    says: "lists wayland-backend's `client`, which no Rust of the tree names any longer: the table follows the code (roadmap M22.132)",
                },
                Expected {
                    path: "crates/atomos-conformance/src/upstreams.rs",
                    line: 0,
                    says: "lists wayland-backend's `smallvec`, which no Rust of the tree names any longer: the table follows the code (roadmap M22.132)",
                },
            ]),
        },
        Breaker {
            name: "a crate taking every module by a glob",
            files: &[("crates/atomos-a/src/lib.rs", "use wayland_backend::*;\n")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 1,
                says: "names wayland-backend through a glob, which hides the modules it reaches: name each by its path, one of client, protocol, smallvec (roadmap M22.5)",
            }]),
        },
        Breaker {
            name: "a crate taking every module by a glob in a group",
            files: &[(
                "crates/atomos-a/src/lib.rs",
                "use wayland_backend::{protocol, *};\n",
            )],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-a/src/lib.rs",
                    line: 1,
                    says: "names wayland-backend through a glob, which hides the modules it reaches: name each by its path, one of client, protocol, smallvec (roadmap M22.5)",
                },
                Expected {
                    path: "crates/atomos-conformance/src/upstreams.rs",
                    line: 0,
                    says: "lists wayland-backend's `client`, which no Rust of the tree names any longer: the table follows the code (roadmap M22.132)",
                },
                Expected {
                    path: "crates/atomos-conformance/src/upstreams.rs",
                    line: 0,
                    says: "lists wayland-backend's `smallvec`, which no Rust of the tree names any longer: the table follows the code (roadmap M22.132)",
                },
            ]),
        },
        Breaker {
            name: "a crate naming the crate under another name",
            files: &[(
                "crates/atomos-a/tests/server.rs",
                "use wayland_backend as backend;\nfn f() { let _ = backend::rs::server::Backend::<()>::new; }\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/tests/server.rs",
                line: 1,
                says: "names wayland-backend through an alias, which hides the modules it reaches: name each by its path, one of client, protocol, smallvec (roadmap M22.5)",
            }]),
        },
        Breaker {
            name: "a crate naming the crate itself under another name in a group",
            files: &[(
                "crates/atomos-a/src/lib.rs",
                "use wayland_backend::{self as backend};\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 1,
                says: "names wayland-backend through an alias, which hides the modules it reaches: name each by its path, one of client, protocol, smallvec (roadmap M22.5)",
            }]),
        },
        Breaker {
            name: "a crate binding the crate under another name",
            files: &[(
                "crates/atomos-a/src/lib.rs",
                "extern crate wayland_backend as backend;\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 1,
                says: "names wayland-backend through an alias, which hides the modules it reaches: name each by its path, one of client, protocol, smallvec (roadmap M22.5)",
            }]),
        },
        Breaker {
            name: "a crate naming it by raw identifiers",
            files: &[(
                "crates/atomos-a/src/lib.rs",
                "use r#wayland_backend::r#rs::server::Backend;\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 1,
                says: "names wayland-backend's `rs`: atomos's Rust names of it client, protocol, smallvec alone -- its server half, `rs::server` (re-exported as `server`), is",
            }]),
        },
        Breaker {
            name: "a crate naming it in a macro's body",
            files: &[(
                "crates/atomos-a/src/lib.rs",
                "fn f() { assert!(wayland_backend::rs::server::Backend::<()>::new().is_ok()); }\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 1,
                says: "names wayland-backend's `rs`: atomos's Rust names of it client, protocol, smallvec alone -- its server half, `rs::server` (re-exported as `server`), is",
            }]),
        },
        Breaker {
            name: "a macro naming a module by its metavariable",
            files: &[(
                "crates/atomos-a/src/lib.rs",
                "macro_rules! backend {\n    ($half:ident) => {\n        wayland_backend::$half::Backend\n    };\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 3,
                says: "names wayland-backend through a macro's metavariable, which hides the modules it reaches: name each by its path, one of client, protocol, smallvec (roadmap",
            }]),
        },
        Breaker {
            name: "a fuzz target naming it",
            files: &[(
                "fuzz/targets/serve.rs",
                "fn main() { let _ = wayland_backend::rs::server::Backend::<()>::new; }\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "fuzz/targets/serve.rs",
                line: 1,
                says: "names wayland-backend's `rs`: atomos's Rust names of it client, protocol, smallvec alone -- its server half, `rs::server` (re-exported as `server`), is",
            }]),
        },
        Breaker {
            name: "a row of the table that no Rust names any longer",
            files: &[
                WORKSPACE,
                DEPENDENT,
                (
                    "crates/atomos-wayland-protocols/src/lib.rs",
                    "use wayland_backend::client::ObjectId;\nuse wayland_backend::protocol::Message;\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-conformance/src/upstreams.rs",
                line: 0,
                says: "lists wayland-backend's `smallvec`, which no Rust of the tree names any longer: the table follows the code (roadmap M22.132)",
            }]),
        },
        Breaker {
            name: "a crate depending on the package under another key",
            files: &[(
                "crates/atomos-a/Cargo.toml",
                "[package]\nname = \"atomos-a\"\n\n[dev-dependencies]\nbackend = { package = \"wayland-backend\", version = \"0.3.17\" }\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/Cargo.toml",
                line: 0,
                says: "depends on wayland-backend under the key `backend`, by which its Rust would name the crate unseen: depend on it under its own name (roadmap M22.5)",
            }]),
        },
        Breaker {
            name: "a crate inheriting the package under the workspace's other key",
            files: &[
                (
                    ROOT,
                    "[workspace]\nmembers = [\"crates/*\"]\n\n[workspace.dependencies]\nbackend = { package = \"wayland-backend\", version = \"0.3.17\" }\n",
                ),
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\n\n[dependencies]\nbackend = { workspace = true }\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "Cargo.toml",
                line: 0,
                says: "depends on wayland-backend under the key `backend`, by which its Rust would name the crate unseen: depend on it under its own name (roadmap M22.5)",
            }]),
        },
        Breaker {
            name: "the fuzz targets depending on it under another key",
            files: &[(
                FUZZ,
                "[package]\nname = \"atomos-fuzz\"\n\n[dependencies]\nbackend = { package = \"wayland-backend\", version = \"0.3.17\" }\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "fuzz/Cargo.toml",
                line: 0,
                says: "depends on wayland-backend under the key `backend`, by which its Rust would name the crate unseen: depend on it under its own name (roadmap M22.5)",
            }]),
        },
        Breaker {
            name: "a manifest that is no TOML",
            files: &[WORKSPACE, ("crates/atomos-a/Cargo.toml", "[package\n")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/Cargo.toml",
                line: 1,
                says: "crates/atomos-a/Cargo.toml cannot be read: line 1, \"[package\", is no TOML: TOML parse error at line 1, column 9\n  |\n1 | [package\n  |         ^\nunclosed table,",
            }]),
        },
        Breaker {
            name: "a Rust file that says the crate's name and no lexer reads",
            files: &[(
                "crates/atomos-a/src/lib.rs",
                "fn wayland_backend() { \"open }\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 0,
                says: "is no Rust the rule can read (line 1, column 24: cannot parse string into token stream; the compiler refuses it too)",
            }]),
        },
    ]),
    passers: Cases::of(&[
        Case {
            name: "every module of the table named, by paths, groups and a group within a group",
            files: &[
                WORKSPACE,
                DEPENDENT,
                (
                    "crates/atomos-wayland-protocols/src/lib.rs",
                    "use wayland_backend::protocol::{Argument, Message};\nuse wayland_backend::{client::{Backend, ObjectId}, {smallvec::SmallVec}};\nuse wayland_backend::{self, protocol as vocabulary};\n",
                ),
                (
                    "crates/atomos-wayland-server/src/lib.rs",
                    "//! Not wayland_backend::rs::server: a comment.\npub use wayland_backend::protocol;\nfn f() -> &'static str { let rs = 1; let server = rs; \"wayland_backend::rs::server\" }\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a workspace whose Rust names no module of the upstream",
            files: &[
                (ROOT, "[workspace]\nmembers = [\"crates/*\"]\n"),
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\n",
                ),
                ("crates/atomos-a/src/lib.rs", "fn rs() -> u8 { 1 }\n"),
            ],
            links: &[],
        },
    ]),
};

#[cfg(test)]
mod tests {
    use crate::Tree;

    /// The directories of the repository the test reads, each with its
    /// path from the root and named beneath the root, so that a change to
    /// one tests it (M0.27).
    const PLACES: [(&str, &str); 2] = [
        (
            "crates",
            concat!(env!("CARGO_MANIFEST_DIR"), "/../../crates"),
        ),
        (
            "fuzz/targets",
            concat!(env!("CARGO_MANIFEST_DIR"), "/../../fuzz/targets"),
        ),
    ];
    /// Each workspace's manifest, by its path from the root, named the
    /// same way.
    const MANIFESTS: [(&str, &str); 2] = [
        (
            super::ROOT,
            concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.toml"),
        ),
        (
            super::FUZZ,
            concat!(env!("CARGO_MANIFEST_DIR"), "/../../fuzz/Cargo.toml"),
        ),
    ];

    /// Every manifest of the repository beneath `directory`, which is
    /// `place` from the root, and every Rust file there that says the
    /// upstream's name, inserted into `tree` by its path from the root:
    /// the directories walked without recursion, a link never followed, a
    /// build's output never read.
    fn insert_under(tree: &mut Tree, place: &str, directory: &str) {
        let top = std::path::Path::new(directory);
        let mut open = vec![top.to_path_buf()];
        while let Some(directory) = open.pop() {
            for entry in std::fs::read_dir(&directory).expect("a directory listed") {
                let entry = entry.expect("an entry");
                let path = entry.path();
                let kind = entry.file_type().expect("its type");
                if kind.is_dir() && entry.file_name() != "target" {
                    open.push(path);
                    continue;
                }
                let relative = format!(
                    "{place}/{}",
                    path.strip_prefix(top)
                        .expect("beneath its place")
                        .to_string_lossy()
                );
                let manifest = relative.ends_with("/Cargo.toml");
                if !kind.is_file() || !(manifest || crate::syntax::is_rust(&relative)) {
                    continue;
                }
                let bytes = std::fs::read(&path).expect("a file");
                let says = bytes
                    .windows(super::CRATE.0.len())
                    .any(|window| window == super::CRATE.0.as_bytes());
                if manifest || says {
                    tree.insert(relative, bytes);
                }
            }
        }
    }

    /// C-ADOPTED-1 never passes emptily on atomos's own tree: the tree
    /// names wayland-backend's modules, exactly the table's, and the rule
    /// finds nothing in it.
    ///
    /// Verifies: C-ADOPTED-1. Technique: a test of the repository itself,
    /// its manifests and every Rust file that says the crate's name.
    /// Oracle: roadmap M22.5 -- atomos-wayland-server is the server's side,
    /// and wayland-backend stays for its vocabulary and its client side.
    #[test]
    fn atomos_s_own_tree_names_the_upstream_s_listed_modules_alone() {
        let mut tree = Tree::new();
        for (place, directory) in PLACES {
            insert_under(&mut tree, place, directory);
        }
        for (manifest, path) in MANIFESTS {
            tree.insert(manifest, std::fs::read(path).expect("a manifest"));
        }
        let mut named: Vec<String> = Vec::new();
        for (path, bytes) in tree.under(super::RUST) {
            if crate::syntax::is_rust(path) {
                let (_, tokens) = crate::syntax::lexed(path, bytes, super::ID).expect("lexed");
                named.extend(
                    super::named(tokens.stream())
                        .into_iter()
                        .filter_map(|place| match place {
                            super::Named::Module(module, _) => Some(module),
                            super::Named::Hidden(..) => None,
                        }),
                );
            }
        }
        named.sort();
        named.dedup();
        assert_eq!(named, super::NAMED);
        let judged = super::matched(&tree);
        assert!(judged.is_empty(), "{judged:?}");
    }

    /// A row of the table no Rust names any longer is said at the table,
    /// and the table is one of the rule's places, so that a finding is
    /// always of a place the rule reads -- as the dependency rules' fuzz
    /// target holds every finding (its input of 2026-12-28-12 found one
    /// said elsewhere).
    ///
    /// Verifies: C-ADOPTED-1. (decision 0279). Technique: the first passing
    /// case with the module `client` no longer named. Oracle: the rule's
    /// own word -- each finding in a file of its tree or at a place it
    /// names ([`crate::Rule::places`]).
    #[test]
    fn a_row_no_rust_names_any_longer_is_said_at_the_table_among_the_places() {
        let case = &super::WAYLAND_BACKEND.passers.all()[0];
        let mut tree = Tree::new();
        for (path, text) in case.files {
            let text = text.replace("client::{Backend, ObjectId}, ", "");
            tree.insert(*path, text.into_bytes());
        }
        let judged = super::matched(&tree);
        let paths: Vec<&str> = judged.iter().map(|finding| finding.path.as_str()).collect();
        assert_eq!(paths, [super::OWN]);
        assert!(judged[0].message.contains("`client`"), "{}", judged[0]);
        assert!(super::WAYLAND_BACKEND.places.contains(&super::OWN));
    }
}
