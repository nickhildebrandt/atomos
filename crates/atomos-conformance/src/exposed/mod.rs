// SPDX-License-Identifier: Apache-2.0

//! §5d rules 56 and 57: what is done with a secret once it is exposed. A
//! secret is held in `atomos_secret`'s types and read by one word,
//! `expose_secret` (decision 0156), which gives plain bytes or text: no
//! type can keep what is done with them from compiling, so these two rules
//! read it, as rule 48's reads the derived `Debug` (decision 0156's
//! sentence on checks for an absence admits a rule only where construction
//! cannot hold; here it cannot).
//!
//! [`COMPARED`] (C-SECRET-2), a secret compared in constant time: in the
//! product's code of every crate whose own code is built with
//! `atomos-cryptography`, and of that crate itself, no exposed secret is an
//! operand of `==` or `!=`, the receiver or argument of `eq` or `ne` --
//! called as a method or by its trait's path, `PartialEq::eq(..)` -- or an
//! operand of `assert_eq!`, `assert_ne!` or their `debug_` forms. Such a
//! comparison stops at the first byte that differs, and its time tells an
//! attacker who can ask again how much of a guess was right (the assurance
//! drill's K1: `Code::is` of atomos-recovery written so, which every test
//! passed). Two secrets are compared by
//! `atomos_cryptography::secret::equal_held`, a secret against bytes by
//! `secret::equal`. A crate without `atomos-cryptography` cannot call
//! either and is not read: rule 56 says what two such crates compared when
//! the rule was made.
//!
//! [`SAID`] (C-SECRET-3), no secret said: in the product's code of every
//! crate, no exposed secret is a text argument of a macro that makes text
//! -- `format!`, `format_args!`, `write!` and `writeln!` after their
//! destination, `print!`, `println!`, `eprint!`, `eprintln!`, `panic!`,
//! `unreachable!`, `todo!`, `unimplemented!`, `anyhow!`, `bail!`, the
//! messages of `assert!`, `debug_assert!` and `ensure!` after their
//! condition, the operands and messages of `assert_eq!`, `assert_ne!` and
//! their `debug_` forms, which a failing assertion prints, the journal's
//! `event!` after its priority and message, and every macro whose name ends
//! in `say`, `log`, `info`, `warn`, `error`, `debug`, `trace`, `notice`,
//! `note` or `journal` (atomos-output's `say!`, and atomos-dyndns's, whose
//! `to journal;` before its arguments is passed over) -- nor named in such
//! a macro's format string as a capture, `{name}`; nor an operand of an
//! error's construction: a struct literal, or a call, of a path one of
//! whose segments is an error's type -- one the product's code of the tree
//! declares so, deriving `Error` by any path or implementing a trait named
//! `Error`, whatever its name (`Unkeyed::Short { .. }`,
//! `Refusal::Wrong(..)`), or a type named `Error` or ending in `Error`,
//! another crate's among them (`Error::Refused { .. }`,
//! `std::io::Error::other(..)`); `Self` is read as the type of the `impl`
//! it is written in (`Self::Short { .. }` within `impl Unkeyed`). What a
//! log, a message or an error says cannot be taken back (the assurance
//! drill's L1: atomos-dyndns's start line written with its TSIG key, which
//! one claim on one machine saw). A macro that makes text whose arguments
//! are no expressions the rule can read is a finding too. Its exceptions
//! are the writers that render a secret into text for its consumer, each
//! named in [`WRITERS`] with its reason, which [`COMPARED`] reads all the
//! same; and a `format!` handed straight to `SecretString::from`, by that
//! name or `atomos_secret`'s path, keeps its text a secret and passes: it
//! is the one function of the secret types a `String` is handed to.
//!
//! **An exposed secret** is a call of `expose_secret()` or
//! `expose_secret_mut()` -- of any type, the word a read of a secret is
//! found by -- through only what keeps its bytes: a reference, a
//! dereference, parentheses, `?`, `.trim()`, `.trim_start()`,
//! `.trim_end()`, `.as_bytes()`, `.as_str()`, `.as_slice()`, `.as_ref()`,
//! `.to_owned()`, `.to_string()`, `.to_vec()`, `.clone()`, `.map_err(..)`,
//! `.context(..)`, `.with_context(..)`, a reading as UTF-8
//! (`str::from_utf8`, `String::from_utf8_lossy`), `Some(..)` and `Ok(..)`
//! around it, a block whose value it is, and an `Option`'s or a `Result`'s
//! `.map(..)` of a function or a closure that exposes one
//! (`.map(SecretString::expose_secret)`); or a name bound to one -- by a
//! `let`, an `if let`, a `while let` or a `match` arm whose pattern is the
//! name, or `Ok(..)` or `Some(..)` around it --, within the block it is
//! bound in and until it is bound again: any other pattern of an arm, an
//! `if let`, a closure or a `for` binds a name anew. A length (`.len()`) is
//! no secret, and a part of it -- a byte or a range of its bytes, `[0]`,
//! `[..at]` -- or a value made from it by any other call -- a key read from
//! it, a part of it parsed -- is no exposed secret: a buffer may hold a
//! public name before its secret (atomos-keyring's request), and what is
//! made of it is the maker's to say.
//!
//! A file of the product that holds the word `expose_secret` and does not
//! parse is a finding (fail closed); one without the word can break neither
//! rule and is not read. What the reading cannot see, said: a secret
//! compared or put into text by a function -- `starts_with`, `contains`,
//! `cmp`, a lookup in a set or a map, a `match` on its bytes, `push_str`,
//! `write_all` --, a name bound by a `let` without a value and given one
//! later, a part of a secret compared or said by a range of its bytes, a
//! secret held outside the secret types, an error of another crate's type
//! not named `Error` or ending in it, a field of `event!`'s, and what a
//! macro of the crate's own writes from its arguments. Review holds them.

use std::collections::{BTreeMap, BTreeSet};

use syn::parse::Parser as _;
use syn::spanned::Spanned as _;
use syn::visit::{self, Visit};

use crate::domains::in_crate;
use crate::errors::causes::placeholders;
use crate::manifests::{
    BUILT_WITH, ROOT, crate_directories, package_name, packages, root_manifest, toml_of,
    workspace_dependencies,
};
use crate::secrets::{Place, derives, is_tests};
use crate::syntax::{self, holds, is_test, last_name};
use crate::test_code::{CRATES, TestCode};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The id of [`COMPARED`] (decision 0279).
const COMPARED_ID: &str = "C-SECRET-2";

/// The id of [`SAID`] (decision 0279).
const SAID_ID: &str = "C-SECRET-3";

/// The crate whose comparisons [`COMPARED`] names, and whose dependents it
/// reads.
const CRYPTOGRAPHY: &str = "atomos-cryptography";

/// The word every exposed secret is read by: a file without it is not
/// read.
const EXPOSE: &[u8] = b"expose_secret";

/// The methods that expose a secret.
const EXPOSING: &[&str] = &["expose_secret", "expose_secret_mut"];

/// The methods that keep what they are called on: its bytes, or a part of
/// them that is still the secret.
const KEEPING: &[&str] = &[
    "as_bytes",
    "as_ref",
    "as_slice",
    "as_str",
    "clone",
    "context",
    "map_err",
    "to_owned",
    "to_string",
    "to_vec",
    "trim",
    "trim_end",
    "trim_start",
    "with_context",
];

/// The functions whose value carries their one argument: a reading of
/// bytes as text, and an `Option`'s or a `Result`'s value.
const CARRYING: &[&str] = &["Ok", "Some", "from_utf8", "from_utf8_lossy"];

/// The macros that make text, each with how many of its arguments come
/// before its text: a destination, a condition, a journal entry's
/// priority and message. An assertion of equality prints its operands
/// where it fails, so they are its text.
const TEXT_MACROS: &[(&str, usize)] = &[
    ("anyhow", 0),
    ("assert", 1),
    ("assert_eq", 0),
    ("assert_ne", 0),
    ("bail", 0),
    ("debug_assert", 1),
    ("debug_assert_eq", 0),
    ("debug_assert_ne", 0),
    ("ensure", 1),
    ("eprint", 0),
    ("eprintln", 0),
    ("event", 2),
    ("format", 0),
    ("format_args", 0),
    ("panic", 0),
    ("print", 0),
    ("println", 0),
    ("todo", 0),
    ("unimplemented", 0),
    ("unreachable", 0),
    ("write", 1),
    ("writeln", 1),
];

/// The endings of the names of the macros that say something to a log or
/// a person: `say!`, a journal's, a logger's.
const SAYING: &[&str] = &[
    "debug", "error", "info", "journal", "log", "note", "notice", "say", "trace", "warn",
];

/// The macros that compare their first two arguments.
const EQUALITIES: &[&str] = &[
    "assert_eq",
    "assert_ne",
    "debug_assert_eq",
    "debug_assert_ne",
];

/// The one function of `atomos_secret`'s that keeps a text a `format!`
/// made for it a secret, by its type and its name: `SecretBox::new` takes
/// a box and `atomos_secret`'s `Bytes` no `String`, so a `Bytes::from` of
/// a `format!` is another crate's, `bytes`', which keeps nothing.
const KEEPER: [&str; 2] = ["SecretString", "from"];

/// The crate whose type [`KEEPER`] names.
const SECRET_CRATE: &str = "atomos_secret";

/// The word every declaration of an error holds, a derive's or an
/// `impl`'s: a file without it declares none and is not read for them.
const ERROR: &[u8] = b"Error";

/// The constructors whose one field an exposed secret's binding keeps:
/// `Ok(text)`, `Some(text)`.
const CARRIERS: &[&str] = &["Ok", "Some"];

/// The writers that render a secret into text for its consumer, each by
/// its file and function, with its reason: [`SAID`] does not read them.
pub(crate) const WRITERS: &[(&str, &str, &str)] = &[
    (
        "crates/atomos-cli/src/testing/handing.rs",
        "devices",
        "the hand-over of the devices' WireGuard keys to the machine under test: a line of each \
         device's file, which the test's prober joins the machine's tunnels with (Q-158, Q-251)",
    ),
    (
        "crates/atomos-cli/src/testing/handing.rs",
        "lent",
        "the hand-over of a borrowed device's WireGuard key to the machine under test, the same \
         line as `devices` writes (Q-158, Q-251)",
    ),
];

/// §5d rule 56.
pub(crate) const COMPARED: Rule = Rule {
    id: COMPARED_ID,
    statement: "a secret compared in constant time: in a crate built with atomos-cryptography, no \
            exposed secret is compared by ==, !=, eq, ne or an assertion of equality",
    verifies: &[],
    // A security invariant (decision 0279): a comparison of a secret that
    // stops at its first difference tells it by its time.
    class: Class::Security,
    set: Set::Lint,
    // A file's findings rest on its crate's manifest, and on the module
    // graph that says which file is a test's.
    reach: Reach::Tree,
    places: &[ROOT, CRATES],
    reads: Reads::Rust,
    check: compared,
    breakers: Cases::of(&[
        Breaker {
            name: "the drilled form: two codes compared by ==",
            files: &[
                (
                    "Cargo.toml",
                    "[workspace.dependencies]\n\
                     atomos-cryptography = { path = \"crates/atomos-cryptography\" }\n",
                ),
                (
                    "crates/atomos-recovery/Cargo.toml",
                    "[package]\nname = \"atomos-recovery\"\n[dependencies]\n\
                     atomos-cryptography = { workspace = true }\n",
                ),
                (
                    "crates/atomos-recovery/src/code.rs",
                    "impl Code {\n    pub(crate) fn is(&self, other: &Self) -> bool {\n        \
                     self.secret.expose_secret() == other.secret.expose_secret()\n    }\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-recovery/src/code.rs",
                line: 3,
                says: "an exposed secret is compared by ==, which stops",
            }]),
        },
        Breaker {
            name: "a token compared by != with what a request carries",
            files: &[
                (
                    "crates/atomos-testkit/Cargo.toml",
                    "[package]\nname = \"atomos-testkit\"\n[dependencies.atomos-cryptography]\n\
                     workspace = true\n",
                ),
                (
                    "crates/atomos-testkit/src/published.rs",
                    "fn refused(given: &str, wanted: &SecretString) -> bool {\n    \
                     given != wanted.expose_secret().trim()\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-testkit/src/published.rs",
                line: 2,
                says: "an exposed secret is compared by !=, which stops",
            }]),
        },
        Breaker {
            name: "a passphrase compared by eq, and by ne",
            files: &[
                (
                    "crates/atomos-cli/Cargo.toml",
                    "[package]\nname = \"atomos-cli\"\n[target.'cfg(unix)'.dependencies]\n\
                     atomos-cryptography = \"1\"\n",
                ),
                (
                    "crates/atomos-cli/src/admin/mod.rs",
                    "fn same(one: &SecretString, again: &SecretString) -> bool {\n    \
                     one.expose_secret().as_bytes().eq(again.expose_secret().as_bytes())\n}\n\
                     fn other(one: &SecretString, typed: &str) -> bool {\n    \
                     typed.ne(&one.expose_secret())\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-cli/src/admin/mod.rs",
                    line: 2,
                    says: "an exposed secret is compared by eq, which stops",
                },
                Expected {
                    path: "crates/atomos-cli/src/admin/mod.rs",
                    line: 5,
                    says: "an exposed secret is compared by ne, which stops",
                },
            ]),
        },
        Breaker {
            name: "a secret compared through a name bound to it, and asserted equal",
            files: &[
                (
                    "crates/atomos-node/Cargo.toml",
                    "[package]\nname = \"atomos-node\"\n[dependencies]\n\
                     crypto = { package = \"atomos-cryptography\", path = \"../x\" }\n",
                ),
                (
                    "crates/atomos-node/src/cluster.rs",
                    "fn kept(held: &[u8], contents: &SecretString) -> bool {\n    \
                     let contents = contents.expose_secret().as_bytes();\n    \
                     debug_assert_eq!(held.len(), contents.len());\n    \
                     assert_ne!(contents, b\"\", \"a key\");\n    \
                     if held.is_empty() { return false; }\n    held == contents\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-node/src/cluster.rs",
                    line: 4,
                    says: "an exposed secret is compared by assert_ne!, which stops",
                },
                Expected {
                    path: "crates/atomos-node/src/cluster.rs",
                    line: 6,
                    says: "an exposed secret is compared by ==, which stops",
                },
            ]),
        },
        Breaker {
            name: "atomos-cryptography's own code",
            files: &[
                (
                    "crates/atomos-cryptography/Cargo.toml",
                    "[package]\nname = \"atomos-cryptography\"\n",
                ),
                (
                    "crates/atomos-cryptography/src/chap.rs",
                    "fn verified(secret: &Bytes, answer: &[u8]) -> bool {\n    \
                     *secret.expose_secret() == *answer\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-cryptography/src/chap.rs",
                line: 2,
                says: "an exposed secret is compared by ==, which stops",
            }]),
        },
        Breaker {
            name: "eq and ne called by their trait's path",
            files: &[
                (
                    "crates/atomos-https/Cargo.toml",
                    "[package]\nname = \"atomos-https\"\n[dependencies]\natomos-cryptography = \"1\"\n",
                ),
                (
                    "crates/atomos-https/src/proxy.rs",
                    "fn same(one: &Key, other: &Key) -> bool {\n    \
                     PartialEq::eq(one.expose_secret(), other.expose_secret())\n        \
                     || std::cmp::PartialEq::ne(&one.expose_secret(), &other.expose_secret())\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-https/src/proxy.rs",
                    line: 2,
                    says: "an exposed secret is compared by PartialEq::eq, which stops",
                },
                Expected {
                    path: "crates/atomos-https/src/proxy.rs",
                    line: 3,
                    says: "an exposed secret is compared by std::cmp::PartialEq::ne, which stops",
                },
            ]),
        },
        Breaker {
            name: "a comparison within a writer the rule of what is said names",
            files: &[
                (
                    "crates/atomos-cli/Cargo.toml",
                    "[package]\nname = \"atomos-cli\"\n[dependencies]\natomos-cryptography = \"1\"\n",
                ),
                (
                    "crates/atomos-cli/src/testing/handing.rs",
                    "pub(super) fn devices(lines: &mut String, joining: &Joining) {\n    \
                     if joining.handed().expose_secret() != joining.lent().expose_secret() { return; }\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-cli/src/testing/handing.rs",
                line: 2,
                says: "an exposed secret is compared by !=, which stops",
            }]),
        },
        Breaker {
            name: "a product's file that does not parse",
            files: &[
                (
                    "crates/atomos-node/Cargo.toml",
                    "[package]\nname = \"atomos-node\"\n[dependencies]\natomos-cryptography = \"1\"\n",
                ),
                (
                    "crates/atomos-node/src/lib.rs",
                    "fn f() { x.expose_secret( }",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-node/src/lib.rs",
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
        Breaker {
            name: "manifests that are no TOML",
            files: &[
                ("Cargo.toml", "[workspace\n"),
                ("crates/atomos-node/Cargo.toml", "[package\n"),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "Cargo.toml",
                    line: 1,
                    says: "Cargo.toml is no TOML",
                },
                Expected {
                    path: "crates/atomos-node/Cargo.toml",
                    line: 1,
                    says: "crates/atomos-node/Cargo.toml is no TOML",
                },
            ]),
        },
    ]),
    passers: Cases::of(&[
        Case {
            name: "lengths, parts made by a call, and the constant-time comparisons",
            files: &[
                (
                    "crates/atomos-engine/Cargo.toml",
                    "[package]\nname = \"atomos-engine\"\n[dependencies]\natomos-cryptography = \"1\"\n",
                ),
                (
                    "crates/atomos-engine/src/sandbox/mod.rs",
                    "fn f(commands: &Bytes, held: &Key, other: &Key) -> Result<bool, Error> {\n    \
                     if held.expose_secret().len() == KEY { return Ok(true); }\n    \
                     if KEY.eq(&held.expose_secret().len()) { return Ok(true); }\n    \
                     if decoded(commands.expose_secret())?.shape.ids() != Ids::Own { return Ok(false); }\n    \
                     let first = held.expose_secret()[0];\n    \
                     Ok(secret::equal_held(held, other) && secret::equal(held.expose_secret(), b\"k\"))\n}\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a name bound to a secret, bound again, and one of another block",
            files: &[
                (
                    "crates/atomos-engine/Cargo.toml",
                    "[package]\nname = \"atomos-engine\"\n[dependencies]\natomos-cryptography = \"1\"\n",
                ),
                (
                    "crates/atomos-engine/src/peers.rs",
                    "fn f(key: &Key, entries: &[Entry]) -> bool {\n    \
                     { let kept = key.expose_secret(); use_it(kept); }\n    \
                     let kept = entries.len();\n    if kept == 2 { return true; }\n    \
                     let held = key.expose_secret();\n    \
                     entries.iter().any(|held| held == \"x\")\n        \
                     || match entries.first() { Some(held) => held == \"y\", None => false }\n}\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a crate without atomos-cryptography, and one that has it for its tests alone",
            files: &[
                (
                    "crates/atomos-clipboard-history/Cargo.toml",
                    "[package]\nname = \"atomos-clipboard-history\"\n[dependencies]\n\
                     atomos-secret = \"1\"\n[dev-dependencies]\natomos-cryptography = \"1\"\n",
                ),
                (
                    "crates/atomos-clipboard-history/src/keeping.rs",
                    "impl PartialEq for Text {\n    fn eq(&self, other: &Self) -> bool {\n        \
                     self.expose_secret() == other.expose_secret()\n    }\n}\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "the tests, inline and in a file a test's cfg declares",
            files: &[
                (
                    "crates/atomos-vault/Cargo.toml",
                    "[package]\nname = \"atomos-vault\"\n[dependencies]\natomos-cryptography = \"1\"\n",
                ),
                (
                    "crates/atomos-vault/src/lib.rs",
                    "#[cfg(test)]\nmod tests;\n#[cfg(test)]\nmod inline {\n    #[test]\n    \
                     fn read() { assert_eq!(read().expose_secret(), b\"hunter2\"); }\n}\n",
                ),
                (
                    "crates/atomos-vault/src/tests.rs",
                    "#[test]\nfn read() { assert!(read().expose_secret() == b\"hunter2\"); }\n",
                ),
                (
                    "crates/atomos-vault/tests/vault.rs",
                    "#[test]\nfn read() { assert_eq!(read().expose_secret(), b\"hunter2\"); }\n",
                ),
            ],
            links: &[],
        },
    ]),
};

/// §5d rule 57.
pub(crate) const SAID: Rule = Rule {
    id: SAID_ID,
    statement: "no secret said: no exposed secret is handed to a macro that makes text or to an \
            error's construction, but by a writer named for its consumer",
    verifies: &[],
    // A security invariant (decision 0279): no secret written to a log, a
    // message or an error, the second form of "no secret printed".
    class: Class::Security,
    set: Set::Lint,
    // Which file is a test's rests on the module graph.
    reach: Reach::Tree,
    places: &[CRATES],
    reads: Reads::Rust,
    check: said,
    breakers: Cases::of(&[
        Breaker {
            name: "the drilled form: the TSIG key in the start's journal line",
            files: &[(
                "crates/atomos-dyndns/src/main.rs",
                "fn run(settings: &Settings, secret: &SecretString) {\n    \
                 say!(Priority::Info, \"{}: {}\", settings.said(), secret.expose_secret().trim());\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-dyndns/src/main.rs",
                line: 2,
                says: "an exposed secret is handed to say!, whose text",
            }]),
        },
        Breaker {
            name: "a name bound to a secret, said as a capture",
            files: &[(
                "crates/atomos-dyndns/src/main.rs",
                "fn run(secret: &SecretString) {\n    let key = secret.expose_secret();\n    \
                 if key.is_empty() { return; }\n    say!(Priority::Info, \"the key {key}\");\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-dyndns/src/main.rs",
                line: 4,
                says: "key, bound to an exposed secret, is written into say!'s text",
            }]),
        },
        Breaker {
            name: "a secret read as text and trimmed, handed to anyhow and to write",
            files: &[(
                "crates/atomos-feeds/src/fed.rs",
                "fn fed(key: &Bytes, lines: &mut String) -> anyhow::Result<()> {\n    \
                 let key = std::str::from_utf8(key.expose_secret()).map_err(|_| anyhow!(\"no text\"))?.trim();\n    \
                 writeln!(lines, \"{}\", key)?;\n    Err(anyhow!(\"refused {key}\"))\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-feeds/src/fed.rs",
                    line: 3,
                    says: "an exposed secret is handed to writeln!, whose text",
                },
                Expected {
                    path: "crates/atomos-feeds/src/fed.rs",
                    line: 4,
                    says: "key, bound to an exposed secret, is written into anyhow!'s text",
                },
            ]),
        },
        Breaker {
            name: "a secret carried into an error, by a literal and by a call",
            files: &[(
                "crates/atomos-feeds/src/feed.rs",
                "fn refused(key: &SecretString) -> Error {\n    \
                 let _ = std::io::Error::other(key.expose_secret().to_owned());\n    \
                 Error::Refused { key: key.expose_secret().to_owned(), status: 401 }\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-feeds/src/feed.rs",
                    line: 2,
                    says: "an exposed secret is carried into the error std::io::Error::other, whose",
                },
                Expected {
                    path: "crates/atomos-feeds/src/feed.rs",
                    line: 3,
                    says: "an exposed secret is carried into the error Error::Refused, whose",
                },
            ]),
        },
        Breaker {
            name: "errors the tree declares by a derive and by an impl, whatever their names",
            files: &[
                (
                    "crates/atomos-dyndns/src/tsig.rs",
                    "#[derive(Debug, thiserror::Error)]\npub(crate) enum Unkeyed {\n    \
                     #[error(\"the key is short\")]\n    Short { key: String },\n}\n\
                     fn keyed(secret: &SecretString) -> Unkeyed {\n    \
                     Unkeyed::Short { key: secret.expose_secret().to_owned() }\n}\n",
                ),
                (
                    "crates/atomos-keyring/src/refusal.rs",
                    "#[derive(Debug)]\npub(crate) enum Refusal { Wrong(String) }\n\
                     impl std::error::Error for Refusal {}\n\
                     fn refused(given: &SecretString) -> Refusal {\n    \
                     Refusal::Wrong(given.expose_secret().to_owned())\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-dyndns/src/tsig.rs",
                    line: 7,
                    says: "an exposed secret is carried into the error Unkeyed::Short, whose",
                },
                Expected {
                    path: "crates/atomos-keyring/src/refusal.rs",
                    line: 5,
                    says: "an exposed secret is carried into the error Refusal::Wrong, whose",
                },
            ]),
        },
        Breaker {
            name: "errors built by Self within their own impls",
            files: &[
                (
                    "crates/atomos-dyndns/src/tsig.rs",
                    "#[derive(Debug, thiserror::Error)]\npub(crate) enum Unkeyed {\n    \
                     #[error(\"the key is short\")]\n    Short { key: String },\n}\n\
                     impl Unkeyed {\n    fn short(secret: &SecretString) -> Self {\n        \
                     Self::Short { key: secret.expose_secret().to_owned() }\n    }\n}\n",
                ),
                (
                    "crates/atomos-keyring/src/error.rs",
                    "pub(crate) enum Error { Refused(String) }\nimpl Error {\n    \
                     fn refused(given: &SecretString) -> Self {\n        \
                     Self::Refused(given.expose_secret().to_owned())\n    }\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-dyndns/src/tsig.rs",
                    line: 8,
                    says: "an exposed secret is carried into the error Self::Short, whose",
                },
                Expected {
                    path: "crates/atomos-keyring/src/error.rs",
                    line: 4,
                    says: "an exposed secret is carried into the error Self::Refused, whose",
                },
            ]),
        },
        Breaker {
            name: "a text a format! makes for the bytes crate's Bytes, which keeps nothing",
            files: &[(
                "crates/atomos-quic/src/frame.rs",
                "fn frame(token: &SecretString) -> Bytes {\n    \
                 Bytes::from(format!(\"{}\", token.expose_secret()))\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-quic/src/frame.rs",
                line: 2,
                says: "an exposed secret is handed to format!, whose text",
            }]),
        },
        Breaker {
            name: "a hand-written Debug that prints the secret",
            files: &[(
                "crates/atomos-clipboard-history/src/keeping.rs",
                "impl std::fmt::Debug for Text {\n    \
                 fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {\n        \
                 write!(formatter, \"Text({:?})\", self.expose_secret())\n    }\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-clipboard-history/src/keeping.rs",
                line: 3,
                says: "an exposed secret is handed to write!, whose text",
            }]),
        },
        Breaker {
            name: "the journal's own forms: say! to the journal, and event!",
            files: &[(
                "crates/atomos-dyndns/src/main.rs",
                "fn run(secret: &SecretString) {\n    \
                 say!(to journal; Priority::Info, \"{}\", secret.expose_secret());\n    \
                 atomos_journal::event!(Info, &KEY_READ, \"the key {}\", secret.expose_secret());\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-dyndns/src/main.rs",
                    line: 2,
                    says: "an exposed secret is handed to say!, whose text",
                },
                Expected {
                    path: "crates/atomos-dyndns/src/main.rs",
                    line: 3,
                    says: "an exposed secret is handed to event!, whose text",
                },
            ]),
        },
        Breaker {
            name: "a name a let-else binds to a secret read as text",
            files: &[(
                "crates/atomos-feeds/src/token.rs",
                "fn token(key: &Bytes) -> anyhow::Result<()> {\n    \
                 let Ok(text) = std::str::from_utf8(key.expose_secret()) else { bail!(\"no text\") };\n    \
                 bail!(\"refused {text}\")\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-feeds/src/token.rs",
                line: 3,
                says: "text, bound to an exposed secret, is written into bail!'s text",
            }]),
        },
        Breaker {
            name: "a secret asserted equal, which a failing assertion prints, in a crate without \
                   atomos-cryptography",
            files: &[(
                "crates/atomos-tui/src/lib.rs",
                "fn typed(line: &SecretString) {\n    assert_eq!(line.expose_secret(), \"yes\");\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-tui/src/lib.rs",
                line: 2,
                says: "an exposed secret is handed to assert_eq!, whose text",
            }]),
        },
        Breaker {
            name: "a product's file that does not parse",
            files: &[(
                "crates/atomos-dyndns/src/main.rs",
                "fn f() { x.expose_secret( }",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-dyndns/src/main.rs",
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
        Breaker {
            name: "a named writer its file no longer defines",
            files: &[(
                "crates/atomos-cli/src/testing/handing.rs",
                "pub(super) fn devices(lines: &mut String) {}\nfn borrowed() {}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-cli/src/testing/handing.rs",
                line: 0,
                says: "is named in the rule's list of writers for its function lent, which",
            }]),
        },
    ]),
    passers: Cases::of(&[
        Case {
            name: "a length, a condition, a secret kept as one, and a value made of it",
            files: &[(
                "crates/atomos-vault/src/authority.rs",
                "fn f(key: &SecretString, typed: &SecretString, entry: &Bytes) -> Result<SecretString> {\n    \
                 say!(Priority::Info, \"{} bytes\", key.expose_secret().len());\n    \
                 ensure!(secret::equal(key.expose_secret().as_bytes(), typed.expose_secret().as_bytes()), \"not the same\");\n    \
                 let root = Root::read(entry.expose_secret())?;\n    \
                 say!(Priority::Info, \"{}\", root.domain());\n    \
                 Ok(SecretString::from(format!(\"{}\\n{}\", key.expose_secret(), typed.expose_secret())))\n}\n",
            )],
            links: &[],
        },
        Case {
            name: "a part of a buffer that holds a secret: the public name before it",
            files: &[(
                "crates/atomos-keyring/src/keep.rs",
                "fn kept(request: &Bytes) -> Result<String, Error> {\n    \
                 let request = request.expose_secret();\n    \
                 let at = request.iter().position(|&byte| byte == b'\\n').unwrap_or(0);\n    \
                 let Ok(entry) = std::str::from_utf8(&request[..at]) else { return Err(Error::NotText); };\n    \
                 let entry = entry.to_owned();\n    \
                 if request[at + 1..].len() > MOST { return Err(Error::TooMuch { entry }); }\n    \
                 Ok(format!(\"{entry} was kept\"))\n}\n",
            )],
            links: &[],
        },
        Case {
            name: "a name bound to a secret in one arm, and bound anew in another",
            files: &[(
                "crates/atomos-vault/src/compartment.rs",
                "fn f(entry: Entry) -> String {\n    match entry {\n        \
                 Entry::Secret(kept) => { let kept = kept.expose_secret().to_owned(); store(kept) }\n        \
                 Entry::Listed(kept, lacked) => format!(\"{kept} and {lacked}\"),\n    }\n}\n",
            )],
            links: &[],
        },
        Case {
            name: "a Debug that says the length, and an error of no secret",
            files: &[(
                "crates/atomos-clipboard-history/src/keeping.rs",
                "impl std::fmt::Debug for Text {\n    \
                 fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {\n        \
                 write!(formatter, \"Text({} bytes)\", self.expose_secret().len())\n    }\n}\n\
                 fn refused(key: &SecretString) -> Error {\n    \
                 Error::Short { length: key.expose_secret().len() }\n}\n",
            )],
            links: &[],
        },
        Case {
            name: "a type that is no error, and an error a test's code alone declares",
            files: &[(
                "crates/atomos-keyring/src/shown.rs",
                "pub(crate) enum Shown { Wrong(String) }\n\
                 impl std::fmt::Display for Shown {}\n\
                 fn kept(given: &SecretString) -> Shown {\n    \
                 Shown::Wrong(given.expose_secret().to_owned())\n}\n\
                 #[cfg(test)]\nmod tests {\n    #[derive(Debug, thiserror::Error)]\n    enum Shown {}\n}\n",
            )],
            links: &[],
        },
        Case {
            name: "Self within the impl of a type that is no error, of a trait and of no path",
            files: &[(
                "crates/atomos-keyring/src/shown.rs",
                "#[derive(Debug, thiserror::Error)]\npub(crate) enum Unread {}\n\
                 pub(crate) enum Shown { Wrong(String) }\n\
                 impl Shown {\n    fn kept(given: &SecretString) -> Self {\n        \
                 Self::Wrong(given.expose_secret().to_owned())\n    }\n}\n\
                 trait Made {\n    fn made(given: &SecretString) -> Self {\n        \
                 Self::Wrong(given.expose_secret().to_owned())\n    }\n}\n\
                 impl Made for &Unread {\n    fn made(given: &SecretString) -> Self {\n        \
                 Self::Wrong(given.expose_secret().to_owned())\n    }\n}\n",
            )],
            links: &[],
        },
        Case {
            name: "the named writers, and the tests",
            files: &[
                (
                    "crates/atomos-cli/src/testing/handing.rs",
                    "pub(super) fn devices(lines: &mut String, joining: &Joining) {\n    \
                     let _ = writeln!(lines, \"{}\", joining.handed().expose_secret());\n}\n\
                     fn lent(joining: &Joining) -> String {\n    \
                     format!(\"{}\\n\", joining.handed().expose_secret())\n}\n",
                ),
                (
                    "crates/atomos-dyndns/src/main.rs",
                    "#[cfg(test)]\nmod tests {\n    #[test]\n    \
                     fn said() { println!(\"{}\", key().expose_secret()); }\n}\n",
                ),
                (
                    "crates/atomos-dyndns/tests/run.rs",
                    "#[test]\nfn said() { println!(\"{}\", key().expose_secret()); }\n",
                ),
            ],
            links: &[],
        },
    ]),
};

/// Every exposed secret compared by a comparison that stops at its first
/// difference, in the product's code of the crates built with
/// [`CRYPTOGRAPHY`].
fn compared(tree: &Tree) -> Vec<Finding> {
    let mut findings = Vec::new();
    let workspace = root_manifest(tree, COMPARED_ID).unwrap_or_else(|finding| {
        findings.push(finding);
        None
    });
    let inherited = workspace.as_ref().and_then(workspace_dependencies);
    let code = TestCode::of(tree);
    // A comparison judges no error.
    let errors = BTreeSet::new();
    for directory in crate_directories(tree).into_values() {
        let manifest = format!("{directory}/Cargo.toml");
        let read = match toml_of(tree, &manifest, COMPARED_ID) {
            Ok(table) => table,
            Err(finding) => {
                findings.push(finding);
                continue;
            }
        };
        let built_with = package_name(&read) == Some(CRYPTOGRAPHY)
            || packages(&read, inherited, &BUILT_WITH).contains(CRYPTOGRAPHY);
        if !built_with {
            continue;
        }
        let within = format!("{directory}/");
        for (path, bytes) in tree.under(&[within.as_str()]) {
            if code.is_product(path) && holds(bytes, EXPOSE) {
                findings.extend(read_for(path, bytes, COMPARED_ID, &errors, |reading| {
                    reading.compared
                }));
            }
        }
    }
    findings
}

/// Every exposed secret handed to text, in the product's code of every
/// crate, and every writer [`WRITERS`] names that the tree no longer
/// defines, where it holds the writer's crate.
fn said(tree: &Tree) -> Vec<Finding> {
    let code = TestCode::of(tree);
    let errors = error_types(tree, &code);
    let mut findings: Vec<Finding> = tree
        .under(&[CRATES])
        .filter(|(path, bytes)| code.is_product(path) && holds(bytes, EXPOSE))
        .flat_map(|(path, bytes)| read_for(path, bytes, SAID_ID, &errors, |reading| reading.said))
        .collect();
    for (path, writer, _) in WRITERS {
        let directory = in_crate(path).map_or(*path, |krate| krate.directory);
        let defined = tree.file(path).is_some_and(|bytes| {
            syntax::read(path, bytes, SAID_ID).is_ok_and(|file| defines(&file, writer))
        });
        if tree.holds_under(&format!("{directory}/")) && !defined {
            findings.push(Finding {
                path: (*path).to_owned(),
                line: 0,
                column: 0,
                rule: SAID_ID,
                message: format!(
                    "is named in the rule's list of writers for its function {writer}, which it \
                     does not define: take the row out, or name the writer as it is now"
                ),
            });
        }
    }
    findings
}

/// The names of the types the product's code of the tree declares as
/// errors: each struct and enum that derives `Error` by any path
/// (`thiserror::Error`), and each type an `impl` of a trait named `Error`
/// is for (`std::error::Error`, `core::error::Error`, `Error` brought in
/// by name). A file that does not parse declares none here; where it
/// exposes a secret, it is a finding of its own.
fn error_types(tree: &Tree, code: &TestCode) -> BTreeSet<String> {
    let mut declared = Declared {
        errors: BTreeSet::new(),
    };
    tree.under(&[CRATES])
        .filter(|(path, bytes)| code.is_product(path) && holds(bytes, ERROR))
        .filter_map(|(path, bytes)| syntax::read(path, bytes, SAID_ID).ok())
        .for_each(|file| declared.visit_file(&file));
    declared.errors
}

/// The errors a file declares, a test's items passed over.
struct Declared {
    /// The names of the error types, as [`error_types`] says.
    errors: BTreeSet<String>,
}

impl<'ast> Visit<'ast> for Declared {
    fn visit_item(&mut self, item: &'ast syn::Item) {
        if !is_tests(item) {
            visit::visit_item(self, item);
        }
    }

    fn visit_item_struct(&mut self, item: &'ast syn::ItemStruct) {
        if derives(&item.attrs, "Error") {
            self.errors.insert(item.ident.to_string());
        }
    }

    fn visit_item_enum(&mut self, item: &'ast syn::ItemEnum) {
        if derives(&item.attrs, "Error") {
            self.errors.insert(item.ident.to_string());
        }
    }

    fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
        if let Some((implemented, _)) = &item.trait_
            && last_name(implemented) == "Error"
            && let syn::Type::Path(kind) = &*item.self_ty
        {
            self.errors.insert(last_name(&kind.path));
        }
        visit::visit_item_impl(self, item);
    }
}

/// Whether `file` defines a function named `name` among its items.
fn defines(file: &syn::File, name: &str) -> bool {
    file.items
        .iter()
        .any(|item| matches!(item, syn::Item::Fn(function) if function.sig.ident == name))
}

/// The places of the file at `path` that `taken` takes of its reading,
/// the tree's error types `errors`, as findings of `rule`; the file's own
/// finding where it does not parse.
fn read_for(
    path: &str,
    bytes: &[u8],
    rule: &'static str,
    errors: &BTreeSet<String>,
    taken: fn(Reading<'_>) -> Vec<Place>,
) -> Vec<Finding> {
    match syntax::read(path, bytes, rule) {
        Err(finding) => vec![finding],
        Ok(file) => {
            let mut reading = Reading::new(path, errors);
            reading.visit_file(&file);
            taken(reading)
                .into_iter()
                .map(|(line, column, message)| Finding {
                    path: path.to_owned(),
                    line,
                    column,
                    rule,
                    message,
                })
                .collect()
        }
    }
}

/// What a finding of [`COMPARED`] says of a comparison `how` -- an
/// operator, a method or an assertion -- and what to do.
fn compared_by(how: &str) -> String {
    format!(
        "an exposed secret is compared by {how}, which stops at the first byte that differs and \
         so tells by its time how much of a guess was right; compare two secrets by \
         atomos_cryptography::secret::equal_held, and a secret against bytes by secret::equal, \
         in a time that depends on their length alone"
    )
}

/// What a finding of [`SAID`] says to do.
const SAY_SO: &str = "say what it is -- its kind, its name, its length -- and never its value; a \
                      writer that renders it for its consumer is named in the rule's list with \
                      its reason";

/// One file's exposed secrets, read with the names bound to them: the
/// places each rule finds.
struct Reading<'a> {
    /// The file's path.
    path: &'a str,
    /// The names bound in the innermost block around the place read:
    /// whether each is bound to an exposed secret.
    innermost: BTreeMap<String, bool>,
    /// The names bound in each block around that one, the outermost first.
    around: Vec<BTreeMap<String, bool>>,
    /// The comparisons that stop at their first difference.
    compared: Vec<Place>,
    /// The secrets handed to text.
    said: Vec<Place>,
    /// Whether the function read is a writer [`WRITERS`] names, whose text
    /// is its consumer's: what it says is not [`SAID`]'s.
    writing: bool,
    /// The names of the tree's error types ([`error_types`]).
    errors: &'a BTreeSet<String>,
    /// The type of the innermost `impl` read, by its last name: the type
    /// `Self` names there. None outside an `impl`, and in a trait's.
    implementing: Option<String>,
}

impl<'a> Reading<'a> {
    /// A reading of the file at `path`, before its first item, in a tree
    /// whose error types are `errors`.
    fn new(path: &'a str, errors: &'a BTreeSet<String>) -> Self {
        Self {
            path,
            innermost: BTreeMap::new(),
            around: Vec::new(),
            compared: Vec::new(),
            said: Vec::new(),
            writing: false,
            errors,
            implementing: None,
        }
    }

    /// `place`, where a secret is handed to text, kept for [`SAID`] -- but
    /// within a writer [`WRITERS`] names.
    fn say(&mut self, place: Place) {
        if !self.writing {
            self.said.push(place);
        }
    }

    /// Whether `expression` is an exposed secret, as the module says.
    fn exposed(&self, expression: &syn::Expr) -> bool {
        match expression {
            syn::Expr::MethodCall(call) => {
                let method = call.method.to_string();
                EXPOSING.contains(&method.as_str())
                    || (KEEPING.contains(&method.as_str()) && self.exposed(&call.receiver))
                    || (method == "map" && call.args.iter().any(|mapping| self.exposes(mapping)))
            }
            syn::Expr::Try(tried) => self.exposed(&tried.expr),
            syn::Expr::Paren(inner) => self.exposed(&inner.expr),
            syn::Expr::Group(inner) => self.exposed(&inner.expr),
            syn::Expr::Reference(reference) => self.exposed(&reference.expr),
            syn::Expr::Unary(unary) => {
                matches!(unary.op, syn::UnOp::Deref(_)) && self.exposed(&unary.expr)
            }
            syn::Expr::Call(call) => {
                called(&call.func).is_some_and(|name| CARRYING.contains(&name.as_str()))
                    && call.args.len() == 1
                    && call.args.iter().all(|argument| self.exposed(argument))
            }
            // A block's value, its last expression.
            syn::Expr::Block(block) => match block.block.stmts.last() {
                Some(syn::Stmt::Expr(last, None)) => self.exposed(last),
                _ => false,
            },
            syn::Expr::Path(path) => path
                .path
                .get_ident()
                .is_some_and(|name| self.bound(&name.to_string())),
            _ => false,
        }
    }

    /// Whether `mapping`, handed to an `Option`'s or a `Result`'s `map`,
    /// exposes a secret: a path to `expose_secret` -- `SecretString::
    /// expose_secret` --, or a closure whose value is an exposed secret.
    fn exposes(&self, mapping: &syn::Expr) -> bool {
        match mapping {
            syn::Expr::Path(path) => path
                .path
                .segments
                .last()
                .is_some_and(|last| EXPOSING.contains(&last.ident.to_string().as_str())),
            syn::Expr::Closure(closure) => self.exposed(&closure.body),
            _ => false,
        }
    }

    /// Whether `name`, where it is read, is bound to an exposed secret.
    fn bound(&self, name: &str) -> bool {
        self.innermost
            .get(name)
            .or_else(|| self.around.iter().rev().find_map(|scope| scope.get(name)))
            .copied()
            .unwrap_or(false)
    }

    /// The names `pattern` binds, bound in the innermost block: to an
    /// exposed secret where `exposed`.
    fn bind(&mut self, pattern: &syn::Pat, exposed: bool) {
        let mut names = Names { bound: Vec::new() };
        names.visit_pat(pattern);
        self.innermost
            .extend(names.bound.into_iter().map(|name| (name, exposed)));
    }

    /// `read` run in a block of its own, whose names go as it ends.
    fn within(&mut self, read: impl FnOnce(&mut Self)) {
        let outer = std::mem::take(&mut self.innermost);
        self.around.push(outer);
        read(self);
        self.innermost = self.around.pop().unwrap_or_default();
    }

    /// A function's parameters bound and its body read, apart from the
    /// names around it: a function sees no `let` of another's.
    fn function(&mut self, signature: &syn::Signature, body: &syn::Block) {
        let innermost = std::mem::take(&mut self.innermost);
        let around = std::mem::take(&mut self.around);
        for input in &signature.inputs {
            if let syn::FnArg::Typed(typed) = input {
                self.bind(&typed.pat, false);
            }
        }
        self.visit_block(body);
        self.innermost = innermost;
        self.around = around;
    }

    /// The arguments of the macro `name`, `arguments`: a comparison an
    /// assertion of equality makes judged, and, where the macro makes text
    /// and `judged`, each text argument and each capture of its format
    /// string; then each argument read.
    fn arguments(&mut self, name: &str, invoked: &syn::Macro, judged: bool) {
        let Some(arguments) = expressions(&invoked.tokens) else {
            if text_made_by(name).is_some() && judged {
                self.say(found(
                    invoked.path.span(),
                    format!(
                        "the arguments of {name}!, a macro that makes text, are no expressions \
                         the rule can read, so a secret among them would not be seen: write \
                         them as format!'s are"
                    ),
                ));
            }
            return;
        };
        if EQUALITIES.contains(&name)
            && arguments
                .iter()
                .take(2)
                .any(|operand| self.exposed(operand))
        {
            self.compared
                .push(found(invoked.path.span(), compared_by(&format!("{name}!"))));
        }
        if let Some(before) = text_made_by(name).filter(|_| judged) {
            for argument in arguments.iter().skip(before) {
                self.text(name, argument);
            }
        }
        for argument in &arguments {
            self.visit_expr(argument);
        }
    }

    /// A text argument of the macro `name`, judged: an exposed secret, one
    /// assigned to a named argument, or a capture of a string's that names
    /// one.
    fn text(&mut self, name: &str, argument: &syn::Expr) {
        let value = match argument {
            syn::Expr::Assign(assigned) => &*assigned.right,
            other => other,
        };
        if self.exposed(value) {
            self.say(found(
                value.span(),
                format!(
                    "an exposed secret is handed to {name}!, whose text a log, a message or a \
                     person reads; {SAY_SO}"
                ),
            ));
        }
        if let syn::Expr::Lit(syn::ExprLit {
            lit: syn::Lit::Str(format),
            ..
        }) = value
        {
            for captured in captures(&format.value()) {
                if self.bound(&captured) {
                    self.say(found(
                        format.span(),
                        format!(
                            "{captured}, bound to an exposed secret, is written into {name}!'s \
                             text, which a log, a message or a person reads; {SAY_SO}"
                        ),
                    ));
                }
            }
        }
    }

    /// An exposed secret among `operands` of the construction of the error
    /// `constructed`, its path as written, judged.
    fn carried<'e>(
        &mut self,
        constructed: &str,
        operands: impl IntoIterator<Item = &'e syn::Expr>,
    ) {
        for operand in operands {
            if self.exposed(operand) {
                self.say(found(
                    operand.span(),
                    format!(
                        "an exposed secret is carried into the error {constructed}, whose message and \
                         Debug a log, a message or a person reads; {SAY_SO}"
                    ),
                ));
            }
        }
    }
}

/// The place `span` starts, with `message`.
fn found(span: proc_macro2::Span, message: String) -> Place {
    let (line, column) = syntax::place(span);
    (line, column, message)
}

/// How many of the arguments of the macro `name` come before its text,
/// where it makes text.
fn text_made_by(name: &str) -> Option<usize> {
    TEXT_MACROS
        .iter()
        .find(|(macro_name, _)| *macro_name == name)
        .map(|(_, before)| *before)
        .or_else(|| {
            SAYING
                .iter()
                .any(|ending| name.ends_with(ending))
                .then_some(0)
        })
}

/// The names a format string captures, `{name}` and `{name:...}`, read
/// by the errors' one reader of placeholders: a position or an empty pair
/// names none.
fn captures(format: &str) -> Vec<String> {
    placeholders(format)
        .into_iter()
        .filter(|name| {
            name.chars()
                .next()
                .is_some_and(|first| first.is_alphabetic() || first == '_')
        })
        .collect()
}

/// The last name of the path `function` is, where it is one.
fn called(function: &syn::Expr) -> Option<String> {
    let syn::Expr::Path(path) = function else {
        return None;
    };
    Some(last_name(&path.path))
}

/// The arguments of a macro, `tokens`, read as expressions: a list of
/// them between commas, or such a list after words a `;` ends (atomos-
/// dyndns's `say!(to journal; ...)`), each part that is one read and the
/// rest passed over; none where no part is one.
fn expressions(tokens: &proc_macro2::TokenStream) -> Option<Vec<syn::Expr>> {
    let parser = syn::punctuated::Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated;
    if let Ok(whole) = parser.parse2(tokens.clone()) {
        return Some(whole.into_iter().collect());
    }
    let trees: Vec<proc_macro2::TokenTree> = tokens.clone().into_iter().collect();
    let parts: Vec<syn::Expr> = trees
        .split(
            |tree| matches!(tree, proc_macro2::TokenTree::Punct(punct) if punct.as_char() == ';'),
        )
        .filter_map(|part| parser.parse2(part.iter().cloned().collect()).ok())
        .flatten()
        .collect();
    (!parts.is_empty()).then_some(parts)
}

/// The one name `pattern` binds where it binds what it is matched with,
/// or that value's one field of [`CARRIERS`]: `text`, `Ok(text)`,
/// `Some(&text)`.
fn named_by(pattern: &syn::Pat) -> Option<&syn::Ident> {
    match pattern {
        syn::Pat::Ident(bound) if bound.subpat.is_none() => Some(&bound.ident),
        syn::Pat::TupleStruct(carrier)
            if CARRIERS.contains(&last_name(&carrier.path).as_str())
                && carrier.elems.len() == 1 =>
        {
            carrier.elems.first().and_then(named_by)
        }
        syn::Pat::Reference(reference) => named_by(&reference.pat),
        syn::Pat::Type(typed) => named_by(&typed.pat),
        syn::Pat::Paren(inner) => named_by(&inner.pat),
        syn::Pat::Guard(guarded) => named_by(&guarded.pat),
        _ => None,
    }
}

/// Whether `path` names an error: one of its segments a type named
/// `Error` or ending in `Error` -- another crate's, `std::io::Error` --, or
/// one of the tree's error types, `errors`, whatever its name; `Self` read
/// as the type of the `impl` it is written in, `implementing`
/// (`Self::Short { .. }` within `impl Unkeyed`).
fn names_an_error(path: &syn::Path, errors: &BTreeSet<String>, implementing: Option<&str>) -> bool {
    path.segments.iter().any(|segment| {
        let name = segment.ident.to_string();
        let named = if name == "Self" {
            implementing.unwrap_or_default()
        } else {
            name.as_str()
        };
        named.ends_with("Error") || errors.contains(named)
    })
}

/// Whether `function` is [`KEEPER`], by its name alone or by
/// `atomos_secret`'s path: `SecretString::from`,
/// `atomos_secret::SecretString::from`.
fn keeps(function: &syn::Expr) -> bool {
    let syn::Expr::Path(path) = function else {
        return false;
    };
    let segments: Vec<String> = path
        .path
        .segments
        .iter()
        .map(|segment| segment.ident.to_string())
        .collect();
    let within = segments
        .strip_prefix(&[SECRET_CRATE.to_owned()][..])
        .unwrap_or(&segments);
    *within == KEEPER
}

/// The names a pattern binds.
struct Names {
    /// The names, in the order the pattern binds them.
    bound: Vec<String>,
}

impl<'ast> Visit<'ast> for Names {
    fn visit_pat_ident(&mut self, bound: &'ast syn::PatIdent) {
        self.bound.push(bound.ident.to_string());
        visit::visit_pat_ident(self, bound);
    }

    fn visit_pat_guard(&mut self, guarded: &'ast syn::PatGuard) {
        // The guard binds nothing of the arm's.
        self.visit_pat(&guarded.pat);
    }
}

impl<'ast> Visit<'ast> for Reading<'_> {
    fn visit_item(&mut self, item: &'ast syn::Item) {
        if !is_tests(item) {
            visit::visit_item(self, item);
        }
    }

    fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
        let name = item.sig.ident.to_string();
        let around = self.writing;
        self.writing = WRITERS
            .iter()
            .any(|(path, writer, _)| *path == self.path && *writer == name);
        self.function(&item.sig, &item.block);
        self.writing = around;
    }

    fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
        let implementing = match &*item.self_ty {
            syn::Type::Path(kind) => Some(last_name(&kind.path)),
            _ => None,
        };
        let around = std::mem::replace(&mut self.implementing, implementing);
        visit::visit_item_impl(self, item);
        self.implementing = around;
    }

    fn visit_item_trait(&mut self, item: &'ast syn::ItemTrait) {
        let around = self.implementing.take();
        visit::visit_item_trait(self, item);
        self.implementing = around;
    }

    fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
        if !is_test(&item.attrs) {
            self.function(&item.sig, &item.block);
        }
    }

    fn visit_trait_item_fn(&mut self, item: &'ast syn::TraitItemFn) {
        if let Some(body) = &item.default
            && !is_test(&item.attrs)
        {
            self.function(&item.sig, body);
        }
    }

    fn visit_block(&mut self, block: &'ast syn::Block) {
        self.within(|reading| visit::visit_block(reading, block));
    }

    fn visit_local(&mut self, local: &'ast syn::Local) {
        let mut exposed = false;
        if let Some(init) = &local.init {
            self.visit_expr(&init.expr);
            if let Some((_, otherwise)) = &init.diverge {
                self.visit_expr(otherwise);
            }
            exposed = named_by(&local.pat).is_some() && self.exposed(&init.expr);
        }
        self.bind(&local.pat, exposed);
    }

    fn visit_expr_match(&mut self, matched: &'ast syn::ExprMatch) {
        self.visit_expr(&matched.expr);
        let exposed = self.exposed(&matched.expr);
        for arm in &matched.arms {
            self.within(|reading| {
                reading.bind(&arm.pat, exposed && named_by(&arm.pat).is_some());
                reading.visit_pat(&arm.pat);
                reading.visit_expr(&arm.body);
            });
        }
    }

    fn visit_expr_closure(&mut self, closure: &'ast syn::ExprClosure) {
        self.within(|reading| {
            for input in &closure.inputs {
                reading.bind(input, false);
            }
            reading.visit_expr(&closure.body);
        });
    }

    fn visit_expr_for_loop(&mut self, looped: &'ast syn::ExprForLoop) {
        self.visit_expr(&looped.expr);
        self.within(|reading| {
            reading.bind(&looped.pat, false);
            reading.visit_block(&looped.body);
        });
    }

    fn visit_expr_if(&mut self, branch: &'ast syn::ExprIf) {
        self.within(|reading| {
            reading.visit_expr(&branch.cond);
            reading.visit_block(&branch.then_branch);
        });
        if let Some((_, otherwise)) = &branch.else_branch {
            self.visit_expr(otherwise);
        }
    }

    fn visit_expr_while(&mut self, looped: &'ast syn::ExprWhile) {
        self.within(|reading| {
            reading.visit_expr(&looped.cond);
            reading.visit_block(&looped.body);
        });
    }

    fn visit_expr_let(&mut self, bound: &'ast syn::ExprLet) {
        self.visit_expr(&bound.expr);
        let exposed = named_by(&bound.pat).is_some() && self.exposed(&bound.expr);
        self.bind(&bound.pat, exposed);
    }

    fn visit_expr_binary(&mut self, binary: &'ast syn::ExprBinary) {
        let operator = match binary.op {
            syn::BinOp::Eq(_) => Some("=="),
            syn::BinOp::Ne(_) => Some("!="),
            _ => None,
        };
        if let Some(operator) = operator
            && (self.exposed(&binary.left) || self.exposed(&binary.right))
        {
            self.compared
                .push(found(binary.span(), compared_by(operator)));
        }
        visit::visit_expr_binary(self, binary);
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        let method = call.method.to_string();
        if ["eq", "ne"].contains(&method.as_str())
            && (self.exposed(&call.receiver)
                || call.args.iter().any(|operand| self.exposed(operand)))
        {
            self.compared
                .push(found(call.method.span(), compared_by(&method)));
        }
        visit::visit_expr_method_call(self, call);
    }

    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let syn::Expr::Path(function) = &*call.func {
            if names_an_error(&function.path, self.errors, self.implementing.as_deref()) {
                self.carried(&path_said(&function.path), &call.args);
            }
            // `PartialEq::eq(a, b)`, the method called by its trait's path.
            let method = last_name(&function.path);
            if function.path.segments.len() > 1
                && ["eq", "ne"].contains(&method.as_str())
                && call.args.iter().any(|operand| self.exposed(operand))
            {
                self.compared.push(found(
                    call.func.span(),
                    compared_by(&path_said(&function.path)),
                ));
            }
        }
        self.visit_expr(&call.func);
        let kept = keeps(&call.func);
        for argument in &call.args {
            match argument {
                // A text a format! made for a secret's text stays a secret.
                syn::Expr::Macro(made) if kept && last_name(&made.mac.path) == "format" => {
                    self.arguments("format", &made.mac, false);
                }
                other => self.visit_expr(other),
            }
        }
    }

    fn visit_expr_struct(&mut self, literal: &'ast syn::ExprStruct) {
        if names_an_error(&literal.path, self.errors, self.implementing.as_deref()) {
            self.carried(
                &path_said(&literal.path),
                literal.fields.iter().map(|field| &field.expr),
            );
        }
        visit::visit_expr_struct(self, literal);
    }

    fn visit_macro(&mut self, invoked: &'ast syn::Macro) {
        let name = last_name(&invoked.path);
        self.arguments(&name, invoked, true);
    }
}

/// `path` as it is written, its segments joined by `::`.
fn path_said(path: &syn::Path) -> String {
    path.segments
        .iter()
        .map(|segment| segment.ident.to_string())
        .collect::<Vec<_>>()
        .join("::")
}

#[cfg(test)]
mod tests;
