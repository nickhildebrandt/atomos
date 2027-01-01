// SPDX-License-Identifier: Apache-2.0

//! §5d rule 39: an error reported to a person or a test, or made text, is
//! said whole; and §6: no error a secret passes through holds a cause that
//! could echo it.
//!
//! An error says its cause once (§6): in its own message where the cause is
//! a string, as `source()` where it is an error a caller might inspect. Its
//! `Display` alone therefore leaves out why whenever it has a source -- a
//! sandbox's `Error::Io` said "the sandbox at `<path>`", and the full disk
//! under it was its source (2026-12-14). Where an error stops being one, it
//! is said as `atomos_error::said` says it: its message, then each cause
//! under it, each once. Every error value is held to that one form, whether
//! it has a source or not -- which a reading cannot know, and a source added
//! later must not go unsaid -- and anyhow's `{error:#}`, which does say the
//! chain, is refused for the same uniformity.
//!
//! [`RULE`] reads every Rust file under `crates/` as its tokens: a comment,
//! a doc comment among them, is no code, and a literal is no code but where
//! it is a report's message. A **report** is `panic!`, `unreachable!`,
//! `todo!`, `unimplemented!`, an assertion's message (proptest's among
//! them), `print!`, `println!`, `eprint!`, `eprintln!`, `write!` or
//! `writeln!` to standard error or output, a line of the build side's
//! `event!`, a program's `say!`, `say(..)` or PID 1's `last_words(..)` --
//! the message of a `format!` handed to either -- and a tool's
//! `output.error`, `note`, `warning`, `notice` or `outcome`. It writes an
//! error value bare where its message has `{error}`, `{error:>8}`,
//! `{error:#}`, or `{}` with `error`, `&error`, `*error`,
//! `error.to_string()` or `error.as_ref()` as its argument, where an
//! event's field's value is one of these (`fields = &[(CAUSE,
//! &error.to_string())]`), and where it writes `{error:?}`: `Debug` is the
//! fallback only of a value that has no `Display`, and an error has one. **Text** is an error made a
//! `String` by its `Display` alone: a `format!`, `anyhow!`, `bail!` or
//! `ensure!` that writes it bare as above -- a `format!` of `{error:?}` is a
//! test of `Debug` itself, and none -- and a closure handed a `Result`'s
//! error that answers `error.to_string()`, or `ToString::to_string` handed
//! instead of one. `error.to_string()` read further (`.contains(..)`,
//! compared) is a test holding the error's own message, and none.
//!
//! An **error value** is a name bound as `error` (§5d rule 16); or, where it
//! is used, a name bound by an `Err(..)` pattern -- for the body of an `if
//! let` or `while let` that begins at most 300 characters before it, for the
//! block around it otherwise -- or as the parameter of a closure handed the
//! error of a `Result` (`unwrap_or_else`, `map_err`, `inspect_err`,
//! `or_else`, `map_or_else`) the use is inside, or by a `let` whose value is
//! a `Result`'s `expect_err(..)` or `unwrap_err()`, for the block around it;
//! each until a later `let` of the name shadows it. `why` is a `String`
//! reason by rule 16, and none. A name bound so may hold a value that is no
//! error, and is held to `Display` alone, never to `Debug`.
//!
//! [`SECRET_CAUSES`] holds §6's rule on secrets: a cause an error of a crate
//! a secret passes through holds -- a `#[source]` or `#[from]` field, or one
//! named `source`, of a type that derives `Error` -- is an error of the
//! standard library's `io`, of the crate's own or of another atomos crate's.
//! A cause of another crate's, a serde or base64 error over the bytes it was
//! handed, may say that input, and `said` would put the secret in the
//! journal. The crates are derived, never listed: each crate under `crates/`
//! that is `atomos-secret` or `atomos-vault`, names one as a dependency its
//! own code is built with -- `[dependencies]` or a target's, in every
//! spelling Cargo takes, a renamed one by its `package` here or in the
//! workspace -- or whose `src/` names `CREDENTIALS_DIRECTORY`, systemd's
//! credentials read by hand. A dev-dependency reaches only tests, a
//! build-dependency only the build script; neither counts. A cause's type is
//! read as what a `Box`, `Arc`, `Rc` or `Option` holds and through the
//! file's own `use` declarations; a plain name the file does not import is
//! the crate's own, a glob imports no name the reading knows, and a `dyn` is
//! no type it can know. The manifests are read by [`crate::manifests`], and
//! a line that reading cannot place is a finding, never a guess.
//!
//! The rules port `ci/error-chains.py`, whose `FIXED`, `SECRET_FIXED` and
//! `DERIVATION_FIXED` cases are this file's tests, answered alike. Its
//! breaker, the incident put back into the sandbox's test file itself, is
//! here the incident's form as it was written, copied: [`RULE`]'s first
//! breaker. They depart from it where it read text that is no code:
//! a report written inside a string literal is none (the Python matched it,
//! and the stray reading's span could hide a closure's text after it); a
//! stream named only in a string literal is no standard stream; a file that
//! does not lex is [`RULE`]'s finding, where the Python read its text, and
//! names systemd's credentials for no derivation; and an error written twice
//! in one message is one finding, one for its cause.

use std::collections::{BTreeMap, BTreeSet};

use crate::flat::{self, Delimiter, Span, Stream};
use crate::manifests::{
    BUILT_WITH, package_name, packages, root_manifest, toml_of, workspace_dependencies,
};
use crate::syntax::{holds, is_rust, lexed};
use crate::test_code::CRATES;
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-ERROR-7";

/// The id of [`SECRET_CAUSES`] (decision 0279).
const SECRET_ID: &str = "C-ERROR-8";

/// What [`RULE`] reads.
const PLACES: &[&str] = &[CRATES];

/// The workspace's manifest.
const WORKSPACE: &str = "Cargo.toml";

/// What [`SECRET_CAUSES`] reads: the workspace's manifest, and the crates'
/// manifests and sources.
const SECRET_PLACES: &[&str] = &[WORKSPACE, CRATES];

/// The macros that report or make text, each with how many arguments come
/// before its message: an assertion's operands, the stream written to, an
/// event's priority and the catalogue's message it is an instance of -- a
/// debug line's priority alone, which is an instance of none (decision
/// 0352).
const MACROS: &[(&str, usize)] = &[
    ("panic", 0),
    ("unreachable", 0),
    ("todo", 0),
    ("unimplemented", 0),
    ("assert", 1),
    ("assert_eq", 2),
    ("assert_ne", 2),
    ("debug_assert", 1),
    ("debug_assert_eq", 2),
    ("debug_assert_ne", 2),
    ("prop_assert", 1),
    ("prop_assert_eq", 2),
    ("prop_assert_ne", 2),
    ("eprint", 0),
    ("eprintln", 0),
    ("print", 0),
    ("println", 0),
    ("write", 1),
    ("writeln", 1),
    ("say", 0),
    ("event", 2),
    ("format", 0),
    ("anyhow", 0),
    ("bail", 0),
    ("ensure", 1),
];

/// The macros that make text rather than report it.
const TEXTS: &[&str] = &["format", "anyhow", "bail", "ensure"];

/// The macros that write to a stream: a report only where the stream is a
/// person's.
const STREAMS: &[&str] = &["write", "writeln"];

/// The streams a person reads.
const STANDARD_STREAMS: &[&str] = &["stderr", "stdout"];

/// The functions a program reports through: its journal line, PID 1's last
/// words.
const CALLS: &[&str] = &["say", "last_words"];

/// The methods of a tool's `output` that report.
const OUTPUTS: &[&str] = &["error", "note", "warning", "notice", "outcome"];

/// The methods of a `Result` that hand a closure its error.
const CLOSURES: &[&str] = &[
    "unwrap_or_else",
    "map_err",
    "inspect_err",
    "or_else",
    "map_or_else",
];

/// The methods of a `Result` that make its error text when handed
/// `ToString::to_string`.
const CONVERTERS: &[&str] = &["unwrap_or_else", "map_err", "or_else", "map_or_else"];

/// The methods of a `Result` that answer its error.
const EXPECTED: &[&str] = &["expect_err", "unwrap_err"];

/// The names no error is bound as: a `String` reason (§5d rule 16), and
/// nothing.
const NOT_ERRORS: &[&str] = &["why", "_"];

/// The name an error is bound as (§5d rule 16).
const ERROR: &str = "error";

/// How many characters before an `Err(..)` pattern its `if let` or `while
/// let` may begin.
const WINDOW: usize = 300;

/// The crates that hold a secret.
const HOLDERS: &[&str] = &["atomos-secret", "atomos-vault"];

/// The environment variable systemd hands its credentials' directory in.
const CREDENTIALS: &str = "CREDENTIALS_DIRECTORY";

/// The most segments a path read through imports grows to: an import of a
/// name by itself (`use tar::tar;`) or two that import each other would
/// grow it for ever; a path that long is kept as it stands.
const LONGEST_PATH: usize = 16;

/// The rule of reports and texts.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "every error reported or made text is said whole, by atomos_error::said",
    verifies: &["REQ-CI-42"],
    // Positive (decision 0279): every place an error stops being one is
    // held to the one form, `said`'s, read against the oracle of what a
    // report and a text are; measurement 0182 counts it a project rule.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::File {
        kinds: &["rs"],
        context: &[],
    },
    places: PLACES,
    reads: Reads::Tokens,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "the incident put back: a sandbox's test said only the path of a full disk",
            files: &[(
                "crates/atomos-engine/tests/sandbox.rs",
                "fn kept_is_the_image(work: &Path) {\n    sandbox\n        \
                 .run(&mut image, &shell(\"touch /after\"), &environment)\n        \
                 .unwrap_or_else(|error| panic!(\"the next run: {error}\"));\n    \
                 assert!(image.exists(\"/after\"), \"the next run runs\");\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-engine/tests/sandbox.rs",
                line: 4,
                says: "reports the error error without the causes under it",
            }]),
        },
        Breaker {
            name: "a match arm's panic, an assertion's message and a line on standard error",
            files: &[(
                "crates/atomos-a/src/lib.rs",
                "match f() {\n    Ok(x) => x,\n    Err(failure) => panic!(\"the next run: {failure}\"),\n}\n\
                 assert_eq!(a, b, \"{}: {}\", path.display(), &error);\n\
                 writeln\u{21}(std::io::stderr(), \"atomos: {error}\")?;\n",
            )],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-a/src/lib.rs",
                    line: 3,
                    says: "reports the error failure without the causes under it",
                },
                Expected {
                    path: "crates/atomos-a/src/lib.rs",
                    line: 5,
                    says: "reports the error error without the causes under it",
                },
                Expected {
                    path: "crates/atomos-a/src/lib.rs",
                    line: 6,
                    says: "reports the error error without the causes under it",
                },
            ]),
        },
        Breaker {
            name: "a program's journal line and PID 1's last words",
            files: &[(
                "crates/atomos-a/src/main.rs",
                "if let Err(problem) = booted {\n    say(Priority::Error, &format!(\"{problem}\"));\n}\n\
                 last_words(&format!(\"atomos-init: {candidate} could not be started: {error}\\n\"));\n",
            )],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-a/src/main.rs",
                    line: 2,
                    says: "reports the error problem without the causes under it",
                },
                Expected {
                    path: "crates/atomos-a/src/main.rs",
                    line: 4,
                    says: "reports the error error without the causes under it",
                },
            ]),
        },
        Breaker {
            name: "a line of the build side's events, one with fields, and an error's Debug in a report",
            files: &[(
                "crates/atomos-a/src/lib.rs",
                "atomos_journal::event!(Info, &KEPT, \"{url}: not kept: {error}\");\n\
                 atomos_journal::event!(Error, &KEPT, fields = &[(URL, url)], \"kept: {error}\");\n\
                 panic!(\"{:#?}\", error);\n",
            )],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-a/src/lib.rs",
                    line: 1,
                    says: "reports the error error without the causes under it: write it as atomos_error::said(&error) -- said(error.as_ref()) for anyhow's; a String reason is bound as",
                },
                Expected {
                    path: "crates/atomos-a/src/lib.rs",
                    line: 2,
                    says: "reports the error error without the causes under it: write it as atomos_error::said(&error) -- said(error.as_ref()) for anyhow's; a String reason is bound as",
                },
                Expected {
                    path: "crates/atomos-a/src/lib.rs",
                    line: 3,
                    says: "reports the error error without the causes under it: write it as atomos_error::said(&error) -- said(error.as_ref()) for anyhow's; a String reason is bound as",
                },
            ]),
        },
        Breaker {
            name: "an error bound by expect_err in an assertion's message",
            files: &[(
                "crates/atomos-a/tests/open.rs",
                "{\n    let refused = open(&path).expect_err(\"full\");\n    assert!(ok, \"{refused}\");\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/tests/open.rs",
                line: 3,
                says: "reports the error refused without the causes under it",
            }]),
        },
        Breaker {
            name: "text made by a format, anyhow's macros, a closure and ToString::to_string",
            files: &[(
                "crates/atomos-a/src/lib.rs",
                "let x = format!(\"{error}\");\nbail!(\"{}\", error);\n\
                 let y = g().map_err(|refused| Error::Said(refused.to_string()));\n\
                 let z = f().map_err(ToString::to_string);\n",
            )],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-a/src/lib.rs",
                    line: 1,
                    says: "makes the error error text without the causes under it",
                },
                Expected {
                    path: "crates/atomos-a/src/lib.rs",
                    line: 2,
                    says: "makes the error error text without the causes under it",
                },
                Expected {
                    path: "crates/atomos-a/src/lib.rs",
                    line: 3,
                    says: "makes the error refused text without the causes under it",
                },
                Expected {
                    path: "crates/atomos-a/src/lib.rs",
                    line: 4,
                    says: "makes a Result's error text by ToString::to_string",
                },
            ]),
        },
        Breaker {
            name: "a file that does not lex",
            files: &[("crates/atomos-a/src/lib.rs", "fn f() { \"open }")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
    ]),
    passers: Cases::of(&[
        Case {
            name: "said whole, a value with no Display by Debug, and a reason",
            files: &[(
                "crates/atomos-a/src/lib.rs",
                "let x = f().unwrap_or_else(|error| panic!(\"{}\", said(&error)));\n\
                 let x = f().map_err(|refusals| panic!(\"{refusals:?}\"));\n\
                 let y = g().map_err(|error| said(error.as_ref()));\nErr(why) => panic!(\"{why}\"),\n",
            )],
            links: &[],
        },
        Case {
            name: "a name past its scope, an error's own message tested, a stream nobody reads, a comment and a literal",
            files: &[
                (
                    "crates/atomos-a/src/lib.rs",
                    "if let Err(other) = f() {\n    return;\n} else {\n    panic!(\"{other}\");\n}\n\
                     let x = f().map_err(|error| error.to_string() == \"x\");\n\
                     writeln!(formatter, \"{error}\")?;\n\
                     // panic!(\"{error}\")\nlet text = \"panic!(\\\"{error}\\\")\";\n",
                ),
                ("crates/atomos-a/README.md", "panic!(\"{error}\")\n"),
            ],
            links: &[],
        },
    ]),
};

/// The manifest of a crate the cases' secrets pass through.
const SECRET_CRATE: (&str, &str) = (
    "crates/atomos-a/Cargo.toml",
    "[package]\nname = \"atomos-a\"\n\n[dependencies]\natomos-secret = { workspace = true }\n",
);

/// The rule of the causes under an error a secret passes through.
pub(crate) const SECRET_CAUSES: Rule = Rule {
    id: SECRET_ID,
    statement: "no error a secret passes through holds a cause of another crate's that could say its input",
    verifies: &["REQ-CI-42"],
    // A security invariant (decision 0279; measurement 0182 counts this
    // part of the check one): no secret reaches the journal through a
    // foreign cause's message.
    class: Class::Security,
    set: Set::Lint,
    reach: Reach::Tree,
    places: SECRET_PLACES,
    reads: Reads::Tokens,
    check: check_causes,
    breakers: Cases::of(&[
        Breaker {
            name: "a key's base64 error and a file's serde error under a vault's error",
            files: &[
                (
                    "crates/atomos-b/Cargo.toml",
                    "[package]\nname = \"atomos-b\"\n[dependencies.atomos-vault]\nworkspace = true\n",
                ),
                (
                    "crates/atomos-b/src/lib.rs",
                    "#[derive(Debug, Error)]\npub enum Error {\n    #[error(\"the key\")]\n    \
                     Key(#[source] base64::DecodeError),\n    #[error(\"the file\")]\n    \
                     File {\n        path: PathBuf,\n        source: serde_json::Error,\n    },\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-b/src/lib.rs",
                    line: 4,
                    says: "holds a cause of type base64::DecodeError, whose message may say the input",
                },
                Expected {
                    path: "crates/atomos-b/src/lib.rs",
                    line: 8,
                    says: "holds a cause of type serde_json::Error, whose message may say the input",
                },
            ]),
        },
        Breaker {
            name: "a foreign cause renamed by an import, boxed, and a dyn cause",
            files: &[
                SECRET_CRATE,
                (
                    "crates/atomos-a/src/lib.rs",
                    "use base64::DecodeError as Undecoded;\n#[derive(Debug, Error)]\npub enum Error {\n    \
                     A(#[source] Undecoded),\n    D(#[source] Box<base64::DecodeError>),\n    \
                     E {\n        source: Option<Arc<dyn std::error::Error + Send + Sync>>,\n    },\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-a/src/lib.rs",
                    line: 4,
                    says: "holds a cause of type Undecoded, whose message may say the input",
                },
                Expected {
                    path: "crates/atomos-a/src/lib.rs",
                    line: 5,
                    says: "holds a cause of type Box<base64::DecodeError>, whose message may say the input",
                },
                Expected {
                    path: "crates/atomos-a/src/lib.rs",
                    line: 7,
                    says: "holds a cause of type Option<Arc<dyn std::error::Error+Send+Sync>>, whose message may say the input",
                },
            ]),
        },
        Breaker {
            name: "a crate that reads systemd's credentials by hand holds a toml error",
            files: &[
                (
                    "crates/atomos-c/Cargo.toml",
                    "[package]\nname = \"atomos-c\"\n",
                ),
                (
                    "crates/atomos-c/src/lib.rs",
                    "let at = std::env::var_os(\"CREDENTIALS_DIRECTORY\");\n\
                     #[derive(Debug, thiserror::Error)]\n#[error(\"x\")]\npub struct Unread {\n    \
                     #[source]\n    pub(crate) cause: toml::de::Error,\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-c/src/lib.rs",
                line: 5,
                says: "(it reads CREDENTIALS_DIRECTORY) holds a cause of type toml::de::Error",
            }]),
        },
        Breaker {
            name: "a foreign cause under an error of the crate's own visibility",
            files: &[
                SECRET_CRATE,
                (
                    "crates/atomos-a/src/lib.rs",
                    "#[derive(Debug, thiserror::Error)]\npub(crate) enum Missing {\n    \
                     #[error(\"the key\")]\n    Key(#[from] base64::DecodeError),\n}\n\
                     #[derive(Debug, thiserror::Error)]\n#[error(\"x\")]\npub(in crate::a) struct \
                     Unread(#[source] toml::de::Error);\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-a/src/lib.rs",
                    line: 4,
                    says: "holds a cause of type base64::DecodeError, whose message may say the input",
                },
                Expected {
                    path: "crates/atomos-a/src/lib.rs",
                    line: 8,
                    says: "holds a cause of type toml::de::Error, whose message may say the input",
                },
            ]),
        },
        Breaker {
            name: "no crate a secret passes through",
            files: &[
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\n",
                ),
                ("crates/atomos-a/src/lib.rs", "fn f() {}\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/",
                line: 0,
                says: "holds no crate a secret passes through",
            }]),
        },
        Breaker {
            name: "a manifest the reading cannot place",
            files: &[
                SECRET_CRATE,
                (
                    "crates/atomos-b/Cargo.toml",
                    "[package\nname = \"atomos-b\"\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-b/Cargo.toml",
                line: 1,
                says: "crates/atomos-b/Cargo.toml is no TOML",
            }]),
        },
    ]),
    passers: Cases::of(&[
        Case {
            name: "causes of std's io, of atomos's and of the crate's own, read through imports",
            files: &[
                (
                    "crates/atomos-secret/Cargo.toml",
                    "[package]\nname = \"atomos-secret\"\n",
                ),
                (
                    "crates/atomos-secret/src/secrets.rs",
                    "pub struct Malformed;\n",
                ),
                (
                    "crates/atomos-secret/src/lib.rs",
                    "use atomos_archive::tar;\nuse std::io::{self, Read};\nuse thiserror::Error;\n\
                     #[derive(Debug, thiserror::Error)]\npub enum Error {\n    #[error(\"x\")]\n    \
                     Read(#[source] std::io::Error),\n    #[error(\"y\")]\n    \
                     Vault(#[from] atomos_vault::Error),\n    #[error(\"w\")]\n    \
                     Local(#[from] secrets::Malformed),\n    A(#[from] tar::Error),\n    \
                     H(#[source] io::Error),\n    Mine(#[source] Box<Unread>),\n}\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a foreign cause where no secret passes: a dev-dependency, a build-dependency and a comment",
            files: &[
                SECRET_CRATE,
                ("crates/atomos-a/src/lib.rs", "fn f() {}\n"),
                (
                    "crates/atomos-b/Cargo.toml",
                    "[package]\nname = \"atomos-b\"\n[dev-dependencies]\natomos-secret = { workspace = true }\n\
                     [build-dependencies]\natomos-vault = { workspace = true }\n",
                ),
                (
                    "crates/atomos-b/src/lib.rs",
                    "// systemd hands the key in CREDENTIALS_DIRECTORY\n#[derive(Debug, Error)]\n\
                     pub enum Error {\n    Key(#[source] base64::DecodeError),\n}\n",
                ),
            ],
            links: &[],
        },
    ]),
};

/// What a token of a file is: a group's delimiters are tokens of their own,
/// so that a file is one row of tokens in the order they are written.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Shape {
    /// An identifier or a keyword.
    Word(String),
    /// A punctuation character.
    Mark(char),
    /// A literal, as it is written.
    Literal(String),
    /// A group's opening delimiter: `(`, `[` or `{`.
    Open(char),
    /// A group's closing delimiter: `)`, `]` or `}`.
    Close(char),
}

/// A token of a file, and where it is.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Token {
    /// What it is.
    shape: Shape,
    /// Its offset in the file, in characters.
    at: usize,
    /// Its line, from one.
    line: usize,
    /// Its column, from one.
    column: usize,
    /// For a delimiter, the index of the other one of its group; for any
    /// other token, its own.
    partner: usize,
    /// The index of the `{` of the innermost braces around it, where any
    /// are.
    brace: Option<usize>,
}

impl Token {
    /// Its identifier, where it is one.
    fn word(&self) -> Option<&str> {
        match &self.shape {
            Shape::Word(word) => Some(word),
            _ => None,
        }
    }

    /// Whether it is the identifier `word`.
    fn is_word(&self, word: &str) -> bool {
        self.word() == Some(word)
    }

    /// It as written, a delimiter by its character.
    fn text(&self) -> String {
        match &self.shape {
            Shape::Word(text) | Shape::Literal(text) => text.clone(),
            Shape::Mark(character) | Shape::Open(character) | Shape::Close(character) => {
                character.to_string()
            }
        }
    }
}

/// A stream being read into a row of tokens, and the group it is the inside
/// of, where it is one: the index of the group's opening token, and its
/// closing delimiter's span and character.
type Opened<'a> = (flat::Iter<'a>, Option<(usize, Span, char)>);

/// A Rust file read as its tokens, comments left out, in the order they are
/// written.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Source {
    /// Its tokens.
    tokens: Vec<Token>,
    /// How many characters it holds: the offset of its end.
    length: usize,
}

impl Source {
    /// The file `text`, lexed as `stream` and read flat, as one row of
    /// tokens: a doc comment, which the lexer hands on as an attribute, is a
    /// comment and left out, and a group with no delimiters is its tokens.
    fn of(text: &str, stream: Stream<'_>) -> Self {
        let mut starts = vec![0];
        let mut length = 0;
        for character in text.chars() {
            length += 1;
            if character == '\n' {
                starts.push(length);
            }
        }
        let place = |span: Span| {
            let start = span.start();
            let at = starts
                .get(start.line.saturating_sub(1))
                .map_or(length, |line| line + start.column);
            (at, start.line, start.column + 1)
        };
        // A doc comment's tokens -- `#`, an inner one's `!`, and the
        // brackets -- all start where the comment does.
        let commented = |span: Span| text.as_bytes().get(span.byte_range().start) == Some(&b'/');
        let mut tokens: Vec<Token> = Vec::new();
        let mut braces: Vec<usize> = Vec::new();
        let mut open: Vec<Opened<'_>> = vec![(stream.into_iter(), None)];
        while let Some((stream, closer)) = open.last_mut() {
            let closer = *closer;
            let Some(tree) = stream.next() else {
                open.pop();
                if let Some((opened, span, character)) = closer {
                    if character == '}' {
                        braces.pop();
                    }
                    let (at, line, column) = place(span);
                    tokens[opened].partner = tokens.len();
                    tokens.push(Token {
                        shape: Shape::Close(character),
                        at,
                        line,
                        column,
                        partner: opened,
                        brace: braces.last().copied(),
                    });
                }
                continue;
            };
            let shape = match &tree {
                flat::Token::Group(group)
                    if group.delimiter() == Delimiter::Bracket && commented(group.span_open()) =>
                {
                    continue;
                }
                flat::Token::Group(group) => {
                    let (opening, closing) = match group.delimiter() {
                        Delimiter::Parenthesis => ('(', ')'),
                        Delimiter::Bracket => ('[', ']'),
                        Delimiter::Brace => ('{', '}'),
                        Delimiter::None => {
                            open.push((group.stream().into_iter(), None));
                            continue;
                        }
                    };
                    let index = tokens.len();
                    let (at, line, column) = place(group.span_open());
                    tokens.push(Token {
                        shape: Shape::Open(opening),
                        at,
                        line,
                        column,
                        partner: index,
                        brace: braces.last().copied(),
                    });
                    if opening == '{' {
                        braces.push(index);
                    }
                    open.push((
                        group.stream().into_iter(),
                        Some((index, group.span_close(), closing)),
                    ));
                    continue;
                }
                flat::Token::Punct(punct)
                    if matches!(punct.as_char(), '#' | '!') && commented(punct.span()) =>
                {
                    continue;
                }
                flat::Token::Punct(punct) => Shape::Mark(punct.as_char()),
                flat::Token::Ident(ident) => Shape::Word(ident.as_str().to_owned()),
                flat::Token::Literal(literal) => Shape::Literal(literal.as_str().to_owned()),
            };
            let (at, line, column) = place(tree.span());
            tokens.push(Token {
                shape,
                at,
                line,
                column,
                partner: tokens.len(),
                brace: braces.last().copied(),
            });
        }
        Self { tokens, length }
    }

    /// Whether the token at `at` is the identifier `word`.
    fn is_word(&self, at: usize, word: &str) -> bool {
        self.tokens.get(at).is_some_and(|token| token.is_word(word))
    }

    /// Whether the token at `at` is the punctuation `mark`.
    fn is_mark(&self, at: usize, mark: char) -> bool {
        self.tokens
            .get(at)
            .is_some_and(|token| token.shape == Shape::Mark(mark))
    }

    /// Whether the token at `at` opens a group with `delimiter`.
    fn is_open(&self, at: usize, delimiter: char) -> bool {
        self.tokens
            .get(at)
            .is_some_and(|token| token.shape == Shape::Open(delimiter))
    }

    /// Whether the token after `at` is the punctuation `mark`, written right
    /// after it: `==`, `!=`, `::`.
    fn joined(&self, at: usize, mark: char) -> bool {
        self.is_mark(at + 1, mark) && self.tokens[at + 1].at == self.tokens[at].at + 1
    }

    /// The offset of the token at `at`, or of the file's end.
    fn offset(&self, at: usize) -> usize {
        self.tokens.get(at).map_or(self.length, |token| token.at)
    }

    /// The offset of the `}` that closes the braces around the token at
    /// `at`, or of the file's end where none are around it.
    fn brace_end(&self, at: usize) -> usize {
        self.tokens[at].brace.map_or(self.length, |open| {
            self.tokens[self.tokens[open].partner].at
        })
    }

    /// The index of the first token at or after `from`, on its level, that
    /// is a punctuation of `wanted` or opens a group of `wanted`, or that
    /// closes the group around; the end where there is none.
    fn ahead(&self, from: usize, wanted: &[char]) -> usize {
        let mut at = from;
        while let Some(token) = self.tokens.get(at) {
            match &token.shape {
                Shape::Mark(found) | Shape::Open(found) if wanted.contains(found) => return at,
                Shape::Open(_) => at = token.partner + 1,
                Shape::Close(_) => return at,
                _ => at += 1,
            }
        }
        at
    }

    /// The arguments of the group opened at `open`, each as the indices of
    /// its first token and of the token after its last; the last one after
    /// a trailing comma, or of an empty group, is empty.
    fn arguments(&self, open: usize) -> Vec<(usize, usize)> {
        let close = self.tokens[open].partner;
        let mut found = Vec::new();
        let mut begun = open + 1;
        let mut at = begun;
        while at < close {
            match &self.tokens[at].shape {
                Shape::Open(_) => at = self.tokens[at].partner + 1,
                Shape::Mark(',') => {
                    found.push((begun, at));
                    at += 1;
                    begun = at;
                }
                _ => at += 1,
            }
        }
        found.push((begun, close));
        found
    }

    /// The tokens from `from` to before `to`, written as one text: a space
    /// only between two words, where the file has one too.
    fn rendered(&self, from: usize, to: usize) -> String {
        let mut text = String::new();
        for token in &self.tokens[from..to] {
            let piece = token.text();
            if text.ends_with(is_word_character) && piece.starts_with(is_word_character) {
                text.push(' ');
            }
            text.push_str(&piece);
        }
        text
    }
}

/// Whether `character` is one of a word's: a letter, a digit or `_`.
fn is_word_character(character: char) -> bool {
    character.is_alphanumeric() || character == '_'
}

/// Whether `name` is a lower-case name, as a binding's is:
/// `[a-z_][a-z0-9_]*`.
fn is_name(name: &str) -> bool {
    let mut characters = name.chars();
    characters
        .next()
        .is_some_and(|first| first.is_ascii_lowercase() || first == '_')
        && characters.all(|rest| rest.is_ascii_lowercase() || rest.is_ascii_digit() || rest == '_')
}

/// A name bound as an error other than by its name, and the offsets
/// between which it is one.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Bound {
    /// The name.
    name: String,
    /// Where it starts to be one, exclusive.
    start: usize,
    /// Where it stops, exclusive.
    end: usize,
    /// Whether a closure binds it, handed a `Result`'s error.
    closure: bool,
}

impl Source {
    /// Each name bound as an error other than by its name: by an `Err(..)`
    /// pattern, a closure handed a `Result`'s error or a `let` of one, each
    /// until a later `let` of the name shadows it.
    fn bounds(&self) -> Vec<Bound> {
        let mut found = Vec::new();
        for at in 0..self.tokens.len() {
            found.extend(self.pattern(at));
            found.extend(self.closure(at));
            found.extend(self.binding(at));
        }
        for bound in &mut found {
            bound.end = self.shadowed(bound);
        }
        found.retain(|bound| !NOT_ERRORS.contains(&bound.name.as_str()));
        found
    }

    /// The name an `Err(..)` pattern at `at` binds: for the body of the `if
    /// let` or `while let` it is the pattern of, for the block around it
    /// otherwise.
    fn pattern(&self, at: usize) -> Option<Bound> {
        if !self.is_word(at, "Err") || !self.is_open(at + 1, '(') {
            return None;
        }
        let mut name = at + 2;
        if self.is_word(name, "ref") {
            name += 1;
        }
        if self.is_word(name, "mut") {
            name += 1;
        }
        let word = self.tokens.get(name)?.word().filter(|word| is_name(word))?;
        let close = self.tokens[at + 1].partner;
        if close != name + 1 {
            return None;
        }
        let end = if self.conditional(at) {
            let body = self.ahead(close + 1, &['{', ';']);
            match self.tokens.get(body) {
                Some(token) if token.shape == Shape::Open('{') => self.tokens[token.partner].at,
                _ => self.offset(body),
            }
        } else {
            self.brace_end(at)
        };
        Some(Bound {
            name: word.to_owned(),
            start: self.tokens[at].at,
            end,
            closure: false,
        })
    }

    /// Whether the `Err` at `at` is in the pattern of an `if let` or a
    /// `while let` that begins at most [`WINDOW`] characters before it:
    /// with no `;`, `=` or brace between its `let` and the `Err`.
    fn conditional(&self, at: usize) -> bool {
        let window = self.tokens[at].at.saturating_sub(WINDOW);
        for before in (1..at).rev() {
            let token = &self.tokens[before];
            if token.at < window
                || matches!(
                    token.shape,
                    Shape::Mark(';' | '=') | Shape::Open('{') | Shape::Close('}')
                )
            {
                return false;
            }
            let opener = &self.tokens[before - 1];
            if token.is_word("let")
                && (opener.is_word("if") || opener.is_word("while"))
                && opener.at >= window
            {
                return true;
            }
        }
        false
    }

    /// The name a closure handed a `Result`'s error at `at` binds, for the
    /// call it is handed to.
    fn closure(&self, at: usize) -> Option<Bound> {
        let method = self.tokens[at].word()?;
        if !CLOSURES.contains(&method) || !self.is_open(at + 1, '(') {
            return None;
        }
        let mut bar = at + 2;
        if self.is_word(bar, "move") {
            bar += 1;
        }
        if !self.is_mark(bar, '|') {
            return None;
        }
        let mut name = bar + 1;
        if self.is_word(name, "mut") {
            name += 1;
        }
        let word = self.tokens.get(name)?.word().filter(|word| is_name(word))?;
        let closing = if self.is_mark(name + 1, ':') {
            (name + 2..self.tokens.len()).find(|&after| self.is_mark(after, '|'))?
        } else if self.is_mark(name + 1, '|') {
            name + 1
        } else {
            return None;
        };
        Some(Bound {
            name: word.to_owned(),
            start: self.tokens[closing].at + 1,
            end: self.tokens[self.tokens[at + 1].partner].at,
            closure: true,
        })
    }

    /// The name a `let` at `at` binds to a `Result`'s `expect_err(..)` or
    /// `unwrap_err()`, for the block around it.
    fn binding(&self, at: usize) -> Option<Bound> {
        if !self.is_word(at, "let") {
            return None;
        }
        let mut name = at + 1;
        if self.is_word(name, "mut") {
            name += 1;
        }
        let word = self.tokens.get(name)?.word().filter(|word| is_name(word))?;
        let equals = if self.is_mark(name + 1, ':') {
            (name + 2..self.tokens.len())
                .find(|&after| self.is_mark(after, '=') || self.is_mark(after, ';'))
                .filter(|&after| self.is_mark(after, '='))?
        } else if self.is_mark(name + 1, '=') {
            name + 1
        } else {
            return None;
        };
        if self.joined(equals, '=') {
            return None;
        }
        let last = self.ahead(equals + 1, &[';']).checked_sub(1)?;
        if last <= equals || self.tokens[last].shape != Shape::Close(')') {
            return None;
        }
        let open = self.tokens[last].partner;
        let dot = open.checked_sub(2).filter(|&dot| dot > equals)?;
        if !self.is_mark(dot, '.')
            || !EXPECTED
                .iter()
                .any(|expected| self.is_word(dot + 1, expected))
        {
            return None;
        }
        Some(Bound {
            name: word.to_owned(),
            start: self.tokens[at].at,
            end: self.brace_end(at),
            closure: false,
        })
    }

    /// Where `bound` stops being an error: at a later `let` of its name
    /// within it, or where it ends.
    fn shadowed(&self, bound: &Bound) -> usize {
        let from = self.tokens.partition_point(|token| token.at <= bound.start);
        for at in from..self.tokens.len() {
            let token = &self.tokens[at];
            if token.at >= bound.end {
                break;
            }
            let name = if self.is_word(at + 1, "mut") {
                at + 2
            } else {
                at + 1
            };
            if token.is_word("let") && self.is_word(name, &bound.name) {
                return token.at;
            }
        }
        bound.end
    }
}

/// How an error is said bare.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Form {
    /// Reported to a person or a test by its `Display` or its `Debug`.
    Reported,
    /// Made a `String` by its `Display`.
    Made,
    /// Made a `String` by `ToString::to_string` handed to a `Result`.
    Converted,
}

/// An error a file says bare: where, its name and how.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct Said {
    /// Its line, from one.
    line: usize,
    /// Its column, from one.
    column: usize,
    /// The error value's name, or `ToString::to_string`.
    name: String,
    /// How it is said.
    form: Form,
}

impl Said {
    /// Where `token` is, and `name` said in `form` there.
    fn at(token: &Token, name: String, form: Form) -> Self {
        Self {
            line: token.line,
            column: token.column,
            name,
            form,
        }
    }

    /// The finding it is in the file at `path`.
    fn finding(self, path: &str) -> Finding {
        let name = &self.name;
        let on_glib = |name: &str| {
            format!(
                "; in a journal's entry of a crate that links GLib, by the GLib-aware \
                 atomos_desktop_kit::journal::said(&{name}) on the desktop kit, else \
                 atomos_gstreamer::said(&{name}), which withhold GLib's text (\u{a7}12d)"
            )
        };
        let message = match self.form {
            Form::Reported => format!(
                "reports the error {name} without the causes under it: write it as \
                 atomos_error::said(&{name}) -- said({name}.as_ref()) for anyhow's; a String \
                 reason is bound as why (\u{a7}5d rule 16){}",
                on_glib(name)
            ),
            Form::Made => format!(
                "makes the error {name} text without the causes under it: make it text with \
                 atomos_error::said(&{name}) -- said({name}.as_ref()) for anyhow's; a String \
                 reason is bound as why (\u{a7}5d rule 16){}",
                on_glib(name)
            ),
            Form::Converted => format!(
                "makes a Result's error text by ToString::to_string, without the causes under \
                 it: hand it a closure that answers atomos_error::said(&error) -- \
                 said(error.as_ref()) for anyhow's{}",
                on_glib("error")
            ),
        };
        Finding {
            path: path.to_owned(),
            line: self.line,
            column: self.column,
            rule: ID,
            message,
        }
    }
}

/// An expression a format's placeholder writes: an argument's tokens, or a
/// name the format string holds itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Expression<'a> {
    /// The tokens from the first index to before the second.
    Tokens(usize, usize),
    /// A name written inside the placeholder.
    Inline(&'a str),
}

/// The text of a string literal `token` holds, as written, escapes and all;
/// none where it is no string -- a byte string, a character, a number.
fn message(token: &Token) -> Option<&str> {
    let Shape::Literal(written) = &token.shape else {
        return None;
    };
    if let Some(raw) = written.strip_prefix('r') {
        let hashes = raw.len() - raw.trim_start_matches('#').len();
        return raw.get(hashes + 1..raw.len() - hashes - 1);
    }
    written.strip_prefix('"')?.strip_suffix('"')
}

/// The insides of each placeholder of the format string `message`: `{{`
/// and `}}` are no placeholder.
fn placeholders(message: &str) -> Vec<&str> {
    let mut found = Vec::new();
    let mut at = 0;
    while let Some(rest) = message.get(at..).filter(|rest| !rest.is_empty()) {
        if rest.starts_with("{{") || rest.starts_with("}}") {
            at += 2;
            continue;
        }
        if let Some(inside) = rest.strip_prefix('{')
            && let Some(end) = inside.find(['{', '}'])
            && inside[end..].starts_with('}')
        {
            found.push(&inside[..end]);
            at += end + 2;
            continue;
        }
        at += rest.chars().next().map_or(1, char::len_utf8);
    }
    found
}

impl Source {
    /// Each error the file reports or makes text bare.
    fn said(&self) -> Vec<Said> {
        let bounds = self.bounds();
        let mut found = Vec::new();
        // Where each report's arguments are: a closure's text inside one is
        // the report's to judge.
        let mut spans: Vec<(usize, usize)> = Vec::new();
        // The formats a program's report hands its message in, read with it.
        let mut consumed: BTreeSet<usize> = BTreeSet::new();
        for at in 0..self.tokens.len() {
            let Some((name, open)) = self.report(at) else {
                continue;
            };
            if consumed.contains(&open) {
                continue;
            }
            let names = names_at(&bounds, self.tokens[at].at);
            spans.push((
                self.tokens[open].at,
                self.tokens[self.tokens[open].partner].at + 1,
            ));
            let mut rest = self.arguments(open);
            if name.is_some_and(|name| STREAMS.contains(&name))
                && !rest.first().is_some_and(|&(from, to)| {
                    (from..to).any(|inside| {
                        STANDARD_STREAMS
                            .iter()
                            .any(|stream| self.is_word(inside, stream))
                    })
                })
            {
                continue;
            }
            let form = if name.is_some_and(|name| TEXTS.contains(&name)) {
                Form::Made
            } else {
                Form::Reported
            };
            let skip = if name == Some("event")
                && rest
                    .first()
                    .is_some_and(|&(from, to)| to == from + 1 && self.is_word(from, "Debug"))
            {
                1
            } else {
                name.map_or(0, operands)
            };
            rest.drain(..skip.min(rest.len()));
            if name.is_none()
                && let Some(inner) = rest.iter().find_map(|&(from, to)| self.formatted(from, to))
            {
                consumed.insert(inner);
                rest = self.arguments(inner);
            }
            found.extend(self.reported(&rest, form, &names));
        }
        for bound in bounds.iter().filter(|bound| bound.closure) {
            let from = self.tokens.partition_point(|token| token.at < bound.start);
            for at in from..self.tokens.len() {
                let token = &self.tokens[at];
                if token.at >= bound.end {
                    break;
                }
                if self.made_text(at, &bound.name)
                    && !spans
                        .iter()
                        .any(|&(opened, closed)| opened < token.at && token.at < closed)
                {
                    found.push(Said::at(token, bound.name.clone(), Form::Made));
                }
            }
        }
        for at in 0..self.tokens.len() {
            if self.converter(at) {
                found.push(Said::at(
                    &self.tokens[at],
                    "ToString::to_string".to_owned(),
                    Form::Converted,
                ));
            }
        }
        found
    }

    /// What a report says bare in `form`, its arguments after its operands
    /// `rest`, where `names` are errors: its message's placeholders, and an
    /// event's fields before its message.
    fn reported(&self, rest: &[(usize, usize)], form: Form, names: &BTreeSet<&str>) -> Vec<Said> {
        let mut found = Vec::new();
        let literal = rest
            .iter()
            .position(|&(from, to)| to == from + 1 && message(&self.tokens[from]).is_some());
        for &(from, to) in &rest[..literal.unwrap_or(rest.len())] {
            for value in self.fields(from, to, names) {
                found.push(Said::at(&self.tokens[from], value, form));
            }
        }
        if let Some(index) = literal {
            let token = &self.tokens[rest[index].0];
            let text = message(token).unwrap_or_default();
            for value in self.bare(text, &rest[index + 1..], names, form == Form::Reported) {
                found.push(Said::at(token, value, form));
            }
        }
        found
    }

    /// The errors of `names` an event's fields write bare, the argument
    /// `fields = &[(NAME, value), ..]` from `from` to before `to`: each
    /// value, after its tuple's first comma, that is an error, borrowed or
    /// not, or its `to_string()` or `as_ref()`.
    fn fields(&self, from: usize, to: usize, names: &BTreeSet<&str>) -> Vec<String> {
        let mut found = Vec::new();
        if !(self.is_word(from, "fields") && self.is_mark(from + 1, '=')) {
            return found;
        }
        let mut at = from + 2;
        while at < to {
            if !self.is_open(at, '(') {
                at += 1;
                continue;
            }
            let close = self.tokens[at].partner;
            let mut comma = at + 1;
            while comma < close && !self.is_mark(comma, ',') {
                comma = if self.is_open(comma, '(') || self.is_open(comma, '[') {
                    self.tokens[comma].partner + 1
                } else {
                    comma + 1
                };
            }
            if comma < close
                && let Some(name) = self.written(Expression::Tokens(comma + 1, close), names)
            {
                found.push(name);
            }
            at = close + 1;
        }
        found
    }

    /// The report that starts at `at`, where one does: the macro's name --
    /// none for a program's function or a tool's method -- and the index of
    /// its arguments' `(`.
    fn report(&self, at: usize) -> Option<(Option<&'static str>, usize)> {
        let word = self.tokens[at].word()?;
        if let Some(&(name, _)) = MACROS.iter().find(|(name, _)| *name == word)
            && self.is_mark(at + 1, '!')
            && self.is_open(at + 2, '(')
        {
            return Some((Some(name), at + 2));
        }
        let method = at.checked_sub(1).is_some_and(|before| {
            self.is_mark(before, '.') && self.tokens[before].at + 1 == self.tokens[at].at
        });
        if CALLS.contains(&word) && self.is_open(at + 1, '(') && !method {
            return Some((None, at + 1));
        }
        (word == "output"
            && self.is_mark(at + 1, '.')
            && OUTPUTS.iter().any(|output| self.is_word(at + 2, output))
            && self.is_open(at + 3, '('))
        .then_some((None, at + 3))
    }

    /// The index of the `(` of a `format!` the argument from `from` to
    /// before `to` starts with, borrowed or not.
    fn formatted(&self, from: usize, to: usize) -> Option<usize> {
        let at = if self.is_mark(from, '&') {
            from + 1
        } else {
            from
        };
        (at + 2 < to
            && self.is_word(at, "format")
            && self.is_mark(at + 1, '!')
            && self.is_open(at + 2, '('))
        .then_some(at + 2)
    }

    /// The error of `names` that `expression` is, written bare: a name,
    /// borrowed or dereferenced, or its `to_string()` or `as_ref()`.
    fn written(&self, expression: Expression<'_>, names: &BTreeSet<&str>) -> Option<String> {
        let name = match expression {
            Expression::Inline(name) => name,
            Expression::Tokens(from, to) => {
                let mut at = from;
                while at < to && (self.is_mark(at, '&') || self.is_mark(at, '*')) {
                    at += 1;
                }
                let name = self.tokens.get(at).filter(|_| at < to)?.word()?;
                let said = to == at + 5
                    && self.is_mark(at + 1, '.')
                    && (self.is_word(at + 2, "to_string") || self.is_word(at + 2, "as_ref"))
                    && self.is_open(at + 3, '(')
                    && self.tokens[at + 3].partner == at + 4;
                if to != at + 1 && !said {
                    return None;
                }
                name
            }
        };
        (is_name(name) && names.contains(name)).then(|| name.to_owned())
    }

    /// The errors of `names` the format string `message` writes bare, `rest`
    /// its arguments; `reported` where it is a report rather than text, in
    /// which an error's `Debug` is bare too.
    fn bare(
        &self,
        message: &str,
        rest: &[(usize, usize)],
        names: &BTreeSet<&str>,
        reported: bool,
    ) -> Vec<String> {
        let mut positional = Vec::new();
        let mut keyed = BTreeMap::new();
        for &(from, to) in rest {
            match self.tokens[from..to].first().and_then(Token::word) {
                Some(name)
                    if from + 2 < to
                        && self.is_mark(from + 1, '=')
                        && !self.is_mark(from + 2, '=') =>
                {
                    keyed.insert(name, (from + 2, to));
                }
                _ => positional.push((from, to)),
            }
        }
        let mut found = Vec::new();
        let mut counter = 0;
        for inside in placeholders(message) {
            let (name, spec) = inside.split_once(':').unwrap_or((inside, ""));
            let name = name.trim();
            // A precision `.*` takes the next positional argument before the
            // value; a width or precision `1$` names one and takes none.
            if spec.contains(".*") {
                counter += 1;
            }
            let expression = if name.is_empty() {
                counter += 1;
                positional
                    .get(counter - 1)
                    .map(|&(from, to)| Expression::Tokens(from, to))
            } else if name.bytes().all(|byte| byte.is_ascii_digit()) {
                name.parse::<usize>()
                    .ok()
                    .and_then(|index| positional.get(index))
                    .map(|&(from, to)| Expression::Tokens(from, to))
            } else {
                Some(
                    keyed
                        .get(name)
                        .map_or(Expression::Inline(name), |&(from, to)| {
                            Expression::Tokens(from, to)
                        }),
                )
            };
            let Some(value) = expression.and_then(|expression| self.written(expression, names))
            else {
                continue;
            };
            // Debug is no escape for a name bound as an error (rule 16) in a
            // report; a value an Err(..) or a closure binds may have no
            // Display, and text made by Debug is a test of Debug itself.
            if !spec.contains('?') || (value == ERROR && reported) {
                found.push(value);
            }
        }
        found
    }

    /// Whether the token at `at` is `name.to_string()` made a closure's
    /// value: not read further, nor compared.
    fn made_text(&self, at: usize, name: &str) -> bool {
        let after = at + 5;
        self.is_word(at, name)
            && self.is_mark(at + 1, '.')
            && self.is_word(at + 2, "to_string")
            && self.is_open(at + 3, '(')
            && self.tokens[at + 3].partner == at + 4
            && !self.is_mark(after, '.')
            && !((self.is_mark(after, '=') || self.is_mark(after, '!')) && self.joined(after, '='))
    }

    /// Whether a `Result`'s method at `at` is handed `ToString::to_string`.
    fn converter(&self, at: usize) -> bool {
        let Some(method) = self.tokens[at].word() else {
            return false;
        };
        if !CONVERTERS.contains(&method) || !self.is_open(at + 1, '(') {
            return false;
        }
        let mut path = at + 2;
        if self.is_path(path, &["std", "string"])
            && self.is_mark(path + 4, ':')
            && self.is_mark(path + 5, ':')
        {
            path += 6;
        }
        self.is_path(path, &["ToString", "to_string"])
            && (self.is_mark(path + 4, ',') || self.tokens[path + 4].shape == Shape::Close(')'))
    }

    /// Whether the tokens from `at` are the path of the two `segments`.
    fn is_path(&self, at: usize, segments: &[&str; 2]) -> bool {
        self.is_word(at, segments[0])
            && self.is_mark(at + 1, ':')
            && self.is_mark(at + 2, ':')
            && self.is_word(at + 3, segments[1])
    }

    /// Whether the file names [`CREDENTIALS`] in its code or its literals.
    fn reads_credentials(&self) -> bool {
        self.tokens.iter().any(|token| match &token.shape {
            Shape::Word(word) => word == CREDENTIALS,
            Shape::Literal(written) => written.match_indices(CREDENTIALS).any(|(at, _)| {
                !written[..at].ends_with(is_word_character)
                    && !written[at + CREDENTIALS.len()..].starts_with(is_word_character)
            }),
            _ => false,
        })
    }
}

/// How many arguments come before the message of the macro `name`.
fn operands(name: &str) -> usize {
    MACROS
        .iter()
        .find(|(macro_name, _)| *macro_name == name)
        .map_or(0, |(_, count)| *count)
}

/// The names that are errors at `offset`: `error`, and each of `bounds`
/// there.
fn names_at(bounds: &[Bound], offset: usize) -> BTreeSet<&str> {
    let mut names = BTreeSet::from([ERROR]);
    names.extend(
        bounds
            .iter()
            .filter(|bound| bound.start < offset && offset < bound.end)
            .map(|bound| bound.name.as_str()),
    );
    names
}

/// Every error a Rust file under `crates/` reports or makes text without
/// the causes under it.
fn check(tree: &Tree) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (path, bytes) in tree.under(PLACES).filter(|(path, _)| is_rust(path)) {
        match lexed(path, bytes, ID) {
            Ok((text, tokens)) => findings.extend(
                Source::of(text, tokens.stream())
                    .said()
                    .into_iter()
                    .map(|said| said.finding(path)),
            ),
            Err(finding) => findings.push(finding),
        }
    }
    findings
}

/// A cause an error holds that may say its input: where, and its type as
/// written.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Cause {
    /// Its line, from one.
    line: usize,
    /// Its column, from one.
    column: usize,
    /// Its type, its spaces left out but between two words.
    kind: String,
}

impl Source {
    /// Each cause a type of the file that derives `Error` holds that is no
    /// error of `std::io`'s or of atomos's, `modules` the names of the
    /// crate's own modules.
    fn causes(&self, modules: &BTreeSet<String>) -> Vec<Cause> {
        let imported = self.imports();
        let mut found = Vec::new();
        for at in 0..self.tokens.len() {
            let Some(body) = self.derived(at) else {
                continue;
            };
            let close = self.tokens[body].partner;
            let mut inside = body;
            while inside < close {
                let Some(end) = self.cause(inside) else {
                    inside += 1;
                    continue;
                };
                let stop = self.ahead(end, &[',', ')', '}']).min(close);
                let kind = self.rendered(end, stop.max(end));
                if !kind.is_empty() && !admitted(&kind, modules, &imported) {
                    let token = &self.tokens[inside];
                    found.push(Cause {
                        line: token.line,
                        column: token.column,
                        kind,
                    });
                }
                inside = end;
            }
        }
        found
    }

    /// The index of the `{` or `(` of the type a `#[derive(..)]` of `Error`
    /// at `at` is on, where one is: after the item's keyword, so that the
    /// group of a visibility such as `pub(crate)` is no body.
    fn derived(&self, at: usize) -> Option<usize> {
        if !self.is_mark(at, '#')
            || !self.is_open(at + 1, '[')
            || !self.is_word(at + 2, "derive")
            || !self.is_open(at + 3, '(')
        {
            return None;
        }
        let list = self.tokens[at + 3].partner;
        let attribute = self.tokens[at + 1].partner;
        if attribute != list + 1 || !(at + 4..list).any(|inside| self.is_word(inside, "Error")) {
            return None;
        }
        let mut keyword = attribute + 1;
        loop {
            let token = self.tokens.get(keyword)?;
            match &token.shape {
                Shape::Word(word) if matches!(word.as_str(), "struct" | "enum" | "union") => break,
                Shape::Open(_) => keyword = token.partner + 1,
                Shape::Close(_) => return None,
                _ => keyword += 1,
            }
        }
        let body = self.ahead(keyword + 1, &['{', '(', ';']);
        (self.is_open(body, '{') || self.is_open(body, '(')).then_some(body)
    }

    /// Where the type of a cause that starts at `at` starts: after a
    /// `#[source]` or `#[from]`, further attributes, a visibility and a
    /// field's name; or after a field named `source`.
    fn cause(&self, at: usize) -> Option<usize> {
        if self.is_mark(at, '#')
            && self.is_open(at + 1, '[')
            && (self.is_word(at + 2, "source") || self.is_word(at + 2, "from"))
            && self.tokens[at + 1].partner == at + 3
        {
            let mut end = at + 4;
            while self.is_mark(end, '#') && self.is_open(end + 1, '[') {
                end = self.tokens[end + 1].partner + 1;
            }
            if self.is_word(end, "pub") {
                end += 1;
                if self.is_open(end, '(') {
                    end = self.tokens[end].partner + 1;
                }
            }
            if self
                .tokens
                .get(end)
                .and_then(Token::word)
                .is_some_and(is_name)
                && self.is_mark(end + 1, ':')
                && !self.joined(end + 1, ':')
            {
                end += 2;
            }
            return Some(end);
        }
        (self.is_word(at, "source") && self.is_mark(at + 1, ':') && !self.joined(at + 1, ':'))
            .then_some(at + 2)
    }

    /// Each name the file's `use` declarations bring in, with the paths it
    /// stands for.
    fn imports(&self) -> BTreeMap<String, BTreeSet<String>> {
        let mut found = BTreeMap::new();
        for at in 0..self.tokens.len() {
            // `use` followed by a space: `use<'a>` captures, and imports
            // nothing.
            if !self.is_word(at, "use")
                || self
                    .tokens
                    .get(at + 1)
                    .is_none_or(|next| next.at <= self.tokens[at].at + 3)
            {
                continue;
            }
            let Some(end) = (at + 1..self.tokens.len()).find(|&after| self.is_mark(after, ';'))
            else {
                continue;
            };
            let tree: String = self.tokens[at + 1..end]
                .iter()
                .map(|token| {
                    if token.is_word("as") {
                        "@".to_owned()
                    } else {
                        token.text()
                    }
                })
                .collect();
            walk("", &tree, &mut found);
        }
        found
    }
}

/// The names the `use` tree `tree` -- its spaces left out, `as` written
/// `@` -- brings in under `prefix`, into `found`: `a::b`, `a::{b, c::{self,
/// d}}`, `a::b as c`. A glob brings in no name the reading knows; thiserror's
/// `Error` is a derive macro, and leaves the crate's own `Error` its name.
fn walk(prefix: &str, tree: &str, found: &mut BTreeMap<String, BTreeSet<String>>) {
    let mut depth = 0_i32;
    let mut begun = 0;
    let mut items = Vec::new();
    let tree = format!("{tree},");
    for (here, character) in tree.char_indices() {
        match character {
            '{' => depth += 1,
            '}' => depth -= 1,
            ',' if depth == 0 => {
                items.push(&tree[begun..here]);
                begun = here + 1;
            }
            _ => {}
        }
    }
    for item in items.into_iter().filter(|item| !item.is_empty()) {
        if let Some((head, group)) = item.split_once('{') {
            let inner = group.rsplit_once('}').map_or(group, |(inner, _)| inner);
            walk(&format!("{prefix}{head}"), inner, found);
            continue;
        }
        let (path, alias) = item.split_once('@').unwrap_or((item, ""));
        let path = format!("{prefix}{path}");
        let path = path.trim_start_matches(':');
        let path = path.strip_suffix("::self").unwrap_or(path);
        let name = if alias.is_empty() {
            path.rsplit("::").next().unwrap_or(path)
        } else {
            alias
        };
        if name != "*" && name != "_" && !path.starts_with("thiserror::") {
            found
                .entry(name.to_owned())
                .or_default()
                .insert(path.to_owned());
        }
    }
}

/// The paths `kind` stands for, its first segment read through what the
/// file imports, `imported`; itself where the file imports no such name.
fn resolved(kind: &str, imported: &BTreeMap<String, BTreeSet<String>>) -> BTreeSet<String> {
    let mut kinds = BTreeSet::from([kind.to_owned()]);
    let mut seen = BTreeSet::new();
    while let Some(current) = kinds.difference(&seen).next().cloned() {
        seen.insert(current.clone());
        let (first, rest) = current.split_once("::").unwrap_or((&current, ""));
        if let Some(origins) = imported.get(first)
            && current.matches("::").count() < LONGEST_PATH
        {
            let grown: Vec<String> = origins
                .iter()
                .map(|origin| {
                    if rest.is_empty() {
                        origin.clone()
                    } else {
                        format!("{origin}::{rest}")
                    }
                })
                .collect();
            kinds.remove(&current);
            kinds.extend(grown);
        }
    }
    kinds
}

/// What the type `kind` holds where it is a `Box`, an `Arc`, an `Rc` or an
/// `Option`, by its path or not.
fn held(kind: &str) -> Option<&str> {
    let bare = ["std::", "alloc::", "core::"]
        .iter()
        .find_map(|root| {
            let module = kind.strip_prefix(root)?;
            ["boxed::", "sync::", "rc::", "option::"]
                .iter()
                .find_map(|within| module.strip_prefix(within))
        })
        .unwrap_or(kind);
    ["Box<", "Arc<", "Rc<", "Option<"]
        .iter()
        .find_map(|wrapper| bare.strip_prefix(wrapper)?.strip_suffix('>'))
}

/// Whether `path` is an error of `std::io`'s, or a path into this crate or
/// another atomos crate.
fn is_ours(path: &str) -> bool {
    if path == "io::Error" || path == "std::io::Error" {
        return true;
    }
    path.split_once("::").is_some_and(|(first, _)| {
        ["crate", "super", "self"].contains(&first)
            || first.strip_prefix("atomos_").is_some_and(|rest| {
                !rest.is_empty()
                    && rest
                        .chars()
                        .all(|character| character.is_ascii_lowercase() || character == '_')
            })
    })
}

/// Whether a cause of type `kind` is one of `std::io`'s or of atomos's: a
/// `Box`, `Arc`, `Rc` or `Option` read as what it holds; read through the
/// file's imports `imported`, a path into this crate or another atomos
/// crate, a path into one of the crate's `modules`, or a name the crate
/// defines. A `dyn` is none.
fn admitted(
    kind: &str,
    modules: &BTreeSet<String>,
    imported: &BTreeMap<String, BTreeSet<String>>,
) -> bool {
    let mut kind = kind;
    while let Some(inner) = held(kind) {
        kind = inner;
    }
    resolved(kind.trim_start_matches(':'), imported)
        .iter()
        .all(|path| match path.split_once("::") {
            _ if is_ours(path) => true,
            Some((first, _)) => modules.contains(first),
            None => {
                let mut characters = path.chars();
                characters
                    .next()
                    .is_some_and(|first| first.is_ascii_uppercase())
                    && characters.all(is_word_character)
            }
        })
}

/// Why a secret passes through the crate whose manifest is `manifest`,
/// under the workspace's `[workspace.dependencies]`, `inherited`, by its
/// manifest: it is a holder, or its own code is built with one.
fn holds_secrets(manifest: &toml::Table, inherited: Option<&toml::Table>) -> Option<String> {
    if let Some(name) = package_name(manifest).filter(|name| HOLDERS.contains(name)) {
        return Some(format!("is {name}"));
    }
    let held: Vec<String> = packages(manifest, inherited, &BUILT_WITH)
        .into_iter()
        .filter(|name| HOLDERS.contains(&name.as_str()))
        .collect();
    (!held.is_empty()).then(|| format!("depends on {}", held.join(" and ")))
}

/// The names of the modules of the crate whose `src/` is `sources` in
/// `tree`, at any depth: each directory's, and each Rust file's.
fn modules(tree: &Tree, sources: &str) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for (path, _) in tree.under(&[sources]) {
        let mut parts: Vec<&str> = path[sources.len()..].split('/').collect();
        let file = parts.pop().unwrap_or_default();
        names.extend(parts.into_iter().map(str::to_owned));
        names.extend(file.strip_suffix(".rs").map(str::to_owned));
    }
    names
}

/// Every cause an error of a crate a secret passes through holds that could
/// say its input; and the finding that no crate is one, where the
/// derivation finds none.
fn check_causes(tree: &Tree) -> Vec<Finding> {
    let mut findings = Vec::new();
    let workspace = root_manifest(tree, SECRET_ID).unwrap_or_else(|finding| {
        findings.push(finding);
        None
    });
    let mut secret = 0;
    for (path, _) in tree.under(PLACES) {
        let Some(directory) = crate::domains::in_crate(path)
            .filter(|krate| krate.within == "Cargo.toml")
            .map(|krate| krate.directory)
        else {
            continue;
        };
        let manifest = match toml_of(tree, path, SECRET_ID) {
            Ok(table) => table,
            Err(finding) => {
                findings.push(finding);
                continue;
            }
        };
        let sources = format!("{directory}/src/");
        let within = [sources.as_str()];
        let files: Vec<(&str, &[u8])> = tree
            .under(&within)
            .filter(|(file, _)| is_rust(file))
            .collect();
        // A crate no manifest says a secret passes through is read for
        // systemd's credentials where its text names them; a file that does
        // not lex is the reports' rule's finding, and read whole where a
        // secret passes through.
        let inherited = workspace.as_ref().and_then(workspace_dependencies);
        let Some(why) = holds_secrets(&manifest, inherited).or_else(|| {
            files
                .iter()
                .any(|&(file, bytes)| {
                    holds(bytes, CREDENTIALS.as_bytes())
                        && lexed(file, bytes, SECRET_ID).is_ok_and(|(text, tokens)| {
                            Source::of(text, tokens.stream()).reads_credentials()
                        })
                })
                .then(|| format!("reads {CREDENTIALS}"))
        }) else {
            continue;
        };
        let mut read = Vec::new();
        for (file, bytes) in files {
            match lexed(file, bytes, SECRET_ID) {
                Ok((text, tokens)) => read.push((file, Source::of(text, tokens.stream()))),
                Err(finding) => findings.push(finding),
            }
        }
        secret += 1;
        let modules = modules(tree, &sources);
        for (file, source) in &read {
            findings.extend(source.causes(&modules).into_iter().map(|cause| Finding {
                path: (*file).to_owned(),
                line: cause.line,
                column: cause.column,
                rule: SECRET_ID,
                message: format!(
                    "an error of a crate a secret passes through (it {why}) holds a cause of type {}, \
                     whose message may say the input it was handed: say the cause in the error's own \
                     message, a string that names no input -- or hold an error of std::io's or of \
                     atomos's own",
                    cause.kind
                ),
            }));
        }
    }
    if secret == 0 {
        findings.push(Finding {
            path: CRATES.to_owned(),
            line: 0,
            column: 0,
            rule: SECRET_ID,
            message: "holds no crate a secret passes through: the derivation from the manifests \
                      found none, where atomos-secret is one at least -- it read nothing"
                .to_owned(),
        });
    }
    findings
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use proc_macro2::{Delimiter, Group, Ident, Span, TokenStream, TokenTree};
    use proptest::prelude::*;

    use super::{
        Form, ID, SECRET_CRATE, SECRET_ID, Shape, Source, check, check_causes, holds_secrets,
    };
    use crate::Tree;
    use crate::manifests::workspace_dependencies;
    use crate::syntax::lexed;

    /// The file `text`, read as the rules read one.
    fn source(text: &str) -> Source {
        let (text, tokens) = lexed("a.rs", text.as_bytes(), ID).expect("the case lexes");
        Source::of(text, tokens.stream())
    }

    /// What the reports' rule says of `text`, as the Python said it: each
    /// line, name and kind, once.
    fn reported(text: &str) -> Vec<(usize, String, &'static str)> {
        let mut said: Vec<_> = source(text)
            .said()
            .into_iter()
            .map(|said| {
                let kind = if said.form == Form::Reported {
                    "BARE"
                } else {
                    "TEXT"
                };
                (said.line, said.name, kind)
            })
            .collect();
        said.sort();
        said.dedup();
        said
    }

    /// What the causes' reading says of `text`, the crate's one module
    /// `secrets`: each line and type.
    fn causes(text: &str) -> Vec<(usize, String)> {
        let modules = BTreeSet::from(["secrets".to_owned()]);
        source(text)
            .causes(&modules)
            .into_iter()
            .map(|cause| (cause.line, cause.kind))
            .collect()
    }

    /// A tree of `files`, each a path and its text.
    fn tree(files: &[(&str, &str)]) -> Tree {
        let mut tree = Tree::new();
        for (path, text) in files {
            tree.insert(*path, text.as_bytes());
        }
        tree
    }

    /// The findings of both rules in `tree`, each as `path:line:column:
    /// message`.
    fn found(tree: &Tree) -> Vec<String> {
        let mut found: Vec<String> = check(tree)
            .into_iter()
            .chain(check_causes(tree))
            .map(|finding| {
                format!(
                    "{}:{}:{}: {}",
                    finding.path, finding.line, finding.column, finding.message
                )
            })
            .collect();
        found.sort();
        found
    }

    /// What a text reports or makes text bare: each line, name and kind.
    type Answers = &'static [(usize, &'static str, &'static str)];

    /// `ci/error-chains.py`'s FIXED cases, each a text and the findings it
    /// asked for: line, name, kind.
    const FIXED: &[(&str, Answers)] = &[
        // A test's helper, a match arm, an assertion's message: bare.
        (
            "let x = f().unwrap_or_else(|error| panic!(\"{error}\"));",
            &[(1, "error", "BARE")],
        ),
        (
            "match f() {\n    Ok(x) => x,\n    Err(failure) => panic!(\"the next run: {failure}\"),\n}",
            &[(3, "failure", "BARE")],
        ),
        (
            "assert!(error.to_string().contains(\"x\"), \"{error}\");",
            &[(1, "error", "BARE")],
        ),
        (
            "assert_eq!(a, b, \"{}: {}\", path.display(), &error);",
            &[(1, "error", "BARE")],
        ),
        ("assert_ne!(a, b, \"{0}\", error);", &[(1, "error", "BARE")]),
        (
            "eprintln!(\"atomos: {error:#}\");\neprint!(\"{}\", error);",
            &[(1, "error", "BARE"), (2, "error", "BARE")],
        ),
        (
            "if let Err(problem) = booted {\n    say(Priority::Error, &format!(\"{problem}\"));\n}",
            &[(2, "problem", "BARE")],
        ),
        (
            "if let Err(problem) = booted {\n    say!(Priority::Error, \"booting: {problem}\");\n}",
            &[(2, "problem", "BARE")],
        ),
        (
            "unreachable!(\"{gone}\", gone = error);",
            &[(1, "error", "BARE")],
        ),
        (
            "output.outcome(Outcome::Failed, what, &format!(\"{}\", error));",
            &[(1, "error", "BARE")],
        ),
        (
            "atomos_journal::event!(Info, &KEPT, \"{url}: not kept: {error}\");\nprintln!(\"the sandbox: {error}\");",
            &[(1, "error", "BARE"), (2, "error", "BARE")],
        ),
        (
            "proptest::prop_assert!(error.to_string().starts_with(\"input\"), \"{error}\");",
            &[(1, "error", "BARE")],
        ),
        (
            "last_words(&format!(\"atomos-init: {candidate} could not be started: {error}\\n\"));",
            &[(1, "error", "BARE")],
        ),
        (
            "let x = f().map_err(|cause: io::Error| {\n    panic!(\"{cause}\")\n});",
            &[(2, "cause", "BARE")],
        ),
        // Bound by expect_err or unwrap_err, for the block around the let.
        (
            "{\n    let refused = open(&path).expect_err(\"full\");\n    assert!(ok, \"{refused}\");\n}\npanic!(\"{refused}\");",
            &[(3, "refused", "BARE")],
        ),
        (
            "let mut gone: Error = f(|x| { x }).unwrap_err();\npanic!(\"{}\", gone.to_string());",
            &[(2, "gone", "BARE")],
        ),
        // The ways around it the review of 2026-12-14 found: a wider
        // argument, a line's fields, map_or_else, a stream, a
        // precision taken from the arguments, Debug.
        (
            "panic!(\"{}\", error.to_string());\npanic!(\"{}\", *error);\npanic!(\"{}\", &*error);\npanic!(\"{}\", error.as_ref());",
            &[
                (1, "error", "BARE"),
                (2, "error", "BARE"),
                (3, "error", "BARE"),
                (4, "error", "BARE"),
            ],
        ),
        (
            "atomos_journal::event!(Debug, fields = &[(CAUSE, &error.to_string())], \"kept\");",
            &[(1, "error", "BARE")],
        ),
        (
            "atomos_journal::event!(Error, &KEPT, fields = &[(URL, url), (CAUSE, &error.to_string())], \"kept\");\n\
             atomos_journal::event!(Error, &KEPT, fields = &[(CAUSE, error.as_ref())], \"kept\");\n\
             atomos_journal::event!(Error, &KEPT, fields = &[(CAUSE, &said(&error))], \"kept\");",
            &[(1, "error", "BARE"), (2, "error", "BARE")],
        ),
        (
            "let x = r.map_or_else(|failure| panic!(\"{failure}\"), |x| x);",
            &[(1, "failure", "BARE")],
        ),
        (
            "writeln!(std::io::stderr(), \"atomos: {error}\")?;\nwrite!(io::stdout().lock(), \"{}\", error)?;",
            &[(1, "error", "BARE"), (2, "error", "BARE")],
        ),
        (
            "panic!(\"{:.*} {}\", 2, 1.5, error);\npanic!(\"{:2$} {}\", a, error, 4);",
            &[(1, "error", "BARE"), (2, "error", "BARE")],
        ),
        (
            "panic!(\"{error:?}\");\npanic!(\"{:#?}\", error);",
            &[(1, "error", "BARE"), (2, "error", "BARE")],
        ),
        // Made text: a format, anyhow's, a closure's Display.
        (
            "let x = format!(\"{error}\");\nbail!(\"{}\", error);\nlet y = anyhow!(\"{error:#}\");",
            &[
                (1, "error", "TEXT"),
                (2, "error", "TEXT"),
                (3, "error", "TEXT"),
            ],
        ),
        (
            "let x = f().map_err(|error| error.to_string())?;\nlet y = g().map_err(|refused| Error::Said(refused.to_string()));",
            &[(1, "error", "TEXT"), (2, "refused", "TEXT")],
        ),
        (
            "let x = f().map_err(ToString::to_string);\nlet y = f().map_err(std::string::ToString::to_string)?;",
            &[
                (1, "ToString::to_string", "TEXT"),
                (2, "ToString::to_string", "TEXT"),
            ],
        ),
        // Said whole, by Debug where no Display is known, or a reason: none.
        (
            "let x = f().unwrap_or_else(|error| panic!(\"{}\", said(&error)));",
            &[],
        ),
        (
            "let x = f().map_err(|refusals| panic!(\"{refusals:?}\"));",
            &[],
        ),
        (
            "let shown = format!(\"{error:?}\");\nassert!(shown.contains(\"kind\"), \"{shown}\");",
            &[],
        ),
        (
            "let x = f().map_err(|error| said(&error));\nlet y = g().map_err(|error| said(error.as_ref()));",
            &[],
        ),
        // A name an Err(..) bound elsewhere, past an if let's body, or a
        // closure that has ended: no error here.
        (
            "fn a() {\n    if let Err(other) = f() { return; }\n}\nfn b(other: &str) {\n    panic!(\"{other}\");\n}",
            &[],
        ),
        (
            "if let Err(other) = f() {\n    return;\n} else {\n    panic!(\"{other}\");\n}\npanic!(\"{other}\");",
            &[],
        ),
        (
            "while let Err(other) = f() {\n    panic!(\"{other}\");\n}\npanic!(\"{other}\");",
            &[(2, "other", "BARE")],
        ),
        (
            "let x = f().unwrap_or_else(|said| g(said));\npanic!(\"{said}\");",
            &[],
        ),
        ("Err(why) => panic!(\"{why}\"),", &[]),
        ("panic!(\"{}\", error.kind());\npanic!(\"{refused}\");", &[]),
        (
            "assert!(said.contains(\"x\"), \"{said}: {}\", other.len());",
            &[],
        ),
        (
            "panic!(\"{{error}}\");\npanic!(\"{:?} {}\", said(&error), said(&error));",
            &[],
        ),
        // A test holding an error's own message, a value no error, a let
        // that is not the error, a stream no person reads: none.
        (
            "assert!(r.is_err_and(|error| error.to_string().contains(\"x\")));\nlet x = f().map_err(|error| error.to_string() == \"x\");",
            &[],
        ),
        (
            "let x = size.map_or_else(|| none.to_owned(), |size| size.to_string());",
            &[],
        ),
        (
            "let refused = f().expect_err(\"x\").to_string();\npanic!(\"{refused}\");",
            &[],
        ),
        (
            "let said = f().expect_err(\"x\");\nlet said = format!(\"{}\", g(&said));\npanic!(\"{said}\");",
            &[],
        ),
        (
            "writeln!(formatter, \"{error}\")?;\nwrite!(file, \"{}\", error)?;",
            &[],
        ),
        // In a comment, or a literal that is no format: none.
        (
            "// panic!(\"{error}\")\nlet text = \"panic!(\\\"{error}\\\")\";",
            &[],
        ),
        ("assert_eq!(x, \"{error}\");", &[]),
    ];

    /// Verifies: REQ-CI-42. Technique: partition (each way to report or
    /// make text an error, and each way to say it whole). Oracle:
    /// specification -- `ci/error-chains.py`'s FIXED cases, each with its
    /// answer. Every case the Python asked itself is answered as it
    /// answered it.
    #[test]
    fn the_python_s_fixed_reports_are_answered_as_it_answered_them() {
        for (text, expected) in FIXED {
            let expected: Vec<(usize, String, &str)> = expected
                .iter()
                .map(|&(line, name, kind)| (line, name.to_owned(), kind))
                .collect();
            assert_eq!(reported(text), expected, "{text}");
        }
    }

    /// `ci/error-chains.py`'s `SECRET_FIXED` cases, each a text and the causes
    /// it asked for: line, type.
    const SECRET_FIXED: &[(&str, &[(usize, &str)])] = &[
        (
            "#[derive(Debug, thiserror::Error)]\npub enum Error {\n    #[error(\"x\")]\n    Read(#[source] std::io::Error),\n\
             \x20   #[error(\"y\")]\n    Vault(#[from] atomos_vault::Error),\n    #[error(\"z\")]\n    Told(#[from] crate::peer::Untold),\n\
             \x20   #[error(\"w\")]\n    Local(#[from] secrets::Malformed),\n    #[error(\"v\")]\n    Mine(#[source] Unread),\n}",
            &[],
        ),
        (
            "#[derive(Debug, Error)]\npub enum Error {\n    #[error(\"the key\")]\n    Key(#[source] base64::DecodeError),\n\
             \x20   #[error(\"the file\")]\n    File {\n        path: PathBuf,\n        source: serde_json::Error,\n    },\n}",
            &[(4, "base64::DecodeError"), (8, "serde_json::Error")],
        ),
        (
            "#[derive(Debug, thiserror::Error)]\n#[error(\"x\")]\npub struct Unread {\n    #[source]\n    cause: toml::de::Error,\n}",
            &[(4, "toml::de::Error")],
        ),
        (
            "#[derive(Debug)]\npub struct Plain {\n    source: serde_json::Error,\n}",
            &[],
        ),
        // Read through the file's imports: plain, grouped, renamed, self and
        // super; a foreign name imported plain or renamed is found, a module
        // neither imported nor the crate's is foreign.
        (
            "use atomos_archive::tar;\nuse atomos_x::{a, b::{self, Closed}};\nuse atomos_cryptography::tls as secure;\n\
             use self::inner::Fault;\nuse super::peer;\nuse std::io::{self, Read};\n#[derive(Debug, Error)]\npub enum Error {\n\
             \x20   A(#[from] tar::Error),\n    B(#[source] a::Error),\n    C(#[source] b::Error),\n    D(#[from] Closed),\n\
             \x20   E(#[from] secure::Error),\n    F(#[from] Fault),\n    G(#[from] peer::Refused),\n    H(#[source] io::Error),\n}",
            &[],
        ),
        (
            "use base64::DecodeError as Undecoded;\nuse serde_json as json;\nuse openssl::error::{self as stack};\n\
             #[derive(Debug, Error)]\npub enum Error {\n    A(#[source] Undecoded),\n    B(#[from] json::Error),\n\
             \x20   C(#[from] stack::ErrorStack),\n    D(#[from] tar::Error),\n}",
            &[
                (6, "Undecoded"),
                (7, "json::Error"),
                (8, "stack::ErrorStack"),
                (9, "tar::Error"),
            ],
        ),
        // thiserror's Error is a derive macro: the crate's own Error keeps
        // its name.
        (
            "use thiserror::Error;\n#[derive(Debug, Error)]\npub enum Outer {\n    Inner(#[from] Error),\n}",
            &[],
        ),
        // A Box, an Arc, an Rc, an Option read as what it holds; a dyn is
        // none.
        (
            "use atomos_cryptography::tls;\n#[derive(Debug, Error)]\npub enum Error {\n    A(#[from] Box<atomos_x::Error>),\n\
             \x20   B(#[source] std::sync::Arc<tls::Error>),\n    C(#[from] Rc<Option<Box<Unread>>>),\n\
             \x20   D(#[source] Box<base64::DecodeError>),\n\
             \x20   E {\n        source: Option<Arc<dyn std::error::Error + Send + Sync>>,\n    },\n}",
            &[
                (7, "Box<base64::DecodeError>"),
                (9, "Option<Arc<dyn std::error::Error+Send+Sync>>"),
            ],
        ),
        // An import of a name by itself, and two that import each other,
        // read to an end: what neither makes atomos's is foreign.
        (
            "use tar::tar;\nuse a::b;\nuse b::a;\n#[derive(Debug, Error)]\npub enum Error {\n\
             \x20   A(#[from] tar::Error),\n    B(#[source] a::Error),\n}",
            &[(6, "tar::Error"), (7, "a::Error")],
        ),
        // A visibility before a field's type or name is no part of the type.
        (
            "#[derive(Debug, Error)]\n#[error(\"x\")]\npub struct Sessionless(#[source] pub atomos_peer::Refusal);\n\
             #[derive(Debug, Error)]\n#[error(\"y\")]\npub struct Unread {\n    #[source]\n    pub(crate) cause: serde_json::Error,\n}",
            &[(7, "serde_json::Error")],
        ),
    ];

    /// Verifies: REQ-CI-42. Technique: partition (each kind of cause, each
    /// spelling of an import, each wrapper). Oracle: specification --
    /// `ci/error-chains.py`'s `SECRET_FIXED` cases, each with its answer.
    /// Every cause the Python's cases read is admitted or found as it
    /// admitted or found it.
    #[test]
    fn the_python_s_fixed_causes_are_answered_as_it_answered_them() {
        for (text, expected) in SECRET_FIXED {
            let expected: Vec<(usize, String)> = expected
                .iter()
                .map(|&(line, kind)| (line, kind.to_owned()))
                .collect();
            assert_eq!(causes(text), expected, "{text}");
        }
    }

    /// Verifies: REQ-CI-42. Technique: partition (an error of every
    /// visibility: none, `pub`, `pub(crate)`, `pub(in ..)`). Oracle:
    /// specification -- the group of a visibility is no error's body, a
    /// defect the Python's reading had.
    #[test]
    fn an_error_s_causes_are_read_whatever_its_visibility() {
        for visibility in [
            "",
            "pub ",
            "pub(crate) ",
            "pub(super) ",
            "pub(in crate::a) ",
        ] {
            let text = format!(
                "#[derive(Debug, thiserror::Error)]\n#[error(\"x\")]\n{visibility}enum E {{\n    \
                 A(#[from] base64::DecodeError),\n}}\n"
            );
            assert_eq!(
                causes(&text),
                [(4, "base64::DecodeError".to_owned())],
                "{visibility}"
            );
        }
        // A derive on no item -- at a block's end, at the file's -- derives
        // no error.
        assert_eq!(
            causes("mod m {\n    #[derive(Debug, thiserror::Error)]\n}\n"),
            []
        );
        assert_eq!(causes("#[derive(Debug, thiserror::Error)]\n"), []);
    }

    /// The crate's manifest every derivation case starts with.
    const CRATE: &str = "[package]\nname = \"atomos-a\"\n";

    /// Why a secret passes through the crate of `manifest` with the sources
    /// `sources` under the workspace manifest `workspace`, as the Python's
    /// `secret_crate` said it.
    fn derived(manifest: &str, sources: &[&str], workspace: &str) -> Option<String> {
        let manifest: toml::Table = manifest.parse().expect("the manifest reads");
        let workspace: toml::Table = workspace.parse().expect("the workspace reads");
        holds_secrets(&manifest, workspace_dependencies(&workspace)).or_else(|| {
            sources
                .iter()
                .any(|text| source(text).reads_credentials())
                .then(|| "reads CREDENTIALS_DIRECTORY".to_owned())
        })
    }

    /// Verifies: REQ-CI-42. Technique: partition (every spelling of a
    /// dependency Cargo takes, a holder itself, credentials read by hand,
    /// a test's, a build script's and a comment's). Oracle: specification
    /// -- `ci/error-chains.py`'s `DERIVATION_FIXED` cases, each with its
    /// answer. The crates a secret passes through are derived as the
    /// Python derived them.
    #[test]
    fn the_python_s_derivation_cases_are_answered_as_it_answered_them() {
        let workspace_renamed = "[workspace.dependencies]\nsealed = { package = \"atomos-vault\", path = \"crates/atomos-vault\" }\n";
        let cases: &[(String, &[&str], &str, Option<&str>)] = &[
            (
                format!("{CRATE}[dependencies]\natomos-secret = {{ workspace = true }}\n"),
                &[],
                "",
                Some("depends on atomos-secret"),
            ),
            (
                format!(
                    "{CRATE}[dependencies]\natomos-vault = \"0.1\"\natomos-secret.workspace = true\n"
                ),
                &[],
                "",
                Some("depends on atomos-secret and atomos-vault"),
            ),
            (
                format!("{CRATE}[dependencies.atomos-vault]\nworkspace = true\n"),
                &[],
                "",
                Some("depends on atomos-vault"),
            ),
            (
                format!(
                    "{CRATE}[dependencies]\nsealed = {{ package = \"atomos-secret\", path = \"../atomos-secret\" }}\n"
                ),
                &[],
                "",
                Some("depends on atomos-secret"),
            ),
            (
                format!("{CRATE}[dependencies]\nsealed = {{ workspace = true }}\n"),
                &[],
                workspace_renamed,
                Some("depends on atomos-vault"),
            ),
            (
                format!(
                    "{CRATE}[target.'cfg(target_os = \"linux\")'.dependencies]\natomos-secret = {{ workspace = true }}\n"
                ),
                &[],
                "",
                Some("depends on atomos-secret"),
            ),
            // A holder itself; systemd's credentials read by hand.
            (
                "[package]\nname = \"atomos-vault\"\n".to_owned(),
                &[],
                "",
                Some("is atomos-vault"),
            ),
            (
                CRATE.to_owned(),
                &[
                    "fn f() {}",
                    "let at = std::env::var_os(\"CREDENTIALS_DIRECTORY\");",
                ],
                "",
                Some("reads CREDENTIALS_DIRECTORY"),
            ),
            // A test's, a build script's, a comment's: none.
            (
                format!(
                    "{CRATE}[dev-dependencies]\natomos-secret = {{ workspace = true }}\n\
                     [target.'cfg(unix)'.dev-dependencies]\natomos-vault = {{ workspace = true }}\n"
                ),
                &[],
                "",
                None,
            ),
            (
                format!(
                    "{CRATE}[build-dependencies]\natomos-vault = {{ workspace = true }}\n[dependencies]\natomos-error = \"0.1\"\n"
                ),
                &["// systemd hands the key in CREDENTIALS_DIRECTORY"],
                "",
                None,
            ),
        ];
        for (manifest, sources, workspace, expected) in cases {
            assert_eq!(
                derived(manifest, sources, workspace).as_deref(),
                *expected,
                "{manifest}"
            );
        }
    }

    /// Verifies: REQ-CI-42. Technique: partition (each kind of finding).
    /// Oracle: specification -- the legacy check's `fail` and `action`
    /// texts, made one message. Each finding says where it is, the error or
    /// the cause, and what to write instead.
    #[test]
    fn each_finding_says_where_it_is_and_what_to_write_instead() {
        let tree = tree(&[
            SECRET_CRATE,
            (
                "crates/atomos-a/src/lib.rs",
                "fn f() {\n    panic!(\"{error}\");\n    let x = format!(\"{error}\");\n    \
                 let y = g().map_err(ToString::to_string);\n}\n#[derive(Debug, Error)]\n\
                 pub enum Error {\n    Key(#[source] base64::DecodeError),\n}\n",
            ),
        ]);
        assert_eq!(
            found(&tree),
            [
                "crates/atomos-a/src/lib.rs:2:12: reports the error error without the causes under \
                 it: write it as atomos_error::said(&error) -- said(error.as_ref()) for anyhow's; a \
                 String reason is bound as why (\u{a7}5d rule 16); in a journal's entry of a crate \
                 that links GLib, by the GLib-aware atomos_desktop_kit::journal::said(&error) on \
                 the desktop kit, else atomos_gstreamer::said(&error), which withhold GLib's text \
                 (\u{a7}12d)",
                "crates/atomos-a/src/lib.rs:3:21: makes the error error text without the causes under \
                 it: make it text with atomos_error::said(&error) -- said(error.as_ref()) for \
                 anyhow's; a String reason is bound as why (\u{a7}5d rule 16); in a journal's entry \
                 of a crate that links GLib, by the GLib-aware \
                 atomos_desktop_kit::journal::said(&error) on the desktop kit, else \
                 atomos_gstreamer::said(&error), which withhold GLib's text (\u{a7}12d)",
                "crates/atomos-a/src/lib.rs:4:17: makes a Result's error text by ToString::to_string, \
                 without the causes under it: hand it a closure that answers \
                 atomos_error::said(&error) -- said(error.as_ref()) for anyhow's; in a journal's \
                 entry of a crate that links GLib, by the GLib-aware \
                 atomos_desktop_kit::journal::said(&error) on the desktop kit, else \
                 atomos_gstreamer::said(&error), which withhold GLib's text (\u{a7}12d)",
                "crates/atomos-a/src/lib.rs:8:9: an error of a crate a secret passes through (it \
                 depends on atomos-secret) holds a cause of type base64::DecodeError, whose message \
                 may say the input it was handed: say the cause in the error's own message, a string \
                 that names no input -- or hold an error of std::io's or of atomos's own",
            ]
        );
        let all: Vec<_> = check(&tree)
            .into_iter()
            .chain(check_causes(&tree))
            .collect();
        assert_eq!(
            all.iter().map(|finding| finding.rule).collect::<Vec<_>>(),
            [ID, ID, ID, SECRET_ID]
        );
    }

    /// Verifies: REQ-CI-42. Technique: partition (a Rust file that does not
    /// lex, a manifest that is no UTF-8 or no TOML, a tree with no crate a
    /// secret passes through). Oracle: specification
    /// -- a rule fails closed (D8). What the rules cannot read is a
    /// finding, never a pass.
    #[test]
    fn what_the_rules_cannot_read_is_a_finding() {
        let mut tree = tree(&[
            ("Cargo.toml", "[workspace\n"),
            SECRET_CRATE,
            ("crates/atomos-a/src/lib.rs", "fn f() { \"open }"),
            ("crates/atomos-a/src/data.txt", "no Rust"),
            ("crates/atomos-a/fixtures/Cargo.toml", "[package\n"),
            (
                "crates/atomos-c/Cargo.toml",
                "[package]\nname = \"atomos-c\"\n",
            ),
            (
                "crates/atomos-c/src/lib.rs",
                "\"CREDENTIALS_DIRECTORY\" \"open",
            ),
        ]);
        tree.insert(
            "crates/atomos-b/Cargo.toml",
            b"[package]\nname = \"\xff\"\n".to_vec(),
        );
        let said: Vec<(String, usize, String)> = check(&tree)
            .into_iter()
            .chain(check_causes(&tree))
            .map(|finding| {
                (
                    finding.path,
                    finding.line,
                    finding
                        .message
                        .split(" (")
                        .next()
                        .unwrap_or_default()
                        .to_owned(),
                )
            })
            .collect();
        assert_eq!(
            said,
            [
                (
                    "crates/atomos-a/src/lib.rs".to_owned(),
                    0,
                    "is no Rust the rule can read".to_owned()
                ),
                (
                    "crates/atomos-c/src/lib.rs".to_owned(),
                    0,
                    "is no Rust the rule can read".to_owned()
                ),
                (
                    "Cargo.toml".to_owned(),
                    1,
                    "Cargo.toml is no TOML: unclosed table, expected `]`".to_owned()
                ),
                (
                    "crates/atomos-a/src/lib.rs".to_owned(),
                    0,
                    "is no Rust the rule can read".to_owned()
                ),
                (
                    "crates/atomos-b/Cargo.toml".to_owned(),
                    0,
                    "crates/atomos-b/Cargo.toml is no UTF-8".to_owned()
                ),
            ]
        );
        // Without a crate a secret passes through, the derivation read
        // nothing: a finding of the crates' directory.
        let none = tree_without_secrets();
        assert_eq!(
            found(&none),
            [
                "crates/:0:0: holds no crate a secret passes through: the derivation from the manifests \
              found none, where atomos-secret is one at least -- it read nothing"
            ]
        );
    }

    /// A tree of one crate no secret passes through.
    fn tree_without_secrets() -> Tree {
        tree(&[
            (
                "crates/atomos-a/Cargo.toml",
                "[package]\nname = \"atomos-a\"\n",
            ),
            ("crates/atomos-a/src/lib.rs", "fn f() {}\n"),
        ])
    }

    /// Verifies: REQ-CI-42. Technique: partition (outer, inner and block
    /// doc comments; a group with no delimiters; a division). Oracle:
    /// specification -- the Python masked every comment first, and the
    /// lexer hands a doc comment on as an attribute. A doc comment is no
    /// code, and a group with no delimiters is its tokens.
    #[test]
    fn a_doc_comment_is_no_code_and_an_invisible_group_is_its_tokens() {
        let commented = "/// panic!(\"{error}\")\n//! panic!(\"{error}\")\n/** panic!(\"{error}\") */\nlet half = a / 2;\n";
        assert_eq!(reported(commented), []);
        let read = source(commented);
        let shapes: Vec<&Shape> = read.tokens.iter().map(|token| &token.shape).collect();
        assert_eq!(
            shapes,
            [
                &Shape::Word("let".to_owned()),
                &Shape::Word("half".to_owned()),
                &Shape::Mark('='),
                &Shape::Word("a".to_owned()),
                &Shape::Mark('/'),
                &Shape::Literal("2".to_owned()),
                &Shape::Mark(';'),
            ]
        );
        let invisible = TokenStream::from(TokenTree::Group(Group::new(
            Delimiter::None,
            TokenStream::from(TokenTree::Ident(Ident::new("error", Span::call_site()))),
        )));
        let invisible = crate::flat::Tokens::of("", invisible).expect("counts");
        let read = Source::of("", invisible.stream());
        assert_eq!(read.tokens.len(), 1);
        assert!(read.tokens[0].is_word("error"));
    }

    /// Verifies: REQ-CI-42. Technique: boundary (an `if let` 300 and 301
    /// characters before its `Err`). Oracle: specification -- the Python's
    /// window of 300 characters. An `if let` 300 characters before is the
    /// pattern's, one character further is not.
    #[test]
    fn an_if_let_is_the_pattern_s_up_to_three_hundred_characters_before_it() {
        let case = |opening: &str| {
            format!(
                "{opening}{}Err(other)) = f() {{\n    return;\n}}\npanic!(\"{{other}}\");",
                "a,".repeat(146)
            )
        };
        // `if let (` is eight characters: the Err is the 300th after the if.
        assert_eq!(reported(&case("if let (")), []);
        assert_eq!(
            reported(&case("if let ( ")),
            [(4, "other".to_owned(), "BARE")]
        );
    }

    /// Verifies: REQ-CI-42. Technique: partition (an entry inherited without
    /// a rename, renamed to nothing here or in the workspace). Oracle:
    /// specification -- the Python's `package or origin's package or key`.
    /// An entry inherited from the workspace is read by the workspace's
    /// name for it, and by its own where none is.
    #[test]
    fn an_inherited_dependency_is_read_by_the_workspace_s_name_for_it() {
        assert_eq!(
            derived(
                &format!("{CRATE}[dependencies]\nsealed = {{ workspace = true }}\n"),
                &[],
                ""
            ),
            None
        );
        assert_eq!(
            derived(
                &format!(
                    "{CRATE}[dependencies]\natomos-vault = {{ package = \"\", workspace = true }}\n"
                ),
                &[],
                ""
            ),
            Some("depends on atomos-vault".to_owned())
        );
        assert_eq!(
            derived(
                &format!("{CRATE}[dependencies]\nsealed = {{ workspace = true }}\n"),
                &[],
                "[workspace.dependencies]\nsealed = { package = \"\" }\n"
            ),
            None
        );
    }

    /// The edges of the reading of reports, each a text and what it says.
    const EDGES: &[(&str, Answers)] = &[
        // A let that binds no error.
        (
            "let gone: Error;\nlet lost;\npanic!(\"{gone} {lost}\");",
            &[],
        ),
        // A raw string's message.
        (
            "panic!(r#\"{error} \"quoted\"\"#);\npanic!(r\"{error}\");",
            &[(1, "error", "BARE"), (2, "error", "BARE")],
        ),
        ("let gone == f().unwrap_err();\npanic!(\"{gone}\");", &[]),
        (
            "let gone = ;\nlet lost = (f)();\npanic!(\"{gone} {lost}\");",
            &[],
        ),
        ("let gone = f().unwrap_err() + 1;\npanic!(\"{gone}\");", &[]),
        // Patterns: borrowed and mutable, two bindings, a body that is a
        // statement, a file that ends in the condition.
        (
            "match r {\n    Err(ref mut cut) => panic!(\"{cut}\"),\n}",
            &[(2, "cut", "BARE")],
        ),
        ("match r {\n    Err(a, b) => panic!(\"{a}\"),\n}", &[]),
        ("if let Err(other) = f(); panic!(\"{other}\");", &[]),
        ("panic!(\"{other}\");\nwhile let Err(other) = f()", &[]),
        (
            "let x = 1;\nmatch r {\n    Err(other) => panic!(\"{other}\"),\n}",
            &[(3, "other", "BARE")],
        ),
        // Closures: moved and mutable, two parameters, none at all.
        (
            "r.map_err(move |mut refused| panic!(\"{refused}\"));",
            &[(1, "refused", "BARE")],
        ),
        ("r.map_err(|a, b| panic!(\"{a}\"));\nr.map_err(f);", &[]),
        // Reports: a method named say is none, a call after a spaced dot
        // one; a tool's note.
        (
            "self.say(\"{error}\");\nx. say(\"{error}\");",
            &[(2, "error", "BARE")],
        ),
        (
            "output.note(&format!(\"{error}\"));\noutput.list(\"{error}\");",
            &[(1, "error", "BARE")],
        ),
        // Placeholders: a field, past the arguments, a named argument
        // compared, an index too large; an empty write.
        (
            "panic!(\"{error.kind}\");\npanic!(\"{} {5} {99999999999999999999999}\");\npanic!(\"{x}\", x == error);\nwrite!();",
            &[],
        ),
        (
            "panic!(\"{} {x}\", x = error, a);\npanic!(\"{0:?} \u{e9}\", error);",
            &[(1, "error", "BARE"), (2, "error", "BARE")],
        ),
        // A closure's text read further, compared, or inside a report.
        (
            "r.map_err(|refused| refused.to_string().len());\nr.map_err(|refused| refused.to_string() != x);\n\
             r.map_err(|refused| panic!(\"{}\", g(refused.to_string())));\nr.map_err(|refused| refused.to_string() = x);",
            &[(4, "refused", "TEXT")],
        ),
        // ToString::to_string handed with another argument, and a method
        // that is none.
        (
            "r.map_or_else(ToString::to_string, |x| x);\nr.map_err(ToString::to_owned);\nr.map_err(std::string::ToString::to_owned);\nr.map_err;",
            &[(1, "ToString::to_string", "TEXT")],
        ),
    ];

    /// Verifies: REQ-CI-42. Technique: partition (each branch of the
    /// reading the Python's cases do not reach). Oracle: specification --
    /// `ci/error-chains.py`'s expressions, read for each input. Each edge of
    /// the reading of reports is read as the Python's expressions read it.
    #[test]
    fn the_edges_of_the_reading_of_reports_are_read_as_the_python_read_them() {
        for (text, expected) in EDGES {
            let expected: Vec<(usize, String, &str)> = expected
                .iter()
                .map(|&(line, name, kind)| (line, name.to_owned(), kind))
                .collect();
            assert_eq!(reported(text), expected, "{text}");
        }
    }

    /// Verifies: REQ-CI-42. Technique: partition (each branch of the
    /// reading of causes the Python's cases do not reach). Oracle:
    /// specification -- `ci/error-chains.py`'s expressions. Each edge of the
    /// reading of causes is read as the Python's expressions read it.
    #[test]
    fn the_edges_of_the_reading_of_causes_are_read_as_the_python_read_them() {
        let cases: &[(&str, &[(usize, &str)])] = &[
            // No body, no derive of Error, an attribute that is no derive.
            (
                "#[derive(Debug, Error)]\npub struct Unit;\n#[derive(Debug)]\npub struct S(#[source] u8);",
                &[],
            ),
            (
                "#[derive(Debug, Error)]\nstruct S(#[source] u8)",
                &[(2, "u8")],
            ),
            ("#[derive(Debug, Error)] x\n#[derive(Debug, Error)]", &[]),
            (
                "#[derive(Error), x]\nstruct S(#[source] u8);\n#[derive]\nstruct T(#[source] u8);",
                &[],
            ),
            // Attributes after the cause's, an empty type, a path into a
            // field.
            (
                "#[derive(Error)]\nstruct S {\n    #[source] #[serde(skip)] cause: serde_json::Error,\n    #[from]\n}",
                &[(3, "serde_json::Error")],
            ),
            (
                "#[derive(Error)]\nstruct S {\n    source::x: u8,\n    #[source] a::b: u8,\n}",
                &[(4, "a::b:u8")],
            ),
            // Paths: from the root, lower-case, a wrapper's module named
            // without its own, a wrapper of std's or core's, an atomos name
            // with a digit or none.
            (
                "#[derive(Error)]\nenum E {\n    A(#[source] ::serde_json::Error),\n    B(#[source] std::Box<std::io::Error>),\n\
                 \x20   C(#[source] core::option::Option<io::Error>),\n    D(#[source] alloc::boxed::Box<atomos_x::E>),\n\
                 \x20   F(#[source] atomos_x2::E),\n    G(#[source] atomos_::E),\n}",
                &[
                    (3, "::serde_json::Error"),
                    (4, "std::Box<std::io::Error>"),
                    (7, "atomos_x2::E"),
                    (8, "atomos_::E"),
                ],
            ),
            // A glob and an import named _ bring in nothing; two names that
            // import each other; a capture's use and a use with no end.
            (
                "use serde_json::*;\nuse serde_json::Error as _;\nuse x as y;\nuse y as x;\n\
                 fn f() -> impl Sized + use<'a> {}\n#[derive(Error)]\nenum E {\n    A(#[source] Error),\n    B(#[source] y::Error),\n}\nuse z",
                &[(9, "y::Error")],
            ),
        ];
        for (text, expected) in cases {
            let expected: Vec<(usize, String)> = expected
                .iter()
                .map(|&(line, kind)| (line, kind.to_owned()))
                .collect();
            assert_eq!(causes(text), expected, "{text}");
        }
    }

    /// Verifies: REQ-CI-42. Technique: partition (the name as code, in a
    /// literal whole and within a word, and in a comment). Oracle:
    /// specification -- the Python's `\bCREDENTIALS_DIRECTORY\b` over the
    /// text with its comments masked. A file reads systemd's credentials
    /// where it names the variable as a word, in code or in a literal.
    #[test]
    fn a_file_reads_the_credentials_where_it_names_the_variable_as_a_word() {
        let cases: &[(&str, bool)] = &[
            ("const CREDENTIALS_DIRECTORY: &str = \"x\";", true),
            ("let at = \"$CREDENTIALS_DIRECTORY/key\";", true),
            ("let at = \"MY_CREDENTIALS_DIRECTORY\";", false),
            ("let at = \"CREDENTIALS_DIRECTORY_X\";", false),
            ("// CREDENTIALS_DIRECTORY\nlet at = 1;", false),
            ("let CREDENTIALS = 'C';", false),
        ];
        for (text, expected) in cases {
            assert_eq!(source(text).reads_credentials(), *expected, "{text}");
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-42. Technique: property. Oracle: invariant --
        /// a rule finds or passes, and never panics. Any text as a Rust
        /// file and as a manifest is read by both rules without a panic,
        /// each finding in a file they read.
        #[test]
        fn any_text_is_read_by_both_rules_without_a_panic(text in "\\PC{0,300}", manifest in "[\\[\\]{}=,.\"'#a-z \n]{0,80}") {
            let mut tree = Tree::new();
            tree.insert("Cargo.toml", manifest.as_bytes());
            tree.insert("crates/atomos-a/Cargo.toml", SECRET_CRATE.1);
            tree.insert("crates/atomos-a/src/lib.rs", text.as_bytes());
            tree.insert("crates/atomos-b/Cargo.toml", manifest.as_bytes());
            for finding in check(&tree).into_iter().chain(check_causes(&tree)) {
                prop_assert!(finding.path.starts_with("crates/") || finding.path == "Cargo.toml", "{}", finding);
            }
        }

        /// Verifies: REQ-CI-42. Technique: property. Oracle: specification
        /// -- §5d rule 39. Any name a closure binds to a `Result`'s error
        /// is found where it is reported bare, and not where it is said
        /// whole.
        #[test]
        fn a_closure_s_error_reported_bare_is_found_and_said_whole_is_not(name in "[a-vx-z][a-z0-9_]{0,8}") {
            let bare = format!("let x = f().unwrap_or_else(|{name}| panic!(\"{{{name}}}\"));");
            prop_assume!(name != "mut");
            let whole = format!("let x = f().unwrap_or_else(|{name}| panic!(\"{{}}\", said(&{name})));");
            prop_assert_eq!(reported(&bare), [(1, name, "BARE")]);
            prop_assert_eq!(reported(&whole), []);
        }

        /// Verifies: REQ-CI-42. Technique: metamorphic. Oracle: invariant --
        /// a file's findings are its own. A Python case's findings are the
        /// same with any other file of another crate beside it.
        #[test]
        fn a_case_s_findings_are_the_same_beside_any_other_file(case in 0..FIXED.len(), other in "[a-z ;(){}]{0,60}") {
            let alone = tree(&[SECRET_CRATE, ("crates/atomos-a/src/lib.rs", FIXED[case].0)]);
            let mut beside = alone.clone();
            beside.insert("crates/atomos-b/src/other.rs", other.as_bytes());
            beside.insert("crates/atomos-b/Cargo.toml", "[package]\nname = \"atomos-b\"\n");
            let own = |found: Vec<String>| -> Vec<String> {
                found.into_iter().filter(|finding| finding.starts_with("crates/atomos-a/")).collect()
            };
            prop_assert_eq!(own(found(&alone)), own(found(&beside)));
        }
    }
}
