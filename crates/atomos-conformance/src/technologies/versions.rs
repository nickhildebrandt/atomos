// SPDX-License-Identifier: Apache-2.0

//! §13a, a format of ours names itself, and nothing more (C-FORMATS-3;
//! Q-535, the owner's answer of 2026-12-23, D-20261223-0809; decision
//! 0082): before 1.0 no file format of atomos's own carries a format
//! number anywhere -- its first line or its magic is the format's name
//! alone, one constant its writer writes and its reader compares, a
//! document of ours has no member naming the version of its form, and a
//! release's version never decides whether a file is read.
//!
//! [`RULE`] reads every Rust file a crate compiles outside its tests -- its
//! `src/` and its build script ([`is_production`]), and nothing under a
//! `#[cfg(test)]` or a `#[test]` -- and refuses three things.
//!
//! **A format's first line or magic that ends in a digit.** A constant or
//! static whose value is text or bytes -- a string literal of any form
//! (raw, byte, C, escaped), a byte array of literals, `concat!` of
//! literals, or another such constant of the file named -- is a format's
//! first line or magic where its name says so (a word of it is `MAGIC` or
//! `HEADER`, or it holds `FIRST_LINE`), or where the file uses it as one,
//! both ways, as Q-535's one constant is used: written at a text's start
//! -- the first placeholder of the template of `format!`, `write!`,
//! `writeln!` or their kin, a whole line there, or what a mutable binding
//! is first given, a buffer then written on (`to_vec`, `to_owned`,
//! `to_string`, `into`, `String::from`, `Vec::from`) -- and compared with
//! an input's start (`starts_with`, `strip_prefix`, `==`, `!=`). Both
//! ways, since a constant only written first is as often the start of a
//! message, and one only compared the start of what another program
//! writes; and a copy handed anywhere else is no text's start, as a port's
//! name pushed onto a list is none. Its first line, with the line's end
//! and the blanks and NUL bytes after it cut, ends in no ASCII digit:
//! `atomos-catalogue 1` is a number in all but name.
//!
//! **A member naming the version of its form, on a serde type.** A named
//! field of a struct or of an enum's variant that derives serde's
//! `Serialize` or `Deserialize` names a version where its name -- or a
//! name serde's `rename` or `alias` gives it -- is `version` or ends in it
//! as a word (`spec_version`, `specVersion`; not `conversion`). It is
//! refused where production code of its crate builds the type with a value
//! the program fixes -- a literal, a constant, a macro the build fixes
//! (`Kept { version: 1 }`, `Kept::Window { .. }`, `Self { .. }` in the
//! type's `impl`), whatever the member's type -- the same in every document
//! it writes; a member a `json!` document is given so is refused too. The
//! rule cannot tell the version of a form from an upstream version the
//! program pins as a constant, so any fixed value is refused, and a
//! version a format that is not ours pins (CycloneDX's, Debian's) is named
//! by that format's row of the technology table. Two versions are data
//! and pass: one the program reads at run time from what the document
//! describes -- a package's, the image's, an upstream release's -- and the program's own, which says what wrote
//! a document or answers a question (`env!("CARGO_PKG_VERSION")`, a path
//! through `atomos_version`, a name the file imports from it or a constant
//! of the file of that value, as CTRF's `tool.version` and Varlink's
//! `GetInfo` ask it).
//!
//! **A version that decides whether a file is read.** A member naming a
//! version held to the program's own version -- compared by `==` or `!=`,
//! or matched by a `match`'s arm, `matches!`, `if let` or `let ... else`
//! whose pattern is a literal, a constant, a range of them, or one of them
//! in alternatives or in `Some` -- is a release's version deciding it; held
//! to a value the program fixes it is a reader taking one version of its
//! form, Q-535's very case -- whatever the member's type, and whether or
//! not the type is ever built.
//!
//! Formats that are somebody else's keep their own versions (§13a): each
//! constant and member of one is an item of that format's row of the
//! technology table, [`TABLE`], its one owner's (C-TECHNOLOGIES-1): the row's
//! `versions:` names it as `<path> <item>` -- the item a constant's `NAME`,
//! a member's `Type.field`, a `json!` document's `"member"`, or a member
//! compared, `.field` -- beside the `standard:` that defines the format and
//! its version. An item that names nothing the rule refuses is a finding,
//! so that the column is what the code holds and only shrinks; so is an
//! item not of that form, a row of items without its standard -- whose
//! items stand for nothing --, and a file the rule cannot read (fail
//! closed). The table's form is C-TECHNOLOGIES-1's and C-LISTS-1's to hold. A file that is a
//! test's whole, `#![cfg(test)]`, is read as a test.
//!
//! What it cannot see, said: a value made at run time or by another macro;
//! a constant of another file or crate, and one written in one file and
//! compared in another; a first line written or compared through a
//! variable, or a literal written and compared with no constant; a number
//! a template adds after the name (`"{HEADER} {FORM}"`); a binary magic's
//! version byte (`b"ATOM\x01"`, a byte after the magic), which no digit
//! shows; a type built in another crate, and two types of one name in one
//! crate, which are read as one; a constant given to a document's member and
//! compared on reading -- a type's URI that names its form, such as the
//! release's SLSA build type -- which is no first line; a version the
//! program fixes through a variable; the program's version under a name of
//! another file's; a version member ordered against a fixed value (`<`,
//! `>=`), which as often reads a described version against the least a
//! program needs; and a form's version serde reads as an enum's tag
//! (`#[serde(tag = "version")]`, a variant renamed for each form), which
//! is no member. Review holds them.

use std::collections::{BTreeMap, BTreeSet};

use proc_macro2::{TokenStream, TokenTree};
use syn::punctuated::Punctuated;
use syn::visit::{self, Visit};

use super::TABLE;
use crate::secrets::is_tests;
use crate::syntax::{self, is_production, is_test, last_name, place, unraw};
use crate::unsafety::streams_of as streams;
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-FORMATS-3";

/// How an item of a row's `versions:` is written, as a finding of one in
/// another form says.
const ITEM: &str = "`<path> <item>`, the item a constant's NAME, a member's Type.field, a json! \
                    document's \"member\" or a compared member's .field";

/// What the rule reads: the crates' sources and the technology table.
const PLACES: &[&str] = &["crates/", TABLE];

/// The macros whose template's first placeholder writes a text's start.
const TEMPLATES: &[&str] = &[
    "eprint",
    "eprintln",
    "format",
    "format_args",
    "print",
    "println",
    "write",
    "writeln",
];

/// The macros of [`TEMPLATES`] whose first argument is where they write,
/// before their template.
const WRITERS: &[&str] = &["write", "writeln"];

/// The methods that start a buffer with their receiver.
const BUFFERS: &[&str] = &["into", "to_owned", "to_string", "to_vec"];

/// The methods that compare an input's start with their argument.
const PREFIXES: &[&str] = &["starts_with", "strip_prefix"];

/// The methods that show their receiver as it is: a view, no new value.
const VIEWS: &[&str] = &["as_bytes", "as_deref", "as_ref", "as_slice", "as_str"];

/// The methods that make an owned copy of their receiver.
const COPIES: &[&str] = &["clone", "into", "to_owned", "to_string"];

/// The functions of one argument that hold it as it is: an option's, a
/// conversion's and a borrowed or owned copy's.
const HOLDERS: &[&str] = &["Borrowed", "Owned", "Some", "from"];

/// The macros whose value the build fixes.
const FIXERS: &[&str] = &["concat", "env", "option_env", "stringify"];

/// What every finding of a format's number says after what it found.
const ANSWER: &str = "a format of ours names itself and carries no number before 1.0 (Q-535, \
                      CONTRIBUTING \u{a7}13a)";

/// What every finding says a format that is not ours does instead.
const FOREIGN: &str = "a format that is not ours names it in its row of ci/technologies.tsv: \
                       `versions:`, beside its `standard:`";

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "a format of ours names itself: no format's first line or magic ends in a digit, \
                no member of a serde type or a json! document is given a version the program \
                fixes, and no member naming a version is compared or matched with one or with the \
                program's own version to decide whether a file is read -- but a format's that \
                is not ours, an item of its row's versions: in ci/technologies.tsv beside its \
                standard:",
    verifies: &[],
    // Positive (decision 0279): what a format's first line and a document's
    // members are, read from their constants and types, and the list of the
    // formats that are not ours matched to the tree both ways.
    class: Class::Positive,
    set: Set::Lint,
    // A member built in one file is defined in another of its crate.
    reach: Reach::Tree,
    places: PLACES,
    reads: Reads::Rust,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a first line whose name says it, ending in a number",
            files: &[(
                "crates/atomos-a/src/ledger.rs",
                "pub const FIRST_LINE: &str = \"atomos-ledger 1\";\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/ledger.rs",
                line: 1,
                says: "`FIRST_LINE` is a format's first line or magic by its name, and its first line,",
            }]),
        },
        Breaker {
            name: "a magic of bytes ending in a number before its line's end",
            files: &[(
                "crates/atomos-a/src/cache.rs",
                "const MAGIC: &[u8; 14] = b\"atomos-cache2\\n\";\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/cache.rs",
                line: 1,
                says: "`MAGIC` is a format's first line or magic by its name, and its first line,",
            }]),
        },
        Breaker {
            name: "a first line found by its use, written first and compared with an input's start",
            files: &[(
                "crates/atomos-a/src/record.rs",
                "const START: &str = \"atomos-record 3\";\n\n\
                 fn written() -> String {\n    format!(\"{START}\\nrest\\n\")\n}\n\n\
                 fn read(text: &str) -> bool {\n    text.lines().next() == Some(START)\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/record.rs",
                line: 1,
                says: "`START` is written as a text's first line and compared with an input's start, a format's",
            }]),
        },
        Breaker {
            name: "a magic found by its use, a buffer's start and a prefix stripped",
            files: &[(
                "crates/atomos-a/src/layer.rs",
                "const OPENING: &[u8] = b\"atomos-layer 4\\n\";\n\n\
                 fn written(layer: &[u8]) -> Vec<u8> {\n    let mut bytes = OPENING.to_vec();\n    \
                 bytes.extend_from_slice(layer);\n    bytes\n}\n\n\
                 fn read(bytes: &[u8]) -> Option<&[u8]> {\n    bytes.strip_prefix(OPENING)\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/layer.rs",
                line: 1,
                says: "`OPENING` is written as a text's first line and compared with an input's start, a",
            }]),
        },
        Breaker {
            name: "a header that names another constant, a byte array and an escaped digit",
            files: &[(
                "crates/atomos-a/src/lib.rs",
                "const NAMESPACE: &str = \"atomos-a 5\";\n\
                 const HEADER: &str = NAMESPACE;\n\
                 pub const MAGIC: [u8; 3] = [b'a', b'b', 0x36];\n\
                 static WINDOWS_HEADER: &str = \"atomos-b\\x37\";\n",
            )],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-a/src/lib.rs",
                    line: 2,
                    says: "`HEADER` is a format's first line or magic by its name, and its first line, \"atomos-a 5\",",
                },
                Expected {
                    path: "crates/atomos-a/src/lib.rs",
                    line: 3,
                    says: "`MAGIC` is a format's first line or magic by its name, and its first line, \"ab6\", ends in",
                },
                Expected {
                    path: "crates/atomos-a/src/lib.rs",
                    line: 4,
                    says: "`WINDOWS_HEADER` is a format's first line or magic by its name, and its first line,",
                },
            ]),
        },
        Breaker {
            name: "members naming a version, renamed and aliased, built with the numbers of \
                   their form",
            files: &[(
                "crates/atomos-a/src/session.rs",
                "#[derive(serde::Serialize, serde::Deserialize)]\n\
                 #[serde(rename_all = \"camelCase\")]\n\
                 pub struct Session {\n    pub version: u32,\n    pub form_version: Option<u8>,\n    \
                 #[serde(rename = \"version\")]\n    pub kind: Spanned<u16>,\n    \
                 pub conversion: u32,\n}\n\n\
                 #[derive(Deserialize)]\n\
                 enum Kept {\n    Window { #[serde(alias = \"formatVersion\")] count: u64 },\n}\n\n\
                 impl Session {\n    fn new() -> Self {\n        \
                 Self { version: 1, form_version: Some(2), kind: 3.into(), conversion: 4 }\n    \
                 }\n}\n\n\
                 fn kept() -> Kept {\n    Kept::Window { count: 5 }\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-a/src/session.rs",
                    line: 18,
                    says: "`Session.version` (crates/atomos-a/src/session.rs:4) is given a value the program fixes",
                },
                Expected {
                    path: "crates/atomos-a/src/session.rs",
                    line: 18,
                    says: "`Session.form_version` (crates/atomos-a/src/session.rs:5) is given a value the program",
                },
                Expected {
                    path: "crates/atomos-a/src/session.rs",
                    line: 18,
                    says: "`Session.kind` (crates/atomos-a/src/session.rs:7) is given a value the program fixes --",
                },
                Expected {
                    path: "crates/atomos-a/src/session.rs",
                    line: 23,
                    says: "`Kept.count` (crates/atomos-a/src/session.rs:13) is given a value the program fixes --",
                },
            ]),
        },
        Breaker {
            name: "a member given a value the program fixes where its crate builds it",
            files: &[
                (
                    "crates/atomos-a/src/model.rs",
                    "#[derive(Serialize)]\npub struct Kept {\n    pub networks: Vec<String>,\n    \
                     pub format_version: String,\n}\n",
                ),
                (
                    "crates/atomos-a/src/store.rs",
                    "fn kept(networks: Vec<String>) -> Kept {\n    Kept {\n        networks,\n        \
                     format_version: String::from(\"2\"),\n    }\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/store.rs",
                line: 4,
                says: "`Kept.format_version` (crates/atomos-a/src/model.rs:4) is given a value the program fixes",
            }]),
        },
        Breaker {
            name: "members naming a version compared with the program's own version and with \
                   the one version of its form a reader takes",
            files: &[(
                "crates/atomos-a/src/store.rs",
                "fn current(kept: &Kept) -> bool {\n    \
                 kept.program_version.as_str() == env!(\"CARGO_PKG_VERSION\")\n        \
                 && *atomos_version::STATED != kept.version\n}\n\n\
                 fn read(kept: &Kept) -> bool {\n    kept.format_version == FORM\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-a/src/store.rs",
                    line: 2,
                    says: "`.program_version` is compared with the program's own version",
                },
                Expected {
                    path: "crates/atomos-a/src/store.rs",
                    line: 3,
                    says: "`.version` is compared with the program's own version",
                },
                Expected {
                    path: "crates/atomos-a/src/store.rs",
                    line: 7,
                    says: "`.format_version` is compared with a value the program fixes, a reader taking one version",
                },
            ]),
        },
        Breaker {
            name: "members naming a version matched against the one version of its form and \
                   against the program's own: a match's arm, matches!, if let and let-else",
            files: &[(
                "crates/atomos-a/src/load.rs",
                "use atomos_version::STATED;\n\n\
                 fn read(kept: &Kept) -> Result<(), Error> {\n    match kept.version {\n        \
                 1 => Ok(()),\n        other => Err(Error::Form(other)),\n    }\n}\n\n\
                 fn known(kept: &Kept) -> bool {\n    \
                 matches!(kept.format_version.as_deref(), Some(\"1\" | \"2\"))\n}\n\n\
                 fn current(kept: &Kept) -> bool {\n    \
                 if let STATED = kept.program_version { true } else { false }\n}\n\n\
                 fn taken(kept: &Kept) -> Option<()> {\n    \
                 let 1..=3 = kept.store_version else { return None };\n    Some(())\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-a/src/load.rs",
                    line: 4,
                    says: "`.version` is compared with a value the program fixes, a reader taking one version of its",
                },
                Expected {
                    path: "crates/atomos-a/src/load.rs",
                    line: 11,
                    says: "`.format_version` is compared with a value the program fixes, a reader taking one version",
                },
                Expected {
                    path: "crates/atomos-a/src/load.rs",
                    line: 15,
                    says: "`.program_version` is compared with the program's own version",
                },
                Expected {
                    path: "crates/atomos-a/src/load.rs",
                    line: 19,
                    says: "`.store_version` is compared with a value the program fixes, a reader taking one version",
                },
            ]),
        },
        Breaker {
            name: "a type built as Self in its own impl, and a json! document's member",
            files: &[(
                "crates/atomos-a/src/report.rs",
                "#[derive(Serialize)]\npub struct Report {\n    version: String,\n}\n\n\
                 impl Report {\n    fn new() -> Self {\n        Self { version: FORM.into() }\n    \
                 }\n}\n\n\
                 fn envelope() -> atomos_json::Value {\n    \
                 atomos_json::json!({ \"result\": [], \"version\": 1 })\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-a/src/report.rs",
                    line: 13,
                    says: "the member \"version\" of a document json! writes is given a value the program fixes -- the",
                },
                Expected {
                    path: "crates/atomos-a/src/report.rs",
                    line: 8,
                    says: "`Report.version` (crates/atomos-a/src/report.rs:3) is given a value the program fixes --",
                },
            ]),
        },
        Breaker {
            name: "a row of items without its standard, an item not of its form, and items \
                   that name nothing the rule refuses",
            files: &[
                (
                    TABLE,
                    "# kind: data\n# columns:\ttechnology\towner\taccess\tlibraries\t\
                     fuzz\t[kind:]\t[layer:]\t[replaced:]\t[foreign:]\t[users:]\t[tests:]\t\
                     [primitives:]\t[review:]\t[standard:]\t[versions:]\twhy\n\
                     OpenSSH keys\tatomos-a\treads\t-\tread_key\treview: by hand\t\
                     versions: crates/atomos-a/src/lib.rs MAGIC\tthe key's magic\n\
                     RFC 0's documents\tatomos-a\twrites\t-\t-\treview: by hand\t\
                     standard: RFC 0\t\
                     versions: crates/atomos-a/src/lib.rs HEADER,crates/atomos-a/src/gone.rs \
                     Bom.version,crates/atomos-a/src/lib.rs\tnot a magic any more\n",
                ),
                (
                    "crates/atomos-a/src/lib.rs",
                    "const MAGIC: &[u8] = b\"openssh-key-v1\\0\";\nconst HEADER: &str = \"atomos\";\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "ci/technologies.tsv",
                    line: 3,
                    says: "names `versions:` without the `standard:` that defines them",
                },
                Expected {
                    path: "ci/technologies.tsv",
                    line: 4,
                    says: "names \"crates/atomos-a/src/lib.rs\" in `versions:` where `<path> <item>`, the item a",
                },
                Expected {
                    path: "crates/atomos-a/src/lib.rs",
                    line: 1,
                    says: "`MAGIC` is a format's first line or magic by its name, and its first line,",
                },
                Expected {
                    path: "ci/technologies.tsv",
                    line: 4,
                    says: "names crates/atomos-a/src/gone.rs Bom.version in `versions:`, and the rule refuses",
                },
                Expected {
                    path: "ci/technologies.tsv",
                    line: 4,
                    says: "names crates/atomos-a/src/lib.rs HEADER in `versions:`, and the rule refuses nothing there",
                },
            ]),
        },
        Breaker {
            name: "a Rust file that does not lex",
            files: &[(
                "crates/atomos-a/src/lib.rs",
                "const MAGIC: &str = \"open;\n",
            )],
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
            name: "formats that name themselves, versions that are data, and the formats that \
                   are not ours listed with their standards",
            files: &[
                (
                    TABLE,
                    "# The formats.\n# kind: data\n# columns:\ttechnology\towner\taccess\t\
                     libraries\tfuzz\t[kind:]\t[layer:]\t[replaced:]\t[foreign:]\t[users:]\t[tests:]\t\
                     [primitives:]\t[review:]\t[standard:]\t[versions:]\twhy\n\
                     the ledger\tatomos-a\treads and writes\t-\tread_ledger\treview: by hand\t\
                     ours, no version\n\
                     OpenSSH keys\tatomos-a\treads\t-\tread_key\treview: by hand\tstandard: \
                     OpenSSH PROTOCOL.key\tversions: crates/atomos-a/src/lib.rs KEY_MAGIC\tits \
                     private key's magic\n\
                     CycloneDX\tatomos-a\treads and writes\t-\tread_bill\treview: by hand\t\
                     standard: CycloneDX \
                     1.7\tversions: crates/atomos-a/src/bill.rs Bill.version, \
                     crates/atomos-a/src/bill.rs Bill.spec_version,crates/atomos-a/src/lib.rs \
                     \"specVersion\",crates/atomos-a/src/lib.rs .spec_version\tthe bill's \
                     revision and the specification's version\n",
                ),
                (
                    "crates/atomos-a/src/lib.rs",
                    "pub const FIRST_LINE: &str = \"atomos-ledger\";\n\
                     const MAGIC: &[u8; 13] = b\"atomos-cache\\n\";\n\
                     const KEY_MAGIC: &[u8] = b\"openssh-key-v1\\0\";\n\
                     const CARD: &str = \"/dev/dri/card0\";\n\
                     const DECISION: &str = \"decision 0261\";\n\
                     const INFO_HEADER: [u8; 2] = [0x00, 0x01];\n\
                     const COUNT: u32 = 2;\n\
                     fn on(path: &str) -> bool { path.starts_with(CARD) }\n\
                     fn said() -> String { format!(\"{DECISION}: said\\n\") }\n\
                     const VERSION: &str = env!(\"CARGO_PKG_VERSION\");\n\
                     fn info() -> atomos_json::Value { atomos_json::json!({ \"version\": VERSION, \
                     \"name\": name }) }\n\
                     fn bom() -> atomos_json::Value { atomos_json::json!({ \"specVersion\": SPEC }) \
                     }\n\
                     fn read(bom: &Bom) -> bool { bom.spec_version == \"1.7\" }\n\
                     fn package(found: &Found) -> atomos_json::Value { atomos_json::json!({ \
                     \"version\": found.version }) }\n\
                     const DHCP: &str = \"udp/67\";\n\
                     fn open(ports: &mut Vec<String>) { ports.push(DHCP.to_owned()); }\n\
                     fn asked(port: &str) -> bool { port == DHCP }\n\
                     fn tool() -> atomos_json::Value { atomos_json::json!({ \"version\": \
                     atomos_version::STATED }) }\n\
                     #[derive(Serialize)]\nstruct Info { version: String }\n\
                     fn told() -> Info { Info { version: env!(\"CARGO_PKG_VERSION\").to_owned() } \
                     }\n\
                     fn same(info: &Info, other: &Info) -> bool { info.version == other.version }\n",
                ),
                (
                    "crates/atomos-a/src/bill.rs",
                    "#[derive(Serialize)]\n#[serde(rename_all = \"camelCase\")]\npub struct Bill {\n    \
                     pub spec_version: &'static str,\n    pub version: u32,\n}\n\
                     fn bill() -> Bill { Bill { spec_version: \"1.7\", version: 1 } }\n",
                ),
                (
                    "crates/atomos-a/src/manifest.rs",
                    "#[derive(Serialize, Deserialize)]\npub struct Package {\n    pub name: String,\n    \
                     pub version: String,\n    #[serde(skip)]\n    pub kept_version: u32,\n}\n\
                     #[derive(Debug)]\npub struct Counted { pub version: u32 }\n\
                     fn package(name: &str, version: &str) -> Package {\n    \
                     Package { name: name.to_owned(), version: version.to_owned(), kept_version: \
                     0 }\n}\n\
                     fn counted() -> Counted { Counted { version: 1 } }\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a test's constants and types, a comment, a string, and a file outside a \
                   crate's code",
            files: &[
                (
                    "crates/atomos-a/src/lib.rs",
                    "// const MAGIC: &str = \"atomos-a 1\";\n\
                     const SAID: &str = \"const MAGIC: &str = \\\"atomos-a 1\\\";\";\n\
                     #[cfg(test)]\nmod tests {\n    const MAGIC: &str = \"atomos-a 1\";\n    \
                     #[derive(Serialize)]\n    struct Old { version: u32 }\n}\n\
                     #[test]\nfn writes() { const HEADER: &str = \"x 1\"; }\n",
                ),
                (
                    "crates/atomos-a/src/tests.rs",
                    "#![cfg(test)]\n\nconst HEADER: &str = \"atomos-a 2\";\n",
                ),
                (
                    "crates/atomos-a/tests/read.rs",
                    "const MAGIC: &str = \"atomos-a 1\";\n",
                ),
                (
                    "fuzz/targets/read.rs",
                    "const MAGIC: &str = \"atomos-a 1\";\n",
                ),
                ("examples/a.rs", "const HEADER: &str = \"atomos-a 1\";\n"),
            ],
            links: &[],
        },
    ]),
};

/// What a constant holds, as the rule reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Value {
    /// Its bytes: a string's in UTF-8.
    Bytes(Vec<u8>),
    /// Another constant, by its name.
    Named(String),
}

/// A constant or static of a file whose value is text or bytes.
#[derive(Debug)]
struct Constant {
    /// Its name.
    name: String,
    /// Where it is declared: its line and column.
    at: (usize, usize),
    /// What it holds.
    value: Value,
}

/// A member of a serde type that names a version.
#[derive(Debug)]
struct Member {
    /// The type, by its name.
    owner: String,
    /// The field, by its name in Rust.
    field: String,
    /// Where the field is declared.
    at: (usize, usize),
}

/// A value the program fixes, given where it is: a type's field where the
/// type is built, a `json!` document's member, or what a member naming a
/// version is compared with.
#[derive(Debug)]
struct Fixed {
    /// The types the field may be of, by their names: the path's last
    /// segment, and the one before it, an enum's, for a variant's.
    owners: Vec<String>,
    /// The field or member, by its name in Rust or in the document.
    field: String,
    /// Where it is given its value.
    at: (usize, usize),
    /// The constant the value is, where it is one: the program's own
    /// version may stand under a name of the file's.
    constant: Option<String>,
}

/// What a file holds of the rule: its constants and how it uses them, the
/// members of its serde types that name a version, the fields it builds
/// with a fixed value, the members its `json!` documents are given so, and
/// the members naming a version it compares with a fixed value.
#[derive(Debug, Default)]
struct Reader {
    constants: Vec<Constant>,
    /// The names written at a text's start.
    written: BTreeSet<String>,
    /// The names compared with an input's start.
    compared: BTreeSet<String>,
    /// The names the program's own version stands under in the file: its
    /// constants of that value, and the names it imports from
    /// `atomos_version`.
    programs: BTreeSet<String>,
    members: Vec<Member>,
    fixed: Vec<Fixed>,
    /// The members of `json!` documents given a fixed value.
    stamped: Vec<Fixed>,
    /// The members naming a version compared with a fixed value, each
    /// with whether that value is the program's own version by its form.
    decides: Vec<(Fixed, bool)>,
    /// The type of each `impl` the reading is inside, innermost last.
    selves: Vec<String>,
}

impl Reader {
    /// The member naming a version that `read` reads, where it is held to
    /// `value` -- by `==`, `!=` or a pattern -- and `value` is the
    /// program's own version or one the program fixes: whether it is.
    fn decided(&mut self, read: &syn::Expr, value: Judged) -> bool {
        let Some(field) = version_read(read) else {
            return false;
        };
        // Whether a constant is the program's version under a name of the
        // file's is read once the whole file is.
        if !value.program && !value.fixed {
            return false;
        }
        let fixed = Fixed {
            owners: Vec::new(),
            field: unraw(field),
            at: place(field.span()),
            constant: value.constant,
        };
        self.decides.push((fixed, value.program));
        true
    }

    /// The member naming a version that `read` reads, matched against
    /// `patterns` -- a `match`'s arms, `matches!`, `if let`, `let ...
    /// else` -- held to the first value one of them compares it with.
    fn held_to<'p>(&mut self, read: &syn::Expr, patterns: impl IntoIterator<Item = &'p syn::Pat>) {
        if version_read(read).is_none() {
            return;
        }
        let mut values = Vec::new();
        for pattern in patterns {
            compared_in(pattern, &mut values);
        }
        for value in values {
            if self.decided(read, value) {
                return;
            }
        }
    }

    /// The constant `name` of `value`, where it holds text or bytes, or the
    /// program's own version.
    fn constant(&mut self, name: &syn::Ident, value: &syn::Expr) {
        if is_program_version(value) {
            self.programs.insert(unraw(name));
        } else if let Some(value) = value_of(value) {
            self.constants.push(Constant {
                name: unraw(name),
                at: place(name.span()),
                value,
            });
        }
    }

    /// Every member of `fields`, of the serde type `owner`, that names a
    /// version.
    fn members(&mut self, owner: &syn::Ident, fields: &syn::FieldsNamed) {
        for (field, name) in fields
            .named
            .iter()
            .filter_map(|field| field.ident.as_ref().map(|name| (field, name)))
        {
            let field_name = unraw(name);
            let Some(names) = names_of(&field.attrs) else {
                continue;
            };
            let versioned = if names.renamed.is_empty() {
                names_version(&field_name)
            } else {
                names.renamed.iter().any(|each| names_version(each))
            };
            if versioned || names.aliases.iter().any(|each| names_version(each)) {
                self.members.push(Member {
                    owner: unraw(owner),
                    field: field_name,
                    at: place(name.span()),
                });
            }
        }
    }

    /// The members of the `json!` document `tokens`, syn's tokens of the
    /// macro, given a fixed value.
    fn stamps(&mut self, tokens: TokenStream) {
        for stream in streams(tokens) {
            for (at, token) in stream.iter().enumerate() {
                let Some(member) = syntax::string_value_of(token) else {
                    continue;
                };
                if !names_version(&member) || !syntax::is_punct_of(stream.get(at + 1), ':') {
                    continue;
                }
                let value: TokenStream = stream
                    .iter()
                    .skip(at + 2)
                    .take_while(|token| !syntax::is_punct_of(Some(token), ','))
                    .cloned()
                    .collect();
                if let Ok(value) = syn::parse2::<syn::Expr>(value)
                    && is_fixed(&value)
                {
                    self.stamped.push(Fixed {
                        owners: Vec::new(),
                        field: member,
                        at: place(token.span()),
                        constant: constant_of(&value),
                    });
                }
            }
        }
    }

    /// Whether `fixed` is the program's own version under a name of the
    /// file's.
    fn is_program(&self, fixed: &Fixed) -> bool {
        fixed
            .constant
            .as_ref()
            .is_some_and(|name| self.programs.contains(name))
    }
}

impl<'ast> Visit<'ast> for Reader {
    fn visit_item(&mut self, item: &'ast syn::Item) {
        if !is_tests(item) {
            visit::visit_item(self, item);
        }
    }

    fn visit_impl_item_fn(&mut self, function: &'ast syn::ImplItemFn) {
        if !is_test(&function.attrs) {
            visit::visit_impl_item_fn(self, function);
        }
    }

    fn visit_item_const(&mut self, item: &'ast syn::ItemConst) {
        self.constant(&item.ident, &item.expr);
        visit::visit_item_const(self, item);
    }

    fn visit_item_static(&mut self, item: &'ast syn::ItemStatic) {
        self.constant(&item.ident, &item.expr);
        visit::visit_item_static(self, item);
    }

    fn visit_impl_item_const(&mut self, item: &'ast syn::ImplItemConst) {
        self.constant(&item.ident, &item.expr);
        visit::visit_impl_item_const(self, item);
    }

    fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
        self.selves
            .push(type_name(&item.self_ty).unwrap_or_default());
        visit::visit_item_impl(self, item);
        self.selves.pop();
    }

    fn visit_item_struct(&mut self, item: &'ast syn::ItemStruct) {
        if derives_serde(&item.attrs)
            && let syn::Fields::Named(fields) = &item.fields
        {
            self.members(&item.ident, fields);
        }
        visit::visit_item_struct(self, item);
    }

    fn visit_item_enum(&mut self, item: &'ast syn::ItemEnum) {
        if derives_serde(&item.attrs) {
            for variant in &item.variants {
                if let syn::Fields::Named(fields) = &variant.fields {
                    self.members(&item.ident, fields);
                }
            }
        }
        visit::visit_item_enum(self, item);
    }

    fn visit_item_use(&mut self, item: &'ast syn::ItemUse) {
        imported(&item.tree, false, &mut self.programs);
        visit::visit_item_use(self, item);
    }

    fn visit_expr_struct(&mut self, built: &'ast syn::ExprStruct) {
        // `Type`, `Enum::Variant`, `Self`, `Self::Variant`: the last two
        // segments, each `Self` the type of the impl around it.
        let owners: Vec<String> = built
            .path
            .segments
            .iter()
            .rev()
            .take(2)
            .filter_map(|segment| {
                if segment.ident == "Self" {
                    self.selves.last().cloned()
                } else {
                    Some(unraw(&segment.ident))
                }
            })
            .collect();
        for field in &built.fields {
            if let syn::Member::Named(name) = &field.member
                && is_fixed(&field.expr)
            {
                self.fixed.push(Fixed {
                    owners: owners.clone(),
                    field: unraw(name),
                    at: place(name.span()),
                    constant: constant_of(&field.expr),
                });
            }
        }
        visit::visit_expr_struct(self, built);
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        if PREFIXES.contains(&call.method.to_string().as_str()) {
            self.compared.extend(call.args.iter().filter_map(named));
        }
        visit::visit_expr_method_call(self, call);
    }

    fn visit_local(&mut self, local: &'ast syn::Local) {
        let pattern = match &local.pat {
            syn::Pat::Type(typed) => &*typed.pat,
            other => other,
        };
        if let (syn::Pat::Ident(binding), Some(init)) = (pattern, &local.init)
            && binding.mutability.is_some()
        {
            self.written.extend(buffered(&init.expr));
        }
        // A `let ... else` takes only what its pattern holds.
        if let Some(init) = &local.init
            && init.diverge.is_some()
        {
            self.held_to(&init.expr, [&local.pat]);
        }
        visit::visit_local(self, local);
    }

    fn visit_expr_binary(&mut self, binary: &'ast syn::ExprBinary) {
        if matches!(binary.op, syn::BinOp::Eq(_) | syn::BinOp::Ne(_)) {
            self.compared.extend(named(&binary.left));
            self.compared.extend(named(&binary.right));
            for (one, other) in [(&binary.left, &binary.right), (&binary.right, &binary.left)] {
                self.decided(one, Judged::of(other));
            }
        }
        visit::visit_expr_binary(self, binary);
    }

    fn visit_expr_match(&mut self, matched: &'ast syn::ExprMatch) {
        self.held_to(&matched.expr, matched.arms.iter().map(|arm| &arm.pat));
        visit::visit_expr_match(self, matched);
    }

    fn visit_expr_let(&mut self, bound: &'ast syn::ExprLet) {
        self.held_to(&bound.expr, [&*bound.pat]);
        visit::visit_expr_let(self, bound);
    }

    fn visit_macro(&mut self, called: &'ast syn::Macro) {
        let name = last_name(&called.path);
        if name == "json" {
            self.stamps(called.tokens.clone());
        } else if name == "matches"
            && let Ok((read, pattern)) = called.parse_body_with(matched_by)
        {
            self.held_to(&read, [&pattern]);
            Visit::visit_expr(self, &read);
        } else if let Ok(arguments) =
            called.parse_body_with(Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated)
        {
            if TEMPLATES.contains(&name.as_str()) {
                self.written.extend(first_placed(&name, &arguments));
            }
            // What a macro's arguments hold is read as any expression is.
            for argument in &arguments {
                Visit::visit_expr(self, argument);
            }
        }
        visit::visit_macro(self, called);
    }
}

/// The name of the type `ty` names by a path, where it does.
fn type_name(ty: &syn::Type) -> Option<String> {
    match ty {
        syn::Type::Path(path) if path.qself.is_none() => path
            .path
            .segments
            .last()
            .map(|segment| unraw(&segment.ident)),
        _ => None,
    }
}

/// What `value` holds, where it is text or bytes the rule can read: a
/// string literal, a byte string or a C string; a byte array of byte and
/// whole-number literals; `concat!` of literals; or another constant, by
/// its name -- through a reference, a dereference and parentheses.
fn value_of(value: &syn::Expr) -> Option<Value> {
    match value {
        syn::Expr::Lit(literal) => match &literal.lit {
            syn::Lit::Str(text) => Some(Value::Bytes(text.value().into_bytes())),
            syn::Lit::ByteStr(bytes) => Some(Value::Bytes(bytes.value())),
            syn::Lit::CStr(text) => Some(Value::Bytes(text.value().into_bytes())),
            _ => None,
        },
        syn::Expr::Reference(reference) => value_of(&reference.expr),
        syn::Expr::Unary(unary) if matches!(unary.op, syn::UnOp::Deref(_)) => value_of(&unary.expr),
        syn::Expr::Paren(inner) => value_of(&inner.expr),
        syn::Expr::Array(array) => array
            .elems
            .iter()
            .map(byte_of)
            .collect::<Option<Vec<u8>>>()
            .map(Value::Bytes),
        syn::Expr::Path(path) if path.qself.is_none() => path
            .path
            .segments
            .last()
            .map(|segment| Value::Named(unraw(&segment.ident))),
        syn::Expr::Macro(called) if last_name(&called.mac.path) == "concat" => called
            .mac
            .parse_body_with(Punctuated::<syn::Lit, syn::Token![,]>::parse_terminated)
            .ok()
            .and_then(|parts| parts.iter().map(text_of).collect::<Option<String>>())
            .map(|text| Value::Bytes(text.into_bytes())),
        _ => None,
    }
}

/// The byte `element` of an array writes, where it is a literal of one.
fn byte_of(element: &syn::Expr) -> Option<u8> {
    match element {
        syn::Expr::Lit(literal) => match &literal.lit {
            syn::Lit::Byte(byte) => Some(byte.value()),
            syn::Lit::Int(whole) => whole.base10_parse().ok(),
            _ => None,
        },
        _ => None,
    }
}

/// The text `concat!` makes of `literal`.
fn text_of(literal: &syn::Lit) -> Option<String> {
    match literal {
        syn::Lit::Str(text) => Some(text.value()),
        syn::Lit::Char(character) => Some(character.value().to_string()),
        syn::Lit::Int(whole) => Some(whole.base10_digits().to_owned()),
        syn::Lit::Float(float) => Some(float.base10_digits().to_owned()),
        syn::Lit::Bool(truth) => Some(truth.value.to_string()),
        _ => None,
    }
}

/// The constant `expression` names, as an input's start is compared with
/// it or a text's start written from it: a path's last segment, through a
/// reference, a dereference, parentheses, an index, `Some`, a view of it
/// (`as_bytes`) and a template that begins with it.
fn named(expression: &syn::Expr) -> Option<String> {
    match expression {
        syn::Expr::Path(path) if path.qself.is_none() => path
            .path
            .segments
            .last()
            .map(|segment| unraw(&segment.ident)),
        syn::Expr::Reference(reference) => named(&reference.expr),
        syn::Expr::Unary(unary) if matches!(unary.op, syn::UnOp::Deref(_)) => named(&unary.expr),
        syn::Expr::Paren(inner) => named(&inner.expr),
        syn::Expr::Index(index) => named(&index.expr),
        syn::Expr::MethodCall(call)
            if call.args.is_empty() && VIEWS.contains(&call.method.to_string().as_str()) =>
        {
            named(&call.receiver)
        }
        syn::Expr::Call(call) if call.args.len() == 1 => match &*call.func {
            syn::Expr::Path(function) if function.path.is_ident("Some") => {
                call.args.first().and_then(named)
            }
            _ => None,
        },
        syn::Expr::Macro(called) => {
            let name = last_name(&called.mac.path);
            if TEMPLATES.contains(&name.as_str()) {
                called
                    .mac
                    .parse_body_with(Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated)
                    .ok()
                    .and_then(|arguments| first_placed(&name, &arguments))
            } else {
                None
            }
        }
        _ => None,
    }
}

/// The constant the template of the macro `name` of `arguments` writes
/// first, as a whole line: its first placeholder, at the template's start
/// and followed by its end or a line's, naming the constant in itself
/// (`{FIRST_LINE}`) or by the argument it stands for (`{}`, `{0}`).
fn first_placed(name: &str, arguments: &Punctuated<syn::Expr, syn::Token![,]>) -> Option<String> {
    let mut given = arguments.iter().skip(usize::from(WRITERS.contains(&name)));
    let syn::Expr::Lit(syn::ExprLit {
        lit: syn::Lit::Str(template),
        ..
    }) = given.next()?
    else {
        return None;
    };
    let template = template.value();
    let inner = template.strip_prefix('{')?;
    if inner.starts_with('{') {
        return None;
    }
    let (placeholder, after) = inner.split_once('}')?;
    if !(after.is_empty() || after.starts_with('\n')) {
        return None;
    }
    let argument = placeholder.split(':').next().unwrap_or_default();
    if argument.is_empty() {
        given.next().and_then(named)
    } else if let Ok(index) = argument.parse::<usize>() {
        given.nth(index).and_then(named)
    } else {
        Some(argument.to_owned())
    }
}

/// The constant a buffer starts from, where `start` -- what a mutable
/// binding is first given -- is one copied: `MAGIC.to_vec()`,
/// `HEADER.to_owned()`, `String::from(FIRST_LINE)`, `Vec::from(MAGIC)`.
fn buffered(start: &syn::Expr) -> Option<String> {
    match start {
        syn::Expr::MethodCall(call)
            if call.args.is_empty() && BUFFERS.contains(&call.method.to_string().as_str()) =>
        {
            named(&call.receiver)
        }
        syn::Expr::Call(call) if call.args.len() == 1 => {
            let syn::Expr::Path(function) = &*call.func else {
                return None;
            };
            let mut segments = function.path.segments.iter().rev();
            let (last, before) = (segments.next()?, segments.next()?);
            if last.ident == "from" && (before.ident == "String" || before.ident == "Vec") {
                call.args.first().and_then(named)
            } else {
                None
            }
        }
        _ => None,
    }
}

/// What `matches!` is given: the expression matched and its pattern, a
/// guard after it read as nothing.
fn matched_by(input: syn::parse::ParseStream<'_>) -> Result<(syn::Expr, syn::Pat), syn::Error> {
    let read: syn::Expr = input.parse()?;
    input.parse::<syn::Token![,]>()?;
    let pattern = syn::Pat::parse_multi_with_leading_vert(input)?;
    input.parse::<TokenStream>()?;
    Ok((read, pattern))
}

/// The values `pattern` compares what it matches with, into `values`: a
/// literal, a path or a constant's name, a range's ends -- through
/// alternatives, parentheses, a reference, a binding's subpattern and a
/// holder of one (`Some(1)`).
fn compared_in(pattern: &syn::Pat, values: &mut Vec<Judged>) {
    match pattern {
        syn::Pat::Lit(_) => values.push(Judged {
            program: false,
            fixed: true,
            constant: None,
        }),
        syn::Pat::Path(path) => values.push(Judged::of_path(path)),
        syn::Pat::Range(range) => values.extend(
            [&range.start, &range.end]
                .into_iter()
                .flatten()
                .map(|end| Judged::of(end)),
        ),
        syn::Pat::Or(alternatives) => {
            for case in &alternatives.cases {
                compared_in(case, values);
            }
        }
        syn::Pat::Paren(inner) => compared_in(&inner.pat, values),
        syn::Pat::Reference(reference) => compared_in(&reference.pat, values),
        // A name alone in capitals is a constant, as Rust reads it; any
        // other binds what it matches.
        syn::Pat::Ident(binding) => {
            if let Some((_, inner)) = &binding.subpat {
                compared_in(inner, values);
            } else if is_constant_name(&unraw(&binding.ident)) {
                values.push(Judged {
                    program: false,
                    fixed: true,
                    constant: Some(unraw(&binding.ident)),
                });
            }
        }
        syn::Pat::TupleStruct(held) if HOLDERS.contains(&last_name(&held.path).as_str()) => {
            for element in &held.elems {
                compared_in(element, values);
            }
        }
        _ => {}
    }
}

/// The member naming a version that `expression` reads, through a
/// reference, a dereference, parentheses and a view: `kept.version`,
/// `record.format_version.as_str()`.
fn version_read(expression: &syn::Expr) -> Option<&syn::Ident> {
    match expression {
        syn::Expr::Field(field) => match &field.member {
            syn::Member::Named(name) if names_version(&unraw(name)) => Some(name),
            _ => None,
        },
        syn::Expr::Reference(reference) => version_read(&reference.expr),
        syn::Expr::Unary(unary) if matches!(unary.op, syn::UnOp::Deref(_)) => {
            version_read(&unary.expr)
        }
        syn::Expr::Paren(inner) => version_read(&inner.expr),
        syn::Expr::MethodCall(call)
            if call.args.is_empty() && VIEWS.contains(&call.method.to_string().as_str()) =>
        {
            version_read(&call.receiver)
        }
        _ => None,
    }
}

/// Whether `value` is the program's own version: `env!` or `option_env!`
/// of one of Cargo's `CARGO_PKG_VERSION` variables, or a path through
/// `atomos_version` -- through a reference, parentheses, a view, an owned
/// copy and a holder of one argument.
fn is_program_version(value: &syn::Expr) -> bool {
    match value {
        syn::Expr::Macro(called) => {
            matches!(last_name(&called.mac.path).as_str(), "env" | "option_env")
                && called
                    .mac
                    .parse_body_with(Punctuated::<syn::LitStr, syn::Token![,]>::parse_terminated)
                    .is_ok_and(|given| {
                        given.first().is_some_and(|variable| {
                            variable.value().starts_with("CARGO_PKG_VERSION")
                        })
                    })
        }
        syn::Expr::Path(path) => is_through_version(path),
        syn::Expr::Reference(reference) => is_program_version(&reference.expr),
        syn::Expr::Unary(unary) if matches!(unary.op, syn::UnOp::Deref(_)) => {
            is_program_version(&unary.expr)
        }
        syn::Expr::Paren(inner) => is_program_version(&inner.expr),
        syn::Expr::MethodCall(call) => {
            let method = call.method.to_string();
            call.args.is_empty()
                && (VIEWS.contains(&method.as_str()) || COPIES.contains(&method.as_str()))
                && is_program_version(&call.receiver)
        }
        syn::Expr::Call(call) => match (&*call.func, call.args.first()) {
            (syn::Expr::Path(function), Some(argument)) if call.args.len() == 1 => {
                HOLDERS.contains(&last_name(&function.path).as_str())
                    && is_program_version(argument)
            }
            _ => false,
        },
        _ => false,
    }
}

/// Whether `path` goes through `atomos_version`, the program's own
/// version's crate.
fn is_through_version(path: &syn::ExprPath) -> bool {
    path.path
        .segments
        .iter()
        .any(|segment| segment.ident == "atomos_version")
}

/// The constant `path` names, where its last segment is in capitals.
fn path_constant(path: &syn::ExprPath) -> Option<String> {
    if path.qself.is_some() {
        return None;
    }
    path.path
        .segments
        .last()
        .map(|segment| unraw(&segment.ident))
        .filter(|name| is_constant_name(name))
}

/// What a value a version member is held to is: the program's own version,
/// one the program fixes, and the constant it is.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Judged {
    program: bool,
    fixed: bool,
    constant: Option<String>,
}

impl Judged {
    /// The value `value` is.
    fn of(value: &syn::Expr) -> Self {
        Self {
            program: is_program_version(value),
            fixed: is_fixed(value),
            constant: constant_of(value),
        }
    }

    /// The value a pattern's path `path` is, as the expression of it is.
    fn of_path(path: &syn::ExprPath) -> Self {
        let program = is_through_version(path);
        let constant = path_constant(path);
        Self {
            program,
            fixed: !program && constant.is_some(),
            constant,
        }
    }
}

/// Whether `value` is one the program fixes, the same wherever it is
/// given: a literal, a constant (a path whose last segment is in capitals),
/// a macro whose value the build fixes, `env!` among them -- through a
/// reference, parentheses, an owned copy and a holder of one argument
/// (`Some`, `String::from`) -- but the program's own version, which says
/// what program wrote a document, as a datum ([`is_program_version`]).
fn is_fixed(value: &syn::Expr) -> bool {
    if is_program_version(value) {
        return false;
    }
    match value {
        syn::Expr::Lit(_) => true,
        syn::Expr::Path(path) => path_constant(path).is_some(),
        syn::Expr::Macro(called) => FIXERS.contains(&last_name(&called.mac.path).as_str()),
        syn::Expr::Reference(reference) => is_fixed(&reference.expr),
        syn::Expr::Paren(inner) => is_fixed(&inner.expr),
        syn::Expr::MethodCall(call) => {
            call.args.is_empty()
                && COPIES.contains(&call.method.to_string().as_str())
                && is_fixed(&call.receiver)
        }
        syn::Expr::Call(call) => match (&*call.func, call.args.first()) {
            (syn::Expr::Path(function), Some(argument)) if call.args.len() == 1 => {
                HOLDERS.contains(&last_name(&function.path).as_str()) && is_fixed(argument)
            }
            _ => false,
        },
        _ => false,
    }
}

/// Whether `name` is a constant's: capitals, digits and underscores, with
/// a capital and more than one character.
fn is_constant_name(name: &str) -> bool {
    name.len() > 1
        && name.bytes().any(|byte| byte.is_ascii_uppercase())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
}

/// Whether `name` says a constant is a format's first line or magic: a
/// word of it is `MAGIC` or `HEADER`, or it holds `FIRST_LINE`.
fn says_format(name: &str) -> bool {
    name.split('_')
        .any(|word| word == "MAGIC" || word == "HEADER")
        || name.contains("FIRST_LINE")
}

/// Whether `name`, a member's, names a version: `version`, or a name that
/// ends in it as a word -- after `_`, `-` or `.`, or as a capital's word
/// (`specVersion`) -- in any case.
fn names_version(name: &str) -> bool {
    const WORD: &str = "version";
    let Some(start) = name.len().checked_sub(WORD.len()) else {
        return false;
    };
    let Some(end) = name.get(start..) else {
        return false;
    };
    if !end.eq_ignore_ascii_case(WORD) {
        return false;
    }
    let Some(before) = start.checked_sub(1).and_then(|at| name.as_bytes().get(at)) else {
        return true;
    };
    matches!(before, b'_' | b'-' | b'.')
        || (end.starts_with('V') && (before.is_ascii_lowercase() || before.is_ascii_digit()))
}

/// The constant `value` is, where it is one -- a path whose last segment
/// is in capitals -- through a reference, a dereference, parentheses, a
/// view, an owned copy and a holder of one argument.
fn constant_of(value: &syn::Expr) -> Option<String> {
    match value {
        syn::Expr::Path(path) => path_constant(path),
        syn::Expr::Reference(reference) => constant_of(&reference.expr),
        syn::Expr::Unary(unary) if matches!(unary.op, syn::UnOp::Deref(_)) => {
            constant_of(&unary.expr)
        }
        syn::Expr::Paren(inner) => constant_of(&inner.expr),
        syn::Expr::MethodCall(call) => {
            let method = call.method.to_string();
            (call.args.is_empty()
                && (VIEWS.contains(&method.as_str()) || COPIES.contains(&method.as_str())))
            .then(|| constant_of(&call.receiver))
            .flatten()
        }
        syn::Expr::Call(call) => match (&*call.func, call.args.first()) {
            (syn::Expr::Path(function), Some(argument))
                if call.args.len() == 1
                    && HOLDERS.contains(&last_name(&function.path).as_str()) =>
            {
                constant_of(argument)
            }
            _ => None,
        },
        _ => None,
    }
}

/// Every name `tree`, a `use`'s, binds from `atomos_version` -- `under`
/// it already, or below a segment of that name -- into `names`.
fn imported(tree: &syn::UseTree, under: bool, names: &mut BTreeSet<String>) {
    match tree {
        syn::UseTree::Path(path) => {
            imported(&path.tree, under || path.ident == "atomos_version", names);
        }
        syn::UseTree::Name(name) if under => {
            names.insert(unraw(&name.ident));
        }
        syn::UseTree::Rename(rename) if under => {
            names.insert(unraw(&rename.rename));
        }
        syn::UseTree::Group(group) => {
            for each in &group.items {
                imported(each, under, names);
            }
        }
        _ => {}
    }
}

/// Whether `attributes` derive serde's `Serialize` or `Deserialize`: a
/// `derive`, or a `cfg_attr` that holds one, naming a path that ends in
/// either.
fn derives_serde(attributes: &[syn::Attribute]) -> bool {
    attributes.iter().any(|attribute| {
        let syn::Meta::List(list) = &attribute.meta else {
            return false;
        };
        (attribute.path().is_ident("derive") || attribute.path().is_ident("cfg_attr"))
            && streams(list.tokens.clone()).iter().flatten().any(|token| {
                matches!(token, TokenTree::Ident(word) if word == "Serialize" || word == "Deserialize")
            })
    })
}

/// The names serde's attributes give a field.
#[derive(Debug, Default)]
struct Names {
    /// What `rename` names it, for writing and for reading.
    renamed: Vec<String>,
    /// What `alias` lets it be read as too.
    aliases: Vec<String>,
}

/// The names serde's attributes of a field give it; none where it is
/// skipped, which is no member of the document.
fn names_of(attributes: &[syn::Attribute]) -> Option<Names> {
    let mut names = Names::default();
    let mut skipped = false;
    for attribute in attributes
        .iter()
        .filter(|attribute| attribute.path().is_ident("serde"))
    {
        // What does not read as serde's attribute is serde's to refuse.
        attribute
            .parse_nested_meta(|meta| {
                let into = if meta.path.is_ident("rename") {
                    Some(&mut names.renamed)
                } else if meta.path.is_ident("alias") {
                    Some(&mut names.aliases)
                } else {
                    skipped |= meta.path.is_ident("skip");
                    None
                };
                if meta.input.peek(syn::Token![=]) {
                    let value: syn::Expr = meta.value()?.parse()?;
                    if let (
                        Some(into),
                        syn::Expr::Lit(syn::ExprLit {
                            lit: syn::Lit::Str(name),
                            ..
                        }),
                    ) = (into, value)
                    {
                        into.push(name.value());
                    }
                } else if meta.input.peek(syn::token::Paren) {
                    let mut within = Vec::new();
                    meta.parse_nested_meta(|inner| {
                        let value: syn::LitStr = inner.value()?.parse()?;
                        within.push(value.value());
                        Ok(())
                    })?;
                    if let Some(into) = into {
                        into.extend(within);
                    }
                }
                Ok(())
            })
            .ok();
    }
    (!skipped).then_some(names)
}

/// The first line of `bytes`, with its end, and the blanks and NUL bytes after
/// it, cut.
fn first_line(bytes: &[u8]) -> &[u8] {
    let line = bytes
        .split(|byte| *byte == b'\n')
        .next()
        .unwrap_or_default();
    let kept = line
        .iter()
        .rposition(|byte| !(byte.is_ascii_whitespace() || *byte == 0))
        .map_or(0, |last| last + 1);
    line.get(..kept).unwrap_or_default()
}

/// The bytes of `value`, a constant's of `constants`: its own, or those of
/// the constant it names, followed as far as the file declares them.
fn resolved<'a>(constants: &BTreeMap<&str, &'a Value>, value: &'a Value) -> Option<&'a [u8]> {
    let mut at = value;
    // Each step names another constant: as many steps as constants end a
    // circle.
    for _ in 0..=constants.len() {
        match at {
            Value::Bytes(bytes) => return Some(bytes),
            Value::Named(next) => at = constants.get(next.as_str())?,
        }
    }
    None
}

/// A file of the crates and what it holds of the rule.
#[derive(Debug)]
struct Read<'t> {
    path: &'t str,
    reader: Reader,
}

/// A place the rule refuses, but where the list names a format that is not
/// ours there.
#[derive(Debug)]
struct Refusal<'t> {
    path: &'t str,
    at: (usize, usize),
    message: String,
    /// The rows that would name it: each a file's path and an item.
    rows: Vec<(&'t str, String)>,
}

/// The crate `path` lies in: `crates/<name>/`, or the path itself where it
/// is no crate's.
fn crate_of(path: &str) -> &str {
    path.match_indices('/')
        .nth(1)
        .and_then(|(at, _)| path.get(..=at))
        .unwrap_or(path)
}

/// Every place in `tree` that breaks the rule.
fn check(tree: &Tree) -> Vec<Finding> {
    let mut findings = Vec::new();
    let read: Vec<Read<'_>> = syntax::parsed(
        tree,
        &["crates/"],
        |_, path| is_production(path),
        ID,
        &mut findings,
    )
    .into_iter()
    // A file that is a test's whole, `#![cfg(test)]`, is no code a crate
    // ships.
    .filter(|(_, file)| !is_test(&file.attrs))
    .map(|(path, file)| {
        let mut reader = Reader::default();
        reader.visit_file(&file);
        Read { path, reader }
    })
    .collect();
    let (items, unread) = versioned(tree);
    findings.extend(unread);
    let mut used = BTreeSet::new();
    let refusals = read.iter().flat_map(refused).chain(built(&read));
    for refusal in refusals {
        let named: Vec<(String, String)> = refusal
            .rows
            .iter()
            .map(|(path, item)| ((*path).to_owned(), item.clone()))
            .filter(|key| items.contains_key(key))
            .collect();
        if named.is_empty() {
            findings.push(Finding {
                path: refusal.path.to_owned(),
                line: refusal.at.0,
                column: refusal.at.1,
                rule: ID,
                message: refusal.message,
            });
        }
        used.extend(named);
    }
    for ((path, item), line) in items {
        if !used.contains(&(path.clone(), item.clone())) {
            findings.push(Finding {
                path: TABLE.to_owned(),
                line,
                column: 0,
                rule: ID,
                message: format!(
                    "names {path} {item} in `versions:`, and the rule refuses nothing there: take \
                     it out, the column only shrinks"
                ),
            });
        }
    }
    findings
}

/// The items the rows of the technology table name in `versions:`, by their
/// path and item with the row's line, and a finding at each row whose
/// items stand for nothing: one not of [`ITEM`]'s form, or a row of items
/// that names no `standard:`. The table's own form -- its declaration, a
/// row's columns -- is C-TECHNOLOGIES-1's and C-LISTS-1's to say; a table that
/// is not there names no item.
fn versioned(tree: &Tree) -> (BTreeMap<(String, String), usize>, Vec<Finding>) {
    let mut items = BTreeMap::new();
    let mut findings = Vec::new();
    let Some(bytes) = tree.file(TABLE) else {
        return (items, findings);
    };
    let refused = |line: usize, message: String| Finding {
        path: TABLE.to_owned(),
        line,
        column: 0,
        rule: ID,
        message,
    };
    for format in super::read(&String::from_utf8_lossy(bytes)).0 {
        if format.versions.is_empty() {
            continue;
        }
        if format.standard.as_deref().is_none_or(str::is_empty) {
            findings.push(refused(
                format.line,
                "names `versions:` without the `standard:` that defines them: name the standard \
                 the format keeps its version by"
                    .to_owned(),
            ));
            continue;
        }
        for written in &format.versions {
            match written.trim().split_once(' ') {
                Some((path, item)) if !path.is_empty() && !item.trim().is_empty() => {
                    items.insert((path.to_owned(), item.trim().to_owned()), format.line);
                }
                _ => findings.push(refused(
                    format.line,
                    format!("names \"{written}\" in `versions:` where {ITEM} stands"),
                )),
            }
        }
    }
    (items, findings)
}

/// What the rule refuses in `file` alone: its formats' first lines and
/// magics that end in a digit, the members its `json!` documents are given
/// a fixed value, and its members naming a version compared with one.
fn refused<'t>(file: &Read<'t>) -> Vec<Refusal<'t>> {
    let reader = &file.reader;
    let mut refusals: Vec<Refusal<'t>> = numbered(reader)
        .into_iter()
        .map(|(constant, message)| Refusal {
            path: file.path,
            at: constant.at,
            message,
            rows: vec![(file.path, constant.name.clone())],
        })
        .collect();
    for stamped in reader
        .stamped
        .iter()
        .filter(|fixed| !reader.is_program(fixed))
    {
        refusals.push(Refusal {
            path: file.path,
            at: stamped.at,
            message: format!(
                "the member \"{}\" of a document json! writes is given a value the program fixes \
                 -- the version of its form, the same in every document, never of what it \
                 describes: {ANSWER} -- take it out; {FOREIGN}",
                stamped.field
            ),
            rows: vec![(file.path, format!("\"{}\"", stamped.field))],
        });
    }
    for (read, program) in &reader.decides {
        let field = &read.field;
        let refusal = if *program || reader.is_program(read) {
            Refusal {
                path: file.path,
                at: read.at,
                message: format!(
                    "`.{field}` is compared with the program's own version: a release's version \
                     never decides whether a file is read (Q-535, CONTRIBUTING \u{a7}13a) -- read \
                     what the file holds, whichever release wrote it"
                ),
                // No format of another's is read by this program's release.
                rows: Vec::new(),
            }
        } else {
            Refusal {
                path: file.path,
                at: read.at,
                message: format!(
                    "`.{field}` is compared with a value the program fixes, a reader taking one \
                     version of its form: {ANSWER} -- read the form by its name alone; {FOREIGN}"
                ),
                rows: vec![(file.path, format!(".{field}"))],
            }
        };
        refusals.push(refusal);
    }
    refusals
}

/// The members naming a version of each crate, by the crate, the type and
/// the field: the first declared, and every file that declares one.
type Declared<'r, 't> = BTreeMap<(&'r str, &'r str, &'r str), (&'t str, &'r Member, Vec<&'t str>)>;

/// Every field of `read` given a value the program fixes where a type of
/// its crate is built, which a serde type of that crate declares as a
/// member naming a version.
fn built<'r, 't>(read: &'r [Read<'t>]) -> Vec<Refusal<'t>> {
    let mut members: Declared<'r, 't> = BTreeMap::new();
    for file in read {
        for member in &file.reader.members {
            members
                .entry((crate_of(file.path), &member.owner, &member.field))
                .or_insert_with(|| (file.path, member, Vec::new()))
                .2
                .push(file.path);
        }
    }
    let mut refusals = Vec::new();
    for file in read {
        for fixed in file
            .reader
            .fixed
            .iter()
            .filter(|fixed| !file.reader.is_program(fixed))
        {
            let Some((first, member, declared)) = fixed.owners.iter().find_map(|owner| {
                members.get(&(crate_of(file.path), owner.as_str(), fixed.field.as_str()))
            }) else {
                continue;
            };
            let item = format!("{}.{}", member.owner, member.field);
            refusals.push(Refusal {
                path: file.path,
                at: fixed.at,
                message: format!(
                    "`{item}` ({first}:{line}) is given a value the program fixes -- the version \
                     of its form, the same in every document, never of what it describes: \
                     {ANSWER} -- take it out; {FOREIGN}",
                    line = member.at.0
                ),
                rows: declared.iter().map(|path| (*path, item.clone())).collect(),
            });
        }
    }
    refusals
}

/// Every constant of `reader` that is a format's first line or magic and
/// ends in a digit, with what its finding says.
fn numbered(reader: &Reader) -> Vec<(&Constant, String)> {
    let values: BTreeMap<&str, &Value> = reader
        .constants
        .iter()
        .map(|constant| (constant.name.as_str(), &constant.value))
        .collect();
    let mut found = Vec::new();
    for constant in &reader.constants {
        let Some(bytes) = resolved(&values, &constant.value) else {
            continue;
        };
        let line = first_line(bytes);
        if !line.last().is_some_and(u8::is_ascii_digit) {
            continue;
        }
        let how = if says_format(&constant.name) {
            "a format's first line or magic by its name"
        } else if reader.written.contains(&constant.name)
            && reader.compared.contains(&constant.name)
        {
            "written as a text's first line and compared with an input's start, a format's first \
             line or magic"
        } else {
            continue;
        };
        found.push((
            constant,
            format!(
                "`{}` is {how}, and its first line, {:?}, ends in a digit: {ANSWER} -- write the \
                 format's name alone; {FOREIGN}",
                constant.name,
                String::from_utf8_lossy(line)
            ),
        ));
    }
    found
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{RULE, TABLE, first_line, names_version};
    use crate::Tree;

    /// The file the forms of a literal are written in.
    const FILE: &str = "crates/atomos-a/src/lib.rs";

    /// A finding a breaker's tree makes: its file from the root, its line
    /// from one (nought for the file as a whole), and words its message
    /// says, as it says them.
    struct Expected {
        path: &'static str,
        line: usize,
        says: &'static str,
    }

    /// The findings each of the rule's breakers makes, in the breakers'
    /// order: each once, and no others -- written from the rule's message,
    /// never taken from a run.
    const EXPECTED: &[&[Expected]] = &[
        &[Expected {
            path: "crates/atomos-a/src/ledger.rs",
            line: 1,
            says: "`FIRST_LINE` is a format's first line or magic by its name, and its first \
                       line, \"atomos-ledger 1\", ends in a digit",
        }],
        &[Expected {
            path: "crates/atomos-a/src/cache.rs",
            line: 1,
            says: "\"atomos-cache2\", ends in a digit",
        }],
        &[Expected {
            path: "crates/atomos-a/src/record.rs",
            line: 1,
            says: "written as a text's first line and compared with an input's start",
        }],
        &[Expected {
            path: "crates/atomos-a/src/layer.rs",
            line: 1,
            says: "`OPENING` is written as a text's first line",
        }],
        &[
            Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 2,
                says: "\"atomos-a 5\", ends in a digit",
            },
            Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 3,
                says: "\"ab6\", ends in a digit",
            },
            Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 4,
                says: "\"atomos-b7\", ends in a digit",
            },
        ],
        &[
            Expected {
                path: "crates/atomos-a/src/session.rs",
                line: 18,
                says: "`Session.version` (crates/atomos-a/src/session.rs:4) is given a value \
                           the program fixes",
            },
            Expected {
                path: "crates/atomos-a/src/session.rs",
                line: 18,
                says: "`Session.form_version` (crates/atomos-a/src/session.rs:5) is given a \
                           value the program fixes",
            },
            Expected {
                path: "crates/atomos-a/src/session.rs",
                line: 18,
                says: "`Session.kind` (crates/atomos-a/src/session.rs:7) is given a value the \
                           program fixes",
            },
            Expected {
                path: "crates/atomos-a/src/session.rs",
                line: 23,
                says: "`Kept.count` (crates/atomos-a/src/session.rs:13) is given a value the \
                           program fixes",
            },
        ],
        &[Expected {
            path: "crates/atomos-a/src/store.rs",
            line: 4,
            says: "`Kept.format_version` (crates/atomos-a/src/model.rs:4) is given a value \
                       the program fixes",
        }],
        &[
            Expected {
                path: "crates/atomos-a/src/store.rs",
                line: 2,
                says: "`.program_version` is compared with the program's own version: a \
                           release's version never decides whether a file is read",
            },
            Expected {
                path: "crates/atomos-a/src/store.rs",
                line: 3,
                says: "`.version` is compared with the program's own version",
            },
            Expected {
                path: "crates/atomos-a/src/store.rs",
                line: 7,
                says: "`.format_version` is compared with a value the program fixes, a \
                           reader taking one version of its form",
            },
        ],
        &[
            Expected {
                path: "crates/atomos-a/src/load.rs",
                line: 4,
                says: "`.version` is compared with a value the program fixes, a reader \
                           taking one version of its form",
            },
            Expected {
                path: "crates/atomos-a/src/load.rs",
                line: 11,
                says: "`.format_version` is compared with a value the program fixes",
            },
            Expected {
                path: "crates/atomos-a/src/load.rs",
                line: 15,
                says: "`.program_version` is compared with the program's own version",
            },
            Expected {
                path: "crates/atomos-a/src/load.rs",
                line: 19,
                says: "`.store_version` is compared with a value the program fixes",
            },
        ],
        &[
            Expected {
                path: "crates/atomos-a/src/report.rs",
                line: 8,
                says: "`Report.version` (crates/atomos-a/src/report.rs:3) is given a value \
                           the program fixes",
            },
            Expected {
                path: "crates/atomos-a/src/report.rs",
                line: 13,
                says: "the member \"version\" of a document json! writes is given a value the \
                           program fixes",
            },
        ],
        &[
            Expected {
                path: TABLE,
                line: 3,
                says: "names `versions:` without the `standard:` that defines them",
            },
            Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 1,
                says: "`MAGIC` is a format's first line or magic by its name",
            },
            Expected {
                path: TABLE,
                line: 4,
                says: "names \"crates/atomos-a/src/lib.rs\" in `versions:` where `<path> \
                           <item>`, the item a constant's NAME, a member's Type.field, a json! \
                           document's \"member\" or a compared member's .field stands",
            },
            Expected {
                path: TABLE,
                line: 4,
                says: "names crates/atomos-a/src/lib.rs HEADER in `versions:`, and the rule \
                           refuses nothing there: take it out",
            },
            Expected {
                path: TABLE,
                line: 4,
                says: "names crates/atomos-a/src/gone.rs Bom.version in `versions:`, and the \
                           rule refuses nothing there",
            },
        ],
        &[Expected {
            path: "crates/atomos-a/src/lib.rs",
            line: 0,
            says: "is no Rust the rule can read",
        }],
    ];

    /// Verifies: C-FORMATS-3. Technique: error guessing -- each breaker a
    /// tree that breaks the rule one way. Oracle: specification -- the
    /// findings each is written to make, where and with the words it says.
    #[test]
    fn each_breaker_is_found_where_and_as_it_breaks_the_rule() {
        assert_eq!(RULE.breakers.all().len(), EXPECTED.len());
        for (case, expected) in RULE.breakers.all().iter().zip(EXPECTED) {
            let findings = (RULE.check)(&case.tree());
            assert_eq!(
                findings.len(),
                expected.len(),
                "{}: {findings:?}",
                case.name
            );
            for one in *expected {
                assert!(
                    findings.iter().any(|finding| finding.path == one.path
                        && finding.line == one.line
                        && finding.message.contains(one.says)),
                    "{}: nothing at {}:{} says {:?}: {findings:?}",
                    case.name,
                    one.path,
                    one.line,
                    one.says
                );
            }
        }
    }

    /// What the rule finds in a file of `source`, each as its line and what
    /// it says.
    fn found(source: &str) -> Vec<(usize, String)> {
        let mut tree = Tree::new();
        tree.insert(FILE, source);
        (RULE.check)(&tree)
            .into_iter()
            .map(|finding| (finding.line, finding.message))
            .collect()
    }

    /// Verifies: C-FORMATS-3. Technique: partition (a first line by its
    /// name). Oracle: specification -- CONTRIBUTING §13a's words, as the
    /// finding says them whole.
    #[test]
    fn what_it_finds_says_where_and_why() {
        let found = (RULE.check)(&RULE.breakers.all()[0].tree());
        assert_eq!(
            found.iter().map(ToString::to_string).collect::<Vec<_>>(),
            [
                "crates/atomos-a/src/ledger.rs:1:11: `FIRST_LINE` is a format's first line or \
                 magic by its name, and its first line, \"atomos-ledger 1\", ends in a digit: a \
                 format of ours names itself and carries no number before 1.0 (Q-535, \
                 CONTRIBUTING \u{a7}13a) -- write the format's name alone; a format that is not \
                 ours names it in its row of ci/technologies.tsv: `versions:`, beside its \
                 `standard:` (C-FORMATS-3)"
            ]
        );
    }

    /// Verifies: C-FORMATS-3. Technique: partition (a word alone, after
    /// each separator, as a capital's word, inside another word, before
    /// another). Oracle: specification -- the module's documentation.
    #[test]
    fn a_member_names_a_version_by_the_word_at_its_end() {
        for name in [
            "version",
            "Version",
            "VERSION",
            "spec_version",
            "specVersion",
            "format-version",
            "SCHEMA_VERSION",
            "spec.version",
            "v2Version",
        ] {
            assert!(names_version(name), "{name}");
        }
        for name in [
            "conversion",
            "subversion",
            "inversion",
            "versions",
            "versioned",
            "version_of",
            "",
            "ersion",
            "\u{e9}version",
            "\u{e9}ersion",
        ] {
            assert!(!names_version(name), "{name}");
        }
    }

    /// Verifies: C-FORMATS-3. Technique: partition (each end a first line
    /// may have). Oracle: specification.
    #[test]
    fn a_first_line_ends_before_its_end_and_what_pads_it() {
        assert_eq!(first_line(b"atomos-a 1\nrest 2\n"), b"atomos-a 1");
        assert_eq!(first_line(b"atomos-a 1\r\n"), b"atomos-a 1");
        assert_eq!(first_line(b"openssh-key-v1\0"), b"openssh-key-v1");
        assert_eq!(first_line(b"ustar\x0000"), b"ustar\x0000");
        assert_eq!(first_line(b"atomos \t \0\0"), b"atomos");
        assert_eq!(first_line(b"\nsecond 2"), b"");
        assert_eq!(first_line(b""), b"");
    }

    /// Verifies: C-FORMATS-3. Technique: partition (constants that name
    /// each other in a circle). Oracle: invariant -- the reading ends,
    /// with no value and no finding.
    #[test]
    fn constants_that_name_each_other_in_a_circle_hold_no_value() {
        assert_eq!(
            found("const MAGIC: &str = HEADER;\nconst HEADER: &str = MAGIC;\n"),
            []
        );
    }

    /// Verifies: C-FORMATS-3. Technique: partition (a numbered and a
    /// positional placeholder, a writer's destination; a first write that
    /// is no whole line, one never compared). Oracle: specification.
    #[test]
    fn a_first_line_by_a_numbered_placeholder_and_by_a_writer_is_found_by_its_use() {
        let source = "const START: &str = \"atomos-a 9\";\n\
                      fn write(out: &mut String) { writeln!(out, \"{0}\", START).ok(); }\n\
                      fn read(text: &str) -> bool { text.starts_with(&format!(\"{}\\n\", START)) \
                      }\n";
        assert_eq!(found(source).len(), 1);
        // Written first but compared nowhere: the start of a message.
        let message = "const START: &str = \"atomos-a 9\";\n\
                       fn write() -> String { format!(\"{START}\\n\") }\n";
        assert_eq!(found(message), []);
        // Written after something else, or in a line of more: no first line.
        let later = "const START: &str = \"atomos-a 9\";\n\
                     fn write() -> String { format!(\"x{START}\\n\") }\n\
                     fn more() -> String { format!(\"{START} more\") }\n\
                     fn read(text: &str) -> bool { text == START }\n";
        assert_eq!(found(later), []);
    }

    /// Each case's source, as its name says it, makes its findings on the
    /// lines it says, and on no other.
    fn told_apart(cases: &[(&str, &str, &[usize])]) {
        for (name, source, lines) in cases {
            let found = found(source);
            let at: Vec<usize> = found.iter().map(|(line, _)| *line).collect();
            assert_eq!(at, *lines, "{name}: {found:?}");
        }
    }

    /// Verifies: C-FORMATS-3. Technique: partition -- each form of a
    /// constant's value and of its use as a first line that the rule tells
    /// apart, beside one it does not take for any. Oracle: specification
    /// -- the module's documentation, each case with the lines it finds.
    #[test]
    fn each_form_of_a_first_line_the_rule_reads_is_told_apart() {
        told_apart(&[
            (
                "a value in parentheses, and a constant of an impl",
                "const MAGIC: &str = (\"a1\");\nimpl Kept { const HEADER: &[u8] = b\"a1\"; }",
                &[1, 2],
            ),
            (
                "a C string, and bytes through a reference to a dereference",
                "const MAGIC: &CStr = c\"a1\";\nconst HEADER: &[u8] = &*b\"a1\";",
                &[1, 2],
            ),
            (
                "two constants of one name, each read by its own value",
                "impl A { const MAGIC: &[u8] = b\"atomos-a 1\"; }\n\
                 impl B { const MAGIC: &[u8] = b\"atomos-b\"; }",
                &[1],
            ),
            (
                "an array of no literal bytes, a constant of another crate, a value a macro \
                 makes",
                "const MAGIC: [u8; 2] = [b'a', LAST];\nconst HEADER: [&str; 1] = [\"a1\"];\n\
                 const FIRST_LINE: &str = atomos_namespace::NAME;\n\
                 const MAGIC_LINE: &str = include_str!(\"magic\");",
                &[],
            ),
            (
                "concat! of each kind of literal",
                "const HEADER: &str = concat!(\"a\", 'b', 1.5, true);\n\
                 const MAGIC: &str = concat!(\"a\", 'b', true, 1.5);\n\
                 const FIRST_LINE: &str = concat!(\"a\", b\"1\");\n\
                 const HEADER_LINE: &str = concat!(\"a\", 1);",
                &[2, 4],
            ),
            (
                "a buffer from String::from, compared through a dereference",
                "const START: &str = \"a 1\";\nfn w() { let mut text = String::from(START); }\n\
                 fn r(t: &str) -> bool { *START == (t) }",
                &[1],
            ),
            (
                "a buffer from Vec::from in a typed binding, compared through parentheses and \
                 an index",
                "const START: &[u8] = b\"a 1\";\n\
                 fn w() { let mut bytes: Vec<u8> = Vec::from(START); }\n\
                 fn r(t: &[u8]) -> bool { (START[..1]) == t[..1] }",
                &[1],
            ),
            (
                "a buffer from to_string, compared through a view",
                "const START: &str = \"a 1\";\nfn w() { let mut text = START.to_string(); }\n\
                 fn r(t: &[u8]) -> bool { t.starts_with(START.as_bytes()) }",
                &[1],
            ),
            (
                "copies that start no buffer, and comparisons of no constant",
                "const START: &str = \"a 1\";\n\
                 fn w() { let text = START.to_owned(); let (mut a, b) = (START.to_owned(), 1); \
                 let mut c = String::new(START); let mut d = START.repeat(2); \
                 let mut e = Into::into(START); let mut f = g(START); let mut h = (g)(START); }\n\
                 fn x() -> String { format!(\"{{{START}\\n\") + &format!(TEMPLATE, START) }\n\
                 fn r(t: &str) -> bool { Ok(t) == Ok(START) || t == format!(\"{START\") || t == \
                 vec![START] || t == a.b }",
                &[],
            ),
            (
                "a file that is a test's whole",
                "#![cfg(test)]\nconst HEADER: &str = \"atomos-a 2\";",
                &[],
            ),
        ]);
    }

    /// Verifies: C-FORMATS-3. Technique: partition -- each serde
    /// attribute, way of building a type, fixed value, form of the
    /// program's own version and version read that the rule tells apart,
    /// beside one it does not take for any. Oracle: specification -- the
    /// module's documentation, each case with the lines it finds.
    #[test]
    fn each_form_of_a_member_the_rule_reads_is_told_apart() {
        told_apart(&[
            (
                "serde attributes: a path's, cfg_attr's, a rename for each way, a list serde \
                 reads no name in, a list with no member's name",
                "#[must_use]\n#[cfg_attr(feature = \"serde\", derive(serde::Serialize))]\n\
                 struct A {\n    #[serde(bound(serialize = \"T: X\"), rename(serialize = \
                 \"version\", deserialize = \"version\"))]\n    n: u8,\n    \
                 #[serde(default = \"f\", with(x))]\n    format_version: u16,\n    \
                 #[serde(rename(serialize = \"name\"), alias(\"x\"))]\n    version: u8,\n}\n\
                 fn a() -> A { A { n: 1, format_version: 2, version: 3 } }",
                &[11, 11],
            ),
            (
                "an enum's variant built by its path and as Self's, a tuple struct, Self of a \
                 reference's impl and of none, and an enum serde reads nothing of",
                "#[derive(Serialize)]\nenum Kept { Window { version: u8 }, Gone(u8), None }\n\
                 #[derive(Serialize)]\nstruct T(u32);\n\
                 fn k() -> Kept { Kept::Window { version: 1 } }\n\
                 impl Kept { fn k() -> Self { Self::Window { version: 2 } } }\n\
                 impl<'a> Trait for &'a T { fn f() -> Self { Self { version: 3 } } }\n\
                 fn g() -> Kept { Self { version: 4 } }\n\
                 enum Plain { A { version: u8 } }\nfn p() -> Plain { Plain::A { version: 5 } }",
                &[5, 6],
            ),
            (
                "a json! version not given a value, a test in an impl, a macro of no expressions",
                "fn d() -> Value { json!([\"version\", 1]) }\n\
                 impl A { #[test] fn t() { const MAGIC: &str = \"a 1\"; } }\n\
                 fn f() { let v = vec![0; 4]; m! { a b c }; }",
                &[],
            ),
            (
                "fixed values: through parentheses and a reference, a macro the build fixes, a \
                 holder; and calls of another's",
                "#[derive(Serialize)]\n\
                 struct A { version: String, b_version: String, c_version: String, d_version: \
                 String }\n\
                 fn a() -> A { A { version: (&FORM).to_owned(), b_version: env!(\"FORM\").into(), \
                 c_version: Some(1).into(), d_version: f(1), e_version: f(1, 2) } }",
                &[3, 3, 3],
            ),
            (
                "the program's own version, through its every form and under a name of the \
                 file's",
                "use atomos_version::{STATED as RELEASE, self};\nuse other::{OTHER, thing::*};\n\
                 const OWN: &str = env!(\"CARGO_PKG_VERSION\");\n\
                 #[derive(Serialize)]\nstruct A { version: String, b_version: Option<String>, \
                 c_version: String, d_version: String, e_version: String }\n\
                 fn a() -> A { A { version: (&atomos_version::STATED).to_string(), b_version: \
                 Some(option_env!(\"CARGO_PKG_VERSION_MAJOR\").into()), c_version: \
                 (*atomos_version::STATED).as_str().to_owned(), d_version: OWN.to_owned(), \
                 e_version: RELEASE.into() } }\n\
                 fn j() -> Value { json!({ \"version\": OWN }) }",
                &[],
            ),
            (
                "a version read compared with the program's own version and with a fixed \
                 value, beside reads that are none and a constant of a qualified path",
                "const OWN: &str = env!(\"CARGO_PKG_VERSION\");\n\
                 fn r(k: &K) -> bool { (&*k.version) == env!(\"CARGO_PKG_VERSION\") || k.0 == \
                 env!(\"CARGO_PKG_VERSION\") || k.name == env!(\"CARGO_PKG_VERSION\") || \
                 k.version == other() }\n\
                 fn s(k: &K) -> bool { k.version.as_deref() == Some(OWN) || k.version != 2 \
                 || k.version == <A as B>::FORM }",
                &[2, 3, 3],
            ),
            (
                "a version matched: each pattern that holds a fixed value, once a match, \
                 beside patterns, matches and lets that hold none",
                "fn m(k: &K) { match k.version { (1) | 2 => a(), _ => b() } }\n\
                 fn n(k: &K) { match &k.version { &FORM => a(), v @ 2 => b(), _ => c() } }\n\
                 fn o(k: &K) { match k.version { ..=LAST => a(), v @ _ => b() } }\n\
                 fn p(k: &K) -> bool { matches!(k.version, x if x == y) || matches!(k.version) \
                 || matches!(k.name, 1) }\n\
                 fn q(k: &K) { if let Some(v) = k.version {} if let 1 = k.name {} }\n\
                 fn r(k: &K) { let v = k.version; let Some(v) = k.version else { return }; if \
                 k.version >= 2 {} }\n\
                 fn s(k: &K) { match k.version { Ok(1) => a(), crate::v => b(), lower => c() } }\n\
                 fn t(k: &K) { match k.version { FORM => a(), _ => b() } }",
                &[1, 2, 3, 8],
            ),
        ]);
    }

    /// The forms a format's first line or magic can be written in, each a
    /// declaration of `MAGIC` from its text and an optional last digit.
    fn declared(name: &str, digit: Option<u8>, form: usize, end: usize) -> String {
        let digit_text = digit.map(|digit| char::from(b'0' + digit));
        let text: String = name.chars().chain(digit_text).collect();
        // What ends the line, as an escape and in a raw literal itself.
        let (escaped, raw) = [("", ""), ("\\n", "\n"), ("\\r\\n", "\n"), ("\\0", "")][end];
        match form {
            0 => format!("const MAGIC: &str = \"{text}{escaped}\";"),
            1 => format!("const MAGIC: &str = r\"{text}{raw}\";"),
            2 => format!("const MAGIC: &str = r#\"{text}{raw}\"#;"),
            3 => format!("const MAGIC: &[u8] = b\"{text}{escaped}\";"),
            4 => format!("const MAGIC: &[u8] = br\"{text}{raw}\";"),
            5 => format!(
                "const MAGIC: [u8; {}] = *b\"{text}{escaped}\";",
                text.len() + usize::from(!escaped.is_empty()) + usize::from(end == 2)
            ),
            6 => {
                let bytes: Vec<String> = text
                    .bytes()
                    .map(|byte| {
                        if byte.is_ascii_digit() {
                            format!("0x{byte:x}")
                        } else {
                            format!("b'{}'", char::from(byte))
                        }
                    })
                    .collect();
                format!("pub const MAGIC: &[u8] = &[{}];", bytes.join(", "))
            }
            7 => {
                let escaped_digit =
                    digit.map_or_else(String::new, |digit| format!("\\u{{3{digit}}}"));
                format!("static MAGIC: &str = \"{name}{escaped_digit}{escaped}\";")
            }
            8 => format!("const MAGIC: &CStr = c\"{text}\";"),
            _ => match digit {
                Some(digit) => format!("const MAGIC: &str = concat!(\"{name}\", {digit});"),
                None => format!("const MAGIC: &str = concat!(\"{name}\");"),
            },
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: C-FORMATS-3. Technique: property, over every form of
        /// a literal -- plain, raw, byte, byte array, escaped, C string,
        /// `concat!` -- and each end of a line. Oracle: specification --
        /// a format's name is found exactly where its first line ends in a
        /// digit, whatever form writes it.
        #[test]
        fn a_magic_is_found_in_every_form_of_its_literal_exactly_where_it_ends_in_a_digit(
            name in "[a-z]{1,8}(-[a-z]{1,8}){0,2}",
            digit in proptest::option::of(0_u8..10),
            form in 0_usize..10,
            end in 0_usize..4,
        ) {
            let source = declared(&name, digit, form, end);
            let lines: Vec<usize> = found(&source).into_iter().map(|(line, _)| line).collect();
            let expected: Vec<usize> = digit.map(|_| 1).into_iter().collect();
            prop_assert_eq!(lines, expected, "{}", source);
        }
    }
}
