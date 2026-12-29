// SPDX-License-Identifier: Apache-2.0

//! §6a and decision 0042: every warning is an entry of the catalogue with a
//! page of its own; every page is an entry's; and every entry is raised by
//! code -- an entry nothing raises is a page about nothing.
//!
//! The catalogue, `crates/atomos-config/src/warnings.rs`, is read as the
//! compiler reads it: its entries are the `NAME = "id"` of its `entries!`,
//! or `NAME = krate::CONSTANT`, where a program that does not reach the
//! configuration names the entry too and the identifier is that crate's
//! string constant -- a `const CONSTANT: &str = "id"` of a file of its
//! `src/`, read as the compiler reads it --; and each `krate::path::NAME`
//! its `=> beneath: [..]` lists, an entry declared in a crate beneath the
//! configuration that a crate the configuration cannot reach raises by
//! reference: its identifier the `id: "id"` of that crate's one `static
//! NAME` of a file of its `src/`.
//! Each has its page, `docs/warnings/<id>.md`, which the catalogue's index,
//! `docs/warnings/README.md`, links to; each page under `docs/warnings/` is
//! an entry's; and each entry's constant is named on a line of some crate's
//! `src/` besides the line that declares it -- one declared beneath besides
//! the line that declares it and the line that lists it. That a test names it raises
//! nothing, and a name in a comment is counted all the same: the count is of
//! the lines a name is on, as the shell's check counted them, not of calls.
//! The catalogue's own tests hold the identifiers' form; that no warning is
//! logged where it happens is a construction of the lints, not a reading of
//! the text.

use std::collections::{BTreeMap, BTreeSet};

use super::{missing, read};
use crate::syntax;
use crate::{Case, Class, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-WARNINGS-1";

/// The catalogue.
pub(super) const CATALOGUE: &str = "crates/atomos-config/src/warnings.rs";

/// The directory of the entries' pages.
const PAGES: &str = "docs/warnings/";

/// The index of the pages.
const INDEX: &str = "docs/warnings/README.md";

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    paragraph: "\u{a7}6a",
    holds: "every entry of the warnings' catalogue has its page, listed in the index, and is raised; \
            every page is an entry's",
    // The catalogue matched to its pages and to the code.
    class: Class::Positive,
    spellings: &[crate::Spelling {
        text: "entries",
        unreached: Some(crate::classes::PAGE),
    }],
    set: Set::Docs,
    reach: Reach::Tree,
    places: &["crates/", PAGES],
    reads: Reads::Rust,
    check,
    breakers: &[
        Case {
            name: "an entry without its page",
            files: &[
                (
                    CATALOGUE,
                    "entries! {\n    A = \"a\", S, H, C, None, \"t\";\n}\n",
                ),
                ("crates/atomos-cli/src/main.rs", "fn f() { A; }\n"),
                (INDEX, "[a](a.md)\n"),
            ],
            links: &[],
        },
        Case {
            name: "an entry the index does not list",
            files: &[
                (
                    CATALOGUE,
                    "entries! {\n    A = \"a\", S, H, C, None, \"t\";\n}\n",
                ),
                ("crates/atomos-cli/src/main.rs", "fn f() { A; }\n"),
                (INDEX, "[a](b.md)\n"),
                ("docs/warnings/a.md", "# a\n"),
            ],
            links: &[],
        },
        Case {
            name: "an entry nothing raises",
            files: &[
                (
                    CATALOGUE,
                    "entries! {\n    A = \"a\", S, H, C, None, \"t\";\n}\n",
                ),
                ("crates/atomos-cli/tests/a.rs", "fn f() { A; }\n"),
                ("crates/atomos-cli/src/main.rs", "fn f() { AB; B_A; }\n"),
                (INDEX, "[a](a.md)\n"),
                ("docs/warnings/a.md", "# a\n"),
            ],
            links: &[],
        },
        Case {
            name: "a page about no entry",
            files: &[
                (
                    CATALOGUE,
                    "entries! {\n    A = \"a\", S, H, C, None, \"t\";\n}\n",
                ),
                ("crates/atomos-cli/src/main.rs", "fn f() { A; }\n"),
                (INDEX, "[a](a.md) [b](b.md)\n"),
                ("docs/warnings/a.md", "# a\n"),
                ("docs/warnings/b.md", "# b\n"),
            ],
            links: &[],
        },
        Case {
            name: "an entry whose constant its crate does not declare as a string",
            files: &[
                (
                    CATALOGUE,
                    "entries! {\n    A = atomos_b::A, S, H, C, None, \"t\";\n}\n",
                ),
                (
                    "crates/atomos-b/src/lib.rs",
                    "pub const A: u8 = 1;\npub const B: &str = \"a\";\n",
                ),
                ("crates/atomos-cli/src/main.rs", "fn f() { A; }\n"),
                (INDEX, "[a](a.md)\n"),
            ],
            links: &[],
        },
        Case {
            name: "an entry whose constant two files of its crate declare",
            files: &[
                (
                    CATALOGUE,
                    "entries! {\n    A = atomos_b::A, S, H, C, None, \"t\";\n}\n",
                ),
                ("crates/atomos-b/src/lib.rs", "pub const A: &str = \"a\";\n"),
                ("crates/atomos-b/src/c.rs", "pub const A: &str = \"b\";\n"),
                ("crates/atomos-cli/src/main.rs", "fn f() { A; }\n"),
                (INDEX, "[a](a.md) [b](b.md)\n"),
                ("docs/warnings/a.md", "# a\n"),
                ("docs/warnings/b.md", "# b\n"),
            ],
            links: &[],
        },
        Case {
            name: "an entry whose constant's crate the tree does not hold",
            files: &[
                (
                    CATALOGUE,
                    "entries! {\n    A = atomos_c::A, S, H, C, None, \"t\";\n}\n",
                ),
                ("crates/atomos-cli/src/main.rs", "fn f() { A; }\n"),
                (INDEX, "[a](a.md)\n"),
            ],
            links: &[],
        },
        Case {
            name: "an entry whose identifier is neither a string nor a crate's constant",
            files: &[
                (
                    CATALOGUE,
                    "entries! {\n    A = a::b::C, S, H, C, None, \"t\";\n}\n",
                ),
                ("crates/atomos-cli/src/main.rs", "fn f() { A; }\n"),
                (INDEX, "# Findings\n"),
            ],
            links: &[],
        },
        Case {
            name: "an entry listed beneath that its crate does not declare",
            files: &[
                (
                    CATALOGUE,
                    "entries! {\n    A = \"a\", S, H, C, None, \"t\";\n    => beneath: [atomos_b::c::B];\n}\n",
                ),
                // `B` made by a call, no entry written out: no identifier
                // the rule can read, so not declared as an entry.
                (
                    "crates/atomos-b/src/c.rs",
                    "pub static C: Entry = Entry { id: \"b\" };\npub static B: Entry = made(\"b\");\n",
                ),
                ("crates/atomos-cli/src/main.rs", "fn f() { A; B; }\n"),
                (INDEX, "[a](a.md)\n"),
                ("docs/warnings/a.md", "# a\n"),
            ],
            links: &[],
        },
        Case {
            name: "an entry listed beneath that nothing raises",
            files: &[
                (
                    CATALOGUE,
                    "entries! {\n    A = \"a\", S, H, C, None, \"t\";\n    => beneath: [atomos_b::c::B];\n}\n",
                ),
                (
                    "crates/atomos-b/src/c.rs",
                    "pub static B: Entry = Entry { id: \"b\" };\n",
                ),
                ("crates/atomos-cli/src/main.rs", "fn f() { A; }\n"),
                (INDEX, "[a](a.md) [b](b.md)\n"),
                ("docs/warnings/a.md", "# a\n"),
                ("docs/warnings/b.md", "# b\n"),
            ],
            links: &[],
        },
        Case {
            name: "the catalogue gone",
            files: &[(INDEX, "# Findings\n")],
            links: &[],
        },
        Case {
            name: "a catalogue whose entries the rule cannot read",
            files: &[
                (CATALOGUE, "pub static A: Entry = entry(\"a\");\n"),
                (INDEX, "# Findings\n"),
            ],
            links: &[],
        },
        Case {
            name: "a catalogue that is no Rust",
            files: &[(CATALOGUE, "entries! {"), (INDEX, "# Findings\n")],
            links: &[],
        },
        Case {
            name: "the index gone",
            files: &[
                (
                    CATALOGUE,
                    "entries! {\n    A = \"a\", S, H, C, None, \"t\";\n}\n",
                ),
                ("crates/atomos-cli/src/main.rs", "fn f() { A; }\n"),
                ("docs/warnings/a.md", "# a\n"),
            ],
            links: &[],
        },
    ],
    passers: &[
        Case {
            name: "two entries, each with its page, listed and raised",
            files: &[
                (
                    CATALOGUE,
                    "entries! {\n    /// A.\n    A_B = \"a-b\", S, H, C, Some(\"x = \\\"y\\\"\"), \"t\";\n    \
                 C = \"c\", S, H, C, None, \"t\";\n}\nfn f() { C; }\n",
                ),
                ("crates/atomos-cli/src/main.rs", "fn f() { A_B; }\n"),
                (INDEX, "- [a-b](a-b.md)\n- [c](c.md#c)\n"),
                ("docs/warnings/a-b.md", "# a-b\n"),
                ("docs/warnings/c.md", "# c\n"),
                ("docs/warnings/more/d.md", "# not a page of an entry\n"),
            ],
            links: &[],
        },
        Case {
            name: "an entry declared beneath, listed, with its page and raised",
            files: &[
                (
                    CATALOGUE,
                    "entries! {\n    A = \"a\", S, H, C, None, \"t\";\n    => beneath: [atomos_b::c::B];\n}\n",
                ),
                (
                    "crates/atomos-b/src/c.rs",
                    "pub static B: Entry = Entry { kind: K, id: \"b\" };\n",
                ),
                (
                    "crates/atomos-cli/src/main.rs",
                    "fn f() { A; }\nfn g() { B; }\n",
                ),
                (INDEX, "- [a](a.md)\n- [b](b.md)\n"),
                ("docs/warnings/a.md", "# a\n"),
                ("docs/warnings/b.md", "# b\n"),
            ],
            links: &[],
        },
        Case {
            name: "an entry whose identifier is a crate's constant, declared in a module of it",
            files: &[
                (
                    CATALOGUE,
                    "entries! {\n    A = atomos_b::A, S, H, C, Some(\"n\"), \"t\";\n}\n",
                ),
                ("crates/atomos-b/src/lib.rs", "mod c;\npub use c::A;\n"),
                ("crates/atomos-b/src/c.rs", "pub const A: &str = \"a-b\";\n"),
                ("crates/atomos-cli/src/main.rs", "fn f() { A; }\n"),
                (INDEX, "- [a-b](a-b.md)\n"),
                ("docs/warnings/a-b.md", "# a-b\n"),
            ],
            links: &[],
        },
    ],
};

/// An entry of the catalogue: its constant's name, its identifier and its
/// line.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    /// Its constant's name.
    name: String,
    /// Its identifier, its page's name.
    id: Identifier,
    /// The line it is declared on.
    line: usize,
}

/// How an entry writes its identifier.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Identifier {
    /// A string, the identifier itself.
    Written(String),
    /// A crate's constant: the crate as Rust names it, and the constant.
    Constant {
        /// The crate, `atomos_network_plan`.
        krate: String,
        /// The constant, `PAP_ACKNOWLEDGEMENT`.
        constant: String,
    },
    /// An entry declared beneath the configuration, listed by its path:
    /// the crate as Rust names it, and the static's name, its last segment.
    Beneath {
        /// The crate, `atomos_catalogue`.
        krate: String,
        /// The path as written, `atomos_catalogue::fitness::PROCESSOR_VULNERABLE`.
        path: String,
    },
    /// Neither: what the rule cannot hold to a page.
    Unread,
}

/// The identifier the one `static` named `name` of the `src/` of the crate
/// whose directory is `directory` in `tree` gives its entry -- the string
/// of its field `id` --: None where no file, or more than one, declares it
/// so.
fn declared_beneath(tree: &Tree, directory: &str, name: &str) -> Option<String> {
    let place = format!("{directory}/src/");
    let declared: Vec<String> =
        tree.under(&[place.as_str()])
            .filter(|(path, _)| syntax::is_rust(path))
            .filter_map(|(path, bytes)| syntax::read(path, bytes, ID).ok())
            .flat_map(|file| {
                file.items
                    .iter()
                    .filter_map(|item| match item {
                        syn::Item::Static(declared) if declared.ident == name => {
                            match &*declared.expr {
                                syn::Expr::Struct(entry) => entry.fields.iter().find_map(|field| {
                                    match (&field.member, &field.expr) {
                                        (
                                            syn::Member::Named(member),
                                            syn::Expr::Lit(syn::ExprLit {
                                                lit: syn::Lit::Str(id),
                                                ..
                                            }),
                                        ) if member == "id" => Some(id.value()),
                                        _ => None,
                                    }
                                }),
                                _ => None,
                            }
                        }
                        _ => None,
                    })
                    .collect::<Vec<_>>()
            })
            .collect();
    match declared.as_slice() {
        [id] => Some(id.clone()),
        _ => None,
    }
}

/// The entries `tokens`, an `entries!`'s, lists beneath, `=> beneath:
/// [krate::path::NAME, ..]`: each by its static's name, its path and the
/// line of its name; a path of one segment is no crate's, and unread.
fn beneath(tokens: &[proc_macro2::TokenTree]) -> Vec<Entry> {
    use proc_macro2::TokenTree::{Group, Ident, Punct};
    let mut listed = Vec::new();
    for window in tokens.windows(5) {
        let [
            Punct(equals),
            Punct(arrow),
            Ident(word),
            Punct(colon),
            Group(listed_paths),
        ] = window
        else {
            continue;
        };
        if equals.as_char() != '='
            || arrow.as_char() != '>'
            || word != "beneath"
            || colon.as_char() != ':'
            || listed_paths.delimiter() != proc_macro2::Delimiter::Bracket
        {
            continue;
        }
        let inner: Vec<proc_macro2::TokenTree> = listed_paths.stream().into_iter().collect();
        for path in inner.split(|token| matches!(token, Punct(comma) if comma.as_char() == ',')) {
            let segments: Vec<&proc_macro2::Ident> = path
                .iter()
                .filter_map(|token| match token {
                    Ident(segment) => Some(segment),
                    _ => None,
                })
                .collect();
            let (Some(first), Some(last)) = (segments.first(), segments.last()) else {
                continue;
            };
            let written: String = path.iter().map(ToString::to_string).collect();
            listed.push(Entry {
                name: last.to_string(),
                id: if segments.len() > 1 {
                    Identifier::Beneath {
                        krate: first.to_string(),
                        path: written,
                    }
                } else {
                    Identifier::Unread
                },
                line: syntax::place(last.span()).0,
            });
        }
    }
    listed
}

/// The string `constant` is declared as at the top of a file of the `src/`
/// of the crate whose directory is `directory` in `tree`, `const CONSTANT:
/// &str = "id";` -- where exactly one file declares it so: None where none
/// does, or the crate's sources are no Rust, which the compiler refuses,
/// and where two do, which leaves the path unsettled to the rule.
fn constant(tree: &Tree, directory: &str, constant: &str) -> Option<String> {
    let place = format!("{directory}/src/");
    let declared: Vec<String> = tree
        .under(&[place.as_str()])
        .filter(|(path, _)| syntax::is_rust(path))
        .filter_map(|(path, bytes)| syntax::read(path, bytes, ID).ok())
        .flat_map(|file| {
            file.items
                .iter()
                .filter_map(|item| match item {
                    syn::Item::Const(declared) if declared.ident == constant => {
                        match &*declared.expr {
                            syn::Expr::Lit(syn::ExprLit {
                                lit: syn::Lit::Str(id),
                                ..
                            }) => Some(id.value()),
                            _ => None,
                        }
                    }
                    _ => None,
                })
                .collect::<Vec<_>>()
        })
        .collect();
    match declared.as_slice() {
        [id] => Some(id.clone()),
        _ => None,
    }
}

/// The entries of the catalogue `file`: each `NAME = ` among the tokens of
/// its `entries!`, its identifier `"id"`, `krate::CONSTANT` or what the
/// rule cannot read.
fn entries(file: &syn::File) -> Vec<Entry> {
    use proc_macro2::TokenTree::{Ident, Literal, Punct};
    let mut entries = Vec::new();
    for item in &file.items {
        let syn::Item::Macro(invocation) = item else {
            continue;
        };
        if !invocation.mac.path.is_ident("entries") {
            continue;
        }
        let tokens: Vec<proc_macro2::TokenTree> =
            invocation.mac.tokens.clone().into_iter().collect();
        for (at, window) in tokens.windows(3).enumerate() {
            let [Ident(name), Punct(equals), value] = window else {
                continue;
            };
            if equals.as_char() != '=' {
                continue;
            }
            // A constant is a path of two segments, the entry's next field
            // after it.
            let id = match (value, tokens.get(at + 3..at + 7)) {
                (Literal(literal), _) => match syn::Lit::new(literal.clone()) {
                    syn::Lit::Str(id) => Identifier::Written(id.value()),
                    _ => Identifier::Unread,
                },
                (
                    Ident(krate),
                    Some([Punct(first), Punct(second), Ident(constant), Punct(comma)]),
                ) if first.as_char() == ':'
                    && second.as_char() == ':'
                    && comma.as_char() == ',' =>
                {
                    Identifier::Constant {
                        krate: krate.to_string(),
                        constant: constant.to_string(),
                    }
                }
                _ => Identifier::Unread,
            };
            entries.push(Entry {
                name: name.to_string(),
                id,
                line: syntax::place(name.span()).0,
            });
        }
        entries.extend(beneath(&tokens));
    }
    entries
}

/// How many lines of the crates' sources -- every `*.rs` under a crate's
/// `src/` -- each of `names` is on, as a word.
fn lines_naming<'a>(tree: &Tree, names: &BTreeSet<&'a str>) -> BTreeMap<&'a str, usize> {
    // Each name's count, and the last line counted for it.
    let mut counts: BTreeMap<&str, (usize, usize)> =
        names.iter().map(|name| (*name, (0, usize::MAX))).collect();
    let sources = tree.under(&["crates/"]).filter(|(path, _)| {
        crate::domains::in_crate(path).is_some_and(|krate| krate.within.starts_with("src/"))
            && syntax::is_rust(path)
    });
    // A name is a run of ASCII word characters with no word character on
    // either side; a line, each file's first included, has its own number.
    let is_word = |character: char| character.is_alphanumeric() || character == '_';
    // The bytes a name starts with: a run that starts otherwise is looked
    // up in no table.
    let mut first = [false; 256];
    for name in names {
        first[usize::from(name.as_bytes().first().copied().unwrap_or(0))] = true;
    }
    let mut number = 0_usize;
    for (_, bytes) in sources {
        let text = String::from_utf8_lossy(bytes);
        let bytes = text.as_bytes();
        number += 1;
        let mut at = 0;
        while at < bytes.len() {
            if bytes[at] == b'\n' {
                number += 1;
            }
            if !(bytes[at].is_ascii_alphanumeric() || bytes[at] == b'_') {
                at += 1;
                continue;
            }
            let start = at;
            while bytes
                .get(at)
                .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
            {
                at += 1;
            }
            let joined = || {
                text[..start].chars().next_back().is_some_and(is_word)
                    || text[at..].chars().next().is_some_and(is_word)
            };
            if first[usize::from(bytes[start])]
                && !joined()
                && let Some((count, last)) = counts.get_mut(&text[start..at])
                && *last != number
            {
                *count += 1;
                *last = number;
            }
        }
    }
    names
        .iter()
        .map(|name| (*name, counts.get(name).map_or(0, |(count, _)| *count)))
        .collect()
}

/// Each of `entries` by its identifier, a crate's constant read where it is
/// declared ([`constant`]): its name, its identifier and its line; one the
/// rule cannot settle is a finding in `findings`.
fn identified<'a>(
    tree: &Tree,
    entries: &'a [Entry],
    findings: &mut Vec<Finding>,
) -> Vec<(&'a str, String, usize)> {
    let mut identified = Vec::new();
    // Each crate's directory by its folder's name, as its files say it.
    let directories: BTreeMap<&str, &str> = tree
        .under(&["crates/"])
        .filter_map(|(path, _)| crate::domains::in_crate(path))
        .map(|krate| (krate.folder, krate.directory))
        .collect();
    for Entry { name, id, line } in entries {
        let unsettled = match id {
            Identifier::Written(id) => {
                identified.push((name.as_str(), id.clone(), *line));
                continue;
            }
            Identifier::Constant {
                krate,
                constant: declared,
            } => {
                let folder = krate.replace('_', "-");
                let directory = directories.get(folder.as_str());
                match directory.and_then(|directory| constant(tree, directory, declared)) {
                    Some(id) => {
                        identified.push((name.as_str(), id, *line));
                        continue;
                    }
                    None => format!(
                        "warning {name}'s identifier, `{krate}::{declared}`, is not one string \
                         constant of a file of {}",
                        directory.map_or_else(
                            || format!("{folder}'s src/, a crate the tree does not hold"),
                            |directory| format!("{directory}/src/")
                        )
                    ),
                }
            }
            Identifier::Beneath { krate, path } => {
                let folder = krate.replace('_', "-");
                match directories
                    .get(folder.as_str())
                    .and_then(|directory| declared_beneath(tree, directory, name))
                {
                    Some(id) => {
                        identified.push((name.as_str(), id, *line));
                        continue;
                    }
                    None => format!(
                        "warning `{path}`, listed beneath, is not one `static {name}` of an \
                         entry with its `id` in a file of {folder}'s src/"
                    ),
                }
            }
            Identifier::Unread => format!(
                "warning {name}'s identifier is neither a string nor a crate's constant, \
                 `krate::CONSTANT`"
            ),
        };
        findings.push(Finding {
            path: CATALOGUE.to_owned(),
            line: *line,
            column: 0,
            rule: ID,
            message: unsettled,
        });
    }
    identified
}

/// The rule's check.
fn check(tree: &Tree) -> Vec<Finding> {
    let finding = |path: &str, line: usize, message: String| Finding {
        path: path.to_owned(),
        line,
        column: 0,
        rule: ID,
        message,
    };
    let Some(bytes) = tree.file(CATALOGUE) else {
        return vec![finding(
            CATALOGUE,
            0,
            "is gone, and with it the warnings catalogue".to_owned(),
        )];
    };
    let entries = match syntax::read(CATALOGUE, bytes, ID) {
        Ok(file) => entries(&file),
        Err(refused) => return vec![refused],
    };
    if entries.is_empty() {
        return vec![finding(
            CATALOGUE,
            0,
            "holds no entry the rule can read, a `NAME = \"id\"` of its `entries!`".to_owned(),
        )];
    }
    let mut findings = Vec::new();
    let index = tree
        .file(INDEX)
        .map(|bytes| read(&String::from_utf8_lossy(bytes)));
    if index.is_none() {
        findings.push(missing(INDEX, "the warnings catalogue's check", ID));
    }
    let names: BTreeSet<&str> = entries.iter().map(|entry| entry.name.as_str()).collect();
    let raised = lines_naming(tree, &names);
    let identified = identified(tree, &entries, &mut findings);
    // The entries declared beneath: their declaration and their listing are
    // two lines, a third is code that raises them.
    let listed_beneath: BTreeSet<&str> = entries
        .iter()
        .filter(|entry| matches!(entry.id, Identifier::Beneath { .. }))
        .map(|entry| entry.name.as_str())
        .collect();
    for (name, id, line) in &identified {
        if tree.file(&format!("{PAGES}{id}.md")).is_none() {
            findings.push(finding(
                CATALOGUE,
                *line,
                format!("warning \"{id}\" has no page at {PAGES}{id}.md"),
            ));
        } else if index
            .as_ref()
            .is_some_and(|index| !index.links_to(&format!("{id}.md")))
        {
            findings.push(finding(INDEX, 0, format!("does not list \"{id}\"")));
        }
        // Its declaration is one line; a second is code that raises it.
        let unraised = if listed_beneath.contains(name) { 3 } else { 2 };
        if raised.get(name).copied().unwrap_or(0) < unraised {
            findings.push(finding(
                CATALOGUE,
                *line,
                format!("warning \"{id}\" is in the catalogue and nothing raises it"),
            ));
        }
    }
    let ids: BTreeSet<&str> = identified.iter().map(|(_, id, _)| id.as_str()).collect();
    for (path, _) in tree.under(&[PAGES]) {
        let Some(id) = path
            .strip_prefix(PAGES)
            .and_then(|name| name.strip_suffix(".md"))
            .filter(|id| !id.contains('/') && *id != "README")
        else {
            continue;
        };
        if !ids.contains(id) {
            findings.push(finding(
                path,
                0,
                "is a page about no warning in the catalogue".to_owned(),
            ));
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::{Entry, Identifier, RULE, entries};

    #[test]
    fn every_breaker_is_found_for_what_it_breaks() {
        // One breaker per kind of finding; the oracle is the shell's
        // check's wording.
        let found: Vec<Vec<String>> = RULE
            .breakers
            .iter()
            .map(|case| {
                (RULE.check)(&case.tree())
                    .iter()
                    .map(|finding| format!("{}:{} {}", finding.path, finding.line, finding.message))
                    .collect()
            })
            .collect();
        let catalogue = "crates/atomos-config/src/warnings.rs";
        assert_eq!(
            found,
            [
                vec![format!("{catalogue}:2 warning \"a\" has no page at docs/warnings/a.md")],
                vec!["docs/warnings/README.md:0 does not list \"a\"".to_owned()],
                vec![format!("{catalogue}:2 warning \"a\" is in the catalogue and nothing raises it")],
                vec!["docs/warnings/b.md:0 is a page about no warning in the catalogue".to_owned()],
                vec![format!(
                    "{catalogue}:2 warning A's identifier, `atomos_b::A`, is not one string \
                     constant of a file of crates/atomos-b/src/"
                )],
                vec![
                    format!(
                        "{catalogue}:2 warning A's identifier, `atomos_b::A`, is not one string \
                         constant of a file of crates/atomos-b/src/"
                    ),
                    "docs/warnings/a.md:0 is a page about no warning in the catalogue".to_owned(),
                    "docs/warnings/b.md:0 is a page about no warning in the catalogue".to_owned(),
                ],
                vec![format!(
                    "{catalogue}:2 warning A's identifier, `atomos_c::A`, is not one string \
                     constant of a file of atomos-c's src/, a crate the tree does not hold"
                )],
                vec![format!(
                    "{catalogue}:2 warning A's identifier is neither a string nor a crate's \
                     constant, `krate::CONSTANT`"
                )],
                vec![format!(
                    "{catalogue}:3 warning `atomos_b::c::B`, listed beneath, is not one `static \
                     B` of an entry with its `id` in a file of atomos-b's src/"
                )],
                vec![format!("{catalogue}:3 warning \"b\" is in the catalogue and nothing raises it")],
                vec![format!("{catalogue}:0 is gone, and with it the warnings catalogue")],
                vec![format!(
                    "{catalogue}:0 holds no entry the rule can read, a `NAME = \"id\"` of its `entries!`"
                )],
                vec![format!(
                    "{catalogue}:0 is no Rust the rule can read (line 1, column 10: cannot parse \
                     string into token stream; the compiler refuses it too)"
                )],
                vec![
                    "docs/warnings/README.md:0 is not there, and the warnings catalogue's check reads \
                     it: a check with nothing to read holds nothing"
                        .to_owned()
                ],
            ]
        );
    }

    #[test]
    fn an_entry_is_a_name_and_a_string_or_a_crate_s_constant_of_the_entries_macro_alone() {
        // Partition of the tokens: another macro's pair, a name followed by
        // no `=`; an entry by its string, one by a crate's constant, and
        // ones whose identifier is neither -- a literal of no string, a path
        // of one segment or of three, a path joined by no `::`.
        let file = syn::parse_file(
            "other! { X = \"x\", S; }\nentries! { N = 1, S; M: \"m\", S; E = \"e\", S; P = q, S; \
             Q = a::b::c, S; R = a:b, S; K = atomos_b::C, S; }\n",
        )
        .expect("Rust");
        let unread = |name: &str| Entry {
            name: name.to_owned(),
            id: Identifier::Unread,
            line: 2,
        };
        assert_eq!(
            entries(&file),
            [
                unread("N"),
                Entry {
                    name: "E".to_owned(),
                    id: Identifier::Written("e".to_owned()),
                    line: 2,
                },
                unread("P"),
                unread("Q"),
                unread("R"),
                Entry {
                    name: "K".to_owned(),
                    id: Identifier::Constant {
                        krate: "atomos_b".to_owned(),
                        constant: "C".to_owned(),
                    },
                    line: 2,
                },
            ]
        );
    }

    #[test]
    fn an_entry_listed_beneath_is_a_crate_s_path_after_the_others() {
        // Partition of a `=> beneath: [..]`: a path of a crate, one of a
        // single segment (no crate's), a trailing comma; and a list led by
        // another word, which lists nothing.
        let file = syn::parse_file(
            "entries! {\n    E = \"e\", S;\n    => beneath: [atomos_b::c::B, D,];\n    => \
             other: [atomos_b::F];\n}\n",
        )
        .expect("Rust");
        assert_eq!(
            entries(&file),
            [
                Entry {
                    name: "E".to_owned(),
                    id: Identifier::Written("e".to_owned()),
                    line: 2,
                },
                Entry {
                    name: "B".to_owned(),
                    id: Identifier::Beneath {
                        krate: "atomos_b".to_owned(),
                        path: "atomos_b::c::B".to_owned(),
                    },
                    line: 3,
                },
                Entry {
                    name: "D".to_owned(),
                    id: Identifier::Unread,
                    line: 3,
                },
            ]
        );
    }
}
