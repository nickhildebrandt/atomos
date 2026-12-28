// SPDX-License-Identifier: Apache-2.0

//! §6a and decision 0042: every entry of the catalogue is raised by code --
//! an entry nothing raises is a page about nothing. Its page is written
//! from the entry by the catalogue's one writer, `atomos_catalogue::page`,
//! and held to it by `atomos-config`'s `tests/pages.rs`: an entry has its
//! page, and a page its entry, by construction.
//!
//! The catalogue, the files of `crates/atomos-config/src/warnings/`, is read
//! as the compiler reads it: its entries are the `NAME = "id"` of each
//! file's `entries!`, or `NAME = krate::CONSTANT`, where a program that does
//! not reach the configuration names the entry too and the identifier is
//! that crate's string constant -- a `const CONSTANT: &str = "id"` of a file
//! of its `src/`, read as the compiler reads it. Each entry's constant is
//! named on a line of some crate's `src/` besides the line that declares
//! it. That a test names it raises nothing, and a name in a comment is
//! counted all the same: the count is of the lines a name is on, as the
//! shell's check counted them, not of calls. The catalogue's own tests hold
//! the identifiers' form; that no warning is logged where it happens is a
//! construction of the lints, not a reading of the text.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::syntax;
use crate::{Case, Class, Finding, Reach, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-WARNINGS-1";

/// The catalogue: every file of its module.
pub(super) const CATALOGUE: &str = "crates/atomos-config/src/warnings/";

/// The catalogue's file that every breaker and passer writes its entries
/// into.
const SECURITY: &str = "crates/atomos-config/src/warnings/security.rs";

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    paragraph: "\u{a7}6a",
    holds: "every entry of the warnings' catalogue is raised by code",
    // The catalogue matched to the code.
    class: Class::Positive,
    set: Set::Docs,
    reach: Reach::Tree,
    // The catalogue's directory among them: a catalogue gone is said of it.
    places: &["crates/", CATALOGUE],
    check,
    breakers: &[
        Case {
            name: "an entry nothing raises",
            files: &[
                (
                    SECURITY,
                    "entries! {\n    S;\n    A = \"a\", S, H, C, None, \"t\", says: \"s\";\n}\n",
                ),
                ("crates/atomos-cli/tests/a.rs", "fn f() { A; }\n"),
                ("crates/atomos-cli/src/main.rs", "fn f() { AB; B_A; }\n"),
            ],
            links: &[],
        },
        Case {
            name: "an entry whose constant its crate does not declare as a string",
            files: &[
                (
                    SECURITY,
                    "entries! {\n    S;\n    A = atomos_b::A, S, H, C, None, \"t\";\n}\n",
                ),
                (
                    "crates/atomos-b/src/lib.rs",
                    "pub const A: u8 = 1;\npub const B: &str = \"a\";\n",
                ),
                ("crates/atomos-cli/src/main.rs", "fn f() { A; }\n"),
            ],
            links: &[],
        },
        Case {
            name: "an entry whose constant two files of its crate declare",
            files: &[
                (
                    SECURITY,
                    "entries! {\n    S;\n    A = atomos_b::A, S, H, C, None, \"t\";\n}\n",
                ),
                ("crates/atomos-b/src/lib.rs", "pub const A: &str = \"a\";\n"),
                ("crates/atomos-b/src/c.rs", "pub const A: &str = \"b\";\n"),
                ("crates/atomos-cli/src/main.rs", "fn f() { A; }\n"),
            ],
            links: &[],
        },
        Case {
            name: "an entry whose constant's crate the tree does not hold",
            files: &[
                (
                    SECURITY,
                    "entries! {\n    S;\n    A = atomos_c::A, S, H, C, None, \"t\";\n}\n",
                ),
                ("crates/atomos-cli/src/main.rs", "fn f() { A; }\n"),
            ],
            links: &[],
        },
        Case {
            name: "an entry whose identifier is neither a string nor a crate's constant",
            files: &[
                (
                    SECURITY,
                    "entries! {\n    S;\n    A = a::b::C, S, H, C, None, \"t\";\n}\n",
                ),
                ("crates/atomos-cli/src/main.rs", "fn f() { A; }\n"),
            ],
            links: &[],
        },
        Case {
            name: "the catalogue gone",
            files: &[("crates/atomos-cli/src/main.rs", "fn f() {}\n")],
            links: &[],
        },
        Case {
            name: "a catalogue whose entries the rule cannot read",
            files: &[(SECURITY, "pub static A: Entry = entry(\"a\");\n")],
            links: &[],
        },
        Case {
            name: "a catalogue that is no Rust",
            files: &[(SECURITY, "entries! {")],
            links: &[],
        },
    ],
    passers: &[
        Case {
            name: "two entries of two files of the catalogue, each raised",
            files: &[
                (
                    SECURITY,
                    "entries! {\n    S;\n    /// A.\n    A_B = \"a-b\", S, H, C, Some(\"x = \\\"y\\\"\"), \
                     \"t\", says: \"s\";\n}\nfn f() { C; }\n",
                ),
                (
                    "crates/atomos-config/src/warnings/run.rs",
                    "entries! {\n    R;\n    C = \"c\", S, H, C, None, \"t\", says: \"s\";\n}\n",
                ),
                ("crates/atomos-cli/src/main.rs", "fn f() { A_B; }\n"),
            ],
            links: &[],
        },
        Case {
            name: "an entry whose identifier is a crate's constant, declared in a module of it",
            files: &[
                (
                    SECURITY,
                    "entries! {\n    S;\n    A = atomos_b::A, S, H, C, Some(\"n\"), \"t\";\n}\n",
                ),
                ("crates/atomos-b/src/lib.rs", "mod c;\npub use c::A;\n"),
                ("crates/atomos-b/src/c.rs", "pub const A: &str = \"a-b\";\n"),
                ("crates/atomos-cli/src/main.rs", "fn f() { A; }\n"),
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
    /// Its identifier.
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
    /// Neither: what the rule cannot hold to a page.
    Unread,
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
    }
    entries
}

/// How many lines of the crates' sources -- every `*.rs` under a crate's
/// `src/` -- each of `names` is on, as a word.
fn lines_naming<'a>(tree: &Tree, names: &BTreeSet<&'a str>) -> BTreeMap<&'a str, usize> {
    // Each name's count, and the last line counted for it.
    let mut counts: HashMap<&str, (usize, usize)> =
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

/// Each of `entries`, of the catalogue's file `path`, by its identifier, a
/// crate's constant read where it is declared ([`constant`]): its name, its
/// identifier and its line; one the rule cannot settle is a finding in
/// `findings`.
fn identified<'a>(
    tree: &Tree,
    path: &str,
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
            Identifier::Unread => format!(
                "warning {name}'s identifier is neither a string nor a crate's constant, \
                 `krate::CONSTANT`"
            ),
        };
        findings.push(Finding {
            path: path.to_owned(),
            line: *line,
            column: 0,
            rule: ID,
            message: unsettled,
        });
    }
    identified
}

/// The catalogue's files in `tree` that declare entries, each with them:
/// every file of [`CATALOGUE`] whose Rust holds an `entries!`, in the
/// order of their paths; a file that is no Rust is a finding in `findings`.
fn files<'t>(tree: &'t Tree, findings: &mut Vec<Finding>) -> Vec<(&'t str, Vec<Entry>)> {
    tree.under(&[CATALOGUE])
        .filter(|(path, _)| syntax::is_rust(path))
        .filter_map(|(path, bytes)| match syntax::read(path, bytes, ID) {
            Ok(file) => Some((path, entries(&file))),
            Err(refused) => {
                findings.push(refused);
                None
            }
        })
        .filter(|(_, entries)| !entries.is_empty())
        .collect()
}

/// The identifiers of the catalogue's entries in `tree`, each as the rule
/// reads it: where C-WARNINGS-2 holds them, the runtime entries' and the
/// journal's messages' beside them, as one space.
pub(super) fn identifiers(tree: &Tree) -> Vec<String> {
    files(tree, &mut Vec::new())
        .iter()
        .flat_map(|(path, entries)| identified(tree, path, entries, &mut Vec::new()))
        .map(|(_, id, _)| id)
        .collect()
}

/// The rule's check.
fn check(tree: &Tree) -> Vec<Finding> {
    let mut findings = Vec::new();
    let files = files(tree, &mut findings);
    if files.is_empty() && findings.is_empty() {
        findings.push(Finding {
            path: CATALOGUE.to_owned(),
            line: 0,
            column: 0,
            rule: ID,
            message: "holds no entry the rule can read, a `NAME = \"id\"` of an `entries!`: the \
                      warnings catalogue is gone"
                .to_owned(),
        });
        return findings;
    }
    let names: BTreeSet<&str> = files
        .iter()
        .flat_map(|(_, entries)| entries.iter().map(|entry| entry.name.as_str()))
        .collect();
    let raised = lines_naming(tree, &names);
    for (path, entries) in &files {
        for (name, id, line) in identified(tree, path, entries, &mut findings) {
            // Its declaration is one line; a second is code that raises it.
            if raised.get(name).copied().unwrap_or(0) < 2 {
                findings.push(Finding {
                    path: (*path).to_owned(),
                    line,
                    column: 0,
                    rule: ID,
                    message: format!("warning \"{id}\" is in the catalogue and nothing raises it"),
                });
            }
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::{Entry, Identifier, RULE, entries};

    #[test]
    fn every_breaker_is_found_for_what_it_breaks() {
        // One breaker per kind of finding; the oracle is the rule's
        // statement, each finding at the file and line it names.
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
        let catalogue = "crates/atomos-config/src/warnings/security.rs";
        assert_eq!(
            found,
            [
                vec![format!(
                    "{catalogue}:3 warning \"a\" is in the catalogue and nothing raises it"
                )],
                vec![format!(
                    "{catalogue}:3 warning A's identifier, `atomos_b::A`, is not one string \
                     constant of a file of crates/atomos-b/src/"
                )],
                vec![format!(
                    "{catalogue}:3 warning A's identifier, `atomos_b::A`, is not one string \
                     constant of a file of crates/atomos-b/src/"
                )],
                vec![format!(
                    "{catalogue}:3 warning A's identifier, `atomos_c::A`, is not one string \
                     constant of a file of atomos-c's src/, a crate the tree does not hold"
                )],
                vec![format!(
                    "{catalogue}:3 warning A's identifier is neither a string nor a crate's \
                     constant, `krate::CONSTANT`"
                )],
                vec![
                    "crates/atomos-config/src/warnings/:0 holds no entry the rule can read, a \
                     `NAME = \"id\"` of an `entries!`: the warnings catalogue is gone"
                        .to_owned()
                ],
                vec![
                    "crates/atomos-config/src/warnings/:0 holds no entry the rule can read, a \
                     `NAME = \"id\"` of an `entries!`: the warnings catalogue is gone"
                        .to_owned()
                ],
                vec![format!(
                    "{catalogue}:0 is no Rust the rule can read (line 1, column 10: cannot parse \
                     string into token stream; the compiler refuses it too)"
                )],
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
}
