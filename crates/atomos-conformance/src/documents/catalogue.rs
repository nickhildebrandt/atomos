// SPDX-License-Identifier: Apache-2.0

//! §6a and decision 0042: every warning is an entry of the catalogue with a
//! page of its own; every page is an entry's; and every entry is raised by
//! code -- an entry nothing raises is a page about nothing.
//!
//! The catalogue, `crates/atomos-config/src/warnings.rs`, is read as the
//! compiler reads it: its entries are the `NAME = "id"` of its `entries!`.
//! Each has its page, `docs/warnings/<id>.md`, which the catalogue's index,
//! `docs/warnings/README.md`, links to; each page under `docs/warnings/` is
//! an entry's; and each entry's constant is named on a line of some crate's
//! `src/` besides the line that declares it. That a test names it raises
//! nothing, and a name in a comment is counted all the same: the count is of
//! the lines a name is on, as the shell's check counted them, not of calls.
//! The catalogue's own tests hold the identifiers' form; that no warning is
//! logged where it happens is a construction of the lints, not a reading of
//! the text.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use super::{missing, read};
use crate::syntax;
use crate::{Case, Class, Finding, Reach, Rule, Set, Tree};

/// The paragraph.
const PARAGRAPH: &str = "\u{a7}6a";

/// The catalogue.
const CATALOGUE: &str = "crates/atomos-config/src/warnings.rs";

/// The directory of the entries' pages.
const PAGES: &str = "docs/warnings/";

/// The index of the pages.
const INDEX: &str = "docs/warnings/README.md";

/// The rule.
pub(crate) const RULE: Rule = Rule {
    paragraph: PARAGRAPH,
    holds: "every entry of the warnings' catalogue has its page, listed in the index, and is raised; \
            every page is an entry's",
    // The catalogue matched to its pages and to the code.
    class: Class::Positive,
    set: Set::Docs,
    reach: Reach::Tree,
    places: &["crates/", PAGES],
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
    passers: &[Case {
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
    }],
};

/// An entry of the catalogue: its constant's name, its identifier and its
/// line.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    /// Its constant's name.
    name: String,
    /// Its identifier, its page's name.
    id: String,
    /// The line it is declared on.
    line: usize,
}

/// The entries of the catalogue `file`: each `NAME = "id"` among the tokens
/// of its `entries!`.
fn entries(file: &syn::File) -> Vec<Entry> {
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
        for window in tokens.windows(3) {
            let [
                proc_macro2::TokenTree::Ident(name),
                proc_macro2::TokenTree::Punct(equals),
                proc_macro2::TokenTree::Literal(literal),
            ] = window
            else {
                continue;
            };
            if equals.as_char() != '=' {
                continue;
            }
            if let syn::Lit::Str(id) = syn::Lit::new(literal.clone()) {
                entries.push(Entry {
                    name: name.to_string(),
                    id: id.value(),
                    line: syntax::place(name.span()).0,
                });
            }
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
        path.strip_prefix("crates/")
            .and_then(|within| within.split_once('/'))
            .is_some_and(|(_, within)| within.starts_with("src/"))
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

/// The rule's check.
fn check(tree: &Tree) -> Vec<Finding> {
    let finding = |path: &str, line: usize, message: String| Finding {
        path: path.to_owned(),
        line,
        column: 0,
        rule: PARAGRAPH,
        message,
    };
    let Some(bytes) = tree.file(CATALOGUE) else {
        return vec![finding(
            CATALOGUE,
            0,
            "is gone, and with it the warnings catalogue".to_owned(),
        )];
    };
    let entries = match syntax::read(CATALOGUE, bytes, PARAGRAPH) {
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
        findings.push(missing(INDEX, "the warnings catalogue's check", PARAGRAPH));
    }
    let names: BTreeSet<&str> = entries.iter().map(|entry| entry.name.as_str()).collect();
    let raised = lines_naming(tree, &names);
    for entry in &entries {
        let Entry { name, id, line } = entry;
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
        if raised.get(name.as_str()).copied().unwrap_or(0) < 2 {
            findings.push(finding(
                CATALOGUE,
                *line,
                format!("warning \"{id}\" is in the catalogue and nothing raises it"),
            ));
        }
    }
    let ids: BTreeSet<&str> = entries.iter().map(|entry| entry.id.as_str()).collect();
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
    use super::{Entry, RULE, entries};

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
    fn an_entry_is_a_name_and_a_string_of_the_entries_macro_alone() {
        // Partition of the tokens: another macro's pair, a pair of no
        // string, a name followed by no `=`, and an entry.
        let file = syn::parse_file(
            "other! { X = \"x\", S; }\nentries! { N = 1, S; M: \"m\", S; E = \"e\", S; }\n",
        )
        .expect("Rust");
        assert_eq!(
            entries(&file),
            [Entry {
                name: "E".to_owned(),
                id: "e".to_owned(),
                line: 2,
            }]
        );
    }
}
