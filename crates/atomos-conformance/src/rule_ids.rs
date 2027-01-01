// SPDX-License-Identifier: Apache-2.0

//! The rules' ids as the books and the code cite them (C-RULES-1): every id
//! of a rule that is cited names a rule a book defines, and every book
//! defines each of its ids once, in its own form.
//!
//! A rule of CONTRIBUTING (`C-<TOPIC>-<n>`) or of the configuration's
//! rulebook (`S-<TOPIC>-<n>`) is named by its id (decision 0279, section 1).
//! The ids that exist are those the books of the registry define, each in
//! its book's form, read by the books' one reader
//! ([`crate::registry::books`]), and those withdrawn from them
//! ([`crate::registry::tables::WITHDRAWN`]), which stay named. A
//! definition the reader does not take -- an id defined twice, one out of
//! the grammar, a rule of the configuration's rulebook without its id -- is
//! a finding of this rule where it is written.
//!
//! The rule reads, as cited, every such id written in CONTRIBUTING, in a
//! page of `docs/` -- the decisions' records aside, which keep the words
//! they were accepted with, examples among them -- in a list of `ci/`, and
//! in the Rust of `crates/` and `fuzz/targets/` outside the tests: its
//! comments, its strings and the messages its findings say. A test is a
//! file under a `tests/` directory, or what follows a file's
//! `#[cfg(test)] mod tests`, its last item (§5d rule 29); a test names the
//! made-up ids its own cases need, as this rule's own file and the
//! registry's contract's do. An id is
//! a whole word: `C-UDA-1.0`, a licence's name, is none.
//!
//! An id cited that no book defines is a finding where it is written: so
//! two lanes that choose one id for two rules meet here, where their books
//! are joined, and no number is claimed beforehand.

use std::collections::BTreeSet;

use crate::registry::{books, tables};
use crate::syntax::{has_extension, is_rust};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-RULES-1";

/// The decisions' records, which keep the words they were accepted with.
const RECORDS: &str = "docs/decisions/";

/// This rule's own file and the registry's contract's, whose cases name
/// made-up ids as the data the rules look for, and which are passed.
const OWN: &[&str] = &[
    "crates/atomos-conformance/src/registry/contract.rs",
    "crates/atomos-conformance/src/rule_ids.rs",
];

/// The line that opens a file's test module, its last item.
const TESTS: &str = "#[cfg(test)]";

/// The books whose ids the rule reads: CONTRIBUTING's and the
/// configuration's rulebook's.
const BOOKS: &[u8] = b"CS";

/// What the rule reads.
const PLACES: &[&str] = &[
    "CONTRIBUTING.md",
    "ci/",
    "crates/",
    "docs/",
    "fuzz/targets/",
];

/// Whether `byte` may stand in a word beside an id, so that the id is no
/// whole word.
fn joins(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-'
}

/// The ids of CONTRIBUTING's and the configuration rulebook's form in
/// `line`, each with its byte offset.
fn ids(line: &str) -> Vec<(usize, &str)> {
    let bytes = line.as_bytes();
    let mut found = Vec::new();
    let mut start = 0;
    while start + 1 < bytes.len() {
        if BOOKS.contains(&bytes[start])
            && bytes[start + 1] == b'-'
            && (start == 0 || !joins(bytes[start - 1]))
        {
            let mut end = start + 2;
            let topic = end;
            while end < bytes.len() && bytes[end].is_ascii_uppercase() {
                end += 1;
            }
            if end > topic && end < bytes.len() && bytes[end] == b'-' {
                end += 1;
                let ordinal = end;
                while end < bytes.len() && bytes[end].is_ascii_digit() {
                    end += 1;
                }
                let whole = end > ordinal
                    && bytes.get(end).is_none_or(|after| !joins(*after))
                    && !(bytes.get(end) == Some(&b'.')
                        && bytes.get(end + 1).is_some_and(u8::is_ascii_digit));
                if whole {
                    found.push((start, &line[start..end]));
                    start = end;
                    continue;
                }
            }
        }
        start += 1;
    }
    found
}

/// Whether `path` is cited text: CONTRIBUTING, a page of `docs/` but a
/// record's, a list of `ci/`, or Rust of the crates or the fuzz targets
/// outside a `tests/` directory, this rule's own file aside.
fn cites(path: &str) -> bool {
    let markdown = has_extension(path, "md");
    path == "CONTRIBUTING.md"
        || (path.starts_with("docs/") && markdown && !path.starts_with(RECORDS))
        || (path.starts_with("ci/") && has_extension(path, "tsv"))
        || ((path.starts_with("crates/") || path.starts_with("fuzz/targets/"))
            && is_rust(path)
            && !path.contains("/tests/")
            && !OWN.contains(&path))
}

/// The lines of `text` that are cited: a Rust file's up to its test module.
fn cited_lines<'t>(path: &str, text: &'t str) -> impl Iterator<Item = (usize, &'t str)> {
    let rust = is_rust(path);
    let lines: Vec<&str> = text.lines().collect();
    let end = if rust {
        lines
            .windows(2)
            .position(|pair| pair[0].trim() == TESTS && pair[1].trim() == "mod tests {")
            .unwrap_or(lines.len())
    } else {
        lines.len()
    };
    lines.into_iter().take(end).enumerate()
}

/// A finding of the rule.
fn finding(path: &str, line: usize, column: usize, message: String) -> Finding {
    Finding {
        path: path.to_owned(),
        line,
        column,
        rule: ID,
        message,
    }
}

/// Every id cited that names no rule, and every definition of a book the
/// books' reader does not take.
fn check(tree: &Tree) -> Vec<Finding> {
    let defined = books::defined(tree);
    let withdrawn: BTreeSet<String> = tables::withdrawn(tree)
        .into_iter()
        .map(|row| row.id)
        .collect();
    let mut findings = defined.findings(ID);
    for (path, bytes) in tree.under(PLACES).filter(|(path, _)| cites(path)) {
        let text = String::from_utf8_lossy(bytes);
        for (index, line) in cited_lines(path, &text) {
            for (offset, id) in ids(line) {
                if !defined.ids.contains_key(id) && !withdrawn.contains(id) {
                    findings.push(finding(
                        path,
                        index + 1,
                        offset + 1,
                        format!(
                            "{id} is no rule's id: no book of the registry defines it and none \
                             withdrew it -- name the rule by its id, or give the rule its id \
                             beside it in its book"
                        ),
                    ));
                }
            }
        }
    }
    findings
}

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "every id of CONTRIBUTING's or the configuration rulebook's form that is cited names \
            a rule a book of the registry defines or withdrew, and every book defines each of its \
            ids once, in its own form",
    verifies: &["REQ-CI-608", "C-RULES-5"],
    // Positive (decision 0279): every cited id is a rule's, every rule of a
    // numbered book carries one.
    class: Class::Positive,
    set: Set::Lint,
    // The tree's: an id cited in one file is judged by the registry and the books.
    reach: Reach::Tree,
    places: PLACES,
    reads: Reads::Text,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "an id no rule has, in the rulebook",
            files: &[("CONTRIBUTING.md", "A rule, as C-NOWHERE-1 says.\n")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "CONTRIBUTING.md",
                line: 1,
                says: "C-NOWHERE-1 is no rule's id",
            }]),
        },
        Breaker {
            name: "an id no rule has, in a message of the code",
            files: &[(
                "crates/a/src/lib.rs",
                "const SAID: &str = \"refused (C-NOWHERE-2)\";\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/a/src/lib.rs",
                line: 1,
                says: "C-NOWHERE-2 is no rule's id",
            }]),
        },
        Breaker {
            name: "an id no rule has, in a list",
            files: &[("ci/a.tsv", "a.rs\tC-NOWHERE-3\n")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/a.tsv",
                line: 1,
                says: "C-NOWHERE-3 is no rule's id",
            }]),
        },
        Breaker {
            name: "an id of the configuration's rulebook it does not define",
            files: &[
                ("docs/schema/rules.md", "- **S-WORD-1. One word.** Text.\n"),
                ("docs/a.md", "As S-WORD-9 says.\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "docs/a.md",
                line: 1,
                says: "S-WORD-9 is no rule's id",
            }]),
        },
        Breaker {
            name: "a rule without an id in a book that numbers its rules",
            files: &[(
                "docs/schema/rules.md",
                "- **S-WORD-1. One word.** Text.\n- **Another rule.** Text.\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "docs/schema/rules.md",
                line: 2,
                says: "is a rule of a book that numbers its rules, and opens with no id",
            }]),
        },
        Breaker {
            name: "one id at two rules of a book that numbers its rules",
            files: &[(
                "docs/schema/rules.md",
                "- **S-WORD-1. One word.** Text.\n- **S-WORD-1 (N2). Another.** Text.\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "docs/schema/rules.md",
                line: 2,
                says: "defines S-WORD-1, which docs/schema/rules.md:1 defines already",
            }]),
        },
    ]),
    passers: Cases::of(&[
        Case {
            name: "the registry's ids and a numbered book's, cited where the rule reads",
            files: &[
                (
                    "CONTRIBUTING.md",
                    "Rules (C-UNSAFE-1, C-LISTS-1, C-LISTS-2, C-COMPOSITION-8, C-FORM-3, \
                     C-RULES-1).\nHeld by C-UNSAFE-1, C-LISTS-2 and C-COMPOSITION-8; S-WORD-1 \
                     says it, and so does C-GONE-1.\n",
                ),
                (
                    "docs/schema/rules.md",
                    "- **S-WORD-1 (N1). One word.** Text.\n- **S-SHAPE-2.** Text.\n  \
                     - **an indented bullet** is no rule.\n",
                ),
                ("ci/a.tsv", "a.rs\tC-LISTS-1\n"),
                (
                    "ci/rules/withdrawn.tsv",
                    "# kind: data\n# columns:\tid\twhy\nC-GONE-1\tone rule with C-RULES-1\n",
                ),
                (
                    "crates/a/src/lib.rs",
                    "//! Held by C-FORM-3.\n\nconst A: &str = \"(R6.5, C-RULES-1)\";\n\n\
                     #[cfg(test)]\nmod tests {\n    const MADE_UP: &str = \"C-OURS-1\";\n}\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "made-up ids in tests, records and data; a licence's name; a book of no ids",
            files: &[
                (
                    "crates/a/tests/a.rs",
                    "const MADE_UP: &str = \"C-OURS-2\";\n",
                ),
                (
                    "docs/decisions/0001-a.md",
                    "`reason = \"(C-OWN-3)\"`, S-CLASS-3.\n",
                ),
                ("crates/a/data/a.json", "\"C-OURS-3\"\n"),
                (
                    "docs/a.md",
                    "The licence C-UDA-1.0, and XC-A-1, C-A-1B, C-A-1-2.\n",
                ),
                ("docs/schema/rules.md", "- **A rule.** Text.\n"),
            ],
            links: &[],
        },
    ]),
};

#[cfg(test)]
mod tests {
    use super::{cited_lines, cites, ids};

    /// Verifies: REQ-CI-608. Technique: equivalence partitioning over the
    /// id's form and its neighbours. Oracle: specification (decision 0279,
    /// section 1: `<BOOK>-<TOPIC>-<n>`, a whole word).
    #[test]
    fn an_id_is_a_whole_word_of_its_book_s_form() {
        assert_eq!(
            ids("(C-UNSAFE-1, S-WORD-12) and C-A-1."),
            [(1, "C-UNSAFE-1"), (13, "S-WORD-12"), (28, "C-A-1")]
        );
        for line in [
            "C-UDA-1.0",
            "XC-A-1",
            "_C-A-1",
            "-C-A-1",
            "C-A-1B",
            "C-A-1-2",
            "C-A-",
            "C--1",
            "C-a-1",
            "D-A-1",
            "STD-SEC-59",
            "REQ-CI-1",
            "C-",
            "",
        ] {
            assert_eq!(ids(line), [], "{line:?}");
        }
        assert_eq!(ids("C-A-1"), [(0, "C-A-1")]);
        assert_eq!(ids("`C-A-1`"), [(1, "C-A-1")]);
    }

    /// Verifies: REQ-CI-608. Technique: equivalence partitioning over the
    /// tree's places. Oracle: specification (the places the rule reads as
    /// cited, the records and the tests aside).
    #[test]
    fn what_is_cited_is_the_books_the_lists_and_the_code_outside_its_tests() {
        for path in [
            "CONTRIBUTING.md",
            "docs/ci.md",
            "docs/schema/rules.md",
            "ci/a.tsv",
            "crates/a/src/lib.rs",
            "crates/a/build.rs",
            "fuzz/targets/a.rs",
        ] {
            assert!(cites(path), "{path}");
        }
        for path in [
            "docs/decisions/0264-a.md",
            "docs/a.txt",
            "ci/a.py",
            "crates/a/tests/a.rs",
            "crates/a/src/tests/a.rs",
            "crates/a/data/a.json",
            "fuzz/corpus/a/1",
            "README.md",
            "crates/atomos-conformance/src/rule_ids.rs",
        ] {
            assert!(!cites(path), "{path}");
        }
        let text = "a\n#[cfg(test)]\nfn f() {}\n#[cfg(test)]\nmod tests {\nb\n}\n";
        assert_eq!(
            cited_lines("crates/a/src/lib.rs", text)
                .map(|(index, _)| index)
                .collect::<Vec<_>>(),
            [0, 1, 2]
        );
        assert_eq!(cited_lines("docs/a.md", text).count(), 7);
    }
}
