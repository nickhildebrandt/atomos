// SPDX-License-Identifier: Apache-2.0

//! The rules' ids as the books and the code cite them (C-RULES-1): every id
//! of a rule that is cited names a rule, and a book that numbers its rules
//! numbers each, each id once.
//!
//! A rule of CONTRIBUTING (`C-<TOPIC>-<n>`) or of the configuration's
//! rulebook (`S-<TOPIC>-<n>`) is named by its id (decision 0279, section 1).
//! The ids that exist are those of the registry -- the rules this crate
//! holds and the rules a book states that it does not ([`registry::IDS`])
//! -- and those a book that numbers its rules defines: the configuration's
//! rulebook, `docs/schema/rules.md`, writes a rule as a bullet whose bold
//! lead opens with its id, `- **S-WORD-1 (N1). One word ...**`.
//!
//! The rule reads, as cited, every such id written in CONTRIBUTING, in a
//! page of `docs/` -- the decisions' records aside, which keep the words
//! they were accepted with, examples among them -- in a list of `ci/`, and
//! in the Rust of `crates/` and `fuzz/targets/` outside the tests: its
//! comments, its strings and the messages its findings say. A test is a
//! file under a `tests/` directory, or what follows a file's
//! `#[cfg(test)] mod tests`, its last item (§5d rule 29); a test names the
//! made-up ids its own cases need, as this rule's own file does. An id is
//! a whole word: `C-UDA-1.0`, a
//! licence's name, is none.
//!
//! An id cited that no rule has is a finding where it is written. A book
//! that numbers its rules and holds a rule without an id, or one id at two
//! rules, is a finding at that rule: so two lanes that choose one id for
//! two rules meet here, or in the registry when their lists are joined, and
//! no number is claimed beforehand.

use std::collections::{BTreeMap, BTreeSet};

use crate::syntax::{has_extension, is_rust};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Rule, Set, Tree, registry};

/// The rule's id (decision 0279).
const ID: &str = "C-RULES-1";

/// The books that number their rules by the bold lead of each rule's
/// bullet: the configuration's rulebook.
pub(crate) const NUMBERED: &[&str] = &["docs/schema/rules.md"];

/// The decisions' records, which keep the words they were accepted with.
const RECORDS: &str = "docs/decisions/";

/// This rule's own file, whose cases name made-up ids as the data the rule
/// looks for, and which is passed.
const OWN: &str = "crates/atomos-conformance/src/rule_ids.rs";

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
            && path != OWN)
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

/// What a line of a numbered book is.
#[derive(Debug, PartialEq, Eq)]
enum Line<'t> {
    /// A rule, a bullet whose bold lead begins the line, opening with its
    /// id.
    Numbered(&'t str),
    /// A rule whose bold lead opens with no id.
    Unnumbered,
    /// No rule.
    Other,
}

/// What `line` of a numbered book is: a rule is a bullet whose bold lead
/// begins the line, its id the lead's first word.
fn rule_of(line: &str) -> Line<'_> {
    let Some(lead) = line.strip_prefix("- **") else {
        return Line::Other;
    };
    match ids(lead).first() {
        Some((0, id)) => Line::Numbered(id),
        _ => Line::Unnumbered,
    }
}

/// The ids a numbered book defines, each with the line it is first
/// defined at, and the findings of the book: a rule without an id where the
/// book numbers its rules, and an id defined twice.
fn defined(path: &str, text: &str) -> (BTreeMap<String, usize>, Vec<Finding>) {
    let mut ids: BTreeMap<String, usize> = BTreeMap::new();
    let mut unnumbered = Vec::new();
    let mut findings = Vec::new();
    for (index, line) in text.lines().enumerate() {
        match rule_of(line) {
            Line::Numbered(id) => {
                if let Some(first) = ids.get(id) {
                    findings.push(finding(
                        path,
                        index + 1,
                        3,
                        format!(
                            "{id} is the id of the rule at line {first} too: give this rule the \
                             next free id of its topic"
                        ),
                    ));
                } else {
                    ids.insert(id.to_owned(), index + 1);
                }
            }
            Line::Unnumbered => unnumbered.push(index + 1),
            Line::Other => {}
        }
    }
    if !ids.is_empty() {
        findings.extend(unnumbered.into_iter().map(|line| {
            finding(
                path,
                line,
                1,
                "is a rule of a book that numbers its rules, and opens with no id: begin its \
                 bold lead with the next free id of its topic"
                    .to_owned(),
            )
        }));
    }
    (ids, findings)
}

/// The ids the numbered books of `tree` define: what the registry reads of
/// them ([`registry::Books`]).
pub(crate) fn numbered(tree: &Tree) -> BTreeSet<String> {
    NUMBERED
        .iter()
        .filter_map(|book| tree.file(book))
        .flat_map(|bytes| defined("", &String::from_utf8_lossy(bytes)).0.into_keys())
        .collect()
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

/// Every id cited that names no rule, and every numbered book's rule
/// without its one id.
fn check(tree: &Tree) -> Vec<Finding> {
    let mut known: BTreeMap<String, usize> = BTreeMap::new();
    let mut findings = Vec::new();
    for book in NUMBERED {
        if let Some(bytes) = tree.file(book) {
            let (ids, found) = defined(book, &String::from_utf8_lossy(bytes));
            known.extend(ids);
            findings.extend(found);
        }
    }
    for (path, bytes) in tree.under(PLACES).filter(|(path, _)| cites(path)) {
        let text = String::from_utf8_lossy(bytes);
        for (index, line) in cited_lines(path, &text) {
            for (offset, id) in ids(line) {
                if !registry::registered(id) && !known.contains_key(id) {
                    findings.push(finding(
                        path,
                        index + 1,
                        offset + 1,
                        format!(
                            "{id} is no rule's id: no rule of atomos-conformance has it, no \
                             book the registry names states it and no book that numbers its \
                             rules defines it -- name the rule by its id, or give the rule its \
                             id where its book and the registry write it"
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
            a rule of the registry or of a book that numbers its rules, and such a book numbers \
            each of its rules, each id once",
    verifies: &["REQ-CI-608"],
    // Positive (decision 0279): every cited id is a rule's, every rule of a
    // numbered book carries one.
    class: Class::Positive,
    set: Set::Lint,
    // The tree's: an id cited in one file is judged by the registry and the books.
    reach: Reach::Tree,
    places: PLACES,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "an id no rule has, in the rulebook",
            files: &[("CONTRIBUTING.md", "A rule (C-NOWHERE-1).\n")],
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
                says: "S-WORD-1 is the id of the rule at line 1 too",
            }]),
        },
    ]),
    passers: Cases::of(&[
        Case {
            name: "the registry's ids and a numbered book's, cited where the rule reads",
            files: &[
                (
                    "CONTRIBUTING.md",
                    "Held by C-UNSAFE-1, C-LISTS-2 and C-COMPOSITION-8; S-WORD-1 says it.\n",
                ),
                (
                    "docs/schema/rules.md",
                    "- **S-WORD-1 (N1). One word.** Text.\n- **S-SHAPE-2.** Text.\n  \
                     - **an indented bullet** is no rule.\n",
                ),
                ("ci/a.tsv", "a.rs\tC-LISTS-1\n"),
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
    use super::{Line, cited_lines, cites, defined, ids, rule_of};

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

    /// Verifies: REQ-CI-608. Technique: equivalence partitioning over a
    /// numbered book's lines. Oracle: specification (a rule is a bullet
    /// whose bold lead begins the line, its id the lead's first word).
    #[test]
    fn a_numbered_book_s_rule_opens_its_bold_lead_with_its_id() {
        assert_eq!(
            rule_of("- **S-WORD-1 (N1). One.**"),
            Line::Numbered("S-WORD-1")
        );
        assert_eq!(rule_of("- **S-NAME-1.**"), Line::Numbered("S-NAME-1"));
        assert_eq!(rule_of("- **A rule** (S-WORD-1)."), Line::Unnumbered);
        assert_eq!(rule_of("- **S-15. A rule.**"), Line::Unnumbered);
        assert_eq!(rule_of("  - **S-WORD-1. Indented.**"), Line::Other);
        assert_eq!(rule_of("- A plain bullet, S-WORD-1."), Line::Other);
        assert_eq!(rule_of("**S-WORD-1.** A paragraph."), Line::Other);
        let (ids, findings) = defined(
            "docs/schema/rules.md",
            "- **S-A-1. A.**\n- **S-A-2. B.**\n- **S-A-1. C.**\n- **D.**\n",
        );
        assert_eq!(
            ids.into_iter().collect::<Vec<_>>(),
            [("S-A-1".to_owned(), 1), ("S-A-2".to_owned(), 2)]
        );
        assert_eq!(
            findings
                .iter()
                .map(|finding| (finding.line, finding.column, finding.message.as_str()))
                .collect::<Vec<_>>(),
            [
                (
                    3,
                    3,
                    "S-A-1 is the id of the rule at line 1 too: give this rule the next free id \
                     of its topic"
                ),
                (
                    4,
                    1,
                    "is a rule of a book that numbers its rules, and opens with no id: begin its \
                     bold lead with the next free id of its topic"
                ),
            ]
        );
        // A book that numbers none: no rule of it is held to an id.
        assert_eq!(
            defined("docs/schema/rules.md", "- **A.**\n- **B.**\n").1,
            []
        );
    }
}
