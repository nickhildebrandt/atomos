// SPDX-License-Identifier: Apache-2.0

//! §8: the records are level with one another.
//!
//! The project's records -- the decisions and their index, the questions,
//! the measurements, the roadmap and the rulebook's numbered rules -- are
//! read by their numbers: a commit message, a code comment and another
//! record name "decision 0125", "Q-550", "M5.133" or "§5d rule 39", and a
//! reader goes there. Each kind of drift the architecture review of 2026-12-22 found
//! (R3, R5, R6) makes such a name point at nothing or at the wrong thing,
//! and this rule refuses each:
//!
//! - **one id, one row** ([`ids`]): two rows of one index -- the
//!   questions, the decisions', the measurements', the roadmap's
//!   milestones -- under the same id;
//! - **one number, one rule** ([`numbered`]): two rules of one paragraph
//!   of the rulebook under the same number;
//! - **the decisions agree with their index and with one another**
//!   ([`decisions`]): every record's state one of the README's, said first
//!   in its `Status` and by its index row; every relation -- supersedes,
//!   supersedes in part, amends, absorbs -- said by both of its ends; the
//!   state the one the relations a record is the object of make it; the
//!   index's rows in the order of their numbers, one per record;
//! - **the questions' relations are said by both their rows**
//!   ([`questions`]): a row that says a later row supersedes, amends or
//!   withdraws it, or says it does so to an earlier row, has the earlier
//!   row marked as overtaken and the later naming it (the conformance
//!   audit of 2026-12-22, cluster RECORDS: the later answer built, the
//!   earlier still read as in force), an earlier row another lane marks a
//!   debt of `ci/questions-unmarked.tsv` until it does;
//! - **every reference resolves** ([`references`]): a decision named by
//!   its number or linked by its file exists, and a rule named as
//!   `§5d rule N` or `§15.N` is a numbered rule of that paragraph.
//!
//! A document the rule reads that is not there, or is no UTF-8, is a
//! finding of its own (§10: a place a check reads that is not there fails
//! the check), never "nothing to check".

mod decisions;
pub(crate) mod ids;
mod numbered;
mod questions;
mod references;

use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

pub(crate) use decisions::{in_force, out_of_force};

/// The rule's id (decision 0279).
const ID: &str = "C-RECORDS-1";

/// The rulebook.
const RULEBOOK: &str = "CONTRIBUTING.md";

/// The decisions' directory.
const DECISIONS: &str = "docs/decisions/";

/// The decisions' index.
const INDEX: &str = "docs/decisions/README.md";

/// Where the rule reads: the records, and every place of the repository a
/// reference to one is written in.
const PLACES: &[&str] = &[
    ".cargo/",
    ".githooks/",
    "CONTRIBUTING.md",
    "Cargo.toml",
    "README.md",
    "ci/",
    "clippy.toml",
    "crates/",
    "deny.toml",
    "docs/",
    "examples/",
    "fuzz/",
    "manual/",
    "packaging/",
    "rust-toolchain.toml",
    "site/",
];

/// The rule's own source, whose cases name records that are nowhere on
/// purpose: the references in it are its breakers', never the repository's.
const OWN: &str = "crates/atomos-conformance/src/records/";

/// A finding of this rule at `line` of `path`.
fn finding(path: &str, line: usize, message: String) -> Finding {
    Finding {
        path: path.to_owned(),
        line,
        column: 0,
        rule: ID,
        message,
    }
}

/// The text of the document at `path`, or the finding that it is not there
/// or is no UTF-8.
fn document<'a>(tree: &'a Tree, path: &str) -> Result<&'a str, Finding> {
    let bytes = tree.file(path).ok_or_else(|| {
        finding(
            path,
            0,
            "is not there, and the records' rule reads it: a record moved is a rule moved \
             with it (§10)"
                .to_owned(),
        )
    })?;
    std::str::from_utf8(bytes).map_err(|why| {
        finding(
            path,
            0,
            format!("is no UTF-8 ({why}), and the records' rule reads it as text"),
        )
    })
}

/// Each line of `text` outside a fenced block, with its number from one.
fn prose(text: &str) -> impl Iterator<Item = (usize, &str)> {
    let mut fenced = false;
    text.lines().enumerate().filter_map(move |(index, line)| {
        if line.trim_start().starts_with("```") {
            fenced = !fenced;
            return None;
        }
        (!fenced).then_some((index + 1, line))
    })
}

/// The line `offset` of `text` is on, from one.
fn line_of(text: &str, offset: usize) -> usize {
    // The pieces the line ends before `offset` cut it into: one more than
    // their count.
    text.as_bytes()[..offset]
        .split(|byte| *byte == b'\n')
        .count()
}

/// The digits that start `text`, as many as there are.
fn leading_digits(text: &str) -> &str {
    let end = text
        .find(|character: char| !character.is_ascii_digit())
        .unwrap_or(text.len());
    &text[..end]
}

fn check(tree: &Tree) -> Vec<Finding> {
    let mut findings = ids::check(tree);
    findings.extend(numbered::check(tree));
    questions::check(tree, &mut findings);
    let records = decisions::read(tree, &mut findings);
    decisions::check(tree, &records, &mut findings);
    references::check(tree, &records, &mut findings);
    findings
}

/// The records of a tree that keeps the rule, for the passers and the
/// breakers to change one thing of.
const CONTRIBUTING_LEVEL: &str = "# Contributing\n\n## §5d Code\n\n1. **One.**\n2. **Two.**\n\n\
                                  ## §15 Exceptions\n\n1. **The first.**\n2. **Withdrawn.**\n";

/// The index of a tree that keeps the rule.
const INDEX_LEVEL: &str = "# Decisions\n\n## Shape\n\n```markdown\n**Status:** proposed | accepted | \
                           amended | superseded in part | superseded | absorbed | withdrawn\n```\n\n\
                           ## Index\n\n| Document | Decision |\n| --- | --- |\n\
                           | [0001](0001-first.md) | *(superseded by 0002)* The first |\n\
                           | [0002](0002-second.md) | The second |\n";

/// The first decision of a tree that keeps the rule.
const FIRST_LEVEL: &str = "# 0001 -- The first\n\n**Date:** 2026-12-01 · **Status:** superseded \
                           · **Superseded by:** [0002](0002-second.md)\n\n## Context\n";

/// The questions of a tree that keeps the rule.
const QUESTIONS_LEVEL: &str =
    "| Q-1 | a **Superseded 2026-12-01 by Q-2** |\n| Q-2 | b; supersedes Q-1 |\n";

/// The measurements' index of a tree that keeps the rule.
const MEASUREMENTS_LEVEL: &str = "| [0001](0001-a.md) | a |\n";

/// The roadmap of a tree that keeps the rule.
const ROADMAP_LEVEL: &str = "| M0.1 | a |\n";

/// The second decision of a tree that keeps the rule.
const SECOND_LEVEL: &str = "# 0002 -- The second\n\n**Date:** 2026-12-02 · **Status:** accepted · \
                            **Supersedes:** [0001](0001-first.md)\n\nSee decision 0001 and \
                            CONTRIBUTING §5d rule 2, §15.1.\n";

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "the records are level: one id a row of an index, one heading a milestone of the \
            roadmap, one number a rule of a paragraph, \
            the decisions agree with their index and with one another, the questions' relations \
            are said by both their rows, and every reference to a decision or a numbered rule \
            resolves",
    verifies: &["C-RECORDS-2", "C-QUESTIONS-3"],
    // Positive (decision 0279): each id, number, relation and reference
    // names one thing that is there.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::Tree,
    places: PLACES,
    reads: Reads::Text,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "one question's id on two rows",
            files: &[
                (RULEBOOK, CONTRIBUTING_LEVEL),
                (INDEX, INDEX_LEVEL),
                ("docs/decisions/0001-first.md", FIRST_LEVEL),
                ("docs/decisions/0002-second.md", SECOND_LEVEL),
                ("docs/QUESTIONS.md", "| Q-1 | a |\n| Q-1 | b |\n"),
                ("docs/measurements/README.md", MEASUREMENTS_LEVEL),
                ("docs/planning/roadmap.md", ROADMAP_LEVEL),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "docs/QUESTIONS.md",
                line: 2,
                says: "is the id of 2 rows",
            }]),
        },
        Breaker {
            name: "the rulebook gone",
            files: &[
                (INDEX, INDEX_LEVEL),
                ("docs/decisions/0001-first.md", FIRST_LEVEL),
                ("docs/decisions/0002-second.md", SECOND_LEVEL),
                ("docs/QUESTIONS.md", QUESTIONS_LEVEL),
                ("docs/measurements/README.md", MEASUREMENTS_LEVEL),
                ("docs/planning/roadmap.md", ROADMAP_LEVEL),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "CONTRIBUTING.md",
                line: 0,
                says: "is not there, and the records' rule reads it",
            }]),
        },
        Breaker {
            name: "two rules of one paragraph under one number",
            files: &[
                (
                    RULEBOOK,
                    "# Contributing\n\n## §5d Code\n\n1. **One.**\n2. **Two.**\n2. **Again.**\n\n\
                     ## §15 Exceptions\n\n1. **The first.**\n2. **Withdrawn.**\n",
                ),
                (INDEX, INDEX_LEVEL),
                ("docs/decisions/0001-first.md", FIRST_LEVEL),
                ("docs/decisions/0002-second.md", SECOND_LEVEL),
                ("docs/QUESTIONS.md", QUESTIONS_LEVEL),
                ("docs/measurements/README.md", MEASUREMENTS_LEVEL),
                ("docs/planning/roadmap.md", ROADMAP_LEVEL),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "CONTRIBUTING.md",
                line: 7,
                says: "numbers a rule 2 at line 6 too",
            }]),
        },
        Breaker {
            name: "a supersession said by one end alone",
            files: &[
                (RULEBOOK, CONTRIBUTING_LEVEL),
                (INDEX, INDEX_LEVEL),
                ("docs/decisions/0001-first.md", FIRST_LEVEL),
                (
                    "docs/decisions/0002-second.md",
                    "# 0002 -- The second\n\n**Date:** 2026-12-02 · **Status:** accepted\n",
                ),
                ("docs/QUESTIONS.md", QUESTIONS_LEVEL),
                ("docs/measurements/README.md", MEASUREMENTS_LEVEL),
                ("docs/planning/roadmap.md", ROADMAP_LEVEL),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "docs/decisions/0002-second.md",
                line: 3,
                says: "has no Supersedes naming 0001",
            }]),
        },
        Breaker {
            name: "an index row's state not its record's",
            files: &[
                (RULEBOOK, CONTRIBUTING_LEVEL),
                (
                    INDEX,
                    "## Shape\n\n**Status:** proposed | accepted | amended | superseded in part | \
                     superseded | absorbed | withdrawn\n\n## Index\n\n\
                     | [0001](0001-first.md) | The first |\n| [0002](0002-second.md) | The second |\n",
                ),
                ("docs/decisions/0001-first.md", FIRST_LEVEL),
                ("docs/decisions/0002-second.md", SECOND_LEVEL),
                ("docs/QUESTIONS.md", QUESTIONS_LEVEL),
                ("docs/measurements/README.md", MEASUREMENTS_LEVEL),
                ("docs/planning/roadmap.md", ROADMAP_LEVEL),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "docs/decisions/README.md",
                line: 7,
                says: "row says it is accepted, and its record says superseded",
            }]),
        },
        Breaker {
            name: "a decision named that is nowhere",
            files: &[
                (RULEBOOK, CONTRIBUTING_LEVEL),
                (INDEX, INDEX_LEVEL),
                ("docs/decisions/0001-first.md", FIRST_LEVEL),
                ("docs/decisions/0002-second.md", SECOND_LEVEL),
                ("docs/QUESTIONS.md", QUESTIONS_LEVEL),
                ("docs/measurements/README.md", MEASUREMENTS_LEVEL),
                ("docs/planning/roadmap.md", ROADMAP_LEVEL),
                (
                    "crates/atomos-x/src/lib.rs",
                    "//! The daemon's (decision 0215).\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-x/src/lib.rs",
                line: 1,
                says: "names decision 0215, which is no record",
            }]),
        },
        Breaker {
            name: "a rule named that is no rule",
            files: &[
                (RULEBOOK, CONTRIBUTING_LEVEL),
                (INDEX, INDEX_LEVEL),
                ("docs/decisions/0001-first.md", FIRST_LEVEL),
                ("docs/decisions/0002-second.md", SECOND_LEVEL),
                ("docs/QUESTIONS.md", QUESTIONS_LEVEL),
                ("docs/measurements/README.md", MEASUREMENTS_LEVEL),
                ("docs/planning/roadmap.md", ROADMAP_LEVEL),
                ("ci/x.py", "# CONTRIBUTING §5d rule 47\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/x.py",
                line: 1,
                says: "which is no numbered rule of",
            }]),
        },
        Breaker {
            name: "one milestone's heading twice",
            files: &[
                (RULEBOOK, CONTRIBUTING_LEVEL),
                (INDEX, INDEX_LEVEL),
                ("docs/decisions/0001-first.md", FIRST_LEVEL),
                ("docs/decisions/0002-second.md", SECOND_LEVEL),
                ("docs/QUESTIONS.md", QUESTIONS_LEVEL),
                ("docs/measurements/README.md", MEASUREMENTS_LEVEL),
                (
                    "docs/planning/roadmap.md",
                    "## M0 -- A\n| M0.1 | a |\n## M0 -- A\n| M0.2 | b |\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "docs/planning/roadmap.md",
                line: 3,
                says: "the milestone M0 has 2 headings, lines 1, 3",
            }]),
        },
        Breaker {
            name: "a question superseded and not marked",
            files: &[
                (RULEBOOK, CONTRIBUTING_LEVEL),
                (INDEX, INDEX_LEVEL),
                ("docs/decisions/0001-first.md", FIRST_LEVEL),
                ("docs/decisions/0002-second.md", SECOND_LEVEL),
                (
                    "docs/QUESTIONS.md",
                    "| Q-1 | a |\n| Q-2 | b; supersedes Q-1 |\n",
                ),
                ("docs/measurements/README.md", MEASUREMENTS_LEVEL),
                ("docs/planning/roadmap.md", ROADMAP_LEVEL),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "docs/QUESTIONS.md",
                line: 1,
                says: "Q-002 says it supersedes Q-001, and Q-001's row is not marked: mark it where it is overtaken, in bold, naming Q-002 (`**Superseded <date> by Q-002**`, or in",
            }]),
        },
        Breaker {
            name: "a question's supersession its later row does not name",
            files: &[
                (RULEBOOK, CONTRIBUTING_LEVEL),
                (INDEX, INDEX_LEVEL),
                ("docs/decisions/0001-first.md", FIRST_LEVEL),
                ("docs/decisions/0002-second.md", SECOND_LEVEL),
                (
                    "docs/QUESTIONS.md",
                    "| Q-1 | a **Superseded 2026-12-01 by Q-2** |\n| Q-2 | b |\n",
                ),
                ("docs/measurements/README.md", MEASUREMENTS_LEVEL),
                ("docs/planning/roadmap.md", ROADMAP_LEVEL),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "docs/QUESTIONS.md",
                line: 2,
                says: "Q-001 says it is superseded by Q-002, and Q-002's row does not name Q-001: a relation is said by both its rows, the later saying what it supersedes, amends or",
            }]),
        },
        Breaker {
            name: "a question's mark paid and its debt still listed",
            files: &[
                (RULEBOOK, CONTRIBUTING_LEVEL),
                (INDEX, INDEX_LEVEL),
                ("docs/decisions/0001-first.md", FIRST_LEVEL),
                ("docs/decisions/0002-second.md", SECOND_LEVEL),
                ("docs/QUESTIONS.md", QUESTIONS_LEVEL),
                (
                    "ci/questions-unmarked.tsv",
                    "# kind: exceptions\n# columns:\tearlier\tlater\twhy\n\
                     Q-1\tQ-2\tuntil: 2027-01-31\trow: M3.1\tits lane marks it\n",
                ),
                ("docs/measurements/README.md", MEASUREMENTS_LEVEL),
                ("docs/planning/roadmap.md", ROADMAP_LEVEL),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/questions-unmarked.tsv",
                line: 3,
                says: "Q-001 is marked as overtaken by Q-002, or no row of docs/QUESTIONS.md says that relation: the debt is paid, so its row goes (the list only shrinks)",
            }]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "records level with one another",
        files: &[
            (RULEBOOK, CONTRIBUTING_LEVEL),
            (INDEX, INDEX_LEVEL),
            ("docs/decisions/0001-first.md", FIRST_LEVEL),
            ("docs/decisions/0002-second.md", SECOND_LEVEL),
            ("docs/QUESTIONS.md", QUESTIONS_LEVEL),
            ("docs/measurements/README.md", MEASUREMENTS_LEVEL),
            ("docs/planning/roadmap.md", ROADMAP_LEVEL),
            (
                "crates/atomos-x/src/lib.rs",
                "//! As decisions 0001 and 0002 say, and [the second](../../docs/decisions/\
                 0002-second.md); RFC 9110 §15.5.21; §15.2.\n",
            ),
            (
                "crates/atomos-conformance/src/records/mod.rs",
                "// decision 9999, §5d rule 99: the rule's own cases\n",
            ),
        ],
        links: &[],
    }]),
};

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{ID, RULE, document, leading_digits, line_of, prose};
    use crate::Tree;

    /// Text for the documents the rule parses: any characters, or the
    /// ones their grammar turns on -- bold, colons, separators, pipes,
    /// list numbers, `§`, digits, brackets -- with letters of more than one
    /// byte among them.
    fn documentish() -> impl Strategy<Value = String> {
        prop_oneof![
            ".{0,300}",
            "[#*:·|§\u{c4}\u{e9} 0-9a-zA-Z.,;()\\[\\]\\-\n]{0,300}",
        ]
    }

    /// Technique: one breaker for each kind of drift, its finding read
    /// whole. Oracle: CONTRIBUTING §8, "The records are level with one
    /// another", and the decisions' Shape -- what is wrong, where, and what
    /// to do -- for the case the breaker lays.
    #[test]
    fn each_breaker_is_found_where_it_breaks_and_said_so() {
        let said = |index: usize| -> Vec<String> {
            (RULE.check)(&RULE.breakers.all()[index].tree())
                .iter()
                .map(ToString::to_string)
                .collect()
        };
        assert_eq!(
            said(0),
            [
                "docs/QUESTIONS.md:2:1: Q-1 is the id of 2 rows, lines 1, 2: give the newer row \
              the next free id (claim-number.sh), and name it so wherever it is referred to (C-RECORDS-1)"
            ]
        );
        assert_eq!(
            said(1),
            [
                "CONTRIBUTING.md:0:0: is not there, and the records' rule reads it: a \
              record moved is a rule moved with it (§10) (C-RECORDS-1)"
            ]
        );
        assert_eq!(
            said(2),
            [
                "CONTRIBUTING.md:7:0: §5d numbers a rule 2 at line 6 too: the older of the two \
              keeps its number, the newer takes the next free one of its paragraph, and each \
              reference is mended to the rule it means (C-RECORDS-1)"
            ]
        );
        assert_eq!(
            said(3),
            [
                "docs/decisions/0002-second.md:3:0: 0001's Superseded by names 0002, and 0002 \
              has no Supersedes naming 0001: a relation is said by both its records (C-RECORDS-1)"
            ]
        );
        assert_eq!(
            said(4),
            [
                "docs/decisions/README.md:7:0: 0001's row says it is accepted, and its record \
              says superseded: the row begins *(superseded and the record's Status with the \
              same, or neither (C-RECORDS-1)"
            ]
        );
        assert_eq!(
            said(5),
            [
                "crates/atomos-x/src/lib.rs:1:0: names decision 0215, which is no record of \
              docs/decisions/: name one that is, or the roadmap row the work waits in (C-RECORDS-1)"
            ]
        );
        assert_eq!(
            said(6),
            [
                "ci/x.py:1:0: names §5d rule 47, which is no numbered rule of §5d in \
              CONTRIBUTING.md (C-RECORDS-1)"
            ]
        );
        assert_eq!(
            said(7),
            [
                "docs/planning/roadmap.md:3:1: the milestone M0 has 2 headings, lines 1, 3: a \
              milestone is one section -- move the later section's rows into the first one's \
              table by their numbers, and drop the later heading (C-RECORDS-1)"
            ]
        );
        assert_eq!(
            said(8),
            [
                "docs/QUESTIONS.md:1:0: Q-002 says it supersedes Q-001, and Q-001's row is not \
              marked: mark it where it is overtaken, in bold, naming Q-002 (`**Superseded <date> \
              by Q-002**`, or in part, amended, withdrawn) (C-RECORDS-1)"
            ]
        );
        assert_eq!(
            said(9),
            [
                "docs/QUESTIONS.md:2:0: Q-001 says it is superseded by Q-002, and Q-002's row \
              does not name Q-001: a relation is said by both its rows, the later saying what it \
              supersedes, amends or withdraws (C-RECORDS-1)"
            ]
        );
        assert_eq!(
            said(10),
            [
                "ci/questions-unmarked.tsv:3:0: Q-001 is marked as overtaken by Q-002, or no \
              row of docs/QUESTIONS.md says that relation: the debt is paid, so its row goes \
              (the list only shrinks) (C-RECORDS-1)"
            ]
        );
    }

    /// Technique: partition of a document's bytes -- missing, no UTF-8,
    /// text. Oracle: §10, a place a check reads that is not there fails it.
    #[test]
    fn a_document_missing_or_no_utf_8_is_a_finding_and_text_is_read() {
        let mut tree = Tree::new();
        tree.insert("a.md", "text");
        tree.insert("b.md", vec![0xff, 0xfe]);
        assert_eq!(document(&tree, "a.md"), Ok("text"));
        let missing = document(&tree, "c.md").expect_err("missing");
        assert_eq!((missing.path.as_str(), missing.line), ("c.md", 0));
        let broken = document(&tree, "b.md").expect_err("no UTF-8");
        assert!(
            broken.message.starts_with("is no UTF-8 ("),
            "{}",
            broken.message
        );
    }

    /// Technique: a fence opened, closed and left open. Oracle: the `CommonMark` specification,
    /// a fenced block's lines are code, not prose.
    #[test]
    fn the_prose_of_a_text_is_its_lines_outside_every_fence() {
        let text = "a\n```\nb\n```\nc\n  ```rust\nd";
        assert_eq!(prose(text).collect::<Vec<_>>(), [(1, "a"), (5, "c")]);
        assert_eq!(line_of("a\nb\nc", 4), 3);
        assert_eq!(line_of("a", 0), 1);
        assert_eq!(leading_digits("0125's"), "0125");
        assert_eq!(leading_digits("12"), "12");
        assert_eq!(leading_digits("x"), "");
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Technique: property-based, over arbitrary text in every
        /// document the rule parses -- the rulebook's paragraphs, the
        /// questions, the measurements' index, the roadmap, the decisions'
        /// index's rows and the text after them, and two records'
        /// headers. Oracle: the rule reads any text without a panic, and
        /// each finding is §8's, of a file of the tree or one of the
        /// documents it reads, at a line that file has.
        #[test]
        fn the_records_rule_reads_any_document_text_without_a_panic(
            rulebook in documentish(),
            trailer in documentish(),
            questions in documentish(),
            measurements in documentish(),
            roadmap in documentish(),
            row in documentish(),
            status in documentish(),
            record in documentish(),
        ) {
            let mut tree = Tree::new();
            let files = [
                (super::RULEBOOK, format!("## §5d A\n\n{rulebook}")),
                ("docs/QUESTIONS.md", questions),
                ("docs/measurements/README.md", measurements),
                ("docs/planning/roadmap.md", roadmap),
                (
                    super::INDEX,
                    format!("## Index\n\n| [0001](0001-first.md) | {row} |\n{trailer}"),
                ),
                (
                    "docs/decisions/0001-first.md",
                    format!("# 0001\n\n**Status:** {status}\n{record}"),
                ),
                ("docs/decisions/0002-second.md", record),
            ];
            for (path, text) in &files {
                tree.insert(*path, text.as_str());
            }
            for finding in super::check(&tree) {
                prop_assert_eq!(finding.rule, ID);
                let text = files
                    .iter()
                    .find(|(path, _)| *path == finding.path)
                    .map(|(_, text)| text.as_str());
                prop_assert!(text.is_some(), "{}", finding);
                let lines = text.map_or(0, |text| text.lines().count());
                prop_assert!(finding.line <= lines + 1, "{}", finding);
            }
        }
    }
}
