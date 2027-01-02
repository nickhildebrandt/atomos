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
//!   questions, the decisions', the measurements' -- under the same id;
//! - **the roadmap's pages are level** ([`roadmap`]): one id a row of the
//!   milestones, in its milestone's page; one heading a page, its own
//!   milestone's; a ledger of the shares done that names the pages' rows,
//!   each once with a share, in their order; a row its item and at most one
//!   dated line of state, within a bound of bytes;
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
mod roadmap;

use crate::{Case, Class, Finding, Reach, Reads, Rule, Set, Tree};

pub(crate) use decisions::{in_force, number_of, out_of_force};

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
    findings.extend(roadmap::check(tree));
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

/// The roadmap's milestone page of a tree that keeps the rule.
const ROADMAP_LEVEL: (&str, &str) = ("docs/planning/roadmap/M0.md", "# M0 -- A\n| M0.1 | a |\n");

/// The roadmap's opening page of a tree that keeps the rule.
const ROADMAP_INDEX: (&str, &str) = ("docs/planning/roadmap/README.md", "# Roadmap\n");

/// The roadmap's table of what was dropped or changed of a tree that keeps
/// the rule.
const ROADMAP_TABLE: (&str, &str) = (
    "docs/planning/roadmap/dropped-or-changed.md",
    "# Dropped or changed\n",
);

/// The roadmap's ledger of the shares done of a tree that keeps the rule.
const ROADMAP_LEDGER: (&str, &str) = ("docs/planning/roadmap/done.tsv", "M0.1\t40\n");

/// The second decision of a tree that keeps the rule.
const SECOND_LEVEL: &str = "# 0002 -- The second\n\n**Date:** 2026-12-02 · **Status:** accepted · \
                            **Supersedes:** [0001](0001-first.md)\n\nSee decision 0001 and \
                            CONTRIBUTING §5d rule 2, §15.1.\n";

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    paragraph: "\u{a7}8 records",
    holds: "the records are level: one id a row of an index, one page and one heading a \
            milestone of the roadmap, its rows each in its milestone's page, a ledger of shares \
            that names its rows, a row its item and one dated line of state, one number a rule \
            of a paragraph, \
            the decisions agree with their index and with one another, the questions' relations \
            are said by both their rows, and every reference to a decision or a numbered rule \
            resolves",
    // Positive (decision 0279): each id, number, relation and reference
    // names one thing that is there.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::Tree,
    places: PLACES,
    reads: Reads::Text,
    check,
    breakers: &[
        Case {
            name: "one question's id on two rows",
            files: &[
                (RULEBOOK, CONTRIBUTING_LEVEL),
                (INDEX, INDEX_LEVEL),
                ("docs/decisions/0001-first.md", FIRST_LEVEL),
                ("docs/decisions/0002-second.md", SECOND_LEVEL),
                ("docs/QUESTIONS.md", "| Q-1 | a |\n| Q-1 | b |\n"),
                ("docs/measurements/README.md", MEASUREMENTS_LEVEL),
                ROADMAP_LEVEL,
                ROADMAP_INDEX,
                ROADMAP_TABLE,
                ROADMAP_LEDGER,
            ],
            links: &[],
        },
        Case {
            name: "the rulebook gone",
            files: &[
                (INDEX, INDEX_LEVEL),
                ("docs/decisions/0001-first.md", FIRST_LEVEL),
                ("docs/decisions/0002-second.md", SECOND_LEVEL),
                ("docs/QUESTIONS.md", QUESTIONS_LEVEL),
                ("docs/measurements/README.md", MEASUREMENTS_LEVEL),
                ROADMAP_LEVEL,
                ROADMAP_INDEX,
                ROADMAP_TABLE,
                ROADMAP_LEDGER,
            ],
            links: &[],
        },
        Case {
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
                ROADMAP_LEVEL,
                ROADMAP_INDEX,
                ROADMAP_TABLE,
                ROADMAP_LEDGER,
            ],
            links: &[],
        },
        Case {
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
                ROADMAP_LEVEL,
                ROADMAP_INDEX,
                ROADMAP_TABLE,
                ROADMAP_LEDGER,
            ],
            links: &[],
        },
        Case {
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
                ROADMAP_LEVEL,
                ROADMAP_INDEX,
                ROADMAP_TABLE,
                ROADMAP_LEDGER,
            ],
            links: &[],
        },
        Case {
            name: "a decision named that is nowhere",
            files: &[
                (RULEBOOK, CONTRIBUTING_LEVEL),
                (INDEX, INDEX_LEVEL),
                ("docs/decisions/0001-first.md", FIRST_LEVEL),
                ("docs/decisions/0002-second.md", SECOND_LEVEL),
                ("docs/QUESTIONS.md", QUESTIONS_LEVEL),
                ("docs/measurements/README.md", MEASUREMENTS_LEVEL),
                ROADMAP_LEVEL,
                ROADMAP_INDEX,
                ROADMAP_TABLE,
                ROADMAP_LEDGER,
                (
                    "crates/atomos-x/src/lib.rs",
                    "//! The daemon's (decision 0215).\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a rule named that is no rule",
            files: &[
                (RULEBOOK, CONTRIBUTING_LEVEL),
                (INDEX, INDEX_LEVEL),
                ("docs/decisions/0001-first.md", FIRST_LEVEL),
                ("docs/decisions/0002-second.md", SECOND_LEVEL),
                ("docs/QUESTIONS.md", QUESTIONS_LEVEL),
                ("docs/measurements/README.md", MEASUREMENTS_LEVEL),
                ROADMAP_LEVEL,
                ROADMAP_INDEX,
                ROADMAP_TABLE,
                ROADMAP_LEDGER,
                ("ci/x.py", "# CONTRIBUTING §5d rule 47\n"),
            ],
            links: &[],
        },
        Case {
            name: "one milestone's heading twice",
            files: &[
                (RULEBOOK, CONTRIBUTING_LEVEL),
                (INDEX, INDEX_LEVEL),
                ("docs/decisions/0001-first.md", FIRST_LEVEL),
                ("docs/decisions/0002-second.md", SECOND_LEVEL),
                ("docs/QUESTIONS.md", QUESTIONS_LEVEL),
                ("docs/measurements/README.md", MEASUREMENTS_LEVEL),
                (
                    "docs/planning/roadmap/M0.md",
                    "# M0 -- A\n| M0.1 | a |\n# M0 -- A\n| M0.2 | b |\n",
                ),
                ROADMAP_INDEX,
                ROADMAP_TABLE,
                ROADMAP_LEDGER,
            ],
            links: &[],
        },
        Case {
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
                ROADMAP_LEVEL,
                ROADMAP_INDEX,
                ROADMAP_TABLE,
                ROADMAP_LEDGER,
            ],
            links: &[],
        },
        Case {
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
                ROADMAP_LEVEL,
                ROADMAP_INDEX,
                ROADMAP_TABLE,
                ROADMAP_LEDGER,
            ],
            links: &[],
        },
        Case {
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
                ROADMAP_LEVEL,
                ROADMAP_INDEX,
                ROADMAP_TABLE,
                ROADMAP_LEDGER,
            ],
            links: &[],
        },
        Case {
            name: "a row in two milestones' pages",
            files: &[
                (RULEBOOK, CONTRIBUTING_LEVEL),
                (INDEX, INDEX_LEVEL),
                ("docs/decisions/0001-first.md", FIRST_LEVEL),
                ("docs/decisions/0002-second.md", SECOND_LEVEL),
                ("docs/QUESTIONS.md", QUESTIONS_LEVEL),
                ("docs/measurements/README.md", MEASUREMENTS_LEVEL),
                ROADMAP_LEVEL,
                (
                    "docs/planning/roadmap/M1.md",
                    "# M1 -- B\n| M0.1 | a again |\n",
                ),
                ROADMAP_INDEX,
                ROADMAP_TABLE,
                ROADMAP_LEDGER,
            ],
            links: &[],
        },
        Case {
            name: "a share done written in the row's own column",
            files: &[
                (RULEBOOK, CONTRIBUTING_LEVEL),
                (INDEX, INDEX_LEVEL),
                ("docs/decisions/0001-first.md", FIRST_LEVEL),
                ("docs/decisions/0002-second.md", SECOND_LEVEL),
                ("docs/QUESTIONS.md", QUESTIONS_LEVEL),
                ("docs/measurements/README.md", MEASUREMENTS_LEVEL),
                (
                    "docs/planning/roadmap/M0.md",
                    "# M0 -- A\n| M0.1 | a | 3 | 40 | x |\n",
                ),
                ROADMAP_INDEX,
                ROADMAP_TABLE,
                ROADMAP_LEDGER,
            ],
            links: &[],
        },
        Case {
            name: "a row with a second dated paragraph",
            files: &[
                (RULEBOOK, CONTRIBUTING_LEVEL),
                (INDEX, INDEX_LEVEL),
                ("docs/decisions/0001-first.md", FIRST_LEVEL),
                ("docs/decisions/0002-second.md", SECOND_LEVEL),
                ("docs/QUESTIONS.md", QUESTIONS_LEVEL),
                ("docs/measurements/README.md", MEASUREMENTS_LEVEL),
                (
                    "docs/planning/roadmap/M0.md",
                    "# M0 -- A\n| M0.1 | a **Amended 2026-12-20** b **State 2026-12-24:** built \
                     | 1 | x |\n",
                ),
                ROADMAP_INDEX,
                ROADMAP_TABLE,
                ROADMAP_LEDGER,
            ],
            links: &[],
        },
        Case {
            name: "a share in the ledger for a row no page holds",
            files: &[
                (RULEBOOK, CONTRIBUTING_LEVEL),
                (INDEX, INDEX_LEVEL),
                ("docs/decisions/0001-first.md", FIRST_LEVEL),
                ("docs/decisions/0002-second.md", SECOND_LEVEL),
                ("docs/QUESTIONS.md", QUESTIONS_LEVEL),
                ("docs/measurements/README.md", MEASUREMENTS_LEVEL),
                ROADMAP_LEVEL,
                ROADMAP_INDEX,
                ROADMAP_TABLE,
                (ROADMAP_LEDGER.0, "M0.1\t40\nM9.9\t5\n"),
            ],
            links: &[],
        },
        Case {
            name: "a share done written as a per cent in a column of its own",
            files: &[
                (RULEBOOK, CONTRIBUTING_LEVEL),
                (INDEX, INDEX_LEVEL),
                ("docs/decisions/0001-first.md", FIRST_LEVEL),
                ("docs/decisions/0002-second.md", SECOND_LEVEL),
                ("docs/QUESTIONS.md", QUESTIONS_LEVEL),
                ("docs/measurements/README.md", MEASUREMENTS_LEVEL),
                (
                    "docs/planning/roadmap/M0.md",
                    "# M0 -- A\n| M0.1 | a | 12 | 60 % | x |\n",
                ),
                ROADMAP_INDEX,
                ROADMAP_TABLE,
                ROADMAP_LEDGER,
            ],
            links: &[],
        },
        Case {
            name: "a share done written before the Days in a column of its own",
            files: &[
                (RULEBOOK, CONTRIBUTING_LEVEL),
                (INDEX, INDEX_LEVEL),
                ("docs/decisions/0001-first.md", FIRST_LEVEL),
                ("docs/decisions/0002-second.md", SECOND_LEVEL),
                ("docs/QUESTIONS.md", QUESTIONS_LEVEL),
                ("docs/measurements/README.md", MEASUREMENTS_LEVEL),
                (
                    "docs/planning/roadmap/M0.md",
                    "# M0 -- A\n| M0.1 | a | 60% | 12 | x |\n",
                ),
                ROADMAP_INDEX,
                ROADMAP_TABLE,
                ROADMAP_LEDGER,
            ],
            links: &[],
        },
    ],
    passers: &[Case {
        name: "records level with one another",
        files: &[
            (RULEBOOK, CONTRIBUTING_LEVEL),
            (INDEX, INDEX_LEVEL),
            ("docs/decisions/0001-first.md", FIRST_LEVEL),
            ("docs/decisions/0002-second.md", SECOND_LEVEL),
            ("docs/QUESTIONS.md", QUESTIONS_LEVEL),
            ("docs/measurements/README.md", MEASUREMENTS_LEVEL),
            ROADMAP_LEVEL,
            ROADMAP_INDEX,
            ROADMAP_TABLE,
            ROADMAP_LEDGER,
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
    }],
};

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{
        ID, ROADMAP_INDEX, ROADMAP_LEDGER, ROADMAP_TABLE, RULE, document, leading_digits, line_of,
        prose,
    };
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

    /// What the rule finds in its breaker `index`'s tree, each finding said
    /// whole.
    fn said(index: usize) -> Vec<String> {
        (RULE.check)(&RULE.breakers[index].tree())
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    /// Technique: one breaker for each kind of drift, its finding read
    /// whole. Oracle: CONTRIBUTING §8, "The records are level with one
    /// another", and the decisions' Shape -- what is wrong, where, and what
    /// to do -- for the case the breaker lays.
    #[test]
    fn each_breaker_is_found_where_it_breaks_and_said_so() {
        assert_eq!(
            said(0),
            [
                "docs/QUESTIONS.md:2:1: Q-1 is the id of 2 rows, lines 1, 2: give the newer row \
              the next free id (claim-number.sh), and name it so wherever it is referred to (C-RECORDS-1, \u{a7}8 records)"
            ]
        );
        assert_eq!(
            said(1),
            [
                "CONTRIBUTING.md:0:0: is not there, and the records' rule reads it: a \
              record moved is a rule moved with it (§10) (C-RECORDS-1, \u{a7}8 records)"
            ]
        );
        assert_eq!(
            said(2),
            [
                "CONTRIBUTING.md:7:0: §5d numbers a rule 2 at line 6 too: the older of the two \
              keeps its number, the newer takes the next free one of its paragraph, and each \
              reference is mended to the rule it means (C-RECORDS-1, \u{a7}8 records)"
            ]
        );
        assert_eq!(
            said(3),
            [
                "docs/decisions/0002-second.md:3:0: 0001's Superseded by names 0002, and 0002 \
              has no Supersedes naming 0001: a relation is said by both its records (C-RECORDS-1, \u{a7}8 records)"
            ]
        );
        assert_eq!(
            said(4),
            [
                "docs/decisions/README.md:7:0: 0001's row says it is accepted, and its record \
              says superseded: the row begins *(superseded and the record's Status with the \
              same, or neither (C-RECORDS-1, \u{a7}8 records)"
            ]
        );
        assert_eq!(
            said(5),
            [
                "crates/atomos-x/src/lib.rs:1:0: names decision 0215, which is no record of \
              docs/decisions/: name one that is, or the roadmap row the work waits in (C-RECORDS-1, \u{a7}8 records)"
            ]
        );
        assert_eq!(
            said(6),
            [
                "ci/x.py:1:0: names §5d rule 47, which is no numbered rule of §5d in \
              CONTRIBUTING.md (C-RECORDS-1, \u{a7}8 records)"
            ]
        );
        assert_eq!(
            said(7),
            [
                "docs/planning/roadmap/M0.md:3:1: a second heading of a milestone, M0, in M0's \
              page: a milestone is one page, its rows the one table under its one heading -- \
              move the rows into their milestones' pages by their numbers, and drop the \
              heading (C-RECORDS-1, \u{a7}8 records)"
            ]
        );
        assert_eq!(
            said(8),
            [
                "docs/QUESTIONS.md:1:0: Q-002 says it supersedes Q-001, and Q-001's row is not \
              marked: mark it where it is overtaken, in bold, naming Q-002 (`**Superseded <date> \
              by Q-002**`, or in part, amended, withdrawn) (C-RECORDS-1, \u{a7}8 records)"
            ]
        );
        assert_eq!(
            said(9),
            [
                "docs/QUESTIONS.md:2:0: Q-001 says it is superseded by Q-002, and Q-002's row \
              does not name Q-001: a relation is said by both its rows, the later saying what it \
              supersedes, amends or withdraws (C-RECORDS-1, \u{a7}8 records)"
            ]
        );
        assert_eq!(
            said(10),
            [
                "ci/questions-unmarked.tsv:3:0: Q-001 is marked as overtaken by Q-002, or no \
              row of docs/QUESTIONS.md says that relation: the debt is paid, so its row goes \
              (the list only shrinks) (C-RECORDS-1, \u{a7}8 records)"
            ]
        );
    }

    /// Verifies: C-RECORDS-1. Technique: one breaker for each kind of the
    /// roadmap's drift, its finding read whole. Oracle: CONTRIBUTING §8 and
    /// \u{a7}9 -- a row stands once, in its own milestone's page, says one
    /// dated line of state and no share of its own, and the ledger names
    /// rows the pages hold.
    #[test]
    fn each_roadmap_breaker_is_found_where_it_breaks_and_said_so() {
        assert_eq!(
            said(11),
            [
                "docs/planning/roadmap/M1.md:2:1: M0.1 stands in another milestone's page: a \
                 row is found where its number says -- move it into \
                 docs/planning/roadmap/M0.md's table (C-RECORDS-1, \u{a7}8 records)",
                "docs/planning/roadmap/M1.md:2:1: M0.1 is the id of 2 rows, \
                 docs/planning/roadmap/M0.md:2, docs/planning/roadmap/M1.md:2: give the newer \
                 row the next free id (claim-number.sh), and name it so wherever it is referred \
                 to (C-RECORDS-1, \u{a7}8 records)"
            ]
        );
        assert_eq!(
            said(12),
            [
                "docs/planning/roadmap/M0.md:2:1: M0.1 holds 5 columns, more than a row's 4, \
                 `| ID | Item | Days | Source |`: a share done is the landing's statement, in \
                 docs/planning/roadmap/done.tsv (CONTRIBUTING \u{a7}9), never a column of the \
                 row -- drop the column, and say the share in the block's report; a bar in an \
                 item is written `\\|` (C-RECORDS-1, \u{a7}8 records)"
            ]
        );
        assert_eq!(
            said(13),
            [
                "docs/planning/roadmap/M0.md:2:1: M0.1 holds 2 dated marks in bold: a row says \
                 its item and at most one dated line of state, its mark or `**State \
                 <YYYY-MM-DD>:**` -- its history stays in Git and in the records it cites \
                 (C-RECORDS-1, \u{a7}8 records)"
            ]
        );
        assert_eq!(
            said(14),
            [
                "docs/planning/roadmap/done.tsv:2:1: names M9.9, no row of the milestones' \
                 pages: the ledger names the rows the landings moved (C-RECORDS-1, \u{a7}8 \
                 records)"
            ]
        );
        for index in [15, 16] {
            assert_eq!(
                said(index),
                [
                    "docs/planning/roadmap/M0.md:2:1: M0.1 holds 5 columns, more than a row's 4, \
                     `| ID | Item | Days | Source |`: a share done is the landing's statement, in \
                     docs/planning/roadmap/done.tsv (CONTRIBUTING \u{a7}9), never a column of the \
                     row -- drop the column, and say the share in the block's report; a bar in an \
                     item is written `\\|` (C-RECORDS-1, \u{a7}8 records)"
                ]
            );
        }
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
        /// questions, the measurements' index, the roadmap's page and its
        /// ledger, the decisions' index's rows and the text after them,
        /// and two records' headers. Oracle: the rule reads any text
        /// without a panic, and
        /// each finding is §8's, of a file of the tree or one of the
        /// documents it reads, at a line that file has.
        #[test]
        fn the_records_rule_reads_any_document_text_without_a_panic(
            rulebook in documentish(),
            trailer in documentish(),
            questions in documentish(),
            measurements in documentish(),
            roadmap in documentish(),
            ledger in documentish(),
            row in documentish(),
            status in documentish(),
            record in documentish(),
        ) {
            let mut tree = Tree::new();
            let files = [
                (super::RULEBOOK, format!("## §5d A\n\n{rulebook}")),
                ("docs/QUESTIONS.md", questions),
                ("docs/measurements/README.md", measurements),
                ("docs/planning/roadmap/M0.md", roadmap),
                (ROADMAP_INDEX.0, ROADMAP_INDEX.1.to_owned()),
                (ROADMAP_TABLE.0, ROADMAP_TABLE.1.to_owned()),
                (ROADMAP_LEDGER.0, ledger),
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
