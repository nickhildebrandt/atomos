// SPDX-License-Identifier: Apache-2.0

//! The books of the registry, and the ids each defines (decision 0279,
//! section 1).
//!
//! A rule is a written norm of a book, and its id stands beside it there.
//! Each book writes its ids in its own form, and this module is the one
//! reader of them:
//!
//! - CONTRIBUTING defines a rule's id in parentheses that hold nothing
//!   else, beside the rule: `(C-DEPS-2)`, or `(C-ERROR-2, C-ERROR-3)` where
//!   one sentence states two rules. Any other writing of an id there --
//!   `rule C-DEPS-2`, `` `C-DEPS-2` ``, `(C-LISTS-1 and C-LISTS-2, §10)` --
//!   cites it, and so does any text in a code span or a fenced block.
//! - The configuration's rulebook and the desktop's begin a rule's bullet
//!   with a bold lead that opens with its id: `- **S-WORD-1 (N1). One
//!   word ...**`, `- **R6.5 ...**`. The configuration's rulebook numbers
//!   every rule, so where it numbers one, a bold-led bullet without an id
//!   is a rule without one.
//! - The API Standard, the command line's standard and the two database
//!   standards write a rule as a row of a table whose first cell is its id:
//!   `| API-012 | MUST | ...`.
//! - The standards' table, `ci/rules/standards.tsv`, writes a standard as a
//!   row whose first column is its id.
//!
//! An id is defined once across the books: two definitions of one id, in
//! one book or in two, are each a finding at the later one, and so is a
//! definition out of the registry's grammar (`super::well_formed`) or of
//! another book's form.

use std::collections::BTreeMap;

use super::well_formed;
use crate::{Finding, Tree};

/// How a book writes the id of a rule it defines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    /// In parentheses that hold nothing but ids, beside the rule.
    Parenthesised,
    /// As the first word of a bullet's bold lead. `each` where the book
    /// numbers every rule, so that a bold-led bullet without an id is a
    /// rule without one.
    Lead {
        /// Whether every bold-led bullet is a rule.
        each: bool,
    },
    /// As the first cell of a row of a table.
    Row,
    /// As the first column of a row of a list of `ci/`.
    Listed,
}

/// A book of the registry: where it is, how it writes its ids, and the
/// name its ids begin with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Book {
    /// The file, from the repository's root.
    pub path: &'static str,
    /// How it writes an id.
    pub form: Form,
    /// What every id it defines begins with: `C-` for CONTRIBUTING, `R`
    /// for the desktop's rulebook.
    pub prefix: &'static str,
}

/// The standards' table (decision 0279, section 1).
pub const STANDARDS: &str = "ci/rules/standards.tsv";

/// Every book whose rules the registry holds, in the order a reader meets
/// them. The specification's requirements are a book of the registry too;
/// they are read by [`crate::specification`] and held by the tests that
/// verify them (roadmap M0.131), not by this module.
pub const BOOKS: &[Book] = &[
    Book {
        path: "CONTRIBUTING.md",
        form: Form::Parenthesised,
        prefix: "C-",
    },
    Book {
        path: "docs/schema/rules.md",
        form: Form::Lead { each: true },
        prefix: "S-",
    },
    Book {
        path: "docs/desktop/rules.md",
        form: Form::Lead { each: false },
        prefix: "R",
    },
    Book {
        path: "docs/api/standard.md",
        form: Form::Row,
        prefix: "API-",
    },
    Book {
        path: "docs/cli/standard.md",
        form: Form::Row,
        prefix: "CLI-",
    },
    Book {
        path: "docs/database/design.md",
        form: Form::Row,
        prefix: "DDS-",
    },
    Book {
        path: "docs/database/access.md",
        form: Form::Row,
        prefix: "DAS-",
    },
    Book {
        path: STANDARDS,
        form: Form::Listed,
        prefix: "STD-",
    },
];

/// Where an id is defined: its book and its line, from one.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Place {
    /// The book, from the repository's root.
    pub path: &'static str,
    /// The line, from one.
    pub line: usize,
}

/// What the books of a tree define, and what is wrong in how they do.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Defined {
    /// Every id defined, with its first definition.
    pub ids: BTreeMap<String, Place>,
    /// Each definition that is no definition the registry takes, said as
    /// its book, its line, its column and why: an id defined a second time,
    /// one out of the grammar or of its book's form, a rule of a book that
    /// numbers each without one.
    pub wrong: Vec<(Place, usize, String)>,
}

impl Defined {
    /// The ids defined by the book at `path`, in the order of their ids.
    pub fn of<'a>(&'a self, path: &'a str) -> impl Iterator<Item = (&'a str, &'a Place)> {
        self.ids
            .iter()
            .filter(move |(_, place)| place.path == path)
            .map(|(id, place)| (id.as_str(), place))
    }

    /// The wrong definitions as findings of the rule `rule`.
    #[must_use]
    pub fn findings(&self, rule: &'static str) -> Vec<Finding> {
        self.wrong
            .iter()
            .map(|(place, column, why)| Finding {
                path: place.path.to_owned(),
                line: place.line,
                column: *column,
                rule,
                message: why.clone(),
            })
            .collect()
    }
}

/// What the books of `tree` define.
#[must_use]
pub fn defined(tree: &Tree) -> Defined {
    let mut defined = Defined::default();
    for book in BOOKS {
        let Some(bytes) = tree.file(book.path) else {
            continue;
        };
        let text = String::from_utf8_lossy(bytes);
        let (definitions, mut unnumbered) = definitions(book, &text);
        // A book that numbers no rule yet holds none to an id.
        if definitions.is_empty() {
            unnumbered.clear();
        }
        for (line, column, id) in definitions {
            let place = Place {
                path: book.path,
                line,
            };
            if !well_formed(&id) || !id.starts_with(book.prefix) {
                defined.wrong.push((
                    place,
                    column,
                    format!(
                        "defines {id}, which is no id of this book: its ids are bare, begin \
                         with {} and have the registry's grammar (decision 0279, section 1)",
                        book.prefix
                    ),
                ));
            } else if let Some(first) = defined.ids.get(&id) {
                let said = format!(
                    "defines {id}, which {}:{} defines already: an id names one rule -- give \
                     this rule the next free id of its topic, and cite the other by its id",
                    first.path, first.line
                );
                defined.wrong.push((place, column, said));
            } else {
                defined.ids.insert(id, place);
            }
        }
        defined.wrong.extend(unnumbered.into_iter().map(|line| {
            (
                Place {
                    path: book.path,
                    line,
                },
                1,
                "is a rule of a book that numbers its rules, and opens with no id: begin its \
                 bold lead with the next free id of its topic"
                    .to_owned(),
            )
        }));
    }
    defined
}

/// Each id `text`, the book `book`, defines -- by its line, its column, both
/// from one, and the id -- and the lines of its rules that define none.
fn definitions(book: &Book, text: &str) -> (Vec<(usize, usize, String)>, Vec<usize>) {
    match book.form {
        Form::Parenthesised => (parenthesised(text, book.prefix), Vec::new()),
        Form::Lead { each } => led(text, book.prefix, each),
        Form::Row => (rows(text, book.prefix), Vec::new()),
        Form::Listed => (listed(text), Vec::new()),
    }
}

/// The ids beginning with `prefix` that `text` defines in parentheses
/// that hold nothing but such ids, outside code spans and fenced blocks:
/// another book's id in parentheses there cites it.
fn parenthesised(text: &str, prefix: &str) -> Vec<(usize, usize, String)> {
    let mut found = Vec::new();
    let mut fenced = false;
    // The lines of the paragraph read so far, each with its index: a code
    // span runs across the lines of its paragraph (CommonMark).
    let mut paragraph: Vec<(usize, &str)> = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let fence = line.trim_start().starts_with("```");
        fenced ^= fence;
        if fence || fenced || line.trim().is_empty() {
            defined_in(&paragraph, prefix, &mut found);
            paragraph.clear();
        } else {
            paragraph.push((index, line));
        }
    }
    defined_in(&paragraph, prefix, &mut found);
    found
}

/// The ids beginning with `prefix` that the lines of one `paragraph`,
/// each with its index, define in parentheses outside its code spans, put
/// in `found`.
fn defined_in(paragraph: &[(usize, &str)], prefix: &str, found: &mut Vec<(usize, usize, String)>) {
    let joined: Vec<&str> = paragraph.iter().map(|(_, line)| *line).collect();
    let prose = outside_code(&joined.join("\n"));
    for ((index, _), line) in paragraph.iter().zip(prose.split('\n')) {
        let mut rest = line;
        let mut offset = 0;
        while let Some(open) = rest.find('(') {
            let after = &rest[open + 1..];
            let Some(close) = after.find(')') else {
                break;
            };
            let inside = &after[..close];
            if let Some(ids) = only_ids(inside, prefix) {
                let mut column = offset + open + 2;
                for id in ids {
                    found.push((index + 1, column, id.to_owned()));
                    column += id.len() + 2;
                }
            }
            offset += open + 1;
            rest = after;
        }
    }
}

/// `text` with every code span blanked: its characters, backquotes
/// included, made spaces and its line ends kept, so that the lines and
/// the columns of the rest stand. A span opens with a run of backquotes
/// and closes with the next run of as many, neither more nor fewer, so
/// that ```` ```console ```` is one span; a run that no such run follows
/// is the backquotes it writes (CommonMark).
fn outside_code(text: &str) -> String {
    let characters: Vec<char> = text.chars().collect();
    let run_at = |at: usize| {
        characters[at..]
            .iter()
            .take_while(|character| **character == '`')
            .count()
    };
    let mut prose = String::with_capacity(text.len());
    let mut at = 0;
    while at < characters.len() {
        let run = run_at(at);
        if run == 0 {
            prose.push(characters[at]);
            at += 1;
            continue;
        }
        let close = (at + run..characters.len())
            .find(|&from| characters[from - 1] != '`' && run_at(from) == run);
        let Some(close) = close else {
            prose.extend(std::iter::repeat_n('`', run));
            at += run;
            continue;
        };
        let end = close + run;
        prose.extend(
            characters[at..end]
                .iter()
                .map(|character| if *character == '\n' { '\n' } else { ' ' }),
        );
        at = end;
    }
    prose
}

/// The ids `inside`, the text of a pair of parentheses, holds where it
/// holds nothing else: one id beginning with `prefix`, or several separated
/// by `, `, each a word of capitals, digits and hyphens -- its grammar is
/// judged where it is defined.
fn only_ids<'t>(inside: &'t str, prefix: &str) -> Option<Vec<&'t str>> {
    let ids: Vec<&str> = inside.split(", ").collect();
    ids.iter()
        .all(|id| {
            id.starts_with(prefix)
                && id
                    .bytes()
                    .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'-')
        })
        .then_some(ids)
}

/// The ids of the bold leads of `text`'s bullets that open with an id
/// beginning with `prefix`, and, where `each`, the lines of the bold-led
/// bullets that open with none.
fn led(text: &str, prefix: &str, each: bool) -> (Vec<(usize, usize, String)>, Vec<usize>) {
    let mut found = Vec::new();
    let mut unnumbered = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let Some(lead) = line.strip_prefix("- **") else {
            continue;
        };
        let word: String = lead
            .chars()
            .take_while(|character| {
                character.is_ascii_alphanumeric() || *character == '-' || *character == '.'
            })
            .collect();
        let word = word.trim_end_matches('.');
        // After a prefix that is a letter alone, the desktop's `R`, the
        // section's number: `R1.7`, never the word `Rounded`.
        let numbered = !prefix.ends_with('-');
        let opens = word.strip_prefix(prefix).is_some_and(|after| {
            after.chars().next().is_some_and(|next| {
                next.is_ascii_digit() || (!numbered && next.is_ascii_alphanumeric())
            })
        });
        if opens {
            found.push((index + 1, 5, word.to_owned()));
        } else if each {
            unnumbered.push(index + 1);
        }
    }
    (found, unnumbered)
}

/// The ids in the first cell of `text`'s table rows, where the cell holds
/// one word that begins with the book's `prefix`: `| API-012 | MUST |
/// ...`. A table whose rows are keyed otherwise -- the API standard's
/// conflicts, `| C-01 | ...` -- defines no rule of the registry.
fn rows(text: &str, prefix: &str) -> Vec<(usize, usize, String)> {
    text.lines()
        .enumerate()
        .filter_map(|(index, line)| {
            let cell = line.strip_prefix("| ")?.split(" |").next()?;
            let id = cell.trim();
            (id.starts_with(prefix) && !id.contains(' ')).then(|| (index + 1, 3, id.to_owned()))
        })
        .collect()
}

/// The ids in the first column of a list's rows: every line that is no
/// comment and not blank.
fn listed(text: &str) -> Vec<(usize, usize, String)> {
    text.lines()
        .enumerate()
        .filter(|(_, line)| !line.starts_with('#') && !line.trim().is_empty())
        .map(|(index, line)| {
            (
                index + 1,
                1,
                line.split('\t').next().unwrap_or_default().to_owned(),
            )
        })
        .collect()
}

/// Whether `path` is a book of the registry.
#[must_use]
pub fn is_book(path: &str) -> bool {
    BOOKS.iter().any(|book| book.path == path)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{BOOKS, Place, defined, outside_code, parenthesised};
    use crate::Tree;

    /// A tree of the files `files`.
    fn tree(files: &[(&str, &str)]) -> Tree {
        let mut tree = Tree::new();
        for (path, text) in files {
            tree.insert(*path, text.as_bytes());
        }
        tree
    }

    /// Verifies: REQ-CI-592. Technique: partition -- each book's form of a
    /// definition, and the writings of an id that only cite it. Oracle:
    /// specification (decision 0279, section 1; the books' own forms).
    #[test]
    fn each_book_defines_its_ids_in_its_own_form_and_cites_in_every_other() {
        let tree = tree(&[
            (
                "CONTRIBUTING.md",
                "1. **A rule** (C-DEPS-2). As rule C-DEPS-3 and `(C-DEPS-4)` say.\n\
                 Two at once (C-ERROR-2, C-ERROR-3), cited (C-LISTS-1 and C-LISTS-2, \u{a7}10).\n\
                 ```\n(C-CODE-9)\n```\n",
            ),
            (
                "docs/schema/rules.md",
                "- **S-WORD-1 (N1). One word.** Text.\n- not a lead\n",
            ),
            (
                "docs/desktop/rules.md",
                "- **R1.1 Names.** Text.\n- **R1.7** The shell.\n- **GNOME in Rust**: prose.\n\
                 - **Rounded corners.** Prose.\n",
            ),
            (
                "docs/api/standard.md",
                "| ID | Level |\n| --- | --- |\n| API-012 | MUST |\n",
            ),
            ("docs/cli/standard.md", "| CLI-001 | MUST | text |\n"),
            ("docs/database/design.md", "| DDS-200 | MUST |\n"),
            ("docs/database/access.md", "| DAS-014 | SHOULD |\n"),
            (
                "ci/rules/standards.tsv",
                "# kind: data\n# columns:\tid\twhy\nSTD-SEC-01\tx\n",
            ),
        ]);
        let defined = defined(&tree);
        assert_eq!(defined.wrong, Vec::new());
        let ids: Vec<&str> = defined.ids.keys().map(String::as_str).collect();
        assert_eq!(
            ids,
            [
                "API-012",
                "C-DEPS-2",
                "C-ERROR-2",
                "C-ERROR-3",
                "CLI-001",
                "DAS-014",
                "DDS-200",
                "R1.1",
                "R1.7",
                "S-WORD-1",
                "STD-SEC-01",
            ]
        );
        assert_eq!(
            defined.ids["C-ERROR-3"],
            Place {
                path: "CONTRIBUTING.md",
                line: 2,
            }
        );
        assert_eq!(defined.ids["STD-SEC-01"].line, 3);
        assert_eq!(defined.of("docs/desktop/rules.md").count(), 2);
    }

    /// Verifies: REQ-CI-592. Technique: error guessing, each way a
    /// definition is wrong. Oracle: specification (decision 0279, section
    /// 1: an id names one rule, is bare, and has the grammar's form).
    #[test]
    fn a_second_definition_a_foreign_id_and_an_unnumbered_rule_are_each_wrong() {
        let tree = tree(&[
            (
                "CONTRIBUTING.md",
                "A rule (C-DEPS-2).\nAgain (C-DEPS-2).\nPadded (C-DEPS-02).\nCited (REQ-CI-8).\n",
            ),
            (
                "docs/schema/rules.md",
                "- **S-WORD-1. One.** Text.\n- **Unnumbered.** Text.\n",
            ),
            (
                "docs/api/standard.md",
                "| API-ONE | MUST |\n| CLI-001 | MUST |\n| C-01 | a conflict |\n",
            ),
        ]);
        let defined = defined(&tree);
        let wrong: Vec<(usize, &str)> = defined
            .wrong
            .iter()
            .map(|(place, _, why)| (place.line, why.as_str()))
            .collect();
        assert_eq!(wrong.len(), 4, "{wrong:?}");
        assert!(
            wrong[0]
                .1
                .contains("C-DEPS-2, which CONTRIBUTING.md:1 defines already")
        );
        assert!(
            wrong[1]
                .1
                .starts_with("defines C-DEPS-02, which is no id of this book")
        );
        assert_eq!(wrong[2].0, 2);
        assert!(wrong[2].1.contains("opens with no id"));
        assert!(
            wrong[3]
                .1
                .starts_with("defines API-ONE, which is no id of this book")
        );
        let findings = defined.findings("C-RULES-1");
        assert_eq!(findings.len(), 4);
        assert_eq!(findings[0].rule, "C-RULES-1");
        assert_eq!(
            (findings[0].path.as_str(), findings[0].line),
            ("CONTRIBUTING.md", 2)
        );
        assert_eq!(
            defined.ids.keys().collect::<Vec<_>>(),
            ["C-DEPS-2", "S-WORD-1"]
        );
    }

    /// Verifies: REQ-CI-592. Technique: boundary -- an empty tree, an
    /// unclosed parenthesis, an empty one. Oracle: specification: a book
    /// that is not there defines nothing, and text that is no definition
    /// defines nothing.
    #[test]
    fn what_holds_no_definition_defines_nothing() {
        assert_eq!(defined(&Tree::new()).ids.len(), 0);
        assert_eq!(
            parenthesised(
                "Open (C-DEPS-2 and on\n() (C-) (c-deps-2) (REQ-CI-8)\n",
                "C-"
            ),
            [(2, 5, "C-".to_owned())]
        );
        assert_eq!(outside_code("a `b` c"), "a     c");
        assert_eq!(
            outside_code("a ```` ```x ```` (C-DEPS-2)"),
            "a                (C-DEPS-2)"
        );
        assert_eq!(outside_code("a `b\nc` (C-DEPS-2)"), "a   \n   (C-DEPS-2)");
        assert_eq!(
            outside_code("a ` b ``c`` (C-DEPS-2)"),
            "a ` b       (C-DEPS-2)"
        );
        assert_eq!(
            parenthesised(
                "`a\nb` (C-DEPS-2)\n\n`c\n\n(C-DEPS-3)\n```\n(C-DEPS-4)\n```\nx ` (C-DEPS-5)\n",
                "C-"
            ),
            [
                (2, 5, "C-DEPS-2".to_owned()),
                (6, 2, "C-DEPS-3".to_owned()),
                (10, 6, "C-DEPS-5".to_owned()),
            ]
        );
        assert!(BOOKS.iter().all(|book| super::is_book(book.path)));
        assert!(!super::is_book("docs/a.md"));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-592. Technique: property-based. Oracle:
        /// invariant: an id written in its definition form anywhere in a
        /// line of prose is defined at that line and column, and the same id
        /// in a code span is not.
        #[test]
        fn a_definition_is_read_where_it_stands_and_never_in_code(
            before in "[a-z ]{0,30}",
            topic in "[A-Z]{1,8}",
            ordinal in 1_u32..1000,
        ) {
            let id = format!("C-{topic}-{ordinal}");
            let line = format!("{before}({id}) and `({id})`.");
            let found = parenthesised(&line, "C-");
            prop_assert_eq!(found, vec![(1, before.len() + 2, id)]);
        }

        /// Verifies: REQ-CI-592. Technique: property (any text, a
        /// definition written after it). Oracle: invariant (any text is
        /// read without a panic, and every id read from a book is defined
        /// at a line the text has).
        #[test]
        fn any_book_is_read_and_its_places_are_its_lines(
            before in "\\PC{0,200}",
            topic in "[A-Z]{1,4}",
            ordinal in 1_u32..1000,
            after in "\\PC{0,40}",
        ) {
            let text = format!("{before}\n\n(C-{topic}-{ordinal}) {after}");
            for book in BOOKS {
                let mut tree = Tree::new();
                tree.insert(book.path, text.as_bytes());
                let defined = defined(&tree);
                let lines = text.lines().count();
                prop_assert!(defined.ids.values().all(|place| place.line >= 1 && place.line <= lines));
            }
        }
    }
}
