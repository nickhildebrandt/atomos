// SPDX-License-Identifier: Apache-2.0

//! The rules of names (§5d rules 14 to 19): the words an identifier is made
//! of ([`WORDS`]), a parser's name ([`PARSERS`]), the names of a value's
//! word and text ([`TEXT`]) and a module's name ([`MODULES`]).
//!
//! Three of them let a name stand by exception, each on a list under `ci/`
//! that says, after a tab, why: the words another API or a program fixes,
//! the parsers not named `read` and the modules beside the configuration's
//! blocks. What the lists share is here: a list read into its rows, a row
//! without its reason a finding, a list the tree does not hold a finding
//! -- a rule with no list to read holds nothing -- and a row that excepts
//! nothing any more a finding, so that a list only shrinks.

mod modules;
mod parsers;
mod text;
mod words;

use crate::listed::Listed;
use crate::{Finding, Rule, Tree};

/// §5d rules 14 and 15: an identifier is made of words, written out and in
/// British English, but where another API or a program fixes the name.
pub(crate) const WORDS: Rule = words::RULE;

/// §5d rule 17: a parser is `read`; `parse` and `from_text` are no
/// parser's names, and a fuzz target `read_*` feeds a `read`.
pub(crate) const PARSERS: Rule = parsers::RULE;

/// §5d rule 18: a variant's word is `word`, a value's text its `Display`
/// or `said`, under no other name.
pub(crate) const TEXT: Rule = text::RULE;

/// §5d rule 19: a module of one configuration block is named for the
/// block, and no two sibling modules differ only by inflection.
pub(crate) const MODULES: Rule = modules::RULE;

/// A list of the names a rule lets stand by exception.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Exceptions {
    /// Its path from the repository's root.
    path: &'static str,
    /// What a row gives after its tab, as a finding of a row without it
    /// names it: "who fixes it".
    reason: &'static str,
    /// What the rule's findings say a row that excepts nothing no longer
    /// is: "names no parser otherwise now".
    unused: &'static str,
}

/// A row of a list: what it excepts, and its line, from one.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Row {
    /// What it excepts, as written before its tab.
    entry: String,
    /// Its line, from one.
    line: usize,
}

impl Exceptions {
    /// The list's rows in `tree`, read as every list of exceptions is
    /// ([`Listed`]): each that names something, and a finding for each
    /// without its reason or with nothing before its tab; or the finding
    /// that the tree holds no list, which the rule cannot do without (D8).
    fn rows(self, tree: &Tree, rule: &'static str) -> Result<(Vec<Row>, Vec<Finding>), Finding> {
        if let Some(absent) = Listed::absent(tree, self.path, rule) {
            return Err(absent);
        }
        let form = format!("what it excepts, a tab, then {}", self.reason);
        let (listed, findings) = Listed::read(tree, self.path, 1, rule, &form);
        let rows = listed
            .rows()
            .into_iter()
            .map(|(key, line)| Row {
                entry: key.concat(),
                line,
            })
            .collect();
        Ok((rows, findings))
    }

    /// The finding that `row` excepts nothing any more.
    fn unused(self, row: &Row, rule: &'static str) -> Finding {
        Finding {
            path: self.path.to_owned(),
            line: row.line,
            column: 0,
            rule,
            message: format!(
                "lists {}, which {}: take the row out, the list only shrinks",
                row.entry, self.unused
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Exceptions, Row};
    use crate::Tree;

    /// A list of the tests'.
    const LIST: Exceptions = Exceptions {
        path: "ci/list.tsv",
        reason: "why",
        unused: "is no name now",
    };

    /// Verifies: REQ-CI-40. Technique: partition. Oracle: specification.
    /// A list's rows, read as every list of exceptions is: a comment and a
    /// blank line name nothing, a row without its reason or with blanks for
    /// one is a finding and is a row all the same, a row that names nothing
    /// is a finding and no row; an absent list is a finding of its own, and
    /// one that is no text excepts nothing.
    #[test]
    fn a_list_is_read_into_its_rows_and_a_row_without_a_reason_is_found() {
        let mut tree = Tree::new();
        tree.insert(
            LIST.path,
            "# a comment\n\nfirst\twhy it stands\nbare\nblank\t \n\tno entry\n",
        );
        let (rows, findings) = LIST.rows(&tree, "\u{a7}0").expect("a list");
        let row = |entry: &str, line| Row {
            entry: entry.to_owned(),
            line,
        };
        assert_eq!(rows, [row("first", 3), row("bare", 4), row("blank", 5)]);
        let said: Vec<(usize, String)> = findings
            .into_iter()
            .map(|finding| (finding.line, finding.message))
            .collect();
        let without = |entry: &str| {
            format!(
                "lists {entry} without all of its columns: write what it excepts, a tab, then why"
            )
        };
        assert_eq!(
            said,
            [
                (4, without("bare")),
                (5, without("blank")),
                (6, without(""))
            ]
        );
        assert_eq!(
            LIST.unused(&rows[0], "\u{a7}0").message,
            "lists first, which is no name now: take the row out, the list only shrinks"
        );
        let absent = LIST.rows(&Tree::new(), "\u{a7}0").expect_err("no list");
        assert_eq!((absent.path.as_str(), absent.line), (LIST.path, 0));
        assert!(absent.message.starts_with("is no file of the tree"));
        let mut tree = Tree::new();
        tree.insert(LIST.path, [0xff, 0xfe]);
        let (rows, findings) = LIST.rows(&tree, "\u{a7}0").expect("a list");
        assert_eq!(rows, []);
        assert!(
            findings[0].message.starts_with("is no UTF-8 text"),
            "{}",
            findings[0].message
        );
    }
}
