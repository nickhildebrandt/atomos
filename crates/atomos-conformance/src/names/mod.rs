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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Row<'a> {
    /// What it excepts, as written before its tab.
    entry: &'a str,
    /// Its line, from one.
    line: usize,
}

impl Exceptions {
    /// A finding of the list as a whole, or of its `line`, which `message`
    /// says.
    fn finding(self, line: usize, rule: &'static str, message: String) -> Finding {
        Finding {
            path: self.path.to_owned(),
            line,
            column: 0,
            rule,
            message,
        }
    }

    /// The list's rows in `tree`, each that names something -- a comment's
    /// `#` and a blank line name nothing -- and a finding for each without
    /// its reason or with nothing before its tab; or the finding that the
    /// tree holds no list the rule can read.
    fn rows<'a>(
        self,
        tree: &'a Tree,
        rule: &'static str,
    ) -> Result<(Vec<Row<'a>>, Vec<Finding>), Finding> {
        let bytes = tree.file(self.path).ok_or_else(|| {
            self.finding(
                0,
                rule,
                "is no file of the tree, and the rule's exceptions are read from it: restore \
                 the list"
                    .to_owned(),
            )
        })?;
        let text = std::str::from_utf8(bytes).map_err(|why| {
            self.finding(0, rule, format!("is no text the rule can read ({why})"))
        })?;
        let mut rows = Vec::new();
        let mut findings = Vec::new();
        for (index, line) in text.lines().enumerate() {
            if line.trim().is_empty() || line.starts_with('#') {
                continue;
            }
            let (entry, reason) = line.split_once('\t').unwrap_or((line, ""));
            if entry.is_empty() {
                findings.push(self.finding(
                    index + 1,
                    rule,
                    format!(
                        "has a row that names nothing before its tab: write what it excepts, \
                         a tab, then {}",
                        self.reason
                    ),
                ));
                continue;
            }
            if reason.trim().is_empty() {
                findings.push(self.finding(
                    index + 1,
                    rule,
                    format!("lists {entry} without {}: say it after a tab", self.reason),
                ));
            }
            rows.push(Row {
                entry,
                line: index + 1,
            });
        }
        Ok((rows, findings))
    }

    /// The finding that `row` excepts nothing any more.
    fn unused(self, row: Row<'_>, rule: &'static str) -> Finding {
        self.finding(
            row.line,
            rule,
            format!(
                "lists {}, which {}: take the line out, as the list only shrinks",
                row.entry, self.unused
            ),
        )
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
    /// A list's rows: a comment and a blank line name nothing, a row
    /// without its reason is a finding and is a row all the same, a row
    /// that names nothing is a finding and no row; a list absent or no
    /// text is a finding of its own.
    #[test]
    fn a_list_is_read_into_its_rows_and_a_row_without_a_reason_is_found() {
        let mut tree = Tree::new();
        tree.insert(
            LIST.path,
            "# a comment\n\nfirst\twhy it stands\nbare\nblank\t \n\tno entry\n",
        );
        let (rows, findings) = LIST.rows(&tree, "\u{a7}0").expect("a list");
        assert_eq!(
            rows,
            [
                Row {
                    entry: "first",
                    line: 3
                },
                Row {
                    entry: "bare",
                    line: 4
                },
                Row {
                    entry: "blank",
                    line: 5
                },
            ]
        );
        let said: Vec<(usize, String)> = findings
            .into_iter()
            .map(|finding| (finding.line, finding.message))
            .collect();
        assert_eq!(
            said,
            [
                (4, "lists bare without why: say it after a tab".to_owned()),
                (5, "lists blank without why: say it after a tab".to_owned()),
                (
                    6,
                    "has a row that names nothing before its tab: write what it excepts, a \
                     tab, then why"
                        .to_owned()
                ),
            ]
        );
        assert_eq!(
            LIST.unused(rows[0], "\u{a7}0").message,
            "lists first, which is no name now: take the line out, as the list only shrinks"
        );
        let absent = LIST.rows(&Tree::new(), "\u{a7}0").expect_err("no list");
        assert_eq!((absent.path.as_str(), absent.line), (LIST.path, 0));
        assert!(absent.message.starts_with("is no file of the tree"));
        let mut tree = Tree::new();
        tree.insert(LIST.path, [0xff, 0xfe]);
        let unreadable = LIST.rows(&tree, "\u{a7}0").expect_err("no text");
        assert!(
            unreadable
                .message
                .starts_with("is no text the rule can read"),
            "{}",
            unreadable.message
        );
    }
}
