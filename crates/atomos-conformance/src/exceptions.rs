// SPDX-License-Identifier: Apache-2.0

//! A list of exceptions under `ci/`, as the rules that allow one read it.
//!
//! A rule that holds every file of a kind, and allows the few that must
//! differ, names them in a list of its own -- `ci/long-files.tsv`,
//! `ci/own-binaries.tsv` -- a row a path, a tab, and the reason it is
//! excepted. Lines that are empty or begin with `#` are the list's header
//! and comments. The list only shrinks: the rule fails a row whose path no
//! longer needs the exception, so that an exception outlives nothing it
//! was written for. A list that is absent is a finding, never an empty
//! list (defect D8): the rule could not read what it was told to.

use std::collections::{BTreeMap, BTreeSet};

use crate::{Finding, Tree};

/// A list of exceptions, read: each path it excepts, with the line of the
/// row that names it first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct List<'a> {
    /// The list's path, from the repository's root.
    path: &'static str,
    /// The paragraph of the rule that reads it.
    rule: &'static str,
    /// Each path excepted, and the line, from one, of its first row.
    rows: BTreeMap<&'a str, usize>,
}

impl<'a> List<'a> {
    /// The list at `path` of `tree`, read for `rule`, and a finding for
    /// each row it cannot take -- one that names no path, or gives no
    /// reason; or the finding that the list is absent, or no text.
    pub(crate) fn read(
        tree: &'a Tree,
        path: &'static str,
        rule: &'static str,
    ) -> Result<(Self, Vec<Finding>), Finding> {
        let whole = |message: String| Finding {
            path: path.to_owned(),
            line: 0,
            column: 0,
            rule,
            message,
        };
        let bytes = tree.file(path).ok_or_else(|| {
            whole(
                "is no file of the tree, and the rule reads its exceptions there: restore the \
                 list -- its header alone, where nothing is excepted"
                    .to_owned(),
            )
        })?;
        let text = std::str::from_utf8(bytes)
            .map_err(|why| whole(format!("is no text the rule can read ({why})")))?;
        let mut rows = BTreeMap::new();
        let mut findings = Vec::new();
        for (index, row) in text.lines().enumerate() {
            if row.trim().is_empty() || row.starts_with('#') {
                continue;
            }
            let line = index + 1;
            let (entry, reason) = row.split_once('\t').unwrap_or((row, ""));
            if entry.is_empty() {
                findings.push(Finding {
                    line,
                    ..whole("names no path: a row is a path, a tab, and its reason".to_owned())
                });
                continue;
            }
            if reason.trim().is_empty() {
                findings.push(Finding {
                    line,
                    ..whole(format!(
                        "lists {entry} without its reason: say, after a tab, why it is \
                         excepted and what would end the exception"
                    ))
                });
            }
            rows.entry(entry).or_insert(line);
        }
        Ok((Self { path, rule, rows }, findings))
    }

    /// Whether the list excepts `entry`.
    pub(crate) fn contains(&self, entry: &str) -> bool {
        self.rows.contains_key(entry)
    }

    /// A finding for each path the list excepts that is not of `needed` --
    /// the paths the rule found that the exception still covers -- each
    /// saying, by `said` of its path, why it no longer needs one.
    pub(crate) fn stale(
        &self,
        needed: &BTreeSet<&str>,
        said: impl Fn(&str) -> String,
    ) -> Vec<Finding> {
        self.rows
            .iter()
            .filter(|(entry, _)| !needed.contains(*entry))
            .map(|(entry, line)| Finding {
                path: self.path.to_owned(),
                line: *line,
                column: 0,
                rule: self.rule,
                message: format!("{}: take the line out, the list only shrinks", said(entry)),
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::List;
    use crate::Tree;

    /// A tree of the list `text` at `ci/a.tsv`.
    fn listed(text: &[u8]) -> Tree {
        let mut tree = Tree::new();
        tree.insert("ci/a.tsv", text);
        tree
    }

    /// Verifies: REQ-CI-51. Technique: partition. Oracle: specification.
    /// A row is a path, a tab and its reason; the header, comments and empty
    /// rows are skipped; a row without a path or a reason is a finding at
    /// its line, and a row without a reason still excepts its path.
    #[test]
    fn a_row_is_a_path_a_tab_and_its_reason() {
        let tree = listed(b"# header\n\na.rs\twhy\n\tno path\nb.rs\nc.rs\t \na.rs\tagain\n");
        let (list, findings) = List::read(&tree, "ci/a.tsv", "\u{a7}0").expect("a list");
        let said: Vec<(usize, &str)> = findings
            .iter()
            .map(|finding| (finding.line, finding.message.as_str()))
            .collect();
        assert_eq!(
            said,
            [
                (4, "names no path: a row is a path, a tab, and its reason"),
                (
                    5,
                    "lists b.rs without its reason: say, after a tab, why it is excepted and \
                     what would end the exception"
                ),
                (
                    6,
                    "lists c.rs without its reason: say, after a tab, why it is excepted and \
                     what would end the exception"
                ),
            ]
        );
        assert!(list.contains("a.rs") && list.contains("b.rs") && list.contains("c.rs"));
        assert!(!list.contains("") && !list.contains("# header"));
        // A path listed twice is named by its first row.
        let needed = BTreeSet::from(["b.rs", "c.rs"]);
        let stale = list.stale(&needed, |entry| format!("{entry} is short"));
        assert_eq!(stale.len(), 1);
        assert_eq!(
            (stale[0].path.as_str(), stale[0].line, stale[0].column),
            ("ci/a.tsv", 3, 0)
        );
        assert_eq!(
            stale[0].message,
            "a.rs is short: take the line out, the list only shrinks"
        );
    }

    /// Verifies: REQ-CI-51. Technique: partition. Oracle: specification.
    /// A list that is absent, or no text, is a finding on the list as a
    /// whole (D8), never an empty list.
    #[test]
    fn an_absent_or_unreadable_list_is_a_finding() {
        let absent = List::read(&Tree::new(), "ci/a.tsv", "\u{a7}0").expect_err("absent");
        assert_eq!((absent.path.as_str(), absent.line), ("ci/a.tsv", 0));
        assert!(
            absent.message.starts_with("is no file of the tree"),
            "{}",
            absent.message
        );
        let tree = listed(&[0xff]);
        let unread = List::read(&tree, "ci/a.tsv", "\u{a7}0").expect_err("no text");
        assert!(
            unread.message.starts_with("is no text the rule can read ("),
            "{}",
            unread.message
        );
    }
}
