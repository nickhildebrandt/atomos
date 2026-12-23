// SPDX-License-Identifier: Apache-2.0

//! A list of `ci/` that names the exceptions to a rule: tab-separated rows,
//! comments (`#`) and blank lines aside, each row the columns that say
//! what it excepts -- its key -- and then why.
//!
//! A rule that has such a list holds the list equal to what the tree
//! excepts, both ways: a breach the list does not name is a finding, and
//! so is a row that names no breach any more, so that the list only
//! shrinks (decision 0279, section 5, until its one rule of every list
//! holds this one too). A row without its reason is a finding, and still
//! excepts what it names: one finding for one cause. So is a row whose key
//! an earlier row names, and a list that is no UTF-8 text, which excepts
//! nothing.

use std::collections::BTreeMap;

use crate::{Finding, Tree};

/// A list, read.
#[derive(Debug, Clone, Default)]
pub(crate) struct Listed {
    /// The list's path, from the root.
    path: &'static str,
    /// Each row by its key: its line, from one.
    rows: BTreeMap<Vec<String>, usize>,
}

impl Listed {
    /// The list at `path` of `tree`, each row `keys` columns and a reason,
    /// and the findings of `rule` for rows that lack a column or repeat a
    /// key, or for a list that is no text. A tree without the list excepts
    /// nothing.
    pub(crate) fn read(
        tree: &Tree,
        path: &'static str,
        keys: usize,
        rule: &'static str,
        form: &str,
    ) -> (Self, Vec<Finding>) {
        let mut listed = Self {
            path,
            rows: BTreeMap::new(),
        };
        let mut findings = Vec::new();
        let text = match std::str::from_utf8(tree.file(path).unwrap_or_default()) {
            Ok(text) => text,
            Err(why) => {
                findings.push(Finding {
                    path: path.to_owned(),
                    line: 0,
                    column: 0,
                    rule,
                    message: format!("is no UTF-8 text ({why}): write the list as text"),
                });
                ""
            }
        };
        for (index, line) in text.lines().enumerate() {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let columns: Vec<&str> = line.splitn(keys + 1, '\t').collect();
            let key: Vec<String> = columns
                .iter()
                .take(keys)
                .map(|column| (*column).to_owned())
                .collect();
            let reason = columns.get(keys).copied().unwrap_or_default();
            if key.len() < keys || key.iter().any(String::is_empty) || reason.is_empty() {
                findings.push(Finding {
                    path: path.to_owned(),
                    line: index + 1,
                    column: 0,
                    rule,
                    message: format!(
                        "lists {} without all of its columns: write {form}",
                        columns.first().copied().unwrap_or_default()
                    ),
                });
            }
            if let Some(first) = listed.rows.get(&key) {
                findings.push(Finding {
                    path: path.to_owned(),
                    line: index + 1,
                    column: 0,
                    rule,
                    message: format!(
                        "lists {} again, which line {first} lists: take the row out",
                        key.join(" ")
                    ),
                });
                continue;
            }
            listed.rows.insert(key, index + 1);
        }
        (listed, findings)
    }

    /// Whether the list excepts `key`.
    pub(crate) fn admits(&self, key: &[&str]) -> bool {
        self.rows
            .keys()
            .any(|row| row.iter().map(String::as_str).eq(key.iter().copied()))
    }

    /// The key of every row whose first column is `first`: a file's rows.
    pub(crate) fn keys_of<'a>(&'a self, first: &'a str) -> impl Iterator<Item = Vec<String>> + 'a {
        self.rows
            .keys()
            .filter(move |key| key.first().is_some_and(|column| column == first))
            .cloned()
    }

    /// The findings of `rule` for every row whose key `excepted` does not
    /// hold: a row that excepts nothing the tree breaches any more, said by
    /// `said` from its key.
    pub(crate) fn unused(
        &self,
        excepted: &[Vec<String>],
        rule: &'static str,
        said: impl Fn(&[String]) -> String,
    ) -> Vec<Finding> {
        self.rows
            .iter()
            .filter(|(key, _)| !excepted.contains(key))
            .map(|(key, line)| Finding {
                path: self.path.to_owned(),
                line: *line,
                column: 0,
                rule,
                message: format!("{}: take the row out, the list only shrinks", said(key)),
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::Listed;
    use crate::Tree;

    const LIST: &str = "ci/listed.tsv";

    fn read(text: &str) -> (Listed, Vec<String>) {
        let mut tree = Tree::new();
        tree.insert(LIST, text);
        let (listed, findings) = Listed::read(&tree, LIST, 2, "\u{a7}0", "<path>\t<name>\t<why>");
        (listed, findings.iter().map(ToString::to_string).collect())
    }

    /// Verifies: REQ-CI-42. Technique: partition (a row whole, one without
    /// its reason, one without a key's column, a comment and a blank line).
    /// Oracle: specification -- the list's header.
    #[test]
    fn a_row_without_a_column_is_said_and_still_excepts_what_it_names() {
        let (listed, findings) =
            read("# a comment\n\na.rs\tf\twhy it is so\nb.rs\tg\nc.rs\n\td\twhy\n");
        assert!(listed.admits(&["a.rs", "f"]));
        assert!(listed.admits(&["b.rs", "g"]));
        assert!(!listed.admits(&["a.rs", "g"]));
        assert_eq!(
            findings,
            [
                "ci/listed.tsv:4:0: lists b.rs without all of its columns: write \
                 <path>\t<name>\t<why> (\u{a7}0)",
                "ci/listed.tsv:5:0: lists c.rs without all of its columns: write \
                 <path>\t<name>\t<why> (\u{a7}0)",
                "ci/listed.tsv:6:0: lists  without all of its columns: write \
                 <path>\t<name>\t<why> (\u{a7}0)",
            ]
        );
    }

    /// Verifies: REQ-CI-42. Technique: state transition (a row used, a row
    /// left over). Oracle: specification -- the list only shrinks.
    #[test]
    fn a_row_that_excepts_nothing_any_more_is_said_at_its_line() {
        let (listed, _) = read("a.rs\tf\twhy\nb.rs\tg\twhy\n");
        let found = listed.unused(
            &[vec!["a.rs".to_owned(), "f".to_owned()]],
            "\u{a7}0",
            |key| format!("{} is gone", key.join(" ")),
        );
        let said: Vec<String> = found.iter().map(ToString::to_string).collect();
        assert_eq!(
            said,
            [
                "ci/listed.tsv:2:0: b.rs g is gone: take the row out, the list only shrinks (\u{a7}0)"
            ]
        );
        let (empty, findings) = read("");
        assert!(!empty.admits(&["a.rs", "f"]));
        assert_eq!(findings, Vec::<String>::new());
        let absent = Listed::read(&Tree::new(), LIST, 1, "\u{a7}0", "x").0;
        assert_eq!(absent.unused(&[], "\u{a7}0", |_| String::new()), []);
    }

    /// Verifies: REQ-CI-42. Technique: fault-injection (a key twice, a list
    /// of bytes that are no text). Oracle: specification -- one row a key,
    /// and a list the rule cannot read fails closed.
    #[test]
    fn a_key_listed_twice_and_a_list_that_is_no_text_are_said() {
        let (listed, findings) = read("a.rs\tf\twhy\nb.rs\tg\twhy\na.rs\tf\tagain\n");
        assert!(listed.admits(&["a.rs", "f"]));
        assert_eq!(
            findings,
            [
                "ci/listed.tsv:3:0: lists a.rs f again, which line 1 lists: take the row out (\u{a7}0)"
            ]
        );
        let mut tree = Tree::new();
        tree.insert(LIST, b"a.rs\tf\t\xff\n".as_slice());
        let (listed, findings) = Listed::read(&tree, LIST, 2, "\u{a7}0", "x");
        assert!(!listed.admits(&["a.rs", "f"]));
        assert_eq!(findings.len(), 1);
        assert!(
            findings[0].message.starts_with("is no UTF-8 text"),
            "{findings:?}"
        );
    }
}
