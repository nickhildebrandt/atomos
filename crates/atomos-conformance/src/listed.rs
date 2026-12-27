// SPDX-License-Identifier: Apache-2.0

//! A list of `ci/` that names the exceptions to a rule: tab-separated rows,
//! comments (`#`) and blank lines aside, each row the columns that say
//! what it excepts -- its key -- and then why.
//!
//! A rule that has such a list holds the list equal to what the tree
//! excepts, both ways: a breach the list does not name is a finding, and
//! so is a row that names no breach any more, so that the list only
//! shrinks (decision 0279, section 5, until its one rule of every list
//! holds this one too). A row without its reason -- or with blanks for
//! one -- is a finding, and still excepts what it names: one finding for
//! one cause; a row that names nothing before its tab is a finding, and
//! excepts nothing. A row whose key an earlier row names is a finding
//! too, and so is a list that is no UTF-8 text, which excepts nothing.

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
            if key.len() < keys || key.iter().any(String::is_empty) || reason.trim().is_empty() {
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
                // A row that names nothing excepts nothing.
                if key.iter().any(String::is_empty) {
                    continue;
                }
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

    /// The finding of `rule` that `tree` holds no list at `path`, for a
    /// rule that cannot hold the tree without its list (D8): a list of its
    /// header alone excepts nothing, and an absent one is no such list.
    pub(crate) fn absent(tree: &Tree, path: &'static str, rule: &'static str) -> Option<Finding> {
        tree.file(path).is_none().then(|| Finding {
            path: path.to_owned(),
            line: 0,
            column: 0,
            rule,
            message: "is no file of the tree, and the rule reads its exceptions there: restore \
                      the list -- its header alone, where nothing is excepted"
                .to_owned(),
        })
    }

    /// Whether the list excepts `key`.
    pub(crate) fn admits(&self, key: &[&str]) -> bool {
        self.rows
            .keys()
            .any(|row| row.iter().map(String::as_str).eq(key.iter().copied()))
    }

    /// Every row's key, with its line, in the order of the lines.
    pub(crate) fn rows(&self) -> Vec<(&[String], usize)> {
        let mut rows: Vec<(&[String], usize)> = self
            .rows
            .iter()
            .map(|(key, line)| (key.as_slice(), *line))
            .collect();
        rows.sort_by_key(|(_, line)| *line);
        rows
    }

    /// The key of every row whose first column is `first`: a file's rows.
    pub(crate) fn keys_of<'a>(&'a self, first: &'a str) -> impl Iterator<Item = Vec<String>> + 'a {
        self.rows
            .keys()
            .filter(move |key| key.first().is_some_and(|column| column == first))
            .cloned()
    }

    /// The findings of `rule` for every row of a file `tree` judges
    /// ([`Tree::judges`]) whose key `excepted` does not hold: a row that
    /// excepts nothing the tree breaches any more, said by `said` from its
    /// key, whose first column is the file's path.
    pub(crate) fn unused(
        &self,
        tree: &Tree,
        excepted: &[Vec<String>],
        rule: &'static str,
        said: impl Fn(&[String]) -> String,
    ) -> Vec<Finding> {
        self.rows
            .iter()
            .filter(|(key, _)| key.first().is_none_or(|path| tree.judges(path)))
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
    /// its reason, one with blanks for it, one without a key's column, one
    /// that names nothing, a comment and a blank line). Oracle:
    /// specification -- the list's header.
    #[test]
    fn a_row_without_a_column_is_said_and_still_excepts_what_it_names() {
        let (listed, findings) =
            read("# a comment\n\na.rs\tf\twhy it is so\nb.rs\tg\nc.rs\n\td\twhy\ne.rs\th\t \n");
        assert!(listed.admits(&["a.rs", "f"]));
        assert!(listed.admits(&["b.rs", "g"]));
        assert!(listed.admits(&["e.rs", "h"]));
        assert!(!listed.admits(&["a.rs", "g"]));
        // A row that names nothing is no row; the rows in their lines' order.
        assert!(!listed.admits(&["", "d"]));
        let lines: Vec<usize> = listed.rows().into_iter().map(|(_, line)| line).collect();
        assert_eq!(lines, [3, 4, 5, 7]);
        assert_eq!(
            findings,
            [
                "ci/listed.tsv:4:0: lists b.rs without all of its columns: write \
                 <path>\t<name>\t<why> (\u{a7}0)",
                "ci/listed.tsv:5:0: lists c.rs without all of its columns: write \
                 <path>\t<name>\t<why> (\u{a7}0)",
                "ci/listed.tsv:6:0: lists  without all of its columns: write \
                 <path>\t<name>\t<why> (\u{a7}0)",
                "ci/listed.tsv:7:0: lists e.rs without all of its columns: write \
                 <path>\t<name>\t<why> (\u{a7}0)",
            ]
        );
        // An absent list is said, for a rule that cannot hold the tree
        // without it; a present one is not.
        let absent = Listed::absent(&Tree::new(), LIST, "\u{a7}0").expect("absent");
        assert_eq!((absent.path.as_str(), absent.line), (LIST, 0));
        let mut tree = Tree::new();
        tree.insert(LIST, "# header\n");
        assert_eq!(Listed::absent(&tree, LIST, "\u{a7}0"), None);
    }

    /// Verifies: REQ-CI-42. Technique: state transition (a row used, a row
    /// left over). Oracle: specification -- the list only shrinks.
    #[test]
    fn a_row_that_excepts_nothing_any_more_is_said_at_its_line() {
        let (listed, _) = read("a.rs\tf\twhy\nb.rs\tg\twhy\n");
        let found = listed.unused(
            &Tree::new(),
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
        assert_eq!(
            absent.unused(&Tree::new(), &[], "\u{a7}0", |_| String::new()),
            []
        );
    }

    /// Verifies: REQ-CI-42.
    ///
    /// Roadmap M0.213, step 4. Technique: equivalence
    /// partitioning of a row's file in a change's part of the tree --
    /// touched, untouched, taken out. Oracle: [`Tree::judges`] -- a row of a
    /// touched file is judged, and of a file gone, and one of an untouched
    /// file is left as the base has it.
    #[test]
    fn a_part_of_the_tree_judges_the_rows_of_the_files_it_holds_and_of_those_gone() {
        let (listed, _) = read("a.rs\tf\twhy\nb.rs\tg\twhy\nc.rs\th\twhy\n");
        let whole = ["a.rs", "b.rs"].map(str::to_owned);
        let mut part = Tree {
            whole: Some(std::sync::Arc::new(whole.into_iter().collect())),
            ..Tree::new()
        };
        part.insert("a.rs", "");
        let found = listed.unused(&part, &[], "\u{a7}0", |key| key.join(" "));
        let said: Vec<String> = found
            .iter()
            .map(|finding| finding.message.clone())
            .collect();
        assert_eq!(
            said,
            [
                "a.rs f: take the row out, the list only shrinks",
                "c.rs h: take the row out, the list only shrinks"
            ]
        );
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
