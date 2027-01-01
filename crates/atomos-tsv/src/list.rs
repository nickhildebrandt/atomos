// SPDX-License-Identifier: Apache-2.0

//! A list's rows, each read against what its list declares.
//!
//! A row is its columns, a tab between two: the declared ones in their
//! order -- an optional `[key:]` column where the row has it -- and, before
//! `why` (or at the row's end, in a list without one), a debt's columns,
//! `until: <YYYY-MM-DD>` and `row: M<milestone>.<item>`, and a grant's,
//! `granted: Q-<n>`, each at most once and in that order.
//!
//! In a list that declares what a row excepts whole (`# whole:`), a row
//! names its scope where its keyed columns stand: one of them, or the word
//! [`WHOLE`] for the whole of its subject (CONTRIBUTING §7, archreview-r29
//! R29-9: a row whose lines were left out read as the whole file).

use crate::Undeclared;
use crate::declaration::{self, Column, DEBT_KEYS, Declaration, WHY};

/// A row of a list, as its declaration reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    /// Its line in the list, from one.
    pub line: usize,
    /// What it is about: its named columns but the reason, a tab between.
    pub subject: String,
    /// Its first column, whose crate its figure counts to.
    pub first: String,
    /// Its reason, where its list has one.
    pub why: String,
    /// Its figure, where its list declares one: the unit and the number.
    pub figure: Option<(String, u64)>,
    /// Its last day, as written.
    pub until: Option<String>,
    /// The roadmap row whose work ends it, as written.
    pub ended_by: Option<String>,
    /// The owner's grant it cites, as written.
    pub granted: Option<String>,
    /// The list's optional `[key:]` columns it has, as written, in order:
    /// what narrows what it is about, as `lines: 3-9` does a file.
    pub keyed: Vec<String>,
    /// Whether it says [`WHOLE`] where its keyed columns stand: its scope
    /// is the whole of its subject.
    pub whole: bool,
}

/// The word a row of a list that declares `# whole:` writes for its scope
/// where it excepts the whole of its subject.
pub const WHOLE: &str = "whole";

impl Row {
    /// Whether the row says it is a debt.
    #[must_use]
    pub fn is_debt(&self) -> bool {
        self.until.is_some() || self.ended_by.is_some()
    }

    /// Its named columns but the reason, each as written, in their order:
    /// what [`Row::subject`] holds, a column at a time.
    #[must_use = "the named columns are what the row is about"]
    pub fn named(&self) -> std::str::Split<'_, char> {
        self.subject.split('\t')
    }
}

atomos_error::error! {
    /// What makes a line no row of its list, each condition a variant.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Misread {
        /// Two tabs in a row, or one at an end.
        #[error("has an empty column: separate its columns by one tab each")]
        EmptyColumn,
        /// Fewer columns than declared.
        #[error("has no column `{0}`, which its list declares: write it, a tab before it")]
        Missing(String),
        /// A figure that is no whole number.
        #[error("says `{0}` where its figure, a whole number, stands")]
        NotAFigure(String),
        /// A keyed column where a named one stands, or past the row's end.
        #[error(
            "has `{0}` out of place or misspelt: a key's column stands where `# columns:` declares it, \
             written `key: value`"
        )]
        Misplaced(String),
        /// A debt's or a grant's column misspelt or out of order.
        #[error(
            "has `{0}` out of place or misspelt: write until: <YYYY-MM-DD>, row: M<milestone>.<item> \
             and granted: Q-<n>, each a column, in that order, before its why"
        )]
        DebtMisplaced(String),
        /// More columns than declared.
        #[error(
            "has more columns than its list declares, from `{0}` on: declare the column in `# \
             columns:`, or take it off"
        )]
        TooMany(String),
    }
}

/// The key a column is written with, where it begins `<key>:` -- in lower
/// case, as every key is, spaced in any way after the key -- and the key is
/// one of `keys`. A reason that begins `Row:` or `Until:` is a reason.
fn looks_keyed<'a>(column: &str, keys: &[&'a str]) -> Option<&'a str> {
    let (key, _) = column.split_once(':')?;
    let key = key.trim_end();
    keys.iter().copied().find(|known| *known == key)
}

/// The declaration of the list `text`, held to the columns its reader
/// reads, `columns`, each as `# columns:` writes it -- a name, `#<unit>`, or
/// `[<key>:]` -- in their order: what a reader of a list whose rows may
/// carry a keyed column, a figure, or a debt's or a grant's columns reads
/// its rows by ([`rows`]), as a [`crate::Form`] is held to a list of named
/// columns alone.
///
/// # Errors
///
/// [`Undeclared`]: the header is no declaration, or declares other
/// columns.
pub fn declaration(text: &str, columns: &[&str]) -> Result<Declaration, Undeclared> {
    let declaration = declaration::declared(text, true).map_err(Undeclared::Malformed)?;
    let declared: Vec<String> = declaration
        .columns
        .iter()
        .map(|column| match column {
            Column::Named(name) => name.clone(),
            Column::Figure(unit) => format!("#{unit}"),
            Column::Keyed(key) => format!("[{key}:]"),
        })
        .collect();
    if declared.iter().eq(columns.iter()) {
        Ok(declaration)
    } else {
        Err(Undeclared::Other {
            declared: declared.join(" "),
            read: columns.join(" "),
        })
    }
}

/// The rows of the list `text` holds, read against `declaration`; and,
/// apart, each row that is not what the declaration says, by its line, with
/// why.
#[must_use]
pub fn rows(text: &str, declaration: &Declaration) -> (Vec<Row>, Vec<(usize, Misread)>) {
    let mut rows = Vec::new();
    let mut wrong = Vec::new();
    let mut keys: Vec<&str> = DEBT_KEYS.to_vec();
    keys.extend(declaration.keys());
    for (index, line) in text.lines().enumerate() {
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        match row(index + 1, line, declaration, &keys) {
            Ok(row) => rows.push(row),
            Err(why) => wrong.push((index + 1, why)),
        }
    }
    (rows, wrong)
}

/// The row `line` at `number`, or why it is not one.
fn row(
    number: usize,
    line: &str,
    declaration: &Declaration,
    keys: &[&str],
) -> Result<Row, Misread> {
    let columns: Vec<&str> = line.split('\t').collect();
    if columns.iter().any(|column| column.trim().is_empty()) {
        return Err(Misread::EmptyColumn);
    }
    let mut row = Row {
        line: number,
        subject: String::new(),
        first: String::new(),
        why: String::new(),
        figure: None,
        until: None,
        ended_by: None,
        granted: None,
        keyed: Vec::new(),
        whole: false,
    };
    let mut at = 0;
    let mut subjects = Vec::new();
    let mut debt_read = false;
    for column in &declaration.columns {
        if matches!(column, Column::Named(name) if name == WHY) {
            at = debt(&columns, at, &mut row)?;
            debt_read = true;
        }
        match column {
            Column::Keyed(key) => {
                if let Some(said) = columns.get(at)
                    && said
                        .strip_prefix(key.as_str())
                        .and_then(|said| said.strip_prefix(": "))
                        .is_some_and(|value| !value.trim().is_empty())
                {
                    row.keyed.push((*said).to_owned());
                    at += 1;
                } else if declaration.whole.is_some()
                    && row.keyed.is_empty()
                    && !row.whole
                    && columns.get(at) == Some(&WHOLE)
                {
                    row.whole = true;
                    at += 1;
                }
            }
            Column::Named(name) => {
                let said = positional(&columns, at, name, keys)?;
                if name == WHY {
                    said.clone_into(&mut row.why);
                } else {
                    subjects.push(said);
                }
                at += 1;
            }
            Column::Figure(unit) => {
                let said = positional(&columns, at, &format!("#{unit}"), keys)?;
                let figure = said
                    .parse::<u64>()
                    .ok()
                    .filter(|_| said.bytes().all(|byte| byte.is_ascii_digit()))
                    .ok_or_else(|| Misread::NotAFigure(said.to_owned()))?;
                row.figure = Some((unit.clone(), figure));
                at += 1;
            }
        }
    }
    if !debt_read {
        at = debt(&columns, at, &mut row)?;
    }
    if let Some(more) = columns.get(at) {
        return Err(match looks_keyed(more, keys) {
            Some(_) => Misread::Misplaced((*more).to_owned()),
            None => Misread::TooMany((*more).to_owned()),
        });
    }
    subjects
        .first()
        .copied()
        .unwrap_or_default()
        .clone_into(&mut row.first);
    row.subject = subjects.join("\t");
    Ok(row)
}

/// The column a declared `name` reads at `at`, which no key may take.
fn positional<'a>(
    columns: &[&'a str],
    at: usize,
    name: &str,
    keys: &[&str],
) -> Result<&'a str, Misread> {
    let said = columns
        .get(at)
        .ok_or_else(|| Misread::Missing(name.to_owned()))?;
    if looks_keyed(said, keys).is_some() {
        return Err(Misread::Misplaced((*said).to_owned()));
    }
    Ok(said)
}

/// The debt's and the grant's columns at `at` read into `row`, in their
/// order; where the next column is read.
fn debt(columns: &[&str], mut at: usize, row: &mut Row) -> Result<usize, Misread> {
    let mut next = 0;
    while let Some(said) = columns.get(at) {
        let Some(key) = looks_keyed(said, &DEBT_KEYS) else {
            break;
        };
        let rank = DEBT_KEYS
            .iter()
            .position(|known| *known == key)
            .unwrap_or(DEBT_KEYS.len());
        let value = said
            .strip_prefix(key)
            .and_then(|rest| rest.strip_prefix(": "))
            .filter(|value| !value.trim().is_empty() && value.trim() == *value);
        let Some(value) = value.filter(|_| rank >= next) else {
            return Err(Misread::DebtMisplaced((*said).to_owned()));
        };
        let slot = match rank {
            0 => &mut row.until,
            1 => &mut row.ended_by,
            _ => &mut row.granted,
        };
        *slot = Some(value.to_owned());
        next = rank + 1;
        at += 1;
    }
    Ok(at)
}

#[cfg(test)]
mod tests {
    use super::{Row, declaration, rows};
    use crate::Undeclared;
    use crate::declaration::{Malformed, declared};

    fn read(columns: &str, text: &str) -> (Vec<Row>, Vec<String>) {
        let declaration =
            declared(&format!("# kind: data\n# columns:\t{columns}\n"), true).expect("declared");
        let (rows, wrong) = rows(text, &declaration);
        (
            rows,
            wrong
                .into_iter()
                .map(|(line, why)| format!("{line}: {why}"))
                .collect(),
        )
    }

    /// Partition over a row's forms against the declaration's grammar: the
    /// optional columns present and absent, the debt's in its place, the
    /// figure, and every way a row is not its list's.
    /// Verifies: C-LISTS-1
    #[test]
    fn a_row_is_read_by_its_list_s_columns() {
        let (rows, wrong) = read(
            "path\t[lines:]\t#lines\twhy\t[varies:]",
            "# comment\n\na.rs\tlines: 3\t7\tuntil: 2027-01-31\trow: M0.8\tgranted: Q-9\twhy\tvaries: timing\nb.rs\t0\twhy\n",
        );
        assert_eq!(wrong, Vec::<String>::new());
        assert_eq!(
            rows[0],
            Row {
                line: 3,
                subject: "a.rs".to_owned(),
                first: "a.rs".to_owned(),
                why: "why".to_owned(),
                figure: Some(("lines".to_owned(), 7)),
                until: Some("2027-01-31".to_owned()),
                ended_by: Some("M0.8".to_owned()),
                granted: Some("Q-9".to_owned()),
                keyed: vec!["lines: 3".to_owned(), "varies: timing".to_owned()],
                whole: false,
            }
        );
        assert_eq!(rows[1].keyed, Vec::<String>::new());
        assert!(rows[0].is_debt());
        assert_eq!(
            (rows[1].line, rows[1].figure.clone(), rows[1].is_debt()),
            (4, Some(("lines".to_owned(), 0)), false)
        );
        for (text, why) in [
            ("a.rs\t\t7\twhy", "1: has an empty column"),
            ("a.rs\t7\twhy\t", "1: has an empty column"),
            (
                "a.rs\t7",
                "1: has no column `why`, which its list declares: write it, a tab before it",
            ),
            ("a.rs\tseven\twhy", "1: says `seven` where its figure"),
            ("a.rs\t-1\twhy", "1: says `-1` where its figure"),
            (
                "a.rs\t7\twhy\tmore",
                "1: has more columns than its list declares, from `more` on",
            ),
            (
                "a.rs\t7\trow: M0.8\tuntil: 2027-01-31\twhy",
                "1: has `until: 2027-01-31` out of place",
            ),
            (
                "a.rs\t7\tUntil: 2027-01-31\twhy",
                "1: has more columns than its list declares, from `why` on",
            ),
            (
                "a.rs\t7\tuntil:2027-01-31\twhy",
                "1: has `until:2027-01-31` out of place",
            ),
            (
                "a.rs\t7\tuntil:  2027-01-31\twhy",
                "1: has `until:  2027-01-31` out of place",
            ),
            (
                "a.rs\tuntil: 2027-01-31\t7\twhy",
                "1: has `until: 2027-01-31` out of place",
            ),
            ("a.rs\t7\twhy\tlines: 3", "1: has `lines: 3` out of place"),
            (
                "a.rs\t7\tLines: 3\twhy",
                "1: has more columns than its list declares, from `why` on",
            ),
            (
                "a.rs\t7\twhy\tgranted: Q-1",
                "1: has `granted: Q-1` out of place",
            ),
        ] {
            let (_, wrong) = read("path\t[lines:]\t#lines\twhy\t[varies:]", text);
            assert!(
                wrong.len() == 1 && wrong[0].starts_with(why),
                "{text:?}: {wrong:?}"
            );
        }
        // A key is written in lower case: a reason may begin with a key's
        // word written otherwise.
        let (rows, wrong) = read("path\twhy", "a.rs\tRow: the first of a table\n");
        assert_eq!(
            (rows[0].subject.as_str(), rows[0].is_debt(), wrong.len()),
            ("a.rs", false, 0)
        );
    }

    /// Verifies: REQ-CI-667, C-LISTS-1. Technique: partition over a
    /// scope's forms in a list that declares `# whole:` -- the word
    /// `whole`, a keyed column, neither, and `whole` where the list
    /// declares no whole. Oracle: specification (CONTRIBUTING §7's
    /// grammar).
    #[test]
    fn a_row_of_a_whole_list_names_its_scope_by_a_key_or_the_word_whole() {
        let declaration = declared(
            "# kind: exceptions\n# whole: #lines\n# columns:\tpath\t[lines:]\twhy\n",
            false,
        )
        .expect("declared");
        let (rows, wrong) = rows(
            "a.rs\twhole\tuntil: 2027-01-31\trow: M0.8\twhy\n\
             b.rs\tlines: 3\twhy\nc.rs\tuntil: 2027-01-31\trow: M0.8\twhy\n\
             d.rs\twhole\tlines: 3\twhy\n",
            &declaration,
        );
        let scopes: Vec<_> = rows
            .iter()
            .map(|row| {
                (
                    row.subject.as_str(),
                    row.whole,
                    row.keyed.clone(),
                    row.why.as_str(),
                )
            })
            .collect();
        assert_eq!(
            scopes,
            [
                ("a.rs", true, vec![], "why"),
                ("b.rs", false, vec!["lines: 3".to_owned()], "why"),
                ("c.rs", false, vec![], "why"),
            ]
        );
        assert_eq!(wrong.len(), 1, "{wrong:?}");
        assert_eq!(wrong[0].0, 4);
        // A list that declares no whole reads the word as any other text.
        let (rows, _) = read("path\t[lines:]\twhy", "a.rs\twhole\n");
        assert_eq!((rows[0].whole, rows[0].why.as_str()), (false, "whole"));
    }

    /// Boundary: in a list without a reason, the debt's columns end the row.
    /// Verifies: C-LISTS-1
    #[test]
    fn a_reasonless_list_s_debt_ends_its_rows() {
        let (rows, wrong) = read(
            "path\t#lines",
            "a.rs\t3\tgranted: Q-7\nb\tc\td\te\tsubject\n",
        );
        assert_eq!(rows[0].granted.as_deref(), Some("Q-7"));
        assert_eq!(
            wrong,
            ["2: says `c` where its figure, a whole number, stands"]
        );
        let (rows, _) = read(
            "crate\tthe literal\twhy",
            "atomos-a\tthe literal\tthe claim\n",
        );
        assert_eq!(
            (rows[0].subject.as_str(), rows[0].first.as_str()),
            ("atomos-a\tthe literal", "atomos-a")
        );
    }

    /// Verifies: REQ-CI-6087. Technique: partition over a list's header
    /// against the columns its reader reads -- the same, a keyed column
    /// and a figure as written, other names, another order, a key the
    /// reader does not read, no declaration. Oracle: specification
    /// (CONTRIBUTING §10's `# columns:` grammar: a name, `#<unit>`,
    /// `[<key>:]`).
    #[test]
    fn a_list_s_header_declares_the_columns_its_reader_reads() {
        let header = |columns: &str| format!("# kind: exceptions\n# columns:\t{columns}\n");
        let read = ["path", "[lines:]", "#lines", "why"];
        assert_eq!(
            declaration(&header("path\t[lines:]\t#lines\twhy"), &read),
            Ok(declared(&header("path\t[lines:]\t#lines\twhy"), true).expect("declared"))
        );
        for (columns, said) in [
            ("file\t[lines:]\t#lines\twhy", "file [lines:] #lines why"),
            ("path\t#lines\t[lines:]\twhy", "path #lines [lines:] why"),
            ("path\t[sites:]\t#lines\twhy", "path [sites:] #lines why"),
            ("path\t#lines\twhy", "path #lines why"),
        ] {
            assert_eq!(
                declaration(&header(columns), &read),
                Err(Undeclared::Other {
                    declared: said.to_owned(),
                    read: "path [lines:] #lines why".to_owned()
                })
            );
        }
        let undeclared = declaration("a.rs\t3\twhy\n", &read).expect_err("no header");
        assert_eq!(
            undeclared,
            Undeclared::Malformed(vec![(0, Malformed::NoKind), (0, Malformed::NoColumns)])
        );
    }

    /// Verifies: REQ-CI-6087. Technique: partition over a row's named
    /// columns -- one, two with a keyed column and a debt between, three
    /// beside a figure. Oracle: specification (a row's named columns are
    /// the declared names but `why`, in their order, each as written).
    #[test]
    fn a_row_s_named_columns_are_its_declared_names_in_their_order() {
        for (columns, text, named) in [
            ("path\twhy", "a.rs\tthe claim\n", vec!["a.rs"]),
            (
                "kind\t[varies:]\tname\twhy",
                "crate\tvaries: timing\tatomos-a\tuntil: 2027-01-31\trow: M0.8\tthe claim\n",
                vec!["crate", "atomos-a"],
            ),
            (
                "crate\t#lines\ttest\tthe literal\twhy",
                "atomos-a\t3\ttests/a.rs\tTIMEOUT\tthe claim\n",
                vec!["atomos-a", "tests/a.rs", "TIMEOUT"],
            ),
        ] {
            let (rows, wrong) = read(columns, text);
            assert_eq!(wrong, Vec::<String>::new(), "{text:?}");
            assert_eq!(rows[0].named().collect::<Vec<_>>(), named, "{text:?}");
        }
    }
}
