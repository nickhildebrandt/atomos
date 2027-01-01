// SPDX-License-Identifier: MIT OR Apache-2.0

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
//!
//! A row's debt's and grant's columns are handed on as written
//! ([`Row::until`], [`Row::ended_by`], [`Row::granted`]), unread: a debt is
//! a row of the repository's rules, no part of a table's form, and is read
//! and written by its one type, `atomos_roadmap::Debt` (decision 0279 §5;
//! the coordinator's ruling of 2026-12-28 on tsvkinded1's review).

use atomos_text_location::Location;

use crate::Undeclared;
use crate::declaration::{self, Column, DEBT_KEYS, Declaration, WHY};
use crate::line::{self, Line};
use crate::refusal::{Misfit, Refused};

/// A row of a list, as its declaration reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    /// Its line in the list, from one.
    pub line: usize,
    /// What it is about: its named columns but the reason, which
    /// [`Row::named`] gives one by one -- the one way to them.
    pub subject: Subject,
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

/// What a row of a list is about: its named columns but the reason, each
/// as written, in their order. Two rows are about the same where their
/// named columns are the same; the columns themselves are read by
/// [`Row::named`] alone, never split out of a text by hand.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Subject(Vec<String>);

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
    pub fn named(&self) -> Named<'_> {
        Named(self.subject.0.iter())
    }
}

/// A row's named columns, in their order: [`Row::named`].
#[derive(Debug, Clone)]
pub struct Named<'r>(std::slice::Iter<'r, String>);

impl<'r> Iterator for Named<'r> {
    type Item = &'r str;

    fn next(&mut self) -> Option<&'r str> {
        self.0.next().map(String::as_str)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.0.size_hint()
    }
}

impl DoubleEndedIterator for Named<'_> {
    fn next_back(&mut self) -> Option<Self::Item> {
        self.0.next_back().map(String::as_str)
    }
}

impl ExactSizeIterator for Named<'_> {}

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
            at: declaration.at,
            declared: declared.join(" "),
            read: columns.join(" "),
        })
    }
}

/// The rows of the list `text` holds, read against `declaration`; and,
/// apart, each line that is not what the declaration says, at its place,
/// with why.
#[must_use]
pub fn rows(text: &str, declaration: &Declaration) -> (Vec<Row>, Vec<Refused>) {
    let mut rows = Vec::new();
    let mut wrong = Vec::new();
    let mut keys: Vec<&str> = DEBT_KEYS.to_vec();
    keys.extend(declaration.keys());
    for line in line::lines(text) {
        if line.is_prose() {
            continue;
        }
        match row(&line, declaration, &keys) {
            Ok(row) => rows.push(row),
            Err(refused) => wrong.push(refused),
        }
    }
    (rows, wrong)
}

/// The columns of a row being read, each by its first byte, and the line
/// they are on.
struct Read<'l, 't> {
    line: &'l Line<'t>,
    columns: Vec<(usize, &'t str)>,
}

impl<'t> Read<'_, 't> {
    /// The column at `at`, where the row has one.
    fn get(&self, at: usize) -> Option<&'t str> {
        self.columns.get(at).map(|(_, column)| *column)
    }

    /// A refusal of the column at `at` -- the line's end past the last --
    /// for `misfit`.
    fn refused(&self, at: usize, misfit: Misfit) -> Refused {
        Refused {
            at: self.place(at),
            misfit,
        }
    }

    /// The place of the column at `at`, the line's end past the last.
    fn place(&self, at: usize) -> Location {
        self.columns
            .get(at)
            .map_or_else(|| self.line.end(), |(byte, _)| self.line.place(*byte))
    }
}

/// The row `line`, or why it is not one, at its place.
fn row(line: &Line<'_>, declaration: &Declaration, keys: &[&str]) -> Result<Row, Refused> {
    let read = Read {
        line,
        columns: line.columns().collect(),
    };
    if let Some(empty) = read
        .columns
        .iter()
        .position(|(_, column)| column.trim().is_empty())
    {
        return Err(read.refused(empty, Misfit::EmptyColumn));
    }
    if let Some((byte, carriage)) = read
        .columns
        .iter()
        .find_map(|(byte, column)| Some((byte, column.find('\r')?)))
    {
        return Err(Refused {
            at: line.place(byte + carriage),
            misfit: Misfit::CarriageReturn,
        });
    }
    let mut row = Row {
        line: line.number,
        subject: Subject::default(),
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
            at = debt(&read, at, &mut row)?;
            debt_read = true;
        }
        match column {
            Column::Keyed(key) => {
                if let Some(said) = read.get(at)
                    && said
                        .strip_prefix(key.as_str())
                        .and_then(|said| said.strip_prefix(": "))
                        .is_some_and(|value| !value.trim().is_empty())
                {
                    row.keyed.push(said.to_owned());
                    at += 1;
                } else if declaration.whole.is_some()
                    && row.keyed.is_empty()
                    && !row.whole
                    && read.get(at) == Some(WHOLE)
                {
                    row.whole = true;
                    at += 1;
                }
            }
            Column::Named(name) => {
                let said = positional(&read, at, name, keys)?;
                if name == WHY {
                    said.clone_into(&mut row.why);
                } else {
                    subjects.push(said.to_owned());
                }
                at += 1;
            }
            Column::Figure(unit) => {
                let said = positional(&read, at, &format!("#{unit}"), keys)?;
                let figure = said
                    .parse::<u64>()
                    .ok()
                    .filter(|_| said.bytes().all(|byte| byte.is_ascii_digit()))
                    .ok_or_else(|| read.refused(at, Misfit::NotAFigure(said.to_owned())))?;
                row.figure = Some((unit.clone(), figure));
                at += 1;
            }
        }
    }
    if !debt_read {
        at = debt(&read, at, &mut row)?;
    }
    if let Some(more) = read.get(at) {
        return Err(read.refused(
            at,
            match looks_keyed(more, keys) {
                Some(_) => Misfit::Misplaced(more.to_owned()),
                None => Misfit::Extra(more.to_owned()),
            },
        ));
    }
    subjects
        .first()
        .map_or("", String::as_str)
        .clone_into(&mut row.first);
    row.subject = Subject(subjects);
    Ok(row)
}

/// The column a declared `name` reads at `at`, which no key may take.
fn positional<'t>(
    read: &Read<'_, 't>,
    at: usize,
    name: &str,
    keys: &[&str],
) -> Result<&'t str, Refused> {
    let said = read
        .get(at)
        .ok_or_else(|| read.refused(at, Misfit::Missing(name.to_owned())))?;
    if looks_keyed(said, keys).is_some() {
        return Err(read.refused(at, Misfit::Misplaced(said.to_owned())));
    }
    Ok(said)
}

/// The debt's and the grant's columns at `at` read into `row`, in their
/// order; where the next column is read.
fn debt(read: &Read<'_, '_>, mut at: usize, row: &mut Row) -> Result<usize, Refused> {
    let mut next = 0;
    while let Some(said) = read.get(at) {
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
            return Err(read.refused(at, Misfit::DebtMisplaced(said.to_owned())));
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
    use atomos_text_location::Location;

    use super::{Row, Subject, declaration, rows};
    use crate::Undeclared;
    use crate::declaration::{Lack, Wrong, declared};

    fn read(columns: &str, text: &str) -> (Vec<Row>, Vec<String>) {
        let declaration =
            declared(&format!("# kind: data\n# columns:\t{columns}\n"), true).expect("declared");
        let (rows, wrong) = rows(text, &declaration);
        (rows, wrong.iter().map(ToString::to_string).collect())
    }

    /// Partition over a row's forms against the declaration's grammar: the
    /// optional columns present and absent, the debt's in its place, the
    /// figure, and every way a row is not its list's, each at its column
    /// (C-REFUSALS-1).
    /// Verifies: C-LISTS-1, C-REFUSALS-1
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
                subject: Subject(vec!["a.rs".to_owned()]),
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
            ("a.rs\t\t7\twhy", "line 1, column 6 has an empty column"),
            ("a.rs\t7\twhy\t", "line 1, column 12 has an empty column"),
            (
                "a.rs\t7",
                "line 1, column 7 has no column `why`: write it, a tab before it",
            ),
            (
                "a.rs\tseven\twhy",
                "line 1, column 6 says `seven` where its figure",
            ),
            (
                "a.rs\t-1\twhy",
                "line 1, column 6 says `-1` where its figure",
            ),
            (
                "a.rs\t7\twhy\tmore",
                "line 1, column 12 has more columns than are declared, from `more` on",
            ),
            (
                "a.rs\t7\trow: M0.8\tuntil: 2027-01-31\twhy",
                "line 1, column 18 has `until: 2027-01-31` out of place",
            ),
            (
                "a.rs\t7\tUntil: 2027-01-31\twhy",
                "line 1, column 26 has more columns than are declared, from `why` on",
            ),
            (
                "a.rs\t7\tuntil:2027-01-31\twhy",
                "line 1, column 8 has `until:2027-01-31` out of place",
            ),
            (
                "a.rs\t7\tuntil:  2027-01-31\twhy",
                "line 1, column 8 has `until:  2027-01-31` out of place",
            ),
            (
                "a.rs\tuntil: 2027-01-31\t7\twhy",
                "line 1, column 6 has `until: 2027-01-31` out of place",
            ),
            (
                "a.rs\t7\twhy\tlines: 3",
                "line 1, column 12 has `lines: 3` out of place",
            ),
            (
                "a.rs\t7\tLines: 3\twhy",
                "line 1, column 17 has more columns than are declared, from `why` on",
            ),
            (
                "a.rs\t7\twhy\tgranted: Q-1",
                "line 1, column 12 has `granted: Q-1` out of place",
            ),
            (
                "a.rs\t7\tw\rhy",
                "line 1, column 9 has a carriage return in a column",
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
            (
                rows[0].named().collect::<Vec<_>>(),
                rows[0].is_debt(),
                wrong.len()
            ),
            (vec!["a.rs"], false, 0)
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
                    row.named().next().unwrap_or_default(),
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
        assert_eq!(wrong[0].at.line(), 4);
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
            ["line 2, column 3 says `c` where its figure, a whole number, stands"]
        );
        let (rows, _) = read(
            "crate\tthe literal\twhy",
            "atomos-a\tthe literal\tthe claim\n",
        );
        assert_eq!(
            (rows[0].named().collect::<Vec<_>>(), rows[0].first.as_str()),
            (vec!["atomos-a", "the literal"], "atomos-a")
        );
        let (again, _) = read(
            "crate\tthe literal\twhy",
            "atomos-a\tthe literal\tanother claim\n",
        );
        assert_eq!(again[0].subject, rows[0].subject);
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
                    at: Location::new(2, 12, 30),
                    declared: said.to_owned(),
                    read: "path [lines:] #lines why".to_owned()
                })
            );
        }
        let undeclared = declaration("a.rs\t3\twhy\n", &read).expect_err("no header");
        assert_eq!(
            undeclared,
            Undeclared::Malformed(vec![Wrong::Lacks(Lack::Kind), Wrong::Lacks(Lack::Columns)])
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
            assert_eq!(rows[0].named().next_back(), named.last().copied());
        }
    }
}
