// SPDX-License-Identifier: Apache-2.0

//! A row's debt, the one type of it (decision 0279 §5; the coordinator's
//! rulings Q-D1 on coretech-r13 and of 2026-12-28 on tsvkinded1's review):
//! its last day a day of the calendar, the roadmap row whose work ends it,
//! and the owner's grant it cites -- read from a list's row by
//! [`Debt::of`], and its columns written by [`Debt::columns`] alone, which
//! every list of debts a register generates writes them by.
//!
//! A debt is a row of the repository's rules, no part of a table's form:
//! the lists' reader (`atomos_tsv::list`) hands its columns on as written,
//! unread, and the rules read them here, beside the roadmap whose row ends
//! a debt -- so that no program that reads a table carries the
//! repository's bookkeeping.

use atomos_tsv::declaration::DEBT_KEYS;
use atomos_tsv::list::Row;
use jiff::civil::Date;

/// A row's debt (decision 0279 §5): its last day, the roadmap row whose
/// work ends it, and the owner's grant it cites, where it cites one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Debt {
    /// Its last day.
    pub until: Date,
    /// The roadmap row whose work ends it, `M<milestone>.<item>`
    /// ([`crate::is_id`]).
    pub row: String,
    /// The owner's grant it cites, `Q-<n>`, where it cites one.
    pub granted: Option<String>,
}

/// What of a row's debt is missing or not of its form, each column's
/// fault a variant, said with how to write it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unstated {
    /// No last day.
    #[error("has no last day: write `until: <YYYY-MM-DD>` before its why")]
    NoLastDay,
    /// A last day that is none of the calendar.
    #[error("`until: {0}` is no day of the calendar: write `until: <YYYY-MM-DD>`")]
    NoDay(String),
    /// No roadmap row that ends it.
    #[error("names no roadmap row that ends it: write `row: M<milestone>.<item>` before its why")]
    NoRow,
    /// A roadmap row not of its form.
    #[error("`row: {0}` is no roadmap row: write `row: M<milestone>.<item>`")]
    NotARow(String),
}

impl Debt {
    /// The debt `row` states: a last day of the calendar
    /// ([`crate::day::written`]) and a roadmap row of its form
    /// ([`crate::is_id`]), and the grant it cites.
    ///
    /// # Errors
    ///
    /// Each column of the debt that is missing or misspelt, its last day's
    /// before its row's.
    pub fn of(row: &Row) -> Result<Self, Vec<Unstated>> {
        let until = match row.until.as_deref() {
            None => Err(Unstated::NoLastDay),
            Some(said) => crate::day::written(said).ok_or_else(|| Unstated::NoDay(said.to_owned())),
        };
        let ended_by = match row.ended_by.as_deref() {
            None => Err(Unstated::NoRow),
            Some(said) if crate::is_id(said) => Ok(said.to_owned()),
            Some(said) => Err(Unstated::NotARow(said.to_owned())),
        };
        match (until, ended_by) {
            (Ok(until), Ok(ended_by)) => Ok(Self {
                until,
                row: ended_by,
                granted: row.granted.clone(),
            }),
            (until, ended_by) => Err(until.err().into_iter().chain(ended_by.err()).collect()),
        }
    }

    /// Its columns as a row of a list writes them, in their order, a tab
    /// between two: `until: <YYYY-MM-DD>`, `row: M<milestone>.<item>`, and
    /// `granted: Q-<n>` where it cites a grant -- which the lists' reader
    /// (`atomos_tsv::list::rows`) reads back as they are.
    #[must_use]
    pub fn columns(&self) -> String {
        let [until, row, granted] = DEBT_KEYS;
        let grant = self
            .granted
            .as_ref()
            .map_or_else(String::new, |grant| format!("\t{granted}: {grant}"));
        format!("{until}: {}\t{row}: {}{grant}", self.until, self.row)
    }
}

#[cfg(test)]
mod tests {
    use atomos_tsv::list::{Row, declaration, rows};
    use jiff::civil::date;

    use super::{Debt, Unstated};

    /// The rows of a list of the columns `path` and `why` whose text is
    /// `text`, and the lines refused, each as said.
    fn read(text: &str) -> (Vec<Row>, Vec<String>) {
        let text = format!("# kind: exceptions\n# columns:\tpath\twhy\n{text}");
        let declared = declaration(&text, &["path", "why"]).expect("the list declares its columns");
        let (rows, wrong) = rows(&text, &declared);
        (rows, wrong.iter().map(ToString::to_string).collect())
    }

    /// Verifies: REQ-CI-615, REQ-CI-674. Technique: equivalence
    /// partitioning over a debt's two columns and its grant. Oracle:
    /// specification -- CONTRIBUTING §10, a debt is its last day and the
    /// roadmap row that ends it, each of its form, the grant carried as
    /// cited, and each column missing or misspelt said by itself.
    #[test]
    fn a_debt_is_its_day_and_its_row_each_of_its_form_and_carries_its_grant() {
        let debt = |columns: &str| {
            let (rows, wrong) = read(&format!("a\t{columns}why\n"));
            assert_eq!(wrong, Vec::<String>::new(), "{columns:?}");
            Debt::of(&rows[0])
        };
        let full = debt("until: 2027-01-07\trow: M0.8\tgranted: Q-1\t");
        assert_eq!(
            full,
            Ok(Debt {
                until: date(2027, 1, 7),
                row: "M0.8".to_owned(),
                granted: Some("Q-1".to_owned()),
            })
        );
        assert_eq!(
            debt("until: 2027-01-07\trow: M0.8\t").map(|debt| debt.granted),
            Ok(None)
        );
        for (columns, said) in [
            ("row: M0.8\t", vec![Unstated::NoLastDay]),
            ("until: 2027-01-07\t", vec![Unstated::NoRow]),
            (
                "until: tomorrow\trow: M0.8\t",
                vec![Unstated::NoDay("tomorrow".to_owned())],
            ),
            (
                "until: 2027-02-30\trow: M0.8\t",
                vec![Unstated::NoDay("2027-02-30".to_owned())],
            ),
            (
                "until: 2027-01-07\trow: row-8\t",
                vec![Unstated::NotARow("row-8".to_owned())],
            ),
            ("granted: Q-1\t", vec![Unstated::NoLastDay, Unstated::NoRow]),
        ] {
            assert_eq!(debt(columns), Err(said), "{columns:?}");
        }
        for (unstated, said) in [
            (
                Unstated::NoLastDay,
                "has no last day: write `until: <YYYY-MM-DD>` before its why",
            ),
            (
                Unstated::NoDay("2026-13-01".to_owned()),
                "`until: 2026-13-01` is no day of the calendar: write `until: <YYYY-MM-DD>`",
            ),
            (
                Unstated::NoRow,
                "names no roadmap row that ends it: write `row: M<milestone>.<item>` before its why",
            ),
            (
                Unstated::NotARow("soon".to_owned()),
                "`row: soon` is no roadmap row: write `row: M<milestone>.<item>`",
            ),
        ] {
            assert_eq!(atomos_error::said(&unstated), said);
        }
    }

    /// Verifies: REQ-CI-615. Technique: round trip over a debt with and
    /// without its grant. Oracle: invariant (the one writer of a debt's
    /// columns writes what the lists' reader reads back as the same debt).
    #[test]
    fn a_debt_s_columns_read_back_as_the_same_debt() {
        for granted in [None, Some("Q-643".to_owned())] {
            let debt = Debt {
                until: date(2027, 3, 24),
                row: "M0.300".to_owned(),
                granted,
            };
            let (rows, wrong) = read(&format!("a\t{}\twhy\n", debt.columns()));
            assert_eq!(wrong, Vec::<String>::new());
            assert_eq!(Debt::of(&rows[0]), Ok(debt));
        }
        assert_eq!(
            Debt {
                until: date(2027, 3, 24),
                row: "M0.300".to_owned(),
                granted: Some("Q-1".to_owned()),
            }
            .columns(),
            "until: 2027-03-24\trow: M0.300\tgranted: Q-1"
        );
    }
}
