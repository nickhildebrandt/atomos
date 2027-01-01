// SPDX-License-Identifier: Apache-2.0

//! The debt of a row of a list of exceptions, one core every list that
//! states one reads (archreview-r48, R48-6; CONTRIBUTING §10): its last day
//! (`until:`), the roadmap row whose work ends it (`row:`), and the owner's
//! grant it cites (`granted: Q-<n>`), which C-LISTS-2 holds against the
//! base.

use atomos_roadmap::is_id;
use atomos_tsv::list::Row;

use crate::Day;

/// A row's debt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Debt {
    /// Its last day.
    pub until: Day,
    /// The roadmap row whose work ends it.
    pub row: String,
    /// The owner's grant it cites, where it cites one.
    pub granted: Option<String>,
}

atomos_error::error! {
    /// What of a row's debt is missing or not of its form, each column's
    /// fault a variant, said with how to write it.
    #[derive(Debug, Clone, PartialEq, Eq)]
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
}

impl Debt {
    /// The debt `row` states: a last day of its form and a roadmap row of
    /// its form.
    ///
    /// # Errors
    ///
    /// Each column of the debt that is missing or misspelt, its last day's
    /// before its row's.
    pub(crate) fn of(row: &Row) -> Result<Self, Vec<Unstated>> {
        let until = match row.until.as_deref() {
            None => Err(Unstated::NoLastDay),
            Some(said) => Day::written(said).ok_or_else(|| Unstated::NoDay(said.to_owned())),
        };
        let ended_by = match row.ended_by.as_deref() {
            None => Err(Unstated::NoRow),
            Some(said) if is_id(said) => Ok(said.to_owned()),
            Some(said) => Err(Unstated::NotARow(said.to_owned())),
        };
        match (until, ended_by) {
            (Ok(until), Ok(row_of)) => Ok(Self {
                until,
                row: row_of,
                granted: row.granted.clone(),
            }),
            (until, ended_by) => Err(until.err().into_iter().chain(ended_by.err()).collect()),
        }
    }
}

#[cfg(test)]
mod tests {
    use atomos_tsv::list::Row;

    use super::{Debt, Unstated};
    use crate::Day;

    /// A row of `until`, `ended_by` and `granted`, the rest empty.
    fn row(until: Option<&str>, ended_by: Option<&str>, granted: Option<&str>) -> Row {
        Row {
            line: 3,
            subject: "a".to_owned(),
            first: "a".to_owned(),
            why: "why".to_owned(),
            figure: None,
            until: until.map(str::to_owned),
            ended_by: ended_by.map(str::to_owned),
            granted: granted.map(str::to_owned),
            keyed: Vec::new(),
            whole: false,
        }
    }

    /// Verifies: REQ-CI-615, REQ-CI-674. Technique: equivalence
    /// partitioning over a debt's two columns and its grant. Oracle:
    /// specification -- CONTRIBUTING §10, a debt is its last day and the
    /// roadmap row that ends it, each of its form, the grant carried as
    /// cited, and each column missing or misspelt said by itself.
    #[test]
    fn a_debt_is_its_day_and_its_row_each_of_its_form_and_carries_its_grant() {
        assert_eq!(
            Debt::of(&row(Some("2027-01-07"), Some("M0.8"), Some("Q-1"))),
            Ok(Debt {
                until: Day::written("2027-01-07").expect("a day"),
                row: "M0.8".to_owned(),
                granted: Some("Q-1".to_owned()),
            })
        );
        assert_eq!(
            Debt::of(&row(Some("2027-01-07"), Some("M0.8"), None)).map(|debt| debt.granted),
            Ok(None)
        );
        for (until, ended_by, said) in [
            (None, Some("M0.8"), vec![Unstated::NoLastDay]),
            (Some("2027-01-07"), None, vec![Unstated::NoRow]),
            (
                Some("tomorrow"),
                Some("M0.8"),
                vec![Unstated::NoDay("tomorrow".to_owned())],
            ),
            (
                Some("2027-01-07"),
                Some("row 8"),
                vec![Unstated::NotARow("row 8".to_owned())],
            ),
            (None, None, vec![Unstated::NoLastDay, Unstated::NoRow]),
        ] {
            assert_eq!(
                Debt::of(&row(until, ended_by, Some("Q-1"))),
                Err(said),
                "{until:?} {ended_by:?}"
            );
        }
        assert_eq!(
            Unstated::NoDay("2026-13-01".to_owned()).to_string(),
            "`until: 2026-13-01` is no day of the calendar: write `until: <YYYY-MM-DD>`"
        );
        assert_eq!(
            Unstated::NotARow("soon".to_owned()).to_string(),
            "`row: soon` is no roadmap row: write `row: M<milestone>.<item>`"
        );
    }
}
