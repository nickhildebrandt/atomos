// SPDX-License-Identifier: Apache-2.0

//! The debt of a row of a list of exceptions, one core every list that
//! states one reads (archreview-r48, R48-6; CONTRIBUTING §10): its last day
//! (`until:`), the roadmap row whose work ends it (`row:`), and the owner's
//! grant it cites (`granted: Q-<n>`), which C-LISTS-2 holds against the
//! base.

use super::records::is_row;
use super::row::Row;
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

impl Debt {
    /// The debt `row` states: a last day of its form and a roadmap row of
    /// its form; none where either is missing or misspelt.
    #[must_use]
    pub(crate) fn of(row: &Row) -> Option<Self> {
        let until = row.until.as_deref().and_then(Day::written)?;
        let ended_by = row
            .ended_by
            .as_deref()
            .filter(|ended_by| is_row(ended_by))?;
        Some(Self {
            until,
            row: ended_by.to_owned(),
            granted: row.granted.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::Debt;
    use crate::Day;
    use crate::lists::row::Row;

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
        }
    }

    /// Verifies: REQ-CI-615. Technique: equivalence partitioning over a
    /// debt's two columns and its grant. Oracle: specification --
    /// CONTRIBUTING §10, a debt is its last day and the roadmap row that
    /// ends it, each of its form, the grant carried as cited.
    #[test]
    fn a_debt_is_its_day_and_its_row_each_of_its_form_and_carries_its_grant() {
        assert_eq!(
            Debt::of(&row(Some("2027-01-07"), Some("M0.8"), Some("Q-1"))),
            Some(Debt {
                until: Day::written("2027-01-07").expect("a day"),
                row: "M0.8".to_owned(),
                granted: Some("Q-1".to_owned()),
            })
        );
        assert_eq!(
            Debt::of(&row(Some("2027-01-07"), Some("M0.8"), None)).map(|debt| debt.granted),
            Some(None)
        );
        for (until, ended_by) in [
            (None, Some("M0.8")),
            (Some("2027-01-07"), None),
            (Some("tomorrow"), Some("M0.8")),
            (Some("2027-01-07"), Some("row 8")),
        ] {
            assert_eq!(
                Debt::of(&row(until, ended_by, Some("Q-1"))),
                None,
                "{until:?} {ended_by:?}"
            );
        }
    }
}
