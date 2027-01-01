// SPDX-License-Identifier: Apache-2.0

//! A double's dated debt in the owner table (§7a rule 17; the owner's grant
//! of the doubles, Q-715, D-20261226-2249; the coordinator's ruling of
//! 2026-12-28 on doubledebts2).
//!
//! A row of Clippy's kinds that refuses a double that stood on develop when
//! the one-technology rule came carries, between `resolves` and `why`, its
//! last day, the roadmap row that ends it and the grant of the doubles --
//! `until:`, `row:` and `granted: Q-715`, all three or none, in that order.
//! The whole row is the debt and ends as a whole: its remover takes the
//! double out with the row, and C-LISTS-1 holds its day and its row as it
//! holds every list's. What this reader holds besides is what the grant
//! alone gives: no other grant dates a row of this table, and no day is
//! later than the last the grant gives (`LAST_DOUBLE` in `crate::lists`).

use std::collections::BTreeMap;

use atomos_tsv::list::{self, Misread, Row};

use crate::lists::debt::Debt;
use crate::lists::{DOUBLES, LAST_DOUBLE};

/// A line of the table as the lists read it: a row, or why it is none of
/// theirs.
pub(crate) type Listed = Result<Row, Misread>;

/// Each line of the table `text` as the lists read it (C-LISTS-1), a
/// double's debt among its columns, or why it is no row of theirs, by its
/// number: none where the table's header does not declare its columns,
/// which the rule says apart, and its lines are read by their form alone.
pub(crate) fn listed(text: &str) -> BTreeMap<usize, Listed> {
    list::declaration(text, &super::COLUMNS).map_or_else(
        |_| BTreeMap::new(),
        |declaration| {
            let (rows, misread) = list::rows(text, &declaration);
            rows.into_iter()
                .map(|row| (row.line, Ok(row)))
                .chain(
                    misread
                        .into_iter()
                        .map(|(line, misread)| (line, Err(misread))),
                )
                .collect()
        },
    )
}

atomos_error::error! {
    /// How a row's debt is not one the grant of the doubles gives. A last day
    /// or a roadmap row out of its form is C-LISTS-1's to say, as of every
    /// list's debt (`Debt::of`); this says what the grant alone requires.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Misdated {
        /// Some of the debt's columns, not all three.
        #[error(
            "carries a part of a double's debt: write until: <YYYY-MM-DD>, row: \
             M<milestone>.<item> and granted: {DOUBLES}, all three, in that order, between \
             resolves and why"
        )]
        Partial,
        /// Another grant than the doubles'.
        #[error(
            "dates its grants by {0}: a row of this table is a debt by the owner's grant of the \
             doubles that stood on develop alone, {DOUBLES} (D-20261226-2249); any other refusal \
             stands, or its files are a ledger's"
        )]
        Grant(String),
        /// A last day later than the grant gives.
        #[error(
            "dates a double to {0}, past {LAST_DOUBLE}, the last day {DOUBLES} grants \
             (D-20261226-2249): a later day is the owner's to grant anew"
        )]
        Late(String),
    }
}

/// The debt of `row`, a row of the owner table as the lists read it
/// (`atomos_tsv::list::rows`): none where it carries none of the debt's
/// columns, or where its last day or its row is out of its form, which
/// C-LISTS-1 says.
///
/// # Errors
///
/// [`Misdated`]: a part of the debt's columns, another grant than the
/// doubles', or a last day later than that grant gives.
pub(crate) fn read(row: &Row) -> Result<Option<Debt>, Misdated> {
    let (Some(_), Some(_), Some(granted)) = (&row.until, &row.ended_by, &row.granted) else {
        return if row.until.is_none() && row.ended_by.is_none() && row.granted.is_none() {
            Ok(None)
        } else {
            Err(Misdated::Partial)
        };
    };
    if granted != DOUBLES {
        return Err(Misdated::Grant(granted.clone()));
    }
    let Ok(debt) = Debt::of(row) else {
        return Ok(None);
    };
    match crate::Day::written(LAST_DOUBLE) {
        Some(last) if debt.until > last => Err(Misdated::Late(debt.until.to_string())),
        _ => Ok(Some(debt)),
    }
}

#[cfg(test)]
mod tests {
    use crate::Day;
    use crate::owners::{DOUBLE_TABLE, PASSING_TABLE, clippy_entries, read};

    /// The owner table's header, which the lists read its rows by.
    const HEADER: &str = "# kind: data\n# columns:\tkind\titem\towners\tresolves\twhy\n";

    /// Verifies: REQ-CI-6151. Technique: partition over a double's debt
    /// columns -- all three in their order, the grant of the doubles, a day
    /// up to its last (passers) against a part of them, another grant, a
    /// day past the last, a crate dated, a column more and the columns out
    /// of their order (breakers), the last two said as the lists' reader
    /// says them; a last day or a row out of its form is C-LISTS-1's, and
    /// this rule reads the row as standing. Oracle:
    /// specification (the coordinator's ruling of 2026-12-28 on Q-715,
    /// D-20261226-2249) -- a double's row is read with its debt and
    /// generates the refusal a row without one does; each other line is
    /// said at its line.
    #[test]
    fn a_double_s_row_carries_its_whole_debt_by_the_grant_of_the_doubles() {
        let (table, unread) = read(DOUBLE_TABLE);
        assert!(unread.is_empty(), "{unread:?}");
        let debt = table.rows[0].debt.as_ref().expect("the double's debt");
        assert_eq!(
            (debt.until, debt.row.as_str(), debt.granted.as_deref()),
            (
                Day::written("2027-01-31").expect("a day"),
                "M3.222",
                Some("Q-715")
            )
        );
        assert!(table.rows[1..].iter().all(|row| row.debt.is_none()));
        let (standing, _) = read(PASSING_TABLE);
        assert_eq!(clippy_entries(&table), clippy_entries(&standing));
        let (last, unread) = read(&format!(
            "{HEADER}type\ta::B\tsrc/b.rs\teverywhere\tuntil: 2027-03-26\trow: M0.8\tgranted: \
             Q-715\twhy\n"
        ));
        assert!(unread.is_empty(), "{unread:?}");
        assert_eq!(
            last.rows[0]
                .debt
                .as_ref()
                .map(|debt| debt.until.to_string()),
            Some("2027-03-26".to_owned())
        );
        let (table, unread) = read(&format!(
            "{HEADER}method\ta::b\tsrc/b.rs\teverywhere\tuntil: 2027-01-31\trow: M0.8\twhy\n\
             method\ta::c\tsrc/b.rs\teverywhere\tgranted: Q-715\twhy\n\
             method\ta::d\tsrc/b.rs\teverywhere\tuntil: 2027-01-31\trow: M0.8\tgranted: Q-712\twhy\n\
             method\ta::e\tsrc/b.rs\teverywhere\tuntil: 2027-03-27\trow: M0.8\tgranted: Q-715\twhy\n\
             crate\ttokio\t-\t-\tuntil: 2027-01-31\trow: M0.8\tgranted: Q-715\twhy\n\
             method\ta::h\tsrc/b.rs\teverywhere\tuntil: 2027-01-31\trow: M0.8\tgranted: Q-715\tmore\twhy\n\
             method\ta::i\tsrc/b.rs\teverywhere\trow: M0.8\tuntil: 2027-01-31\tgranted: Q-715\twhy\n\
             method\ta::f\tsrc/b.rs\teverywhere\tuntil: 2027-02-30\trow: M0.8\tgranted: Q-715\twhy\n\
             method\ta::g\tsrc/b.rs\teverywhere\tuntil: 2027-01-31\trow: 8\tgranted: Q-715\twhy\n"
        ));
        let read: Vec<(&str, bool)> = table
            .rows
            .iter()
            .map(|row| (row.item.as_str(), row.debt.is_some()))
            .collect();
        assert_eq!(read, [("a::f", false), ("a::g", false)]);
        let said: Vec<(usize, String)> = unread
            .iter()
            .map(|finding| (finding.line, finding.message.clone()))
            .collect();
        let partial = "carries a part of a double's debt: write until: <YYYY-MM-DD>, row: \
                       M<milestone>.<item> and granted: Q-715, all three, in that order, between \
                       resolves and why";
        let more = "; a row is five columns, a tab between each: kind, item, owners, resolves, \
                    why -- and a double's debt, until:, row: and granted:, between resolves and \
                    why";
        assert_eq!(
            said,
            [
                (3, partial.to_owned()),
                (4, partial.to_owned()),
                (
                    5,
                    "dates its grants by Q-712: a row of this table is a debt by the owner's \
                     grant of the doubles that stood on develop alone, Q-715 \
                     (D-20261226-2249); any other refusal stands, or its files are a ledger's"
                        .to_owned()
                ),
                (
                    6,
                    "dates a double to 2027-03-27, past 2027-03-26, the last day Q-715 grants \
                     (D-20261226-2249): a later day is the owner's to grant anew"
                        .to_owned()
                ),
                (
                    7,
                    "dates the crate tokio: a crate's double is a row of ci/dependencies.tsv, \
                     and a row of this table carries a debt only where Clippy refuses its path"
                        .to_owned()
                ),
                (
                    8,
                    format!(
                        "has more columns than its list declares, from `why` on: declare the \
                         column in `# columns:`, or take it off{more}"
                    ),
                ),
                (
                    9,
                    format!(
                        "has `until: 2027-01-31` out of place or misspelt: write until: \
                         <YYYY-MM-DD>, row: M<milestone>.<item> and granted: Q-<n>, each a \
                         column, in that order, before its why{more}"
                    ),
                ),
            ]
        );
    }
}
