// SPDX-License-Identifier: Apache-2.0

//! The share done of each row, out of the rows: the ledger
//! `docs/planning/roadmap/done.tsv` and the statements it is written from.
//!
//! A row's share done is a fact of what landed, not of the plan: it is said
//! by the pipeline's share commit on `develop` after a block's stage 2, in
//! its closing trailer block, one statement per row the block moved
//! (CONTRIBUTING §9) --
//!
//! ```text
//! Roadmap-Done: M22.5 60
//! ```
//!
//! -- and the same commit writes the ledger anew from them ([`landed`]):
//! one line per row with a share above nought, `<row>\t<share>`, in the
//! order of the rows' numbers, under the ledger's own comment lines. A row
//! the ledger has no line for has none done. The commit stage holds every
//! commit's ledger to its statements, and refuses a `Roadmap-Done` trailer
//! and any change of the ledger in a block's own commits and its staged
//! change: a lane says its row's share in its report, and the pipeline's
//! share commit states it.
//!
//! ```
//! use atomos_roadmap::done::{landed, shares, statement};
//!
//! let before = "# The shares.\nM1.2\t40\n";
//! let after = landed(before, &[statement("M1.2 90").unwrap(), statement("M1.10 5").unwrap()]);
//! assert_eq!(after, "# The shares.\nM1.2\t90\nM1.10\t5\n");
//! assert_eq!(shares(&after).get("M1.10"), Some(&5));
//! ```

use std::cmp::Ordering;
use std::collections::BTreeMap;

use atomos_tsv::{Form, Refused};

use crate::{is_id, share};

/// The trailer a commit states a row's share done by: the row's id and
/// its share in per cent, a space between.
pub const TRAILER: &str = "Roadmap-Done";

/// The ledger's form: a row's id and its share.
const FORM: Form<2> = Form::new(["row", "share"]);

/// A line of the ledger, as written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry<'t> {
    /// Its line in the ledger, from one.
    pub line: usize,
    /// The row it names, as written.
    pub row: &'t str,
    /// Its share, as written.
    pub written: &'t str,
}

impl Entry<'_> {
    /// Its share in per cent, where it writes one ([`share`]).
    #[must_use]
    pub fn share(&self) -> Option<u8> {
        share(self.written)
    }
}

/// Each line of the ledger `text` that is no comment and not blank: its
/// entry, or why it is none -- a column missing, empty or one too many.
#[must_use]
pub fn entries(text: &str) -> Vec<Result<Entry<'_>, Refused>> {
    FORM.rows(text)
        .map(|row| {
            row.map(|row| {
                let [id, written] = row.values;
                Entry {
                    line: row.line,
                    row: id,
                    written,
                }
            })
        })
        .collect()
}

/// The share of each row the ledger `text` names with a share in per cent,
/// by its id: the first entry's, where one is written twice.
#[must_use]
pub fn shares(text: &str) -> BTreeMap<String, u8> {
    let mut shares = BTreeMap::new();
    for entry in entries(text).into_iter().flatten() {
        if let Some(share) = entry.share() {
            shares.entry(entry.row.to_owned()).or_insert(share);
        }
    }
    shares
}

/// A statement of a row's share done: a [`TRAILER`] trailer's value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Statement<'t> {
    /// The row, by its id.
    pub row: &'t str,
    /// Its share in per cent.
    pub share: u8,
}

/// The statement the trailer's value `value` makes: a row's id, one space,
/// and a share in per cent ([`share`]); none where it is anything else.
#[must_use]
pub fn statement(value: &str) -> Option<Statement<'_>> {
    let (row, written) = value.trim().split_once(' ')?;
    if !is_id(row) {
        return None;
    }
    share(written).map(|share| Statement { row, share })
}

/// The order of two rows' ids, by their milestones' and their items'
/// numbers -- `M1.2` before `M1.10` before `M10.1` -- and by their text
/// where a number is no digits or both are written alike.
#[must_use]
pub fn order(left: &str, right: &str) -> Ordering {
    numbers(left)
        .cmp(&numbers(right))
        .then_with(|| left.cmp(right))
}

/// The numbers of the id `id`, its milestone's and its item's, each as
/// its significant digits by their count and then their text.
fn numbers(id: &str) -> [(usize, &str); 2] {
    let (milestone, item) = id
        .strip_prefix('M')
        .and_then(|rest| rest.split_once('.'))
        .unwrap_or((id, ""));
    [significant(milestone), significant(item)]
}

/// The digits `digits` without the zeros that lead them, by their count
/// and then their text, so that the order is the numbers'.
fn significant(digits: &str) -> (usize, &str) {
    let digits = match digits.trim_start_matches('0') {
        "" => "0",
        rest => rest,
    };
    (digits.len(), digits)
}

/// The ledger `before` with the statements `statements` made: each row
/// stated takes its share, the last statement of a row standing, a row
/// stated at nought leaving the ledger; written as [`written`] writes it,
/// under `before`'s comment lines.
#[must_use]
pub fn landed(before: &str, statements: &[Statement<'_>]) -> String {
    let mut shares = shares(before);
    for statement in statements {
        if statement.share == 0 {
            shares.remove(statement.row);
        } else {
            shares.insert(statement.row.to_owned(), statement.share);
        }
    }
    written(&header(before), &shares)
}

/// The comment lines `text` opens with, each with its line's end.
#[must_use]
pub fn header(text: &str) -> String {
    text.split_inclusive('\n')
        .take_while(|line| line.starts_with('#'))
        .collect()
}

/// The ledger of `shares` under the comment lines `header`: a line per row
/// with a share above nought, `<row>\t<share>`, in the [`order`] of the
/// rows.
#[must_use]
pub fn written(header: &str, shares: &BTreeMap<String, u8>) -> String {
    let mut rows: Vec<(&String, &u8)> = shares.iter().filter(|(_, share)| **share > 0).collect();
    rows.sort_by(|(left, _), (right, _)| order(left, right));
    let mut text = header.to_owned();
    for (row, share) in rows {
        text.push_str(row);
        text.push('\t');
        text.push_str(&share.to_string());
        text.push('\n');
    }
    text
}

#[cfg(test)]
mod tests {
    use std::cmp::Ordering;
    use std::collections::BTreeMap;

    use proptest::prelude::*;

    use super::{Entry, Statement, entries, header, landed, order, shares, statement, written};

    /// Verifies: REQ-CI-6096. Technique: partition, boundary. Oracle:
    /// specification -- the trailer's value, a row's id, one space and a
    /// whole per cent.
    ///
    /// The statements at both ends of the share and inside, with white
    /// space around the value; and what states nothing: a share past 100,
    /// a fraction, a sign, two spaces between, a word for the row, the
    /// row alone, nothing.
    #[test]
    fn a_statement_is_a_row_and_a_whole_per_cent() {
        for (value, row, share) in [
            ("M22.5 60", "M22.5", 60),
            ("M0.1 0", "M0.1", 0),
            ("M0.1 100", "M0.1", 100),
            (" M3.44 7 ", "M3.44", 7),
        ] {
            assert_eq!(statement(value), Some(Statement { row, share }), "{value}");
        }
        for not in [
            "M22.5 101",
            "M22.5 12.5",
            "M22.5 +5",
            "M22.5  60",
            "M22 60",
            "row 60",
            "M22.5",
            "",
        ] {
            assert_eq!(statement(not), None, "{not}");
        }
    }

    /// Verifies: REQ-CI-6096. Technique: partition. Oracle: specification
    /// -- the ledger's form, a row and its share a line under its comment
    /// lines.
    ///
    /// The ledger's lines: comment lines and a blank one, which are no
    /// entry; an entry; one whose share is no per cent, read as written;
    /// a row written twice, its first share standing; a line of one
    /// column and one of three, each refused at its line.
    #[test]
    fn the_ledger_is_read_line_by_line_and_its_first_share_of_a_row_stands() {
        let text = "# Shares.\n\nM1.2\t40\nM1.3\tsoon\nM1.2\t90\nM1.4\nM1.5\t1\tx\n";
        let read: Vec<_> = entries(text)
            .into_iter()
            .map(|entry| entry.map_err(|refused| refused.line))
            .collect();
        assert_eq!(
            read,
            [
                Ok(Entry {
                    line: 3,
                    row: "M1.2",
                    written: "40"
                }),
                Ok(Entry {
                    line: 4,
                    row: "M1.3",
                    written: "soon"
                }),
                Ok(Entry {
                    line: 5,
                    row: "M1.2",
                    written: "90"
                }),
                Err(6),
                Err(7),
            ]
        );
        assert_eq!(
            shares(text),
            BTreeMap::from([("M1.2".to_owned(), 40)]),
            "a share no per cent is none, and a row's first share stands"
        );
        assert_eq!(
            entries(text)[1].as_ref().map(Entry::share),
            Ok(None),
            "soon is no share"
        );
    }

    /// Verifies: REQ-CI-6096. Technique: boundary. Oracle: specification --
    /// rows ordered by their milestones' and items' numbers.
    #[test]
    fn rows_are_ordered_by_their_numbers() {
        let mut ids = ["M10.1", "M1.10", "M1.2", "M0.100", "M1.02", "M0.99"];
        ids.sort_by(|left, right| order(left, right));
        assert_eq!(ids, ["M0.99", "M0.100", "M1.02", "M1.2", "M1.10", "M10.1"]);
        assert_eq!(order("M1.2", "M1.2"), Ordering::Equal);
        assert_eq!(order("Mx.1", "M1.1"), Ordering::Greater, "no digits");
    }

    /// Verifies: REQ-CI-6096. Technique: scenario. Oracle: specification --
    /// a landing's statements over the ledger: each row stated takes its
    /// share, the last statement of a row stands, nought takes it out, and
    /// the ledger keeps its comment lines and its order.
    ///
    /// Fixture landed records: three landings over one ledger, a row begun,
    /// one moved, one stated twice, one taken back to nought, one never
    /// stated kept.
    #[test]
    fn a_landing_s_statements_write_the_ledger_anew() {
        let before = "# The shares done.\n# columns:\trow\tshare\nM1.10\t30\nM1.2\t40\nM2.1\t100\n";
        let first = landed(before, &[statement("M1.3 5").unwrap()]);
        assert_eq!(
            first,
            "# The shares done.\n# columns:\trow\tshare\nM1.2\t40\nM1.3\t5\nM1.10\t30\nM2.1\t100\n"
        );
        let second = landed(
            &first,
            &[
                statement("M1.10 60").unwrap(),
                statement("M1.10 90").unwrap(),
                statement("M1.2 0").unwrap(),
            ],
        );
        assert_eq!(
            second,
            "# The shares done.\n# columns:\trow\tshare\nM1.3\t5\nM1.10\t90\nM2.1\t100\n"
        );
        assert_eq!(landed(&second, &[]), second, "no statement, no change");
        assert_eq!(
            header("M1.1\t5\n# late\n"),
            "",
            "comment lines open the ledger"
        );
        assert_eq!(
            written("", &BTreeMap::from([("M1.1".to_owned(), 0)])),
            "",
            "nought is no line"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-6096. Technique: property. Oracle:
        /// specification -- the ledger a landing writes is read back as the
        /// shares it was given, every row above nought once, in order.
        #[test]
        fn a_written_ledger_is_read_back_as_its_shares(
            given in proptest::collection::btree_map(
                (0_u32..30, 0_u32..300).prop_map(|(milestone, item)| format!("M{milestone}.{item}")),
                0_u8..=100,
                0..40,
            ),
        ) {
            let text = written("# Shares.\n", &given);
            let above: BTreeMap<String, u8> =
                given.into_iter().filter(|(_, share)| *share > 0).collect();
            prop_assert_eq!(shares(&text), above.clone());
            let rows: Vec<String> = entries(&text)
                .into_iter()
                .flatten()
                .map(|entry| entry.row.to_owned())
                .collect();
            let mut sorted = rows.clone();
            sorted.sort_by(|left, right| order(left, right));
            prop_assert_eq!(&rows, &sorted);
            prop_assert_eq!(rows.len(), above.len());
        }
    }
}
