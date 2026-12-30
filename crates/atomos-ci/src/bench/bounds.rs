// SPDX-License-Identifier: Apache-2.0

//! Each scenario's bound, read from the candidate's table of budgets,
//! `ci/budgets.tsv` (decision 0279 section 4, roadmap M15.49): the row of
//! the scenario's A/B regression, `bench:<scenario>`, says the least
//! change its verdict counts -- the shift beyond which the whole interval
//! must lie for it to be slower -- and which time it judges, the
//! processor's or the clock's.
//!
//! A slowdown decided on purpose is the row's cell, beside the row's own
//! shift, which stands: `accepted: +<n> % by <decision> for <row> until
//! <day>` (`atomos_conformance::budgets::Accepted`, C-BUDGETS-2). The
//! bench judges by the row's own shift first, and by the accepted one
//! where that alone would fail it, said as accepted then with its
//! decision, so that a release shows where a trade was needed. The cell
//! accepts the release's step once: once the release before -- the
//! `--before` checkout -- holds its trade, it is spent; past its last day
//! it lapses; either is said, and a scenario it would be needed for fails.
//! A release before whose table, or a row of it, does not read holds no
//! cell (`atomos_conformance::budgets::Before`, the counts stage's rule
//! too), said once.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use atomos_conformance::Day;
use atomos_conformance::budgets::{self, Before, Gate, Instrument, Standing, Unit};

/// What a scenario is judged by.
#[derive(Debug, Clone, PartialEq)]
pub struct Bounded {
    /// The least relative change its verdict counts: `0.03` for `+3 %`.
    pub least: f64,
    /// Whether it judges the processor's time; else the clock's.
    pub processor: bool,
    /// Its row's cell, where it has one: the decided trade beside the
    /// row's own shift.
    pub accepted: Option<Accepted>,
}

/// A row's cell, as the bench judges by it.
#[derive(Debug, Clone, PartialEq)]
pub struct Accepted {
    /// The least relative change its verdict counts, looser than the
    /// row's own: `0.10` for `+10 %`.
    pub least: f64,
    /// The cell as the table writes it: `accepted: +10 % by Q-900 for
    /// M0.1 until 2027-01-12`, its decision its justification.
    pub cell: String,
    /// Why, as its row says.
    pub reason: String,
    /// Why it accepts nothing, where it does not: the release before
    /// holds its trade already, or its last day has passed.
    pub idle: Option<String>,
}

/// What the bench judges by: each scenario's bound, by its name, and what
/// of the release before's table holds no cell, said once.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Bounds {
    /// Each scenario's bound, by its name.
    pub scenarios: BTreeMap<String, Bounded>,
    /// What of the release before's table holds no cell, where some of it
    /// does not ([`Before`]).
    pub before: Option<String>,
}

/// Why the table does not give the bench its bounds.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The table could not be read.
    #[error("{} could not be read", .0.display())]
    Unread(PathBuf, #[source] std::io::Error),
    /// A row out of the table's form.
    #[error("{}:{line}: {why}", path.display())]
    Line {
        /// The table.
        path: PathBuf,
        /// Its line, from 1; nought for the table as a whole.
        line: usize,
        /// What is wrong with it.
        why: String,
    },
}

/// The bound of every scenario the candidate's table at `path` holds a
/// row of its A/B regression for, by the scenario's name, judged on
/// `today`: its own shift, and its cell, spent where the release before's
/// table at `before` holds its trade, lapsed past its last day. A release
/// before without the table, or whose table or a row of it the candidate's
/// reader refuses, holds no cell there, said once ([`Before`]).
///
/// # Errors
///
/// [`Error`]: the candidate's table unread or a row of it out of its form,
/// or the release before's there and unread.
pub fn read(path: &Path, before: &Path, today: Day) -> Result<Bounds, Error> {
    let text =
        std::fs::read_to_string(path).map_err(|error| Error::Unread(path.to_owned(), error))?;
    let earlier = match std::fs::read_to_string(before) {
        Ok(text) => Before::read(Some(&text), "the release before"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Before::read(None, "the release before")
        }
        Err(error) => return Err(Error::Unread(before.to_owned(), error)),
    };
    let mut scenarios = BTreeMap::new();
    for row in budgets::read(&text) {
        let budget = row.map_err(|wrong| Error::Line {
            path: path.to_owned(),
            line: wrong.line,
            why: wrong.why,
        })?;
        let (Instrument::Bench(scenario), Gate::Regression, Some(own)) =
            (&budget.instrument, budget.gate, budget.bound.shift())
        else {
            continue;
        };
        let accepted = budget
            .standing(earlier.rows.get(&budget.id), today)
            .map(|standing| {
                let (cell, idle) = match standing {
                    Standing::Holds(cell) => (cell, None),
                    Standing::Spent(cell) => (
                        cell,
                        Some(format!(
                            "it is spent: the release before, {}, holds its trade already -- \
                             take it out of the row",
                            before.display()
                        )),
                    ),
                    Standing::Lapsed(cell) => (
                        cell,
                        Some(format!(
                            "its last day has passed, it is {today}: {}",
                            budgets::RENEWED
                        )),
                    ),
                };
                Accepted {
                    least: cell.bound.shift().unwrap_or(own),
                    cell: cell.to_string(),
                    reason: budget.why.clone(),
                    idle,
                }
            });
        scenarios.insert(
            scenario.clone(),
            Bounded {
                least: own,
                processor: budget.unit == Unit::ProcessorSeconds,
                accepted,
            },
        );
    }
    Ok(Bounds {
        scenarios,
        before: earlier.said,
    })
}

#[cfg(test)]
mod tests {
    use super::{Bounded, Day, Error, read};

    /// A cell's decision, roadmap row and last day after its bound.
    const CELL: &str = " by Q-900 for M0.1 until 2027-01-12";

    /// The cell's last day, which the tests judge on unless they say.
    fn day() -> Day {
        Day::written("2027-01-12").expect("a day")
    }

    /// Each scenario's bound, and what of the release before holds no
    /// cell.
    type Listed = (Vec<(String, Bounded)>, Option<String>);

    /// What the bench reads of the candidate's table holding `rows`
    /// against the release before's holding `before`, where it has a
    /// table, on `today`: each scenario's bound, and what of the release
    /// before holds no cell.
    fn listed(rows: &str, before: Option<&str>, today: Day) -> Result<Listed, Error> {
        let root = tempfile::tempdir().expect("a directory");
        let table = |name: &str, rows: &str| {
            let path = root.path().join(name);
            std::fs::write(
                &path,
                format!(
                    "# the head\n# kind: data\n# columns:\t{}\n{rows}",
                    atomos_conformance::budgets::COLUMNS.join("\t")
                ),
            )
            .expect("written");
            path
        };
        let path = table("budgets.tsv", rows);
        let before = before.map_or_else(
            || root.path().join("none.tsv"),
            |rows| table("before.tsv", rows),
        );
        read(&path, &before, today)
            .map(|bounds| (bounds.scenarios.into_iter().collect(), bounds.before))
    }

    /// The lobby's cold build held to `bound`, in `unit`, with `more`
    /// before its why.
    fn lobby(bound: &str, unit: &str, more: &str) -> String {
        format!(
            "bench-lobby-cold\tthe lobby's cold build\t{unit}\tscenario:lobby-cold\t\
             ab-regression\t{bound}\tthe interval\tbench:lobby-cold\t0191\tSTD-BUILD-01\t\
             crates/a/src/lib.rs::fails\t{more}the kiosk grows\n"
        )
    }

    #[test]
    fn each_scenario_is_judged_by_the_shift_of_its_row() {
        // Technique: equivalence classes of a row -- a shift of the
        // processor, one of the clock, a row of another class the bench
        // passes over. Oracle: the table's form, the shift its least change
        // (decision 0279 section 4).
        let rows = format!(
            "{}{}stage-one\tprocessor\tprocessor-seconds\tstage:commit\tcpu-gate\t<= 230\t\
             spreads\tcrates/a/src/lib.rs::said\t0220\tSTD-BUILD-09\tcrates/a/src/lib.rs::fails\t\
             measured\n",
            lobby("+3 %", "processor-seconds", ""),
            lobby("+10 %", "wall-seconds", "").replace("lobby-cold", "lobby-warm"),
        );
        let (bounds, _) = listed(&rows, None, day()).expect("read");
        assert_eq!(
            bounds,
            [
                (
                    "lobby-cold".to_owned(),
                    Bounded {
                        least: 0.03,
                        processor: true,
                        accepted: None
                    }
                ),
                (
                    "lobby-warm".to_owned(),
                    Bounded {
                        least: 0.1,
                        processor: false,
                        accepted: None
                    }
                ),
            ]
        );
    }

    #[test]
    fn a_cell_holds_for_its_release_and_is_spent_once_the_release_before_holds_it() {
        // Technique: state transition of the release before -- without a
        // table, without the cell, with another trade, with the same, with
        // a row its reader refuses, with a table of other columns -- and
        // boundary values of the cell's last day. Oracle: the cell accepts
        // its release's step once and until its day, the row's own shift
        // standing beside it (C-BUDGETS-2, docs/ci.md); a release before
        // that does not read holds no cell, said once (the coordinator's
        // ruling on acceptedlist's review, finding 2).
        let accepted = lobby(
            "+3 %",
            "processor-seconds",
            &format!("accepted: +15 %{CELL}\t"),
        );
        let idle = |before: Option<&str>, today: Day| {
            let (bounds, said) = listed(&accepted, before, today).expect("read");
            let [(scenario, bound)] = <&[_; 1]>::try_from(bounds.as_slice()).expect("one scenario");
            assert_eq!(scenario, "lobby-cold");
            // The row's own shift stands, and the accepted one beside it.
            assert!((bound.least - 0.03).abs() < f64::EPSILON);
            let given = bound.accepted.clone().expect("accepted");
            assert!((given.least - 0.15).abs() < f64::EPSILON);
            assert_eq!(
                (given.cell.as_str(), given.reason.as_str()),
                (&format!("accepted: +15 %{CELL}") as &str, "the kiosk grows")
            );
            (given.idle, said)
        };
        let plain = lobby("+3 %", "processor-seconds", "");
        // Another trade before: a tighter bound by another decision.
        let other = lobby(
            "+3 %",
            "processor-seconds",
            "accepted: +10 % by Q-901 for M0.1 until 2027-01-12\t",
        );
        assert_eq!(
            idle(None, day()),
            (
                None,
                Some(
                    "the release before holds no ci/budgets.tsv: no cell is spent by it".to_owned()
                )
            )
        );
        for before in [&plain, &other] {
            assert_eq!(idle(Some(before), day()), (None, None));
        }
        // Past its last day it accepts nothing, said with what to do.
        let (lapsed, _) = idle(Some(&plain), day().plus(1));
        assert_eq!(
            lapsed,
            Some(format!(
                "its last day has passed, it is 2027-01-13: {}",
                atomos_conformance::budgets::RENEWED
            ))
        );
        // The release before holds its trade -- the same cell, one of
        // another day, another decision alone: its step was released.
        let later = lobby(
            "+3 %",
            "processor-seconds",
            "accepted: +15 % by Q-900 for M0.1 until 2027-02-01\t",
        );
        let redecided = lobby(
            "+3 %",
            "processor-seconds",
            "accepted: +15 % by Q-901 for M0.1 until 2027-01-12\t",
        );
        for before in [&accepted, &later, &redecided] {
            let (spent, said) = idle(Some(before), day());
            let spent = spent.expect("spent");
            assert!(
                spent.starts_with("it is spent: the release before, ")
                    && spent
                        .ends_with("before.tsv, holds its trade already -- take it out of the row"),
                "{spent}"
            );
            assert_eq!(said, None);
        }
        // A release before whose row, or whose whole table, the
        // candidate's reader refuses holds no cell there: the cell holds,
        // said once with the fault.
        let (held, said) = idle(Some(&lobby("+3", "processor-seconds", "")), day());
        let said = said.expect("said");
        assert!(
            held.is_none()
                && said.starts_with(
                    "the candidate's reader refuses 1 of the rows of the release before's \
                     ci/budgets.tsv, the first at line 4: bench-lobby-cold: `+3` is no bound"
                )
                && said.ends_with("they hold no cell, and no cell of theirs is spent"),
            "{said}"
        );
    }

    #[test]
    fn a_table_out_of_its_form_or_unread_is_refused_naming_it() {
        // Technique: fault injection -- a row out of its form, a table that
        // is not there, a release before's table that is there and cannot
        // be read. Oracle: each refusal names the table, its line and its
        // fault.
        let accepted = lobby(
            "+3 %",
            "processor-seconds",
            &format!("accepted: +15 %{CELL}\t"),
        );
        let said = |refused: Error| atomos_error::said(&refused);
        let wrong =
            said(listed(&lobby("+3", "processor-seconds", ""), None, day()).expect_err("wrong"));
        assert!(
            wrong.contains("budgets.tsv:4: bench-lobby-cold: `+3` is no bound"),
            "{wrong}"
        );
        let missing = said(
            read(
                std::path::Path::new("/nonexistent/budgets.tsv"),
                std::path::Path::new("/nonexistent/before.tsv"),
                day(),
            )
            .expect_err("unread"),
        );
        assert!(missing.contains("could not be read"), "{missing}");
        // A release before's table that is there and cannot be read: a
        // directory in its place.
        let root = tempfile::tempdir().expect("a directory");
        let path = root.path().join("budgets.tsv");
        std::fs::write(
            &path,
            format!(
                "# kind: data\n# columns:\t{}\n{accepted}",
                atomos_conformance::budgets::COLUMNS.join("\t")
            ),
        )
        .expect("written");
        let unread = said(read(&path, root.path(), day()).expect_err("a directory"));
        assert!(
            unread.starts_with(&format!("{} could not be read", root.path().display())),
            "{unread}"
        );
    }
}
