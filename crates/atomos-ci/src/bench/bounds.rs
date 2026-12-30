// SPDX-License-Identifier: Apache-2.0

//! Each scenario's bounds, read from the candidate's table of budgets,
//! `ci/budgets.tsv` (decision 0279 section 4, roadmap M15.49): the rows of
//! the scenario's A/B regressions, `bench:<scenario>`, one of its processor
//! time and one of its wall time, each saying the least change its verdict
//! counts -- for the processor's, the shift beyond which the whole interval
//! must lie for it to be slower (measurement 0191); for the clock's, the
//! shift the estimate must pass while the interval passes no change at all
//! (question 12.1 of decision 0279).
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
//!
//! A wall time whose row is a measurement, not yet a gate, is counted and
//! not gated: the bench says its shift against [`COUNTED_WALL_SHIFT`] and
//! the rounds that would resolve it, and fails nothing by it (the
//! coordinator, 2026-12-26: question 12.1's gate comes into force once
//! measurement 0428 shows the release machine resolves it).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use atomos_conformance::Day;
use atomos_conformance::budgets::{self, Before, Gate, Instrument, Standing, Unit};

/// The shift a wall time whose row is a measurement is said against: the
/// owner's 2 % (question 12.1 of decision 0279), counted while its gate is
/// off. Once the row is an A/B regression, its own shift.
pub const COUNTED_WALL_SHIFT: f64 = 0.02;

/// What one time of a scenario is judged by.
#[derive(Debug, Clone, PartialEq)]
pub struct Bounded {
    /// The least relative change its verdict counts: `0.03` for `+3 %`.
    pub least: f64,
    /// Its row's cell, where it has one: the decided trade beside the
    /// row's own shift.
    pub accepted: Option<Accepted>,
    /// Whether its verdict fails a release: its row an A/B regression, not
    /// a measurement.
    pub gates: bool,
}

impl Bounded {
    /// The least change its resolution is judged against: the shift its
    /// cell accepts where the cell holds, which a slowdown below it
    /// passes, else its own.
    #[must_use]
    pub fn resolving(&self) -> f64 {
        self.accepted
            .as_ref()
            .filter(|accepted| accepted.idle.is_none())
            .map_or(self.least, |accepted| accepted.least)
    }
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
/// The rows of one scenario: its processor time's and its wall time's, as
/// far as the table holds them.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Bounds {
    /// The row of its processor time.
    pub processor: Option<Bounded>,
    /// The row of its wall time.
    pub wall: Option<Bounded>,
}

/// Both bounds of a scenario, each time judged by its own.
#[derive(Debug, Clone, PartialEq)]
pub struct Judged {
    /// Its processor time's.
    pub processor: Bounded,
    /// Its wall time's.
    pub wall: Bounded,
}

impl Bounds {
    /// Both bounds, or the time whose row the table lacks.
    ///
    /// # Errors
    ///
    /// The time whose row is not there, the processor's first.
    pub fn whole(self) -> Result<Judged, Missing> {
        match (self.processor, self.wall) {
            (Some(processor), Some(wall)) => Ok(Judged { processor, wall }),
            (None, _) => Err(Missing::Processor),
            (Some(_), None) => Err(Missing::Wall),
        }
    }
}

/// The time of a scenario whose row of its shift the table lacks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Missing {
    /// Its processor time's row.
    #[error("no row of its processor time's shift")]
    Processor,
    /// Its wall time's row.
    #[error("no row of its wall time's shift")]
    Wall,
}

/// What the bench judges by: each scenario's bounds, by its name, and
/// what of the release before's table holds no cell, said once.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Table {
    /// Each scenario's bounds, by its name.
    pub scenarios: BTreeMap<String, Bounds>,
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

/// The bounds of every scenario the candidate's table at `path` holds a
/// row of an A/B regression for, by the scenario's name, judged on
/// `today`: each row's own shift, and its cell, spent where the release
/// before's table at `before` holds its trade, lapsed past its last day;
/// and of a wall time whose row is a measurement, counted and not gated.
/// A release before without the table, or whose table or a row of it the
/// candidate's reader refuses, holds no cell there, said once ([`Before`]).
///
/// # Errors
///
/// [`Error`]: the candidate's table unread, a row of it out of its form or
/// a second row of one time of a scenario, or the release before's there
/// and unread.
pub fn read(path: &Path, before: &Path, today: Day) -> Result<Table, Error> {
    let text =
        std::fs::read_to_string(path).map_err(|error| Error::Unread(path.to_owned(), error))?;
    let earlier = match std::fs::read_to_string(before) {
        Ok(text) => Before::read(Some(&text), "the release before"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Before::read(None, "the release before")
        }
        Err(error) => return Err(Error::Unread(before.to_owned(), error)),
    };
    let mut scenarios: BTreeMap<String, Bounds> = BTreeMap::new();
    for row in budgets::read(&text) {
        let budget = row.map_err(|wrong| Error::Line {
            path: path.to_owned(),
            line: wrong.line,
            why: wrong.why,
        })?;
        let (scenario, own, gates) = match (&budget.instrument, budget.gate, budget.bound.shift()) {
            (Instrument::Bench(scenario), Gate::Regression, Some(own)) => (scenario, own, true),
            (Instrument::Bench(scenario), Gate::Measurement, _)
                if budget.unit == Unit::WallSeconds =>
            {
                (scenario, COUNTED_WALL_SHIFT, false)
            }
            _ => continue,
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
        let bounded = Bounded {
            least: own,
            accepted,
            gates,
        };
        let scenario_bounds = scenarios.entry(scenario.clone()).or_default();
        let (slot, time) = if budget.unit == Unit::ProcessorSeconds {
            (&mut scenario_bounds.processor, "processor time")
        } else {
            (&mut scenario_bounds.wall, "wall time")
        };
        if slot.replace(bounded).is_some() {
            return Err(Error::Line {
                path: path.to_owned(),
                line: budget.line,
                why: format!(
                    "{}: bench:{scenario} has a second row of its {time}'s shift: the bench reads \
                     one",
                    budget.id
                ),
            });
        }
    }
    Ok(Table {
        scenarios,
        before: earlier.said,
    })
}

#[cfg(test)]
mod tests {
    use super::{Bounded, Bounds, Day, Error, Judged, Missing, read};

    /// A cell's decision, roadmap row and last day after its bound.
    const CELL: &str = " by Q-900 for M0.1 until 2027-01-12";

    /// The cell's last day, which the tests judge on unless they say.
    fn day() -> Day {
        Day::written("2027-01-12").expect("a day")
    }

    /// Each scenario's bounds, and what of the release before holds no
    /// cell.
    type Listed = (Vec<(String, Bounds)>, Option<String>);

    /// What the bench reads of the candidate's table holding `rows`
    /// against the release before's holding `before`, where it has a
    /// table, on `today`: each scenario's bounds, and what of the release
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
            "bench-lobby-cold-{unit}\tthe lobby's cold build\t{unit}\tscenario:lobby-cold\t\
             ab-regression\t{bound}\tthe interval\tbench:lobby-cold\t0191\tSTD-BUILD-01\t\
             crates/a/src/lib.rs::fails\t{more}the kiosk grows\n"
        )
    }

    /// The bound of `least`, accepting nothing, a gate.
    fn own(least: f64) -> Bounded {
        Bounded {
            least,
            accepted: None,
            gates: true,
        }
    }

    #[test]
    fn each_time_of_a_scenario_is_judged_by_the_shift_of_its_row() {
        // Technique: equivalence classes of a row -- a shift of the
        // processor, one of the clock, a row of another class the bench
        // passes over -- and the partition of a scenario's rows into both,
        // the processor's alone and the clock's alone. Oracle: the table's
        // form, each row's shift the least change of its time (decision
        // 0279 section 4 and question 12.1).
        let rows = format!(
            "{}{}{}stage-one\tprocessor\tprocessor-seconds\tstage:commit\tcpu-gate\t<= 230\t\
             spreads\tcrates/a/src/lib.rs::said\t0220\tSTD-BUILD-09\tcrates/a/src/lib.rs::fails\t\
             measured\n",
            lobby("+3 %", "processor-seconds", ""),
            lobby("+2 %", "wall-seconds", ""),
            lobby("+10 %", "wall-seconds", "").replace("lobby-cold", "lobby-warm"),
        );
        let (bounds, _) = listed(&rows, None, day()).expect("read");
        assert_eq!(
            bounds,
            [
                (
                    "lobby-cold".to_owned(),
                    Bounds {
                        processor: Some(own(0.03)),
                        wall: Some(own(0.02)),
                    }
                ),
                (
                    "lobby-warm".to_owned(),
                    Bounds {
                        processor: None,
                        wall: Some(own(0.1)),
                    }
                ),
            ]
        );
        let [(_, cold), (_, warm)] = bounds.as_slice() else {
            panic!("{bounds:?}");
        };
        assert_eq!(
            cold.clone().whole(),
            Ok(Judged {
                processor: own(0.03),
                wall: own(0.02),
            })
        );
        assert_eq!(warm.clone().whole(), Err(Missing::Processor));
        assert_eq!(
            Bounds {
                processor: Some(own(0.03)),
                wall: None
            }
            .whole(),
            Err(Missing::Wall)
        );
    }

    /// Verifies: the coordinator's ruling of 2026-12-26 on question 12.1 --
    /// the wall time counted, its gate off, until measurement 0428 shows
    /// the release machine resolves it.
    #[test]
    fn a_wall_time_whose_row_is_a_measurement_is_counted_against_the_owner_s_shift_and_not_gated() {
        // Technique: equivalence classes of a wall time's row -- an A/B
        // regression, a measurement, a processor time's measurement the
        // bench passes over. Oracle: the table's classes (rule 45: a
        // measurement is never a gate) and question 12.1's 2 %.
        let measured = lobby("+2 %", "wall-seconds", "")
            .replace("ab-regression\t+2 %", "measurement\t-")
            .replace("crates/a/src/lib.rs::fails", "-");
        let processor = lobby("+3 %", "processor-seconds", "")
            .replace("ab-regression\t+3 %", "measurement\t-")
            .replace("crates/a/src/lib.rs::fails", "-")
            .replace("lobby-cold", "lobby-warm");
        let (bounds, _) = listed(&format!("{measured}{processor}"), None, day()).expect("read");
        assert_eq!(
            bounds,
            [(
                "lobby-cold".to_owned(),
                Bounds {
                    processor: None,
                    wall: Some(Bounded {
                        least: super::COUNTED_WALL_SHIFT,
                        accepted: None,
                        gates: false,
                    }),
                }
            )]
        );
        assert!((super::COUNTED_WALL_SHIFT - 0.02).abs() < f64::EPSILON);
    }

    #[test]
    fn a_second_row_of_one_time_of_a_scenario_is_refused_at_its_line() {
        // Technique: boundary of the rows a time may have, one and two.
        // Oracle: C-BUDGETS-1's "one row of each time's shift", which the
        // bench reads alike, naming the row's line.
        let rows = format!(
            "{}{}",
            lobby("+3 %", "processor-seconds", ""),
            lobby("+5 %", "processor-seconds", "").replace("bench-lobby-cold", "bench-lobby-again"),
        );
        let refused = atomos_error::said(&listed(&rows, None, day()).expect_err("a second row"));
        assert!(
            refused.contains(
                "budgets.tsv:5: bench-lobby-again-processor-seconds: bench:lobby-cold has a second \
                 row of its processor time's shift"
            ),
            "{refused}"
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
            let [(scenario, bounds)] =
                <&[_; 1]>::try_from(bounds.as_slice()).expect("one scenario");
            assert_eq!(scenario, "lobby-cold");
            let bound = bounds.processor.as_ref().expect("the processor's");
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
                     ci/budgets.tsv, the first at line 4: bench-lobby-cold-processor-seconds: `+3` is no bound"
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
            wrong.contains("budgets.tsv:4: bench-lobby-cold-processor-seconds: `+3` is no bound"),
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

    /// Technique: partition of a cell -- one that holds, one that accepts
    /// nothing. Oracle: docs/ci.md, a cell spent or lapsed accepts nothing and
    /// the bench says so, with why and what to do, before its scenario is
    /// measured.
    #[test]
    fn a_cell_that_accepts_nothing_is_said_with_why_and_what_to_do() {
        let mut accepted = super::Accepted {
            least: 0.15,
            cell: "accepted: +15 % by Q-900 for M0.1 until 2027-01-12".to_owned(),
            reason: "the kiosk grows".to_owned(),
            idle: None,
        };
        assert_eq!(crate::bench::idle(&accepted), None);
        accepted.idle =
            Some("it is spent: the release before, main, holds its trade already".to_owned());
        assert_eq!(
            crate::bench::idle(&accepted).as_deref(),
            Some(
                "its row's cell of ci/budgets.tsv, accepted: +15 % by Q-900 for M0.1 until \
                 2027-01-12, accepts nothing: it is spent: the release before, main, holds its trade \
                 already"
            )
        );
    }

    /// Requirement: decision 0279, question 12.1, with C-BUDGETS-2's
    /// acceptance -- a wall time a shift accepted for this release passes is
    /// resolved against that shift, not held as not resolved by its row's own.
    #[test]
    fn a_wall_time_within_a_shift_accepted_for_this_release_is_resolved_against_it() {
        // Technique: example and its control, on given runs: the candidate's
        // wall time some 10 % slower, its 95 % interval 0.98 to 1.22, judged
        // with an acceptance of 15 % and without one. Oracle: the review's
        // case -- the interval's half-width, 0.11 in the logarithm, within
        // ln 1.15 (0.14) and beyond ln 1.02: undecided against the row's own
        // 2 %, and so judged against the accepted shift, which decides it and
        // is said as needed; not resolved without it.
        let scenario = crate::bench::scenario::named("lobby-cold").expect("the lobby's cold build");
        let made = |walls: [f64; 6]| -> Vec<crate::bench::Measurement> {
            walls
                .into_iter()
                .map(|wall| crate::bench::Measurement {
                    wall: 60.0 * wall,
                    host: crate::bench::host::Shared {
                        cpu: 200.0,
                        others: 0.0,
                        load: 0.0,
                    },
                    phases: Vec::new(),
                    timed: Vec::new(),
                    machine: None,
                    images: Vec::new(),
                })
                .collect()
        };
        let runs = [
            made([1.0, 1.01, 0.99, 1.005, 0.995, 1.002]),
            made([0.88, 1.12, 0.90, 1.10, 0.92, 1.08].map(|wall| 1.1 * wall)),
        ];
        let output = atomos_output::Output::new(false);
        for (accepted, came, word) in [
            (Some(0.15), crate::bench::Came::Held, "accepted"),
            (
                None,
                crate::bench::Came::LeftOut(crate::bench::UNRESOLVED.to_owned()),
                "unresolved",
            ),
        ] {
            let bound = super::Judged {
                processor: super::Bounded {
                    least: 0.03,
                    accepted: None,
                    gates: true,
                },
                wall: super::Bounded {
                    least: 0.02,
                    accepted: accepted.map(|least| super::Accepted {
                        least,
                        cell: "accepted: +15 % by D-20261230-1200 for M0.1 until 2027-01-12"
                            .to_owned(),
                        reason: "a longer build for a faster machine".to_owned(),
                        idle: None,
                    }),
                    gates: true,
                },
            };
            let mut rows = crate::bench::Rows::default();
            let (judged, _) = crate::bench::judged(
                scenario,
                (&runs, false),
                (&bound, &crate::bench::Pass::First),
                (&output, &mut rows),
            );
            assert_eq!(judged, came, "{accepted:?}");
            assert!(
                rows.verdicts
                    .lines()
                    .any(|line| line.starts_with("lobby-cold\tfirst\twall\t")
                        && line.ends_with(&format!("\tundecided\t{word}"))),
                "{accepted:?}: {}",
                rows.verdicts
            );
        }
    }
}
