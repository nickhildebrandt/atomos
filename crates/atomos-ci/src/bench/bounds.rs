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
//! A slowdown on purpose is accepted for one release beside the row's own
//! shift, which stands: `accepted: +<n> % for <commit>`, the bench's base
//! named in full -- the release before, `main`, or where no release is the
//! base `ci/bench-base.tsv` pins ([`super::base`]) -- by the owner's grant
//! for processor time, by a measurement record the change brings for wall
//! time (C-BUDGETS-2). The
//! bench judges by the row's own shift first, and by the accepted one where
//! that alone would fail it and its `--base` is the commit named -- said as
//! accepted then, so that a release shows where a grant or a measurement
//! was needed; with no `--base`, by its own alone. Once the base has moved
//! on, the acceptance is spent, and the bench refuses to run until it is
//! taken out, so that nothing lingers.
//!
//! A wall time whose row is a measurement, not yet a gate, is counted and
//! not gated: the bench says its shift against [`COUNTED_WALL_SHIFT`] and
//! the rounds that would resolve it, and fails nothing by it (the
//! coordinator, 2026-12-26: question 12.1's gate comes into force once
//! measurement 0428 shows the release machine resolves it).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use atomos_conformance::budgets::{self, Gate, Instrument, Unit};

/// The shift a wall time whose row is a measurement is said against: the
/// owner's 2 % (question 12.1 of decision 0279), counted while its gate is
/// off. Once the row is an A/B regression, its own shift.
pub const COUNTED_WALL_SHIFT: f64 = 0.02;

/// What one time of a scenario is judged by.
#[derive(Debug, Clone, PartialEq)]
pub struct Bounded {
    /// The least relative change its verdict counts: `0.03` for `+3 %`.
    pub least: f64,
    /// The grant or the measurement and the reason, where the shift is one
    /// accepted for this base.
    pub accepted: Option<Accepted>,
    /// Whether its verdict fails a release: its row an A/B regression, not
    /// a measurement.
    pub gates: bool,
}

impl Bounded {
    /// The least change its resolution is judged against: the shift
    /// accepted for this release where one is, which a slowdown below it
    /// passes, else its own.
    #[must_use]
    pub fn resolving(&self) -> f64 {
        self.accepted
            .as_ref()
            .map_or(self.least, |accepted| accepted.least)
    }
}

/// A shift accepted for one release.
#[derive(Debug, Clone, PartialEq)]
pub struct Accepted {
    /// The least relative change its verdict counts, looser than the
    /// row's own: `0.10` for `+10 %`.
    pub least: f64,
    /// What justifies it: the owner's grant, `Q-<n>`, or the measurement
    /// record the change brought for a wall time.
    pub justified: String,
    /// Why.
    pub reason: String,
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

atomos_error::error! {
    /// The time of a scenario whose row of its shift the table lacks.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Missing {
        /// Its processor time's row.
        #[error("no row of its processor time's shift")]
        Processor,
        /// Its wall time's row.
        #[error("no row of its wall time's shift")]
        Wall,
    }
}

atomos_error::error! {
    /// Why the table does not give the bench its bounds.
    #[derive(Debug)]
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
        /// A shift accepted for a base that is no longer the bench's.
        #[error(
            "{}:{line} accepts a shift for the base {written}, and the base is now {base}: it was for \
         that base alone, and is spent -- take the acceptance out of the row",
            path.display()
        )]
        Spent {
            /// The table.
            path: PathBuf,
            /// Its line, from 1.
            line: usize,
            /// The base it was written against.
            written: String,
            /// The base now.
            base: String,
        },
    }
}

/// The bounds of every scenario the table at `path` holds a row of an A/B
/// regression for, by the scenario's name: each row's own shift, or the one
/// it accepts for the base `base` where that is named; and of a
/// wall time whose row is a measurement, counted and not gated.
///
/// # Errors
///
/// [`Error`]: the table unread, a row of it out of its form, a second row
/// of one time of a scenario, or a shift accepted for another base than
/// `base`.
pub fn read(path: &Path, base: Option<&str>) -> Result<BTreeMap<String, Bounds>, Error> {
    let text =
        std::fs::read_to_string(path).map_err(|error| Error::Unread(path.to_owned(), error))?;
    let mut bounds: BTreeMap<String, Bounds> = BTreeMap::new();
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
        let mut bounded = Bounded {
            least: own,
            accepted: None,
            gates,
        };
        if let (Some(accepted), Some(base)) = (&budget.accepted, base) {
            if !accepted.base.eq_ignore_ascii_case(base) {
                return Err(Error::Spent {
                    path: path.to_owned(),
                    line: budget.line,
                    written: accepted.base.clone(),
                    base: base.to_owned(),
                });
            }
            bounded.accepted = Some(Accepted {
                least: accepted.shift.shift().unwrap_or(own),
                justified: budget.granted.as_ref().map_or_else(
                    || format!("measurement {}", budget.measurement),
                    |grant| format!("the owner's grant {grant}"),
                ),
                reason: budget.why.clone(),
            });
        }
        let scenario_bounds = bounds.entry(scenario.clone()).or_default();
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
    Ok(bounds)
}

#[cfg(test)]
mod tests {
    use super::{Bounded, Bounds, Error, Judged, Missing, read};

    /// A commit named in full, as `git rev-parse` names `main`.
    const BASE: &str = "0123456789abcdef0123456789abcdef01234567";

    /// The table holding `rows`, read for the base `base`.
    fn listed(rows: &str, base: Option<&str>) -> Result<Vec<(String, Bounds)>, Error> {
        let root = tempfile::tempdir().expect("a directory");
        let path = root.path().join("budgets.tsv");
        std::fs::write(
            &path,
            format!(
                "# the head\n# kind: data\n# columns:\t{}\n{rows}",
                atomos_conformance::budgets::COLUMNS.join("\t")
            ),
        )
        .expect("written");
        read(&path, base).map(|bounds| bounds.into_iter().collect())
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
        let bounds = listed(&rows, None).expect("read");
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
        let bounds = listed(&format!("{measured}{processor}"), None).expect("read");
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
        let refused = atomos_error::said(&listed(&rows, None).expect_err("a second row"));
        assert!(
            refused.contains(
                "budgets.tsv:5: bench-lobby-again-processor-seconds: bench:lobby-cold has a second \
                 row of its processor time's shift"
            ),
            "{refused}"
        );
    }

    #[test]
    fn a_shift_for_this_release_is_accepted_and_one_for_another_is_refused() {
        // Technique: state transition of `main` -- the release a row was
        // written against, a later one, none named -- and a row out of
        // its form, and a table that is not there. Oracle: the acceptance
        // holds for its release alone, the row's own shift otherwise
        // (C-BUDGETS-2, docs/ci.md), each refusal naming the table, its
        // line and its fault.
        let accepted = lobby(
            "+3 %",
            "processor-seconds",
            &format!("accepted: +15 % for {BASE}\tgranted: Q-900\t"),
        );
        let bounds = listed(&accepted, Some(BASE)).expect("read");
        let [(scenario, bound)] = bounds.as_slice() else {
            panic!("{bounds:?}");
        };
        assert_eq!(scenario, "lobby-cold");
        let bound = bound.processor.as_ref().expect("the processor's");
        // The row's own shift stands, and the accepted one beside it.
        assert!((bound.least - 0.03).abs() < f64::EPSILON);
        let given = bound.accepted.as_ref().expect("accepted");
        assert!((given.least - 0.15).abs() < f64::EPSILON);
        assert_eq!(
            (given.justified.as_str(), given.reason.as_str()),
            ("the owner's grant Q-900", "the kiosk grows")
        );
        let said = |refused: Error| atomos_error::said(&refused);
        let spent = said(listed(&accepted, Some(&"f".repeat(40))).expect_err("spent"));
        assert!(
            spent.contains("budgets.tsv:4 accepts a shift for the base 0123")
                && spent.contains("the base is now ffff")
                && spent.contains("take the acceptance out of the row"),
            "{spent}"
        );
        // A wall time's acceptance stands on the measurement the change
        // brought, said in its place of a grant.
        let walled = lobby(
            "+2 %",
            "wall-seconds",
            &format!("accepted: +15 % for {BASE}\t"),
        );
        let walled = listed(&walled, Some(BASE)).expect("read");
        assert!(
            matches!(walled.as_slice(), [(_, Bounds { wall: Some(Bounded { accepted: Some(given), .. }), processor: None })] if given.justified == "measurement 0191"),
            "{walled:?}"
        );
        // No release before named: the row's own shift.
        let own = listed(&accepted, None).expect("read");
        assert!(
            matches!(own.as_slice(), [(_, Bounds { processor: Some(Bounded { least, accepted: None, .. }), .. })] if (least - 0.03).abs() < f64::EPSILON),
            "{own:?}"
        );
        let wrong = said(listed(&lobby("+3", "processor-seconds", ""), None).expect_err("wrong"));
        assert!(
            wrong.contains("budgets.tsv:4: bench-lobby-cold-processor-seconds: `+3` is no bound"),
            "{wrong}"
        );
        let missing =
            said(read(std::path::Path::new("/nonexistent/budgets.tsv"), None).expect_err("unread"));
        assert!(missing.contains("could not be read"), "{missing}");
    }
}
