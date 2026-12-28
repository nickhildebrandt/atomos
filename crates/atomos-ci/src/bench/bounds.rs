// SPDX-License-Identifier: Apache-2.0

//! Each scenario's bound, read from the candidate's table of budgets,
//! `ci/budgets.tsv` (decision 0279 section 4, roadmap M15.49): the row of
//! the scenario's A/B regression, `bench:<scenario>`, says the least
//! change its verdict counts -- the shift beyond which the whole interval
//! must lie for it to be slower -- and which time it judges, the
//! processor's or the clock's.
//!
//! A slowdown on purpose is accepted for one release beside the row's own
//! shift, which stands: `accepted: +<n> % for <commit>`, the release
//! before named in full, by the owner's grant for processor time
//! (C-BUDGETS-2). The bench judges by the row's own shift first, and by
//! the accepted one where that alone would fail it and its `--base` is the
//! commit named -- said as accepted then, so that a release shows where a
//! grant was needed; with no `--base`, by its own alone. Once `main` has moved
//! on, the acceptance is spent, and the bench refuses to run until it is
//! taken out, so that nothing lingers.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use atomos_conformance::budgets::{self, Gate, Instrument, Unit};

/// What a scenario is judged by.
#[derive(Debug, Clone, PartialEq)]
pub struct Bounded {
    /// The least relative change its verdict counts: `0.03` for `+3 %`.
    pub least: f64,
    /// Whether it judges the processor's time; else the clock's.
    pub processor: bool,
    /// The grant and the reason, where the shift is one accepted for this
    /// release before.
    pub accepted: Option<Accepted>,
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
    /// A shift accepted for a release before that is no longer `main`.
    #[error(
        "{}:{line} accepts a shift for the release before {written}, and it is now {base}: it was \
         for that release alone, and is spent -- take the acceptance out of the row",
        path.display()
    )]
    Spent {
        /// The table.
        path: PathBuf,
        /// Its line, from 1.
        line: usize,
        /// The release before it was written against.
        written: String,
        /// The release before now.
        base: String,
    },
}

/// The bound of every scenario the table at `path` holds a row of its A/B
/// regression for, by the scenario's name: its own shift, or the one it
/// accepts for the release before `base` where that is named.
///
/// # Errors
///
/// [`Error`]: the table unread, a row of it out of its form, or a shift
/// accepted for another release before than `base`.
pub fn read(path: &Path, base: Option<&str>) -> Result<BTreeMap<String, Bounded>, Error> {
    let text =
        std::fs::read_to_string(path).map_err(|error| Error::Unread(path.to_owned(), error))?;
    let mut bounds = BTreeMap::new();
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
        let mut bounded = Bounded {
            least: own,
            processor: budget.unit == Unit::ProcessorSeconds,
            accepted: None,
        };
        if let (Some(accepted), Some(base)) = (&budget.accepted, base) {
            // An A/B regression's cell names its release (the table's
            // reader holds it).
            let written = accepted.base.clone().unwrap_or_default();
            if !written.eq_ignore_ascii_case(base) {
                return Err(Error::Spent {
                    path: path.to_owned(),
                    line: budget.line,
                    written,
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
        bounds.insert(scenario.clone(), bounded);
    }
    Ok(bounds)
}

#[cfg(test)]
mod tests {
    use super::{Bounded, Error, read};

    /// A commit named in full, as `git rev-parse` names `main`.
    const BASE: &str = "0123456789abcdef0123456789abcdef01234567";

    /// The table holding `rows`, read for the release before `base`.
    fn listed(rows: &str, base: Option<&str>) -> Result<Vec<(String, Bounded)>, Error> {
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
        let bounds = listed(&rows, None).expect("read");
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
            spent.contains("budgets.tsv:4 accepts a shift for the release before 0123")
                && spent.contains("it is now ffff")
                && spent.contains("take the acceptance out of the row"),
            "{spent}"
        );
        // A wall time's acceptance stands on the measurement the change
        // brought, said in its place of a grant.
        let walled = lobby(
            "+3 %",
            "wall-seconds",
            &format!("accepted: +15 % for {BASE}\t"),
        );
        let walled = listed(&walled, Some(BASE)).expect("read");
        assert!(
            matches!(walled.as_slice(), [(_, Bounded { accepted: Some(given), processor: false, .. })] if given.justified == "measurement 0191"),
            "{walled:?}"
        );
        // No release before named: the row's own shift.
        let own = listed(&accepted, None).expect("read");
        assert!(
            matches!(own.as_slice(), [(_, Bounded { least, accepted: None, .. })] if (least - 0.03).abs() < f64::EPSILON),
            "{own:?}"
        );
        let wrong = said(listed(&lobby("+3", "processor-seconds", ""), None).expect_err("wrong"));
        assert!(
            wrong.contains("budgets.tsv:4: bench-lobby-cold: `+3` is no bound"),
            "{wrong}"
        );
        let missing =
            said(read(std::path::Path::new("/nonexistent/budgets.tsv"), None).expect_err("unread"));
        assert!(missing.contains("could not be read"), "{missing}");
    }
}
