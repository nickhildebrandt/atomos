// SPDX-License-Identifier: Apache-2.0

//! The stage's kept count: how often each program ran under each row over
//! the last [`WINDOW`] days. The stage is a measurement of a stated size,
//! not a check its budget can skip (the coordinator's ruling of
//! 2026-12-25 on a spent budget):
//!
//! - each run says how many rounds of how many programs it ran, and what
//!   failure rate their runs without a failure rule out ([`ruled_out`],
//!   the rule of three);
//! - each run starts with the rows this count holds least run
//!   ([`least_run_rows`]), and each round with the programs least run --
//!   over every row, then under the round's ([`super::rounds`]) -- so that
//!   a program a spent budget left behind comes before those that ran,
//!   never out for ever;
//! - in a run over every crate's programs (stage 3), a program run fewer
//!   than [`FLOOR`] times over the last seven days fails the stage, once
//!   the count spans them ([`Record::judged_from`]). A change's run (stage
//!   2) repeats the crates it touches, whose programs may be new this
//!   week: it keeps the count and is not judged by the floor.
//!
//! The count is the target directory's, as the test durations' history
//! (`target/test-times`) is: a file of its `flakes/`, [`FILE`], which the
//! logs' pruning leaves. A target directory made anew begins a new count,
//! and the run says so. It begins with the day it was begun (`# since:
//! <day>`), then a line per day, program and row: `<day> <crate> <target>
//! <row> <runs>`, tab-separated. A line older than the window is dropped
//! when the next run writes it.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use atomos_conformance::Day;

use super::conditions::ROWS;
use super::rounds::Unit;

/// The file of the count, in the target directory's `flakes/`.
pub const FILE: &str = "runs.tsv";

/// The days the count reaches back over, today among them.
pub const WINDOW: i64 = 7;

/// The fewest runs a program of every crate's has over the last
/// [`WINDOW`] days before the stage fails: as many as measurement 0154's
/// rows, a week -- over every row together; which rows they were under
/// the order of the rows, least run first, sees to, and stage 3's 42
/// rounds of a run take each of the twelve rows (roadmap M0.100) more than
/// three times.
pub const FLOOR: u32 = 7;

/// The line the count begins with, before the day it was begun.
const SINCE: &str = "# since: ";

/// What the count is, the line after [`SINCE`]'s.
const HEADER: &str = "# The flakes stage's runs of each program under each row, a line a day \
                      (atomos_ci::flakes::record): day, crate, target, row, runs.";

atomos_error::error! {
    /// A line of the count that is out of its form.
    #[error(
        "line {line} of the flakes stage's kept count is {text:?}, not <day> <crate> <target> <row> \
         <runs>: the count is the driver's own file; remove it and the count begins anew"
    )]
    #[derive(Debug, PartialEq, Eq)]
    pub struct Unformed {
        /// Its number, from one.
        pub line: usize,
        /// What it says.
        pub text: String,
    }
}

/// The runs of a program under a row on a day.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kept {
    /// The day.
    pub day: Day,
    /// The program's crate.
    pub krate: String,
    /// The program's target, `<kind>/<name>`.
    pub target: String,
    /// The row, by number from one.
    pub row: usize,
    /// How many times it ran.
    pub runs: u32,
}

/// The count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// The day it was begun.
    pub since: Day,
    /// Its lines.
    pub kept: Vec<Kept>,
}

impl Record {
    /// A count begun on `today`, with nothing in it.
    #[must_use]
    pub fn begun(today: Day) -> Self {
        Self {
            since: today,
            kept: Vec::new(),
        }
    }

    /// The count `text` holds. A count without a `since` line is taken
    /// as begun on its earliest day, or on `today` if it has none.
    ///
    /// # Errors
    ///
    /// [`Unformed`]: a line that is no comment and no line of the count.
    pub fn read(text: &str, today: Day) -> Result<Self, Unformed> {
        let mut since = None;
        let mut kept = Vec::new();
        for (at, line) in text.lines().enumerate() {
            let unformed = || Unformed {
                line: at + 1,
                text: line.to_owned(),
            };
            if let Some(day) = line.strip_prefix(SINCE) {
                since = Some(Day::written(day.trim()).ok_or_else(unformed)?);
                continue;
            }
            if line.trim().is_empty() || line.starts_with('#') {
                continue;
            }
            let fields: Vec<&str> = line.split('\t').collect();
            let [day, krate, target, row, runs] = fields[..] else {
                return Err(unformed());
            };
            kept.push(Kept {
                day: Day::written(day).ok_or_else(unformed)?,
                krate: krate.to_owned(),
                target: target.to_owned(),
                row: row
                    .parse()
                    .ok()
                    .filter(|row| (1..=ROWS.len()).contains(row))
                    .ok_or_else(unformed)?,
                runs: runs.parse().map_err(|_| unformed())?,
            });
        }
        let since = since
            .or_else(|| kept.iter().map(|kept| kept.day).min())
            .unwrap_or(today);
        Ok(Self { since, kept })
    }

    /// The count as its file holds it.
    #[must_use]
    pub fn written(&self) -> String {
        let mut text = format!("{SINCE}{}\n{HEADER}\n", self.since);
        for kept in &self.kept {
            let _ = writeln!(
                text,
                "{}\t{}\t{}\t{}\t{}",
                kept.day, kept.krate, kept.target, kept.row, kept.runs
            );
        }
        text
    }

    /// The runs of each of `units` under each row over the window that
    /// ends `today`: a list a program, a count a row.
    #[must_use]
    pub fn counts(&self, units: &[Unit], today: Day) -> Vec<Vec<u32>> {
        let mut by: BTreeMap<(&str, &str), Vec<u32>> = BTreeMap::new();
        for kept in self.kept.iter().filter(|kept| within(kept.day, today)) {
            let rows = by
                .entry((kept.krate.as_str(), kept.target.as_str()))
                .or_insert_with(|| vec![0; ROWS.len()]);
            rows[kept.row - 1] = rows[kept.row - 1].saturating_add(kept.runs);
        }
        units
            .iter()
            .map(|unit| {
                by.get(&(unit.krate.as_str(), unit.target.as_str()))
                    .cloned()
                    .unwrap_or_else(|| vec![0; ROWS.len()])
            })
            .collect()
    }

    /// The count with the runs `under` of `units` added on `today` (a list
    /// a program, a count a row, as [`super::rounds::Ran::under`]), to the
    /// day's line of the program and row where it has one. Lines older
    /// than the window are dropped.
    #[must_use]
    pub fn added(mut self, units: &[Unit], under: &[Vec<u32>], today: Day) -> Self {
        self.kept.retain(|kept| within(kept.day, today));
        for (unit, rows) in units.iter().zip(under) {
            for (at, runs) in rows.iter().enumerate().filter(|(_, runs)| **runs > 0) {
                let row = at + 1;
                match self.kept.iter_mut().find(|kept| {
                    kept.day == today
                        && kept.row == row
                        && kept.krate == unit.krate
                        && kept.target == unit.target
                }) {
                    Some(kept) => kept.runs = kept.runs.saturating_add(*runs),
                    None => self.kept.push(Kept {
                        day: today,
                        krate: unit.krate.clone(),
                        target: unit.target.clone(),
                        row,
                        runs: *runs,
                    }),
                }
            }
        }
        self
    }

    /// The first day the count spans the whole window -- its first day
    /// [`WINDOW`] - 1 days before -- from which the [`FLOOR`] is judged.
    #[must_use]
    pub fn judged_from(&self) -> Day {
        self.since.plus(WINDOW - 1)
    }
}

/// Whether `day` lies in the window that ends `today`.
fn within(day: Day, today: Day) -> bool {
    (0..WINDOW).contains(&today.days_since(day))
}

/// `rows` in the order the count `counts` (a list a program, a count a
/// row) holds them least run over every program, the row first in `rows`
/// first among equals.
#[must_use]
pub fn least_run_rows(rows: &[usize], counts: &[Vec<u32>]) -> Vec<usize> {
    let mut ordered = rows.to_vec();
    ordered.sort_by_key(|row| {
        counts
            .iter()
            .map(|of| u64::from(of.get(row - 1).copied().unwrap_or(0)))
            .sum::<u64>()
    });
    ordered
}

/// What `runs` runs without a failure rule out: by the rule of three, a
/// failure rate above 3/`runs` with 95 % confidence, in per cent rounded
/// up, so that it never says more than they rule out; none for three runs
/// or fewer, which rule out nothing.
#[must_use]
pub fn ruled_out(runs: u32) -> Option<String> {
    (runs > 3).then(|| {
        let rate = 300.0 / f64::from(runs);
        if rate >= 10.0 {
            format!("{:.0} %", rate.ceil())
        } else if rate >= 0.1 {
            format!("{:.1} %", (rate * 10.0).ceil() / 10.0)
        } else {
            format!("{:.3} %", (rate * 1000.0).ceil() / 1000.0)
        }
    })
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use atomos_conformance::Day;

    use super::{FLOOR, Kept, Record, Unformed, WINDOW, least_run_rows, ruled_out};
    use crate::flakes::rounds::Unit;

    /// A program of crate `krate`, target `target`.
    fn unit(krate: &str, target: &str) -> Unit {
        Unit {
            program: PathBuf::from(format!("/t/{krate}")),
            directory: PathBuf::from("/w"),
            krate: krate.to_owned(),
            target: target.to_owned(),
            tests: None,
        }
    }

    /// The day written `text`.
    fn day(text: &str) -> Day {
        Day::written(text).expect("a day")
    }

    /// Verifies: REQ-CI-677. Technique: round trip and equivalence
    /// partitioning over the lines of the file. Oracle: specification --
    /// what is written is read back the same; a count without its `since`
    /// line begins on its earliest day, or today; a line out of its form is
    /// named by its number, never passed over.
    #[test]
    fn the_count_is_read_as_it_was_written() {
        let today = day("2026-12-25");
        let record = Record {
            since: day("2026-12-20"),
            kept: vec![Kept {
                day: day("2026-12-24"),
                krate: "atomos-a".to_owned(),
                target: "test/window".to_owned(),
                row: 7,
                runs: 3,
            }],
        };
        assert_eq!(Record::read(&record.written(), today), Ok(record.clone()));
        let unbegun = record.written().replace("# since: 2026-12-20\n", "");
        assert_eq!(
            Record::read(&unbegun, today).map(|read| read.since),
            Ok(day("2026-12-24"))
        );
        assert_eq!(Record::read("", today), Ok(Record::begun(today)));
        for (text, line) in [
            ("2026-12-24\tatomos-a\ttest/a\t13\t1\n", 1),
            ("# c\n2026-12-24\tatomos-a\ttest/a\t0\t1\n", 2),
            ("2026-12-24\tatomos-a\ttest/a\t1\tmany\n", 1),
            ("2026-13-24\tatomos-a\ttest/a\t1\t1\n", 1),
            ("2026-12-24\tatomos-a\ttest/a\t1\n", 1),
            ("# since: yesterday\n", 1),
        ] {
            assert_eq!(
                Record::read(text, today),
                Err(Unformed {
                    line,
                    text: text.lines().nth(line - 1).unwrap_or_default().to_owned(),
                }),
                "{text:?}"
            );
        }
    }

    /// Verifies: REQ-CI-677. Technique: boundary over the window's days.
    /// Oracle: arithmetic -- a run on each of the window's seven days is
    /// counted, one a day earlier is not and is dropped once a run is
    /// added; a program the count never saw has none; runs added are
    /// counted under their row.
    #[test]
    fn the_count_holds_the_last_seven_days_alone() {
        let today = day("2026-12-25");
        let units = [unit("atomos-a", "test/a"), unit("atomos-b", "lib/b")];
        let kept = |back: i64, row: usize| Kept {
            day: today.plus(-back),
            krate: "atomos-a".to_owned(),
            target: "test/a".to_owned(),
            row,
            runs: 2,
        };
        let record = Record {
            since: today.plus(-30),
            kept: vec![kept(0, 1), kept(WINDOW - 1, 1), kept(WINDOW, 1), kept(3, 7)],
        };
        assert_eq!(
            record.counts(&units, today),
            [vec![4, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0], vec![0; 12]]
        );
        let added = record.added(
            &units,
            &[vec![0; 12], vec![0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]],
            today,
        );
        assert_eq!(added.kept.len(), 4, "{added:#?}");
        assert_eq!(
            added.counts(&units, today),
            [
                vec![4, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0],
                vec![0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
            ]
        );
        assert_eq!(added.judged_from(), today.plus(WINDOW - 1 - 30));
        // A second run the same day adds to the day's line.
        let again = added.added(
            &units,
            &[vec![1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], vec![0; 12]],
            today,
        );
        assert_eq!(again.kept.len(), 4, "{again:#?}");
        assert_eq!(again.counts(&units, today)[0][0], 5);
    }

    /// Verifies: REQ-CI-677. Technique: decision table over the counts.
    /// Oracle: specification -- the rows least run over every program come
    /// first, equals in the order asked.
    #[test]
    fn the_rows_least_run_come_first() {
        let counts = [vec![3, 0, 1, 0, 0, 0, 5], vec![3, 0, 0, 2, 0, 0, 0]];
        assert_eq!(
            least_run_rows(&[1, 2, 3, 4, 5, 6, 7], &counts),
            [2, 5, 6, 3, 4, 7, 1]
        );
        assert_eq!(least_run_rows(&[7, 1], &counts), [7, 1]);
        assert_eq!(least_run_rows(&[4, 3], &[]), [4, 3]);
    }

    /// Verifies: REQ-CI-677. Technique: boundary over the runs. Oracle:
    /// arithmetic -- the rule of three's bound, 3/n, said in per cent and
    /// rounded up; none for three runs or fewer; the floor's week rules out
    /// a rate above 43 %.
    #[test]
    fn runs_without_a_failure_rule_out_three_over_their_count() {
        assert_eq!(ruled_out(0), None);
        assert_eq!(ruled_out(3), None);
        assert_eq!(ruled_out(4), Some("75 %".to_owned()));
        assert_eq!(ruled_out(FLOOR), Some("43 %".to_owned()));
        assert_eq!(ruled_out(42), Some("7.2 %".to_owned()));
        assert_eq!(ruled_out(294), Some("1.1 %".to_owned()));
        assert_eq!(ruled_out(300), Some("1.0 %".to_owned()));
        assert_eq!(ruled_out(6000), Some("0.050 %".to_owned()));
        assert_eq!(ruled_out(7000), Some("0.043 %".to_owned()));
    }
}
