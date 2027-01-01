// SPDX-License-Identifier: Apache-2.0

//! `ci/mutation-scores.tsv`: each crate's mutation score, the measure of
//! how far its tests tell its code from every small change of it (the
//! owner, 2026-12-23: "toward 100 %"), from its newest complete pass of
//! the continuous job ([`crate::continuous::mutate::passes`]): the mutants
//! killed -- caught, or timed out -- over those caught, missed and timed
//! out, unviable mutants, which do not compile, left out (roadmap M0.133,
//! as amended 2026-12-23) -- with the counts it is made of, the revision of
//! the pass's newest part and when it ended. A mutant whose tests ran into
//! their time counts as killed, as the gate counts it: a test that never
//! ends under the mutant is a test that does not pass. Each is still named
//! in its part's `timeout.txt`, so that a test that is merely slow is
//! seen.
//!
//! A score only ever rises, as coverage is held (§7): the import writes a
//! crate's row anew where its new pass scores as high or higher, and keeps
//! the row where it scores lower, the fall said as a find -- the tests
//! have come to let mutants through that they caught. Its target is every
//! crate at 100 %.
//!
//! A score is read from the continuous job's record, which the runner
//! writes as the same user its tests run as: the table guards against
//! mistakes, not against a hostile test, which could write a row the
//! import takes.

use super::{Misread, Second, line, revision, rows, time};

/// The table's path in the repository.
pub const PATH: &str = "ci/mutation-scores.tsv";

/// The table's header: what it is, its kind and its columns.
pub const HEADER: &str = "\
# Each crate's mutation score (decision 0059 as amended 2026-12-23; roadmap
# M0.220): its mutants killed (caught or timed out) over those caught,
# missed and timed out, in per cent to two places, unviable mutants left
# out (M0.133), from its
# newest pass of the continuous job, every part of the crate at one key;
# then the counts it is made of, the revision of the pass's newest part
# and when it ended. Written by `cargo xtask __continuous import` alone. A
# score only ever rises: a pass that scores lower leaves the row, and is a
# find. Its target is 100.00 for every crate.
# kind: data
# columns:\tcrate\tscore\tcaught\tmissed\ttimeout\tunviable\trevision\tended
";

/// The columns of a row, as [`HEADER`] declares them.
const SCORES_FORM: atomos_tsv::Form<8> = atomos_tsv::Form::new([
    "crate", "score", "caught", "missed", "timeout", "unviable", "revision", "ended",
]);

/// A row: a crate's score.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Score {
    /// The crate.
    pub package: String,
    /// The score, in hundredths of a per cent.
    pub hundredths: u32,
    /// Caught.
    pub caught: usize,
    /// Survived.
    pub missed: usize,
    /// Ran into their time.
    pub timeout: usize,
    /// Did not compile.
    pub unviable: usize,
    /// The revision of the pass's newest part.
    pub revision: String,
    /// When the pass's newest part ended.
    pub ended: Second,
}

/// A score in hundredths of a per cent as a person reads it: `97.53`.
#[must_use]
pub fn per_cent(hundredths: u32) -> String {
    format!("{}.{:02}", hundredths / 100, hundredths % 100)
}

impl Score {
    /// The row as a line of the table, its end included.
    ///
    /// # Errors
    ///
    /// [`atomos_tsv::Unwritable`]: a column no row may hold.
    pub fn line(&self) -> Result<String, atomos_tsv::Unwritable> {
        line(
            &SCORES_FORM,
            [
                &self.package,
                &per_cent(self.hundredths),
                &self.caught.to_string(),
                &self.missed.to_string(),
                &self.timeout.to_string(),
                &self.unviable.to_string(),
                &self.revision,
                &self.ended.to_string(),
            ],
        )
    }
}

/// The table `rows` make: its header, then each row, in order of crate.
///
/// # Errors
///
/// [`atomos_tsv::Unwritable`]: a row's column no row may hold.
pub fn write(rows: &[Score]) -> Result<String, atomos_tsv::Unwritable> {
    let mut sorted = rows.to_vec();
    sorted.sort();
    let mut text = HEADER.to_owned();
    for row in &sorted {
        text.push_str(&row.line()?);
    }
    Ok(text)
}

/// A score as the table writes it, `<whole>.<two digits>`, at most 100.00:
/// in hundredths.
pub(super) fn hundredths(text: &str) -> Option<u32> {
    let (whole, fraction) = text.split_once('.')?;
    let digits = |part: &str| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit());
    if !digits(whole) || fraction.len() != 2 || !digits(fraction) || whole.len() > 3 {
        return None;
    }
    let value = whole.parse::<u32>().ok()? * 100 + fraction.parse::<u32>().ok()?;
    (value <= 10_000).then_some(value)
}

/// The rows the table `text` holds.
///
/// # Errors
///
/// The first row out of the form: not eight columns, a score that is no
/// per cent to two places of at most 100, a count that is no whole number,
/// a score its counts do not make, a revision or a time out of its form.
pub fn read(text: &str) -> Result<Vec<Score>, Misread> {
    let mut scores = Vec::new();
    for (
        line,
        [
            package,
            score,
            caught,
            missed,
            timeout,
            unviable,
            run,
            ended,
        ],
    ) in rows(&SCORES_FORM, text)?
    {
        let wrong = |why: &str| Misread {
            line,
            why: why.to_owned(),
        };
        let count = |text: &str| {
            text.bytes()
                .all(|byte| byte.is_ascii_digit())
                .then(|| text.parse::<usize>().ok())
                .flatten()
                .ok_or_else(|| wrong("a count that is no whole number"))
        };
        let row = Score {
            package: package.to_owned(),
            hundredths: hundredths(score)
                .ok_or_else(|| wrong("a score that is no per cent to two places of at most 100"))?,
            caught: count(caught)?,
            missed: count(missed)?,
            timeout: count(timeout)?,
            unviable: count(unviable)?,
            revision: revision(run, line)?,
            ended: time(ended, line)?,
        };
        if of(row.caught, row.missed, row.timeout) != Some(row.hundredths) {
            return Err(wrong("a score its counts do not make"));
        }
        scores.push(row);
    }
    Ok(scores)
}

/// The score `caught`, `missed` and `timeout` make -- the killed, caught
/// or timed out, over all three -- in hundredths of a per cent, cut, never
/// rounded up: none where none was tested.
#[must_use]
pub fn of(caught: usize, missed: usize, timeout: usize) -> Option<u32> {
    // Wide enough that no count a table holds overflows it.
    let wide = |count: usize| u128::try_from(count).unwrap_or(u128::MAX);
    let tested = wide(caught) + wide(missed) + wide(timeout);
    let killed = wide(caught) + wide(timeout);
    (tested > 0).then(|| u32::try_from(killed * 10_000 / tested).unwrap_or(u32::MAX))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{HEADER, Score, Second, of, per_cent, read, write};

    /// A row of `caught`, `missed` and `timeout`, its score theirs.
    fn row(package: &str, caught: usize, missed: usize, timeout: usize) -> Score {
        Score {
            package: package.to_owned(),
            hundredths: of(caught, missed, timeout).expect("tested"),
            caught,
            missed,
            timeout,
            unviable: 3,
            revision: "0442d3ba".to_owned(),
            ended: Second::read("2026-12-23T08:00:00Z").expect("a time"),
        }
    }

    /// Verifies: REQ-CI-329. Technique: boundary values of the score --
    /// none tested, none caught, all caught, a share cut and not rounded,
    /// timeouts killed as the caught are, the largest counts. Oracle:
    /// roadmap M0.133's definition as amended 2026-12-23: a mutant that
    /// times out is killed, in the score as in the gate.
    #[test]
    fn the_score_is_the_killed_over_caught_missed_and_timed_out() {
        assert_eq!(of(0, 0, 0), None);
        assert_eq!(of(0, 3, 0), Some(0));
        assert_eq!(of(7, 0, 0), Some(10_000));
        assert_eq!(of(2, 1, 0), Some(6666));
        assert_eq!(of(1, 0, 1), Some(10_000));
        assert_eq!(of(0, 0, 4), Some(10_000));
        assert_eq!(of(1, 2, 1), Some(5000));
        // The largest counts a table can hold neither overflow nor err.
        assert_eq!(of(usize::MAX, 0, 0), Some(10_000));
        assert_eq!(of(usize::MAX, usize::MAX, usize::MAX), Some(6666));
        assert_eq!(of(0, usize::MAX, usize::MAX), Some(5000));
        assert_eq!(per_cent(10_000), "100.00");
        assert_eq!(per_cent(6666), "66.66");
        assert_eq!(per_cent(5), "0.05");
    }

    proptest! {

        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-CI-329. Technique: property -- every table the
        /// import writes reads back as its rows, in order of crate.
        /// Oracle: the table's definition, written and read by one pair.
        #[test]
        fn every_table_written_reads_back_as_its_rows(
            counts in proptest::collection::vec(
                (0_usize..1000, 0_usize..1000, 0_usize..1000), 0..6),
        ) {
            let rows: Vec<Score> = counts
                .iter()
                .enumerate()
                .filter(|(_, (caught, missed, timeout))| caught + missed + timeout > 0)
                .map(|(index, (caught, missed, timeout))| {
                    row(&format!("atomos-c{index}"), *caught, *missed, *timeout)
                })
                .collect();
            prop_assert_eq!(read(&write(&rows).expect("written")), Ok(rows));
        }
    }

    /// Verifies: REQ-CI-329. Technique: equivalence partitioning of rows
    /// out of the form, and the boundary of 100.00. Oracle: the header's
    /// columns and the score's definition.
    #[test]
    fn a_row_out_of_the_form_is_refused_at_its_line() {
        let good = row("atomos-a", 3, 1, 0).line().expect("written");
        assert!(
            good.starts_with("atomos-a\t75.00\t3\t1\t0\t3\t0442d3ba\t"),
            "{good}"
        );
        assert_eq!(
            read(&format!("{HEADER}{good}")).map(|rows| rows.len()),
            Ok(1)
        );
        let line = HEADER.lines().count() + 1;
        for (bad, why) in [
            (
                good.replace("75.00", "75.0"),
                "a score that is no per cent to two places of at most 100",
            ),
            (
                good.replace("75.00", "100.01"),
                "a score that is no per cent to two places of at most 100",
            ),
            (
                good.replace("75.00", "1000.00"),
                "a score that is no per cent to two places of at most 100",
            ),
            (
                good.replace("75.00", "76.00"),
                "a score its counts do not make",
            ),
            (
                good.replace("\t3\t1\t", "\tthree\t1\t"),
                "a count that is no whole number",
            ),
        ] {
            let said = read(&format!("{HEADER}{bad}")).expect_err(&bad);
            assert_eq!((said.line, said.why.as_str()), (line, why), "{bad:?}");
        }
        assert!(read(&format!("{HEADER}{}", good.replace("0442d3ba", "x"))).is_err());
        assert!(read(&format!("{HEADER}atomos-a\t75.00\n")).is_err());
        assert!(
            read(&format!(
                "{HEADER}{}",
                row("atomos-b", 5, 0, 0).line().expect("written")
            ))
            .is_ok()
        );
    }
}
