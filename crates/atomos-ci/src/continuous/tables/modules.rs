// SPDX-License-Identifier: Apache-2.0

//! `ci/mutation-module-scores.tsv`: the mutation score of each module the
//! specification's table of levels names apart from its crate -- a file
//! or a directory of a crate with critical code (CONTRIBUTING section
//! 7a rule 10) -- with its level, held to that level's depth (section 7a
//! rule 11; decision 0259 section 6; roadmap M0.133; REQ-CI-441): a major
//! module's score never below its last measured, a minor module's
//! measured. A module that is a crate as a whole is that crate's row of
//! [`super::scores`], whose score only ever rises at every level; a
//! critical module is held to no survivor, each a find of its own
//! (`super::super::import`), and its score here is measured.
//!
//! The score is the crate's ([`super::scores::of`]): the mutants killed --
//! caught, or timed out -- over the viable, unviable mutants left out;
//! counted from the crate's newest complete pass (`mutate::passes`), the
//! one its own score is, each part's mutants read from that part's run.
//!
//! Its checks, each with its rule and class (decision 0279's draft
//! classes): a major module's score never falls, section 7a rule 11,
//! class B -- a budget the import holds as it writes the row, and the
//! lists' rule C-LISTS-2 in every commit, which neither lowers nor drops
//! the row of a module levelled major; a critical module's survivors,
//! section 7a rule 11, class T -- a depth of the tests, each survivor a
//! find of its own.

use atomos_conformance::specification::Level;

use super::scores::{hundredths, of, per_cent};
use super::{Misread, Second, line, revision, rows, time};

/// The table's path in the repository.
pub const PATH: &str = "ci/mutation-module-scores.tsv";

/// The table's header: what it is, its kind and its columns.
pub const HEADER: &str = "\
# The mutation score of each module the specification's table of levels
# names apart from its crate (CONTRIBUTING 7a rules 10 and 11; roadmap
# M0.133): its mutants killed (caught or timed out) over those killed
# and missed, in per cent to two places, unviable mutants left out, from
# its crate's newest complete pass, each part's own run; then its level,
# the counts it is made of, the pass's revision and when it ended.
# Written by `cargo xtask __continuous import` alone. A major module's
# score only ever rises: a lower one leaves the row, and is a find; a
# minor or critical module's is measured, written as it comes.
# kind: data
# columns:\tmodule\tlevel\tscore\tkilled\tmissed\tunviable\trevision\tended
";

/// The columns of a row, as [`HEADER`] declares them.
const FORM: atomos_tsv::Form<8> = atomos_tsv::Form::new([
    "module", "level", "score", "killed", "missed", "unviable", "revision", "ended",
]);

/// A row: a module's score.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ModuleScore {
    /// The module: its row's path in the table of levels.
    pub module: String,
    /// Its level.
    pub level: Level,
    /// The score, in hundredths of a per cent.
    pub hundredths: u32,
    /// Caught, or timed out.
    pub killed: usize,
    /// Survived.
    pub missed: usize,
    /// Did not compile.
    pub unviable: usize,
    /// The revision of the newest part.
    pub revision: String,
    /// When the newest part ended.
    pub ended: Second,
}

impl ModuleScore {
    /// The row as a line of the table, its end included.
    ///
    /// # Errors
    ///
    /// [`atomos_tsv::Unwritable`]: a column no row may hold.
    pub fn line(&self) -> Result<String, atomos_tsv::Unwritable> {
        line(
            &FORM,
            [
                &self.module,
                self.level.word(),
                &per_cent(self.hundredths),
                &self.killed.to_string(),
                &self.missed.to_string(),
                &self.unviable.to_string(),
                &self.revision,
                &self.ended.to_string(),
            ],
        )
    }
}

/// The table `rows` make: its header, then each row, in order of module.
///
/// # Errors
///
/// [`atomos_tsv::Unwritable`]: a row's column no row may hold.
pub fn write(rows: &[ModuleScore]) -> Result<String, atomos_tsv::Unwritable> {
    let mut sorted = rows.to_vec();
    sorted.sort();
    let mut text = HEADER.to_owned();
    for row in &sorted {
        text.push_str(&row.line()?);
    }
    Ok(text)
}

/// The rows the table `text` holds.
///
/// # Errors
///
/// The first row out of the form: not eight columns, a level that is no
/// word of rule 10, a score that is no per cent to two places of at most
/// 100, a count that is no whole number, a score its counts do not make,
/// a revision or a time out of its form.
pub fn read(text: &str) -> Result<Vec<ModuleScore>, Misread> {
    let mut scores = Vec::new();
    for (line, [module, level, score, killed, missed, unviable, run, ended]) in rows(&FORM, text)? {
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
        let row = ModuleScore {
            module: module.to_owned(),
            level: Level::read(level)
                .ok_or_else(|| wrong("a level that is none of critical, major and minor"))?,
            hundredths: hundredths(score)
                .ok_or_else(|| wrong("a score that is no per cent to two places of at most 100"))?,
            killed: count(killed)?,
            missed: count(missed)?,
            unviable: count(unviable)?,
            revision: revision(run, line)?,
            ended: time(ended, line)?,
        };
        if of(row.killed, row.missed, 0) != Some(row.hundredths) {
            return Err(wrong("a score its counts do not make"));
        }
        scores.push(row);
    }
    Ok(scores)
}

#[cfg(test)]
mod tests {
    use atomos_conformance::specification::Level;
    use proptest::prelude::*;

    use super::{HEADER, ModuleScore, Second, of, read, write};

    /// A row of `killed` and `missed`, its score theirs.
    fn row(module: &str, level: Level, killed: usize, missed: usize) -> ModuleScore {
        ModuleScore {
            module: module.to_owned(),
            level,
            hundredths: of(killed, missed, 0).expect("tested"),
            killed,
            missed,
            unviable: 2,
            revision: "0442d3ba".to_owned(),
            ended: Second::read("2026-12-31T08:00:00Z").expect("a time"),
        }
    }

    proptest! {

        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-CI-441. Technique: property -- every table the
        /// import writes reads back as its rows, in order of module, at
        /// every level. Oracle: the table's definition, written and read
        /// by one pair.
        #[test]
        fn every_table_written_reads_back_as_its_rows(
            counts in proptest::collection::vec((0_usize..1000, 0_usize..1000, 0_usize..3), 0..6),
        ) {
            let levels = [Level::Minor, Level::Major, Level::Critical];
            let mut rows: Vec<ModuleScore> = counts
                .iter()
                .enumerate()
                .filter(|(_, (killed, missed, _))| killed + missed > 0)
                .map(|(index, (killed, missed, level))| {
                    row(&format!("crates/a/src/m{index}.rs"), levels[*level], *killed, *missed)
                })
                .collect();
            rows.sort();
            prop_assert_eq!(read(&write(&rows).expect("written")), Ok(rows));
        }

        /// Verifies: REQ-CI-441. Technique: property -- the score's
        /// arithmetic over any counts: a timeout scores as a caught mutant,
        /// the score is the killed share cut to hundredths of a per cent,
        /// never rounded up, it rises with a killed mutant and falls with a
        /// survivor, and none is scored where none was tested. Oracle:
        /// roadmap M0.133 -- killed over killed and missed, timeouts
        /// killed, unviable mutants left out (they enter no count).
        #[test]
        fn the_score_is_the_killed_share_cut_to_hundredths(
            caught in 0_usize..100_000,
            missed in 0_usize..100_000,
            timeout in 0_usize..100_000,
        ) {
            let killed = caught + timeout;
            let tested = killed + missed;
            let score = of(caught, missed, timeout);
            prop_assert_eq!(score, of(killed, missed, 0));
            prop_assert_eq!(score, of(timeout, missed, caught));
            match score {
                None => prop_assert_eq!(tested, 0),
                Some(hundredths) => {
                    let wide = |count: usize| u128::try_from(count).expect("a count");
                    let score = u128::from(hundredths);
                    prop_assert!(score <= 10_000);
                    prop_assert!(score * wide(tested) <= wide(killed) * 10_000);
                    prop_assert!(wide(killed) * 10_000 < (score + 1) * wide(tested));
                    prop_assert!(of(caught + 1, missed, timeout) >= Some(hundredths));
                    prop_assert!(of(caught, missed + 1, timeout) <= Some(hundredths));
                }
            }
        }
    }

    /// Verifies: REQ-CI-441. Technique: equivalence partitioning of rows
    /// out of the form. Oracle: the header's columns, rule 10's levels and
    /// the score's definition.
    #[test]
    fn a_row_out_of_the_form_is_refused_at_its_line() {
        let good = row("crates/a/src/wire/", Level::Major, 3, 1)
            .line()
            .expect("written");
        assert!(
            good.starts_with("crates/a/src/wire/\tmajor\t75.00\t3\t1\t2\t0442d3ba\t"),
            "{good}"
        );
        assert_eq!(
            read(&format!("{HEADER}{good}")).map(|rows| rows.len()),
            Ok(1)
        );
        let line = HEADER.lines().count() + 1;
        for (bad, why) in [
            (
                good.replace("\tmajor\t", "\thigh\t"),
                "a level that is none of critical, major and minor",
            ),
            (
                good.replace("75.00", "75.0"),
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
    }
}
