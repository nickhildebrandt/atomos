// SPDX-License-Identifier: Apache-2.0

//! The exploration job's record of its runs, the results' `exploration.tsv`
//! (roadmap M0.25; `docs/ci.md`, "Exploration"): a line a run of a
//! generator, appended whole when it ends -- when, the second it ended in
//! ([`Second`], UTC), the revision it ran at, the generator, the part and
//! the kind of trouble it explores (the columns of the exploration map),
//! its method, the seed of its first draw, how many draws it made, its
//! result, how often it reached each rare state, what it said, and where
//! its evidence lies. The exploration map is a view of it ([`map`]): the
//! newest run of each generator, no list kept by hand beside it.
//!
//! A tab between two fields, as every list of the CI.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use atomos_test_world::exploration::Report;

use crate::continuous::is_revision;
use crate::continuous::tables::{Second, field};

/// The most characters of what a run said a line keeps: its find, with
/// the seed and the command that replays it at its start, and the place
/// of the run's whole output in the evidence's column.
pub const SAID: usize = 2000;

/// A run, as the record keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Run {
    /// The second it ended in.
    pub ended_at: Second,
    /// The revision it ran at.
    pub revision: String,
    /// The part of atomos it explores.
    pub part: String,
    /// The kind of trouble it looks for there.
    pub kind: String,
    /// How it looks.
    pub method: String,
    /// What the generator's program reported.
    pub report: Report,
    /// Where its evidence lies: the directory of its output and report.
    pub evidence: String,
}

/// The columns of a line of the record.
const RUNS_FORM: atomos_tsv::Form<12> = atomos_tsv::Form::new([
    "when",
    "revision",
    "generator",
    "part",
    "kind",
    "method",
    "seed",
    "draws",
    "result",
    "reached",
    "said",
    "evidence",
]);

impl Run {
    /// The run as a line of the record, its end included; what it said
    /// kept to [`SAID`] characters of one line.
    ///
    /// # Errors
    ///
    /// [`atomos_tsv::Unwritable`]: a column no line may hold -- empty, or
    /// with a tab or a line's end in it.
    pub fn line(&self) -> Result<String, atomos_tsv::Unwritable> {
        let reached = self
            .report
            .reached
            .iter()
            .map(|(state, count)| format!("{state}={count}"))
            .collect::<Vec<_>>()
            .join(" ");
        let mut line = RUNS_FORM.write([
            &self.ended_at.to_string(),
            &self.revision,
            &self.report.generator,
            &self.part,
            &self.kind,
            &self.method,
            &self.report.seed.to_string(),
            &self.report.draws.to_string(),
            self.report.verdict.word(),
            &reached,
            &field(&self.report.said, SAID),
            &self.evidence,
        ])?;
        line.push('\n');
        Ok(line)
    }
}

/// A line out of the record's form.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("line {line} of the exploration's record: {why}")]
pub struct Misread {
    /// The line, from one.
    pub line: usize,
    /// What is wrong with it.
    pub why: String,
}

/// The runs the record `text` holds, in its order; a blank line is none.
///
/// # Errors
///
/// The first line out of the form.
pub fn read(text: &str) -> Result<Vec<Run>, Misread> {
    let mut runs = Vec::new();
    for row in RUNS_FORM.rows(text) {
        let row = row.map_err(|refused| Misread {
            line: refused.line,
            why: atomos_error::said(&refused.misfit),
        })?;
        let wrong = |why: &str| Misread {
            line: row.line,
            why: why.to_owned(),
        };
        let [
            when,
            revision,
            generator,
            part,
            kind,
            method,
            seed,
            draws,
            result,
            reached,
            said,
            evidence,
        ] = &row.values;
        let ended_at = Second::read(when).ok_or_else(|| {
            wrong("a time not written YYYY-MM-DDTHH:MM:SSZ, a whole second of UTC")
        })?;
        if !is_revision(revision) {
            return Err(wrong("a revision not of seven to forty hexadecimal digits"));
        }
        // The program's own report holds the generator, the seed, the
        // draws, the result and the counts: read by its one reader.
        let report = atomos_test_world::exploration::read(&format!(
            "{generator}\t{seed}\t{draws}\t{result}\t{reached}\t"
        ))
        .map_err(|misfit| wrong(&atomos_error::said(&misfit)))?;
        runs.push(Run {
            ended_at,
            revision: (*revision).to_owned(),
            part: (*part).to_owned(),
            kind: (*kind).to_owned(),
            method: (*method).to_owned(),
            report: Report {
                said: (*said).to_owned(),
                ..report
            },
            evidence: (*evidence).to_owned(),
        });
    }
    Ok(runs)
}

/// The exploration map, as the record holds it: for each generator, in
/// the order of their names, its newest run -- the part and the kind of
/// trouble that run said, the day it was last looked at, its method, its
/// seed and its result, the map's columns -- a line each, the columns'
/// names first. Keyed by the generator, so that a part or a kind said
/// anew takes the place of the old words rather than standing beside
/// them, never looked at again.
#[must_use]
pub fn map(runs: &[Run]) -> String {
    let mut newest: BTreeMap<&str, &Run> = BTreeMap::new();
    for run in runs {
        let generator = run.report.generator.as_str();
        if newest
            .get(generator)
            .is_none_or(|known| known.ended_at <= run.ended_at)
        {
            newest.insert(generator, run);
        }
    }
    let mut map =
        String::from("part_or_story\tkind_of_trouble\tlast_looked\tmethod\tseed\tresult\n");
    for run in newest.into_values() {
        let (part, kind) = (&run.part, &run.kind);
        let ended = run.ended_at.to_string();
        let day = ended.split_once('T').map_or(ended.as_str(), |(day, _)| day);
        let _ = writeln!(
            map,
            "{part}\t{kind}\t{day}\t{}\t{}\t{}: {} (revision {}, evidence {})",
            run.method,
            run.report.seed,
            run.report.verdict.word(),
            run.report.said,
            run.revision,
            run.evidence
        );
    }
    map
}

/// The generator of `generators` whose turn it is by `runs`: the first, in
/// their order, never run, or else the one whose newest run ended the
/// longest ago.
#[must_use]
pub fn turn<'a>(generators: &[&'a str], runs: &[Run]) -> Option<&'a str> {
    generators.iter().copied().min_by_key(|generator| {
        runs.iter()
            .filter(|run| run.report.generator == *generator)
            .map(|run| run.ended_at)
            .max()
    })
}

#[cfg(test)]
mod tests {
    use atomos_test_world::exploration::{Report, Verdict};
    use proptest::prelude::*;

    use super::{Run, Second, map, read, turn};

    /// A run of `generator` that ended `seconds` after the epoch.
    fn ended(generator: &str, seconds: i64, verdict: Verdict) -> Run {
        Run {
            ended_at: Second::containing(jiff::Timestamp::from_second(seconds).expect("in range")),
            revision: "3bf724a9e80b".to_owned(),
            part: "project configuration (validate, apply, publish)".to_owned(),
            kind: "strange but valid configurations drawn at random".to_owned(),
            method: "the variants' table drawn".to_owned(),
            report: Report {
                generator: generator.to_owned(),
                seed: 3_891_513_330,
                draws: 12,
                verdict,
                reached: vec![("every-target".to_owned(), 3), ("pppoe".to_owned(), 0)],
                said: "12 draws from seed 3891513330, none found".to_owned(),
            },
            evidence: "/srv/work/exploration/projects-1".to_owned(),
        }
    }

    /// Specification (the module's record): every column written, and read
    /// back as the run.
    #[test]
    fn a_run_s_line_reads_back_as_the_run() {
        let run = ended("projects", 1_798_675_200, Verdict::Explored);
        let line = run.line().expect("a line");
        assert_eq!(
            line,
            "2026-12-31T00:00:00Z\t3bf724a9e80b\tprojects\tproject configuration (validate, \
             apply, publish)\tstrange but valid configurations drawn at random\tthe variants' \
             table drawn\t3891513330\t12\texplored\tevery-target=3 pppoe=0\t12 draws from seed \
             3891513330, none found\t/srv/work/exploration/projects-1\n"
        );
        assert_eq!(read(&line), Ok(vec![run]));
    }

    /// Specification (what a run said): a find's lines, tabs and text
    /// beyond ASCII kept on one line, in ASCII, and cut at its most.
    #[test]
    fn what_a_run_said_is_kept_to_one_line_of_ascii() {
        let mut run = ended("projects", 0, Verdict::Found);
        run.report.said = "refused:\n\tat line 3 \u{e4}".to_owned();
        let read_back = read(&run.line().expect("a line")).expect("read");
        assert_eq!(read_back[0].report.said, "refused:  at line 3 \\u{e4}");
        run.report.said = "x".repeat(super::SAID + 10);
        let read_back = read(&run.line().expect("a line")).expect("read");
        assert_eq!(read_back[0].report.said.len(), super::SAID);
    }

    /// Partition of the lines out of form, each named by its line and why.
    #[test]
    fn a_line_out_of_form_is_named_by_its_line_and_why() {
        let line = ended("projects", 0, Verdict::Explored)
            .line()
            .expect("a line");
        let with = |column: usize, value: &str| {
            let mut fields: Vec<&str> = line.trim_end().split('\t').collect();
            fields[column] = value;
            read(&fields.join("\t")).expect_err(value).why
        };
        assert_eq!(
            with(0, "1970-01-01 00:00:00"),
            "a time not written YYYY-MM-DDTHH:MM:SSZ, a whole second of UTC"
        );
        assert_eq!(
            with(1, "3bf7"),
            "a revision not of seven to forty hexadecimal digits"
        );
        assert_eq!(
            with(2, "Projects"),
            "\"Projects\" is no name of a generator or a state: lower-case letters, digits and `-`"
        );
        assert_eq!(
            with(6, "-1"),
            "\"-1\" is no count: decimal digits, at most 2^64 - 1"
        );
        assert_eq!(
            with(8, "passed"),
            "\"passed\" is no verdict: explored, found or unexplored"
        );
        assert_eq!(
            with(9, "x"),
            "\"x\" is no name of a generator or a state: lower-case letters, digits and `-`"
        );
        assert_eq!(read("\nx").expect_err("x").line, 2);
    }

    /// Specification (the map as a view): the newest run of each generator,
    /// the map's columns first, a later line of the same second taking the
    /// place of an earlier one, and a part said anew taking the place of
    /// its old words.
    #[test]
    fn the_map_holds_the_newest_run_of_each_generator() {
        let older = ended("projects", 0, Verdict::Found);
        let newer = ended("projects", 86_400, Verdict::Explored);
        let mut other = ended("writers", 10, Verdict::Unexplored);
        other.part = "CLI shared state".to_owned();
        other.kind = "two writers at once".to_owned();
        let said = map(&[newer.clone(), older, other]);
        assert_eq!(
            said,
            "part_or_story\tkind_of_trouble\tlast_looked\tmethod\tseed\tresult\n\
             project configuration (validate, apply, publish)\tstrange but valid \
             configurations drawn at random\t1970-01-02\tthe variants' table drawn\t3891513330\t\
             explored: 12 draws from seed 3891513330, none found (revision 3bf724a9e80b, \
             evidence /srv/work/exploration/projects-1)\n\
             CLI shared state\ttwo writers at once\t1970-01-01\tthe variants' table drawn\t\
             3891513330\tunexplored: 12 draws from seed 3891513330, none found (revision \
             3bf724a9e80b, evidence /srv/work/exploration/projects-1)\n"
        );
        let mut again = newer.clone();
        again.report.seed = 7;
        assert!(map(&[newer.clone(), again]).contains("\t7\texplored"));
        let mut reworded = ended("projects", 172_800, Verdict::Explored);
        reworded.part = "project configuration (validate)".to_owned();
        let said = map(&[newer, reworded]);
        assert_eq!(said.lines().count(), 2, "{said}");
        assert!(
            said.contains("\nproject configuration (validate)\tstrange"),
            "{said}"
        );
    }

    /// Specification (the job's turn): a generator never run first, then
    /// the one whose newest run is the oldest; none of no generators.
    #[test]
    fn the_turn_is_a_generator_never_run_then_the_longest_ago() {
        let runs = [
            ended("projects", 100, Verdict::Explored),
            ended("writers", 50, Verdict::Explored),
            ended("writers", 200, Verdict::Found),
        ];
        assert_eq!(
            turn(&["projects", "writers", "clocks"], &runs),
            Some("clocks")
        );
        assert_eq!(turn(&["projects", "writers"], &runs), Some("projects"));
        assert_eq!(turn(&[], &runs), None);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Property (round trip): every run whose said text is one line of
        /// ASCII reads as itself.
        #[test]
        fn a_run_s_line_reads_as_itself(
            seconds in 0i64..4_102_444_800,
            revision in "[0-9a-f]{7,40}",
            seed: u64,
            draws: u64,
            verdict in 0..3usize,
            said in "[ -~]{0,80}",
        ) {
            let mut run = ended("projects", seconds, Verdict::ALL[verdict]);
            run.revision = revision;
            run.report.seed = seed;
            run.report.draws = draws;
            run.report.said = super::field(&said, super::SAID);
            prop_assert_eq!(read(&run.line().expect("a line")), Ok(vec![run]));
        }
    }
}
