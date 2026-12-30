// SPDX-License-Identifier: Apache-2.0

//! `ci/continuous-jobs.tsv`: what each of the router's three jobs last did
//! well, and what it did last -- a positive statement of each job's state,
//! so that a job that stopped working reads as that and not as a job that
//! found nothing (archreview r6, R6-1: mutation tested no mutant for nine
//! days, each run failing in its baseline, and nothing said so).
//!
//! A row a job: its name; when its last good run ended -- a fuzzing
//! campaign that ran its time, a mutation run whose baseline passed and
//! that tested a mutant, a sanitizer's run that ran every unit and judged
//! its reports -- or `-`, none; the revision it ran; what it did; when its
//! newest run ended, or `-`; and why that run is or is not good.

use super::{Misread, Second, line, revision, rows, time};

/// The table's path in the repository.
pub const PATH: &str = "ci/continuous-jobs.tsv";

/// The table's header: what it is, its kind and its columns.
pub const HEADER: &str = "\
# What each of the router's continuous jobs last did well, and what it did
# last (decision 0059): the job; when its last good run ended -- a fuzzing
# campaign that ran its time, a mutation run whose baseline passed and
# that tested a mutant, a sanitizer's run that ran every unit and judged
# its reports, both sanitizers' -- or -, none; the revision that run
# tested; what it did; when the job's newest run ended, or -; and why that
# run is or is not good. Written by `cargo xtask __continuous import` alone,
# from the results it imports. A job whose last good run is old has
# stopped working, whatever it found.
# kind: data
# columns:\tjob\tgood\trevision\tdone\tnewest\twhy
";

/// A job of the router's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Job {
    /// The fuzz targets' campaigns.
    Fuzzing,
    /// The mutants.
    Mutation,
    /// The tests and fuzz targets under the sanitizers.
    Sanitizers,
}

impl Job {
    /// Every one, in the table's order.
    pub const ALL: [Self; 3] = [Self::Fuzzing, Self::Mutation, Self::Sanitizers];

    /// Its name, as the table writes it: the CI's schedule's, where the
    /// job is defined once ([`crate::schedule`]).
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Fuzzing => crate::schedule::FUZZING.name,
            Self::Mutation => crate::schedule::MUTATION.name,
            Self::Sanitizers => crate::schedule::SANITIZERS.name,
        }
    }
}

/// A job's last good run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Good {
    /// The second it ended in.
    pub ended: Second,
    /// The revision it tested.
    pub revision: String,
    /// What it did.
    pub done: String,
}

/// A row: a job's state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct State {
    /// The job.
    pub job: Job,
    /// Its last good run, where it had one.
    pub good: Option<Good>,
    /// The second its newest run ended in, where it had one.
    pub newest: Option<Second>,
    /// Why that run is or is not good.
    pub why: String,
}

impl State {
    /// The row as a line of the table, its end included.
    ///
    /// # Errors
    ///
    /// [`atomos_tsv::Unwritable`]: a column no row may hold.
    pub fn line(&self) -> Result<String, atomos_tsv::Unwritable> {
        let (good, run, done) = self.good.as_ref().map_or_else(
            || ("-".to_owned(), "-", "-"),
            |good| {
                (
                    good.ended.to_string(),
                    good.revision.as_str(),
                    good.done.as_str(),
                )
            },
        );
        line(
            &JOBS_FORM,
            [
                self.job.word(),
                &good,
                run,
                done,
                &self
                    .newest
                    .map_or_else(|| "-".to_owned(), |newest| newest.to_string()),
                &self.why,
            ],
        )
    }
}

/// The columns of a row, as [`HEADER`] declares them.
const JOBS_FORM: atomos_tsv::Form<6> =
    atomos_tsv::Form::new(["job", "good", "revision", "done", "newest", "why"]);

/// The table `states` make: its header, then each job's row, in the
/// order of [`Job::ALL`].
///
/// # Errors
///
/// [`atomos_tsv::Unwritable`]: a row's column no row may hold.
pub fn write(states: &[State]) -> Result<String, atomos_tsv::Unwritable> {
    let mut sorted = states.to_vec();
    sorted.sort_by_key(|state| state.job);
    let mut text = HEADER.to_owned();
    for state in &sorted {
        text.push_str(&state.line()?);
    }
    Ok(text)
}

/// The rows the table `text` holds.
///
/// # Errors
///
/// The first row out of the form: not six columns, a job of no name of
/// theirs, a job of a row before it -- the table holds one row a job, so
/// that no reader takes one of two for the job's --, a good run's time,
/// revision and what it did not all `-` or all given, a time or a revision
/// out of its form.
pub fn read(text: &str) -> Result<Vec<State>, Misread> {
    let mut states = Vec::new();
    for (line, [job, good, run, done, newest, why]) in rows(&JOBS_FORM, text)? {
        let wrong = |why: &str| Misread {
            line,
            why: why.to_owned(),
        };
        let job = Job::ALL
            .into_iter()
            .find(|known| known.word() == job)
            .ok_or_else(|| wrong("a job neither fuzzing, mutation nor sanitizers"))?;
        if states.iter().any(|state: &State| state.job == job) {
            return Err(wrong(
                "a second row of its job, where the table holds one a job",
            ));
        }
        let good = match (good, run, done) {
            ("-", "-", "-") => None,
            (good, run, done) if good != "-" && run != "-" && done != "-" => Some(Good {
                ended: time(good, line)?,
                revision: revision(run, line)?,
                done: done.to_owned(),
            }),
            _ => return Err(wrong("a good run's time, revision and work not all given")),
        };
        let newest = match newest {
            "-" => None,
            newest => Some(time(newest, line)?),
        };
        states.push(State {
            job,
            good,
            newest,
            why: why.to_owned(),
        });
    }
    Ok(states)
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use proptest::prelude::*;

    use super::{Good, HEADER, Job, Second, State, read, write};

    fn at(text: &str) -> Second {
        Second::read(text).expect("a second")
    }

    /// The job's row a time's text stands in, the rest of it in form.
    fn row(good: &str, newest: &str) -> String {
        format!("mutation\t{good}\t669a2bc2\tshard 27\t{newest}\tits baseline failed\n")
    }

    /// Specification: each job's row, a good run or none, reads back.
    #[test]
    fn the_jobs_states_read_as_written() {
        let states = vec![
            State {
                job: Job::Mutation,
                good: Some(Good {
                    ended: at("2026-12-13T04:38:00Z"),
                    revision: "669a2bc2".to_owned(),
                    done: "shard 27".to_owned(),
                }),
                newest: Some(at("2026-12-22T09:21:00Z")),
                why: "its baseline failed: Failure".to_owned(),
            },
            State {
                job: Job::Fuzzing,
                good: None,
                newest: None,
                why: "the results hold no campaign".to_owned(),
            },
        ];
        let text = write(&states).expect("written");
        assert!(text.starts_with(HEADER));
        assert!(text.contains("\nfuzzing\t-\t-\t-\t-\tthe results hold no campaign\n"));
        // A row no line may hold is refused, never written.
        let mut tabbed = states[1].clone();
        tabbed.why = "a\tb".to_owned();
        assert_eq!(
            write(&[tabbed]),
            Err(atomos_tsv::Unwritable::Separator("why"))
        );
        assert!(text.ends_with(
            "mutation\t2026-12-13T04:38:00Z\t669a2bc2\tshard 27\t2026-12-22T09:21:00Z\tits baseline failed: Failure\n"
        ));
        let read = read(&text).expect("read");
        assert_eq!(read[0], states[1]);
        assert_eq!(read[1], states[0]);
    }

    /// Verifies: REQ-CI-652. Technique: equivalence partitioning of a
    /// table's rows by their jobs: each job once, a job twice -- the older
    /// row first, as a fold of two imports could keep them. Oracle: the
    /// table's form, one row a job, the second row refused by its line.
    #[test]
    fn a_job_of_two_rows_is_refused_at_its_second() {
        let row = |good: &str| format!("mutation\t{good}\t669a2bc2\tshard 27\t-\tw\n");
        let once = format!(
            "{HEADER}{}fuzzing\t-\t-\t-\t-\tw\n",
            row("2026-12-24T12:00:00Z")
        );
        assert_eq!(read(&once).expect("read").len(), 2);
        let twice = format!(
            "{HEADER}{}{}",
            row("2026-12-13T06:47:20Z"),
            row("2026-12-24T12:00:00Z")
        );
        let misread = read(&twice).expect_err("two rows of mutation");
        assert_eq!(
            (misread.line, misread.why.as_str()),
            (
                HEADER.lines().count() + 2,
                "a second row of its job, where the table holds one a job"
            )
        );
    }

    /// Partition of the rows out of form.
    #[test]
    fn a_row_out_of_form_is_named_with_why() {
        let why = |row: &str| read(row).expect_err(row).why;
        assert_eq!(
            why("build\t-\t-\t-\t-\tw"),
            "a job neither fuzzing, mutation nor sanitizers"
        );
        assert!(read("sanitizers\t-\t-\t-\t-\tw").is_ok());
        assert_eq!(
            why("fuzzing\t-\t73472ece\t-\t-\tw"),
            "a good run's time, revision and work not all given"
        );
        assert!(why("fuzzing\t2026-12-22\t73472ece\tx\t-\tw").contains("no time"));
        assert!(why("fuzzing\t2026-12-22T00:00:00Z\t7347\tx\t-\tw").contains("no revision"));
        assert!(why("fuzzing\t-\t-\t-\tsoon\tw").contains("no time"));
    }

    /// Verifies: REQ-CI-6082. Technique: partition. Oracle: specification.
    /// A row whose time holds a fraction of a second, in either column and
    /// in either of ISO 8601's forms, is refused at its line, its text
    /// named: the table holds whole seconds, so that what reads is written
    /// as it was read. The first input is a find of
    /// `read_continuous_tables` (roadmap M0.439), kept among its seeds.
    #[test]
    fn a_row_with_a_fraction_of_a_second_is_refused_at_its_line() {
        let found = "\u{2}fuzzing\t-\t-\t-\t-\tthe gckoroqwz-iki$\n\
                     mutation\t2026-12-13T04:38:00Z\t258b5fd2\ts 27: 556f- 39 syvtsucb\t\
                     2156-12-22T023142,1Z\tqzfwa 0: qos (Dergthe)\n";
        // The first byte picks the table in the fuzz target; the second
        // line is the row.
        let table = found.strip_prefix('\u{2}').expect("the jobs' pick");
        let misread = read(table).expect_err("a fraction");
        assert_eq!(misread.line, 2);
        assert_eq!(
            misread.why,
            "\"2156-12-22T023142,1Z\" is no time written YYYY-MM-DDTHH:MM:SSZ, \
             a whole second of UTC"
        );
        for (good, newest, fraction) in [
            (
                "2026-12-13T04:38:00.5Z",
                "2026-12-22T09:21:00Z",
                "2026-12-13T04:38:00.5Z",
            ),
            (
                "2026-12-13T04:38:00Z",
                "2026-12-22T09:21:00,5Z",
                "2026-12-22T09:21:00,5Z",
            ),
            (
                "2026-12-13T043800.5Z",
                "2026-12-22T09:21:00Z",
                "2026-12-13T043800.5Z",
            ),
        ] {
            let text = format!("{HEADER}{}", row(good, newest));
            let misread = read(&text).expect_err(&text);
            assert_eq!(
                (misread.line, misread.why),
                (
                    HEADER.lines().count() + 1,
                    format!(
                        "{fraction:?} is no time written YYYY-MM-DDTHH:MM:SSZ, \
                         a whole second of UTC"
                    )
                ),
                "{text}"
            );
        }
    }

    /// Verifies: REQ-CI-6082. Technique: partition. Oracle: specification.
    /// A state whose times came to the nanosecond -- cargo-mutants' end of
    /// a run -- holds the seconds they fell in, is written as those, and
    /// reads back as the very state.
    #[test]
    fn a_state_from_times_finer_than_a_second_is_written_as_it_reads() {
        let instant = |text: &str| Second::containing(text.parse().expect("a time"));
        let state = State {
            job: Job::Mutation,
            good: Some(Good {
                ended: instant("2026-12-09T06:06:29.139611141Z"),
                revision: "669a2bc2".to_owned(),
                done: "shard 27".to_owned(),
            }),
            newest: Some(instant("2026-12-22T09:21:00.999999999Z")),
            why: "its baseline failed".to_owned(),
        };
        let text = write(std::slice::from_ref(&state)).expect("written");
        assert!(text.ends_with(&row("2026-12-09T06:06:29Z", "2026-12-22T09:21:00Z")));
        assert_eq!(read(&text), Ok(vec![state]));
    }

    /// A time's text for the property below: the second's own, or, where
    /// `otherwise` is given, that second with a fraction, as cargo-mutants
    /// writes it, in ISO 8601's extended form or, where it says so, in the
    /// basic form of the time of day.
    fn spelt(seconds: i64, otherwise: Option<&(bool, String)>) -> String {
        let second = Second::containing(jiff::Timestamp::from_second(seconds).expect("in range"))
            .to_string();
        let Some((basic, fraction)) = otherwise else {
            return second;
        };
        let whole = second.trim_end_matches('Z');
        let (day, time) = whole.split_at("YYYY-MM-DDT".len());
        let time = if *basic {
            time.replace(':', "")
        } else {
            time.to_owned()
        };
        format!("{day}{time}{fraction}Z")
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-CI-6082. Technique: property. Oracle: relation
        /// (read-write-read). A table of any rows -- a job a row at most, as
        /// the table holds one a job -- a time of them spelt with a fraction
        /// or not -- in ISO 8601's basic form too, as long as a whole
        /// second's spelling where the fraction has one digit -- reads only
        /// where none is; and what reads, written, reads as the same rows, in
        /// the table's order.
        #[test]
        fn a_table_that_reads_is_written_as_it_reads(
            rows in prop::collection::vec(
                (
                    prop::sample::select(vec!["fuzzing", "mutation"]),
                    prop::option::of((
                        0i64..4_102_444_800,
                        prop::option::of((any::<bool>(), "[.,][0-9]{1,9}")),
                        "[0-9a-f]{7,40}",
                        "[a-z0-9:, ]{0,20}[a-z0-9]",
                    )),
                    prop::option::of((
                        0i64..4_102_444_800,
                        prop::option::of((any::<bool>(), "[.,][0-9]{1,9}")),
                    )),
                    "[a-z0-9:, ()]{0,30}[a-z)]",
                ),
                0..4,
            ),
        ) {
            let mut text = HEADER.to_owned();
            let mut fractions = false;
            let mut written = std::collections::BTreeSet::new();
            for (job, good, newest, why) in rows.iter().filter(|row| written.insert(row.0)) {
                let (good, revision, done) = good.as_ref().map_or_else(
                    || ("-".to_owned(), "-", "-"),
                    |(seconds, otherwise, revision, done)| {
                        fractions |= otherwise.is_some();
                        (spelt(*seconds, otherwise.as_ref()), revision.as_str(), done.as_str())
                    },
                );
                let newest = newest.as_ref().map_or_else(
                    || "-".to_owned(),
                    |(seconds, otherwise)| {
                        fractions |= otherwise.is_some();
                        spelt(*seconds, otherwise.as_ref())
                    },
                );
                writeln!(text, "{job}\t{good}\t{revision}\t{done}\t{newest}\t{why}")
                    .expect("a row written");
            }
            match read(&text) {
                Ok(mut states) => {
                    prop_assert!(!fractions, "a fraction read: {}", text);
                    let again = read(&write(&states).expect("written"));
                    states.sort_by_key(|state| state.job);
                    prop_assert_eq!(again, Ok(states));
                }
                Err(misread) => {
                    prop_assert!(
                        fractions,
                        "{} refused at line {}: {}",
                        text,
                        misread.line,
                        misread.why
                    );
                    prop_assert!(misread.why.contains("a whole second of UTC"), "{}", misread.why);
                }
            }
        }
    }
}
