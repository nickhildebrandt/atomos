// SPDX-License-Identifier: Apache-2.0

//! `ci/continuous-jobs.tsv`: what each of the router's two jobs last did
//! well, and what it did last -- a positive statement of each job's state,
//! so that a job that stopped working reads as that and not as a job that
//! found nothing (archreview r6, R6-1: mutation tested no mutant for nine
//! days, each run failing in its baseline, and nothing said so).
//!
//! A row a job: its name; when its last good run ended -- a fuzzing
//! campaign that ran its time, a mutation run whose baseline passed -- or
//! `-`, none; the revision it ran; what it did; when its newest run ended,
//! or `-`; and why that run is or is not good.

use jiff::Timestamp;

use super::{Misread, line, revision, rows, time, written};

/// The table's path in the repository.
pub const PATH: &str = "ci/continuous-jobs.tsv";

/// The table's header: what it is, its kind and its columns.
pub const HEADER: &str = "\
# What each of the router's continuous jobs last did well, and what it did
# last (decision 0059): the job; when its last good run ended -- a fuzzing
# campaign that ran its time, a mutation run whose baseline passed -- or
# -, none; the revision that run tested; what it did; when the job's newest
# run ended, or -; and why that run is or is not good. Written by `cargo
# xtask continuous import` alone, from the results it imports. A job whose
# last good run is old has stopped working, whatever it found.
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
}

impl Job {
    /// Both, in the table's order.
    pub const ALL: [Self; 2] = [Self::Fuzzing, Self::Mutation];

    /// Its name, as the table writes it: the CI's schedule's, where the
    /// job is defined once ([`crate::schedule`]).
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Fuzzing => crate::schedule::FUZZING.name,
            Self::Mutation => crate::schedule::MUTATION.name,
        }
    }
}

/// A job's last good run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Good {
    /// When it ended.
    pub ended: Timestamp,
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
    /// When its newest run ended, where it had one.
    pub newest: Option<Timestamp>,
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
                    written(good.ended),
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
                &self.newest.map_or_else(|| "-".to_owned(), written),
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
/// The first row out of the form: not six columns, a job of neither name,
/// a job of a row before it -- the table holds one row a job, so that no
/// reader takes one of two for the job's --, a good run's time, revision
/// and what it did not all `-` or all given, a time or a revision out of
/// its form.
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
            .ok_or_else(|| wrong("a job neither fuzzing nor mutation"))?;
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
    use super::{Good, HEADER, Job, State, read, write};

    fn at(text: &str) -> jiff::Timestamp {
        text.parse().expect("a time")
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
            "a job neither fuzzing nor mutation"
        );
        assert_eq!(
            why("fuzzing\t-\t73472ece\t-\t-\tw"),
            "a good run's time, revision and work not all given"
        );
        assert!(why("fuzzing\t2026-12-22\t73472ece\tx\t-\tw").contains("no time"));
        assert!(why("fuzzing\t2026-12-22T00:00:00Z\t7347\tx\t-\tw").contains("no revision"));
        assert!(why("fuzzing\t-\t-\t-\tsoon\tw").contains("no time"));
    }
}
