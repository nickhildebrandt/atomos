// SPDX-License-Identifier: Apache-2.0

//! `ci/continuous-jobs.tsv`: what each of the router's three jobs last did
//! well, and what it did last -- a positive statement of each job's state,
//! so that a job that stopped working reads as that and not as a job that
//! found nothing (archreview r6, R6-1: mutation tested no mutant for nine
//! days, each run failing in its baseline, and nothing said so).
//!
//! A row a job: its name; when its last good run ended -- a fuzzing
//! campaign that ran its time, a mutation run whose baseline passed, a
//! sanitizer's run that ran every unit and judged its reports -- or `-`,
//! none; the revision it ran; what it did; when its newest run ended,
//! or `-`; and why that run is or is not good.

use std::fmt;

use jiff::Timestamp;

use super::{Misread, revision, rows, time, written};

/// The table's path in the repository.
pub const PATH: &str = "ci/continuous-jobs.tsv";

/// The table's header: what it is, its kind and its columns.
pub const HEADER: &str = "\
# What each of the router's continuous jobs last did well, and what it did
# last (decision 0059): the job; when its last good run ended -- a fuzzing
# campaign that ran its time, a mutation run whose baseline passed, a
# sanitizer's run that ran every unit and judged its reports, both
# sanitizers' -- or -, none; the revision that run tested; what it did;
# when the job's newest run ended, or -; and why that run is or is not
# good. Written by `cargo xtask continuous import` alone, from the results
# it imports. A job whose last good run is old has stopped working,
# whatever it found.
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

impl fmt::Display for Job {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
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
    #[must_use]
    pub fn line(&self) -> String {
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
        format!(
            "{}\t{good}\t{run}\t{done}\t{}\t{}\n",
            self.job,
            self.newest.map_or_else(|| "-".to_owned(), written),
            self.why
        )
    }
}

/// The table `states` make: its header, then each job's row, in the
/// order of [`Job::ALL`].
#[must_use]
pub fn write(states: &[State]) -> String {
    let mut sorted = states.to_vec();
    sorted.sort_by_key(|state| state.job);
    let mut text = HEADER.to_owned();
    for state in &sorted {
        text.push_str(&state.line());
    }
    text
}

/// The rows the table `text` holds.
///
/// # Errors
///
/// The first row out of the form: not six columns, a job of no name of
/// theirs, a good run's time, revision and what it did not all `-` or all
/// given, a time or a revision out of its form.
pub fn read(text: &str) -> Result<Vec<State>, Misread> {
    let mut states = Vec::new();
    for (line, [job, good, run, done, newest, why]) in rows::<6>(text)? {
        let wrong = |why: &str| Misread {
            line,
            why: why.to_owned(),
        };
        let job = Job::ALL
            .into_iter()
            .find(|known| known.word() == job)
            .ok_or_else(|| wrong("a job neither fuzzing, mutation nor sanitizers"))?;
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
        let text = write(&states);
        assert!(text.starts_with(HEADER));
        assert!(text.contains("\nfuzzing\t-\t-\t-\t-\tthe results hold no campaign\n"));
        assert!(text.ends_with(
            "mutation\t2026-12-13T04:38:00Z\t669a2bc2\tshard 27\t2026-12-22T09:21:00Z\tits baseline failed: Failure\n"
        ));
        let read = read(&text).expect("read");
        assert_eq!(read[0], states[1]);
        assert_eq!(read[1], states[0]);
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
}
