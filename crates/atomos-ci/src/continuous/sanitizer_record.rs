// SPDX-License-Identifier: Apache-2.0

//! The sanitizers' record of their runs, the results' `sanitizers.tsv`
//! ([`crate::sanitizers`]): a line a run, appended whole when it ends --
//! when (UTC, RFC 3339 to the second), the revision it tested, the
//! sanitizer (`address`, `thread`), the run's directory under the
//! results' `sanitizers/`, and how it ended: `completed`, every unit run
//! and its reports judged into the run's `finds.tsv`
//! ([`super::tables::sanitizers`]), or `failed`, not. The import reads
//! the job's state and its finds from it ([`super::import`]), as it reads
//! the fuzzing job's from `fuzzing.tsv` ([`super::campaigns`]).
//!
//! A tab between two fields, as every list of the CI.

use jiff::Timestamp;

use super::campaigns::Ended;
use super::is_revision;
use crate::sanitizers::selection::Sanitizer;

/// A run, as the record keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recorded {
    /// When it ended.
    pub ended_at: Timestamp,
    /// The revision it tested.
    pub revision: String,
    /// The sanitizer it ran under.
    pub sanitizer: Sanitizer,
    /// Its directory's name under the results' `sanitizers/`.
    pub run: String,
    /// How it ended.
    pub ended: Ended,
}

impl Recorded {
    /// The run as a line of the record, its end included.
    #[must_use]
    pub fn line(&self) -> String {
        format!(
            "{}\t{}\t{}\t{}\t{}\n",
            self.ended_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
            self.revision,
            self.sanitizer.word(),
            self.run,
            self.ended.word()
        )
    }
}

atomos_error::error! {
    /// A line out of the record's form.
    #[error("line {line} of the sanitizers' record: {why}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Misread {
        /// The line, from one.
        pub line: usize,
        /// What is wrong with it.
        pub why: &'static str,
    }
}

/// Whether `run` is a run's directory's name: ASCII letters, digits, `-`
/// and `_` -- the job writes `address-<revision>-<YYYYMMDDTHHMM>` --, a
/// file's name and never a path.
fn is_run(run: &str) -> bool {
    !run.is_empty()
        && run
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

/// The runs the record `text` holds, in its order; an empty line is none.
///
/// # Errors
///
/// The first line out of the form.
pub fn read(text: &str) -> Result<Vec<Recorded>, Misread> {
    let mut runs = Vec::new();
    for (index, line) in text.lines().enumerate() {
        if line.is_empty() {
            continue;
        }
        let wrong = |why| Misread {
            line: index + 1,
            why,
        };
        let fields: Vec<&str> = line.split('\t').collect();
        let [when, revision, sanitizer, run, ended] = fields.as_slice() else {
            return Err(wrong("not five fields"));
        };
        let ended_at = (when.len() == 20 && when.ends_with('Z'))
            .then(|| when.parse::<Timestamp>().ok())
            .flatten()
            .ok_or_else(|| wrong("a time not written YYYY-MM-DDTHH:MM:SSZ"))?;
        if !is_revision(revision) {
            return Err(wrong("a revision not of seven to forty hexadecimal digits"));
        }
        let sanitizer = Sanitizer::ALL
            .into_iter()
            .find(|known| known.word() == *sanitizer)
            .ok_or_else(|| wrong("a sanitizer neither address nor thread"))?;
        if !is_run(run) {
            return Err(wrong("a run that is no directory's name"));
        }
        let ended = match *ended {
            "completed" => Ended::Completed,
            "failed" => Ended::Failed,
            _ => return Err(wrong("an end neither completed nor failed")),
        };
        runs.push(Recorded {
            ended_at,
            revision: (*revision).to_owned(),
            sanitizer,
            run: (*run).to_owned(),
            ended,
        });
    }
    Ok(runs)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Ended, Recorded, Sanitizer, read};

    /// Verifies: REQ-CI-792. Technique: specification (the module's
    /// record). Oracle: each field read as the job writes it.
    #[test]
    fn the_record_reads_into_its_runs() {
        let text = "2026-12-25T03:10:00Z\t46b25c9926\taddress\taddress-46b25c9926ab-20261225T0100\tcompleted\n\n\
                    2026-12-25T03:20:00Z\t46b25c9926\tthread\tthread-46b25c9926ab-20261225T0310\tfailed\n";
        let runs = read(text).expect("read");
        assert_eq!(runs.len(), 2);
        assert_eq!(runs[0].sanitizer, Sanitizer::Address);
        assert_eq!(runs[0].run, "address-46b25c9926ab-20261225T0100");
        assert_eq!(runs[0].ended, Ended::Completed);
        assert_eq!(runs[1].sanitizer, Sanitizer::Thread);
        assert_eq!(runs[1].ended, Ended::Failed);
        assert_eq!(
            runs[0].line(),
            text.lines().next().expect("a line").to_owned() + "\n"
        );
    }

    /// Verifies: REQ-CI-792. Technique: equivalence partitioning of the
    /// lines out of form. Oracle: each refused, named by its line and why.
    #[test]
    fn a_line_out_of_form_is_named_by_its_line_and_why() {
        let why = |text: &str| read(text).expect_err(text).why;
        let good = [
            "2026-12-25T03:10:00Z",
            "46b25c99",
            "address",
            "r",
            "completed",
        ];
        let with = |index: usize, field: &str| {
            let mut fields = good;
            fields[index] = field;
            fields.join("\t")
        };
        assert_eq!(why("a\tb"), "not five fields");
        assert_eq!(
            why(&with(0, "2026-12-25 03:10:00")),
            "a time not written YYYY-MM-DDTHH:MM:SSZ"
        );
        assert_eq!(
            why(&with(0, "2026-13-25T03:10:00Z")),
            "a time not written YYYY-MM-DDTHH:MM:SSZ"
        );
        assert_eq!(
            why(&with(1, "46b2")),
            "a revision not of seven to forty hexadecimal digits"
        );
        assert_eq!(
            why(&with(2, "memory")),
            "a sanitizer neither address nor thread"
        );
        assert_eq!(why(&with(3, "../r")), "a run that is no directory's name");
        assert_eq!(why(&with(3, ".r")), "a run that is no directory's name");
        assert_eq!(why(&with(3, "a/b")), "a run that is no directory's name");
        assert_eq!(
            why(&with(4, "stopped")),
            "an end neither completed nor failed"
        );
        assert_eq!(read("\nx").expect_err("x").line, 2);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-792. Technique: property (round trip). Oracle:
        /// every run's line reads as it.
        #[test]
        fn a_run_s_line_reads_as_itself(
            seconds in 0i64..4_102_444_800,
            revision in "[0-9a-f]{7,40}",
            thread: bool,
            run in "[A-Za-z0-9_-]{1,40}",
            completed: bool,
        ) {
            let recorded = Recorded {
                ended_at: jiff::Timestamp::from_second(seconds).expect("in range"),
                revision,
                sanitizer: if thread { Sanitizer::Thread } else { Sanitizer::Address },
                run,
                ended: if completed { Ended::Completed } else { Ended::Failed },
            };
            prop_assert_eq!(read(&recorded.line()), Ok(vec![recorded]));
        }
    }
}
