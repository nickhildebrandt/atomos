// SPDX-License-Identifier: Apache-2.0

//! Follows `libtest-mimic`: `src/printer.rs`; changed for atomos, names
//! unpadded and colours by `atomos-output`'s look.
//!
//! What a run says on standard output, in libtest's words, so that a person
//! and the CI's one reader of test logs (`atomos-ci`'s `verdict::log`) read
//! a target of this harness as one of libtest's: `running N tests`, a line
//! `test NAME ... ok` (or `FAILED`, `ignored`) a test or a character under
//! `--format terse`, each failure's message under `---- NAME ----`, the
//! failed names again, and `test result: ...`. A name is written as it is,
//! never padded, as libtest writes a test's: what the CI reads back is the
//! name. `ok`, `FAILED` and `ignored` are coloured by atomos's one colour
//! policy (`atomos_output::answer_look`).

use std::fmt::Write as _;
use std::time::Duration;

use atomos_output::Look;

use crate::Conclusion;
use crate::arguments::Format;

/// How a test ended, as the report says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// It passed.
    Passed,
    /// It failed, with what it said of its failure where it said anything.
    Failed(Option<String>),
    /// It is ignored and was not run.
    Ignored,
}

/// The report of one run, written to `out` a piece at a time.
pub(crate) struct Report<'out> {
    /// Where each piece goes: standard output, or a test's buffer.
    out: &'out mut dyn FnMut(&str),
    /// The colours of `ok`, `FAILED` and `ignored`.
    look: Look,
    /// A line a test or a character.
    format: Format,
}

impl<'out> Report<'out> {
    /// A report in `format`, coloured as `look` says, written to `out`.
    pub(crate) fn new(out: &'out mut dyn FnMut(&str), look: Look, format: Format) -> Self {
        Self { out, look, format }
    }

    /// The first line: `running 3 tests`, after an empty one.
    pub(crate) fn title(&mut self, count: usize) {
        let plural = if count == 1 { "" } else { "s" };
        (self.out)(&format!("\nrunning {count} test{plural}\n"));
    }

    /// The start of a test's line, `test NAME ... `, said once the test has
    /// ended, just before how it ended; nothing under `--format terse`.
    pub(crate) fn started(&mut self, name: &str) {
        if self.format == Format::Pretty {
            (self.out)(&format!("test {name} ... "));
        }
    }

    /// How a test ended: the rest of its line, or its character.
    pub(crate) fn ended(&mut self, outcome: &Outcome) {
        let said = match (self.format, outcome) {
            (Format::Pretty, _) => format!("{}\n", self.word(outcome)),
            (Format::Terse, Outcome::Passed) => self.look.good("."),
            (Format::Terse, Outcome::Failed(_)) => self.look.bad("F"),
            (Format::Terse, Outcome::Ignored) => self.look.warn("i"),
        };
        (self.out)(&said);
    }

    /// `ok`, `FAILED` or `ignored`, in its colour.
    fn word(&self, outcome: &Outcome) -> String {
        match outcome {
            Outcome::Passed => self.look.good("ok"),
            Outcome::Failed(_) => self.look.bad("FAILED"),
            Outcome::Ignored => self.look.warn("ignored"),
        }
    }

    /// Each failed test's message, under `---- NAME ----`, then the names
    /// of the failed tests again.
    pub(crate) fn failures(&mut self, failed: &[(String, Option<String>)]) {
        let mut said = String::from("\nfailures:\n\n");
        for (name, message) in failed {
            let _infallible = writeln!(said, "---- {name} ----");
            if let Some(message) = message {
                said.push_str(message);
                said.push('\n');
            }
            said.push('\n');
        }
        said.push_str("\nfailures:\n");
        for (name, _) in failed {
            let _infallible = writeln!(said, "    {name}");
        }
        (self.out)(&said);
    }

    /// The last line: what came of the run, its counts and its time.
    pub(crate) fn summary(&mut self, conclusion: &Conclusion, took: Duration) {
        let outcome = if conclusion.failed > 0 {
            Outcome::Failed(None)
        } else {
            Outcome::Passed
        };
        let said = format!(
            "\ntest result: {}. {} passed; {} failed; {} ignored; 0 measured; {} filtered out; \
             finished in {:.2}s\n\n",
            self.word(&outcome),
            conclusion.passed,
            conclusion.failed,
            conclusion.ignored,
            conclusion.filtered_out,
            took.as_secs_f64()
        );
        (self.out)(&said);
    }

    /// The list `--list` asks: a line `NAME: test` each, as libtest lists
    /// a test.
    pub(crate) fn list<'name>(&mut self, names: impl Iterator<Item = &'name str>) {
        let said = names.fold(String::new(), |mut said, name| {
            let _infallible = writeln!(said, "{name}: test");
            said
        });
        (self.out)(&said);
    }
}

#[cfg(test)]
mod tests {
    //! The report's words, against libtest's.

    use std::time::Duration;

    use atomos_output::Look;

    use super::{Outcome, Report};
    use crate::Conclusion;
    use crate::arguments::Format;

    /// What `write` says in `format`, without colour.
    fn said(format: Format, write: impl FnOnce(&mut Report<'_>)) -> String {
        let mut text = String::new();
        let mut out = |piece: &str| text.push_str(piece);
        let mut report = Report::new(&mut out, Look::plain(), format);
        write(&mut report);
        text
    }

    /// Verifies: REQ-TEST-856. Technique: partition (each outcome in each
    /// format). Oracle: specification (libtest's pretty and terse
    /// formatters: `test NAME ... ok`, unpadded, and `.`, `F`, `i`).
    #[test]
    fn each_outcome_is_said_as_libtest_says_it() {
        let outcomes = [
            Outcome::Passed,
            Outcome::Failed(Some("why".to_owned())),
            Outcome::Ignored,
        ];
        let pretty = said(Format::Pretty, |report| {
            for (name, outcome) in ["a", "longer_name", "c"].into_iter().zip(&outcomes) {
                report.started(name);
                report.ended(outcome);
            }
        });
        assert_eq!(
            pretty,
            "test a ... ok\ntest longer_name ... FAILED\ntest c ... ignored\n"
        );
        let terse = said(Format::Terse, |report| {
            for outcome in &outcomes {
                report.started("unsaid");
                report.ended(outcome);
            }
        });
        assert_eq!(terse, ".Fi");
    }

    /// Verifies: REQ-TEST-856. Technique: partition (one test and several;
    /// passed and failed; a failure with and without a message). Oracle:
    /// specification (libtest's title, failures and summary lines).
    #[test]
    fn the_title_the_failures_and_the_summary_are_libtest_s() {
        assert_eq!(
            said(Format::Pretty, |report| report.title(1)),
            "\nrunning 1 test\n"
        );
        assert_eq!(
            said(Format::Terse, |report| report.title(0)),
            "\nrunning 0 tests\n"
        );
        let failures = said(Format::Pretty, |report| {
            report.failures(&[
                ("first".to_owned(), Some("it broke".to_owned())),
                ("second".to_owned(), None),
            ]);
        });
        assert_eq!(
            failures,
            "\nfailures:\n\n---- first ----\nit broke\n\n---- second ----\n\n\nfailures:\n    first\n    second\n"
        );
        let mut conclusion = Conclusion {
            filtered_out: 4,
            passed: 3,
            failed: 0,
            ignored: 1,
        };
        let took = Duration::from_millis(1_234);
        assert_eq!(
            said(Format::Pretty, |report| report.summary(&conclusion, took)),
            "\ntest result: ok. 3 passed; 0 failed; 1 ignored; 0 measured; 4 filtered out; finished in 1.23s\n\n"
        );
        conclusion.failed = 2;
        assert_eq!(
            said(Format::Terse, |report| report.summary(&conclusion, took)),
            "\ntest result: FAILED. 3 passed; 2 failed; 1 ignored; 0 measured; 4 filtered out; finished in 1.23s\n\n"
        );
    }

    /// Verifies: REQ-TEST-856. Technique: partition (none, several). Oracle:
    /// specification (libtest's `--list`: `NAME: test` a line).
    #[test]
    fn a_list_is_a_line_a_test() {
        assert_eq!(
            said(Format::Pretty, |report| report.list(std::iter::empty())),
            ""
        );
        assert_eq!(
            said(Format::Terse, |report| report
                .list(["a", "b::c"].into_iter())),
            "a: test\nb::c: test\n"
        );
    }
}
