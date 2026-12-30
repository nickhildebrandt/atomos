// SPDX-License-Identifier: Apache-2.0

//! The repeat line in a run's summary (qualityconcept T3; REQ-CI-6133):
//! each test whose failure failed its job, said beside its stage with the
//! one command that repeats it ([`crate::verdict::rerun::Repeater`]), or
//! why none does.

use atomos_output::Summary;

use crate::model::Stage;
use crate::verdict::program::Failed;
use crate::verdict::rerun::Repeat;

/// `failed`, a test of a job of `stage` whose failure failed it, said in
/// `summary`: beside its stage, followed by the command that repeats it, a
/// block to copy (CONTRIBUTING §6b), or why none does.
pub(super) fn said_with_its_command(summary: &mut Summary, stage: Stage, failed: &Failed) {
    match &failed.repeat {
        Repeat::Command(command) => {
            summary.line(format!("{stage}: {}: repeated by", failed.names()));
            summary.block(&atomos_output::Verbatim::new(command));
        }
        Repeat::Unrepeatable(_) => {
            summary.line(format!("{stage}: {failed}"));
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::plan::Asked;
    use crate::run::{Done, Outcome};
    use crate::task::tests::{done, planned};
    use crate::task::{failures_of, summary_of};
    use crate::verdict::program::Failed;
    use crate::verdict::rerun::Repeat;

    /// Verifies: REQ-CI-6133. Technique: scenario -- a run whose test job
    /// failed two tests of one name in two programs, and a program that failed
    /// naming none, beside a job that passed. Oracle: the repeat line
    /// (qualityconcept T3) -- each failed test is said beside its stage,
    /// followed by the one command that repeats it, or why none does, under a
    /// heading that says how long the commands hold -- and again, each on a
    /// line of its own, after its job's failure as the run's last words.
    #[test]
    fn every_failed_test_is_said_with_the_command_that_repeats_it() {
        let whole = planned(&Asked::default());
        let mut ended: Vec<Done> = whole.jobs.iter().map(|_| done(Outcome::Passed)).collect();
        let failed = |program: &str, test: Option<&str>, repeat: Repeat| Failed {
            krate: Some("atomos-files".to_owned()),
            program: program.to_owned(),
            test: test.map(str::to_owned),
            unrepeated: None,
            repeat,
        };
        ended[1] = Done {
            failed: vec![
                failed(
                    "window",
                    Some("closes"),
                    Repeat::Command(
                        "cargo xtask test --record 1-2 --only closes --job affected/legacy --program test/window"
                            .to_owned(),
                    ),
                ),
                failed(
                    "other",
                    Some("closes"),
                    Repeat::Command(
                        "cargo xtask test --record 1-2 --only closes --job affected/legacy --program lib/other"
                            .to_owned(),
                    ),
                ),
                failed(
                    "/w/stand-01",
                    None,
                    Repeat::Unrepeatable("its program failed naming no test".to_owned()),
                ),
            ],
            ..done(Outcome::Failed("it ended with status 1".to_owned()))
        };
        let (summary, _, _) = summary_of(&whole, &ended, &[]);
        let stage = whole.jobs[1].stage;
        // The summary as a log has it: each command a block of its own, whole
        // on its line however wide, to be copied as it stands.
        let text = summary.to_string();
        let lines: Vec<&str> = text
            .lines()
            .map(|line| line.trim_matches(|edge: char| edge == '\u{2502}' || edge == ' '))
            .collect();
        assert!(
            text.contains("3 failed test(s), each with the one command that repeats it"),
            "{text}"
        );
        for (program, command) in [
            (
                "window",
                "cargo xtask test --record 1-2 --only closes --job affected/legacy --program test/window",
            ),
            (
                "other",
                "cargo xtask test --record 1-2 --only closes --job affected/legacy --program lib/other",
            ),
        ] {
            let named = format!("{stage}: atomos-files {program} closes: repeated by");
            assert!(lines.contains(&named.as_str()), "{named}\n{text}");
            let at = lines
                .iter()
                .position(|line| *line == named)
                .expect("said beside its stage");
            assert_eq!(lines.get(at + 1), Some(&command), "{text}");
        }
        assert!(
            text.contains(&format!(
                "{stage}: atomos-files /w/stand-01 -: repeated by no command"
            )),
            "{text}"
        );
        // The run's last words say them again, each whole on its line.
        let id = whole.jobs[1].id();
        assert_eq!(
            failures_of(&whole, &ended, std::path::Path::new("/run/ci")),
            [
                format!(
                    "the pipeline failed at {id}: it ended with status 1; its log is above, and in \
                     /run/ci; rerun it alone with: cargo xtask test {stage}"
                ),
                format!(
                    "{id}: atomos-files window closes: repeated by cargo xtask test --record 1-2 \
                     --only closes --job affected/legacy --program test/window"
                ),
                format!(
                    "{id}: atomos-files other closes: repeated by cargo xtask test --record 1-2 \
                     --only closes --job affected/legacy --program lib/other"
                ),
                format!(
                    "{id}: atomos-files /w/stand-01 -: repeated by no command: its program failed \
                     naming no test"
                ),
            ]
        );
    }
}
