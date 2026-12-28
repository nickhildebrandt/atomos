// SPDX-License-Identifier: Apache-2.0

//! The command lines of `cargo xtask ci`, `setup`, `frametrace`, `fold`,
//! `bless`, `hardware`, `schedule`, `continuous` and `bench`, as the CI's
//! driver reads them (decisions 0200, 0225, 0252 and 0263, roadmap
//! M15.49): the words a person, a hook, a script or a QEMU suite hands it,
//! a line each. Whatever they are, `ci`'s is a run, a plan, a bound --
//! asked by `--bound` --, the list or the fix -- asked by `--fix` with the
//! lint stage at most -- its arguments the
//! commit stage's alone, a list of gaps written by the coverage stage named
//! alone and in no tier, or a usage error; `setup`'s is whether to look and
//! the stages to set up for, never none, or a usage error; a scope of
//! `--for` names stages or is refused; `frametrace`'s is a command of the
//! harness whose judges are given a trace at least and whose trigger has a
//! name a mark can carry, or a usage error; `fold`'s merges some path or
//! checks a commit onto a stack; `bless`'s names a package and a test, no
//! option among them, or a list; `hardware`'s asks a claim the harness
//! knows, or captures a topic it knows -- the claims' numbers given to
//! `frames` alone, which runs claims -- of a machine SSH cannot take for an
//! option, or reboots one for a reason that is not blank and restores
//! runtime files under `/run/` alone, or compares two trends it names, or
//! starts its compositor headless on such a machine, or is a usage error;
//! `schedule`'s runs a job of the definition, the advisories' refresh and
//! check alone given a checkout, and the schedule's code compared with one,
//! a checkout never an option; `continuous`'s
//! records a campaign only for a target's name and a revision; and
//! `bench`'s is a comparison with an even count of rounds from six to
//! fifty, none but known scenarios and a seed's room of whole gibibytes up
//! to a tebibyte, or a usage error.
//!
//! Checksums: none.

use atomos_ci::bench;
use atomos_ci::bless;
use atomos_ci::continuous::{self, is_name, is_revision};
use atomos_ci::fold;
use atomos_ci::frametrace::{self, Asked, Task};
use atomos_ci::hardware::capture::{FRAMES, TOPICS};
use atomos_ci::hardware::{self, CLAIMS};
use atomos_ci::model::Stage;
use atomos_ci::schedule;
use atomos_ci::snapshot::adopted::Given;
use atomos_ci::task::{Command, read_command, read_setup};
use atomos_ci::tools::scope;
use atomos_frametrace::marker::Marker;

/// One run: the input's lines read as each command line.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let words: Vec<String> = text.split('\n').map(str::to_owned).collect();
    match read_command(&words) {
        Ok(Command::Run(asked) | Command::Plan(asked)) => {
            assert!(
                asked.arguments.is_empty() || asked.stages == [Stage::Commit],
                "only the commit stage takes arguments: {asked:?}"
            );
        }
        Ok(Command::Bound(asked)) => {
            assert!(
                words.iter().any(|word| word == "--bound"),
                "a bound is asked by --bound: {words:?}"
            );
            assert!(
                asked.arguments.is_empty() || asked.stages == [Stage::Commit],
                "only the commit stage takes arguments: {asked:?}"
            );
        }
        Ok(Command::WriteGaps { .. }) => {
            assert!(
                words.iter().any(|word| word == "--write-gaps")
                    && words.iter().filter(|word| *word == "coverage").count() == 1
                    && !words.iter().any(|word| word == "--tier"),
                "the list of gaps is written by the coverage stage named alone, never a gate: \
                 {words:?}"
            );
        }
        Ok(Command::Fix) => {
            let others: Vec<&String> = words.iter().filter(|word| *word != "--fix").collect();
            assert!(
                others.len() < words.len()
                    && others.iter().all(|word| *word == "lint")
                    && others.len() <= 1,
                "a fix is asked by --fix and names no stage but lint, once: {words:?}"
            );
        }
        Ok(Command::List) | Err(_) => {}
    }
    if let Ok((_, stages)) = read_setup(&words) {
        assert!(!stages.is_empty(), "a setup is for some stage");
    }
    if let Some(first) = words.first()
        && let Ok(stages) = scope(first)
    {
        assert!(!stages.is_empty(), "a scope names a stage: {first:?}");
    }
    if let Ok(bench::Command::Run(asked)) = bench::read(&words) {
        // Six to fifty, even: five are the fewest that reach 99 %, and an
        // even count lets each version go first as often (USAGE).
        for rounds in [asked.rounds, asked.warm_rounds] {
            assert!(
                (6..=50).contains(&rounds) && rounds % 2 == 0,
                "a comparison's rounds are an even count from 6 to 50: {asked:?}"
            );
        }
        assert!(
            asked
                .scenarios
                .iter()
                .all(|name| bench::scenario::named(name).is_some()),
            "every scenario named is one: {asked:?}"
        );
        // Whole gibibytes, up to a tebibyte: a room no sum of seeds wraps.
        let gibibyte = 1_u64 << 30;
        assert!(
            asked.seed_room % gibibyte == 0 && asked.seed_room <= 1024 * gibibyte,
            "a seed's room is whole gibibytes up to a tebibyte: {asked:?}"
        );
    }
    match frametrace::read(&words) {
        Ok(Asked {
            task: Task::Judge { traces, .. } | Task::Latency { traces, .. },
            ..
        }) => {
            assert!(!traces.is_empty(), "a judge is given a trace");
        }
        Ok(Asked {
            task:
                Task::Mark {
                    marker: marker @ Marker::Trigger(_),
                    ..
                },
            ..
        }) => {
            assert_eq!(
                marker.line().parse::<Marker>().as_ref(),
                Ok(&marker),
                "a trigger read is one a mark carries"
            );
        }
        Ok(_) | Err(_) => {}
    }
    if let Ok(fold::Command::Merge(_, paths)) = fold::read_command(&words) {
        assert!(!paths.is_empty(), "a merge merges some path");
    }
    if let Ok(bless::Command::Bless(bless::Test {
        package,
        test,
        filters,
        ..
    })) = bless::read_command(&words)
    {
        assert!(
            [&package, &test]
                .into_iter()
                .chain(&filters)
                .all(|word| !word.starts_with('-')),
            "no option is a name"
        );
    }
    match hardware::read(&words) {
        Ok(hardware::Task::Run(run)) => {
            assert!(CLAIMS.contains(&run.claim), "a claim the harness asks");
            assert!(
                !run.remote.destination.starts_with('-'),
                "no machine SSH takes for an option"
            );
        }
        Ok(hardware::Task::Reboot(reboot)) => {
            assert!(!reboot.reason.trim().is_empty(), "a reboot has its reason");
            assert!(
                reboot
                    .restore
                    .iter()
                    .all(|path| path.starts_with("/run/") && !path.contains("/../")),
                "only runtime files are restored"
            );
        }
        Ok(hardware::Task::Capture(capture)) => {
            assert!(
                TOPICS.contains(&capture.topic),
                "a topic the harness captures"
            );
            assert!(
                capture.topic == FRAMES
                    || (capture.numbers.samples.is_none() && capture.numbers.cycles.is_none()),
                "the claims' numbers for the topic that runs claims alone"
            );
            assert!(
                !capture.remote.destination.starts_with('-'),
                "no machine SSH takes for an option"
            );
        }
        Ok(hardware::Task::Compare(comparison)) => {
            assert!(
                [
                    Some(&comparison.reference),
                    Some(&comparison.candidate),
                    comparison.again.as_ref()
                ]
                .into_iter()
                .flatten()
                .all(|trend| !trend.as_os_str().is_empty()),
                "a comparison names its trends"
            );
        }
        Ok(hardware::Task::Headless(headless)) => {
            assert!(
                !headless.remote.destination.starts_with('-'),
                "no machine SSH takes for an option"
            );
        }
        Ok(hardware::Task::Help) | Err(_) => {}
    }
    if let Ok(schedule::Command::Run(job, given)) = schedule::read(&words) {
        assert_eq!(
            schedule::named(job.name),
            Some(job),
            "a job of the definition"
        );
        match given {
            Given::Recorded => {}
            Given::Checkout(checkout) => {
                assert_eq!(
                    job,
                    &schedule::ADVISORY_SNAPSHOT,
                    "only the advisories take one"
                );
                assert!(
                    !checkout.to_string_lossy().starts_with('-'),
                    "no option is a checkout"
                );
            }
        }
    }
    if let Ok(schedule::Command::CheckAdopted(checkout) | schedule::Command::CodeOf(checkout)) =
        schedule::read(&words)
    {
        assert!(
            !checkout.to_string_lossy().starts_with('-'),
            "no option is a checkout"
        );
    }
    if let Ok(continuous::Command::Record {
        target, revision, ..
    }) = continuous::read_command(&words)
    {
        assert!(
            is_name(&target) && is_revision(&revision),
            "a campaign is recorded only for a target's name and a revision: {target:?} {revision:?}"
        );
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
