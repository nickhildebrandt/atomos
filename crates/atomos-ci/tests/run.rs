// SPDX-License-Identifier: Apache-2.0

//! A plan run job by job (`atomos_ci::run::execute`), on a repository of
//! the test's own whose stages are a shell script of the test's: a failure
//! ends the other jobs unless the run keeps going, and a job's log taken
//! away while it runs is relayed as far as it was there, where one that
//! cannot be read ends the run with why.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicI32;
use std::time::{Duration, Instant};

use atomos_ci::machine::Machine;
use atomos_ci::model::Stage;
use atomos_ci::plan::{self, Asked, GIB};
use atomos_ci::run::{Done, Outcome, Setting, execute};
use atomos_output::Output;
use atomos_syscall_process::process::{Pid, Signal, kill_process};
use atomos_testkit::timeout::Timeout;

/// The stages: `format` fails where asked, once `secrets` has started,
/// leaving the mark its environment names; `secrets` waits for that mark,
/// and then passes or,
/// told to linger, runs until it is ended -- so that which ends first is
/// never a race of the machine's load; `docs` says its process's ID and
/// waits for the file its environment names; every other passes.
const LEGACY: &str = r#"#!/bin/bash
stage=$1
echo "== $stage"
case "$stage" in
    format)
        if [ -n "$ATOMOS_FIXTURE_FAIL" ]; then
            while [ ! -e "$ATOMOS_FIXTURE_MARK.started" ]; do sleep 0.02; done
            touch "$ATOMOS_FIXTURE_MARK"
            exit 1
        fi ;;
    docs)
        echo "$$" > "$ATOMOS_FIXTURE_WAIT.part" && mv "$ATOMOS_FIXTURE_WAIT.part" "$ATOMOS_FIXTURE_WAIT.started"
        while [ ! -e "$ATOMOS_FIXTURE_WAIT" ]; do sleep 0.02; done ;;
    secrets)
        touch "$ATOMOS_FIXTURE_MARK.started"
        while [ ! -e "$ATOMOS_FIXTURE_MARK" ]; do sleep 0.02; done
        if [ -n "$ATOMOS_FIXTURE_LINGER" ]; then
            while :; do sleep 0.02; done
        fi ;;
esac
exit 0
"#;

/// A repository with the stages above, and a run's directory beside it.
fn fixture() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let root = directory.path().join("repository");
    std::fs::create_dir_all(root.join("ci")).expect("made");
    std::fs::write(root.join("ci/legacy.sh"), LEGACY).expect("written");
    let run = directory.path().join("run");
    (directory, root, run)
}

/// The run of `stages` on 2 cores, told `environment`.
fn ran(
    root: &Path,
    run: &Path,
    stages: &[Stage],
    environment: &[(String, String)],
    keep_going: bool,
) -> std::io::Result<Vec<Done>> {
    let plan = plan::plan(
        &Asked {
            stages: stages.to_vec(),
            ..Asked::default()
        },
        &Machine {
            cores: 2,
            memory: 8 * GIB,
            key: "builder".to_owned(),
        },
    );
    let jobserver = jobserver::Client::new(2).expect("a jobserver");
    let output = Output::new(false);
    execute(
        &plan,
        &Setting {
            root,
            directory: run,
            environment,
            jobserver: &jobserver,
            output: &output,
            interrupted: &Arc::new(AtomicI32::new(0)),
            keep_going,
        },
    )
}

/// How each job came out.
fn outcomes(done: &[Done]) -> Vec<&'static str> {
    done.iter().map(|done| done.outcome.word()).collect()
}

#[test]
fn a_failure_ends_the_others_unless_the_run_keeps_going() {
    let failing = |directory: &Path, linger: bool| {
        let mut told = vec![
            ("ATOMOS_FIXTURE_FAIL".to_owned(), "1".to_owned()),
            (
                "ATOMOS_FIXTURE_MARK".to_owned(),
                directory.join("failed").display().to_string(),
            ),
        ];
        if linger {
            told.push(("ATOMOS_FIXTURE_LINGER".to_owned(), "1".to_owned()));
        }
        told
    };
    let (directory, root, run) = fixture();
    let done = ran(
        &root,
        &run,
        &[Stage::Format, Stage::Secrets],
        &failing(directory.path(), true),
        false,
    )
    .expect("ran");
    assert_eq!(outcomes(&done), ["failed", "cancelled"]);
    let (directory, root, run) = fixture();
    let done = ran(
        &root,
        &run,
        &[Stage::Format, Stage::Secrets],
        &failing(directory.path(), false),
        true,
    )
    .expect("ran");
    assert_eq!(outcomes(&done), ["failed", "passed"]);
    assert_eq!(
        done[0].outcome,
        Outcome::Failed("it ended with status 1".to_owned())
    );
}

/// Whether the process `pid` still runs: neither gone nor a zombie.
fn alive(pid: &str) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|stat| {
        stat.rsplit_once(") ")
            .is_some_and(|(_, rest)| !rest.starts_with('Z'))
    })
}

/// The run of the `docs` stage, waiting, with `meanwhile` done to its log
/// once it runs: the run's answer, and whether the stage's shell still ran
/// once the run had answered. The stage is let go where `released`; where
/// not, only after that look, so that a stage the run left is not left by
/// the test too.
fn with_its_log(
    meanwhile: impl FnOnce(&Path),
    released: bool,
) -> (std::io::Result<Vec<Done>>, bool) {
    let (directory, root, run) = fixture();
    let wait = directory.path().join("go");
    let environment = [("ATOMOS_FIXTURE_WAIT".to_owned(), wait.display().to_string())];
    let started = PathBuf::from(format!("{}.started", wait.display()));
    std::thread::scope(|scope| {
        let running = scope.spawn(|| ran(&root, &run, &[Stage::Docs], &environment, false));
        let deadline = Instant::now() + Timeout::Start.duration();
        while !started.exists() {
            assert!(
                Instant::now() < deadline,
                "the stage did not start within a minute"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        let stage = std::fs::read_to_string(&started).expect("the stage's ID");
        // What the stage said is relayed by now, or soon: then its log
        // is changed under it.
        std::thread::sleep(Duration::from_millis(200));
        meanwhile(&run.join("docs-legacy.log"));
        std::thread::sleep(Duration::from_millis(200));
        if released {
            std::fs::write(&wait, "").expect("written");
        }
        let answer = running.join().expect("the run did not panic");
        let left = alive(stage.trim());
        if left {
            // The test's own child, which the run left: ended here, so that
            // a run that regressed fails this test and leaves nothing.
            let pid = stage.trim().parse().ok().and_then(Pid::from_raw);
            let _ = kill_process(pid.expect("the stage's ID"), Signal::KILL);
        }
        std::fs::write(&wait, "").expect("written");
        (answer, left)
    })
}

#[test]
fn a_log_taken_away_is_relayed_as_far_as_it_was_there() {
    let (done, _) = with_its_log(|log| std::fs::remove_file(log).expect("removed"), true);
    assert_eq!(outcomes(&done.expect("ran")), ["passed"]);
}

#[test]
fn a_log_that_cannot_be_read_ends_the_run_with_why() {
    let (answer, left) = with_its_log(
        |log| {
            std::fs::remove_file(log).expect("removed");
            std::fs::create_dir(log).expect("made");
        },
        false,
    );
    // The run that gave up ended the job it had started: nothing it
    // started outlives it, with a reaper above it or none.
    assert!(!left, "the stage's shell outlived the run");
    let error = answer.expect_err("a directory is no log");
    assert_eq!(
        error.kind(),
        std::io::ErrorKind::IsADirectory,
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_run_whose_directory_cannot_be_made_starts_nothing() {
    let (directory, root, _) = fixture();
    let file = directory.path().join("a-file");
    std::fs::write(&file, "").expect("written");
    assert!(ran(&root, &file.join("run"), &[Stage::Format], &[], false).is_err());
}
