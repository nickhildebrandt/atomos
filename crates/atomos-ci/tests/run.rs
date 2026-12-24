// SPDX-License-Identifier: Apache-2.0

//! A plan run job by job (`atomos_ci::run::execute`), on a repository of
//! the test's own whose stages are a shell script of the test's: a failure
//! ends the other jobs unless the run keeps going, a job past its deadline
//! is ended with its group and named, and a job's log taken away while it
//! runs is relayed as far as it was there, where one that cannot be read
//! ends the run with why.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicI32;
use std::time::{Duration, Instant};

use atomos_ci::deadline::{self, Basis, Bounds, COUNTED, Deadline};
use atomos_ci::history::Row;
use atomos_ci::machine::Machine;
use atomos_ci::model::Stage;
use atomos_ci::plan::{self, Asked, GIB, Job};
use atomos_ci::run::{Done, Outcome, Ran, Setting, execute};
use atomos_ci::snapshot::{Kind, NotCurrent, Snapshots};
use atomos_output::Output;
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::{Pid, Signal, kill_process, kill_process_group};
use atomos_testkit::timeout::Timeout;

/// The stages, each one of `ci/legacy.sh`'s: told to keep a case, any
/// adds one to a file of a property test's kept cases, as a failing
/// property does, and fails; told to leave nothing readable, any puts a
/// file where the crates were, and passes; told to hang, any starts a
/// child deaf to SIGTERM, says its group, and sleeps; `contract` fails where
/// asked, once `outstanding` has started, leaving the mark its environment
/// names; `outstanding` waits for that mark, and then passes or, told to
/// linger, runs until it is ended -- so that which ends first is never a
/// race of the machine's load -- or, told to wait, says its process's ID
/// and waits for the file its environment names; every other passes.
const LEGACY: &str = r#"#!/bin/bash
stage=$1
echo "== $stage"
if [ -n "$ATOMOS_FIXTURE_KEEP" ]; then
    mkdir -p crates/a/tests
    echo "$ATOMOS_FIXTURE_KEEP" >> crates/a/tests/search.proptest-regressions
    exit 1
fi
if [ -n "$ATOMOS_FIXTURE_UNREAD" ]; then
    rm -r crates && : > crates
    exit 0
fi
if [ -n "$ATOMOS_FIXTURE_HANG" ]; then
    (trap '' TERM; exec sleep 600) &
    echo "$$" > "$ATOMOS_FIXTURE_HANG.part" && mv "$ATOMOS_FIXTURE_HANG.part" "$ATOMOS_FIXTURE_HANG"
    sleep 600
fi
case "$stage" in
    contract)
        if [ -n "$ATOMOS_FIXTURE_FAIL" ]; then
            while [ ! -e "$ATOMOS_FIXTURE_MARK.started" ]; do sleep 0.02; done
            touch "$ATOMOS_FIXTURE_MARK"
            exit 1
        fi ;;
    outstanding)
        if [ -n "$ATOMOS_FIXTURE_WAIT" ]; then
            echo "$$" > "$ATOMOS_FIXTURE_WAIT.part" && mv "$ATOMOS_FIXTURE_WAIT.part" "$ATOMOS_FIXTURE_WAIT.started"
            while [ ! -e "$ATOMOS_FIXTURE_WAIT" ]; do sleep 0.02; done
            exit 0
        fi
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

/// The run of `stages` on 2 cores, told `environment`, each job held to the
/// deadline of a stage never measured.
fn ran(
    root: &Path,
    run: &Path,
    stages: &[Stage],
    environment: &[(String, String)],
    keep_going: bool,
) -> std::io::Result<Ran> {
    held(root, run, stages, environment, keep_going, &|job| {
        deadline::of_job(job.stage, "commit", &[], &deadline::Work::default())
    })
}

/// The run of `stages` on 2 cores, told `environment`, each job held to the
/// deadline `deadline` draws for it.
fn held(
    root: &Path,
    run: &Path,
    stages: &[Stage],
    environment: &[(String, String)],
    keep_going: bool,
    deadline: &dyn Fn(&Job) -> Deadline,
) -> std::io::Result<Ran> {
    let plan = plan::plan(
        &Asked {
            stages: stages.to_vec(),
            ..Asked::default()
        },
        // 16 GiB: the ledger keeps half of a smaller machine in reserve,
        // and the fixtures run contract (4 GiB) beside outstanding.
        &Machine {
            cores: 2,
            memory: 16 * GIB,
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
            deadline,
            snapshots: &Snapshots {
                advisories: Err(NotCurrent::Placeless(Kind::Advisories)),
                toolchain: Err(NotCurrent::Placeless(Kind::Toolchain)),
            },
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
        &[Stage::Contract, Stage::Outstanding],
        &failing(directory.path(), true),
        false,
    )
    .expect("ran")
    .done;
    assert_eq!(outcomes(&done), ["failed", "cancelled"]);
    let (directory, root, run) = fixture();
    let done = ran(
        &root,
        &run,
        &[Stage::Contract, Stage::Outstanding],
        &failing(directory.path(), false),
        true,
    )
    .expect("ran")
    .done;
    assert_eq!(outcomes(&done), ["failed", "passed"]);
    assert_eq!(
        done[0].outcome,
        Outcome::Failed("it ended with status 1".to_owned())
    );
}

/// Verifies: REQ-CI-593 (§5d rule 51). Technique: state transition (a case
/// kept before the run, one added by it). Oracle: specification -- the
/// run's record names each case a property test added during it, with its
/// file, and none it had before.
#[test]
fn a_case_a_failing_property_kept_is_named_in_the_run_s_record() {
    let (_directory, root, run) = fixture();
    let before = "cc 01 # shrinks to x = 1";
    std::fs::create_dir_all(root.join("crates/a/tests")).expect("made");
    std::fs::write(
        root.join("crates/a/tests/search.proptest-regressions"),
        format!("# Seeds\n{before}\n"),
    )
    .expect("written");
    let added = "cc 0a # shrinks to text = \"\\u{85}\"";
    let environment = [("ATOMOS_FIXTURE_KEEP".to_owned(), added.to_owned())];
    let done = ran(&root, &run, &[Stage::Contract], &environment, false).expect("ran");
    assert_eq!(outcomes(&done.done), ["failed"]);
    assert_eq!(done.unread, [] as [String; 0]);
    let events = std::fs::read_to_string(run.join("events.jsonl")).expect("read");
    let kept: Vec<serde_json::Value> = events
        .lines()
        .map(|line| serde_json::from_str(line).expect("a line of JSON"))
        .filter(|event: &serde_json::Value| event["event"] == "kept")
        .collect();
    assert_eq!(kept.len(), 1, "{events}");
    assert_eq!(
        kept[0]["file"], "crates/a/tests/search.proptest-regressions",
        "{events}"
    );
    assert_eq!(kept[0]["cases"], serde_json::json!([added]), "{events}");
    assert!(
        kept[0]["at"].as_f64().is_some_and(|at| at > 0.0),
        "{events}"
    );
}

/// Verifies: REQ-CI-593 (§5d rule 51). Technique: error guessing (the
/// crates unreadable as the run ends). Oracle: specification -- what the
/// run could not read for its kept cases is named in its record and
/// returned with why, beside every job's outcome, which it never takes
/// away.
#[test]
fn a_place_the_run_cannot_read_for_kept_cases_is_named_beside_the_outcomes() {
    let (_directory, root, run) = fixture();
    std::fs::create_dir_all(root.join("crates/a/tests")).expect("made");
    let environment = [("ATOMOS_FIXTURE_UNREAD".to_owned(), "1".to_owned())];
    let ran = ran(&root, &run, &[Stage::Contract], &environment, false).expect("ran");
    assert_eq!(outcomes(&ran.done), ["passed"]);
    let answer = std::fs::read_dir(root.join("crates")).expect_err("no directory");
    assert_eq!(
        ran.unread,
        [format!("crates: {}", atomos_error::said(&answer))]
    );
    let events = std::fs::read_to_string(run.join("events.jsonl")).expect("read");
    let unread: Vec<serde_json::Value> = events
        .lines()
        .map(|line| serde_json::from_str(line).expect("a line of JSON"))
        .filter(|event: &serde_json::Value| event["event"] == "unread")
        .collect();
    assert_eq!(unread.len(), 1, "{events}");
    assert_eq!(
        unread[0]["place"],
        format!("crates: {}", atomos_error::said(&answer)).as_str(),
        "{events}"
    );
}

/// Whether the process `pid` still runs: neither gone nor a zombie.
fn alive(pid: &str) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|stat| {
        stat.rsplit_once(") ")
            .is_some_and(|(_, rest)| !rest.starts_with('Z'))
    })
}

/// The run of the `outstanding` stage, waiting, with `meanwhile` done to its log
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
        let running = scope.spawn(|| {
            ran(&root, &run, &[Stage::Outstanding], &environment, false).map(|ran| ran.done)
        });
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
        meanwhile(&run.join("outstanding-legacy.log"));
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
    assert!(ran(&root, &file.join("run"), &[Stage::Contract], &[], false).is_err());
}

// Requirement: decisions 0051 and 0200 -- every job has a deadline, past
// which its group is sent SIGTERM and, ten seconds later, SIGKILL -- and
// the audit's finding that a hung stage was ended only by vm-gate's outer
// timeout, unnamed. The breaker: a job that sleeps past its deadline, with
// a child deaf to SIGTERM in its group. Technique: state transition through
// the run, the deadline drawn by the CI's one rule from a history of the
// test's own. Oracle: the decision's text -- the stage failed, named with
// its deadline, how long it ran and its log; nothing of its group is left.
#[test]
fn a_job_past_its_deadline_is_ended_with_its_group_and_named() {
    let (directory, root, run) = fixture();
    let group = directory.path().join("group");
    let environment = [(
        "ATOMOS_FIXTURE_HANG".to_owned(),
        group.display().to_string(),
    )];
    // Its runs here took a tenth of a second: three times that, cut to
    // whole seconds, is none, and the floor holds -- a bound of the test's
    // own, the category of an answer, long enough for the stage to say its
    // group however loaded the machine.
    let history = [Row {
        when: "1797800000".to_owned(),
        tier: "commit".to_owned(),
        commit: "6fa85eb5".to_owned(),
        seconds: 0.1,
        result: "ok".to_owned(),
        name: "outstanding".to_owned(),
    }];
    let floor = Timeout::Answer.duration();
    let bounds = Bounds::new(floor, Timeout::Start.duration());
    let rule =
        |job: &Job| deadline::deadline(&history, "commit", &COUNTED, job.stage.word(), bounds);
    let began = Instant::now();
    let done = held(
        &root,
        &run,
        &[Stage::Outstanding],
        &environment,
        false,
        &rule,
    )
    .expect("ran")
    .done;
    // Ended at its deadline, not after its sleep of ten minutes.
    assert!(began.elapsed() < floor + Timeout::Answer.duration());
    let Outcome::Overran(overrun) = &done[0].outcome else {
        panic!("{:?}", done[0].outcome);
    };
    assert_eq!(
        overrun.deadline,
        Deadline {
            within: floor,
            basis: Basis::Floor,
        }
    );
    assert!(overrun.ran >= floor, "{:?}", overrun.ran);
    assert_eq!(overrun.log, run.join("outstanding-legacy.log"));
    assert!(!overrun.given_up);
    let said = done[0].outcome.failure().expect("a failure");
    let named = format!(
        "it ran past its deadline of {} (the least it is given) and was ended after ",
        atomos_output::duration(floor)
    );
    assert!(said.starts_with(&named), "{said}");
    assert!(said.contains("outstanding-legacy.log"), "{said}");
    // Nothing of its group is left: the child deaf to SIGTERM ended with
    // it. Asked of the group alone, never of the machine's processes.
    let leader: i32 = std::fs::read_to_string(&group)
        .expect("the stage said its group before its deadline")
        .trim()
        .parse()
        .expect("a process's ID");
    let group = Pid::from_raw(leader).expect("an ID");
    let bound = Instant::now() + Timeout::Answer.duration();
    while kill_process_group(group, Signal::from_raw(0)) != Err(Errno::SRCH) {
        assert!(Instant::now() < bound, "a process of its group lived on");
        std::thread::sleep(Duration::from_millis(10));
    }
    // The run's events say the deadline it started with, and how it ended.
    let events = std::fs::read_to_string(run.join("events.jsonl")).expect("read");
    assert!(events.contains(r#""event":"started""#), "{events}");
    let deadline = format!(r#""deadline":{:?}"#, floor.as_secs_f64());
    assert!(events.contains(&deadline), "{events}");
    assert!(events.contains(r#""outcome":"overran""#), "{events}");
    assert!(events.contains(&named), "{events}");
}
