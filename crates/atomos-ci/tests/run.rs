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
use atomos_output::Output;
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::{Pid, Signal, kill_process, kill_process_group};
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

/// The stages, each one of `ci/legacy.sh`'s: told to keep a case, any
/// adds one to a file of a property test's kept cases, as a failing
/// property does, and fails; told to leave nothing readable, any puts a
/// file where the crates were, and passes; told to hang for some seconds,
/// any starts a child deaf to SIGTERM that sleeps twice as long, says its
/// group, sleeps those seconds and passes; `contract` fails where asked,
/// once `outstanding` has started, leaving the mark its environment names;
/// `outstanding` waits for that mark, and then passes or, told to linger
/// some seconds, runs until it is ended or they are out -- so that which
/// ends first is never a race of the machine's load -- or, told to wait,
/// says its process's ID through the named pipe its environment names,
/// with `.started`, and waits for the file its environment names;
/// every other passes. A hang and a linger end by themselves once the test
/// that asked for them has failed: a driver that ends neither fails its
/// test at the test's own bound and leaves nothing running.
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
    (trap '' TERM; exec sleep "$((2 * ATOMOS_FIXTURE_HANG_FOR))") &
    echo "$$" > "$ATOMOS_FIXTURE_HANG.part" && mv "$ATOMOS_FIXTURE_HANG.part" "$ATOMOS_FIXTURE_HANG"
    sleep "$ATOMOS_FIXTURE_HANG_FOR"
    exit 0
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
            echo "$$" > "$ATOMOS_FIXTURE_WAIT.started"
            while [ ! -e "$ATOMOS_FIXTURE_WAIT" ]; do sleep 0.02; done
            exit 0
        fi
        touch "$ATOMOS_FIXTURE_MARK.started"
        while [ ! -e "$ATOMOS_FIXTURE_MARK" ]; do sleep 0.02; done
        if [ -n "$ATOMOS_FIXTURE_LINGER" ]; then
            sleep "$ATOMOS_FIXTURE_LINGER"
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
    let mut plan = plan::plan(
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
    // The stages are the script's alone: the jobs of the driver's own
    // beside them are tested where they are written -- the contract
    // stage's cryptography audit in its module, its job that asks cargo for
    // the workspace's test targets where it has a workspace (atomos-xtask's
    // tests/suites.rs) -- and would race these runs' order of ending.
    plan.jobs
        .retain(|job| matches!(job.work, plan::Work::Legacy { .. }));
    let jobserver = jobserver::Client::new(2).expect("a jobserver");
    let output = Output::new(false);
    execute(
        &plan,
        &Setting {
            root,
            // The plans hold no job of the driver's own.
            driver: Path::new("/nonexistent/atomos-xtask"),
            directory: run,
            environment,
            jobserver: &jobserver,
            output: &output,
            interrupted: &Arc::new(AtomicI32::new(0)),
            keep_going,
            deadline,
        },
    )
}

/// How each job came out.
fn outcomes(done: &[Done]) -> Vec<&'static str> {
    done.iter().map(|done| done.outcome.word()).collect()
}

/// What makes `contract` fail once `outstanding` has started, its mark in
/// `directory`, and `outstanding` linger, where asked, until it is ended --
/// for as long as a test waits for an answer at the most.
fn failing(directory: &Path, linger: bool) -> Vec<(String, String)> {
    let mut told = vec![
        ("ATOMOS_FIXTURE_FAIL".to_owned(), "1".to_owned()),
        (
            "ATOMOS_FIXTURE_MARK".to_owned(),
            directory.join("failed").display().to_string(),
        ),
    ];
    if linger {
        told.push((
            "ATOMOS_FIXTURE_LINGER".to_owned(),
            Timeout::Answer.duration().as_secs().to_string(),
        ));
    }
    told
}

#[test]
fn a_failure_ends_the_others_unless_the_run_keeps_going() {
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

/// What the child of [`the_route_shows_each_job_as_it_ended`] is started
/// with: it runs the plan, its route said on its standard error.
const ROUTE: &str = "ATOMOS_CI_TEST_ROUTE";

/// Verifies: REQ-CI-68. Technique: state-transition. Oracle: specification.
/// Two jobs of one run to their ends, one failed and one passed, the run
/// kept going. Decision 0200, in the route's form where nothing is drawn:
/// a step done is its check mark, its place and its name; a failed one its
/// place, its name and "failed after".
#[test]
fn the_route_shows_each_job_as_it_ended() {
    if std::env::var_os(ROUTE).is_some() {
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
        return;
    }
    // The run in a child of this test's own, whose standard error is
    // the route's.
    let said = Run::new(std::env::current_exe().expect("this test"))
        .args([
            "--exact",
            "the_route_shows_each_job_as_it_ended",
            "--test-threads=1",
        ])
        .env(ROUTE, "1")
        .timeout(Timeout::Start)
        .output()
        .expect("the child ran");
    let route = String::from_utf8_lossy(&said.stderr);
    assert!(said.status.success(), "{route}");
    let step = |name: &str| {
        route
            .lines()
            .find(|line| line.contains(&format!("] {name}")))
            .unwrap_or_else(|| panic!("no step {name}: {route}"))
            .to_owned()
    };
    let passed = step("outstanding/legacy");
    assert!(passed.starts_with(" \u{2713} ["), "{passed}");
    let failed = step("contract/legacy");
    assert!(failed.starts_with("   ["), "{failed}");
    assert!(failed.contains(" failed after "), "{failed}");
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
    atomos_testkit::told::pipe(&started);
    std::thread::scope(|scope| {
        let running = scope.spawn(|| {
            ran(&root, &run, &[Stage::Outstanding], &environment, false).map(|ran| ran.done)
        });
        let stage = atomos_testkit::told::told("the stage's ID", &started, Timeout::Start);
        // What the stage said is relayed by now, or soon: then its log
        // is changed under it.
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the run's look at the stage's log, which relays what the stage said, before the log is changed under it; the event it should wait on instead: the run's read of the log closed, inotify's IN_CLOSE_NOWRITE on it, which atomos_syscall's watch flags do not offer yet"
        )]
        std::thread::sleep(Duration::from_millis(200));
        meanwhile(&run.join("outstanding-legacy.log"));
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the run's look at the changed log while the stage still runs, before the stage is let go; the event it should wait on instead: the run's own word of each look -- a look that finds no log opens nothing, so no watch of the file tells it -- which the run does not give yet"
        )]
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
    // Its runs here took a tenth of a second: three times that, cut to
    // whole seconds, is none, and the floor holds -- a bound of the test's
    // own, the category of an answer, long enough for the stage to say its
    // group however loaded the machine.
    let floor = Timeout::Answer.duration();
    // The test's own bound on the run, past the deadline by an answer's
    // time: where the driver held no deadline, the stage ends by itself
    // there, passed, and the test fails at once, saying so.
    let bound = floor + Timeout::Answer.duration();
    let environment = [
        (
            "ATOMOS_FIXTURE_HANG".to_owned(),
            group.display().to_string(),
        ),
        (
            "ATOMOS_FIXTURE_HANG_FOR".to_owned(),
            bound.as_secs().to_string(),
        ),
    ];
    let history = [Row {
        when: "1797800000".to_owned(),
        tier: "commit".to_owned(),
        commit: "6fa85eb5".to_owned(),
        seconds: 0.1,
        result: "ok".to_owned(),
        name: "outstanding".to_owned(),
        processor: None,
    }];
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
    let leader: i32 = std::fs::read_to_string(&group)
        .expect("the stage said its group before its deadline")
        .trim()
        .parse()
        .expect("a process's ID");
    let group = Pid::from_raw(leader).expect("an ID");
    // Ended at its deadline, not after the hang the test bounds it by.
    let Outcome::Overran(overrun) = &done[0].outcome else {
        panic!(
            "the job was not ended at its deadline of {floor:?}: it came out {:?} after {:?}",
            done[0].outcome,
            began.elapsed()
        );
    };
    assert!(began.elapsed() < bound, "{:?}", began.elapsed());
    assert_eq!(
        overrun.deadline,
        Deadline {
            within: floor,
            basis: Basis::Floor,
        }
    );
    assert!(overrun.ran >= floor, "{:?}", overrun.ran);
    assert_eq!(overrun.log, run.join("outstanding-legacy.log"));
    let said = done[0].outcome.failure().expect("a failure");
    let named = format!(
        "it ran past its deadline of {} (the least it is given) and was ended after ",
        atomos_output::duration(floor)
    );
    assert!(said.starts_with(&named), "{said}");
    assert!(said.contains("outstanding-legacy.log"), "{said}");
    // Nothing of its group is left: the child deaf to SIGTERM, which sleeps
    // past this look, ended with it. Asked of the group alone, never of the
    // machine's processes.
    let looked = Instant::now() + Timeout::Answer.duration();
    while kill_process_group(group, Signal::from_raw(0)) != Err(Errno::SRCH) {
        assert!(Instant::now() < looked, "a process of its group lived on");
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the end of every process of the stage's group, the group signalled with 0 every 10 ms; the event it should wait on instead: a pidfd for each member the stage says, each readable within the bound"
        )]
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
