// SPDX-License-Identifier: Apache-2.0

//! A plan run job by job (`atomos_ci::run::execute`), on a repository of
//! the test's own whose stages are a shell script of the test's: a failure
//! ends the other jobs unless the run keeps going, a job past its deadline
//! is ended with its group and named, and a job's log taken away while it
//! runs is relayed as far as it was there, where one that cannot be read
//! ends the run with why; a test job comes out as the judging of its tests
//! says, held to its deadline.
//!
//! And the runs' directories pruned (`atomos_ci::run::pruned`): the newest
//! kept, and nothing that is no run's touched.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicI32;
use std::time::{Duration, Instant};

use atomos_ci::deadline::{self, Basis, Bounds, COUNTED, Deadline};
use atomos_ci::history::Row;
use atomos_ci::machine::Machine;
use atomos_ci::model::Stage;
use atomos_ci::plan::{self, Asked, GIB, Job};
use atomos_ci::run::{Done, Outcome, Pruned, Ran, Setting, execute, pruned};
use atomos_output::Output;
use atomos_syscall::fs::{Mode, OFlags, open};
use atomos_syscall_process::process::{Pid, Signal, kill_process};
use atomos_testkit::processes::Followed;
use atomos_testkit::timeout::Timeout;

/// The stages, each one of `ci/legacy.sh`'s: told to keep a case, any
/// adds one to a file of a property test's kept cases, as a failing
/// property does, and fails -- in the checkout, or, told so, in the run's
/// directory the driver names (`ATOMOS_PROPTEST_KEPT`); told to leave nothing readable, any puts a
/// file where the crates were, and passes; told to hang for some seconds,
/// any starts a child deaf to SIGTERM that sleeps twice as long, says its
/// group and that child through the named pipe its environment names,
/// holds until the test answers a line on the one beside it with `.go`,
/// then becomes a sleep of those seconds and passes; `contract` says its
/// process's ID through the named pipe its environment names, where asked,
/// and fails where asked, once `outstanding` has started, leaving the mark
/// its environment names;
/// `outstanding` waits for that mark, and then passes or, told to linger
/// some seconds, runs until it is ended or they are out -- so that which
/// ends first is never a race of the machine's load -- or, told to wait,
/// says its process's ID through the named pipe its environment names,
/// with `.started`, and waits for the file its environment names;
/// `coverage`, told a test program, says that program's test `closes`
/// failed, as cargo and libtest write it, and fails -- lines the run
/// relays through its display, which every test here keeps ([`held`]), so
/// that they never stand in this test program's own job's log as its red;
/// `effect` says the directory its programs time themselves in and writes
/// a timeline there, as a test's `atomos` does; every other passes. A hang and a linger end by themselves once the test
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
if [ -n "$ATOMOS_FIXTURE_KEEP_RUN" ]; then
    mkdir -p "$ATOMOS_PROPTEST_KEPT/crates/a/tests"
    echo "$ATOMOS_FIXTURE_KEEP_RUN" >> "$ATOMOS_PROPTEST_KEPT/crates/a/tests/search.proptest-regressions"
    exit 1
fi
if [ -n "$ATOMOS_FIXTURE_UNREAD" ]; then
    rm -r crates && : > crates
    exit 0
fi
if [ -n "${ATOMOS_CI_TIMELINES:-}" ]; then
    echo "timelines in $ATOMOS_CI_TIMELINES"
    printf '[\n{"name":"Start gw01","cat":"start","ph":"X","ts":0,"dur":2500000,"args":{"route":"Test gw01"}},\n{"name":"Test gw01","cat":"route","ph":"X","ts":0,"dur":3000000}' \
        > "$ATOMOS_CI_TIMELINES/a_test.7-000.json"
fi
if [ -n "$ATOMOS_FIXTURE_HANG" ]; then
    (trap '' TERM; exec sleep "$((2 * ATOMOS_FIXTURE_HANG_FOR))") &
    exec 3<>"$ATOMOS_FIXTURE_HANG.go"
    echo "$$ $!" > "$ATOMOS_FIXTURE_HANG"
    read -r _ <&3
    exec 3<&-
    exec sleep "$ATOMOS_FIXTURE_HANG_FOR"
fi
case "$stage" in
    coverage)
        if [ -n "$ATOMOS_FIXTURE_TESTS" ]; then
            printf '%s\n' "     Running $ATOMOS_FIXTURE_TESTS" \
                "test opens ... ok" "test closes ... FAILED" "---- closes stdout ----" \
                "thread 'closes' (7) panicked at crates/atomos-files/tests/window.rs:61:9:" \
                "assertion failed: 3 windows" \
                "error: test failed: $ATOMOS_FIXTURE_TESTS of atomos-files ended with status 101"
            printf '  FAIL  coverage failed\n  1 finding(s) in stage coverage\n' >&2
            exit 1
        fi ;;
    contract)
        if [ -n "$ATOMOS_FIXTURE_ANNOUNCE" ]; then
            echo "$$" > "$ATOMOS_FIXTURE_ANNOUNCE"
        fi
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

/// A repository with the stages above and the judging below as the
/// driver's own program, and a run's directory beside it.
fn fixture() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let root = directory.path().join("repository");
    std::fs::create_dir_all(root.join("ci")).expect("made");
    std::fs::write(root.join("ci/legacy.sh"), LEGACY).expect("written");
    atomos_testkit::executable::write(root.join("ci/verdict"), VERDICT, 0o755);
    let run = directory.path().join("run");
    (directory, root, run)
}

/// The run of `stages` on 2 cores, told `environment`, each job held to the
/// deadline of a stage never measured, what it says kept.
fn ran(
    root: &Path,
    run: &Path,
    stages: &[Stage],
    environment: &[(String, String)],
    keep_going: bool,
) -> std::io::Result<Ran> {
    held(
        root,
        run,
        stages,
        environment,
        keep_going,
        &|job| deadline::of_job(job.stage, "commit", &[], &deadline::Work::default()),
        &Arc::new(AtomicI32::new(0)),
        &Output::kept(false).0,
    )
}

/// The run of `stages` on 2 cores, told `environment`, each job held to the
/// deadline `deadline` draws for it, asked to end once `interrupted` holds
/// a signal, showing what it does through `output`: a display that keeps,
/// so that what the stages say -- a fixture's failure among it -- reaches
/// the test and never this test program's own standard streams, which a
/// CI job's log holds whole and its verdict reads (archreview-r69 R69-7).
#[expect(
    clippy::too_many_arguments,
    reason = "a run's setting, each part of it a test's to vary"
)]
fn held(
    root: &Path,
    run: &Path,
    stages: &[Stage],
    environment: &[(String, String)],
    keep_going: bool,
    deadline: &dyn Fn(&Job) -> Deadline,
    interrupted: &Arc<AtomicI32>,
    output: &Output,
) -> std::io::Result<Ran> {
    executed(
        root,
        run,
        &scripted_plan(stages),
        environment,
        keep_going,
        deadline,
        interrupted,
        output,
    )
}

/// The plan of `stages` on 2 cores: the script's stages alone.
fn scripted_plan(stages: &[Stage]) -> plan::Plan {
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
        atomos_ci::inputs::Inputs::default(),
    );
    // The stages are the script's alone: the jobs of the driver's own
    // beside them are tested where they are written -- the contract
    // stage's cryptography audit in its module, its job that asks cargo for
    // the workspace's test targets where it has a workspace (atomos-xtask's
    // tests/suites.rs) -- and would race these runs' order of ending.
    plan.jobs
        .retain(|job| matches!(job.work, plan::Work::Legacy { .. }));
    plan
}

/// The run of `plan`, told `environment`, each job held to the deadline
/// `deadline` draws for it, asked to end once `interrupted` holds a signal,
/// showing what it does through `output`, as [`held`] does.
#[expect(
    clippy::too_many_arguments,
    reason = "a run's setting, each part of it a test's to vary"
)]
fn executed(
    root: &Path,
    run: &Path,
    plan: &plan::Plan,
    environment: &[(String, String)],
    keep_going: bool,
    deadline: &dyn Fn(&Job) -> Deadline,
    interrupted: &Arc<AtomicI32>,
    output: &Output,
) -> std::io::Result<Ran> {
    let jobserver_place = tempfile::tempdir().expect("a directory of the test's own");
    let jobserver = atomos_syscall_process::jobserver::Server::new_in(jobserver_place.path(), 2)
        .expect("a jobserver");
    execute(
        plan,
        &Setting {
            root,
            // The plans hold no job of the driver's own: its program
            // judges a test job's tests alone.
            driver: &root.join("ci/verdict"),
            directory: run,
            environment,
            jobserver: &jobserver,
            output,
            interrupted,
            keep_going,
            deadline,
            opening: &atomos_ci::evidence::Opening::of(plan, "-", None),
            record: None,
            sysroot: None,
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

/// What a test that waits on a run's stage leaves behind when it panics:
/// the stage let go and the run asked to end, so that the scope's join of
/// the run ends too.
struct Released<'a> {
    /// The file the stage waits for.
    wait: &'a Path,
    /// The run's signal.
    interrupted: &'a AtomicI32,
}

impl Drop for Released<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            let _ = std::fs::write(self.wait, "");
            self.interrupted
                .store(15, std::sync::atomic::Ordering::SeqCst);
        }
    }
}

/// Verifies: REQ-CI-6094. Technique: state transition (a job that reads
/// what another stage makes, beside it in one run, with cores and memory
/// for both at once). Oracle: specification -- a job starts only once
/// every job of a stage it starts after has ended ([`Job::after`]), as the
/// `package` stage's hardening reads the programs the effect stage built;
/// a job that starts after nothing starts beside it.
#[test]
fn a_job_starts_after_the_stage_it_reads_and_beside_any_other() {
    for after in [&[Stage::Outstanding][..], &[]] {
        let (directory, root, run) = fixture();
        let wait = directory.path().join("go");
        let announced = directory.path().join("contract");
        let environment = [
            ("ATOMOS_FIXTURE_WAIT".to_owned(), wait.display().to_string()),
            (
                "ATOMOS_FIXTURE_ANNOUNCE".to_owned(),
                announced.display().to_string(),
            ),
        ];
        let started = PathBuf::from(format!("{}.started", wait.display()));
        atomos_testkit::told::pipe(&started);
        atomos_testkit::told::pipe(&announced);
        let mut plan = scripted_plan(&[Stage::Outstanding, Stage::Contract]);
        plan.jobs[1].after = after;
        let interrupted = Arc::new(AtomicI32::new(0));
        let done = std::thread::scope(|scope| {
            let running = scope.spawn(|| {
                executed(
                    &root,
                    &run,
                    &plan,
                    &environment,
                    false,
                    &|job| deadline::of_job(job.stage, "commit", &[], &deadline::Work::default()),
                    &interrupted,
                    &Output::kept(false).0,
                )
            });
            // A run that regressed fails the test rather than hang it: a
            // word not heard lets the stage go and ends the run.
            let _released = Released {
                wait: &wait,
                interrupted: &interrupted,
            };
            assert_ne!(
                atomos_testkit::told::told("outstanding's ID", &started, Timeout::Start).trim(),
                ""
            );
            if after.is_empty() {
                // Beside it: started while the other still runs, which
                // ends only once the test lets it go.
                assert_ne!(
                    atomos_testkit::told::told("contract's ID", &announced, Timeout::Start).trim(),
                    ""
                );
                std::fs::write(&wait, "").expect("written");
            } else {
                std::fs::write(&wait, "").expect("written");
                assert_ne!(
                    atomos_testkit::told::told("contract's ID", &announced, Timeout::Start).trim(),
                    ""
                );
            }
            running.join().expect("the run did not panic").expect("ran")
        });
        assert_eq!(outcomes(&done.done), ["passed", "passed"]);
        let events = std::fs::read_to_string(run.join("events.jsonl")).expect("read");
        let at = |what: &str, job: &str| {
            events
                .lines()
                .map(|line| atomos_json::from_str::<atomos_json::Value>(line).expect("JSON"))
                .position(|event| event["event"] == what && event["job"] == job)
                .unwrap_or_else(|| panic!("no {what} of {job}: {events}"))
        };
        assert_eq!(
            at("started", "contract/legacy") > at("ended", "outstanding/legacy"),
            !after.is_empty(),
            "{events}"
        );
    }
}

/// Verifies: REQ-CI-6094. Technique: decision table (the stage it starts
/// after failed, in a run that keeps going; with and without the order).
/// Oracle: specification -- a job never reads what a job it starts after
/// failed to make: it is not run; without the order it runs.
#[test]
fn a_job_after_a_stage_that_failed_is_not_run() {
    for (after, expected) in [
        (&[Stage::Contract][..], ["failed", "not run"]),
        (&[], ["failed", "failed"]),
    ] {
        let (_directory, root, run) = fixture();
        // Told to keep a case, every stage fails.
        let environment = [("ATOMOS_FIXTURE_KEEP".to_owned(), "cc 0a".to_owned())];
        let mut plan = scripted_plan(&[Stage::Contract, Stage::Outstanding]);
        plan.jobs[1].after = after;
        let done = executed(
            &root,
            &run,
            &plan,
            &environment,
            true,
            &|job| deadline::of_job(job.stage, "commit", &[], &deadline::Work::default()),
            &Arc::new(AtomicI32::new(0)),
            &Output::kept(false).0,
        )
        .expect("ran")
        .done;
        assert_eq!(outcomes(&done), expected, "{after:?}");
    }
}

/// Verifies: REQ-CI-6094. Technique: equivalence partitioning (a run
/// that holds no job of the stage a job starts after). Oracle:
/// specification -- a job never reads what an earlier run left in place of
/// what this run did not make: it is not run, and the run fails.
#[test]
fn a_job_after_a_stage_the_run_does_not_hold_is_not_run() {
    let (_directory, root, run) = fixture();
    let mut plan = scripted_plan(&[Stage::Outstanding]);
    plan.jobs[0].after = &[Stage::Effect];
    let ran = executed(
        &root,
        &run,
        &plan,
        &[],
        true,
        &|job| deadline::of_job(job.stage, "commit", &[], &deadline::Work::default()),
        &Arc::new(AtomicI32::new(0)),
        &Output::kept(false).0,
    )
    .expect("ran");
    assert_eq!(outcomes(&ran.done), ["not run"]);
    assert!(!ran.done[0].outcome.succeeded());
}

/// Verifies: REQ-CI-68. Technique: state-transition. Oracle: specification.
/// Two jobs of one run to their ends, one failed and one passed, the run
/// kept going. Decision 0200, in the route's form where nothing is drawn:
/// a step done is its check mark, its place and its name; a failed one its
/// place, its name and "failed after".
#[test]
fn the_route_shows_each_job_as_it_ended() {
    let (directory, root, run) = fixture();
    let (output, kept) = Output::kept(false);
    let done = held(
        &root,
        &run,
        &[Stage::Contract, Stage::Outstanding],
        &failing(directory.path(), false),
        true,
        &|job| deadline::of_job(job.stage, "commit", &[], &deadline::Work::default()),
        &Arc::new(AtomicI32::new(0)),
        &output,
    )
    .expect("ran")
    .done;
    assert_eq!(outcomes(&done), ["failed", "passed"]);
    let route = kept.status();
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
    let kept: Vec<atomos_json::Value> = events
        .lines()
        .map(|line| atomos_json::from_str(line).expect("a line of JSON"))
        .filter(|event: &atomos_json::Value| event["event"] == "kept")
        .collect();
    assert_eq!(kept.len(), 1, "{events}");
    assert_eq!(
        kept[0]["file"], "crates/a/tests/search.proptest-regressions",
        "{events}"
    );
    assert_eq!(kept[0]["cases"], atomos_json::json!([added]), "{events}");
    assert!(
        kept[0]["at"].as_f64().is_some_and(|at| at > 0.0),
        "{events}"
    );
}

/// Verifies: archreview-r104 R104-4 (ii) and §5d rule 51 -- a case a
/// failing property keeps in the run's own directory is named in the run's
/// record as the checkout's file's, and the checkout is not written.
/// Technique: state transition (a run whose test keeps a case). Oracle:
/// the run's events, and the checkout's files.
#[test]
fn a_case_kept_in_the_run_s_directory_is_named_and_the_checkout_left_alone() {
    let (_directory, root, run) = fixture();
    let added = "cc 0b # shrinks to x = 2";
    let environment = [
        ("ATOMOS_FIXTURE_KEEP_RUN".to_owned(), added.to_owned()),
        (
            atomos_ci::inputs::KEPT_CASES.to_owned(),
            run.join(atomos_ci::kept_cases::KEPT).display().to_string(),
        ),
    ];
    let done = ran(&root, &run, &[Stage::Contract], &environment, false).expect("ran");
    assert_eq!(outcomes(&done.done), ["failed"]);
    let events = std::fs::read_to_string(run.join("events.jsonl")).expect("read");
    let kept: Vec<atomos_json::Value> = events
        .lines()
        .map(|line| atomos_json::from_str(line).expect("a line of JSON"))
        .filter(|event: &atomos_json::Value| event["event"] == "kept")
        .collect();
    assert_eq!(kept.len(), 1, "{events}");
    assert_eq!(
        kept[0]["file"],
        "crates/a/tests/search.proptest-regressions"
    );
    assert_eq!(kept[0]["cases"], atomos_json::json!([added]), "{events}");
    let mut checkout: Vec<String> = std::fs::read_dir(&root)
        .expect("read")
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    checkout.sort();
    assert_eq!(checkout, ["ci"]);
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
    let unread: Vec<atomos_json::Value> = events
        .lines()
        .map(|line| atomos_json::from_str(line).expect("a line of JSON"))
        .filter(|event: &atomos_json::Value| event["event"] == "unread")
        .collect();
    assert_eq!(unread.len(), 1, "{events}");
    assert_eq!(
        unread[0]["place"],
        format!("crates: {}", atomos_error::said(&answer)).as_str(),
        "{events}"
    );
}

#[test]
fn the_effect_stage_s_programs_time_themselves_beside_its_log_which_ends_with_the_sums() {
    // Technique: equivalence partition -- the effect stage, another stage.
    // Oracle: archreview-r44 R44-6's addendum: every build and test the
    // effect stage runs keeps its timeline in the run's directory, summed
    // by phase in the stage's report.
    let (_directory, root, run) = fixture();
    let done = ran(&root, &run, &[Stage::Effect, Stage::Readme], &[], false).expect("ran");
    assert_eq!(outcomes(&done.done), ["passed", "passed"]);
    let timelines = run.join("effect-legacy.timelines");
    let logged = std::fs::read_to_string(run.join("effect-legacy.log")).expect("its log");
    assert_eq!(
        logged,
        // The driver's header of a stage of the script, then the script's.
        format!(
            "\n== effect\n== effect\ntimelines in {timelines}\ntimelines: 1 commands of 1 \
             tests timed in {timelines}, by phase -- said, never judged: start 2.5 s\n          \
             3.0 s  a_test: start 2.5 s\n",
            timelines = timelines.display()
        )
    );
    assert_eq!(
        std::fs::read_to_string(timelines.join("phases.tsv")).expect("its table"),
        "test\tphase\tseconds\na_test\tstart\t2.500\n"
    );
    assert_eq!(
        std::fs::read_to_string(run.join("readme-legacy.log")).expect("its log"),
        "\n== readme\n== readme\n",
        "another stage is named no directory"
    );
}

/// Whether the process `pid` still runs: neither gone nor a zombie, one
/// not yet reaped (`Z`) or being reaped (`X`, until the kernel lets its ID
/// go) -- which a reaper that waits for its orphans as they end, the
/// runner's stage, does at any moment.
fn alive(pid: &str) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|stat| {
        stat.rsplit_once(") ")
            .is_some_and(|(_, rest)| !rest.starts_with(['Z', 'X']))
    })
}

/// The members of the stage's group, said through the named pipe `group`
/// while the stage holds for the test's answer -- both alive, their IDs
/// theirs -- each followed by its pidfd whatever reaps it and takes its ID
/// since; then the stage is let go by a line on the pipe `go`.
fn members_held(group: &Path, go: &Path) -> Vec<Followed> {
    let said = atomos_testkit::told::told("the stage's group", group, Timeout::Answer);
    let members = said
        .split_whitespace()
        .map(|member| {
            let pid = member
                .parse()
                .unwrap_or_else(|_| panic!("a process's ID: {said:?}"));
            Followed::of(pid)
                .unwrap_or_else(|error| panic!("{member} followed: {}", atomos_error::said(&error)))
        })
        .collect::<Vec<Followed>>();
    // The stage holds the answer's pipe open itself, so that this
    // open finds its reader at once, or says it is gone.
    let answer = open(go, OFlags::WRONLY | OFlags::NONBLOCK, Mode::empty())
        .unwrap_or_else(|error| panic!("the stage's answer pipe: {}", atomos_error::said(&error)));
    std::io::Write::write_all(&mut std::fs::File::from(answer), b"go\n").expect("the stage let go");
    members
}

/// Until `log` has been read whole once from now, within
/// [`Timeout::Start`]: the run opens it for each look while the stage
/// runs, one look after another, so its third opening from now (the test
/// kit's `watched::Openings`, inotify's `IN_OPEN`) comes after a read that
/// was opened after the watch was set has closed: whatever was written to
/// the log before now, that read read.
fn read_twice(log: &Path) {
    let mut openings = atomos_testkit::watched::Openings::of(log);
    assert!(
        openings.reached(3, Timeout::Start.duration()),
        "the run did not read the stage's log whole within Timeout::Start"
    );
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
        // What the stage said is relayed by now: a look of the run's that
        // began after it said its ID -- its log read whole twice from here
        // -- read it. Then its log is changed under it.
        let log = run.join("outstanding-legacy.log");
        read_twice(&log);
        meanwhile(&log);
        if released {
            #[expect(
                clippy::disallowed_methods,
                reason = "debt (ci/pauses.tsv): the run's look at the changed log while the stage still runs, before the stage is let go; the event it should wait on instead: the run's own word of each look -- a look that finds no log opens nothing, so no watch of the file tells it -- which the run does not give yet"
            )]
            std::thread::sleep(Duration::from_millis(200));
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
        tree: "6fa85eb5".to_owned(),
        seconds: 0.1,
        result: "ok".to_owned(),
        name: "outstanding".to_owned(),
        processor: None,
        work: None,
        load: None,
    }];
    let bounds = Bounds::new(floor, Timeout::Start.duration());
    let rule =
        |job: &Job| deadline::deadline(&history, "commit", &COUNTED, job.stage.word(), bounds);
    let began = Instant::now();
    let go = PathBuf::from(format!("{}.go", group.display()));
    atomos_testkit::told::pipe(&group);
    atomos_testkit::told::pipe(&go);
    let (done, members) = std::thread::scope(|scope| {
        // Each member of its group, the leader and its deaf child, taken
        // while the stage holds.
        let members = scope.spawn(|| members_held(&group, &go));
        let done = held(
            &root,
            &run,
            &[Stage::Outstanding],
            &environment,
            false,
            &rule,
            &Arc::new(AtomicI32::new(0)),
            &Output::kept(false).0,
        )
        .expect("ran")
        .done;
        (done, members.join().expect("its members named"))
    });
    assert_eq!(members.len(), 2, "the leader and its deaf child");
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
    // past this look, ended with it -- each member's end on its pidfd,
    // never a look at the machine's processes.
    let looked = Instant::now() + Timeout::Answer.duration();
    for member in &members {
        assert!(
            member
                .ended_within(looked.saturating_duration_since(Instant::now()))
                .unwrap_or_else(|error| panic!("its end: {}", atomos_error::said(&error))),
            "a process of its group lived on past Timeout::Answer"
        );
    }
    // The run's events say the deadline it started with, and how it ended.
    let events = std::fs::read_to_string(run.join("events.jsonl")).expect("read");
    assert!(events.contains(r#""event":"started""#), "{events}");
    let deadline = format!(r#""deadline":{:?}"#, floor.as_secs_f64());
    assert!(events.contains(&deadline), "{events}");
    assert!(events.contains(r#""outcome":"overran""#), "{events}");
    assert!(events.contains(&named), "{events}");
}

/// A test job's judging as the run starts it, as `cargo xtask __verdict`
/// takes it (`atomos_ci::verdict::program`): it says what it was given and
/// writes the verdict `$ATOMOS_FIXTURE_VERDICT` beside the job's log -- by
/// default one that found nothing -- or, told so, writes none, fails, or
/// hangs, saying so through `judging` in the run's directory first: the
/// named pipe a test that waits for it made.
const VERDICT: &str = r#"#!/bin/bash
[ "$1" = __verdict ] && [ "$#" = 5 ] || exit 3
echo "judged by the fixture: $2 of $4 in $5 s"
written="$4/${2//\//-}.verdict.json"
case "$ATOMOS_FIXTURE_VERDICT" in
    hang) echo started > "$4/judging"; exec sleep 600 ;;
    killed) kill -KILL $$ ;;
    fail) exit 1 ;;
    none) exit 0 ;;
    '') printf '%s' '{"found":false,"quarantined":null,"failed":[],"foreign":[],"not_started":[]}' > "$written" ;;
    *) printf '%s' "$ATOMOS_FIXTURE_VERDICT" > "$written" ;;
esac
"#;

/// The run of the `coverage` stage -- of the shell script's stages, the
/// one that runs the workspace's tests and is judged -- its test `closes` failing as the
/// fixture's log says where it is `failing`, its judging told `verdict`,
/// each job held to `within` -- and the run asked to end, by SIGTERM, once
/// a judging that hangs has started, where it is to be `interrupted`.
fn coverage_judged(
    verdict: &str,
    failing: bool,
    within: Duration,
    interrupted: bool,
) -> (tempfile::TempDir, PathBuf, Vec<Done>) {
    let (directory, root, run) = fixture();
    let mut told = vec![("ATOMOS_FIXTURE_VERDICT".to_owned(), verdict.to_owned())];
    if failing {
        told.push((
            "ATOMOS_FIXTURE_TESTS".to_owned(),
            directory.path().join("window-01").display().to_string(),
        ));
    }
    let signal = Arc::new(AtomicI32::new(0));
    let asking = interrupted.then(|| {
        let (signal, judging) = (Arc::clone(&signal), run.join("judging"));
        std::fs::create_dir_all(&run).expect("made");
        atomos_testkit::told::pipe(&judging);
        std::thread::spawn(move || {
            let _ = atomos_testkit::told::told("the judging's start", &judging, Timeout::Start);
            signal.store(15, std::sync::atomic::Ordering::SeqCst);
        })
    });
    let deadline = |_: &Job| Deadline {
        within,
        basis: Basis::Floor,
    };
    let done = held(
        &root,
        &run,
        &[Stage::Coverage],
        &told,
        false,
        &deadline,
        &signal,
        &Output::kept(false).0,
    )
    .expect("ran")
    .done;
    if let Some(asking) = asking {
        asking.join().expect("asked");
    }
    (directory, run, done)
}

/// Verifies: REQ-CI-603, REQ-CI-622. Technique: scenario -- a test job
/// whose judging writes a judgement of a test in quarantine. Oracle: 0259 §9
/// and archreview-r48 R48-6 -- the job comes out as its judgement makes
/// it, the run's events hold no record of a test (02-testrecord's), and
/// what the judging said follows the stage's own lines in the job's log,
/// given the run's directory and a quarter of the job's deadline.
#[test]
fn a_test_job_comes_out_as_its_judging_says() {
    use atomos_ci::verdict::program::Judgement;
    let judgement = Judgement {
        found: true,
        quarantined: Some(vec![
            "atomos-files window closes: failed 2 of 5 runs".to_owned(),
        ]),
        failed: Vec::new(),
        foreign: Vec::new(),
        not_started: Vec::new(),
    };
    let within = Timeout::Start.duration();
    let (_directory, run, done) = coverage_judged(
        &atomos_json::to_string(&judgement).expect("said"),
        true,
        within,
        false,
    );
    assert_eq!(
        done[0].outcome,
        Outcome::Quarantined {
            tests: vec!["atomos-files window closes: failed 2 of 5 runs".to_owned()],
            skips: Vec::new(),
        }
    );
    let events = std::fs::read_to_string(run.join("events.jsonl")).expect("read");
    // Between its opening and its closing, the job's start and end alone.
    let kinds: Vec<String> = events
        .lines()
        .map(|line| {
            let event: atomos_json::Value = atomos_json::from_str(line).expect("a line of JSON");
            event["event"].as_str().unwrap_or_default().to_owned()
        })
        .collect();
    assert_eq!(kinds, ["opened", "started", "ended", "closed"], "{events}");
    let log = std::fs::read_to_string(run.join("coverage-legacy.log")).expect("read");
    let share = format!("{:.3}", (within / 4).as_secs_f64());
    assert!(
        log.contains(&format!(
            "judged by the fixture: coverage/legacy of {} in {share} s",
            run.display()
        )),
        "{log}"
    );
}

/// Verifies: REQ-CI-801. Technique: scenario -- a failed test job whose
/// judging found one of its reds the base's. Oracle: the rule that a red
/// of the base is said and counted and never makes a job green -- the job
/// comes out as its program failed, the judgement's red carried beside it
/// for the run's summary.
#[test]
fn a_red_of_the_base_is_carried_beside_its_failed_job() {
    use atomos_ci::verdict::program::Judgement;
    let said =
        "atomos-files window closes: failed 5 of 5 runs here (a.log); on the base 1fe225bebb \
                it failed 5 of 5 runs of the same cause (b.log)"
            .to_owned();
    let judgement = Judgement {
        found: true,
        quarantined: None,
        failed: Vec::new(),
        foreign: vec![said.clone()],
        not_started: Vec::new(),
    };
    let (_directory, _run, done) = coverage_judged(
        &atomos_json::to_string(&judgement).expect("said"),
        true,
        Timeout::Start.duration(),
        false,
    );
    assert_eq!(
        done[0].outcome,
        Outcome::Failed("it ended with status 1".to_owned())
    );
    assert_eq!(done[0].foreign, [said]);
    assert_eq!(done[0].not_started, Vec::<String>::new());
}

/// Verifies: REQ-CI-6193. Technique: scenario -- a failed test job whose
/// judging found two of its programs never started, one of them of no
/// package the log said. Oracle: the requirement -- each is carried
/// beside the failed job, by its package and its program, for the run's
/// summary, and the job comes out as its program failed.
#[test]
fn a_program_the_run_never_started_is_carried_beside_its_failed_job() {
    use atomos_ci::verdict::program::{Failed, Judgement};
    let judgement = Judgement {
        found: true,
        quarantined: None,
        failed: Vec::new(),
        foreign: Vec::new(),
        not_started: vec![
            Failed {
                krate: Some("atomos-etcd".to_owned()),
                program: "model".to_owned(),
                test: None,
                unrepeated: None,
            },
            Failed {
                krate: None,
                program: "/w/deps/oracle-04".to_owned(),
                test: None,
                unrepeated: None,
            },
        ],
    };
    let (_directory, _run, done) = coverage_judged(
        &atomos_json::to_string(&judgement).expect("said"),
        true,
        Timeout::Start.duration(),
        false,
    );
    assert_eq!(
        done[0].outcome,
        Outcome::Failed("it ended with status 1".to_owned())
    );
    assert_eq!(
        done[0].not_started,
        ["atomos-etcd model", "- /w/deps/oracle-04"]
    );
    assert_eq!(done[0].foreign, Vec::<String>::new());
}

/// Verifies: REQ-CI-622. Technique: decision table of the judging's end
/// -- a verdict that does not read, one without a field of its own (no
/// compatibility before 1.0: every judgement is written whole), a judging that fails after a job that
/// failed and after one that passed, one a signal the driver did not send
/// ends, one that hangs past the job's deadline, one the run asks to end.
/// Oracle: decision 0200 and 0259 §9 -- a judging that fails or wrote
/// nothing fails its job, saying why beside the job's own failure; the
/// judging is held to the job's deadline, as every program of a job is; a
/// judging the driver ended leaves the job as its program came out.
#[test]
fn a_judging_that_fails_fails_its_job_held_to_its_deadline() {
    let within = Timeout::Start.duration();
    let failed = |why: &str| {
        Outcome::Failed(format!(
            "it ended with status 1; its tests' judging failed: {why}"
        ))
    };
    let (_directory, run, done) = coverage_judged("none", true, within, false);
    assert_eq!(
        done[0].outcome,
        failed(&format!(
            "its judgement, {}, does not read: No such file or directory (os error 2)",
            run.join("coverage-legacy.verdict.json").display()
        ))
    );
    // A judgement written that is no JSON: refused as its reader says.
    let (_directory, run, done) = coverage_judged("[", true, within, false);
    assert_eq!(
        done[0].outcome,
        failed(&format!(
            "its judgement, {}, does not read: EOF while parsing a list at line 1 column 1",
            run.join("coverage-legacy.verdict.json").display()
        ))
    );
    let (_directory, run, done) = coverage_judged(
        r#"{"found":false,"quarantined":null,"failed":[]}"#,
        true,
        within,
        false,
    );
    assert_eq!(
        done[0].outcome,
        failed(&format!(
            "its judgement, {}, does not read: missing field `foreign` at line 1 column 46",
            run.join("coverage-legacy.verdict.json").display()
        ))
    );
    let (_directory, _run, done) = coverage_judged("fail", true, within, false);
    assert_eq!(done[0].outcome, failed("it ended with status 1"));
    // A job that passed, its judging failing: failed all the same.
    let (_directory, _run, done) = coverage_judged("fail", false, within, false);
    assert_eq!(
        done[0].outcome,
        Outcome::Failed("its tests' judging failed: it ended with status 1".to_owned())
    );
    // A judging past what is left of the job's deadline: the job overran,
    // ended as it judged.
    let (_directory, run, done) = coverage_judged("hang", true, Timeout::Answer.duration(), false);
    assert_eq!(done[0].outcome.word(), "overran", "{:?}", done[0].outcome);
    let log = std::fs::read_to_string(run.join("coverage-legacy.log")).expect("read");
    assert!(log.contains("judged by the fixture"), "{log}");
    // A judging a signal the driver did not send ended fails its job.
    let (_directory, _run, done) = coverage_judged("killed", true, within, false);
    assert_eq!(
        done[0].outcome,
        failed("it was ended by signal 9, which the driver did not send")
    );
    // A run asked to end as it judges: the judging ended, the job as its
    // program came out, its tests unjudged.
    let (_directory, run, done) = coverage_judged("hang", true, within, true);
    assert_eq!(
        done[0].outcome,
        Outcome::Failed("it ended with status 1".to_owned())
    );
    assert!(run.join("judging").exists());
}

/// Verifies: REQ-CI-604. Technique: scenario -- two jobs that fail, a
/// third that passes, in a run asked to keep going. Oracle:
/// archreview-r27 point 5 -- no failure ends another job, and each is its
/// own failure.
#[test]
fn a_run_that_keeps_going_ends_with_every_failure_it_met() {
    let (directory, root, run) = fixture();
    let told = [
        ("ATOMOS_FIXTURE_FAIL".to_owned(), "1".to_owned()),
        (
            "ATOMOS_FIXTURE_MARK".to_owned(),
            directory.path().join("failed").display().to_string(),
        ),
        (
            "ATOMOS_FIXTURE_TESTS".to_owned(),
            directory.path().join("window-01").display().to_string(),
        ),
    ];
    let done = ran(
        &root,
        &run,
        &[Stage::Contract, Stage::Outstanding, Stage::Coverage],
        &told,
        true,
    )
    .expect("ran")
    .done;
    let mut came = outcomes(&done);
    came.sort_unstable();
    assert_eq!(came, ["failed", "failed", "passed"]);
    assert_eq!(
        done.iter()
            .filter(|done| done.outcome.failure().is_some())
            .count(),
        2
    );
}

/// What [`a_fixture_s_red_is_the_test_s_to_read_and_its_job_s_log_holds_its_pass`]
/// starts its child with: the run of a failing fixture, in the child, its
/// display's kept text written to the file this names.
const KEEPING: &str = "ATOMOS_CI_TEST_KEEPING";

/// The verdict a test job's judging reaches over `log`, the job's log
/// whole, as `cargo xtask __verdict` reaches it (`verdict::judged`): no row
/// of a quarantine, no base, nothing recorded to run again.
fn verdict_over(log: &str) -> atomos_ci::verdict::Verdict {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let path = directory.path().join("coverage-legacy.log");
    std::fs::write(&path, log).expect("written");
    atomos_ci::verdict::judged(&atomos_ci::verdict::Judging {
        log: &path,
        run: directory.path(),
        root: directory.path(),
        today: atomos_ci::verdict::today(),
        stop: Arc::new(atomos_syscall_process::supervision::Stop::new()),
        until: Instant::now(),
        entries: Vec::new(),
        job: "coverage/legacy",
        base: None,
    })
}

/// Verifies: REQ-CI-6115, REQ-CI-653. Technique: scenario -- the fixture's
/// `coverage` stage failing its test `closes`, run in a child of the test's
/// own as a job's test program runs, its standard streams read as the
/// job's log holds them. Oracle: archreview-r69 R69-7, by the verdict's own
/// reading of a log (`verdict::judged`): the fixture's red stands in what
/// the test kept, where the verdict reads the failed test `closes` of the
/// fixture's program; and the job's log of the test that ran it holds the
/// test's pass alone -- the verdict over it names no failed test, no failed
/// program and no finding.
#[test]
fn a_fixture_s_red_is_the_test_s_to_read_and_its_job_s_log_holds_its_pass() {
    const NAME: &str = "a_fixture_s_red_is_the_test_s_to_read_and_its_job_s_log_holds_its_pass";
    if let Some(into) = std::env::var_os(KEEPING) {
        let (directory, root, run) = fixture();
        let (output, kept) = Output::kept(false);
        let told = [(
            "ATOMOS_FIXTURE_TESTS".to_owned(),
            directory.path().join("window-01").display().to_string(),
        )];
        let done = held(
            &root,
            &run,
            &[Stage::Coverage],
            &told,
            false,
            &|_: &Job| Deadline {
                within: Timeout::Start.duration(),
                basis: Basis::Floor,
            },
            &Arc::new(AtomicI32::new(0)),
            &output,
        )
        .expect("ran")
        .done;
        assert_eq!(outcomes(&done), ["failed"]);
        std::fs::write(into, kept.status()).expect("written");
        return;
    }
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let into = directory.path().join("kept");
    let program = std::env::current_exe().expect("this test");
    let said = atomos_testkit::run::test_output(NAME, KEEPING, &into, Timeout::Start)
        .expect("the child ran");
    // The job's log of this test program, as the runner writes it: the
    // program named, then what it said on both its streams.
    let log = format!(
        "     Running {}\n{}{}",
        program.display(),
        String::from_utf8_lossy(&said.stdout),
        String::from_utf8_lossy(&said.stderr)
    );
    assert!(said.status.success(), "{log}");
    let kept = std::fs::read_to_string(&into).expect("the child kept what was said");
    // The fixture's red, the test's to read.
    assert!(kept.contains("test closes ... FAILED\n"), "{kept}");
    let fixture = verdict_over(&kept);
    let failed: Vec<(Option<String>, String, Option<String>)> = fixture
        .failed()
        .into_iter()
        .map(|failed| (failed.krate, failed.program, failed.test))
        .collect();
    assert_eq!(failed.len(), 1, "{kept}");
    assert!(failed[0].1.ends_with("/window-01"), "{failed:?}");
    assert_eq!(failed[0].2.as_deref(), Some("closes"), "{failed:?}");
    // The job's log: this test passed, and nothing failed.
    let read = atomos_ci::verdict::log::read(&log);
    assert!(
        read.tests
            .iter()
            .any(|test| test.name == NAME && test.came == atomos_ci::verdict::log::Came::Passed),
        "{log}"
    );
    assert!(
        read.tests
            .iter()
            .all(|test| test.came == atomos_ci::verdict::log::Came::Passed),
        "{log}"
    );
    assert!(read.failed.is_empty(), "{log}");
    assert!(read.findings.is_empty(), "{log}");
    let job = verdict_over(&log);
    assert!(job.failed().is_empty(), "{log}");
    assert!(!job.found, "{log}");
}

/// Verifies: REQ-CI-377, REQ-CI-6144. Technique: partition, boundary.
/// Oracle: specification. Partition of the names -- a run's, and each
/// way one is not, `<seconds>-<process>` among them -- and boundary of the order: two runs of one second, the later's
/// process ID wrapped past `pid_max`, which is the newer by the clock.
#[test]
fn the_newest_runs_are_kept_and_nothing_else_is_touched() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let runs = directory.path().join("ci");
    assert_eq!(
        pruned(&runs, 2, 0).expect("nothing to prune"),
        Pruned::default()
    );
    for name in [
        "1797800000.000000100-4194303",
        "1797800000.000000200-7",
        "1797800100.000000000-3",
        "1797900000.999999999-1",
    ] {
        std::fs::create_dir_all(runs.join(name)).expect("made");
        std::fs::write(runs.join(name).join("events.jsonl"), "").expect("written");
    }
    // Not a run's: kept whatever their age, and named.
    let others = [
        "-1",
        "1.000000000-1",
        "12-x",
        "1797700000-1",
        "1797700000.5-1",
        "notes",
    ];
    for name in others {
        std::fs::create_dir_all(runs.join(name)).expect("made");
    }
    // A file named as a run is no run's either.
    std::fs::remove_dir(runs.join("1.000000000-1")).expect("removed");
    std::fs::write(runs.join("1.000000000-1"), "a file").expect("written");
    let named =
        |names: &[&str]| -> Vec<PathBuf> { names.iter().map(|name| runs.join(name)).collect() };
    assert_eq!(
        pruned(&runs, 3, 0).expect("pruned"),
        Pruned {
            removed: named(&["1797800000.000000100-4194303"]),
            unnamed: named(&others),
        }
    );
    assert_eq!(
        pruned(&runs, 2, 0).expect("pruned").removed,
        named(&["1797800000.000000200-7"])
    );
    let mut left: Vec<String> = std::fs::read_dir(&runs)
        .expect("read")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    left.sort();
    let mut kept = others.to_vec();
    kept.extend(["1797800100.000000000-3", "1797900000.999999999-1"]);
    kept.sort_unstable();
    assert_eq!(left, kept);
    assert_eq!(
        pruned(&runs, 2, 0).expect("pruned again").removed,
        Vec::<PathBuf>::new()
    );
    // A directory that cannot be read is said.
    assert!(pruned(&runs.join("1.000000000-1"), 2, 0).is_err());
}
