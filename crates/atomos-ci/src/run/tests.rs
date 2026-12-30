// SPDX-License-Identifier: Apache-2.0

//! The tests of the run: its jobs started, supervised, ended and said.

use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicI32;
use std::time::{Duration, Instant, SystemTime};

use atomos_conformance::Set;
use atomos_output::Output;
use atomos_testkit::timeout::Timeout;

use super::{
    Done, Name, Outcome, Overrun, Places, SAID, Setting, Slot, Supervised, closed, divided,
    ended, event, judging, let_go, outcome_of, placed, places, program, pruned, relay, start,
};
use crate::allotment::{Allotment, Tokens};
use crate::deadline::{Basis, Deadline};
use crate::job_places::SHARED_MEMORY;
use crate::machine::Machine;
use crate::model::{Stage, Tier};
use crate::plan::{CLIPPY_PANICS, GIB, Job, Need, TESTS, Work, need_of};
use crate::process::{Exit, Program, Waited};

/// The deadline of a job the tests of how jobs start give every job:
/// a build's, which none of them reaches.
const BUILT: Deadline = Deadline {
    within: Timeout::Build.duration(),
    basis: Basis::Floor,
};

/// Verifies: REQ-CI-663, REQ-CI-666, REQ-CI-6111, REQ-CI-774.
/// Technique: partition of the jobs by how their tests share the
/// machine and where they build. Oracle:
/// specification -- a harness on threads of its own is told the cores
/// the allotment counts it for in `RUST_TEST_THREADS`, the test
/// programs' build is handed `target/tests` as `CARGO_TARGET_DIR`, and
/// clippy's pass over the protocol code `target/clippy-panics`, every
/// other job -- clippy's passes of the script among them -- keeps what
/// the run's environment says of both, and
/// every job is told it draws on the run's jobserver
/// (`ATOMOS_CI_JOBSERVER`).
#[test]
fn a_job_is_told_its_threads_and_the_test_programs_their_directory() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let root = directory.path();
    std::fs::create_dir_all(root.join("ci")).expect("made");
    std::fs::write(
        root.join("ci/legacy.sh"),
        "printf '%s|%s|%s\\n' \"$RUST_TEST_THREADS\" \"$CARGO_TARGET_DIR\" \"$ATOMOS_CI_JOBSERVER\"\n",
    )
    .expect("written");
    let jobserver = jobserver::Client::new(4).expect("a jobserver");
    let (output, _kept) = Output::kept(false);
    let opening = opening();
    let environment = [
        ("RUST_TEST_THREADS".to_owned(), "the run's".to_owned()),
        ("CARGO_TARGET_DIR".to_owned(), "the run's".to_owned()),
    ];
    let setting = Setting {
        root,
        driver: Path::new("/bin/false"),
        directory: root,
        environment: &environment,
        jobserver: &jobserver,
        output: &output,
        interrupted: &Arc::new(AtomicI32::new(0)),
        keep_going: false,
        deadline: &|_| BUILT,
        opening: &opening,
        record: None,
        sysroot: None,
        repeat_via: None,
    };
    let machine = Machine {
        cores: 64,
        memory: 128 * GIB,
        key: String::new(),
    };
    let allotment = Allotment::new(machine.cores, machine.memory);
    let tests = root.join(TESTS).display().to_string();
    let panics = root.join(CLIPPY_PANICS).display().to_string();
    let the_runs = "the run's|the run's|environment".to_owned();
    let planned = |stage, said| (stage, need_of(stage, Tier::Feature, &machine), said);
    for (stage, need, said) in [
        planned(Stage::Coverage, "16|the run's|environment".to_owned()),
        planned(Stage::Affected, format!("the run's|{tests}|environment")),
        planned(Stage::Docbuild, the_runs.clone()),
        planned(Stage::Clippy, the_runs),
        (
            Stage::Clippy,
            crate::plan::WAYLAND_PANICS_NEED,
            format!("the run's|{panics}|environment"),
        ),
    ] {
        let job = Job {
            stage,
            name: "legacy",
            work: Work::Legacy {
                arguments: Vec::new(),
            },
            need,
            why: String::new(),
            handed: &[],
        };
        let mut slot = super::slots(
            &crate::plan::Plan {
                tier: Tier::Feature,
                kept: None,
                strict: false,
                whole: false,
                machine: machine.clone(),
                jobs: vec![job.clone()],
                left_out: Vec::new(),
                inputs: crate::inputs::Inputs::default(),
                keep_going: false,
                part: None,
            },
            &setting,
        )
        .remove(0);
        slot.judging = None;
        let mut started =
            start(&job, &mut slot, &setting, allotment.counted(&job.need)).expect("started");
        assert!(matches!(
            started
                .wait(Timeout::Build.duration(), None)
                .expect("waited"),
            Waited::Exited(Exit::Code(0))
        ));
        assert_eq!(
            std::fs::read_to_string(&slot.log).expect("its log"),
            format!("\n== {}\n{said}\n", stage.word()),
            "{stage}, {:?}",
            need.build
        );
    }
}

/// The places of a test job of `stage` that said `said`, let go of:
/// its temporary directory, its home and its shallow directory, as it
/// said them, the temporary one named short and the shallow one in
/// [`SHARED_MEMORY`], its owner's to list and any user's to pass; the
/// paths of the shallow directory and of the places, for the caller to
/// find gone.
fn held_in_its_places(said: &str, places: Places, stage: Stage) -> [PathBuf; 2] {
    use std::os::unix::fs::PermissionsExt as _;

    let below = places.path().display().to_string();
    let shallow = places.shallow.path().to_owned();
    assert_eq!(
        said,
        format!("{below}/t|{below}/h|there|{}\n", shallow.display()),
        "{stage}"
    );
    assert_eq!(shallow.parent(), Some(Path::new(SHARED_MEMORY)));
    let mode = std::fs::metadata(&shallow)
        .expect("there")
        .permissions()
        .mode();
    assert_eq!(mode & 0o7777, 0o711, "{mode:o}");
    // Named short: the job's temporary directory ten bytes below the
    // run's (`/cXXXXXX/t`), of a socket address's 107.
    let run_s = places
        .path()
        .parent()
        .expect("the run's temporary directory");
    assert_eq!(
        format!("{below}/t").len(),
        run_s.as_os_str().len() + 10,
        "{stage}"
    );
    let own = places.path().to_owned();
    drop(places);
    [shallow, own]
}

/// Verifies: REQ-CI-773; archreview-r104 R104-4, CONTRIBUTING §5d rule
/// 31. Technique: partition of the jobs by whether they run tests.
/// Oracle: specification -- a test job is told a temporary directory
/// and a home of its own, and a directory of its own in `/dev/shm` for
/// its tests' sockets, its owner's to list and any user's to pass,
/// which are there while it runs, apart from another test job's and
/// the run's, and gone once its places are let go of; a job that runs
/// no tests keeps the run's.
#[test]
fn each_test_job_runs_in_places_of_its_own() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let root = directory.path();
    std::fs::create_dir_all(root.join("ci")).expect("made");
    std::fs::write(
        root.join("ci/legacy.sh"),
        "if [ -d \"$TMPDIR\" ] && [ -d \"$HOME\" ]; then there=there; else there=not; fi\n\
         printf '%s|%s|%s|%s\\n' \"$TMPDIR\" \"$HOME\" \"$there\" \
         \"${ATOMOS_TEST_SHALLOW-none}\"\n",
    )
    .expect("written");
    let jobserver = jobserver::Client::new(4).expect("a jobserver");
    let (output, _kept) = Output::kept(false);
    let opening = opening();
    let environment = [
        ("TMPDIR".to_owned(), "the run's".to_owned()),
        ("HOME".to_owned(), "the run's".to_owned()),
    ];
    let setting = Setting {
        root,
        driver: Path::new("/bin/false"),
        directory: root,
        environment: &environment,
        jobserver: &jobserver,
        output: &output,
        interrupted: &Arc::new(AtomicI32::new(0)),
        keep_going: false,
        deadline: &|_| BUILT,
        opening: &opening,
        record: None,
        sysroot: None,
        repeat_via: None,
    };
    let machine = Machine {
        cores: 64,
        memory: 128 * GIB,
        key: String::new(),
    };
    let allotment = Allotment::new(machine.cores, machine.memory);
    let mut seen = Vec::new();
    for stage in [Stage::Affected, Stage::Coverage, Stage::Docbuild] {
        let job = Job {
            stage,
            name: "legacy",
            work: Work::Legacy {
                arguments: Vec::new(),
            },
            need: need_of(stage, Tier::Feature, &machine),
            why: String::new(),
            handed: &[],
        };
        let mut slot = super::slots(
            &crate::plan::Plan {
                tier: Tier::Feature,
                kept: None,
                strict: false,
                whole: false,
                machine: machine.clone(),
                jobs: vec![job.clone()],
                left_out: Vec::new(),
                inputs: crate::inputs::Inputs::default(),
                keep_going: false,
                part: None,
            },
            &setting,
        )
        .remove(0);
        slot.judging = None;
        let mut started =
            start(&job, &mut slot, &setting, allotment.counted(&job.need)).expect("started");
        assert!(matches!(
            started
                .wait(Timeout::Build.duration(), None)
                .expect("waited"),
            Waited::Exited(Exit::Code(0))
        ));
        let logged = std::fs::read_to_string(&slot.log).expect("its log");
        let said = (logged.strip_prefix(&format!("\n== {}\n", stage.word()))).expect("headed");
        if let Some(places) = slot.places.take() {
            seen.extend(held_in_its_places(said, places, stage));
        } else {
            assert_eq!(stage, Stage::Docbuild);
            // The run's own, where a driver above this test named one.
            let run_s = std::env::var(crate::inputs::SHALLOW);
            assert_eq!(
                said,
                format!(
                    "the run's|the run's|not|{}\n",
                    run_s.as_deref().unwrap_or("none")
                )
            );
        }
    }
    assert_eq!(seen.len(), 4);
    assert_ne!(seen[0], seen[2], "each test job's own");
    let gone = seen.iter().all(|places| !places.exists());
    assert!(gone, "gone with the job");
}

/// Verifies: REQ-CI-773. Technique: partition of where the run keeps
/// its toolchain -- named, in its home, nowhere said. Oracle:
/// specification -- a home of its own moves no toolchain: `CARGO_HOME`
/// and `RUSTUP_HOME` stay where the run's variables or its home put
/// them, and the XDG base directories lie in the job's home.
#[test]
fn a_home_of_its_own_keeps_the_run_s_toolchain() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let below = directory.path().display().to_string();
    let log = directory.path().join("said");
    let shown = |variable: &dyn Fn(&str) -> Option<std::ffi::OsString>| {
        let program = Program::new("sh")
            .args([
                "-c",
                "printf '%s|%s|%s|%s|%s' \"$TMPDIR\" \"$HOME\" \"$XDG_STATE_HOME\" \
                 \"${CARGO_HOME-none}\" \"${RUSTUP_HOME-none}\"",
            ])
            .env_remove("CARGO_HOME")
            .env_remove("RUSTUP_HOME");
        let file = File::create(&log).expect("a log");
        let mut started = placed(program, directory.path(), variable)
            .start(&file, None)
            .expect("started");
        assert!(matches!(
            started
                .wait(Timeout::Build.duration(), None)
                .expect("waited"),
            Waited::Exited(Exit::Code(0))
        ));
        std::fs::read_to_string(&log).expect("said")
    };
    let home = format!("{below}/t|{below}/h|{below}/h/.local/state");
    assert_eq!(
        shown(&|name| match name {
            "HOME" => Some("/the/run".into()),
            "RUSTUP_HOME" => Some("/kept".into()),
            _ => None,
        }),
        format!("{home}|/the/run/.cargo|/kept")
    );
    assert_eq!(shown(&|_| None), format!("{home}|none|none"));
    assert!(
        places(&need_of(
            Stage::Docbuild,
            Tier::Feature,
            &Machine {
                cores: 8,
                memory: 16 * GIB,
                key: String::new(),
            }
        ))
        .expect("looked")
        .is_none()
    );
}

#[test]
fn a_stage_s_status_is_its_outcome() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let skips = directory.path().join("skips");
    assert_eq!(
        outcome_of(Exit::Code(0), Some(&skips), false),
        Outcome::Passed
    );
    assert_eq!(
        outcome_of(Exit::Code(2), Some(&skips), false),
        Outcome::Skipped(Vec::new())
    );
    std::fs::write(&skips, "no vale\n\nno dot\n").expect("written");
    assert_eq!(
        outcome_of(Exit::Code(2), Some(&skips), false),
        Outcome::Skipped(vec!["no vale".to_owned(), "no dot".to_owned()])
    );
    assert_eq!(
        outcome_of(Exit::Code(1), Some(Path::new("/none")), false),
        Outcome::Failed("it ended with status 1".to_owned())
    );
    // cargo knows no skip: its status 2 is a failure like any other.
    assert_eq!(
        outcome_of(Exit::Code(2), None, false),
        Outcome::Failed("it ended with status 2".to_owned())
    );
    for outcome in [
        Outcome::Passed,
        Outcome::Skipped(Vec::new()),
        Outcome::Failed(String::new()),
        Outcome::Cancelled,
        Outcome::NotRun,
    ] {
        assert_ne!(outcome.word(), "");
    }
}

#[test]
fn a_job_is_cancelled_only_where_the_driver_ended_it() {
    let skips = Some(Path::new("/none"));
    // Ended by the driver: whatever it ended with but a pass.
    for exit in [
        Exit::Signal(15),
        Exit::Signal(9),
        Exit::Code(143),
        Exit::Code(2),
    ] {
        assert_eq!(
            outcome_of(exit, skips, true),
            Outcome::Cancelled,
            "{exit:?}"
        );
    }
    assert_eq!(outcome_of(Exit::Code(0), skips, true), Outcome::Passed);
    // Ended by a signal the driver did not send: the kernel's OOM
    // killer, a person's kill, a stray TERM -- a failure.
    for signal in [9, 15, 11] {
        assert_eq!(
            outcome_of(Exit::Signal(signal), skips, false),
            Outcome::Failed(format!(
                "it was ended by signal {signal}, which the driver did not send"
            ))
        );
    }
}

/// Verifies: REQ-CI-68. Technique: partition. Oracle: specification.
/// How a job comes out, one representative of each. Decision 0200: a job
/// did its work where it passed, skips said or not, and where only tests
/// in quarantine failed (decision 0259 §9); a failure, an overrun and
/// the driver's own end of it are each no success.
#[test]
fn a_job_succeeded_where_it_passed_and_by_no_other_end() {
    let overrun = Overrun {
        deadline: Deadline {
            within: Duration::from_mins(15),
            basis: Basis::Floor,
        },
        ran: Duration::from_secs(902),
        log: PathBuf::from("/run/clippy-legacy.log"),
    };
    for (outcome, succeeded) in [
        (Outcome::Passed, true),
        (Outcome::Skipped(vec!["no vale".to_owned()]), true),
        (
            Outcome::Quarantined {
                tests: vec!["a::flaky".to_owned()],
                skips: Vec::new(),
            },
            true,
        ),
        (Outcome::Failed("it ended with status 1".to_owned()), false),
        (Outcome::Overran(overrun), false),
        (Outcome::Cancelled, false),
        (Outcome::NotRun, false),
    ] {
        assert_eq!(outcome.succeeded(), succeeded, "{outcome:?}");
    }
}

// Requirement: the work a job of the driver's own said in its slot is
// read as it ends (roadmap M0.440), and what is no count is none, which
// judges its time by nothing. Technique: partition of the slot's file
// (a count as the job writes it, nought, none there, empty, a word, a
// negative). Oracle: the form the job writes (crate::task's
// `work_said`): a whole number and a line end.
#[test]
fn a_job_s_work_is_read_from_its_slot() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let file = directory.path().join("commit-messages.work");
    assert_eq!(super::worked(&file), None);
    for (said, read) in [
        ("40\n", Some(40)),
        ("0\n", Some(0)),
        ("", None),
        ("many\n", None),
        ("-1\n", None),
    ] {
        std::fs::write(&file, said).expect("written");
        assert_eq!(super::worked(&file), read, "{said:?}");
    }
}

// Requirement: a failed job of the driver's own is named in the summary
// by what it said of why, as a thread of the driver's was (decision
// 0154; review finding 8 of 2026-12-23). Technique: partitions by the
// job's work (the driver's own, the shell script's), by its outcome,
// and by its log (a reason last, nothing). Oracle: the log's last line.
#[test]
fn a_failed_job_of_the_driver_s_own_is_said_with_its_own_reason() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let log = directory.path().join("lint-rules.log");
    std::fs::write(
        &log,
        "  FAIL  a finding\nerror: 1 finding(s) of the repository's rules\n",
    )
    .expect("written");
    let failed = || Outcome::Failed("it ended with status 1".to_owned());
    let reasoned = Outcome::Failed(
        "it ended with status 1: 1 finding(s) of the repository's rules".to_owned(),
    );
    assert_eq!(
        super::reasoned(failed(), &Work::Rules(Set::Lint), &log),
        reasoned
    );
    assert_eq!(super::reasoned(failed(), &Work::Replay, &log), reasoned);
    // The shell script's stage says its own in its log, above.
    let legacy = Work::Legacy {
        arguments: Vec::new(),
    };
    assert_eq!(super::reasoned(failed(), &legacy, &log), failed());
    // A log that says nothing, and an outcome that is no failure.
    let silent = directory.path().join("silent.log");
    std::fs::write(&silent, "").expect("written");
    assert_eq!(
        super::reasoned(failed(), &Work::Rules(Set::Lint), &silent),
        failed()
    );
    assert_eq!(
        super::reasoned(Outcome::Passed, &Work::Rules(Set::Lint), &log),
        Outcome::Passed
    );
}

// Requirement: each job's processor time is kept beside its wall time
// (CONTRIBUTING §5d rule 45, decision 0279 section 4): what its
// program spent, read as the job is reaped. Technique: state transition
// (running, ended and accounted). Oracle: getrusage(2)'s definition --
// the work of a loop is processor time, and no more than its processes
// could spend in the time it ran on the processors it had.
#[test]
fn a_job_that_ended_is_accounted_its_processor_time() {
    let jobserver = jobserver::Client::new(1).expect("a jobserver");
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let log = directory.path().join("lint-legacy.log");
    let file = std::fs::File::create(&log).expect("made");
    // Before it starts, so that the time it ran is no less than its own.
    let began = Instant::now();
    let started = Program::new("/bin/sh")
        .args([
            "-c",
            "i=0; while [ $i -lt 400000 ]; do i=$((i + 1)); done; exit 0",
        ])
        .start(&file, None)
        .expect("started");
    let mut slot = Slot {
        skips: log.with_extension("skips"),
        division: log.with_extension("division"),
        work: log.with_extension("work"),
        log,
        running: Some(Supervised {
            started,
            tokens: Tokens::default(),
            began,
            at: SystemTime::now(),
            deadline: Deadline {
                within: Timeout::Build.duration(),
                basis: Basis::Floor,
            },
            within: Timeout::Build.duration(),
            unjudged: None,
        }),
        done: None,
        relayed: 0,
        judging: None,
        verdict: PathBuf::from("/run/lint-legacy.verdict.json"),
        places: None,
        steps: None,
    };
    let bound = Instant::now() + Timeout::Build.duration();
    let done = loop {
        if let Some(done) =
            ended(&Work::Rules(Set::Lint), &mut slot, false, &jobserver).expect("looked")
        {
            break done;
        }
        assert!(Instant::now() < bound, "it never ended");
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the job's end looked for every 10 ms; the event it should wait on instead: its program's end, its pidfd readable, polled with the bound left"
        )]
        std::thread::sleep(Duration::from_millis(10));
    };
    assert_eq!(done.outcome, Outcome::Passed);
    let spent = done.processor.expect("accounted");
    let (_, took) = done.ran.expect("it ran");
    assert!(spent >= Duration::from_millis(100), "{spent:?}");
    let processors = std::thread::available_parallelism().map_or(1, usize::from);
    assert!(
        spent <= took * u32::try_from(processors).unwrap_or(u32::MAX),
        "{spent:?} in {took:?}"
    );
}

// Verifies: REQ-CI-785 (decisions 0051 and 0200, every job held to its
// deadline): a job whose program ended later than its deadline overran
// it, however late the supervisor's look that learnt its end. Technique: state transition,
// the order forced -- the program ends past its deadline before the
// run ever holds it to it or looks. Oracle: a deadline of zero, which
// no program meets.
#[test]
fn a_job_that_ended_past_its_deadline_overran_however_late_the_look() {
    let jobserver = jobserver::Client::new(1).expect("a jobserver");
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let log = directory.path().join("lint-legacy.log");
    let file = std::fs::File::create(&log).expect("made");
    let started = Program::new("/bin/true")
        .start(&file, None)
        .expect("started");
    started.after_its_end();
    let began = started.began();
    let deadline = Deadline {
        within: Duration::ZERO,
        basis: Basis::Floor,
    };
    let mut slot = Slot {
        skips: log.with_extension("skips"),
        division: log.with_extension("division"),
        work: log.with_extension("work"),
        log: log.clone(),
        running: Some(Supervised {
            started,
            tokens: Tokens::default(),
            began,
            at: SystemTime::now(),
            deadline,
            within: deadline.within,
            unjudged: None,
        }),
        done: None,
        relayed: 0,
        places: None,
        steps: None,
        judging: None,
        verdict: PathBuf::from("/run/lint-legacy.verdict.json"),
    };
    let done = ended(&Work::Rules(Set::Lint), &mut slot, false, &jobserver)
        .expect("looked")
        .expect("it ended");
    let Outcome::Overran(overrun) = done.outcome else {
        panic!("not an overrun: {:?}", done.outcome);
    };
    assert_eq!(overrun.deadline, deadline);
    assert_eq!(overrun.log, log);
    assert!(overrun.ran > deadline.within, "{:?}", overrun.ran);
}

// Verifies: REQ-CI-799 (decision 0200, every cargo the driver starts
// shares the run's tokens): a test job's judging, which builds the base
// with cargo, is handed the run's jobserver as the job's program was.
// Technique: state transition (the program ended, its judging started
// and ended). Oracle: GNU make's protocol -- a client handed the
// jobserver finds it named in CARGO_MAKEFLAGS, which the judging is
// started without, so no other jobserver can be the one it names.
#[test]
fn a_test_job_s_judging_draws_from_the_run_s_jobserver() {
    let jobserver = jobserver::Client::new(2).expect("a jobserver");
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let log = directory.path().join("affected-legacy.log");
    let told = directory.path().join("told");
    let file = std::fs::File::create(&log).expect("made");
    let started = Program::new("/bin/true")
        .start(&file, None)
        .expect("started");
    started.after_its_end();
    let began = started.began();
    let judging = ["CARGO_MAKEFLAGS", "MAKEFLAGS", "MFLAGS"]
        .into_iter()
        .fold(Program::new("/bin/sh"), Program::env_remove)
        .args(["-c", "printf '%s' \"$CARGO_MAKEFLAGS\" > \"$0\""])
        .arg(&told);
    let mut slot = Slot {
        skips: log.with_extension("skips"),
        division: log.with_extension("division"),
        work: log.with_extension("work"),
        log,
        running: Some(Supervised {
            started,
            tokens: Tokens::default(),
            began,
            at: SystemTime::now(),
            deadline: Deadline {
                within: Timeout::Build.duration(),
                basis: Basis::Floor,
            },
            within: Timeout::Build.duration(),
            unjudged: None,
        }),
        done: None,
        relayed: 0,
        places: None,
        steps: None,
        judging: Some(judging),
        verdict: directory.path().join("affected-legacy.verdict.json"),
    };
    let work = Work::Cargo {
        arguments: Vec::new(),
    };
    assert!(
        ended(&work, &mut slot, false, &jobserver)
            .expect("looked")
            .is_none(),
        "its judging runs"
    );
    slot.running
        .as_ref()
        .expect("its judging")
        .started
        .after_its_end();
    let done = ended(&work, &mut slot, false, &jobserver)
        .expect("looked")
        .expect("its judging ended");
    // It wrote no judgement: the job failed, as a judging that fails.
    assert!(done.outcome.failure().is_some(), "{:?}", done.outcome);
    let named = std::fs::read_to_string(&told).expect("the judging said its jobserver");
    assert!(named.contains("--jobserver-"), "{named:?}");
}

// Requirement: decision 0154, a finding names what failed and how;
// the CI's, the job, its deadline, how long it ran and its log.
// Technique: partition over the outcomes. Oracle: the outcome's words.
#[test]
fn an_overrun_is_a_failure_said_with_its_deadline_its_time_and_its_log() {
    let overrun = Overrun {
        deadline: Deadline {
            within: Duration::from_mins(15),
            basis: Basis::Measured { runs: 5 },
        },
        ran: Duration::from_secs(902),
        log: PathBuf::from("target/ci/1.000000000-2/coverage-legacy.log"),
    };
    let outcome = Outcome::Overran(overrun);
    assert_eq!(outcome.word(), "overran");
    assert_eq!(
        outcome.failure().as_deref(),
        Some(
            "it ran past its deadline of 15 min 00 s (three times the most its last 5 \
             runs here took) and was ended after 15 min 02 s (log \
             target/ci/1.000000000-2/coverage-legacy.log)"
        )
    );
    assert_eq!(
        Outcome::Failed("it ended with status 1".to_owned())
            .failure()
            .as_deref(),
        Some("it ended with status 1")
    );
    for other in [
        Outcome::Passed,
        Outcome::Skipped(Vec::new()),
        Outcome::Cancelled,
        Outcome::NotRun,
    ] {
        assert_eq!(other.failure(), None, "{other:?}");
    }
}

// Requirement: every public type says itself for a debugger
// (`missing_debug_implementations`); a rule of deadlines, a closure,
// has nothing to say. Technique: partition. Oracle: the fields shown.
#[test]
fn a_setting_is_said_without_its_rule_of_deadlines() {
    let jobserver = jobserver::Client::new(1).expect("a jobserver");
    let (output, _kept) = Output::kept(false);
    let opening = opening();
    let said = format!(
        "{:?}",
        Setting {
            root: Path::new("/repository"),
            driver: Path::new("/bin/atomos-xtask"),
            directory: Path::new("/run"),
            environment: &[],
            jobserver: &jobserver,
            output: &output,
            interrupted: &Arc::new(AtomicI32::new(0)),
            keep_going: true,
            deadline: &|_| Deadline {
                within: Duration::ZERO,
                basis: Basis::Floor,
            },
            opening: &opening,
            record: None,
            sysroot: None,
            repeat_via: None,
        }
    );
    assert!(
        said.starts_with("Setting { root: \"/repository\""),
        "{said}"
    );
    assert!(
        said.ends_with(&format!(
            "keep_going: true, opening: {opening:?}, sysroot: None, repeat_via: None, .. }}"
        )),
        "{said}"
    );
}

/// What a run of the commit tier on a machine of one core opens with,
/// on no tree's name.
fn opening() -> crate::evidence::Opening {
    crate::evidence::Opening::of(
        &crate::plan::plan(
            &crate::plan::Asked::default(),
            &crate::machine::Machine {
                cores: 1,
                memory: crate::plan::GIB,
                key: "builder".to_owned(),
            },
            crate::inputs::Inputs::default(),
        ),
        crate::history::UNSAID,
        None,
    )
}

/// The effect stage's job, as the plan names it.
fn effect_job() -> Job {
    Job {
        stage: Stage::Effect,
        name: "legacy",
        work: Work::Legacy {
            arguments: vec!["effect".to_owned()],
        },
        need: Need {
            cores: 1,
            memory: 1,
            tests: crate::plan::Tests::Admitted,
            build: None,
            alone: false,
            own: &[],
        },
        why: String::new(),
        handed: &[],
    }
}

/// Verifies: REQ-CI-6197. Technique: partition by the job's work (a
/// stage of the shell script, the driver's own). Oracle: specification
/// -- the stage's header in the log of a job of the shell script before
/// its program could say a word, so that a job ended at once is still
/// said to have started; none for a job of the driver's own, whose
/// program says its own.
#[test]
fn a_stage_of_the_script_is_headed_in_its_log_before_its_program_starts() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let header = |job: &Job| {
        let path = directory.path().join("log");
        let log = File::create(&path).expect("a log");
        super::headed(&log, job).expect("its header written");
        std::fs::read_to_string(&path).expect("the log")
    };
    assert_eq!(header(&effect_job()), "\n== effect\n");
    let own = Job {
        work: Work::Replay,
        ..effect_job()
    };
    assert_eq!(header(&own), "");
}

#[test]
fn a_skipped_job_s_end_says_each_of_its_skips() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let path = directory.path().join("events.jsonl");
    let mut events = std::fs::File::create(&path).expect("created");
    let job = effect_job();
    let skipped = Done {
        outcome: Outcome::Skipped(vec!["no vale".to_owned(), "no dot".to_owned()]),
        ran: None,
        processor: None,
        work: None,
        foreign: Vec::new(),
        not_started: Vec::new(),
        failed: Vec::new(),
    };
    let passed = Done {
        outcome: Outcome::Passed,
        ran: None,
        processor: None,
        work: None,
        foreign: Vec::new(),
        not_started: Vec::new(),
        failed: Vec::new(),
    };
    event(&mut events, &job, "ended", Some(&skipped), None).expect("written");
    event(&mut events, &job, "ended", Some(&passed), None).expect("written");
    let written = std::fs::read_to_string(&path).expect("read");
    let lines: Vec<atomos_json::Value> = written
        .lines()
        .map(|line| atomos_json::from_str(line).expect("a line of JSON"))
        .collect();
    assert_eq!(lines[0]["outcome"], "skipped");
    assert_eq!(lines[0]["skips"], atomos_json::json!(["no vale", "no dot"]));
    assert_eq!(lines[1]["outcome"], "passed");
    assert!(lines[1].get("skips").is_none(), "{written}");
}

#[test]
fn a_division_that_cannot_be_read_is_said_in_the_events() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let path = directory.path().join("events.jsonl");
    let mut events = std::fs::File::create(&path).expect("created");
    let job = effect_job();
    // None written: nothing said.
    divided(&mut events, &job, &directory.path().join("none")).expect("read");
    // A directory where the division is: said, not a failure of the run.
    let division = directory.path().join("effect-legacy.division");
    std::fs::create_dir(&division).expect("made");
    divided(&mut events, &job, &division).expect("said");
    let written = std::fs::read_to_string(&path).expect("read");
    let lines: Vec<atomos_json::Value> = written
        .lines()
        .map(|line| atomos_json::from_str(line).expect("a line of JSON"))
        .collect();
    assert_eq!(lines.len(), 1, "{written}");
    assert_eq!(lines[0]["event"], "divided");
    assert_eq!(lines[0]["job"], "effect/legacy");
    let text = lines[0]["text"].as_str().expect("its text");
    assert!(
        text.starts_with(&format!("{} could not be read: ", division.display())),
        "{text}"
    );
    assert!(lines[0].get("target").is_none());
}

// Requirement: M0.306, a part's division and the tests it ran reach the
// events as written, each with its job; any other line is kept as text
// the verdict finds no target in. Technique: partition over the lines a
// stage may write. Oracle: the events' kinds and fields.
#[test]
fn a_part_s_division_and_what_it_ran_are_events_and_anything_else_is_text() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let path = directory.path().join("events.jsonl");
    let mut events = std::fs::File::create(&path).expect("created");
    let division = directory.path().join("effect-legacy.division");
    std::fs::write(
        &division,
        "{\"event\":\"divided\",\"target\":\"t/q\",\"parts\":[[\"a\"]]}\n\
         {\"event\":\"ran\",\"target\":\"t/q\",\"ran\":[\"a\"]}\n\
         {\"target\":\"t/q\"}\n\
         garbled\n",
    )
    .expect("written");
    divided(&mut events, &effect_job(), &division).expect("said");
    let written = std::fs::read_to_string(&path).expect("read");
    let lines: Vec<atomos_json::Value> = written
        .lines()
        .map(|line| atomos_json::from_str(line).expect("a line of JSON"))
        .collect();
    assert_eq!(
        lines
            .iter()
            .map(|line| (line["event"].as_str(), line["job"].as_str()))
            .collect::<Vec<_>>(),
        [
            Some("divided"),
            Some("ran"),
            Some("divided"),
            Some("divided")
        ]
        .map(|event| (event, Some("effect/legacy")))
    );
    assert_eq!(lines[0]["parts"], atomos_json::json!([["a"]]));
    assert_eq!(lines[1]["ran"], atomos_json::json!(["a"]));
    assert_eq!(lines[2]["text"], "{\"target\":\"t/q\"}");
    assert_eq!(lines[3]["text"], "garbled");
}

// Requirement: M0.306 and decision 0424 point 1, a run closes its
// events with its tree read again, or why it could not be. Technique:
// error guessing, a tree that is gone. Oracle: the closing line's
// fields.
#[test]
fn a_run_s_close_says_why_its_tree_could_not_be_read_again() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let path = directory.path().join("events.jsonl");
    let mut events = std::fs::File::create(&path).expect("created");
    // A tree that is not there: no repository, wherever the test's
    // directory lies.
    closed(&mut events, &directory.path().join("gone")).expect("said");
    let written = std::fs::read_to_string(&path).expect("read");
    let line: atomos_json::Value = atomos_json::from_str(written.trim()).expect("JSON");
    assert_eq!(line["event"], "closed");
    assert!(line.get("tree").is_none(), "{written}");
    assert!(
        line["why"].as_str().is_some_and(|why| !why.is_empty()),
        "{written}"
    );
}

/// Verifies: REQ-CI-657. Technique: example. Oracle: specification --
/// the flakes stage's job is the driver's own program in a delegated
/// scope of the user's service manager (`plan::DELEGATED_SCOPE`).
#[test]
fn the_flakes_job_starts_in_a_delegated_scope() {
    let jobserver = jobserver::Client::new(1).expect("a jobserver");
    let (output, _kept) = Output::kept(false);
    let setting = Setting {
        root: Path::new("/repository"),
        driver: Path::new("/bin/atomos-xtask"),
        directory: Path::new("/run"),
        environment: &[],
        jobserver: &jobserver,
        output: &output,
        interrupted: &Arc::new(AtomicI32::new(0)),
        keep_going: false,
        deadline: &|_| Deadline {
            within: Duration::ZERO,
            basis: Basis::Floor,
        },
        opening: &opening(),
        record: None,
        sysroot: None,
        repeat_via: None,
    };
    let job = Job {
        stage: Stage::Flakes,
        name: "rounds",
        work: Work::Flakes,
        need: crate::plan::OWN,
        why: String::new(),
        handed: &[],
    };
    let slot = finished(Path::new("/run/flakes-rounds.log"));
    assert_eq!(
        program(&job, &slot, &setting, 1).said(),
        "systemd-run --user --scope --slice-inherit --quiet --collect --property=Delegate=yes -- \
         /bin/atomos-xtask job flakes/rounds"
    );
}

/// Verifies: REQ-DEP-1 (the index written out once for the deps jobs).
/// Technique: partition, a deps job and a test job of one run. Oracle:
/// specification -- the run's copy of the index's files named to the
/// deps stage's job alone, every other job handed it empty.
#[test]
fn the_index_s_files_written_once_are_handed_to_the_deps_jobs_alone() {
    let jobserver = jobserver::Client::new(1).expect("a jobserver");
    let (output, _kept) = Output::kept(false);
    let environment = [(crate::inputs::EXPORTED.to_owned(), "/shared".to_owned())];
    let setting = Setting {
        root: Path::new("/repository"),
        driver: Path::new("/bin/atomos-xtask"),
        directory: Path::new("/run"),
        environment: &environment,
        jobserver: &jobserver,
        output: &output,
        interrupted: &Arc::new(AtomicI32::new(0)),
        keep_going: false,
        deadline: &|_| Deadline {
            within: Duration::ZERO,
            basis: Basis::Floor,
        },
        opening: &opening(),
        record: None,
        sysroot: None,
        repeat_via: None,
    };
    let job = |stage, name, work| Job {
        stage,
        name,
        work,
        need: crate::plan::OWN,
        why: String::new(),
        handed: &[],
    };
    let slot = finished(Path::new("/run/a.log"));
    let deps = job(
        Stage::Deps,
        "machete",
        Work::Deps(crate::deps::Job::Machete),
    );
    let tests = job(
        Stage::Affected,
        "tests",
        Work::Cargo {
            arguments: Vec::new(),
        },
    );
    let handed = |job: &Job| {
        program(job, &slot, &setting, 1)
            .sets(crate::inputs::EXPORTED)
            .map(std::ffi::OsStr::to_os_string)
    };
    assert_eq!(handed(&deps), Some("/shared".into()));
    assert_eq!(handed(&tests), Some("".into()));
}

/// Verifies: REQ-CI-6101. Technique: exhaustive over the jobs of a
/// whole run of each tier that run a test. Oracle: the coordinator's
/// ruling of 2026-12-28 -- the gate's record of verdicts is handed the
/// mutation job alone, and every other job that runs a test starts
/// without it.
#[test]
fn the_gate_s_record_is_handed_the_mutation_job_alone() {
    let jobserver = jobserver::Client::new(1).expect("a jobserver");
    let (output, _kept) = Output::kept(false);
    let record = Path::new("/gate/record");
    let setting = Setting {
        root: Path::new("/repository"),
        driver: Path::new("/bin/atomos-xtask"),
        directory: Path::new("/run"),
        environment: &[],
        jobserver: &jobserver,
        output: &output,
        interrupted: &Arc::new(AtomicI32::new(0)),
        keep_going: false,
        deadline: &|_| Deadline {
            within: Duration::ZERO,
            basis: Basis::Floor,
        },
        opening: &opening(),
        record: Some(record),
        sysroot: None,
        repeat_via: None,
    };
    let machine = crate::machine::Machine {
        cores: 64,
        memory: 128 * crate::plan::GIB,
        key: "0123456789ab".to_owned(),
    };
    let mut mutation = 0;
    for tier in [crate::model::Tier::Feature, crate::model::Tier::Release] {
        let asked = crate::plan::Asked {
            tier: Some(tier),
            ..crate::plan::Asked::default()
        };
        let plan = crate::plan::plan(&asked, &machine, crate::inputs::Inputs::default());
        for job in plan
            .jobs
            .iter()
            .filter(|job| job.need.tests != crate::plan::Tests::None)
        {
            let slot = finished(Path::new("/run/job.log"));
            let held = program(job, &slot, &setting, 1).holds(crate::mutation::recorded::RECORD);
            if matches!(job.work, Work::Mutation) {
                mutation += 1;
                assert_eq!(held.as_deref(), Some(record.as_os_str()), "{}", job.id());
            } else {
                assert_eq!(held, None, "{}", job.id());
            }
        }
    }
    assert_eq!(mutation, 2, "the mutation job of each tier");
}

/// Verifies: REQ-TEST-225. Technique: scenario -- the effect stage's
/// job with a share of image steps, started and ended. Oracle:
/// D-20261229-1656: the runner names the run's share to the tests in
/// one variable, and takes it away at the job's end, saying what it
/// held.
#[test]
fn the_effect_stage_s_job_is_named_its_share_of_steps_and_lets_it_go_saying_what_it_held() {
    let jobserver = jobserver::Client::new(1).expect("a jobserver");
    let (output, kept) = Output::kept(false);
    let root = tempfile::tempdir().expect("a checkout");
    let setting = Setting {
        root: root.path(),
        driver: Path::new("/bin/atomos-xtask"),
        directory: Path::new("/run"),
        environment: &[],
        jobserver: &jobserver,
        output: &output,
        interrupted: &Arc::new(AtomicI32::new(0)),
        keep_going: false,
        deadline: &|_| Deadline {
            within: Duration::ZERO,
            basis: Basis::Floor,
        },
        opening: &opening(),
        record: None,
        sysroot: None,
        repeat_via: None,
    };
    let mut slot = finished(Path::new("/run/effect-legacy.log"));
    let alone = format!("{:?}", program(&effect_job(), &slot, &setting, 1));
    assert!(!alone.contains(crate::steps::SHARED), "{alone}");
    slot.steps = Some(crate::steps::Shared::made(root.path()).expect("made"));
    let shared = slot.steps.as_ref().expect("held").path().to_path_buf();
    let named = format!("{:?}", program(&effect_job(), &slot, &setting, 1));
    assert!(
        named.contains(&format!("{:?}", crate::steps::SHARED))
            && named.contains(&format!("{:?}", shared.as_os_str())),
        "{named}"
    );
    let_go(&mut slot, &output);
    assert!(slot.steps.is_none() && !shared.exists(), "taken away");
    assert!(
        kept.status()
            .contains("the run's image steps (D-20261229-1656): 0 ran"),
        "{}",
        kept.status()
    );
}

/// Verifies: REQ-CI-6133. Technique: scenario -- the judging of a test
/// job of a run told what reaches its tree, started as the run starts
/// it, its driver a program of the test's own that says the variable.
/// Oracle: the repeat line -- the judging is handed the caller's words,
/// under their one name, exactly (that no job's programs are:
/// `inputs::withheld`, asserted beside [`crate::inputs::INPUTS`]).
#[test]
fn a_test_job_s_judging_is_handed_what_reaches_the_run_s_tree() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let driver = directory.path().join("driver");
    atomos_testkit::executable::write(
        &driver,
        "#!/bin/sh\nprintf '%s' \"$ATOMOS_CI_REPEAT_VIA\"\n",
        0o755,
    );
    let jobserver = jobserver::Client::new(1).expect("a jobserver");
    let (output, _kept) = Output::kept(false);
    let via = "/c/vm-run.sh --gate atomos-build5 /t/atomos-lane --";
    let setting = Setting {
        root: directory.path(),
        driver: &driver,
        directory: directory.path(),
        environment: &[],
        jobserver: &jobserver,
        output: &output,
        interrupted: &Arc::new(AtomicI32::new(0)),
        keep_going: false,
        deadline: &|_| Deadline {
            within: Duration::ZERO,
            basis: Basis::Floor,
        },
        opening: &opening(),
        repeat_via: Some(via),
        record: None,
        sysroot: None,
    };
    let job = Job {
        stage: Stage::Affected,
        name: "legacy",
        work: Work::Legacy {
            arguments: Vec::new(),
        },
        need: crate::plan::OWN,
        why: String::new(),
        handed: &[],
    };
    let said = judging(&job, &setting)
        .expect("a test job is judged")
        .output(Timeout::Start.duration())
        .expect("the judging ran");
    assert_eq!(String::from_utf8_lossy(&said.output), via);
}

/// The slot of a job that ended, its log `log`.
fn finished(log: &Path) -> Slot {
    Slot {
        log: log.to_owned(),
        skips: log.with_extension("skips"),
        division: log.with_extension("division"),
        work: log.with_extension("work"),
        running: None,
        done: Some(Done {
            outcome: Outcome::Failed("it ended with status 1".to_owned()),
            ran: None,
            processor: None,
            work: None,
            foreign: Vec::new(),
            not_started: Vec::new(),
            failed: Vec::new(),
        }),
        relayed: 0,
        judging: None,
        verdict: log.with_extension("verdict.json"),
        places: None,
        steps: None,
    }
}

#[test]
fn every_job_that_ran_is_relayed_whole_past_one_that_never_started() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let at = |name: &str| directory.path().join(name);
    std::fs::write(at("first.log"), "first\n").expect("written");
    std::fs::write(at("failed.log"), "the failure, said\n").expect("written");
    let mut never = finished(&at("never.log"));
    never.done = None;
    let mut slots = vec![
        finished(&at("first.log")),
        never,
        finished(&at("failed.log")),
    ];
    let (output, _kept) = Output::kept(false);
    // While the run goes on, the order holds: the one that has not
    // started yet is waited for.
    assert_eq!(relay(&mut slots, 0, &output, false).expect("relayed"), 1);
    assert_eq!(slots[2].relayed, 0);
    // At the run's end it never will: passed over, and the failed job
    // after it relayed whole.
    assert_eq!(relay(&mut slots, 1, &output, true).expect("relayed"), 3);
    assert_eq!(slots[1].relayed, 0);
    assert_eq!(slots[2].relayed, 18);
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
        super::Pruned::default()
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
        super::Pruned {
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

/// Verifies: REQ-CI-6144. Technique: partition, boundary. Oracle:
/// specification. A run is named by when it started,
/// `<seconds>.<nanoseconds>-<process>`, the one name read back as
/// itself: partition of the names (a run's; each way one is not) and
/// boundary of each number (the nanoseconds' ends, the process IDs'
/// ends and past them, `pid_max`'s wrap in the order).
#[test]
fn a_run_is_named_by_when_it_started_and_ordered_by_the_clock_alone() {
    let started = Name::at(Duration::new(1_797_800_000, 7), 4_194_303);
    assert_eq!(started.to_string(), "1797800000.000000007-4194303");
    assert_eq!(started.seconds(), 1_797_800_000);
    assert_eq!("1797800000.000000007-4194303".parse(), Ok(started));
    for name in [
        "0.000000000-0",
        "1797800000.999999999-4294967295",
        "18446744073709551615.000000000-1",
    ] {
        let read: Name = name.parse().expect(name);
        assert_eq!(read.to_string(), name);
    }
    // A process ID wrapped within a second is no older for it.
    let wrapped = Name::at(Duration::new(1_797_800_000, 8), 300);
    assert!(started.order() < wrapped.order());
    // At one instant, the process IDs keep the two apart.
    assert!(Name::at(Duration::new(1, 0), 1).order() < Name::at(Duration::new(1, 0), 2).order());
    for name in [
        "",
        "1797800000-1",
        "1797800000.1-1",
        "1797800000.0000000001-1",
        "1797800000.1000000000-1",
        "01797800000.000000000-1",
        "1797800000.000000000-01",
        "1797800000.000000000-4294967296",
        "18446744073709551616.000000000-1",
        "+1.000000000-1",
        "1.000000000-+1",
        "1.00000000a-1",
        ".000000000-1",
        "1.000000000-",
        "1.000000000",
        "1.000000000-1-2",
    ] {
        assert_eq!(
            name.parse::<Name>(),
            Err(super::Unnamed(name.to_owned())),
            "{name:?}"
        );
    }
    assert!(
        super::Unnamed("x".to_owned())
            .to_string()
            .contains("<seconds>.<nanoseconds>-<process>")
    );
    // Now is this process's, and reads back as itself.
    let now = Name::now();
    assert_eq!(now.to_string().parse(), Ok(now));
    assert!(
        now.to_string()
            .ends_with(&format!("-{}", std::process::id()))
    );
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-CI-6144. Technique: property. Oracle:
    /// specification -- every start's name reads back as it.
    #[test]
    fn every_start_s_name_reads_back_as_it(
        seconds: u64,
        nanoseconds in 0..1_000_000_000_u32,
        process: u32,
    ) {
        let started = Name::at(Duration::new(seconds, nanoseconds), process);
        proptest::prop_assert_eq!(started.to_string().parse::<Name>(), Ok(started));
    }

    /// Verifies: REQ-CI-6144. Technique: property. Oracle:
    /// specification -- a name is read only where it is a run's, byte
    /// for byte: what was read, named again, is the text.
    #[test]
    fn a_name_read_is_made_again_byte_for_byte(name in "\\PC{0,40}|[0-9]{1,20}\\.[0-9]{9}-[0-9]{1,10}") {
        if let Ok(started) = name.parse::<Name>() {
            proptest::prop_assert_eq!(started.to_string(), name);
        }
    }
}

/// Verifies: REQ-CI-6144. Technique: partition. Oracle: specification.
/// A run's directory is found by the note the run said of it before
/// any job's line: none said; another note; the run's own; a job's
/// relayed line after it holding another run's note, and the same
/// words inside a line that is no note, neither taken; a run made once
/// more on a quiet machine after it.
#[test]
fn a_run_s_directory_is_found_by_what_it_said() {
    use super::{Unfound, found, said};
    assert_eq!(found(""), Err(Unfound::Unsaid));
    assert_eq!(
        found("note: the change's base: abc\n"),
        Err(Unfound::Unsaid)
    );
    let own = Path::new("/w/target/ci/1797800000.000000200-7");
    let relayed = Path::new("/tmp/.tmpAbc/target/ci/1797800000.000000100-4194303");
    assert_eq!(
        found(&format!("Said {{ errors: \"note: {}\" }}\n", said(own))),
        Err(Unfound::Unsaid)
    );
    let output = format!(
        "note: {}\n== effect\nnote: {}\nevery job ran and passed\n",
        said(own),
        said(relayed)
    );
    assert_eq!(found(&output).as_deref(), Ok(own));
    assert_eq!(found(&format!("note: {}", said(own))).as_deref(), Ok(own));
    // A run once more on a quiet machine: its directory, whose verdict
    // counts, over the first's.
    let again = Path::new("/w/target/ci/1797800000.000000300-7");
    let repeated = format!(
        "{output}note: {}{}\nevery job ran and passed\n",
        super::SAID_AGAIN,
        again.display()
    );
    assert_eq!(found(&repeated).as_deref(), Ok(again));
    assert!(
        Unfound::Unsaid
            .to_string()
            .contains("no line begins `note: the run's directory: `")
    );
}

/// Verifies: REQ-CI-6144. Technique: partition. Oracle: specification
/// -- atomos-terminal-text's escaped form, which the output writes a
/// note in. A said path that does not read back as the directory's is
/// refused with what it holds: U+FFFD for bytes that are no UTF-8, a
/// control character's escape, a backslash, single or doubled; and a
/// backslash before a letter no escape begins with is one too.
#[test]
fn a_said_path_that_does_not_read_back_is_refused_with_why() {
    use std::os::unix::ffi::OsStrExt as _;

    use super::{Unfound, Unreadable, found, said};
    let refused = |output: String, text: &str, holds: Unreadable| {
        assert_eq!(
            found(&output),
            Err(Unfound::Unreadable {
                said: text.to_owned(),
                holds,
            }),
            "{output}"
        );
    };
    // Bytes that are no UTF-8: the path's display writes U+FFFD.
    let undecoded = Path::new(std::ffi::OsStr::from_bytes(b"/srv/a\xffb"));
    refused(
        format!("note: {}", said(undecoded)),
        "/srv/a\u{fffd}b",
        Unreadable::Replacement,
    );
    // ESC and a tab: the output writes `\x1b` and `\t`.
    for text in ["/srv/a\\x1bb", "/srv/a\\tb", "/srv/a\\u{9b}b", "/srv/a\\rb"] {
        refused(format!("note: {SAID}{text}"), text, Unreadable::Escape);
    }
    // A backslash before `x`, which the output doubles; and one before
    // a letter no escape begins with, which it does not.
    for text in ["/srv/a\\\\x", "/srv/a\\b"] {
        refused(format!("note: {SAID}{text}"), text, Unreadable::Backslash);
    }
    let why = Unfound::Unreadable {
        said: "/srv/a\\b".to_owned(),
        holds: Unreadable::Backslash,
    }
    .to_string();
    assert!(
        why.contains(r#"said as "/srv/a\\b""#) && why.contains("it holds a backslash"),
        "{why}"
    );
    for (holds, words) in [
        (Unreadable::Replacement, "U+FFFD"),
        (
            Unreadable::Escape,
            r"a control character's escape (\t, \r, \x.., \u{..})",
        ),
    ] {
        assert!(holds.to_string().contains(words), "{holds}");
    }
}

// Requirement: roadmap M0.268, review finding 8 -- the records' place
// and their timeline's name said once: the driver names the directory,
// the test harness writes into what it is told, the effect stage hands
// the judge what it is told, and the judge reads the file the harness
// writes. Technique: consistency check of the declarations. Oracle: the
// harness's own constants, and the script's line, read from it.
#[test]
fn the_records_are_where_the_harness_writes_them_and_the_stage_looks() {
    assert_eq!(super::RECORDS_VARIABLE, atomos_testkit::evidence::RECORDS);
    assert_eq!(crate::task::RECORDED, atomos_testkit::evidence::TIMELINE);
    let script =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/legacy.sh"))
            .expect("the script read");
    let handed = format!("records=\"${}/${{binary##*/}}\"", super::RECORDS_VARIABLE);
    assert!(
        script.lines().any(|line| line.contains(&handed)),
        "ci/legacy.sh hands the judge no records from {}",
        super::RECORDS_VARIABLE
    );
}

#[test]
fn a_kept_run_s_qemu_records_go_once_older_than_a_week_and_the_rest_stays() {
    // Technique: boundary of a run's start against the records' age
    // (before it, at it), and partition of what a run holds (records,
    // none). Oracle: the rule of RECORDS_KEPT_FOR -- a kept run keeps
    // its plan, events and logs, and its QEMU records only while young.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let runs = directory.path().join("ci");
    for name in [
        "1797800000.000000000-1",
        "1797800099.999999999-1",
        "1797800100.000000000-1",
        "1797800200.000000000-1",
    ] {
        let records = runs
            .join(name)
            .join(super::RECORDS)
            .join("qemu-1a2b")
            .join("t");
        std::fs::create_dir_all(&records).expect("made");
        std::fs::write(records.join("timeline.json"), "[\n").expect("written");
        std::fs::write(runs.join(name).join("events.jsonl"), "").expect("written");
    }
    std::fs::create_dir_all(runs.join("1797700000.000000000-1")).expect("a run without records");
    let removed = pruned(&runs, 10, 1_797_800_100).expect("pruned").removed;
    assert_eq!(
        removed,
        vec![
            runs.join("1797800000.000000000-1").join("qemu"),
            runs.join("1797800099.999999999-1").join("qemu")
        ]
    );
    for name in ["1797800000.000000000-1", "1797800099.999999999-1"] {
        assert!(
            runs.join(name).join("events.jsonl").is_file(),
            "{name} kept"
        );
    }
    for name in ["1797800100.000000000-1", "1797800200.000000000-1"] {
        assert!(
            runs.join(name).join("qemu").is_dir(),
            "{name}'s records kept"
        );
    }
}

#[test]
fn a_run_that_cannot_be_taken_away_is_said() {
    use std::os::unix::fs::PermissionsExt as _;

    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let runs = directory.path().join("ci");
    let locked = runs.join("1797800000.000000000-9").join("locked");
    std::fs::create_dir_all(&locked).expect("made");
    std::fs::write(locked.join("events.jsonl"), "").expect("written");
    std::fs::create_dir_all(runs.join("1797900000.000000000-1")).expect("made");
    // A file in a folder its owner may not write to cannot be taken
    // out of it.
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o500)).expect("set");
    let refused = pruned(&runs, 1, 0);
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).expect("set");
    assert_eq!(
        refused.map_err(|error| error.kind()),
        Err(std::io::ErrorKind::PermissionDenied)
    );
    assert!(
        runs.join("1797900000.000000000-1").is_dir(),
        "the newest is kept"
    );
}
