// SPDX-License-Identifier: Apache-2.0

//! The driver's judge of times, its deadlines and its replays, by their
//! commands: a part of `tests/ci.rs`, apart so that each file stays within
//! CONTRIBUTING.md 5d rule 10's 3,000 lines.

use std::fmt::Write as _;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

use super::common::Said;
use super::{Fixture, PROGRAM, SIGTERM, TOOLS, row, send, signalled, status_of, until};

#[test]
fn the_judge_says_a_run_s_verdicts_and_replays_a_history() {
    let fixture = Fixture::new(TOOLS);
    let history = fixture.directory.path().join("times.tsv");
    let rows = (0..6).fold(String::new(), |mut rows, when| {
        let _ = writeln!(rows, "{when}\trelease\tc{when}\t100.0\tok\tt");
        rows
    }) + "6\trelease\tc6\t400.0\tok\tt\n";
    std::fs::write(&history, rows).expect("written");
    let path = history.display().to_string();
    let said = fixture.xtask(&["judge", "--replay", &path, "release"], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(said.output.contains("slow\tc6\tt\t400 s"), "{said:?}");
    assert!(
        said.output.ends_with("1 of 7 runs would have failed\n"),
        "{said:?}"
    );
    let judged = |input: &[u8]| {
        Said::from(
            fixture
                .command(&["judge", &path, "release"])
                .current_dir(fixture.root())
                .stdin(input)
                .output()
                .expect("ran"),
        )
    };
    let said = judged(b"t 101 ok\n");
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(
        said.output.starts_with("t\tok\tok\tits level 100.0 s of 7"),
        "{said:?}"
    );
    let said = judged(b"t 101\n");
    assert_eq!(said.code, Some(1), "{said:?}");
    let said = judged(b"t \xff ok\n");
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.errors.contains("the results could not be read"),
        "{said:?}"
    );
    // A history that cannot be read.
    let directory = fixture.directory.path().display().to_string();
    let said = fixture.xtask(&["judge", "--replay", &directory, "release"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.errors.contains("could not be read"), "{said:?}");
}

/// A judge's history of six runs of the tests `t` and `missing`, 100 s
/// each, its history of phases -- `t`'s build 50 s, start 40 s and the rest
/// 10 s -- and the run's records: `t`'s, as the test harness writes one --
/// the test's own track, a span a phase, the test whole, and a program's
/// track, which is no phase of the test's -- `unread`'s, which is no
/// timeline, and `directory`'s, a directory in its timeline's place. The history's, the phases' and the records' paths.
fn judged_run(fixture: &Fixture) -> (String, PathBuf, String) {
    let history = fixture.directory.path().join("acceptance.tsv");
    let phases = fixture.directory.path().join("phases.tsv");
    let mut times = String::new();
    let mut kept = String::new();
    for when in 0..6 {
        let _ = writeln!(times, "{when}\trelease\tc{when}\t100.0\tok\tt");
        let _ = writeln!(times, "{when}\trelease\tc{when}\t100.0\tok\tmissing");
        let _ = writeln!(kept, "{when}\trelease\tc{when}\t50.0\tok\tt/build");
        let _ = writeln!(kept, "{when}\trelease\tc{when}\t40.0\tok\tt/start");
        let _ = writeln!(kept, "{when}\trelease\tc{when}\t10.0\tok\tt/other");
    }
    std::fs::write(&history, &times).expect("written");
    std::fs::write(&phases, &kept).expect("written");
    let records = fixture.directory.path().join("records");
    std::fs::create_dir_all(records.join("t")).expect("made");
    std::fs::write(
        records.join("t/timeline.json"),
        "[\n{\"args\":{\"name\":\"t\"},\"name\":\"thread_name\",\"ph\":\"M\",\"pid\":1,\"tid\":1},\n\
         {\"args\":{\"outcome\":\"ran\",\"route\":\"t\"},\"cat\":\"build\",\"dur\":300000000,\"name\":\"1 atomos build\",\"ph\":\"X\",\"pid\":1,\"tid\":1,\"ts\":0},\n\
         {\"args\":{\"outcome\":\"ran\",\"route\":\"t\"},\"cat\":\"start\",\"dur\":45000000,\"name\":\"start 1 of the machine\",\"ph\":\"X\",\"pid\":1,\"tid\":1,\"ts\":300000000},\n\
         {\"args\":{\"outcome\":\"ran\",\"route\":\"Build gw01\"},\"cat\":\"step\",\"dur\":290000000,\"name\":\"Build OpenZFS\",\"ph\":\"X\",\"pid\":2,\"tid\":1,\"ts\":0},\n\
         {\"args\":{\"outcome\":\"ran\",\"route\":\"t\"},\"cat\":\"route\",\"dur\":345000000,\"name\":\"t\",\"ph\":\"X\",\"pid\":1,\"tid\":1,\"ts\":0}",
    )
    .expect("written");
    std::fs::create_dir_all(records.join("unread")).expect("made");
    std::fs::write(records.join("unread/timeline.json"), "[\n{").expect("written");
    std::fs::create_dir_all(records.join("directory/timeline.json")).expect("made");
    (
        history.display().to_string(),
        phases,
        records.display().to_string(),
    )
}

/// What the judge said, asked with `arguments` and the results `input`,
/// the commit `commit` stated or none.
fn judged_by(fixture: &Fixture, arguments: &[&str], input: &[u8], commit: Option<&str>) -> Said {
    let run = fixture.command(arguments).current_dir(fixture.root());
    let run = match commit {
        Some(commit) => run.env("ATOMOS_COMMIT", commit),
        None => run.env_remove("ATOMOS_COMMIT"),
    };
    Said::from(run.stdin(input).output().expect("ran"))
}

// Requirement: roadmap M0.268 -- a test the judge calls slow is said with
// the phase of it that grew, by the test's record in the run's evidence,
// and each test's phases are kept for the runs after it.
// Technique: example of a phase made slower (the build, its level 50 s,
// taking 300 s), partition of records (one there, one missing) and of the
// commit (stated, none). Oracle: the judge's rule -- the phase most
// seconds above its own level named, with both -- and the history's form
// of a row.
#[test]
fn the_judge_names_the_phase_that_grew_and_keeps_every_test_s_phases() {
    let fixture = Fixture::new(TOOLS);
    let (path, phases, records) = judged_run(&fixture);
    let phases_file = phases.display().to_string();
    let asked = ["judge", &path, "release", &records, &phases_file];
    let commit = Some("0123456789abcdef0123456789abcdef01234567");
    // The test took 5 s more than its record holds: its phases add up to
    // its time with the rest kept as its own phase.
    let said = judged_by(&fixture, &asked, b"t 350 ok\nmissing 400 ok\n", commit);
    assert_eq!(said.code, Some(0), "{said:?}");
    let lines: Vec<&str> = said.output.lines().collect();
    assert!(
        lines[0].starts_with("t\tslow\tslow\t")
            && lines[0].ends_with(
                "; the phase that grew the most: build, 300.0 s against its level 50.0 s"
            ),
        "{said:?}"
    );
    assert!(
        lines[1].ends_with("; it kept no record"),
        "a test that kept no record: {said:?}"
    );
    let rows = std::fs::read_to_string(&phases).expect("kept");
    let added: Vec<&str> = rows.lines().skip(18).collect();
    assert_eq!(
        added
            .iter()
            .map(|row| row.split_once('\t').map_or(*row, |(_, rest)| rest))
            .collect::<Vec<_>>(),
        [
            "release\t0123456789\t300.0\tslow\tt/build",
            "release\t0123456789\t45.0\tslow\tt/start",
            "release\t0123456789\t5.0\tslow\tt/unrecorded"
        ]
    );
    // Without a commit stated, kept as the stage keeps a time without one.
    let said = judged_by(&fixture, &asked, b"t 345 ok\n", None);
    assert_eq!(said.code, Some(0), "{said:?}");
    let rows = std::fs::read_to_string(&phases).expect("kept");
    assert!(
        rows.lines()
            .last()
            .is_some_and(|row| row.ends_with("\trelease\t-\t45.0\tslow\tt/start")),
        "{rows}"
    );
}

// Requirement: roadmap M0.268, §6a -- nothing silent: a record that cannot
// be read is said beside its test, which is judged by its time alone; a
// judge that cannot read the history of phases, or keep the phases, fails
// and says which. Technique: fault injection and partition of command
// lines. Oracle: the driver's exit codes (1 a failure, 3 a misused command
// line).
#[test]
fn a_record_that_cannot_be_read_is_said_and_unkept_phases_fail_the_judge() {
    let fixture = Fixture::new(TOOLS);
    let (path, phases, records) = judged_run(&fixture);
    let phases_file = phases.display().to_string();
    let asked = ["judge", &path, "release", &records, &phases_file];
    let said = judged_by(&fixture, &asked, b"unread 100 ok\n", None);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(
        said.errors.contains("unread: its record ")
            && said
                .errors
                .contains("unread/timeline.json could not be read"),
        "{said:?}"
    );
    assert!(said.output.starts_with("unread\tnew\tok\t"), "{said:?}");
    // A record that is no file: said as well, by what the system said.
    let said = judged_by(&fixture, &asked, b"directory 100 ok\n", None);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(
        said.errors.contains("directory: its record ")
            && said
                .errors
                .contains("directory/timeline.json could not be read"),
        "{said:?}"
    );
    // A line that is no test and its seconds: the judge's to refuse.
    let said = judged_by(&fixture, &asked, b"t\n", None);
    assert_eq!(said.code, Some(1), "{said:?}");
    // Records without the history of their phases is no command line.
    let said = judged_by(
        &fixture,
        &["judge", &path, "release", &records],
        b"t 100 ok\n",
        None,
    );
    assert_eq!(said.code, Some(3), "{said:?}");
    // A history of phases that cannot be read: a directory.
    let said = judged_by(
        &fixture,
        &["judge", &path, "release", &records, &records],
        b"t 100 ok\n",
        None,
    );
    assert_eq!(said.code, Some(1), "{said:?}");
    // One that cannot be written.
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&phases, std::fs::Permissions::from_mode(0o444)).expect("set");
        let said = judged_by(&fixture, &asked, b"t 345 ok\n", None);
        std::fs::set_permissions(&phases, std::fs::Permissions::from_mode(0o644)).expect("set");
        assert_eq!(said.code, Some(1), "{said:?}");
        assert!(said.errors.contains("phases.tsv"), "{said:?}");
    }
}

// Requirement: decision 0144's point 4 held by one rule (decision 0200):
// the shell script's test steps and acceptance tests ask the driver for
// their deadlines, a line a name, as `deadlines_of` printed them.
// Technique: partition (measured, never measured, a misused command line,
// a history and names that cannot be read). Oracle: the decision's text
// and the script's form of the answer.
#[test]
fn the_script_s_deadlines_are_drawn_by_the_driver_s_one_rule() {
    let fixture = Fixture::new(TOOLS);
    let history = fixture.directory.path().join("steps.tsv");
    std::fs::write(
        &history,
        b"1\tfeature\tc1\t200.0\tok\tt\n2\tfeature\tc2\t900.0\tfailed\tt\n\
          3\tfeature\tc3\t100.0\tok\t\xff\n4\tfeature\tc4\t400.0\tok\t\xfe\n",
    )
    .expect("written");
    let path = history.display().to_string();
    let answered = |arguments: &[&str], names: &[u8]| {
        fixture
            .command(&[&["deadlines"], arguments].concat())
            .current_dir(fixture.root())
            .stdin(names)
            .output()
            .expect("ran")
    };
    let asked = |arguments: &[&str], names: &[u8]| Said::from(answered(arguments, names));
    let said = asked(
        &[&path, "feature", "300", "1800", "ok hung"],
        b"t\nnever measured\n",
    );
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(said.output, "600\tt\n1800\tnever measured\n");
    for misused in [
        &[path.as_str(), "feature", "300"][..],
        &[path.as_str(), "feature", "five minutes", "1800", "ok"][..],
    ] {
        let said = asked(misused, b"t\n");
        assert_eq!(said.code, Some(3), "{misused:?}: {said:?}");
        assert!(said.output.is_empty(), "{said:?}");
    }
    let directory = fixture.directory.path().display().to_string();
    let said = asked(&[&directory, "feature", "300", "1800", "ok"], b"t\n");
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.errors.contains("could not be read"), "{said:?}");
    // A name that is no UTF-8 is matched and answered by its bytes, as
    // awk matched and printed it: two such names stay two, each drawn
    // from its own runs and said as it was asked.
    let raw = answered(
        &[&path, "feature", "300", "1800", "ok"],
        b"\xff\n\xfe\n\xfd\n",
    );
    assert_eq!(raw.status.code(), Some(0), "{raw:?}");
    assert_eq!(raw.stdout, b"300\t\xff\n1200\t\xfe\n1800\t\xfd\n");
    // Names that cannot be read: a directory for standard input.
    let unread = atomos_testkit::run::command(PROGRAM)
        .args(["deadlines", &path, "feature", "300", "1800", "ok"])
        .current_dir(fixture.root())
        .stdin(std::fs::File::open(fixture.directory.path()).expect("opened"))
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("started");
    assert!(
        atomos_testkit::run::ended(&unread, Timeout::Answer).expect("waited"),
        "it never ended"
    );
    let said = Said::from(unread.wait_with_output().expect("reaped"));
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.errors.contains("the names could not be read"),
        "{said:?}"
    );
}

// Requirement: measurement 0194's replay a command (roadmap): a
// machine's stage history replayed against the deadlines the driver holds
// its jobs to, failing where one would have ended a run that passed.
// Technique: partition (bounds that hold, a passing run they would have
// ended, no history named, one that cannot be read). Oracle: the rule
// worked by hand, and the exit codes the task documents.
#[test]
fn a_stage_history_is_replayed_against_the_jobs_deadlines() {
    let fixture = Fixture::new(TOOLS);
    let healthy = fixture.directory.path().join("healthy.tsv");
    let slowed = fixture.directory.path().join("slowed.tsv");
    let fast = "1\tcommit\tc1\t10.0\tok\tlint\n".repeat(5);
    std::fs::write(&healthy, &fast).expect("written");
    std::fs::write(&slowed, format!("{fast}2\tcommit\tc2\t400.0\tok\tlint\n")).expect("written");
    let (healthy, slowed) = (healthy.display().to_string(), slowed.display().to_string());
    let said = fixture.xtask(&["deadlines", "--replay", &healthy], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(
        said.output,
        format!(
            "{healthy}\n5 stage runs replayed, 0 past their deadline, 0 of them passed\n\
             room\tlint\t30.00\n"
        )
    );
    let said = fixture.xtask(&["deadlines", "--replay", &healthy, &slowed], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.output
            .contains("ended\tcommit\tlint\t400.0 s\t300 s\tok\n"),
        "{said:?}"
    );
    assert!(
        said.errors
            .contains("would have ended 1 run(s) that passed"),
        "{said:?}"
    );
    let said = fixture.xtask(&["deadlines", "--replay"], &[]);
    assert_eq!(said.code, Some(3), "{said:?}");
    let directory = fixture.directory.path().display().to_string();
    let said = fixture.xtask(&["deadlines", "--replay", &directory], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.errors.contains("could not be read"), "{said:?}");
}

#[test]
fn the_control_groups_of_a_run_are_the_driver_s_task() {
    // A test's groups in a run's tree, ended: its processes killed, the
    // groups empty. The tree is a stand-in's, the kernel's own unreached.
    let fixture = Fixture::new(TOOLS);
    let scope = fixture.directory.path().join("atomos-acceptance-7-1.scope");
    for group in ["tests/a_test", "builds/a_test"] {
        std::fs::create_dir_all(scope.join(group)).expect("made");
        std::fs::write(scope.join(group).join("cgroup.events"), "populated 0\n").expect("written");
    }
    let place = scope.display().to_string();
    let said = fixture.xtask(&["control-groups", "end", &place, "a_test"], &[]);
    assert_eq!((said.code, said.output.as_str()), (Some(0), ""), "{said:?}");
    let killed = std::fs::read_to_string(scope.join("tests/a_test/cgroup.kill")).expect("written");
    assert_eq!(killed, "1");
    let said = fixture.xtask(&["control-groups", "end", &place, "another_test"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.errors.contains("could not be written"), "{said:?}");
    let said = fixture.xtask(&["control-groups", "lay"], &[]);
    assert_eq!(said.code, Some(3), "{said:?}");
    assert!(
        said.errors.contains("control-groups takes lay <shell>"),
        "{said:?}"
    );
}

#[test]
fn the_conservation_task_says_what_it_set_apart_or_why_it_could_not() {
    let fixture = Fixture::new(TOOLS);
    // A run with no program and no profile: nothing to evaluate, and no
    // tool started.
    let run = fixture.directory.path().join("measured");
    std::fs::create_dir_all(run.join("debug")).expect("made");
    let out = fixture.directory.path().join("lcov.info.apart");
    let (run, out) = (run.display().to_string(), out.display().to_string());
    let said = fixture.xtask(&["conservation", &run, &out, "/nonexistent/tools"], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(
        said.output,
        "0 profile(s) evaluated alone: 0 of a process that ended inside a call, a region below zero, set apart\n"
    );
    assert_eq!(std::fs::read_to_string(&out).expect("written"), "");
    let missing = format!("{run}-none");
    let said = fixture.xtask(&["conservation", &missing, &out, "/nonexistent/tools"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.errors.contains("could not be read, made or moved"),
        "{said:?}"
    );
}

#[test]
fn the_shares_task_says_how_many_records_it_read_or_why_it_could_not() {
    let fixture = Fixture::new(TOOLS);
    // No share: no record, and debugfs never started.
    let shares = fixture.directory.path().join("shares");
    let run = fixture.directory.path().join("measured");
    std::fs::create_dir_all(&shares).expect("made");
    let (listed, run) = (shares.display().to_string(), run.display().to_string());
    let said = fixture.xtask(&["shares", &listed, &run], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(said.output, "0 record(s) read off the machines' shares\n");
    // Shares that are a file, not a directory.
    let file = fixture.directory.path().join("a-file");
    std::fs::write(&file, "").expect("written");
    let file = file.display().to_string();
    let said = fixture.xtask(&["shares", &file, &run], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.errors
            .contains("could not be read, written or removed"),
        "{said:?}"
    );
}

#[test]
fn the_manual_s_tasks_are_handed_to_their_own_program() {
    let fixture = Fixture::new(TOOLS);
    // Outside the workspace cargo finds no such package: its status is the
    // task's.
    let said = fixture.xtask(&["manual", "check"], &[]);
    assert_eq!(said.code, Some(101), "{said:?}");
    for task in ["oracles", "wayland"] {
        let said = fixture.xtask(&[task], &[("CARGO", "/nonexistent/cargo")]);
        assert_eq!(said.code, Some(1), "{task}: {said:?}");
        assert!(
            said.errors.contains("/nonexistent/cargo"),
            "{task}: {said:?}"
        );
    }
}

/// Until the process `pid` has ended -- a zombie, reaped, or gone before
/// it was asked -- within [`Timeout::Start`], as its pidfd says it
/// (`atomos_testkit::processes::ended_within`).
fn gone(what: &str, pid: &str) {
    let pid: u32 = pid
        .parse()
        .unwrap_or_else(|_| panic!("{what}: no process ID: {pid}"));
    assert_eq!(
        atomos_testkit::processes::ended_within(pid, Timeout::Start.duration()),
        Ok(true),
        "{what}, not within Timeout::Start"
    );
}

/// How a test ends the reaper [`sleeping`] starts.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Reaper {
    /// Through a signal it hands on, or its driver's end: measured.
    Ends,
    /// Killed outright while it loops in `reaping`, so it is not measured.
    ///
    /// LLVM derives a region's count from other counters, which is exact
    /// only for a process that leaves each function it entered. A reaper
    /// killed in its loop never leaves `reaping`. Summed with the other
    /// runs, its profile takes one from the orphan arm, which the orphan
    /// test of atomos-ci reaches once, and adds one to the driver's end,
    /// which it never reached (measurement 0210, section 5). So its
    /// profile, and that of the driver, which inherits the variable, goes
    /// into the fixture's own directory and is deleted with it. That can
    /// only lose coverage, never claim it. The coverage stage's merge in
    /// 00-coveragemerge, which no killed process can skew, removes this.
    KilledOutright,
}

/// The driver started on `fixture` with a stage that sleeps until it is
/// ended, deaf to `SIGTERM` where `deaf`, what it says written to
/// `said`, its reaper to be ended as `reaper` says: the reaper started,
/// once the stage runs, and the stage's process and its child.
fn sleeping(
    fixture: &Fixture,
    deaf: bool,
    reaper: Reaper,
    said: &std::path::Path,
) -> (std::process::Child, [String; 2]) {
    fixture.audited();
    let pids = fixture.directory.path().join("pids");
    let history = fixture.history();
    let mut environment: Vec<(&str, &std::ffi::OsStr)> = vec![
        ("ATOMOS_CI_HISTORY", history.as_os_str()),
        ("ATOMOS_CI_CORES", "4".as_ref()),
    ];
    let pids_said = pids.display().to_string();
    let deafness = if deaf { "1" } else { "" };
    fixture.told(&[
        ("SLEEP", "contract"),
        ("PIDS", &pids_said),
        ("DEAF", deafness),
    ]);
    let unmeasured = fixture.directory.path().join("unmeasured-%p-%m%c.profraw");
    if reaper == Reaper::KilledOutright && std::env::var_os("LLVM_PROFILE_FILE").is_some() {
        environment.push(("LLVM_PROFILE_FILE", unmeasured.as_os_str()));
    }
    atomos_testkit::told::pipe(&pids);
    let driver = signalled(fixture, &["ci", "clippy", "contract"], &environment, said);
    let read = atomos_testkit::told::told("the stage sleeps", &pids, Timeout::Start);
    // The stage's jobs of the driver's own beside it ended, each log
    // written whole as its job ends: a stage is kept only once each of its
    // jobs ended, and one asked to end is not.
    let runs = fixture.directory.path().join("target/ci");
    until("the driver's own jobs ended", || {
        std::fs::read_dir(&runs)
            .into_iter()
            .flatten()
            .flatten()
            .any(|run| {
                [
                    "contract-cryptography.log",
                    "contract-toolchain.log",
                    "contract-suites.log",
                ]
                .iter()
                .all(|log| std::fs::metadata(run.path().join(log)).is_ok_and(|log| log.len() > 0))
            })
    });
    let [stage, child]: [String; 2] = read
        .split_whitespace()
        .map(str::to_owned)
        .collect::<Vec<_>>()
        .try_into()
        .expect("two process IDs");
    // The job's program has no signal blocked that the driver noted: a
    // blocked signal is passed on to every child, and `SIGTERM` would
    // never reach the job.
    let blocked = std::fs::read_to_string(format!("{}.blocked", pids.display())).expect("read");
    let mask =
        u64::from_str_radix(blocked.trim_start_matches("SigBlk:").trim(), 16).expect("a mask");
    assert_eq!(mask & (1 << (SIGTERM - 1)), 0, "{blocked}");
    (driver, [stage, child])
}

/// The driver started on `fixture` with a stage that sleeps until it is
/// ended, deaf to `SIGTERM` where `deaf`; ended by `SIGTERM` to the process
/// a person started once the stage runs. Its status, and the stage's
/// process and its child.
fn ended_while_running(fixture: &Fixture, deaf: bool) -> (std::process::ExitStatus, [String; 2]) {
    let said = fixture.directory.path().join("said");
    let (reaper, pids) = sleeping(fixture, deaf, Reaper::Ends, &said);
    send("-TERM", &reaper.id().to_string());
    (status_of(reaper), pids)
}

/// The children of the process `pid`, as the kernel lists them.
fn children(pid: u32) -> Vec<String> {
    std::fs::read_to_string(format!("/proc/{pid}/task/{pid}/children"))
        .unwrap_or_default()
        .split_whitespace()
        .map(str::to_owned)
        .collect()
}

#[test]
fn a_driver_killed_outright_leaves_no_job_behind() {
    for deaf in [false, true] {
        let fixture = Fixture::new(TOOLS);
        let said = fixture.directory.path().join("said");
        let (reaper, pids) = sleeping(&fixture, deaf, Reaper::Ends, &said);
        // The reaper's one child is the driver.
        let driver = children(reaper.id());
        assert_eq!(driver.len(), 1, "{driver:?}");
        send("-KILL", &driver[0]);
        let status = status_of(reaper);
        assert_eq!(status.code(), Some(128 + 9), "deaf: {deaf}");
        for pid in &pids {
            gone("the stage's group is gone", pid);
        }
        let errors = std::fs::read_to_string(said.with_extension("errors")).expect("read");
        // The stage's shell at least.
        assert!(
            errors.contains("the driver was ended by signal 9; ")
                && errors.contains(" process(es) it left were ended")
                && !errors.contains("; 0 process(es)"),
            "deaf: {deaf}: {errors}"
        );
    }
}

#[test]
fn a_reaper_killed_outright_ends_the_run_through_its_driver() {
    let fixture = Fixture::new(TOOLS);
    let said = fixture.directory.path().join("said");
    let (reaper, pids) = sleeping(&fixture, false, Reaper::KilledOutright, &said);
    let driver = children(reaper.id());
    assert_eq!(driver.len(), 1, "{driver:?}");
    send("-KILL", &reaper.id().to_string());
    assert_eq!(status_of(reaper).code(), None, "killed");
    // The driver heard its reaper's end as SIGTERM, and ended its jobs
    // and itself.
    for pid in pids.iter().chain(&driver) {
        gone("the run is gone", pid);
    }
}

#[test]
fn what_a_passing_run_left_is_ended_and_said() {
    let fixture = Fixture::new(TOOLS);
    let pids = fixture.directory.path().join("pids");
    let pids_said = pids.display().to_string();
    fixture.told(&[("LEAK", "clippy"), ("PIDS", &pids_said)]);
    let said = fixture.xtask(&["ci", "clippy"], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(
        said.errors
            .contains("1 process(es) the driver left were ended: sleep ("),
        "{said:?}"
    );
    let daemon = std::fs::read_to_string(&pids).expect("read");
    assert!(
        said.errors
            .contains(&format!("sleep ({}: sleep 600)", daemon.trim())),
        "named by its ID: {said:?}"
    );
    gone("the daemon is gone", daemon.trim());
}

#[test]
fn a_kill_to_the_reaper_s_group_ends_the_run_through_its_driver() {
    for deaf in [false, true] {
        let fixture = Fixture::new(TOOLS);
        let said = fixture.directory.path().join("said");
        let (reaper, pids) = sleeping(&fixture, deaf, Reaper::KilledOutright, &said);
        let driver = children(reaper.id());
        assert_eq!(driver.len(), 1, "{driver:?}");
        // As `timeout -k` or a shell's `kill -9 -<group>` ends a run: the
        // reaper's whole group at once.
        let group = format!("-{}", reaper.id());
        let killed = atomos_testkit::run::command("kill")
            .args(["-KILL", "--", &group])
            .status()
            .expect("kill ran");
        assert!(killed.success(), "kill -KILL -- {group}");
        assert_eq!(status_of(reaper).code(), None, "killed");
        // The driver leads a group of its own, which the signal did not
        // reach: it heard its reaper's end, and ended its jobs and itself.
        for pid in pids.iter().chain(&driver) {
            gone("the run is gone", pid);
        }
    }
}

#[test]
fn a_job_ended_by_a_signal_the_driver_did_not_send_fails_the_run() {
    for signal in ["-KILL", "-TERM"] {
        let fixture = Fixture::new(TOOLS);
        let said = fixture.directory.path().join("said");
        let (reaper, [stage, _]) = sleeping(&fixture, false, Reaper::Ends, &said);
        send(signal, &stage);
        assert_eq!(status_of(reaper).code(), Some(1), "{signal}");
        let errors = std::fs::read_to_string(said.with_extension("errors")).expect("read");
        let number = if signal == "-KILL" { 9 } else { 15 };
        assert!(
            errors.contains(&format!(
                "the pipeline failed at contract/legacy: it was ended by signal {number}, which the driver did not send"
            )),
            "{signal}: {errors}"
        );
        assert!(
            fixture
                .kept()
                .contains(&row("feature", "failed", "contract")),
            "{signal}: {:?}",
            fixture.kept()
        );
    }
}

/// Verifies: REQ-CI-36. Technique: state-transition. Oracle: specification.
/// A signal while the sweep waits for a build's lock, or while the run waits
/// for a sweep's hold of the run lock, ends the run at once.
#[test]
fn a_signal_in_the_sweep_or_the_hold_ends_the_run_at_once() {
    for (stages, held) in [
        (&[][..], "target/debug/.cargo-lock"),
        (&["clippy"][..], "target/.atomos-run-lock"),
    ] {
        let fixture = Fixture::new(TOOLS);
        // A build holds the profile directory, a sweep the run lock: each
        // by flock(1), until the test ends it.
        let lock = fixture.root().join(held);
        std::fs::create_dir_all(lock.parent().expect("a directory")).expect("made");
        std::fs::write(&lock, "").expect("written");
        let mut holder = atomos_testkit::run::command("flock")
            .arg("--exclusive")
            .arg(&lock)
            .args(["sleep", "600"])
            .stdin(std::process::Stdio::null())
            .spawn()
            .expect("the holder started");
        until("the lock is held", || {
            std::fs::read_to_string("/proc/locks").is_ok_and(|locks| {
                let inode =
                    std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(&lock).expect("there"));
                locks
                    .lines()
                    .any(|line| line.contains(&format!(":{inode} ")))
            })
        });
        let mut command = atomos_testkit::run::command(PROGRAM);
        command
            .arg("ci")
            .args(stages)
            .current_dir(fixture.root())
            .env("ATOMOS_CI_HISTORY", fixture.history())
            .env("CARGO_TARGET_DIR", fixture.directory.path().join("target"))
            .env("ATOMOS_CI_CORES", "4")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped());
        let mut reaper = command.spawn().expect("the driver started");
        // The history is made before the sweep and the hold, which then
        // wait on the lock held.
        until("the run has begun", || fixture.history().is_dir());
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the sweep or the hold given 300 ms to try the lock the test's holder holds; the event it should wait on instead: the driver's open of the lock for each try, IN_OPEN on the lock file, which atomos-syscall's watch flags do not name yet"
        )]
        std::thread::sleep(Duration::from_millis(300));
        let asked = Instant::now();
        send("-TERM", &reaper.id().to_string());
        let errors = reaper.stderr.take().expect("its errors");
        let status = status_of(reaper);
        let _ = holder.kill();
        let _ = holder.wait();
        assert_eq!(status.code(), Some(128 + 15), "{held}");
        // At once: within the grace a program of the driver's own is given,
        // not after the minute a sweep waits for a build, nor the twelve a
        // run waits for a sweep.
        assert!(
            asked.elapsed() < atomos_ci::process::GRACE,
            "{held}: {:?}",
            asked.elapsed()
        );
        let mut said = String::new();
        std::io::Read::read_to_string(&mut { errors }, &mut said).expect("read");
        assert!(said.contains("signal 15"), "{held}: {said}");
    }
}

#[test]
fn a_signal_to_the_driver_ends_every_job_s_group_and_its_status_says_it() {
    for deaf in [false, true] {
        let fixture = Fixture::new(TOOLS);
        let began = Instant::now();
        let (status, pids) = ended_while_running(&fixture, deaf);
        assert_eq!(status.code(), Some(128 + 15), "deaf: {deaf}");
        for pid in &pids {
            gone("the stage's group is gone", pid);
        }
        assert!(
            began.elapsed() < Timeout::Start.duration(),
            "{:?}",
            began.elapsed()
        );
        // A stage that was ended is no time to keep; one that had passed
        // before the signal is.
        let kept = fixture.kept();
        assert!(
            kept.is_empty() || kept == [row("feature", "ok", "clippy")],
            "deaf: {deaf}: {kept:?}"
        );
    }
}

#[test]
fn a_driver_not_beneath_the_reaper_it_is_told_of_does_not_run() {
    let fixture = Fixture::new(TOOLS);
    // The init process is no driver's reaper.
    let said = fixture.xtask(&["ci", "clippy"], &[("ATOMOS_CI_REAPER", "1")]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.errors
            .contains("the run's reaper 1 ended before its driver started; it is not run"),
        "{said:?}"
    );
    assert!(!said.output.contains("== clippy"), "no job ran: {said:?}");
}

#[test]
fn a_reaper_that_cannot_find_its_own_program_says_so() {
    let fixture = Fixture::new(TOOLS);
    // In a mount namespace of the test's own, /proc covered: the reaper
    // cannot read which program it is, and so which to start as the driver.
    let said: Said = Run::new("unshare")
        .args([
            "--user",
            "--map-root-user",
            "--mount",
            "sh",
            "-c",
            "mount -t tmpfs none /proc && exec \"$0\" ci clippy",
            PROGRAM,
        ])
        .current_dir(fixture.root())
        .env("ATOMOS_CI_HISTORY", fixture.history())
        .env("CARGO_TARGET_DIR", fixture.directory.path().join("target"))
        .timeout(Timeout::Start)
        .output()
        .expect("ran")
        .into();
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.errors
            .contains("the driver's own program could not be found: "),
        "{said:?}"
    );
    assert!(!said.output.contains("== clippy"), "no job ran: {said:?}");
}

#[test]
fn a_run_whose_directory_cannot_be_made_starts_no_job() {
    let fixture = Fixture::new(TOOLS);
    let target = fixture.directory.path().join("target");
    std::fs::create_dir_all(&target).expect("made");
    // The runs' directory a link to nothing: no run in it to prune, and
    // none to be made in it.
    std::os::unix::fs::symlink(fixture.directory.path().join("nowhere"), target.join("ci"))
        .expect("linked");
    let said = fixture.xtask(&["ci", "clippy"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.errors.contains("could not be made"), "{said:?}");
    assert!(!said.output.contains("== clippy"), "no job ran: {said:?}");
}

/// A test program as libtest lists one with two tests it ignores, each
/// written in its whole listing as any other is: a measurement that asks
/// the world outside the host, in the module `real_world`, and a person's
/// wait, measured by hand. A file beside it,
/// named for it and a fault, makes it fail as that fault says:
/// `.ignored-fails` its `--ignored` listing, `.whole-fails` its whole
/// listing after its first line, `.garbled` the whole listing written as
/// no libtest writes one.
const LISTING_PROGRAM: &str = r#"#!/bin/sh
case "$*" in
    "--list --ignored --format terse")
        [ -e "$0.ignored-fails" ] && exit 101
        echo "real_world::asks_the_real_quad9: test"
        echo "the_desktop_s_time_to_serve: test" ;;
    "--list --format terse")
        [ -e "$0.whole-fails" ] && { echo "routed::serves_its_network: test"; exit 101; }
        [ -e "$0.garbled" ] && { echo "running 3 tests"; exit 0; }
        printf 'routed::serves_its_network: test\nreal_world::asks_the_real_quad9: test\n'
        printf 'sealed::keeps_its_key: test\nthe_desktop_s_time_to_serve: test\n'
        printf 'a_benchmark: bench\n' ;;
    *) echo "unexpected: $*" >&2; exit 64 ;;
esac
"#;

/// `tests_to_run` of the repository's own `ci/legacy.sh`, run with this
/// driver on the program at `program` and `asked` after it: its status and
/// what it said.
fn tests_to_run(program: &std::path::Path, asked: &[&str]) -> Said {
    let script =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/legacy.sh"))
            .expect("ci/legacy.sh read");
    let start = script
        .find("\ntests_to_run() {\n")
        .expect("ci/legacy.sh defines tests_to_run");
    let end = start + script[start..].find("\n}\n").expect("tests_to_run ends");
    let function = &script[start..end + 3];
    Run::new("bash")
        .args(["-c", &format!("{function}tests_to_run \"$@\""), "_"])
        .args([program])
        .args(asked)
        .env("ATOMOS_CI_DRIVER", PROGRAM)
        .timeout(Timeout::Start)
        .output()
        .expect("bash ran")
        .into()
}

/// §5d rule 33, end to end: the tests a stage runs of a test program by
/// their names are those it lists less those it ignores -- an ignored test
/// run by its name without `--ignored` is not run and its program exits
/// 0, which the effect stage took for a pass while it listed with `--list`
/// alone -- and the measurements stage's are the ignored alone, of the
/// module `real_world` where it names it: a person's wait measured by hand
/// on a quiet machine (rule 45) is none of them; a listing that fails
/// fails, rather than run no test.
#[test]
fn a_stage_runs_no_ignored_test_by_its_name_and_the_measurements_stage_the_ignored_alone() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let program = directory.path().join("qemu-0123");
    atomos_testkit::executable::write(&program, LISTING_PROGRAM, 0o755);

    let said = tests_to_run(&program, &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(
        said.output, "routed::serves_its_network\nsealed::keeps_its_key\n",
        "{said:?}"
    );

    let said = tests_to_run(&program, &["--ignored"]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(
        said.output, "real_world::asks_the_real_quad9\nthe_desktop_s_time_to_serve\n",
        "{said:?}"
    );

    // The measurements stage's: the ignored of the module `real_world`,
    // and a module that holds none refused rather than a run of none.
    let said = tests_to_run(&program, &["--ignored", "--module", "real_world"]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(said.output, "real_world::asks_the_real_quad9\n", "{said:?}");
    let said = tests_to_run(&program, &["--ignored", "--module", "renamed"]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert_eq!(said.output, "", "{said:?}");

    // Whichever listing fails, or whatever the driver cannot read, the
    // function fails, and its caller runs nothing.
    for fault in ["ignored-fails", "whole-fails", "garbled"] {
        let marker = directory.path().join(format!("qemu-0123.{fault}"));
        std::fs::write(&marker, "").expect("written");
        for asked in [
            &[][..],
            &["--ignored"],
            &["--ignored", "--module", "real_world"],
        ] {
            let said = tests_to_run(&program, asked);
            assert_eq!(said.code, Some(1), "{fault} {asked:?}: {said:?}");
        }
        std::fs::remove_file(&marker).expect("removed");
    }
}

/// The driver's `gating` read as it is misused, and a listing it cannot
/// read refused: no list of tests from what is no program's listing.
#[test]
fn the_driver_s_gating_refuses_what_is_no_listing() {
    let fixture = Fixture::new(TOOLS);
    for arguments in [
        &["gating"][..],
        &["gating", "--ignored"],
        &["gating", "-x", "y", "z"],
        &["gating", "--ignored", "--module"],
        &["gating", "--ignored", "--module", "real_world"],
        &["gating", "--module", "real_world", "ignored"],
        &["gating", "--ignored", "--module", "--x", "ignored"],
        &["gating", "--ignored", "--module", "real_world", "--x"],
    ] {
        let said = fixture.xtask(arguments, &[]);
        assert_eq!(said.code, Some(3), "{arguments:?}: {said:?}");
        assert!(
            said.errors
                .contains("gating [--ignored [--module <module>]] <ignored>"),
            "{said:?}"
        );
    }
    let said = fixture.xtask(&["gating", "/nonexistent/atomos-ignored"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.errors.contains("the ignored tests could not be read"),
        "{said:?}"
    );
    let ignored = fixture.directory.path().join("ignored");
    std::fs::write(&ignored, "running 2 tests\n").expect("written");
    let path = ignored.display().to_string();
    let said = fixture.xtask(&["gating", &path], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.errors
            .contains("not a line of a test program's terse listing"),
        "{said:?}"
    );
    std::fs::write(&ignored, "b: test\n").expect("written");
    let gated = |arguments: &[&str], input: &[u8]| {
        Said::from(
            fixture
                .command(arguments)
                .current_dir(fixture.root())
                .stdin(input)
                .output()
                .expect("ran"),
        )
    };
    let said = gated(&["gating", &path], b"a: test\nb: test\n");
    assert_eq!(
        (said.code, said.output.as_str()),
        (Some(0), "a\n"),
        "{said:?}"
    );
    let said = gated(&["gating", "--ignored", &path], b"a: test\nb: test\n");
    assert_eq!(
        (said.code, said.output.as_str()),
        (Some(0), "b\n"),
        "{said:?}"
    );
    // The ignored of a module alone; a module that holds none refused,
    // naming it.
    std::fs::write(&ignored, "m::b: test\nc: test\n").expect("written");
    let said = gated(
        &["gating", "--ignored", "--module", "m", &path],
        b"a: test\nm::b: test\nc: test\n",
    );
    assert_eq!(
        (said.code, said.output.as_str()),
        (Some(0), "m::b\n"),
        "{said:?}"
    );
    let said = gated(
        &["gating", "--ignored", "--module", "gone", &path],
        b"a: test\nm::b: test\nc: test\n",
    );
    assert_eq!((said.code, said.output.as_str()), (Some(1), ""), "{said:?}");
    assert!(
        said.errors
            .contains("no test of the module gone is among those asked for"),
        "{said:?}"
    );
    std::fs::write(&ignored, "b: test\n").expect("written");
    // A program whose every test is ignored has none a stage runs by name.
    let said = gated(&["gating", &path], b"b: test\n");
    assert_eq!((said.code, said.output.as_str()), (Some(0), ""), "{said:?}");
    let said = gated(&["gating", &path], b"a: test\n\xff: test\n");
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.errors
            .contains("the program's tests could not be read"),
        "{said:?}"
    );
}

/// The one acceptance test `ONE_ACCEPTANCE_TEST` of the repository's own
/// `ci/legacy.sh` runs, in no run's control groups, on a program that writes down what it was
/// asked: with `--ignored` handed as its seventh argument, the program is
/// asked for the ignored test it names and keeps what it prints, and
/// without it the test alone -- the measurements stage's runs, and the
/// effect stage's.
#[test]
fn a_measurement_is_run_with_ignored_and_an_acceptance_test_without() {
    let script =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/legacy.sh"))
            .expect("ci/legacy.sh read");
    let start = script
        .find("\nONE_ACCEPTANCE_TEST='")
        .expect("ci/legacy.sh defines ONE_ACCEPTANCE_TEST")
        + "\nONE_ACCEPTANCE_TEST='".len();
    let one = &script[start..start + script[start..].find('\'').expect("its end")];
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let program = directory.path().join("qemu-0123");
    atomos_testkit::executable::write(
        &program,
        "#!/bin/sh\nprintf '%s\\n' \"$@\" >\"$0.asked\"\necho 'test result: ok. 1 passed; 0 failed; 0 ignored;'\n",
        0o755,
    );
    let asked = |ignored: &[&str]| {
        let said: Said = Run::new("bash")
            .args(["-c", one, "_"])
            .args([directory.path()])
            .args([&program])
            .args(["real_world::asks"])
            .args([directory.path()])
            .args(["", "60"])
            .args(ignored)
            .timeout(Timeout::Start)
            .output()
            .expect("bash ran")
            .into();
        assert_eq!(said.code, Some(0), "{said:?}");
        let done = std::fs::read_to_string(directory.path().join("real_world::asks.done"))
            .expect("its end written");
        assert!(done.starts_with("0 "), "{done}");
        std::fs::read_to_string(directory.path().join("qemu-0123.asked")).expect("its arguments")
    };
    assert_eq!(
        asked(&["--ignored"]),
        "--exact\nreal_world::asks\n--ignored\n--nocapture\n--test-threads=1\n"
    );
    assert_eq!(asked(&[]), "--exact\nreal_world::asks\n--test-threads=1\n");
    assert_eq!(
        asked(&[""]),
        "--exact\nreal_world::asks\n--test-threads=1\n"
    );
}

/// `cargo xtask continuous` end to end (decision 0059, archreview r6): a
/// campaign recorded in a results directory, the results imported into a
/// checkout by its targets built with the `cargo` the environment names --
/// a find said by status 4, and nothing found the second time -- and a
/// command line out of its form refused with 3, a record that cannot be
/// written with 1.
#[test]
fn the_router_s_finds_are_imported_and_its_campaigns_recorded() {
    let fixture = Fixture::new(TOOLS);
    fixture.write("fuzz/targets/edit.rs", "");
    fixture.write("fuzz/corpus/edit/a", "seed");
    fixture.git(&["add", "."]);
    fixture.git(&[
        "-c",
        "user.name=atomos",
        "-c",
        "user.email=",
        "commit",
        "-q",
        "-m",
        "a fixture",
    ]);
    let results = fixture.directory.path().join("results");
    std::fs::create_dir_all(results.join("crashes/edit")).expect("made");
    std::fs::write(results.join("crashes/edit/c1"), "crash one").expect("written");
    let cargo = fixture.directory.path().join("cargo");
    atomos_testkit::executable::write(
        &cargo,
        "#!/bin/sh\n\
         mkdir -p \"$7/debug\"\n\
         printf '#!/bin/sh\\ncase \"$(cat)\" in *crash*) echo \"panicked at edit.rs:1:1: boom\" >&2; exit 101 ;; esac\\n' > \"$7/debug/edit\"\n\
         chmod +x \"$7/debug/edit\"\n",
        0o755,
    );
    let results = results.to_str().expect("a path in UTF-8");
    let cargo = cargo.to_str().expect("a path in UTF-8");

    let said = fixture.xtask(
        &[
            "continuous",
            "record",
            results,
            "edit",
            "0123abcd",
            "completed",
        ],
        &[],
    );
    assert_eq!(said.code, Some(0), "{said:?}");
    let record =
        std::fs::read_to_string(PathBuf::from(results).join("fuzzing.tsv")).expect("recorded");
    assert!(
        record.ends_with("Z\t0123abcd\tedit\tcompleted\n"),
        "{record}"
    );

    let said = fixture.xtask(&["continuous", "import", results], &[("CARGO", cargo)]);
    assert_eq!(said.code, Some(4), "{said:?}");
    assert!(said.errors.contains("crashes/edit/c1, at "), "{said:?}");
    let crashes =
        std::fs::read_to_string(fixture.root().join("ci/fuzz-crashes.tsv")).expect("written");
    assert!(crashes.contains("\tcrashes/edit/c1\t"), "{crashes}");
    let jobs =
        std::fs::read_to_string(fixture.root().join("ci/continuous-jobs.tsv")).expect("written");
    assert!(jobs.contains("edit: ran its campaign"), "{jobs}");
    let said = fixture.xtask(&["continuous", "import", results], &[("CARGO", cargo)]);
    assert_eq!(said.code, Some(0), "{said:?}");

    for arguments in [
        &["continuous"][..],
        &["continuous", "record", results, "edit", "HEAD", "completed"],
    ] {
        let said = fixture.xtask(arguments, &[]);
        assert_eq!(said.code, Some(3), "{arguments:?}: {said:?}");
    }
    let said = fixture.xtask(
        &[
            "continuous",
            "record",
            "/nonexistent/results",
            "edit",
            "0123abcd",
            "failed",
        ],
        &[],
    );
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.errors
            .contains("/nonexistent/results/fuzzing.tsv could not be written"),
        "{said:?}"
    );
}
