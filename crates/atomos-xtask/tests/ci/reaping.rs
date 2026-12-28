// SPDX-License-Identifier: Apache-2.0

//! A run's ending: the driver and its reaper killed, signalled or
//! misplaced, and every job's group ended with them (decision 0200), in a
//! file of their own beside the driver's tests (C-LENGTH-1).

use std::os::fd::OwnedFd;
use std::time::Instant;

use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::fs::inotify::{self, CreateFlags, EventFlags, WatchFlags};
use atomos_syscall_process::Errno;
use atomos_syscall_process::locked::{self, Locked};
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

use crate::common::Said;
use crate::{Fixture, PROGRAM, SIGTERM, TOOLS, row};

/// Until the process `pid` has ended -- a zombie, reaped, or gone before
/// it was asked -- within [`Timeout::Start`], as its pidfd says it
/// (`atomos_testkit::processes::ended_within`).
pub(crate) fn gone(what: &str, pid: &str) {
    let pid: u32 = pid
        .parse()
        .unwrap_or_else(|_| panic!("{what}: no process ID: {pid}"));
    assert_eq!(
        atomos_testkit::processes::ended_within(pid, Timeout::Start),
        Ok(true),
        "{what}, not within Timeout::Start"
    );
}

/// A watch of `file`'s opens, inotify's `IN_OPEN` on it, set now: each
/// open of it from here on is said, by whatever process -- and its closes,
/// so that two opens in a row are never told as one (`inotify(7)` joins an
/// event to the same one unread before it).
fn opens_of(file: &std::path::Path) -> OwnedFd {
    let watch = inotify::init(CreateFlags::NONBLOCK).expect("an inotify descriptor");
    inotify::add_watch(
        &watch,
        file,
        WatchFlags::OPEN | WatchFlags::CLOSE_WRITE | WatchFlags::CLOSE_NOWRITE,
    )
    .expect("the file watched");
    watch
}

/// Until `watch` ([`opens_of`]) says its file was opened `times` times,
/// within [`Timeout::Start`]: `what` said where it was not, with how many
/// opens came.
fn opened(what: &str, watch: &OwnedFd, times: usize) {
    let deadline = Instant::now() + Timeout::Start.duration();
    let mut opens = 0;
    let mut buffer = [0_u8; 4096];
    while opens < times {
        let told = atomos_testkit::polled::within(deadline, |left| {
            poll(&mut [PollFd::new(watch, PollFlags::IN)], Some(left))
        })
        .unwrap_or_else(|error| panic!("{what}: {}", atomos_error::said(&error)));
        assert!(
            told > 0,
            "{what}: {opens} of {times} opens, not within Timeout::Start"
        );
        loop {
            match inotify::read_events(watch, &mut buffer) {
                Ok(events) => {
                    opens += events
                        .iter()
                        .filter(|event| event.mask.contains(EventFlags::OPEN))
                        .count();
                }
                Err(Errno::AGAIN) => break,
                Err(error) => panic!("{what}: {}", atomos_error::said(&error)),
            }
        }
    }
}

/// The driver started on `fixture` with a stage that sleeps until it is
/// ended, deaf to `SIGTERM` where `deaf`, what it says written to
/// `said`: the reaper started, once the stage runs, and the stage's
/// process and its child.
fn sleeping(
    fixture: &Fixture,
    deaf: bool,
    said: &std::path::Path,
) -> (std::process::Child, [String; 2]) {
    fixture.audited();
    let pids = fixture.directory.path().join("pids");
    let history = fixture.history();
    let environment: Vec<(&str, &std::ffi::OsStr)> = vec![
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
    atomos_testkit::told::pipe(&pids);
    let driver = signalled(fixture, &["ci", "clippy", "contract"], &environment, said);
    let read = atomos_testkit::told::told("the stage sleeps", &pids, Timeout::Start);
    // The stage's jobs of the driver's own beside it ended, each log
    // written whole as its job ends: a stage is kept only once each of its
    // jobs ended, and one asked to end is not. Looked at again as each
    // log of the run's directory -- the one whose stage sleeps -- is closed
    // after it was written (`IN_CLOSE_WRITE`).
    let run = std::fs::read_dir(fixture.directory.path().join("target/ci"))
        .expect("the runs' directory")
        .flatten()
        .map(|run| run.path())
        .find(|run| run.join("contract-legacy.log").is_file())
        .expect("the directory of the run whose stage sleeps");
    assert!(
        atomos_testkit::watched::until(&run, WatchFlags::CLOSE_WRITE, Timeout::Start, || {
            ["contract-cryptography.log", "contract-suites.log"]
                .iter()
                .all(|log| std::fs::metadata(run.join(log)).is_ok_and(|log| log.len() > 0))
        }),
        "the driver's own jobs ended, not within Timeout::Start"
    );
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

/// The driver started on `fixture` with `arguments` and `environment`, its
/// build directory the fixture's, what it says written to `said` -- a
/// program to be sent a signal, in a group of its own, as a shell's job
/// has: what a test sends that group reaches nothing of the test's. Waited
/// for by [`status_of`].
pub(crate) fn signalled(
    fixture: &Fixture,
    arguments: &[&str],
    environment: &[(&str, &std::ffi::OsStr)],
    said: &std::path::Path,
) -> std::process::Child {
    let mut command = atomos_testkit::run::command(PROGRAM);
    command
        .args(arguments)
        .current_dir(fixture.root())
        .env_remove(atomos_ci::base::VARIABLE)
        .envs(fixture.toolchain())
        .env("CARGO_TARGET_DIR", fixture.directory.path().join("target"))
        .process_group(0)
        .stdin(std::process::Stdio::null())
        .stdout(std::fs::File::create(said).expect("made"))
        .stderr(std::fs::File::create(said.with_extension("errors")).expect("made"));
    for (name, value) in environment {
        command.env(name, value);
    }
    command.spawn().expect("the driver started")
}

/// `signal` sent to the process `pid`.
pub(crate) fn send(signal: &str, pid: &str) {
    let killed = atomos_testkit::run::command("kill")
        .args([signal, pid])
        .status()
        .expect("kill ran");
    assert!(killed.success(), "kill {signal} {pid}");
}

/// The reaper's status, its end waited for on its own time and it killed
/// where it overran (§5d rule 35): driven while it runs, so no Run.
pub(crate) fn status_of(mut reaper: std::process::Child) -> std::process::ExitStatus {
    let ended = atomos_testkit::run::ended(&reaper, Timeout::Answer).expect("waited for");
    assert!(ended, "the reaper did not end within Timeout::Answer");
    atomos_testkit::run::reaped(&mut reaper, Timeout::Answer).expect("its status")
}

/// The driver started on `fixture` with a stage that sleeps until it is
/// ended, deaf to `SIGTERM` where `deaf`; ended by `SIGTERM` to the process
/// a person started once the stage runs. Its status, and the stage's
/// process and its child.
fn ended_while_running(fixture: &Fixture, deaf: bool) -> (std::process::ExitStatus, [String; 2]) {
    let said = fixture.directory.path().join("said");
    let (reaper, pids) = sleeping(fixture, deaf, &said);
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
        let (reaper, pids) = sleeping(&fixture, deaf, &said);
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
    let (reaper, pids) = sleeping(&fixture, false, &said);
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
        let (reaper, pids) = sleeping(&fixture, deaf, &said);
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
        let (reaper, [stage, _]) = sleeping(&fixture, false, &said);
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
        // A build holds the profile directory, a sweep the run lock: here
        // the test itself, by flock(2) as each does, until it lets go -- no
        // process of its own that holds it, so nothing of it outlives the
        // test.
        let lock = fixture.root().join(held);
        std::fs::create_dir_all(lock.parent().expect("a directory")).expect("made");
        let holder = Locked::try_exclusive(locked::opened(&lock, true).expect("made"))
            .expect("the lock held by the test");
        // The driver's tries of the lock, each an open of it, said from
        // here on: the test's own open is before.
        let tries = opens_of(&lock);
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
        // The sweep or the hold tries the lock the test holds, each try an
        // open of it: the first, taken without waiting, found it held; the
        // second is a try of its wait.
        opened(
            &format!("{held}: the driver's tries of the lock"),
            &tries,
            2,
        );
        let asked = Instant::now();
        send("-TERM", &reaper.id().to_string());
        let errors = reaper.stderr.take().expect("its errors");
        let status = status_of(reaper);
        drop(holder);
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
