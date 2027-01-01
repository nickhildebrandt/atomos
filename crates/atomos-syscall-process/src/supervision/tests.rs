// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! The runner's own tests: each requirement of the module's words, with its
//! technique and oracle named. What a signal this process notes does to a
//! wait is the whole process's, and is held in `tests/own.rs`.

use std::os::fd::AsFd as _;
use std::path::Path;
use std::time::{Duration, Instant};

use super::started::readable;
use super::{
    Bound, Clock, Deadline, Destination, Environment, Error, Exit, GRACE, Program, Stop, Streams,
    Waited,
};
use crate::Errno;
use crate::process::{Pid, pidfd_open};

/// A bound no test's program comes near unless it hangs: the test kit's
/// start of a program.
const LONG: Duration = atomos_testkit::timeout::Timeout::Start.duration();

/// A bound a program that sleeps a minute is held to.
const SHORT: Duration = Duration::from_millis(300);

/// The path the shells of these tests find their programs on.
const PATH: (&str, &str) = ("PATH", "/usr/bin:/bin");

/// `script` run by the shell, in `environment`.
#[expect(
    clippy::disallowed_methods,
    reason = "the runner's own tests start the programs they hold it to (decision 0200, roadmap M0.294)"
)]
fn shell(script: &str, environment: Environment) -> Program {
    Program::new("/bin/sh", environment).args(["-c", script])
}

/// `script` run by the shell, given only a path.
fn sh(script: &str) -> Program {
    shell(script, Environment::only([PATH]))
}

/// Whether the process `pid` ends within [`LONG`]: it is gone, or its
/// pidfd says it ended -- a zombie its parent has not reaped yet counts
/// (`pidfd_open(2)`). A group's kill is delivered, not done, when `kill(2)`
/// returns, so its end is waited for, as an event.
fn gone(pid: u32) -> bool {
    let Some(pid) = Pid::from_raw(i32::try_from(pid).expect("an ID")) else {
        return true;
    };
    match pidfd_open(pid, 0) {
        Err(errno) if errno == Errno::SRCH => true,
        Err(errno) => panic!("pidfd_open: {errno:?}"),
        Ok(pidfd) => readable(&[pidfd.as_fd()], Some(LONG)).expect("polled") == [true],
    }
}

/// `script` run by the shell in `environment`, once it said `ready` on its
/// output -- which the test takes, and lets go of -- so that a bound held
/// to it after counts from a program that runs as the test means, however
/// long the machine took to start it.
fn ready(script: &str, environment: Environment) -> super::Started {
    use std::io::Read as _;
    let mut started = shell(script, environment)
        .start(Streams::Piped, |_| {})
        .expect("started");
    let mut said = [0_u8; 6];
    started
        .take_output()
        .expect("its output")
        .read_exact(&mut said)
        .expect("it says it is ready");
    assert_eq!(&said, b"ready\n");
    started
}

/// The ID a process wrote to `file`.
fn written_id(file: &Path) -> u32 {
    std::fs::read_to_string(file)
        .expect("the ID written")
        .trim()
        .parse()
        .expect("an ID")
}

/// Verifies: REQ-CI-359. Technique: state-transition, partition. Oracle: observation.
/// A program and everything it starts end as one when its bound is met -- for
/// every caller's policy. Inputs: state transition, partitioned over the
/// three environments. Decided by: `pidfd_open(2)` -- the grandchild is gone,
/// or its pidfd says it ended, after the call.
#[test]
fn a_program_past_its_bound_ends_with_what_it_started_in_every_environment() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    for (index, environment) in [
        Environment::Machine,
        Environment::Fixed,
        Environment::only([PATH]),
    ]
    .into_iter()
    .enumerate()
    {
        let file = directory.path().join(format!("grandchild-{index}"));
        let mut started = ready(
            &format!(
                "sleep 60 >/dev/null & echo $! >{}; echo ready; exec sleep 60",
                file.display()
            ),
            environment,
        );
        let began = Instant::now();
        let waited = started.wait(&mut Deadline::within(SHORT), None);
        assert_eq!(waited.expect("waited"), Waited::Overran);
        assert!(began.elapsed() >= SHORT);
        assert!(began.elapsed() < GRACE, "asked to end, it ended at once");
        let grandchild = written_id(&file);
        assert!(gone(grandchild), "the grandchild {grandchild} runs on");
    }
}

/// Verifies: REQ-CI-359. Technique: state-transition, partition -- a run
/// with a control group of its own and one without. Oracle: observation.
/// What a program left running in its group when it ended by itself is
/// given a [`GRACE`] -- what of it ends with it, a test's profile of its
/// coverage being written, is never cut off at once (the CI's scheduler's
/// rule) -- and then, where the run has a control group of its own, ended
/// with it (D-20261231-1827); without one, it is left its own. The program
/// is reaped either way. Inputs: state transition. Decided by: proc(5) and
/// the process's pidfd -- the process left ended with the run's group, or
/// there and no zombie, then ended by the test.
#[test]
fn what_a_program_that_ended_by_itself_leaves_in_its_group_is_given_its_grace() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let file = directory.path().join("left");
    let mut started = sh(&format!(
        "sleep 60 >/dev/null 2>&1 & echo $! >{}; exit 4",
        file.display()
    ))
    .start(Streams::Piped, |_| {})
    .expect("started");
    let grouped = started.control_group().is_some();
    let began = Instant::now();
    let said = started
        .output(&mut Deadline::within(LONG), None)
        .expect("ran");
    assert_eq!(said.exit, Exit::Code(4));
    let left = written_id(&file);
    if grouped {
        assert!(began.elapsed() >= GRACE, "given its grace first");
        assert!(gone(left), "ended with the run's group");
        return;
    }
    let stat = std::fs::read_to_string(format!("/proc/{left}/stat")).expect("it runs on");
    assert!(!stat.contains(") Z "), "{stat}");
    let pid = Pid::from_raw(i32::try_from(left).expect("an ID")).expect("an ID");
    crate::process::kill_process(pid, crate::process::Signal::KILL).expect("ended");
    assert!(gone(left));
}

/// Verifies: REQ-CI-359. Technique: state-transition. Oracle: observation.
/// What a program left running in its group when it ended by itself is
/// ended with it where its caller wants it whole
/// ([`Program::ends_its_group`]), and the program is reaped. A leftover
/// that holds its output holds the wait as any writer does: its output is
/// not finished (the engine's variables' contract). Inputs: the same
/// program as above, asked whole. Decided by: `pidfd_open(2)` -- what it
/// left is gone once the output is answered.
#[test]
fn what_a_program_that_ended_by_itself_leaves_in_its_group_is_ended_where_it_is_asked_whole() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let file = directory.path().join("left");
    let said = sh(&format!(
        "sleep 60 >/dev/null 2>&1 & echo $! >{}; exit 4",
        file.display()
    ))
    .ends_its_group()
    .output(Bound::Within(LONG), None)
    .expect("ran");
    assert_eq!(said.exit, Exit::Code(4));
    assert!(gone(written_id(&file)));
}

/// Verifies: REQ-CI-359. Technique: state-transition. Oracle: specification.
/// How a program ended is said again once it was reaped, and never waited
/// for anew: its ID may be another's by then. Inputs: a program waited for,
/// then asked again. Decided by: the status it ended with.
#[test]
fn how_a_reaped_program_ended_is_said_again_without_a_wait() {
    let mut started = sh("exit 3")
        .start(Streams::Discarded, |_| {})
        .expect("started");
    let waited = started
        .wait(&mut Deadline::within(LONG), None)
        .expect("waited");
    assert_eq!(waited, Waited::Exited(Exit::Code(3)));
    assert_eq!(started.waited().expect("said again"), Exit::Code(3));
    assert!(started.ended().expect("ended"));
}

/// Verifies: REQ-CI-359. Technique: boundary. Oracle: specification.
/// Both streams are read as they come, so that a program that fills both
/// pipes past their capacity ends and says all it said. Inputs: boundary --
/// four times a pipe's 64 KiB on each. Decided by: the bytes written.
#[test]
fn a_program_that_fills_both_pipes_ends_and_is_heard_whole() {
    let said = sh("head -c 262144 /dev/zero; head -c 262144 /dev/zero >&2; echo end")
        .output(Bound::Within(LONG), None)
        .expect("ran");
    assert_eq!(said.exit, Exit::Code(0));
    assert_eq!(said.output.len(), 262_144 + 4);
    assert!(said.output.ends_with(b"end\n"));
    assert_eq!(said.errors, vec![0_u8; 262_144]);
}

/// Verifies: REQ-CI-359. Technique: partition. Oracle: specification.
/// Merged, both streams are one, in the order said. Inputs: example. Decided
/// by: the order written.
#[test]
fn merged_streams_are_heard_in_the_order_they_were_said() {
    let said = sh("echo one; echo two >&2; echo three")
        .merged()
        .output(Bound::Within(LONG), None)
        .expect("ran");
    assert_eq!(said.output, b"one\ntwo\nthree\n");
    assert_eq!(said.errors, b"");
}

/// Verifies: REQ-CI-359. Technique: boundary. Oracle: specification.
/// An output past its cap ends the program rather than being read further.
/// Inputs: boundary -- at the cap, and a byte past it. Decided by: the cap.
#[test]
fn a_program_that_says_more_than_its_cap_is_ended() {
    let at = sh("head -c 1000 /dev/zero")
        .capped(1000)
        .output(Bound::Within(LONG), None)
        .expect("ran");
    assert_eq!(at.output.len(), 1000);
    let began = Instant::now();
    let past = sh("head -c 1001 /dev/zero; exec sleep 60")
        .capped(1000)
        .output(Bound::Within(LONG), None);
    assert!(
        matches!(past, Err(Error::Excess { cap: 1000, .. })),
        "{past:?}"
    );
    assert!(began.elapsed() < GRACE, "ended as it said too much");
}

/// Verifies: REQ-CI-359. Technique: state-transition. Oracle: specification.
/// A bound is the caller's clock's, and the end is an event: the program's
/// pidfd wakes the wait, no look after a pause. Inputs: a stand-in clock that
/// counts how often it is asked, with a rest far beyond the program's run.
/// Decided by: the count -- one wait, woken once by the end.
#[test]
fn the_end_wakes_the_wait_and_nothing_else_does() {
    struct Counted {
        asked: u32,
    }
    impl Clock for Counted {
        fn rest(&mut self) -> Option<Duration> {
            self.asked += 1;
            Some(LONG)
        }
        fn within(&self) -> Duration {
            LONG
        }
    }
    let mut started = sh("sleep 0.3")
        .start(Streams::Discarded, |_| {})
        .expect("started");
    let mut clock = Counted { asked: 0 };
    let began = Instant::now();
    assert_eq!(
        started.wait(&mut clock, None).expect("waited"),
        Waited::Exited(Exit::Code(0))
    );
    assert!(began.elapsed() < LONG);
    assert_eq!(clock.asked, 1, "woken by its end alone");
    assert!(started.processor().is_some());
    assert_eq!(started.id(), None, "reaped");
}

/// Verifies: REQ-CI-359. Technique: boundary. Oracle: specification.
/// A clock of the caller's that says its bound is met ends the wait at once,
/// whatever the clock. Inputs: boundary -- a clock met before the first wait.
/// Decided by: the clock.
#[test]
fn a_clock_met_at_once_ends_the_program_at_once() {
    struct Met;
    impl Clock for Met {
        fn rest(&mut self) -> Option<Duration> {
            None
        }
        fn within(&self) -> Duration {
            Duration::ZERO
        }
    }
    let mut started = sh("exec sleep 60")
        .start(Streams::Piped, |_| {})
        .expect("started");
    let began = Instant::now();
    assert!(matches!(
        started.output(&mut Met, None),
        Err(Error::Overran { .. })
    ));
    assert!(began.elapsed() < GRACE);
    assert!(started.overran(Duration::ZERO));
    assert!(started.asked());
}

/// Verifies: REQ-CI-359. Technique: boundary. Oracle: observation.
/// TERM first, KILL a grace later. Inputs: boundary at the grace -- a program
/// that traps TERM and says so, and one deaf to it. Decided by: the mark it
/// wrote; the clock against GRACE.
#[test]
fn a_program_is_asked_to_end_first_and_killed_a_grace_later_where_it_is_deaf() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let mark = directory.path().join("mark");
    let mut asked = ready(
        &format!(
            "trap 'echo asked >{}; exit 0' TERM; echo ready; sleep 60 & wait",
            mark.display()
        ),
        Environment::only([PATH]),
    );
    let waited = asked.wait(&mut Deadline::within(SHORT), None);
    assert_eq!(waited.expect("waited"), Waited::Overran);
    assert_eq!(std::fs::read_to_string(&mark).expect("its mark"), "asked\n");

    let mut deaf = ready(
        "trap '' TERM; echo ready; while :; do sleep 1; done",
        Environment::only([PATH]),
    );
    let began = Instant::now();
    let waited = deaf.wait(&mut Deadline::within(SHORT), None);
    assert_eq!(waited.expect("waited"), Waited::Overran);
    assert!(
        began.elapsed() >= SHORT + GRACE,
        "killed before its grace: {:?}",
        began.elapsed()
    );
    assert!(began.elapsed() < SHORT + GRACE + LONG);
}

/// Verifies: REQ-CI-359. Technique: partition. Oracle: observation.
/// A program's environment is exactly its policy's, with what its caller
/// named over it. Inputs: partition over the three environments. Decided by:
/// proc(5), its `/proc/<pid>/environ`.
#[test]
fn a_program_s_environment_is_its_policy_s_exactly() {
    let environ = |environment: Environment| -> Vec<String> {
        use std::io::Read as _;
        // It says it runs once it does, its environment then its own, and
        // waits for its input's end, which the test holds; `read` fails
        // at that end, which is no failure of the program's.
        let mut started = shell("echo running; read nothing || :", environment)
            .env("ATOMOS_NAMED", "named")
            .env_remove("HOME")
            .input_kept()
            .start(Streams::Piped, |_| {})
            .expect("started");
        let mut running = [0_u8; 8];
        started
            .take_output()
            .expect("its output")
            .read_exact(&mut running)
            .expect("it runs");
        assert_eq!(&running, b"running\n");
        let pid = started.id().expect("running").as_raw_nonzero().get();
        let read = std::fs::read(format!("/proc/{pid}/environ")).expect("its environment");
        drop(started.take_input());
        let mut clock = Deadline::within(LONG);
        assert_eq!(
            started.wait(&mut clock, None).expect("waited"),
            Waited::Exited(Exit::Code(0))
        );
        let mut variables: Vec<String> = read
            .split(|byte| *byte == 0)
            .filter(|variable| !variable.is_empty())
            .map(|variable| String::from_utf8_lossy(variable).into_owned())
            .collect();
        variables.sort();
        variables
    };
    let named = "ATOMOS_NAMED=named".to_owned();

    let mut machine: Vec<String> = std::env::vars()
        .filter(|(name, _)| name != "HOME")
        .map(|(name, value)| format!("{name}={value}"))
        .chain([named.clone()])
        .collect();
    machine.sort();
    assert_eq!(environ(Environment::Machine), machine);

    let fixed = environ(Environment::Fixed);
    assert!(fixed.contains(&"LC_ALL=C.UTF-8".to_owned()));
    assert!(fixed.contains(&"TZ=UTC".to_owned()));
    assert!(fixed.contains(&named));
    // The test runs under cargo, which set its package's variables: none
    // reaches the program, and no locale of the caller's.
    assert_eq!(
        std::env::var("CARGO_PKG_NAME").as_deref(),
        Ok("atomos-syscall-process")
    );
    assert!(fixed.iter().all(|variable| {
        !variable.starts_with("CARGO_PKG_")
            && !variable.starts_with("CARGO_MANIFEST_")
            && !variable.starts_with("LANG=")
            && !variable.starts_with("HOME=")
    }));

    assert_eq!(
        environ(Environment::only([PATH, ("HOME", "/nowhere")])),
        vec![
            "ATOMOS_NAMED=named".to_owned(),
            "PATH=/usr/bin:/bin".to_owned()
        ]
    );
}

/// Verifies: REQ-CI-359. Technique: state-transition. Oracle: specification.
/// A caller's stop ends the wait as an event, and one set before the wait
/// ends it at once. Inputs: state transition -- the stop set as the program
/// says it runs, and set already. Decided by: how the wait ended; the clock
/// against the bound.
#[test]
fn a_stop_set_while_a_program_runs_ends_it_with_its_group() {
    let stop = Stop::new();
    let mut started = sh("echo running; exec sleep 60")
        .start(Streams::Piped, |_| {})
        .expect("started");
    let mut clock = Deadline::within(LONG);
    let began = Instant::now();
    let ran = started.output_answered(&mut clock, Some(&stop), &mut |said| {
        if said == b"running\n" {
            stop.set();
        }
    });
    assert!(matches!(ran, Err(Error::Stopped { .. })), "{ran:?}");
    assert!(began.elapsed() < LONG);
    assert!(started.asked());
    // Set again, it stays set, and wakes nothing twice.
    stop.set();

    let began = Instant::now();
    let ran = sh("exec sleep 60").output(Bound::Within(LONG), Some(&stop));
    assert!(matches!(ran, Err(Error::Stopped { .. })), "{ran:?}");
    assert!(began.elapsed() < GRACE);
}

/// Verifies: REQ-CI-359. Technique: state-transition. Oracle: specification.
/// Standard input given is read to its end; kept, its caller answers what the
/// program says as it says it. Inputs: example and state transition. Decided
/// by: what the program echoed.
#[test]
fn a_program_is_given_its_input_or_answered_as_it_asks() {
    let said = sh("tr a-z A-Z")
        .input("loud\n".repeat(100_000))
        .output(Bound::Within(LONG), None)
        .expect("ran");
    assert_eq!(said.output, "LOUD\n".repeat(100_000).as_bytes());

    let mut started = sh("echo name?; read name; echo \"hello $name\"")
        .input_kept()
        .start(Streams::Piped, |_| {})
        .expect("started");
    let mut input = started.take_input();
    assert!(started.take_input().is_none(), "taken once");
    let mut clock = Deadline::within(LONG);
    let said = started
        .output_answered(&mut clock, None, &mut |said| {
            use std::io::Write as _;
            if said == b"name?\n"
                && let Some(mut input) = input.take()
            {
                input.write_all(b"atomos\n").expect("answered");
            }
        })
        .expect("ran");
    assert_eq!(said.output, b"name?\nhello atomos\n");
}

/// Verifies: REQ-CI-359. Technique: partition. Oracle: specification.
/// A program's streams go where its caller sends them: both into one file
/// in the order written, each into its own, or one of them nowhere.
/// Inputs: the three ways of a file, over one program that says a line on
/// each stream. Decided by: each file's bytes once the program ended.
#[test]
fn a_program_s_streams_go_into_the_files_its_caller_names() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let file = |name: &str| {
        let path = directory.path().join(name);
        (std::fs::File::create(&path).expect("made"), path)
    };
    let ran = |streams: Streams| {
        let mut started = sh("echo out; echo err >&2")
            .start(streams, |_| {})
            .expect("started");
        started
            .finished(&mut Deadline::within(LONG), None)
            .expect("ran")
    };
    let read = |path: &Path| std::fs::read(path).expect("read");

    let (both, both_path) = file("both");
    assert!(ran(Streams::Into(both)).success());
    assert_eq!(read(&both_path), b"out\nerr\n");

    let ((output, output_path), (errors, errors_path)) = (file("output"), file("errors"));
    let streams = Streams::Apart {
        output: Destination::Into(output),
        errors: Destination::Into(errors),
    };
    assert!(ran(streams).success());
    assert_eq!(
        (read(&output_path), read(&errors_path)),
        (b"out\n".to_vec(), b"err\n".to_vec())
    );

    let (errors, errors_path) = file("errors alone");
    let streams = Streams::Apart {
        output: Destination::Discarded,
        errors: Destination::Into(errors),
    };
    assert!(ran(streams).success());
    assert_eq!(read(&errors_path), b"err\n");

    // Its output handed on as the caller's own: the test's, which the
    // harness shows; its errors still the file's alone.
    let (errors, errors_path) = file("errors beside the caller's output");
    let streams = Streams::Apart {
        output: Destination::Callers,
        errors: Destination::Into(errors),
    };
    assert!(ran(streams).success());
    assert_eq!(read(&errors_path), b"err\n");
}

/// Verifies: REQ-CI-359. Technique: partition -- a capped program's output
/// collected by the runner, handed on into a file, and taken by its caller.
/// Oracle: specification (D-20261231-1909: a stream meant for somebody is
/// handed on; the cap holds only for what the caller collects). Decided
/// by: how each run ended, and every byte where it went.
#[test]
fn a_cap_holds_for_what_the_runner_collects_and_never_for_a_stream_handed_on() {
    use std::io::Read as _;

    let script = "head -c 4096 /dev/zero";
    let collected = sh(script).capped(64).output(Bound::Within(LONG), None);
    assert!(
        matches!(collected, Err(Error::Excess { cap: 64, .. })),
        "{collected:?}"
    );

    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let path = directory.path().join("stream");
    let file = std::fs::File::create(&path).expect("made");
    let mut started = sh(script)
        .capped(64)
        .start(
            Streams::Apart {
                output: Destination::Into(file),
                errors: Destination::Discarded,
            },
            |_| {},
        )
        .expect("started");
    let exit = started
        .finished(&mut Deadline::within(LONG), None)
        .expect("handed on whole");
    assert!(exit.success());
    assert_eq!(std::fs::read(&path).expect("read").len(), 4096);

    let mut started = sh(script)
        .capped(64)
        .start(Streams::Piped, |_| {})
        .expect("started");
    let mut taken = started.take_output().expect("its output");
    let mut stream = Vec::new();
    taken.read_to_end(&mut stream).expect("read by its caller");
    let said = started
        .output(&mut Deadline::within(LONG), None)
        .expect("taken whole by its caller");
    assert!(said.exit.success());
    assert_eq!(stream.len(), 4096);
    assert_eq!(said.output, b"");
}

/// Verifies: REQ-CI-359. Technique: state-transition. Oracle: specification.
/// Its errors apart, a caller hearing them is told them whole as they grow,
/// and answering its output is told its output alone. Inputs: a program
/// that says on standard error that it waits, and goes on only once its
/// caller, hearing it, answers. Decided by: what each was told, and what
/// the program said on each stream.
#[test]
fn a_caller_hears_the_errors_apart_as_they_grow() {
    let mut started = sh("echo waits >&2; read go; echo \"$go\"; echo done >&2")
        .input_kept()
        .start(Streams::Piped, |_| {})
        .expect("started");
    let mut input = started.take_input();
    let (mut answered, mut heard) = (Vec::new(), Vec::new());
    let mut clock = Deadline::within(LONG);
    let said = started
        .output_heard(
            &mut clock,
            None,
            &mut |said| answered.push(said.to_vec()),
            &mut |errors| {
                use std::io::Write as _;
                heard.push(errors.to_vec());
                if errors == b"waits\n"
                    && let Some(mut input) = input.take()
                {
                    input.write_all(b"go on\n").expect("answered");
                }
            },
        )
        .expect("ran");
    assert_eq!(said.output, b"go on\n");
    assert_eq!(said.errors, b"waits\ndone\n");
    assert_eq!(answered.last().map(Vec::as_slice), Some(&b"go on\n"[..]));
    assert!(answered.iter().all(|told| told.starts_with(b"go on")));
    assert_eq!(heard.first().map(Vec::as_slice), Some(&b"waits\n"[..]));
    assert_eq!(heard.last().map(Vec::as_slice), Some(&b"waits\ndone\n"[..]));
}

/// Verifies: REQ-CI-359. Technique: fault-injection. Oracle: observation.
/// A program that cannot be started is said so, and one that started is said
/// as a person types it. Inputs: error guessing. Decided by: the kernel's
/// ENOENT.
#[test]
fn a_program_that_is_not_there_is_said_with_why() {
    #[expect(
        clippy::disallowed_methods,
        reason = "the runner's own tests start the programs they hold it to (decision 0200, roadmap M0.294)"
    )]
    let missing = Program::new("/nonexistent/program", Environment::only([PATH])).arg("x");
    assert_eq!(missing.said(), "/nonexistent/program x");
    assert_eq!(missing.file(), "/nonexistent/program");
    assert_eq!(missing.arguments(), ["x"]);
    match missing.output(Bound::Within(LONG), None) {
        Err(Error::Start { program, source }) => {
            assert_eq!(program, "/nonexistent/program x");
            assert_eq!(source.kind(), std::io::ErrorKind::NotFound);
        }
        other => panic!("{other:?}"),
    }
}

/// Verifies: REQ-CI-359. Technique: state-transition. Oracle: specification.
/// A supervisor that follows many programs holds each to its bound without
/// waiting: left alone before it, asked to end past it, killed a grace after.
/// Inputs: state transition. Decided by: whether it was asked, and its end.
#[test]
fn a_program_held_without_waiting_is_asked_to_end_past_its_bound() {
    let mut started = sh("exec sleep 60")
        .start(Streams::Discarded, |_| {})
        .expect("started");
    started.hold_to(LONG).expect("held");
    assert!(!started.overran(LONG) && !started.asked());
    started.hold_to(Duration::ZERO).expect("held");
    assert!(started.overran(LONG) && started.asked());
    assert!(started.overran_at().is_some());
    let mut clock = Deadline::within(LONG);
    assert_eq!(
        started.wait(&mut clock, None).expect("waited"),
        Waited::Overran
    );
    assert!(started.elapsed() < LONG);
    assert!(
        started
            .account()
            .is_some_and(|account| account.contains(") Z "))
    );
}

/// Verifies: REQ-CI-359. Technique: partition. Oracle: reference.
/// An end is said as the standard library says one, and as a shell reports
/// it. Inputs: partition -- a status, a signal. Decided by: std's `ExitStatus`
/// and the shell's 128 + n.
#[test]
fn an_exit_is_said_as_the_standard_library_and_a_shell_say_it() {
    assert_eq!(Exit::Code(3).to_string(), "exit status: 3");
    assert_eq!(Exit::Signal(9).to_string(), "signal: 9 (SIGKILL)");
    assert_eq!(Exit::Code(3).status(), 3);
    assert_eq!(Exit::Signal(9).status(), 137);
    assert!(Exit::Code(0).success());
    assert!(!Exit::Signal(9).success());
    let killed = sh("kill -9 $$")
        .output(Bound::Within(LONG), None)
        .expect("ran");
    assert_eq!(killed.exit, Exit::Signal(9));
}

/// Verifies: REQ-CI-359. Technique: partition. Oracle: specification.
/// A program the caller keeps is laid from the same program, directory and
/// environment, its group and streams the caller's. Inputs: example. Decided
/// by: the command's own account of itself.
#[test]
fn a_kept_program_s_command_is_laid_as_the_runner_lays_it() {
    let command = sh("true")
        .env("TZ", "Europe/Berlin")
        .current_dir("/")
        .command();
    assert_eq!(command.get_program(), "/bin/sh");
    assert_eq!(command.get_args().collect::<Vec<_>>(), ["-c", "true"]);
    assert_eq!(command.get_current_dir(), Some(Path::new("/")));
    let mut variables: Vec<_> = command.get_envs().collect();
    variables.sort();
    assert_eq!(
        variables,
        [
            (
                std::ffi::OsStr::new("PATH"),
                Some(std::ffi::OsStr::new("/usr/bin:/bin"))
            ),
            (
                std::ffi::OsStr::new("TZ"),
                Some(std::ffi::OsStr::new("Europe/Berlin"))
            ),
        ]
    );
    let unlimited = sh("true").output(Bound::Unlimited, None).expect("ran");
    assert_eq!(unlimited.exit, Exit::Code(0));
    assert_eq!(Bound::Unlimited.clock().within(), Duration::MAX);
}

/// Verifies: REQ-CI-359. Technique: partition. Oracle: observation.
/// What a program spent of the processor is known once it is reaped, its work
/// and never its waits (CONTRIBUTING §5d rule 45). Inputs: partition -- a
/// program that spins, one that sleeps. Decided by: wait4(2)'s rusage.
#[test]
fn a_program_s_processor_time_is_its_work_never_its_waits() {
    let spent = |script: &str| {
        let mut started = sh(script)
            .start(Streams::Discarded, |_| {})
            .expect("started");
        assert_eq!(started.processor(), None, "not before it is reaped");
        let mut clock = Deadline::within(LONG);
        assert_eq!(
            started.wait(&mut clock, None).expect("waited"),
            Waited::Exited(Exit::Code(0))
        );
        started.processor().expect("reaped")
    };
    let working = spent("i=0; while [ $i -lt 400000 ]; do i=$((i + 1)); done");
    assert!(working >= Duration::from_millis(100), "{working:?}");
    let waiting = spent("exec sleep 1");
    assert!(waiting < Duration::from_millis(100), "{waiting:?}");
}

/// Verifies: REQ-CI-359. Technique: state-transition. Oracle: specification.
/// A program that ended before its bound is neither signalled nor said to
/// have overrun, and one its caller asked to end first is left to that.
/// Inputs: state transition. Decided by: its own status.
#[test]
fn a_program_that_ended_or_was_asked_first_is_not_held_past_its_bound() {
    let mut ended = sh("exit 5")
        .start(Streams::Discarded, |_| {})
        .expect("started");
    let mut clock = Deadline::within(LONG);
    // Its end waited for as an event, left unreaped by a supervisor's look.
    (ended.end_waiter())();
    ended.hold_to(Duration::ZERO).expect("held");
    assert!(!ended.asked() && !ended.overran(LONG));
    assert_eq!(
        ended.wait(&mut clock, None).expect("waited"),
        Waited::Exited(Exit::Code(5))
    );
    assert!(ended.id().is_none(), "reaped");

    let mut asked = sh("exec sleep 60")
        .start(Streams::Discarded, |_| {})
        .expect("started");
    asked.end();
    asked.hold_to(Duration::ZERO).expect("held");
    assert!(!asked.overran(Duration::ZERO));
    assert_eq!(asked.ended_within(GRACE).expect("ended"), Exit::Signal(15));
}

/// Verifies: REQ-CI-785. Technique: error guessing, the watcher replaced by
/// one that panics. Oracle: the panic's own message, caught where the end is
/// learnt, and the program's own status.
/// The runner says why a wait failed and never makes up an answer: a watcher
/// that panicked passes its panic on to whatever learns the program's end,
/// never a time of its own; the program is still reaped (moved here from the
/// CI's driver with the watcher, decision 0200).
#[test]
fn a_watcher_s_panic_reaches_whatever_learns_the_end() {
    let mut started = sh("exit 0")
        .start(Streams::Discarded, |_| {})
        .expect("started");
    (started.end_waiter())();
    let real = started
        .watcher
        .replace(std::thread::spawn(|| -> Result<Instant, Errno> {
            panic!("the watcher's own")
        }));
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| started.ended()))
        .expect_err("passed on");
    assert_eq!(caught.downcast_ref::<&str>(), Some(&"the watcher's own"));
    assert!(real.expect("a watcher").join().expect("it ended").is_ok());
    assert_eq!(started.waited().expect("reaped"), Exit::Code(0));
}

/// The ID the watcher that cannot be made was asked to watch.
static UNWATCHED: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

/// Verifies: REQ-CI-12. Technique: fault injection, a watcher that cannot be
/// made. Oracle: the program is gone -- its pidfd cannot be opened, or says it
/// ended -- and the start fails saying why.
/// No program outlives the value that holds it: where no thread can be made
/// to watch a started program's end -- the machine's processes and threads
/// all taken -- the program and its group are ended and the program reaped,
/// and the start fails saying why (moved here from the CI's driver with the
/// watcher, decision 0200).
#[test]
fn a_program_whose_end_no_thread_can_watch_is_ended_and_reaped() {
    use std::os::unix::process::CommandExt as _;
    use std::sync::atomic::Ordering;

    let program = sh("exec sleep 600");
    let mut command = program.command();
    command.process_group(0);
    let error = super::Started::spawned_in(
        &program,
        command,
        Streams::Discarded,
        |pid| {
            UNWATCHED.store(pid.as_raw_nonzero().get(), Ordering::SeqCst);
            Err(std::io::Error::from(std::io::ErrorKind::WouldBlock))
        },
        None,
    )
    .expect_err("no thread to watch it");
    assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
    let pid = UNWATCHED.load(Ordering::SeqCst);
    assert!(pid > 0, "it was started");
    assert!(gone(pid.cast_unsigned()), "it was ended");
    assert!(!Path::new(&format!("/proc/{pid}")).exists(), "and reaped");
}

/// The process whose ID the file at `path` holds, once a program wrote it
/// there: read as the program's end left it.
fn written_pid(path: &Path) -> u32 {
    std::fs::read_to_string(path)
        .expect("the ID written")
        .trim()
        .parse()
        .expect("an ID")
}

/// Verifies: REQ-CI-359. Technique: state-transition, partition -- a run
/// asked to end whose child left its process group by `setsid(2)` in a
/// double fork, where the run has a control group of its own and where it
/// has none. Oracle: specification (D-20261231-1827, one clean end of its
/// whole group; cgroup-v2.rst's `cgroup.kill`) and observation --
/// `pidfd_open(2)` of the child that left. Decided by: whether that child
/// ended with the run, and the run's group gone.
#[test]
fn a_child_that_left_the_process_group_ends_with_the_control_group() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let left = directory.path().join("left");
    let script = "(setsid sh -c 'echo $$ > \"$0.tmp\"; mv \"$0.tmp\" \"$0\"; exec sleep 600' \"$0\" \
                  </dev/null >/dev/null 2>&1 &); \
                  while [ ! -e \"$0\" ]; do sleep 0.01; done; echo left; exec sleep 600";
    let mut started = sh(script)
        .arg(&left)
        .start(Streams::Piped, |_| {})
        .expect("started");
    let group = started.control_group().cloned();
    let stop = Stop::new();
    let ran = started.output_answered(&mut Deadline::within(LONG), Some(&stop), &mut |said| {
        if said == b"left\n" {
            stop.set();
        }
    });
    assert!(matches!(ran, Err(Error::Stopped { .. })), "{ran:?}");
    let pid = written_pid(&left);
    if let Some(group) = group {
        assert!(gone(pid), "the child that left ended with the run's group");
        assert!(!group.path().exists(), "and the group was removed");
        assert!(started.control_group().is_none());
        return;
    }
    // No group of its own here: the child that left is not ended with the
    // run, as the module's words say, and the test ends it.
    let pid = Pid::from_raw(pid.cast_signed()).expect("an ID");
    let pidfd = pidfd_open(pid, 0).expect("still there");
    assert_eq!(
        readable(&[pidfd.as_fd()], Some(Duration::ZERO)).expect("polled"),
        [false],
        "outside a control group it outlives the run"
    );
    crate::process::kill_process(pid, crate::process::Signal::KILL).expect("ended by the test");
}

/// Verifies: REQ-CI-359. Technique: state-transition -- a program that
/// ended by itself, leaving in its control group a child that left its
/// process group and ends a moment later by itself. Oracle: specification
/// (the module's words: what is left is given a grace to end by itself,
/// then the group is removed). Decided by: the run's status, the child's
/// end and the group gone once the run was reaped.
#[test]
fn what_a_program_leaves_is_given_its_grace_and_its_group_removed() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let left = directory.path().join("left");
    let script = "(setsid sh -c 'echo $$ > \"$0.tmp\"; mv \"$0.tmp\" \"$0\"; exec sleep 1' \"$0\" \
                  </dev/null >/dev/null 2>&1 &); \
                  while [ ! -e \"$0\" ]; do sleep 0.01; done";
    let mut started = sh(script)
        .arg(&left)
        .start(Streams::Piped, |_| {})
        .expect("started");
    let group = started.control_group().cloned();
    let said = started
        .output(&mut Deadline::within(LONG), None)
        .expect("ended by itself");
    assert!(said.exit.success(), "{said:?}");
    if let Some(group) = group {
        // Reaped, the run gave the child its grace, and it ended in it.
        assert!(gone(written_pid(&left)));
        assert!(!group.path().exists(), "the group was removed");
    } else {
        assert!(gone(written_pid(&left)), "it ends by itself all the same");
    }
}

/// Verifies: REQ-CI-359. Technique: fault-injection -- a control group whose
/// `cgroup.procs` the kernel will not let the child write: a descriptor
/// open for reading alone. Oracle: specification (a placing the kernel
/// refuses fails the start with its error, and the group is removed).
/// Decided by: the start's error and the stand-in group gone.
#[test]
fn a_start_whose_control_group_refuses_it_fails_and_takes_the_group_away() {
    use std::os::unix::process::CommandExt as _;

    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let made = directory.path().join("group");
    std::fs::create_dir(&made).expect("made");
    let procs = directory.path().join("procs");
    std::fs::write(&procs, "").expect("laid");
    let unwritable = std::fs::File::open(&procs).expect("opened to read");
    let program = sh("exit 0");
    let mut command = program.command();
    command.process_group(0);
    let error = super::Started::spawned_in(
        &program,
        command,
        Streams::Discarded,
        super::started::watcher,
        Some((
            crate::control_group::Group::at(&made),
            std::os::fd::OwnedFd::from(unwritable),
        )),
    )
    .expect_err("the placing refused");
    assert_eq!(error.raw_os_error(), Some(libc::EBADF), "{error}");
    assert!(!made.exists(), "the group was taken away");
}

/// Verifies: REQ-CI-359. Technique: partition -- a hierarchy whose own group
/// this process may not write, and one whose group made beneath it has no
/// `cgroup.procs` of the kernel's. Oracle: specification (none where the
/// kernel does not let this process make and enter a group). Decided by:
/// what was given, and the stand-in left as it was.
#[test]
fn no_control_group_is_given_where_none_may_be_made_and_entered() {
    let root = tempfile::tempdir().expect("a directory of the test's own");
    let hierarchy = crate::control_group::Hierarchy {
        mount: root.path().join("groups"),
        processes: root.path().join("processes"),
    };
    std::fs::create_dir_all(hierarchy.processes.join("self")).expect("made");
    std::fs::create_dir_all(hierarchy.mount.join("own")).expect("made");
    std::fs::write(hierarchy.processes.join("self/cgroup"), "0::/own\n").expect("laid");
    // Its own group's `cgroup.procs` not there: no process may be moved.
    assert!(super::started::group_of_its_own(&hierarchy).is_none());
    // There, but a group made beneath it has none of the kernel's: the
    // group made is taken away again.
    std::fs::write(hierarchy.mount.join("own/cgroup.procs"), "").expect("laid");
    assert!(super::started::group_of_its_own(&hierarchy).is_none());
    let beneath: Vec<_> = std::fs::read_dir(hierarchy.mount.join("own"))
        .expect("read")
        .map(|entry| entry.expect("an entry").file_name())
        .collect();
    assert_eq!(beneath, ["cgroup.procs"]);
    // No list of its groups at all: none.
    std::fs::remove_file(hierarchy.processes.join("self/cgroup")).expect("taken away");
    assert!(super::started::group_of_its_own(&hierarchy).is_none());
}

/// Technique: partition over why a run did not come to its own end --
/// asked to end, by a noted signal or the caller's stop, against one that
/// ran past its bound, said more than its cap, or could not be started or
/// waited for. Oracle: the method's definition -- only an end that was
/// asked for is said to have been asked.
#[test]
fn only_a_program_asked_to_end_is_said_to_have_been_asked() {
    let program = || "sleep 60".to_owned();
    assert!(
        Error::Interrupted {
            program: program(),
            signal: 15
        }
        .asked()
    );
    assert!(Error::Stopped { program: program() }.asked());
    for unasked in [
        Error::Overran {
            program: program(),
            within: SHORT,
            said: Vec::new(),
        },
        Error::Excess {
            program: program(),
            cap: 1,
        },
        Error::Start {
            program: program(),
            source: std::io::Error::from(std::io::ErrorKind::NotFound),
        },
        Error::Wait {
            program: program(),
            source: std::io::Error::from(std::io::ErrorKind::Interrupted),
        },
    ] {
        assert!(!unasked.asked(), "{unasked}");
    }
}

/// Technique: boundary value -- a bound set at an instant gone by, half
/// of it spent, and one spent whole. Oracle: the definition of a bound
/// since an instant -- the rest is what is left of it, and a run is judged
/// by the time it ran from that instant.
#[test]
fn a_deadline_since_an_earlier_start_holds_only_what_is_left_of_it() {
    let began = Instant::now()
        .checked_sub(SHORT)
        .expect("the monotonic clock past its first moments");
    let mut half = Deadline::since(began, SHORT * 2);
    let rest = half.rest().expect("half of it left");
    assert!(rest <= SHORT, "{rest:?}");
    assert_eq!(half.within(), SHORT * 2);
    assert!(!half.overrun_by(SHORT * 2));
    assert!(half.overrun_by(SHORT * 2 + Duration::from_nanos(1)));
    let mut spent = Deadline::since(began, SHORT);
    assert_eq!(spent.rest(), None);
}
