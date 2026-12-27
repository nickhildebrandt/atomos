// SPDX-License-Identifier: Apache-2.0

//! The runner's own tests: each requirement of the module's words, with its
//! technique and oracle named. What a signal this process notes does to a
//! wait is the whole process's, and is held in `tests/own.rs`.

use std::os::fd::AsFd as _;
use std::path::Path;
use std::time::{Duration, Instant};

use super::started::readable;
use super::{
    Bound, Clock, Deadline, Environment, Error, Exit, GRACE, Program, Stop, Streams, Waited,
};
use crate::Errno;
use crate::process::{Pid, pidfd_open};

/// A bound no test's program comes near unless it hangs.
const LONG: Duration = Duration::from_secs(60);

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

/// Verifies: REQ-CI-359. Technique: state-transition. Oracle: observation.
/// What a program left running in its group when it ended by itself is left
/// its own -- what of it ends with it, a test's profile of its coverage being
/// written, is never cut off (the CI's scheduler's rule) --, and the program
/// is reaped. Inputs: state transition. Decided by: proc(5) -- the process
/// left is there and no zombie; the test then ends it, and its end is waited
/// for by its pidfd.
#[test]
fn what_a_program_that_ended_by_itself_leaves_in_its_group_is_left_its_own() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let file = directory.path().join("left");
    let said = sh(&format!(
        "sleep 60 >/dev/null 2>&1 & echo $! >{}; exit 4",
        file.display()
    ))
    .output(Bound::Within(LONG), None)
    .expect("ran");
    assert_eq!(said.exit, Exit::Code(4));
    let left = written_id(&file);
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
    assert!(stop.is_set());
    assert!(started.asked());
    // Set again, it stays set, and wakes nothing twice.
    stop.set();
    assert!(stop.is_set());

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
    assert!(started.elapsed() < LONG, "it runs");
    assert!(!started.due(LONG).expect("asked"));
    // Due past its bound, and no longer once asked to end.
    assert!(started.due(Duration::ZERO).expect("asked"));
    started.hold_to(Duration::ZERO).expect("held");
    assert!(started.overran(Duration::ZERO) && started.asked());
    assert!(!started.due(Duration::ZERO).expect("asked"));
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
    // Its end heard as an event, left unreaped by a supervisor's look.
    assert_eq!(
        readable(&[ended.pidfd().expect("its pidfd")], Some(LONG)),
        Ok(vec![true])
    );
    ended.hold_to(Duration::ZERO).expect("held");
    assert!(!ended.asked() && !ended.overran(Duration::ZERO));
    assert_eq!(
        ended.wait(&mut clock, None).expect("waited"),
        Waited::Exited(Exit::Code(5))
    );
    assert!(ended.pidfd().is_none(), "reaped");

    let mut asked = sh("exec sleep 60")
        .start(Streams::Discarded, |_| {})
        .expect("started");
    asked.end();
    asked.hold_to(Duration::ZERO).expect("held");
    assert!(!asked.overran(Duration::ZERO));
    assert_eq!(asked.stop().expect("stopped"), Exit::Signal(15));
    // Its end past the bound is its caller's doing, not an overrun.
    assert!(asked.ended_at().expect("looked").is_some());
    assert!(!asked.overran(Duration::ZERO));
}

/// Waited for until `started` has ended, and left unreaped (its pidfd turns
/// readable as it ends, `pidfd_open(2)`): whatever looks at it next looks
/// only after its end, as on a machine where the look was off the
/// processor.
fn after_its_end(started: &super::Started) {
    assert_eq!(
        readable(&[started.pidfd().expect("its pidfd")], Some(LONG)),
        Ok(vec![true]),
        "it never ended within LONG"
    );
}

/// Verifies: REQ-CI-13, REQ-CI-785. Technique: state-transition,
/// boundary-value. Oracle: specification (its own status, and the time
/// of its end as its watcher took it).
///
/// A program timed by its end that ended by its bound is not signalled,
/// nor said to have overrun, however late the look that learnt its end:
/// it is judged by the time of its end. Ended and unreaped, then reaped,
/// each look at or past the bound; a bound at its end, and one half as
/// long.
#[test]
fn a_program_that_ended_in_time_is_not_held_past_its_deadline() {
    let mut started = sh("exit 5")
        .timed_by_its_end()
        .start(Streams::Discarded, |_| {})
        .expect("started");
    after_its_end(&started);
    // The bound it met to the nanosecond, gone by before this look; and one
    // before its end, which it ran past.
    let ended_at = started.ended_at().expect("looked").expect("its end's time");
    assert!(ended_at <= Instant::now(), "never later than the look");
    let within = ended_at.duration_since(started.began());
    started.hold_to(within).expect("held");
    assert!(!started.asked());
    assert!(!started.overran(within));
    assert!(started.overran(within / 2));
    assert_eq!(
        started
            .wait(&mut Deadline::within(within), None)
            .expect("waited"),
        Waited::Exited(Exit::Code(5))
    );
    started.hold_to(within).expect("held");
    assert!(!started.overran(within));
    assert_eq!(
        started.ended_at().expect("looked"),
        Some(ended_at),
        "learnt once"
    );
    assert_eq!(started.elapsed(), within, "it ran to its end");
}

/// Verifies: REQ-CI-785 (decision 0200, a program held to a deadline): a
/// program timed by its end that ended later than its bound ran past it,
/// however late the wait looks.
/// Technique: state transition, the order forced -- the program ends past
/// its bound, and the wait's first look comes only after its end, as on a
/// machine where the wait was off the processor. Oracle: the program's own
/// sleep, twice as long as the bound it is to run past, which ends it no
/// sooner; and a bound of zero, which no program meets.
#[test]
fn a_program_that_ended_past_its_deadline_overran_however_late_the_look() {
    for (program, within, sleep) in [
        (
            sh(&format!("exec sleep {}", (SHORT * 2).as_secs_f64())),
            SHORT,
            SHORT * 2,
        ),
        (sh("true"), Duration::ZERO, Duration::ZERO),
    ] {
        let said = program.said();
        let mut started = program
            .timed_by_its_end()
            .start(Streams::Discarded, |_| {})
            .expect("started");
        after_its_end(&started);
        assert_eq!(
            started
                .wait(&mut Deadline::within(within), None)
                .expect("waited"),
            Waited::Overran,
            "{said}"
        );
        // Its end's time is its own: past the bound, and never sooner than
        // its sleep ended.
        let ran = started
            .ended_at()
            .expect("looked")
            .expect("its end's time")
            .duration_since(started.began());
        assert!(ran > within && ran >= sleep, "{said}: {ran:?}");
    }
}

/// Verifies: decision 0200. Technique: fault-injection (the watcher replaced
/// by one that panics). Oracle: observation (the panic's own message, caught
/// where the end is learnt, and the program's own status).
///
/// Decision 0200, the runner says why a wait failed and never makes up an
/// answer: a watcher that panicked passes its panic on to whatever learns
/// the program's end, never a time of its own; the program is still reaped.
#[test]
fn a_watcher_s_panic_reaches_whatever_learns_the_end() {
    let started = sh("true")
        .start(Streams::Discarded, |_| {})
        .expect("started");
    after_its_end(&started);
    let mut started = started
        .watched(|_| {
            Ok(std::thread::spawn(|| -> Result<Instant, Errno> {
                panic!("the watcher's own")
            }))
        })
        .expect("watched");
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| started.ended()))
        .expect_err("passed on");
    assert_eq!(caught.downcast_ref::<&str>(), Some(&"the watcher's own"));
    assert_eq!(started.waited().expect("reaped"), Exit::Code(0));
}

/// Verifies: REQ-CI-12 (decision 0200): no program outlives the value that
/// holds it: where no thread can be made to watch a started program's end
/// -- the machine's processes and threads all taken -- the program and its
/// group are ended and the program reaped, and the start fails saying why.
/// Technique: fault injection, a watcher that cannot be made. Oracle: its
/// pidfd, opened before, turns readable, and `waitid(2)` of its ID finds no
/// child left to reap.
#[test]
fn a_program_whose_end_no_thread_can_watch_is_ended_and_reaped() {
    let started = sh("exec sleep 600")
        .start(Streams::Discarded, |_| {})
        .expect("started");
    let pid = started.id().expect("its ID");
    let process = pidfd_open(pid, 0).expect("its pidfd");
    let error = started
        .watched(|_| Err(std::io::Error::from(std::io::ErrorKind::WouldBlock)))
        .expect_err("no thread to watch it");
    assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
    assert_eq!(
        readable(&[process.as_fd()], Some(LONG)),
        Ok(vec![true]),
        "it ended"
    );
    assert_eq!(
        crate::process::waitid(
            crate::process::WaitId::Pid(pid),
            crate::process::WaitIdOptions::EXITED
                | crate::process::WaitIdOptions::NOWAIT
                | crate::process::WaitIdOptions::NOHANG,
        )
        .map(|answer| answer.is_some()),
        Err(Errno::CHILD),
        "reaped"
    );
}
