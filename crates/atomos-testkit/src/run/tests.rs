// SPDX-License-Identifier: Apache-2.0

//! The tests of running a program to its end: its streams, its input and
//! its answers, its bound of its own time and the clock's ceiling over it,
//! and how a program a test started is reaped, stopped or ended with its
//! group -- a module of its own beside `run`, so that neither file is
//! longer than the rule's bound (C-LENGTH-1).

#![cfg(test)]

use std::collections::BTreeMap;
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};

use super::{
    Account, Accounting, Answer, Answerer, Bound, Counts, Error, Kept, NO_STATE, Overrun, Run,
    SAMPLING_PERIOD, STATE_HOME, Taken, Typing, ceiling, cleared, command, counts_of, descriptor,
    ended, ended_with_its_group, ended_within, finished, from_words, interrupted, named_for,
    nonblocking, orphanless, pinned, pinned_orphanless, put, reaped, reaped_by, runnable,
    stat_field, stopped, taken, test_output, test_started, waited_for_a_processor,
};
use crate::bus;
use crate::timeout::Timeout;

/// The variable that makes this test binary's child end with the status
/// it says.
const CHILD: &str = "ATOMOS_TESTKIT_RUN_CHILD";

/// A shell running `script`, which names no program but the shell's
/// own commands unless it says so.
fn shell(script: &str) -> Run {
    Run::new("/bin/sh").args(["-c", script])
}

/// What `run` said and how it ended; its error, said whole, fails the
/// test.
fn ran(run: Run) -> std::process::Output {
    run.output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// Whether the process `pid` has ended: no longer there, or a zombie
/// nobody has reaped yet (`Z`) or one being reaped (`X`, until the
/// kernel lets its ID go), as a reaper of orphans does at any moment.
fn has_ended(pid: &str) -> bool {
    let Ok(stat) = std::fs::read_to_string(Path::new("/proc").join(pid).join("stat")) else {
        return true;
    };
    // The state follows the command's name, which may hold a `)`.
    stat.rsplit_once(") ")
        .is_some_and(|(_, after)| after.starts_with(['Z', 'X']))
}

/// The process `pid` ended within [`Timeout::Answer`]: a process the
/// group's `SIGKILL` reached is reaped by whoever its parent is by then.
fn assert_ended(pid: &str) {
    let pid: u32 = pid.parse().expect("a process's ID");
    assert_eq!(
        crate::processes::ended_within(pid, Timeout::Answer),
        Ok(true),
        "process {pid} still runs"
    );
}

#[test]
fn a_cleared_program_has_nothing_of_the_test_s_environment_but_closed_buses() {
    let out = cleared("/usr/bin/env")
        .env("NAMED", "by the test")
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(out.status.success(), "{out:?}");
    let mut seen: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::to_owned)
        .collect();
    seen.sort();
    assert_eq!(
        seen,
        [
            format!("{}={}", bus::SESSION_BUS, bus::CLOSED),
            format!("{}={}", bus::SYSTEM_BUS, bus::CLOSED),
            "NAMED=by the test".to_owned(),
            format!("{STATE_HOME}={NO_STATE}"),
        ]
    );
}

/// Equivalence partitioning of a program's environment by how it is
/// started, oracle `env(1)` under `cleared`: the environment handed to a
/// program started otherwise is the one `cleared` gives, variable for
/// variable -- no bus and no state directory.
#[test]
fn the_environment_handed_whole_is_the_one_a_cleared_command_gives() {
    let out = cleared("/usr/bin/env")
        .arg("-0")
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(out.status.success(), "{out:?}");
    let mut given: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .split_terminator('\0')
        .map(str::to_owned)
        .collect();
    given.sort();
    let mut handed: Vec<String> = super::cleared_environment()
        .into_iter()
        .map(|(name, value)| format!("{}={}", name.to_string_lossy(), value.to_string_lossy()))
        .collect();
    handed.sort();
    assert_eq!(handed, given);
    assert!(
        handed.contains(&format!("{STATE_HOME}={NO_STATE}")),
        "{handed:?}"
    );
}

#[test]
fn no_state_is_a_directory_nothing_can_be_made_in() {
    // Requirement: a program the testkit starts without a state
    // directory of its test's is refused every write of state, by root
    // too (roadmap M0.144). Technique: the boundary of the path's
    // first component, a character device. Oracle: the kernel's
    // `ENOTDIR`, as POSIX specifies for a path through a non-directory.
    assert!(Path::new(NO_STATE).is_absolute());
    let refused = std::fs::create_dir_all(Path::new(NO_STATE).join("atomos"))
        .expect_err("nothing is made under a device");
    assert_eq!(
        refused.kind(),
        std::io::ErrorKind::NotADirectory,
        "{}",
        atomos_error::said(&refused)
    );
}

/// The variable that makes the test below the test whose program is
/// started: its value, the state directory the test names its program,
/// or none.
const STATED: &str = "ATOMOS_TESTKIT_RUN_STATED";

/// The test below, by its name.
const STATE_TEST: &str =
    "run::tests::a_program_the_testkit_starts_keeps_no_state_of_its_test_s_environment";

/// This test binary run for [`STATE_TEST`] alone as the test whose
/// program is started, its environment as `run` leaves it: the state
/// directory that program was given.
fn stated(run: impl FnOnce(Run) -> Run) -> String {
    let said = ran(run(Run::new(std::env::current_exe().expect("this test"))
        .args(["--exact", STATE_TEST, "--test-threads=1", "--nocapture"])
        .env(STATED, "")));
    assert!(said.status.success(), "{said:?}");
    // The test harness says the test's name on the line the test's
    // own output begins on.
    let stdout = String::from_utf8_lossy(&said.stdout);
    let (given, _) = stdout
        .split_once("given: ")
        .and_then(|(_, given)| given.split_once('\n'))
        .unwrap_or_else(|| panic!("{said:?}"));
    given.to_owned()
}

#[test]
fn a_program_the_testkit_starts_keeps_no_state_of_its_test_s_environment() {
    // Requirement: no program a test starts reads or writes the state
    // of the person or the gate running the tests; a test names the
    // state directory its program keeps state in, and a test the
    // testkit started passes the one it was given on (CONTRIBUTING §7,
    // roadmap M0.144). Technique: partition of the test's environment
    // -- started by a shell and naming a state directory, started by
    // the testkit with one, a test naming its own. Oracle: what the
    // started program finds in its environment.
    if let Some(named) = std::env::var_os(STATED) {
        let mut started = command("/usr/bin/printenv");
        started.arg(STATE_HOME);
        if !named.is_empty() {
            started.env(STATE_HOME, named);
        }
        let out = started.output().expect("printenv runs");
        print!("given: {}", String::from_utf8_lossy(&out.stdout));
        return;
    }
    // The home's state of the person running the tests, as a shell
    // names it: never made, only named.
    let person_s = "/home/a-person/.local/state";
    // A test a shell started, as cargo is, unmarked: its program is
    // given no state directory but the closed one.
    assert_eq!(
        stated(|run| run.env_remove(bus::GIVEN).env(STATE_HOME, person_s)),
        NO_STATE
    );
    // A test the testkit started with a state directory of its test's
    // own, as the headless display starts its tests: passed on.
    assert_eq!(
        stated(|run| run.env(STATE_HOME, "/tmp/display/state")),
        "/tmp/display/state"
    );
    // A test that names one: the one it names.
    assert_eq!(
        stated(|run| run
            .env_remove(bus::GIVEN)
            .env(STATE_HOME, person_s)
            .env(STATED, "/tmp/the-test-s-own")),
        "/tmp/the-test-s-own"
    );
}

#[test]
fn a_program_started_orphanless_ends_with_the_thread_that_started_it() {
    // The thread ends and leaves its program unwaited, as a test killed
    // before its `Drop` does: the kernel kills the program. It ends
    // once setpriv has become the program, and so has asked for the
    // signal: a thread gone before that is the window M0.116 closes.
    // That it has is the program's own word, a line on its standard
    // output, which only the program setpriv became can say.
    let child = std::thread::spawn(|| {
        let mut child = orphanless("/bin/sh")
            .args(["-c", "echo running; exec sleep 600"])
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let said = child.stdout.take().expect("its standard output");
        let deadline = Instant::now() + Timeout::Answer.duration();
        let readable = crate::polled::within(deadline, |left| {
            atomos_syscall::event::poll(
                &mut [atomos_syscall::event::PollFd::new(
                    &said,
                    atomos_syscall::event::PollFlags::IN,
                )],
                Some(left),
            )
        })
        .expect("its word waited for");
        assert_eq!(
            readable,
            1,
            "the program said nothing within {:?}",
            Timeout::Answer
        );
        let mut word = String::new();
        std::io::BufRead::read_line(&mut std::io::BufReader::new(said), &mut word)
            .expect("its word");
        assert_eq!(word, "running\n", "setpriv became the program");
        child
    })
    .join()
    .expect("the thread that started it");
    assert_ended(&child.id().to_string());
    let mut child = child;
    assert!(
        !reaped(&mut child, Timeout::Answer)
            .expect("reaped")
            .success(),
        "killed, not ended"
    );
}

#[test]
fn a_kept_program_is_what_it_says_it_is_and_ends_when_stopped_or_dropped() {
    // Its input at its end at once, it says so, and then its process ID: setpriv's,
    // which became the shell.
    let mut kept = Kept::started(
        "/bin/sh",
        ["-c", "read -r line || echo closed; echo $$; exec sleep 600"],
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // Two lines, read as they come: the program goes on holding its
    // output.
    let mut output = std::io::BufReader::new(kept.said().expect("its output"));
    let mut said = String::new();
    for _ in 0..2 {
        std::io::BufRead::read_line(&mut output, &mut said).expect("said");
    }
    assert!(kept.said().is_none(), "its output is handed over once");
    let pid = kept.id().to_string();
    assert_eq!(said, format!("closed\n{pid}\n"));
    kept.stop();
    assert!(has_ended(&pid), "stopped and reaped");
    let dropped = Kept::started("/usr/bin/sleep", ["600"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let pid = dropped.id().to_string();
    drop(dropped);
    assert!(has_ended(&pid), "dropped, killed and reaped");
}

#[test]
#[ignore = "an oracle: needs the pinned sh and sleep, and unshare, and the mechanism stage runs it"]
fn a_program_of_the_pinned_environment_is_given_its_buses_and_a_kept_one_ends_with_its_keeper() {
    // Verifies: decision 0077 -- the environment's program started as
    // every program a test starts, and a daemon a test keeps ended when
    // its keeper drops it, through the two user namespaces it runs in.
    // Technique: equivalence with the machine's own start (the buses),
    // and the kept process's state read from /proc after the drop.
    let said = pinned("sh")
        .args(["-c", "printf %s \"$DBUS_SYSTEM_BUS_ADDRESS\""])
        .output()
        .expect("unshare runs");
    assert!(said.status.success(), "{said:?}");
    let given = command("sh")
        .inner
        .get_envs()
        .find(|(name, _)| *name == bus::SYSTEM_BUS)
        .and_then(|(_, value)| value)
        .map(|value| value.to_string_lossy().into_owned());
    assert_eq!(
        Some(String::from_utf8_lossy(&said.stdout).into_owned()),
        given,
        "the system bus a pinned program is given"
    );
    let mut kept = Kept::pinned("sh", ["-c", "echo kept; exec sleep 600"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut line = String::new();
    std::io::BufRead::read_line(
        &mut std::io::BufReader::new(kept.said().expect("its output")),
        &mut line,
    )
    .expect("said");
    assert_eq!(line, "kept\n");
    let pid = kept.id().to_string();
    assert!(!has_ended(&pid), "kept while it is held");
    drop(kept);
    assert!(has_ended(&pid), "ended with its keeper");
}

#[test]
fn a_program_the_environment_cannot_hold_is_refused_never_started_from_the_machine() {
    // Verifies: decision 0077 -- what the environment does not hold is
    // never asked of the machine in its place, by any of the ways a
    // test starts one; laid out or not where the tests run, the start
    // is refused, saying how the environment is had. Technique: error
    // guessing over the three starts.
    const ABSENT: &str = "atomos-no-program-of-debian-s";
    let refused = |start: &(dyn Fn() + std::panic::RefUnwindSafe)| {
        let payload = std::panic::catch_unwind(start).expect_err("refused");
        let said = payload
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| {
                payload
                    .downcast_ref::<&str>()
                    .map(|said| (*said).to_owned())
            })
            .unwrap_or_default();
        assert!(
            said.contains("names no environment laid out")
                || said.contains("is not in the environment"),
            "{said}"
        );
    };
    refused(&|| drop(pinned(ABSENT)));
    refused(&|| drop(pinned_orphanless(ABSENT)));
    refused(&|| drop(Kept::pinned(ABSENT, ["now"])));
}

#[test]
fn a_pinned_command_starts_its_first_word_given_the_others_as_every_program_is() {
    // What `pinned` and `pinned_orphanless` start, whether or not the
    // environment is laid out where the tests run: the command line's
    // first word with the others its arguments, and the buses every
    // program a test starts is given.
    let words = ["unshare", "--user", "sh"].map(std::ffi::OsString::from);
    let started = from_words(words.to_vec()).inner;
    assert_eq!(started.get_program(), "unshare");
    assert_eq!(started.get_args().collect::<Vec<_>>(), ["--user", "sh"]);
    assert_eq!(
        started.get_envs().collect::<Vec<_>>(),
        command("unshare").inner.get_envs().collect::<Vec<_>>()
    );
}

#[test]
fn what_is_typed_reaches_standard_input() {
    let said = ran(shell("read first; read second; echo \"$second $first\"").stdin("one\ntwo\n"));
    assert!(said.status.success(), "{}", said.status);
    assert_eq!(String::from_utf8_lossy(&said.stdout), "two one\n");
    assert_eq!(String::from_utf8_lossy(&said.stderr), "");
}

#[test]
fn what_a_program_says_is_answered_and_its_input_closed_after_the_last() {
    let mut asked = Vec::new();
    let said = ran(shell(
        "read first; echo \"which? ($first)\"; read second; echo again?; read third; \
         echo \"$second $third\"; read fourth || echo closed",
    )
    .stdin("zero\n")
    .answering(move |said| {
        asked.push(said.to_owned());
        match asked.len() {
            1 => Answer::Waiting,
            2 => Answer::Typed("one\n".to_owned()),
            _ => Answer::Last("two\n".to_owned()),
        }
    }));
    assert!(said.status.success(), "{}", said.status);
    assert_eq!(
        String::from_utf8_lossy(&said.stdout),
        "which? (zero)\nagain?\none two\nclosed\n"
    );
    // A run with an answerer says it has one, and nothing of it.
    let answering = Run::new("/bin/true").answering(|_| Answer::Waiting);
    assert!(
        format!("{answering:?}").contains("answerer: Some(Answerer)"),
        "{answering:?}"
    );
}

#[test]
fn arguments_environment_and_directory_are_the_programs() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let said = ran(Run::new("/bin/sh")
        .args([
            "-c",
            "pwd -P; echo \"$KEPT\"; echo \"${GONE-unset}\"; echo \"$0 $1\"",
        ])
        .args(["zero", "one"])
        .current_dir(directory.path())
        .env("KEPT", "kept")
        .env("GONE", "set")
        .env_remove("GONE"));
    let real = directory.path().canonicalize().expect("the directory");
    assert_eq!(
        String::from_utf8_lossy(&said.stdout),
        format!("{}\nkept\nunset\nzero one\n", real.display())
    );
}

#[test]
fn both_streams_merged_interleave_as_a_terminal_shows_them() {
    let said = ran(shell("echo one; echo two >&2; echo three").stderr_to_stdout());
    assert_eq!(String::from_utf8_lossy(&said.stdout), "one\ntwo\nthree\n");
    assert_eq!(
        String::from_utf8_lossy(&said.stderr),
        "",
        "merged into standard output"
    );
}

#[test]
fn a_program_on_a_terminal_is_answered_once_it_asks_and_ends_at_the_end_of_input() {
    // Requirement: `Run::on_a_terminal` -- the three streams a
    // terminal's, what is typed typed once the program asked, and the
    // terminal's end of input after the last. Technique: a shell that
    // asks with the echo off, and reads to its end. Oracle: what it
    // said and read, on the terminal.
    let mut asked = false;
    let said = ran(shell(
        "test -t 0 && test -t 1 && test -t 2 || exit 9; stty -echo; printf 'word: '; \
         read -r word; stty echo; echo; echo \"read $word\"; cat; echo ended",
    )
    .on_a_terminal()
    .answering(move |said| {
        if said.ends_with("word: ") && !asked {
            asked = true;
            return Answer::Typed("hidden\n".to_owned());
        }
        if said.contains("read hidden") {
            return Answer::Last(String::new());
        }
        Answer::Waiting
    }));
    let text = String::from_utf8_lossy(&said.stdout).replace("\r\n", "\n");
    assert_eq!(said.status.code(), Some(0), "{text}");
    assert_eq!(text, "word: \nread hidden\nended\n");
    assert_eq!(
        String::from_utf8_lossy(&said.stderr),
        "",
        "all on the terminal"
    );
}

#[test]
fn both_streams_apart_are_kept_apart() {
    let said = ran(shell("echo one; echo two >&2; echo three"));
    assert_eq!(String::from_utf8_lossy(&said.stdout), "one\nthree\n");
    assert_eq!(String::from_utf8_lossy(&said.stderr), "two\n");
}

#[test]
fn more_than_a_pipe_holds_is_typed_whole_while_what_it_says_is_read() {
    // Sixteen times what a pipe holds, given back as it is read: the run
    // writes its input as there is room and reads the program's output as
    // it comes, in the one wait, so that neither pipe stays full.
    let typed: Vec<u8> = (0..1_u32 << 20)
        .map(|byte| u8::try_from(byte % 251).unwrap_or_default())
        .collect();
    let said = ran(shell("exec /usr/bin/cat").stdin(typed.clone()));
    assert!(said.status.success(), "{}", said.status);
    assert!(said.stdout == typed, "{} bytes back", said.stdout.len());
}

#[test]
fn a_program_that_ignores_its_input_ends_as_it_ends() {
    // More than a pipe holds, so that the writer is still writing when
    // the program ends: its write fails, and the run does not.
    let said = ran(shell("echo done; exit 3").stdin(vec![b'x'; 1 << 20]));
    assert_eq!(said.status.code(), Some(3));
    assert_eq!(String::from_utf8_lossy(&said.stdout), "done\n");
}

#[test]
fn a_program_that_is_not_there_is_not_started() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let absent = directory.path().join("absent");
    let error = Run::new(&absent)
        .args(["an argument"])
        .output()
        .expect_err("nothing to start");
    let said = atomos_error::said(&error);
    assert!(matches!(error, Error::NotStarted { .. }), "{said}");
    assert!(
        said.starts_with(&format!(
            "`{} an argument` could not be started",
            absent.display()
        )) && said.contains("No such file or directory"),
        "{said}"
    );
}

#[test]
fn in_a_run_s_control_groups_a_program_runs_only_once_it_is_in_its_test_s_builds_group() {
    // A stand-in of the group the run names. The program reads the
    // group's processes as its first deed and finds its own ID there:
    // it was placed before it ran, so that whatever it starts is born
    // in the group.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let builds = directory.path().to_path_buf();
    std::fs::write(builds.join("cgroup.procs"), "").expect("its processes");
    let run = Run::placed("/bin/sh", Some(builds.clone()))
        .args(["-c", "cat \"$0\"; echo $$"])
        .args([builds.join("cgroup.procs")]);
    assert_eq!(
        run.following().ran,
        format!(
            "/bin/sh -c cat \"$0\"; echo $$ {}",
            builds.join("cgroup.procs").display()
        )
    );
    let said = ran(run);
    let lines: Vec<&str> = std::str::from_utf8(&said.stdout)
        .expect("its IDs")
        .lines()
        .collect();
    assert!(said.status.success(), "{said:?}");
    assert_eq!(lines.len(), 2, "{said:?}");
    assert_eq!(lines[0], lines[1], "{said:?}");
    // A group that cannot take it: the shell says which, and the
    // program never runs.
    let gone = builds.join("gone");
    let said = ran(Run::placed("/bin/sh", Some(gone.clone())).args(["-c", "echo ran"]));
    assert!(!said.status.success(), "{said:?}");
    assert!(said.stdout.is_empty(), "{said:?}");
    assert!(
        String::from_utf8_lossy(&said.stderr).contains(&gone.display().to_string()),
        "{said:?}"
    );
    // Outside a run, as every unit test is, a program is placed nowhere.
    assert_eq!(Run::new("/bin/true").builds, None);
}

#[test]
fn a_program_that_never_ends_is_killed_at_the_strictest_deadline() {
    // No timeout given: the strictest, which ends the program and says
    // what it had said.
    let run = shell("echo $$; echo waiting >&2; exec sleep 3600");
    assert_eq!(run.within, Timeout::Answer);
    let began = Instant::now();
    let error = run.output().expect_err("never ends");
    assert!(began.elapsed() >= Timeout::Answer.duration());
    let Error::TimedOut {
        ran,
        within,
        overrun,
        said,
    } = &error
    else {
        panic!("{}", atomos_error::said(&error));
    };
    assert_eq!(*within, Timeout::Answer);
    assert!(overrun.wall >= Timeout::Answer.duration(), "{overrun}");
    assert!(ran.starts_with("/bin/sh -c echo $$;"), "{ran}");
    let (pid, rest) = said.split_once('\n').expect("its process id, and more");
    assert_eq!(rest, "waiting\n", "standard output, then standard error");
    let told = error.to_string();
    assert!(
        told.contains(&format!(
            "did not end within {:?} of its own time (Timeout::Answer), or {:?} by the \
           clock: ",
            Timeout::Answer.duration(),
            super::ceiling(Timeout::Answer.duration())
        )) && told.contains(" of its own time, ")
            && told
                .contains(" waiting for a processor added over its threads (threads counted: 1), ")
            && told.contains(" major page faults, ")
            && told.ends_with(&format!(
                " KiB in swap; and its process group was killed; what it had said until \
               then:\n{said}"
            )),
        "{}",
        atomos_error::said(&error)
    );
    assert_ended(pid);
}

#[test]
fn a_child_left_holding_the_output_is_killed_at_the_deadline() {
    // The shell ends at once; what it started in the background holds
    // standard output open, so the run has not come to its end.
    let error = shell("sleep 3600 & echo $!")
        .stderr_to_stdout()
        .timeout(Timeout::Answer)
        .output()
        .expect_err("its output never ends");
    let Error::TimedOut { said, .. } = &error else {
        panic!("{}", atomos_error::said(&error));
    };
    assert_ended(said.trim_end());
}

#[test]
fn a_run_whose_output_or_end_cannot_be_read_is_not_followed() {
    // A stream the kernel refuses to read -- a directory in the place of
    // standard output, which a read answers `EISDIR` -- and a program whose
    // end cannot be waited on -- reaped already, so that no descriptor of
    // its process can be had (`ESRCH`): the run is given up, its group
    // killed.
    for (unread, refused) in [(true, "Is a directory"), (false, "No such process")] {
        let run = shell("exit 0");
        let following = run.following();
        let (mut child, mut streams) = run.started().expect("started");
        if unread {
            let root = std::fs::File::open("/").expect("the root opened");
            streams.output = Some(std::io::PipeReader::from(std::os::fd::OwnedFd::from(root)));
        } else {
            reaped(&mut child, Timeout::Answer).expect("reaped");
        }
        let error = following
            .followed(child, streams)
            .expect_err("not followed");
        let said = atomos_error::said(&error);
        assert!(matches!(error, Error::NotFollowed { .. }), "{said}");
        assert!(
            said.starts_with("`/bin/sh -c exit 0` could not be followed to its end")
                && said.contains(refused),
            "{said}"
        );
    }
}

#[test]
fn the_clock_s_ceiling_is_ten_times_a_bound_and_ten_minutes_past_it_at_most() {
    assert_eq!(
        ceiling(Timeout::Answer.duration()),
        Timeout::Answer.duration() * 10
    );
    assert_eq!(
        ceiling(Timeout::Start.duration()),
        Timeout::Start.duration() * 10
    );
    assert_eq!(
        ceiling(Timeout::Scenario.duration()),
        Timeout::Scenario.duration() + Timeout::Start.duration() * 10
    );
}

#[test]
fn the_wait_for_a_processor_is_the_second_field_of_schedstat() {
    assert_eq!(
        waited_for_a_processor("1250000000 6080000000 812\n"),
        Some(Duration::from_millis(6080))
    );
    // A kernel that keeps no account says nought; one that says nothing
    // readable counts no wait.
    assert_eq!(waited_for_a_processor("0 0 0\n"), Some(Duration::ZERO));
    for unreadable in [
        "",
        "1250000000",
        "1250000000 6080000000",
        "1250000000 many 812",
    ] {
        assert_eq!(waited_for_a_processor(unreadable), None, "{unreadable:?}");
    }
    // All three: its time on a processor, its waits, its turns.
    assert_eq!(
        Counts::said("1250000000 6080000000 812\n"),
        Some(Counts {
            ran: Duration::from_millis(1250),
            waited: Duration::from_millis(6080),
            turns: 812,
        })
    );
}

#[test]
fn every_thread_of_a_process_is_read_by_its_id_and_none_of_one_not_there() {
    let read = counts_of(std::process::id());
    let thread = atomos_syscall::thread::gettid().expect("this thread's ID");
    let thread = thread.as_raw_nonzero().get().cast_unsigned();
    // This thread, which runs as it reads: given a processor at least
    // once. Its time on one may still read nought: the kernel adds it
    // up at a tick or when the thread leaves the processor.
    let this = read.get(&thread).expect("this test's thread");
    assert!(this.turns > 0, "{this:?}");
    assert!(
        read.contains_key(&std::process::id()),
        "the first: {read:?}"
    );
    assert_eq!(counts_of(u32::MAX), BTreeMap::new());
}

#[test]
fn a_thread_on_a_processor_is_runnable_and_an_ended_one_or_none_is_not() {
    let thread = atomos_syscall::thread::gettid().expect("this thread's ID");
    let thread = thread.as_raw_nonzero().get().cast_unsigned();
    assert!(runnable(std::process::id(), thread), "this thread runs");
    let mut zombie = a_zombie();
    assert!(!runnable(zombie.id(), zombie.id()), "a zombie");
    assert!(!runnable(u32::MAX, u32::MAX), "none");
    reaped(&mut zombie, Timeout::Answer).expect("reaped");
}

/// A thread's counts: `ran` and `waited` in milliseconds, and its
/// turns.
fn counts(ran: u64, waited: u64, turns: u64) -> Counts {
    Counts {
        ran: Duration::from_millis(ran),
        waited: Duration::from_millis(waited),
        turns,
    }
}

#[test]
fn what_every_thread_waited_since_the_last_look_is_added_once() {
    let ms = Duration::from_millis;
    let counted = |account: &Account| (account.queued, account.threads);
    let mut account = Account::of(BTreeMap::from([
        (1, counts(1, 5, 1)),
        (2, counts(1, 40, 1)),
    ]));
    assert_eq!(counted(&account), (Duration::ZERO, 2));
    // The first waited 10 more, the second 30.
    account.looked(
        ms(100),
        BTreeMap::from([(1, counts(2, 15, 2)), (2, counts(2, 70, 2))]),
    );
    assert_eq!(counted(&account), (ms(40), 2));
    // The second ended, its count gone; a third began, all its count
    // new.
    account.looked(
        ms(200),
        BTreeMap::from([(1, counts(3, 35, 3)), (3, counts(1, 30, 1))]),
    );
    assert_eq!(counted(&account), (ms(90), 3));
    // Three waits of 80 ms, at once or not: each added.
    account.looked(
        ms(300),
        BTreeMap::from([
            (1, counts(4, 115, 4)),
            (3, counts(2, 110, 2)),
            (4, counts(1, 80, 1)),
        ]),
    );
    assert_eq!(counted(&account), (ms(330), 4));
    // The third's ID given to a new thread after it ended: its counts
    // went back, and all of them are the new thread's.
    account.looked(
        ms(400),
        BTreeMap::from([
            (1, counts(4, 115, 4)),
            (3, counts(1, 4, 1)),
            (4, counts(1, 80, 1)),
        ]),
    );
    assert_eq!(counted(&account), (ms(334), 5));
    // Nothing waited: nothing added; this look's counts are the next
    // one's start.
    let last = BTreeMap::from([(1, counts(4, 115, 4)), (3, counts(1, 4, 1))]);
    account.looked(ms(500), last.clone());
    assert_eq!(counted(&account), (ms(334), 5));
    let seen: BTreeMap<u32, Counts> = account
        .seen
        .iter()
        .map(|(&thread, seen)| (thread, seen.counts))
        .collect();
    assert_eq!(seen, last);
}

#[test]
fn a_wait_under_way_is_the_longest_since_a_runnable_thread_last_moved() {
    let ms = Duration::from_millis;
    let mut account = Account::of(BTreeMap::from([
        (1, counts(5, 0, 1)),
        (2, counts(5, 0, 1)),
        (3, counts(5, 0, 1)),
        (4, counts(0, 0, 0)),
    ]));
    // The first ran on, the second was given a processor once more;
    // the third and the fourth did not move.
    account.looked(
        ms(100),
        BTreeMap::from([
            (1, counts(9, 0, 1)),
            (2, counts(5, 3, 2)),
            (3, counts(5, 0, 1)),
            (4, counts(0, 0, 0)),
        ]),
    );
    let moved: Vec<Duration> = account.seen.values().map(|seen| seen.moved).collect();
    assert_eq!(moved, [ms(100), ms(100), Duration::ZERO, Duration::ZERO]);
    // None moved since: the third and the fourth, runnable, may have
    // waited since the bound's start -- the fourth for its first turn
    // -- the others since the first look; the longest is taken, not the
    // spans added; and a thread asleep waits for none.
    account.looked(
        ms(250),
        BTreeMap::from([
            (1, counts(9, 0, 1)),
            (2, counts(5, 3, 2)),
            (3, counts(5, 0, 1)),
            (4, counts(0, 0, 0)),
        ]),
    );
    assert_eq!(account.waiting(ms(250), |_| true), ms(250));
    assert_eq!(account.waiting(ms(250), |thread| thread < 3), ms(150));
    assert_eq!(account.waiting(ms(250), |thread| thread == 4), ms(250));
    assert_eq!(account.waiting(ms(250), |_| false), Duration::ZERO);
    // A kernel that keeps no account gives no thread a turn: nothing is
    // inferred of any.
    let mut unaccounted = Account::of(BTreeMap::from([(1, counts(0, 0, 0))]));
    unaccounted.looked(ms(250), BTreeMap::from([(1, counts(0, 0, 0))]));
    assert_eq!(unaccounted.waiting(ms(250), |_| true), Duration::ZERO);
}

proptest::proptest! {
    #![proptest_config(crate::properties::configuration())]
    #[test]
    fn a_look_between_two_loses_no_wait_and_changes_nothing_where_no_thread_ended(
        threads in proptest::collection::vec(
            (0_u64..1_000_000, 0_u64..1_000_000, 0_u64..1_000_000, proptest::bool::ANY),
            0..9,
        ),
    ) {
        // Each thread's counts at three looks, in microseconds, never
        // going back, and whether it ended before the third.
        let at = |look: usize| {
            threads
                .iter()
                .enumerate()
                .filter(|&(_, &(.., ended))| look < 2 || !ended)
                .map(|(thread, &(start, one, two, _))| {
                    let count = [start, start + one, start + one + two][look];
                    let counts = Counts {
                        ran: Duration::from_micros(count),
                        waited: Duration::from_micros(count),
                        turns: count,
                    };
                    (u32::try_from(thread).expect("a thread's ID"), counts)
                })
                .collect::<BTreeMap<_, _>>()
        };
        let ms = Duration::from_millis;
        let (middle, last) = (ms(100), ms(200));
        let mut once = Account::of(at(0));
        once.looked(last, at(2));
        let mut twice = Account::of(at(0));
        twice.looked(middle, at(1));
        twice.looked(last, at(2));
        // What a thread that ended waited until the middle look is kept
        // by that look alone.
        let kept: u64 = threads
            .iter()
            .filter(|&&(.., ended)| ended)
            .map(|&(_, one, ..)| one)
            .sum();
        proptest::prop_assert_eq!(twice.queued, once.queued + Duration::from_micros(kept));
        proptest::prop_assert_eq!(twice.threads, once.threads);
        let counts = |account: &Account| {
            account
                .seen
                .iter()
                .map(|(&thread, seen)| (thread, seen.counts))
                .collect::<BTreeMap<_, _>>()
        };
        proptest::prop_assert_eq!(counts(&twice), counts(&once));
    }
}

/// What a zombie's threads are: none of them runnable.
fn none_runnable(_: u32) -> bool {
    false
}

#[test]
fn where_the_bound_is_met_a_wait_under_way_is_counted_before_the_verdict() {
    // A zombie's thread, given a processor before and seen moved by no
    // look since the bound's start: were it runnable, all of the clock
    // may be its wait under way.
    let mut zombie = a_zombie();
    let bound_of = Timeout::Answer.duration();
    let mut asleep = Bound::new(zombie.id(), Timeout::Answer);
    let mut waiting = Bound::new(zombie.id(), Timeout::Answer);
    waiting.began = asleep.began;
    waiting.looked = asleep.began;
    let at = asleep.began + bound_of;
    // Asleep, its time is its own: the bound is met.
    let overrun = asleep.rest_at(at, none_runnable).expect_err("overran");
    assert_eq!((overrun.own(), overrun.queued), (bound_of, Duration::ZERO));
    // Runnable, the span since it last moved is taken away before the
    // verdict: no overrun, and a whole period to the next look.
    assert_eq!(waiting.rest_at(at, |_| true), Ok(SAMPLING_PERIOD));
    assert_eq!(
        waiting.account.queued,
        Duration::ZERO,
        "inferred, not added"
    );
    // At the clock's ceiling the overrun says the wait under way.
    let ceiling_at = waiting.began + ceiling(bound_of);
    let overrun = waiting
        .rest_at(ceiling_at, |_| true)
        .expect_err("its ceiling");
    assert_eq!(
        (overrun.wall, overrun.queued, overrun.own()),
        (ceiling(bound_of), ceiling(bound_of), Duration::ZERO)
    );
    reaped(&mut zombie, Timeout::Answer).expect("reaped");
}

/// A program of one thread whose count no longer grows: this test's
/// child, ended and not reaped.
fn a_zombie() -> std::process::Child {
    let child = crate::run::command("/bin/true").spawn().expect("true runs");
    assert!(ended(&child, Timeout::Answer).expect("waited for"));
    child
}

#[test]
fn a_bound_looks_at_its_program_once_a_sampling_period_has_passed_and_not_before() {
    let ms = Duration::from_millis;
    let mut zombie = a_zombie();
    let mut bound = Bound::new(zombie.id(), Timeout::Answer);
    let began = bound.began;
    assert_eq!(bound.account.threads, 1);
    // Within a period no look is due: the rest of the period.
    assert_eq!(bound.rest_at(began + ms(30), none_runnable), Ok(ms(70)));
    assert_eq!(bound.looked, began, "not looked at");
    // A period past: a look, all of the span its own time -- a zombie
    // waits for no processor -- and a whole period to the next.
    assert_eq!(
        bound.rest_at(began + ms(100), none_runnable),
        Ok(SAMPLING_PERIOD)
    );
    assert_eq!(bound.looked, began + ms(100));
    assert_eq!(bound.counted(), ms(100));
    // Nearer its bound than a period: the rest of the bound.
    let bound_of = Timeout::Answer.duration();
    assert_eq!(
        bound.rest_at(began + bound_of.saturating_sub(ms(10)), none_runnable),
        Ok(ms(10))
    );
    // At its bound: its own time all of the clock's.
    let overrun = bound
        .rest_at(began + bound_of, none_runnable)
        .expect_err("overran");
    assert_eq!(
        (overrun.wall, overrun.own(), overrun.queued, overrun.threads),
        (bound_of, bound_of, Duration::ZERO, 1)
    );
    // Waits that overlapped, taken away as often: more than the clock,
    // and no own time, never less than none.
    bound.account.queued = bound_of * 2;
    assert_eq!(bound.counted(), Duration::ZERO);
    reaped(&mut zombie, Timeout::Answer).expect("reaped");
}

#[test]
fn a_bound_that_may_be_met_before_a_period_passed_looks_at_once() {
    let ms = Duration::from_millis;
    let mut zombie = a_zombie();
    let mut bound = Bound::of(zombie.id(), ms(30));
    let began = bound.began;
    let overrun = bound
        .rest_at(began + ms(40), none_runnable)
        .expect_err("overran");
    assert_eq!((overrun.wall, overrun.own()), (ms(40), ms(40)));
    assert_eq!(bound.looked, began + ms(40));
    reaped(&mut zombie, Timeout::Answer).expect("reaped");
}

#[test]
fn a_bound_whose_clock_reached_its_ceiling_is_overrun_whatever_its_own_time() {
    let mut zombie = a_zombie();
    let second = Duration::from_secs(1);
    let mut bound = Bound::of(zombie.id(), second);
    // Its threads waited for a processor all the clock long, or more.
    bound.account.queued = ceiling(second);
    let overrun = bound
        .rest_at(bound.began + ceiling(second), none_runnable)
        .expect_err("past its ceiling");
    assert_eq!(
        (overrun.wall, overrun.own(), overrun.threads),
        (ceiling(second), Duration::ZERO, 1)
    );
    reaped(&mut zombie, Timeout::Answer).expect("reaped");
}

#[test]
fn what_else_a_program_waited_for_is_read_from_its_stat_and_status() {
    // A command whose name holds `) ` and spaces: fields are counted
    // from its last `) `. Field 5 its group, 12 its major faults, 42
    // its block I/O delay in hundredths of a second.
    let mut fields: Vec<String> = (3..=52).map(|field| field.to_string()).collect();
    fields[12 - 3] = "77".to_owned();
    fields[42 - 3] = "250".to_owned();
    let stat = format!("4711 (a (b) c) {}\n", fields.join(" "));
    assert_eq!(stat_field(&stat, 5), Some(5));
    assert_eq!(stat_field(&stat, 2), None, "the name is no number");
    assert_eq!(stat_field(&stat, 99), None);
    assert_eq!(stat_field("no name", 5), None);
    let status = "Name:\tatomos\nVmSwap:\t  123456 kB\nThreads:\t4\n";
    assert_eq!(
        Accounting::said(&stat, status),
        Accounting {
            major_faults: 77,
            block_io: Duration::from_millis(2500),
            swapped_kib: 123_456,
        }
    );
    assert_eq!(Accounting::said("", ""), Accounting::default());
    assert_eq!(
        Accounting::default().to_string(),
        "0 major page faults, 0ns waiting for block I/O (none counted where delay \
       accounting is off), 0 KiB in swap"
    );
    // Of a process that is not there: nought.
    assert_eq!(Accounting::of(u32::MAX), Accounting::default());
}

#[test]
fn a_program_that_ends_within_its_bound_is_said_to_have_ended_and_left_to_be_reaped() {
    let mut child = crate::run::command("/bin/true").spawn().expect("true runs");
    assert!(ended(&child, Timeout::Answer).expect("waited for"));
    assert!(
        reaped(&mut child, Timeout::Answer)
            .expect("its status")
            .success()
    );
}

/// Verifies: REQ-CI-645. Technique: state-transition. Oracle: observation.
///
/// A program that runs past its bound -- a bound of none, which no
/// category is -- against the kernel's account of its process: its wait
/// is said as a timeout naming the category, and it is killed and
/// reaped, no zombie left; a program that ended is reaped with its own
/// status.
#[test]
fn a_program_reaped_past_its_bound_is_killed_reaped_and_said_to_have_timed_out() {
    let mut child = crate::run::command("/usr/bin/sleep")
        .arg("600")
        .spawn()
        .expect("sleep runs");
    let pid = child.id().to_string();
    let late = reaped_by(&mut child, Timeout::Start, Duration::ZERO).expect_err("past it");
    assert_eq!(late.kind(), std::io::ErrorKind::TimedOut);
    assert!(
        atomos_error::said(&late).contains("(Timeout::Start)"),
        "{late:?}"
    );
    assert!(!Path::new("/proc").join(&pid).exists(), "{pid} not reaped");
    let mut ended = crate::run::command("/bin/sh")
        .args(["-c", "exit 4"])
        .spawn()
        .expect("sh runs");
    assert_eq!(
        reaped(&mut ended, Timeout::Answer)
            .expect("its status")
            .code(),
        Some(4)
    );
    // Reaped already: the status its reaping took, at once.
    assert_eq!(
        reaped(&mut ended, Timeout::Answer)
            .expect("its status again")
            .code(),
        Some(4)
    );
}

/// Verifies: REQ-CI-645. Technique: state-transition. Oracle: observation.
///
/// A program looked at, against the kernel's account of its process: a
/// program that runs has not ended, and is not touched by the look; one
/// that ended has, and is still there, a zombie, until it is reaped,
/// whose status the look left whole; a program reaped has no process to
/// look at.
#[test]
fn a_look_at_a_program_says_whether_it_ended_and_leaves_it_unreaped() {
    let mut running = crate::run::command("/usr/bin/sleep")
        .arg("600")
        .spawn()
        .expect("sleep runs");
    assert!(!super::has_ended(&running).expect("looked at"));
    stopped(&mut running);
    let mut ended = crate::run::command("/bin/sh")
        .args(["-c", "exit 5"])
        .spawn()
        .expect("sh runs");
    assert!(crate::run::ended(&ended, Timeout::Answer).expect("waited for"));
    assert!(super::has_ended(&ended).expect("looked at"));
    assert!(super::has_ended(&ended).expect("looked at again"));
    assert_eq!(
        reaped(&mut ended, Timeout::Answer)
            .expect("its status")
            .code(),
        Some(5)
    );
    assert!(
        super::has_ended(&ended).is_err(),
        "a reaped program has no process"
    );
}

/// Verifies: REQ-CI-645. Technique: state-transition. Oracle: observation.
///
/// A program a test let run, stopped, against the kernel's account of
/// its process: it is gone, reaped, at once; one that ended before it
/// was stopped is reaped alone; and one stopped again is left as it is,
/// its status kept.
#[test]
fn a_program_stopped_is_killed_and_reaped_at_once() {
    let mut running = crate::run::command("/usr/bin/sleep")
        .arg("600")
        .spawn()
        .expect("sleep runs");
    let pid = running.id().to_string();
    stopped(&mut running);
    assert!(!Path::new("/proc").join(&pid).exists(), "{pid} not reaped");
    let mut ended = crate::run::command("/bin/true").spawn().expect("true runs");
    let pid = ended.id().to_string();
    assert!(crate::run::ended(&ended, Timeout::Answer).expect("waited for"));
    stopped(&mut ended);
    assert!(!Path::new("/proc").join(&pid).exists(), "{pid} not reaped");
    // Reaped already: left as it is, its status kept.
    stopped(&mut ended);
    assert!(
        reaped(&mut ended, Timeout::Answer)
            .expect("its status")
            .success()
    );
}

/// Started by itself as its own child, the test ends with the status
/// its variable says; as itself, it starts that child and holds it --
/// one test, which asserts every time it runs alone.
#[test]
fn a_test_started_alone_is_handed_back_unwaited_with_its_variable() {
    if let Some(status) = std::env::var_os(CHILD) {
        let status = status.to_str().and_then(|status| status.parse().ok());
        std::process::exit(status.expect("a status"));
    }
    let mut child = test_started(
        "run::tests::a_test_started_alone_is_handed_back_unwaited_with_its_variable",
        CHILD,
        "7",
    )
    .expect("started");
    assert!(ended(&child, Timeout::Start).expect("waited for"));
    // Ended and not yet reaped: a zombie, its status still to take.
    let pid = child.id().to_string();
    assert!(has_ended(&pid));
    assert!(Path::new("/proc").join(&pid).exists(), "reaped already");
    assert_eq!(
        reaped(&mut child, Timeout::Answer)
            .expect("its status")
            .code(),
        Some(7)
    );
}

/// Run by itself as its own child, the test writes past libtest's
/// capture on both streams; as itself, it reads both back, apart, with
/// its child's status -- one test, which asserts every time it runs
/// alone.
#[test]
fn a_test_s_output_is_what_it_wrote_on_each_stream_and_its_status() {
    const NAME: &str = "run::tests::a_test_s_output_is_what_it_wrote_on_each_stream_and_its_status";
    if std::env::var_os(CHILD).is_some() {
        // Each stream opened anew by its name, as a program the test
        // runs writes to it: past libtest's capture.
        let write = |stream: &str, text: &[u8]| {
            let mut opened = std::fs::OpenOptions::new()
                .append(true)
                .open(stream)
                .expect("opened");
            std::io::Write::write_all(&mut opened, text).expect("written");
        };
        write("/dev/stdout", b"onto the output\n");
        write("/dev/stderr", b"onto the error\n");
        return;
    }
    let said = test_output(NAME, CHILD, "1", Timeout::Start).expect("the child ran");
    let printed = String::from_utf8_lossy(&said.stdout);
    let logged = String::from_utf8_lossy(&said.stderr);
    assert!(said.status.success(), "{printed}{logged}");
    // Written past the capture, the child's line lands inside libtest's
    // own, as in a CI job's log: read the summary, not the test's line.
    assert!(printed.contains("onto the output\n"), "{printed}");
    assert!(printed.contains("test result: ok. 1 passed"), "{printed}");
    assert!(!printed.contains("onto the error"), "{printed}");
    assert!(logged.contains("onto the error\n"), "{logged}");
}

/// A test binary the system names is run by that name; where it names
/// none, the test is said not started, and why.
#[test]
fn a_test_binary_the_system_names_not_is_the_test_not_started() {
    let program = std::path::PathBuf::from("/a/test-binary");
    assert_eq!(
        named_for("a::test", Ok(program.clone())).expect("named"),
        program
    );
    let refused = named_for(
        "a::test",
        Err(std::io::Error::from(std::io::ErrorKind::NotFound)),
    );
    assert!(
        matches!(
            &refused,
            Err(Error::NotStarted { ran, source })
                if ran == "a::test" && source.kind() == std::io::ErrorKind::NotFound
        ),
        "{refused:?}"
    );
    let said = refused.map_err(|error| atomos_error::said(&error));
    assert!(said.is_err_and(|said| said.starts_with("`a::test` could not be started")));
}

/// Verifies: REQ-CI-647. Technique: state-transition. Oracle: specification.
///
/// The specification is the module's words: a
/// program that never ends passes its bound of its own time, is said to
/// have overrun no sooner than the bound by the clock -- a lower bound,
/// which load only lengthens -- and is killed with its group and what it
/// started. Its word of what it started is waited for before the bound
/// is set, so that no load has it killed before it said it; and the
/// wait is counted in the waiting thread's own time, which the
/// program's bound and its ceiling hold, never on the clock alone (§5d
/// rule 45).
#[test]
fn a_program_past_its_bound_is_killed_with_its_group_and_what_it_started() {
    // Led into a process group of its own by `setsid`, which then runs
    // the shell in its own place; the shell tells what it started
    // through a named pipe and waits for what never comes.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let written = directory.path().join("pid");
    crate::told::pipe(&written);
    let mut child = crate::run::command("/usr/bin/setsid")
        .args(["/bin/sh", "-c", "sleep 3600 & echo $! > \"$0\"; wait"])
        .arg(&written)
        .spawn()
        .expect("setsid runs");
    let started = crate::told::told(
        "the shell's word of what it started",
        &written,
        Timeout::Start,
    );
    let (waited, took) = crate::own_time::own_time(|| ended_within(&child, Duration::from_secs(2)));
    let Err(overrun) = waited.expect("waited for") else {
        panic!("ended within its bound");
    };
    // Its own time reached the bound: the shell waits for what never
    // comes, which no processor hastens.
    let own = overrun.own();
    assert!(own >= Duration::from_secs(2), "{own:?} of its own time");
    assert_eq!(overrun.threads, 1);
    assert!(took < Timeout::Answer.duration(), "{took:?}");
    let status = reaped(&mut child, Timeout::Answer).expect("its status");
    assert_eq!(
        std::os::unix::process::ExitStatusExt::signal(&status),
        Some(9)
    );
    assert_ended(started.trim_end());
}

#[test]
#[ignore = "a measurement: run it with --ignored when whether a program's own time leaves out its wait for a processor is in question on a host, pinned to one processor (taskset -c 0)"]
fn a_program_beside_forty_others_on_its_processor_takes_its_own_time_not_the_clock_s() {
    // Forty busy programs and the one measured, all on the processor
    // the test is pinned to, which each inherits: by the clock it takes
    // some forty times its work, past the bound, and by its own time
    // about its work. Measurement 0123 has the numbers.
    let mut busy = Busy(Vec::new());
    for _ in 0..40 {
        busy.0.push(
            crate::run::command("/bin/sh")
                .args(["-c", "while :; do :; done"])
                .spawn()
                .expect("sh runs"),
        );
    }
    let began = Instant::now();
    let ran = shell("i=0; while [ $i -lt 1200000 ]; do i=$((i+1)); done").output();
    let wall = began.elapsed();
    drop(busy);
    let ran = ran.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(ran.status.success());
    assert!(
        wall > Timeout::Answer.duration(),
        "{wall:?} by the clock: not slowed past the bound -- is the test pinned to one processor?"
    );
}

#[test]
#[ignore = "a measurement: run it with --ignored when what a bound's look at its program costs is in question (SAMPLING_PERIOD)"]
fn a_look_at_every_thread_of_a_program_of_ten_costs_a_little_of_a_sampling_period() {
    // This test's process with eight threads more, asleep: ten at
    // least, with its first thread and this test's.
    let woken = std::sync::Arc::new(std::sync::Barrier::new(9));
    let asleep: Vec<_> = (0..8)
        .map(|_| {
            let woken = std::sync::Arc::clone(&woken);
            std::thread::spawn(move || {
                woken.wait();
            })
        })
        .collect();
    let pid = std::process::id();
    let threads = counts_of(pid).len();
    let looks = 10_000_u32;
    let ((), took) = crate::own_time::own_time(|| {
        for _ in 0..looks {
            std::hint::black_box(counts_of(pid));
        }
    });
    woken.wait();
    for thread in asleep {
        thread.join().expect("ended");
    }
    let each = took / looks;
    println!("{threads} threads: {each:?} of its own time a look ({looks} looks in {took:?})");
    assert!(threads >= 10, "{threads}");
    assert!(each < SAMPLING_PERIOD / 100, "{each:?} a look");
}

/// Busy programs, killed and reaped however the measurement ends.
struct Busy(Vec<std::process::Child>);

impl Drop for Busy {
    fn drop(&mut self) {
        for program in &mut self.0 {
            crate::run::stopped(program);
        }
    }
}

/// The variable that makes this test binary's child the program of a
/// band kept from its processor, the processor it names.
const BAND: &str = "ATOMOS_TESTKIT_RUN_BAND";

/// The bound of the program of the band, of its own time: some 1.5 s
/// above what the program spends of it -- its timer's wait, its band's
/// eighth of the processor, its start and its end, a build measured for
/// coverage writing its counts as it ends among them.
const BAND_BOUND: Duration = Duration::from_millis(3000);

/// How long the band waits for a processor before it ends: so much less
/// than [`BAND_BOUND`] that it has ended before a wait given the whole
/// bound looks at the program for the first time.
const STARVED: Duration = Duration::from_millis(2000);

/// How long the program waits on a timer of its own once its band
/// ended: with [`STARVED`], past [`BAND_BOUND`] by the clock.
const AFTER: Duration = Duration::from_millis(1100);

/// The busy threads the band shares its processor with, each of its
/// weight -- both have the test's nice value -- so that the band has an
/// eighth of the processor at the most, and waits for it seven eighths
/// of the time at the least, in short turns.
const COMPETITORS: usize = 7;

/// Busy threads of this test held to one processor, which spin until
/// they are dropped.
struct Competing {
    /// Whether they are to stop.
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// The threads.
    threads: Vec<std::thread::JoinHandle<()>>,
}

impl Competing {
    /// [`COMPETITORS`] threads busy on `processor`.
    fn on(processor: usize) -> Self {
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let threads = (0..COMPETITORS)
            .map(|_| {
                let stop = std::sync::Arc::clone(&stop);
                std::thread::spawn(move || {
                    held_to(processor);
                    // Ordering: Relaxed -- only the flag's own value is read; it
                    // publishes no other data, and each thread is joined.
                    while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                        std::hint::spin_loop();
                    }
                })
            })
            .collect();
        Self { stop, threads }
    }
}

impl Drop for Competing {
    fn drop(&mut self) {
        // Ordering: Relaxed -- only the flag's own value is told; it publishes no
        // other data, and each thread is joined next.
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}

/// The calling thread run only on `processor`.
fn held_to(processor: usize) {
    let thread = atomos_syscall::thread::gettid().expect("its ID");
    atomos_syscall::process::sched_setaffinity(thread, &[processor])
        .expect("held to the processor");
}

/// The child's part: a band thread held to `processor`, which works
/// until it has waited [`STARVED`] for it -- its work, to look at its
/// own wait -- while the threads that started it sleep on it; then a
/// wait of the program's own on a timer, and its end.
fn a_band_kept_from_its_processor(processor: &std::ffi::OsStr) -> ! {
    let processor: usize = processor
        .to_str()
        .and_then(|processor| processor.parse().ok())
        .expect("a processor");
    std::thread::spawn(move || {
        held_to(processor);
        let began = crate::own_time::queued();
        while crate::own_time::queued().saturating_sub(began) < STARVED {}
    })
    .join()
    .expect("the band");
    #[expect(
        clippy::disallowed_methods,
        reason = "the case's subject: a wait of the program's own after its band ended, on a timer, which no processor hastens"
    )]
    std::thread::sleep(AFTER);
    std::process::exit(0);
}

#[test]
fn a_program_asleep_on_its_band_kept_from_a_processor_is_held_to_its_own_time() {
    // A program whose first threads sleep on a band that waits for its
    // processor -- shared with busy threads -- and then wait on a timer
    // of their own: by the clock it takes past its bound, by its own
    // time well within it. The band has ended before the bound's whole
    // length has passed: its wait is counted from the looks while it
    // ran (the module's words, "Every thread's wait").
    if let Some(processor) = std::env::var_os(BAND) {
        a_band_kept_from_its_processor(&processor);
    }
    // One of the processors it may run on, by its process ID: tests
    // run at once on a machine hold different ones.
    let this = atomos_syscall::thread::gettid().expect("this thread's ID");
    let allowed =
        atomos_syscall::process::sched_getaffinity(this).expect("the processors it may run on");
    let at = usize::try_from(std::process::id()).expect("an ID") % allowed.len();
    let processor = *allowed.get(at).expect("one of them");
    let competing = Competing::on(processor);
    let mut child = test_started(
        "run::tests::a_program_asleep_on_its_band_kept_from_a_processor_is_held_to_its_own_time",
        BAND,
        processor.to_string(),
    )
    .expect("started");
    let began = Instant::now();
    let ended = ended_within(&child, BAND_BOUND).expect("waited for");
    let clock = began.elapsed();
    drop(competing);
    let status = reaped(&mut child, Timeout::Answer).expect("its status");
    assert_eq!(
        ended,
        Ok(()),
        "ended within its own time ({clock:?} by the clock)"
    );
    assert!(
        clock > BAND_BOUND,
        "{clock:?} by the clock: its band was not kept past the bound"
    );
    assert!(status.success(), "{status}");
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "pidfd_spawn, whose children this test watches (ci/owners.tsv)"
)]
fn a_watched_wait_that_answers_in_time_leaves_its_child_as_it_is() {
    use std::os::fd::AsFd as _;

    use atomos_syscall::process::{ChildStatus, waitid_pidfd, waitid_pidfd_stopped};
    use atomos_syscall_process::process::{Signal, WaitIdOptions};

    let child = atomos_syscall::spawn::pidfd_spawn(
        c"/bin/sh",
        &[c"sh", c"-c", c"kill -STOP $$"],
        &[],
        &[],
        None,
    )
    .expect("started");
    let stopped = super::watched(child.as_fd(), Timeout::Start, || {
        waitid_pidfd_stopped(&child)
    });
    // Still there, stopped and unkilled, once the watchdog is gone.
    let running = waitid_pidfd(&child, WaitIdOptions::EXITED | WaitIdOptions::NOHANG);
    atomos_syscall::process::pidfd_send_signal(&child, Signal::KILL).expect("killed");
    assert_eq!(stopped.expect("watched"), Ok(Some(Signal::STOP)));
    assert_eq!(running, Ok(None));
    assert_eq!(
        waitid_pidfd(&child, WaitIdOptions::EXITED),
        Ok(Some(ChildStatus::Killed(Signal::KILL)))
    );
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "pidfd_spawn, whose children this test watches (ci/owners.tsv)"
)]
fn a_watched_wait_past_its_bound_ends_with_its_child_killed() {
    use std::os::fd::AsFd as _;

    use atomos_syscall::process::{ChildStatus, waitid_pidfd, waitid_pidfd_stopped};
    use atomos_syscall_process::process::{Signal, WaitIdOptions};

    // Never stops: without the watchdog the wait for its stop would
    // last its ten minutes.
    let child =
        atomos_syscall::spawn::pidfd_spawn(c"/bin/sleep", &[c"sleep", c"600"], &[], &[], None)
            .expect("started");
    let started = Instant::now();
    let stopped = super::watched_for(child.as_fd(), Duration::from_millis(100), || {
        waitid_pidfd_stopped(&child)
    });
    assert_eq!(stopped.expect("watched"), Ok(None));
    assert!(started.elapsed() >= Duration::from_millis(100));
    assert_eq!(
        waitid_pidfd(&child, WaitIdOptions::EXITED),
        Ok(Some(ChildStatus::Killed(Signal::KILL)))
    );
}

/// Scenario, oracle the kernel's pidfd (`pidfd_open(2)`): a server in a
/// group of its own that started a process into its group, ended with
/// its group -- both end, the server reaped.
#[test]
fn a_server_ended_with_its_group_ends_what_it_started_into_it_and_one_without_ends_alone() {
    use std::io::BufRead as _;

    let mut server = orphanless("/bin/sh")
        .args(["-c", "sleep 600 & echo $!; wait"])
        .process_group(0)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("the server started");
    let mut said = String::new();
    std::io::BufReader::new(server.stdout.take().expect("its output"))
        .read_line(&mut said)
        .expect("its word");
    let started: u32 = said.trim().parse().expect("the ID of what it started");
    ended_with_its_group(&mut server);
    // Reaped, killed: the status its wait kept, given again at once.
    let status = reaped(&mut server, Timeout::Answer).expect("its status");
    assert_eq!(
        std::os::unix::process::ExitStatusExt::signal(&status),
        Some(9)
    );
    assert_eq!(
        crate::processes::ended_within(started, Timeout::Answer).ok(),
        Some(true),
        "what it started ended with it"
    );
    // What it started into a session of its own, outside its group, as
    // Weston starts its helper clients, ends with it too.
    let mut server = orphanless("/bin/sh")
        .args(["-c", "setsid sleep 600 & echo $!; wait"])
        .process_group(0)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("the server started");
    let mut said = String::new();
    std::io::BufReader::new(server.stdout.take().expect("its output"))
        .read_line(&mut said)
        .expect("its word");
    let started: u32 = said.trim().parse().expect("the ID of what it started");
    ended_with_its_group(&mut server);
    assert_eq!(
        crate::processes::ended_within(started, Timeout::Answer).ok(),
        Some(true),
        "what it started into a session of its own ended with it"
    );
    // One that leads no group ends alone, at once.
    let mut alone = orphanless("/bin/sleep")
        .arg("600")
        .spawn()
        .expect("the server started");
    ended_with_its_group(&mut alone);
    let status = reaped(&mut alone, Timeout::Answer).expect("its status");
    assert_eq!(
        std::os::unix::process::ExitStatusExt::signal(&status),
        Some(9)
    );
}

/// The program's own error of a run of a [`super::Command`] that timed
/// out: what the run said of it, as the standard library's error keeps it.
fn timed_out(error: &std::io::Error) -> (&str, &Overrun) {
    assert_eq!(
        error.kind(),
        std::io::ErrorKind::TimedOut,
        "{}",
        atomos_error::said(error)
    );
    let Some(Error::TimedOut { said, overrun, .. }) = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<Error>())
    else {
        panic!("no run's error: {}", atomos_error::said(error));
    };
    (said, overrun)
}

/// Verifies: REQ-CI-645. Technique: partition. Oracle: specification.
///
/// A program's streams and status: what it says on standard output and
/// on standard error each kept apart, its status its own -- the contract
/// of the standard library's `Command::output`, which the kit's speaks --
/// and nothing typed where the test gave no input.
#[test]
fn a_command_s_output_is_what_the_program_said_on_each_stream_and_its_status() {
    let ran = command("/bin/sh")
        .args(["-c", "cat; printf out; printf err >&2; exit 3"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(ran.status.code(), Some(3));
    assert_eq!(ran.stdout, b"out");
    assert_eq!(ran.stderr, b"err");
}

/// Verifies: REQ-CI-645. Technique: partition. Oracle: specification.
///
/// The streams a test names: one given is the program's as given and not
/// read; a pipe asked for on standard input is closed at once, as the
/// standard library's `output` closes it, so that a program reading to
/// its end finds the end rather than waiting out its bound.
#[test]
fn a_command_s_streams_its_test_gave_are_the_program_s_as_given_and_unread() {
    let ran = command("/bin/sh")
        .args(["-c", "cat; printf out; printf err >&2"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(ran.status.success());
    assert_eq!(ran.stdout, b"", "standard output was the test's /dev/null");
    assert_eq!(ran.stderr, b"err");
}

/// Verifies: REQ-CI-645. Technique: partition. Oracle: specification.
///
/// A pipe a test asks for on standard output and on standard error is
/// read as the standard library's `output` reads it: what the program
/// said comes back -- more than a pipe holds, which a pipe left unread
/// would hold up until the bound -- and the program ends.
#[test]
fn a_command_s_pipes_its_test_asked_for_are_read_to_their_end() {
    let ran = command("/bin/sh")
        .args(["-c", "head -c 200000 /dev/zero; printf err >&2"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(ran.status.success());
    assert_eq!(ran.stdout.len(), 200_000, "standard output read whole");
    assert_eq!(ran.stderr, b"err");
}

/// Verifies: REQ-CI-645. Technique: partition. Oracle: observation.
///
/// A command whose test named its process group runs in that group, to
/// its end and as its output or its status: the group the kernel says
/// the program is in is the one it leads, as named, and the run is the
/// same as one in a group of its own.
#[test]
fn a_command_whose_test_named_its_group_runs_to_its_end_in_it() {
    let mut grouped = command("/bin/sh");
    grouped
        .args([
            "-c",
            "[ \"$(cut -d ' ' -f 5 /proc/$$/stat)\" -eq $$ ] && printf led",
        ])
        .process_group(0);
    let ran = grouped
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(ran.status.success(), "{ran:?}");
    assert_eq!(ran.stdout, b"led");
    let status = grouped
        .stdout(Stdio::null())
        .status()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(status.success());
}

/// Verifies: REQ-CI-645. Technique: partition. Oracle: specification.
///
/// A run that did not come to its end, as the standard library's error
/// says it: of its cause's kind where it could not be started or
/// followed, its whole error kept as the message.
#[test]
fn a_run_not_started_or_not_followed_is_of_its_cause_s_kind() {
    for (error, kind, told) in [
        (
            Error::NotStarted {
                ran: "absent".to_owned(),
                source: std::io::Error::from(std::io::ErrorKind::NotFound),
            },
            std::io::ErrorKind::NotFound,
            "`absent` could not be started",
        ),
        (
            Error::NotFollowed {
                ran: "unread".to_owned(),
                source: std::io::Error::from(std::io::ErrorKind::BrokenPipe),
            },
            std::io::ErrorKind::BrokenPipe,
            "`unread` could not be followed to its end",
        ),
    ] {
        let converted = std::io::Error::from(error);
        assert_eq!(converted.kind(), kind);
        let said = atomos_error::said(&converted);
        assert!(said.starts_with(told), "{said}");
    }
}

/// Verifies: REQ-CI-645. Technique: state-transition. Oracle: relation.
///
/// A command run more than once: each run to its end leaves it as its
/// test built it, so that a second gives what the first did -- the
/// standard library's command, too, may be run again.
#[test]
fn a_command_run_again_runs_as_it_was_built() {
    let mut again = command("/bin/sh");
    again.args(["-c", "printf again; exit 5"]);
    let first = again.output().expect("run once");
    let second = again.output().expect("run again");
    assert_eq!(
        (first.status.code(), &first.stdout[..]),
        (Some(5), &b"again"[..])
    );
    assert_eq!(first, second);
    assert_eq!(again.status().expect("its status").code(), Some(5));
}

/// Verifies: REQ-CI-645. Technique: boundary. Oracle: specification.
///
/// The bound: a program that never ends is ended at its strictest
/// category, its process group killed, and the run said as a timeout with
/// what the program had said -- never an exit status it did not give.
/// The specification is rule 35's category; the process's end is
/// observed besides.
#[test]
fn a_command_whose_program_never_ends_is_ended_at_its_bound_and_said_to_have_timed_out() {
    let began = Instant::now();
    let error = command("/bin/sh")
        .args(["-c", "echo $$; exec sleep 3600"])
        .output()
        .expect_err("never ends");
    assert!(began.elapsed() >= Timeout::Answer.duration());
    let (said, overrun) = timed_out(&error);
    assert!(overrun.wall >= Timeout::Answer.duration(), "{overrun}");
    let told = atomos_error::said(&error);
    assert!(
        told.starts_with("`/bin/sh -c echo $$; exec sleep 3600` did not end within "),
        "{told}"
    );
    assert_ended(said.trim_end());
}

/// Verifies: REQ-CI-645. Technique: partition. Oracle: specification.
///
/// A status: a program that ends gives its own; one that never ends is
/// killed at its bound with its group, and its status is a timeout said
/// as such. The specification is rule 35's category; the program's
/// process having ended is observed besides.
#[test]
fn a_command_s_status_is_its_end_or_a_timeout_at_its_bound() {
    let ended = command("/bin/sh")
        .args(["-c", "exit 4"])
        .status()
        .expect("ends");
    assert_eq!(ended.code(), Some(4));
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let written = directory.path().join("pid");
    let began = Instant::now();
    let error = command("/bin/sh")
        .args(["-c", "echo $$ > \"$0\"; exec sleep 3600"])
        .arg(&written)
        .status()
        .expect_err("never ends");
    assert!(began.elapsed() >= Timeout::Answer.duration());
    let (said, _) = timed_out(&error);
    assert_eq!(said, super::UNREAD);
    let pid = std::fs::read_to_string(&written).expect("written before it waited");
    assert_ended(pid.trim_end());
}

/// Verifies: REQ-CI-645. Technique: state-transition. Oracle: specification.
///
/// A program a test drives: what it was typed while it ran, then its end,
/// read whole by `finished` -- each stream apart, its status its own; and
/// one that never ends ended at the bound.
#[test]
fn a_driven_program_is_read_to_its_end_within_its_bound() {
    use std::io::Write as _;

    let mut driven = command("/bin/sh")
        .args(["-c", "cat; printf done >&2; exit 6"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("started");
    driven
        .stdin
        .take()
        .expect("its input, piped")
        .write_all(b"typed")
        .expect("typed");
    let ran = finished(driven, Timeout::Answer)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(ran.status.code(), Some(6));
    assert_eq!(
        (&ran.stdout[..], &ran.stderr[..]),
        (&b"typed"[..], &b"done"[..])
    );
    let hanging = command("/bin/sh")
        .args(["-c", "echo $$; exec sleep 3600"])
        .stdout(Stdio::piped())
        .spawn()
        .expect("started");
    let error = finished(hanging, Timeout::Answer).expect_err("never ends");
    let (said, _) = timed_out(&error);
    assert_ended(said.trim_end());
}

/// Verifies: REQ-CI-645. Technique: error guessing. Oracle: specification
/// (`pidfd_open(2)`: `ESRCH`, the process does not exist).
///
/// A program reaped already has no process left to follow: its descriptor
/// is refused as no such process, never another process's.
#[test]
fn a_program_reaped_already_has_no_descriptor_to_follow() {
    let mut child = command("/bin/true").spawn().expect("started");
    reaped(&mut child, Timeout::Start).expect("ended");
    let refused = descriptor(&child).expect_err("no process left");
    assert_eq!(
        refused.raw_os_error(),
        std::io::Error::from(atomos_syscall_process::Errno::SRCH).raw_os_error()
    );
}

/// Verifies: REQ-CI-645. Technique: partition. Oracle: specification
/// (`open(2)`: `O_PATH`, a descriptor on which `fcntl(F_SETFL)` fails with
/// `EBADF`).
///
/// A pipe is made nonblocking; a descriptor that only names a place is
/// refused, as the kernel said it.
#[test]
fn a_pipe_is_made_nonblocking_and_a_named_place_is_refused() {
    let (reading, _writing) = std::io::pipe().expect("a pipe");
    nonblocking(&reading).expect("nonblocking");
    let place = atomos_syscall::fs::open(
        "/",
        atomos_syscall::fs::OFlags::PATH,
        atomos_syscall::fs::Mode::empty(),
    )
    .expect("the root named");
    let refused = nonblocking(&place).expect_err("no file opened");
    assert_eq!(
        refused.raw_os_error(),
        std::io::Error::from(atomos_syscall_process::Errno::BADF).raw_os_error()
    );
}

/// Verifies: REQ-CI-645. Technique: partition. Oracle: specification
/// (`poll(2)`: `EINTR`, a signal came first).
///
/// A wait a signal ended found nothing ready, and the next look repeats
/// it; every other error of the wait stands.
#[test]
fn a_wait_a_signal_ended_found_nothing_and_any_other_error_stands() {
    use atomos_syscall_process::Errno;
    assert_eq!(interrupted(Errno::INTR), Ok(0));
    assert_eq!(interrupted(Errno::BADF), Err(Errno::BADF));
}

/// A reader that answers each read as its script says, then its end.
struct ScriptedReader(Vec<Result<&'static [u8], std::io::ErrorKind>>);

impl std::io::Read for ScriptedReader {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if self.0.is_empty() {
            return Ok(0);
        }
        match self.0.remove(0) {
            Ok(said) => {
                buffer
                    .get_mut(..said.len())
                    .expect("room for it")
                    .copy_from_slice(said);
                Ok(said.len())
            }
            Err(kind) => Err(kind.into()),
        }
    }
}

/// A writer that answers each write as its script says: a count taken,
/// or an error.
struct ScriptedWriter(Vec<Result<usize, std::io::ErrorKind>>);

impl std::io::Write for ScriptedWriter {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        self.0.remove(0).map_err(std::io::Error::from)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Verifies: REQ-CI-645. Technique: state transition. Oracle:
/// specification (`read(2)`: `EAGAIN` on a nonblocking pipe with nothing
/// in it, `EINTR` where a signal came first, zero at the end).
///
/// A read of a stream that finds nothing after all, or that a signal
/// ended, takes nothing and is asked again; one that finds bytes adds them
/// to what the program said; its end is its end; any other error stands.
#[test]
fn a_stream_s_read_takes_nothing_then_what_is_said_then_its_end() {
    use std::io::ErrorKind;
    let mut reading = ScriptedReader(vec![
        Err(ErrorKind::WouldBlock),
        Err(ErrorKind::Interrupted),
        Ok(b"said"),
        Err(ErrorKind::PermissionDenied),
    ]);
    let (mut buffer, mut said) = (vec![0; 16], Vec::new());
    let mut read = || taken(&mut reading, &mut buffer, &mut said);
    assert_eq!(read().expect("nothing"), Taken::Nothing);
    assert_eq!(read().expect("nothing"), Taken::Nothing);
    assert_eq!(read().expect("said"), Taken::Said);
    assert_eq!(
        read().expect_err("refused").kind(),
        ErrorKind::PermissionDenied
    );
    assert_eq!(read().expect("its end"), Taken::Ended);
    assert_eq!(said, b"said");
}

/// Verifies: REQ-CI-645. Technique: state transition. Oracle:
/// specification (`write(2)`: `EAGAIN` on a full nonblocking pipe,
/// `EINTR`, `EPIPE` where nobody reads it any more).
///
/// A write that finds no room, or that a signal ended, takes nothing and
/// is asked again; one that takes part of what is pending takes that much
/// of it; a write that fails is the end of typing.
#[test]
fn a_write_takes_what_the_pipe_takes_and_a_failed_one_ends_typing() {
    use std::io::ErrorKind;
    let mut writing = ScriptedWriter(vec![
        Err(ErrorKind::WouldBlock),
        Err(ErrorKind::Interrupted),
        Ok(2),
        Err(ErrorKind::BrokenPipe),
    ]);
    let mut pending = b"typed".to_vec();
    assert!(put(&mut writing, &mut pending));
    assert!(put(&mut writing, &mut pending));
    assert_eq!(pending, b"typed");
    assert!(put(&mut writing, &mut pending));
    assert_eq!(pending, b"ped");
    assert!(!put(&mut writing, &mut pending));
}

/// Verifies: REQ-CI-645. Technique: state transition. Oracle:
/// specification (`write(2)`: a write that fails, as one does with `EPIPE`
/// once the program closed its standard input).
///
/// Typing whose write failed -- the program closed its standard input --
/// writes nothing more: what its answerer answers after that is not kept,
/// and its last answer still ends the answering.
#[test]
fn an_answer_after_a_failed_write_types_nothing() {
    // A pipe whose every write fails at once: its reading end handed over
    // as the writer, which `write(2)` refuses (`EBADF`). A reading end
    // dropped would fail it with `EPIPE` only once no other process holds
    // it, and a fork of another test's thread holds a copy until it
    // executes its program: the write then went into the pipe. How `put`
    // reads `EPIPE` itself is the test above's.
    let (reading, writing) = std::io::pipe().expect("a pipe");
    drop(writing);
    let unwritable = std::io::PipeWriter::from(std::os::fd::OwnedFd::from(reading));
    let mut typing = Typing {
        pipe: Some(unwritable),
        pending: b"first".to_vec(),
        answerer: Some(Answerer(Box::new(|said: &str| {
            if said.ends_with("last") {
                Answer::Last("never".to_owned())
            } else {
                Answer::Typed("more".to_owned())
            }
        }))),
        end: &[],
    };
    typing.written();
    assert!(typing.pipe.is_none() && typing.pending.is_empty());
    typing.answered(b"asked again");
    assert!(typing.pending.is_empty() && typing.answerer.is_some());
    typing.answered(b"asked last");
    assert!(typing.pending.is_empty() && typing.answerer.is_none());
    typing.written();
    assert!(typing.pipe.is_none());
}

/// Typing on a terminal, all written and nothing more to answer, types the
/// terminal's end-of-file once, and only then is closed; on a pipe it is
/// closed at once.
#[test]
fn a_terminal_s_input_ends_with_its_end_of_file_and_then_closes() {
    // Requirement: `Run::on_a_terminal`'s end of input. Technique: state
    // transition. Oracle: specification -- a terminal's line discipline
    // ends a read at `VEOF`, `Ctrl-D`, at the start of a line, and closing
    // the controlling side would not end it.
    let (_reading, writing) = std::io::pipe().expect("a pipe");
    let mut typing = Typing {
        pipe: Some(writing),
        pending: Vec::new(),
        answerer: None,
        end: super::END_OF_FILE,
    };
    typing.closed_once_typed();
    assert_eq!(typing.pending, b"\x04");
    assert!(typing.pipe.is_some() && typing.end.is_empty());
    typing.written();
    assert_eq!(typing.pending, b"");
    typing.closed_once_typed();
    assert!(typing.pipe.is_none());
    let (_reading, writing) = std::io::pipe().expect("a pipe");
    let mut piped = Typing {
        pipe: Some(writing),
        pending: Vec::new(),
        answerer: None,
        end: &[],
    };
    piped.closed_once_typed();
    assert!(piped.pipe.is_none() && piped.pending.is_empty());
}

/// A pseudo-terminal's controlling side read at its end is a stream's end;
/// any other error stands.
#[test]
fn a_terminal_s_controlling_side_at_its_end_reads_as_ended() {
    // Requirement: `Run::on_a_terminal`'s end of output. Technique:
    // equivalence partitioning of a read's errors. Oracle: specification --
    // Linux answers a read of a pseudo-terminal's controlling side `EIO`
    // once no process holds the terminal side.
    /// A reading that answers one error.
    struct Refusing(i32);
    impl std::io::Read for Refusing {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::from_raw_os_error(self.0))
        }
    }
    let mut said = Vec::new();
    let mut buffer = [0; 8];
    let eio = atomos_syscall_process::Errno::IO.raw_os_error();
    assert_eq!(
        taken(&mut Refusing(eio), &mut buffer, &mut said).expect("an end"),
        Taken::Ended
    );
    let ebadf = atomos_syscall_process::Errno::BADF.raw_os_error();
    assert_eq!(
        taken(&mut Refusing(ebadf), &mut buffer, &mut said)
            .expect_err("refused")
            .raw_os_error(),
        Some(ebadf)
    );
    assert_eq!(said, b"");
}
