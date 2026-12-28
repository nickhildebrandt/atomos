// SPDX-License-Identifier: Apache-2.0

//! The calls whose effect is the whole process's, each held in a process of
//! its own (§5d rule 36): its signals' handlers, its mask of permissions,
//! the descriptors it hands on, the orphans it takes in, and the end of its
//! parent it hears. A test of a
//! harness runs beside others on threads of one process; this is a program
//! of its own, run once, that panics on the first claim that fails.

use std::io::{BufRead as _, BufReader, Read as _};
use std::process::Stdio;

use atomos_syscall_process::Errno;
use atomos_syscall_process::process::{
    self, Pid, Signal, WaitId, WaitIdOptions, kill_process, note_signals, noted_signal,
};
use atomos_testkit::timeout::Timeout;
use atomos_testkit::waited;

/// What a child of this program is to be: the role it is started in.
const ROLE: &str = "ATOMOS_SYSCALL_PROCESS_ROLE";

fn main() {
    if std::env::var_os(ROLE).is_some_and(|role| role == "heir") {
        heir();
        return;
    }
    if std::env::var_os(ROLE).is_some_and(|role| role == "inheritor") {
        inheritor();
        return;
    }
    if std::env::var_os(ROLE).is_some_and(|role| role == "waiter") {
        waiter();
        return;
    }
    a_noted_signal_is_kept_rather_than_ending_the_process();
    a_noted_signal_ends_a_wait_for_a_program_and_its_group();
    the_mask_is_set_and_the_one_before_handed_back();
    the_signal_a_parent_s_end_sends_is_set_and_taken_away();
    every_descriptor_from_the_first_is_closed_at_the_next_exec_and_none_now();
    an_orphan_is_handed_to_its_reaper_and_hears_its_parent_s_end();
}

/// The role of a grandchild: the end of the shell that started it heard as
/// `SIGKILL`. Once its signal is set it says so with its own ID, `set
/// <pid>`: the one line of a pipe no other process writes, so the first
/// line the claim reads is this one, in one `write` of fewer than
/// `PIPE_BUF` bytes (pipe(7)). Otherwise it runs until the claim lets go
/// of its standard input, a pipe the claim holds -- the claim failed by its
/// deadline, or ended -- and ends with 3.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn heir() {
    process::set_parent_process_death_signal(Some(Signal::KILL)).expect("set");
    println!("set {}", std::process::id());
    let _ = std::io::stdin().read_to_end(&mut Vec::new());
    std::process::exit(3);
}

/// The descriptor an inheritor is started with open, as a shell leaves a
/// descriptor it opened open across the `execve` it starts a program with.
const INHERITED: u32 = 7;

/// Whether this process's descriptor `descriptor` closes at the next
/// `execve(2)`: its `O_CLOEXEC`, as `/proc/self/fdinfo` says its flags, in
/// octal.
fn closes_at_exec(descriptor: u32) -> bool {
    let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{descriptor}"))
        .expect("the descriptor is open");
    let flags = info
        .lines()
        .find_map(|line| line.strip_prefix("flags:"))
        .and_then(|flags| u32::from_str_radix(flags.trim(), 8).ok())
        .expect("its flags");
    flags & libc::O_CLOEXEC.cast_unsigned() != 0
}

/// The role of an inheritor: its descriptor [`INHERITED`] open across the
/// `execve` that started it, then marked with every one from 3 on to close
/// at the next, and still open. Says `marked` once it is; a claim that
/// fails ends it with a panic, and says nothing.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn inheritor() {
    assert!(!closes_at_exec(INHERITED), "the shell left it open");
    process::close_on_exec_from(3).expect("marked");
    assert!(
        closes_at_exec(INHERITED),
        "marked to close at the next execve"
    );
    println!("marked");
}

/// Verifies: REQ-CI-613. Technique: state-transition. Oracle: observation.
/// A descriptor inherited open, then marked: the kernel's `fdinfo`.
fn every_descriptor_from_the_first_is_closed_at_the_next_exec_and_none_now() {
    let program = std::env::current_exe().expect("this program");
    let script = format!("exec \"$0\" {INHERITED}</dev/null");
    let mut inheritor = atomos_testkit::run::command("/bin/sh")
        .args([
            std::ffi::OsStr::new("-c"),
            script.as_ref(),
            program.as_os_str(),
        ])
        .env(ROLE, "inheritor")
        .stdout(Stdio::piped())
        .spawn()
        .expect("started");
    let mut output = inheritor.take_output().expect("its output");
    let (said, heard) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut text = String::new();
        let _ = output.read_to_string(&mut text);
        let _ = said.send(text);
    });
    assert_eq!(
        waited::received(&heard, Timeout::Answer).as_deref(),
        Ok("marked\n"),
        "the inheritor's claims failed, or it never ended"
    );
    assert!(
        atomos_testkit::run::reaped(&mut inheritor, Timeout::Answer)
            .expect("reaped")
            .success()
    );
}

fn a_noted_signal_is_kept_rather_than_ending_the_process() {
    let ours = Pid::from_child(std::process::id()).expect("our own ID");
    assert_eq!(noted_signal(), None);
    assert_eq!(process::times_noted(), 0);
    note_signals(&[Signal::TERM, Signal::INT, Signal::HUP]).expect("noted");
    kill_process(ours, Signal::HUP).expect("sent");
    assert_eq!(noted_signal(), Some(Signal::HUP));
    kill_process(ours, Signal::TERM).expect("sent");
    assert_eq!(noted_signal(), Some(Signal::TERM));
    // The same signal again is counted again: whoever hands each on can
    // tell a second from the first.
    kill_process(ours, Signal::TERM).expect("sent");
    assert_eq!(noted_signal(), Some(Signal::TERM));
    assert_eq!(process::times_noted(), 3);
    // One no handler may catch is refused.
    assert_eq!(note_signals(&[Signal::KILL]), Err(Errno::INVAL));
}

/// The shell a claim of the runner's starts, given only a path.
#[expect(
    clippy::disallowed_methods,
    reason = "the runner's own claims start the programs they hold it to (decision 0200, roadmap M0.294)"
)]
fn shell(script: &str) -> atomos_syscall_process::supervision::Program {
    use atomos_syscall_process::supervision::{Environment, Program};
    Program::new("/bin/sh", Environment::only([("PATH", "/usr/bin:/bin")])).args(["-c", script])
}

/// The role of a waiter: `SIGTERM` noted, a program followed on a thread of
/// its own while this process's first thread waits for that one -- so that
/// the kernel hands the signal the program sends to the first thread
/// (signal(7): a process's signal goes to any thread that does not block
/// it, its first one where that one does not), and only the noted signals'
/// descriptor can end the wait. The program says it runs; once the wait
/// has heard that, it is told to go on, and sends its parent -- this
/// process -- `SIGTERM`. Says how the wait ended.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn waiter() {
    use std::io::Write as _;

    use atomos_syscall_process::supervision::{Deadline, Error, Streams};
    note_signals(&[Signal::TERM]).expect("noted");
    let waited = std::thread::spawn(|| {
        let mut started = shell("echo running; read go; kill -TERM \"$PPID\"; exec sleep 60")
            .input_kept()
            .start(Streams::Piped, |_| {})
            .expect("started");
        let mut input = started.take_input();
        let mut answer = |said: &[u8]| {
            if said == b"running\n"
                && let Some(mut input) = input.take()
            {
                input.write_all(b"go\n").expect("told to go on");
            }
        };
        started.output_answered(
            &mut Deadline::within(Timeout::Answer.duration()),
            None,
            &mut answer,
        )
    })
    .join()
    .expect("the wait's thread");
    match waited {
        Err(Error::Interrupted { signal, .. }) => println!("interrupted {signal}"),
        other => println!("{other:?}"),
    }
}

/// Verifies: REQ-CI-359. Technique: state-transition. Oracle: specification.
/// A signal this process noted ends a wait for a program at once -- one to
/// its end and its output's, and one to its end alone -- and the
/// program's group with it, whichever thread the kernel gave the signal to
/// (decision 0200); a wait for a program whose caller heeds no noted
/// signal goes on to its end. Inputs: a signal noted before the wait, after
/// [`a_noted_signal_is_kept_rather_than_ending_the_process`] noted one; one
/// that comes during the wait, to another thread, in a waiter of its own.
/// Decided by: the wait's verdict, within a bound far short of the
/// program's.
#[expect(
    clippy::disallowed_methods,
    reason = "the runner's own tests reap a program known to have ended (decision 0200, roadmap M0.501)"
)]
fn a_noted_signal_ends_a_wait_for_a_program_and_its_group() {
    use atomos_syscall_process::supervision::{Bound, Error, Exit};
    let began = std::time::Instant::now();
    match shell("exec sleep 60").output(Bound::Within(Timeout::Answer.duration()), None) {
        Err(Error::Interrupted { signal, .. }) => assert_eq!(signal, Signal::TERM.as_raw()),
        other => panic!("not ended by the noted signal: {other:?}"),
    }
    assert!(began.elapsed() < Timeout::Answer.duration());
    // A wait for its end alone, too: the program ended and reaped, not
    // said to have ended by itself, nor to have overrun.
    let mut started = shell("exec sleep 60")
        .start(
            atomos_syscall_process::supervision::Streams::Discarded,
            |_| {},
        )
        .expect("started");
    let began = std::time::Instant::now();
    assert!(
        !started
            .awaited(&mut atomos_syscall_process::supervision::Deadline::within(
                Timeout::Answer.duration()
            ))
            .expect("waited")
    );
    assert!(began.elapsed() < Timeout::Answer.duration());
    assert!(!started.overran() && started.asked());
    assert_eq!(started.id(), None, "ended and reaped");
    // A program whose caller heeds no noted signal -- a test's -- is
    // waited for to its end, whatever this process noted.
    let unmoved = || shell("exit 7").heeds_no_noted_signal();
    let mut started = unmoved()
        .start(
            atomos_syscall_process::supervision::Streams::Discarded,
            |_| {},
        )
        .expect("started");
    assert!(
        started
            .awaited(&mut atomos_syscall_process::supervision::Deadline::within(
                Timeout::Answer.duration()
            ))
            .expect("waited")
    );
    assert_eq!(started.waited().expect("reaped"), Exit::Code(7));
    match unmoved().output(Bound::Within(Timeout::Answer.duration()), None) {
        Ok(said) => assert_eq!(said.exit, Exit::Code(7)),
        other => panic!("ended by a signal it heeds not: {other:?}"),
    }

    let began = std::time::Instant::now();
    let mut waiter = atomos_testkit::run::command(std::env::current_exe().expect("this program"))
        .env(ROLE, "waiter")
        .stdout(Stdio::piped())
        .spawn()
        .expect("started");
    let mut output = waiter.take_output().expect("its output");
    let (said, heard) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut text = String::new();
        let _ = output.read_to_string(&mut text);
        let _ = said.send(text);
    });
    assert_eq!(
        waited::received(&heard, Timeout::Answer).as_deref(),
        Ok(format!("interrupted {}\n", Signal::TERM.as_raw()).as_str()),
        "the waiter's wait did not end by the signal, or never ended"
    );
    assert!(
        atomos_testkit::run::reaped(&mut waiter, Timeout::Answer)
            .expect("reaped")
            .success()
    );
    assert!(began.elapsed() < Timeout::Answer.duration());
}

fn the_mask_is_set_and_the_one_before_handed_back() {
    let before = process::umask(0o027);
    assert_eq!(process::umask(before), 0o027);
}

fn the_signal_a_parent_s_end_sends_is_set_and_taken_away() {
    use linux_raw_sys::prctl as kernel;
    assert_eq!(
        libc::PR_SET_PDEATHSIG.cast_unsigned(),
        kernel::PR_SET_PDEATHSIG
    );
    assert_eq!(
        libc::PR_GET_PDEATHSIG.cast_unsigned(),
        kernel::PR_GET_PDEATHSIG
    );
    // What this program was started with: the CI's runner of test
    // programs (atomos_ci::programs) sets SIGKILL, and an exec keeps it
    // (prctl(2)); a run by hand sets none. Each is given back as found.
    let started = process::parent_process_death_signal().expect("read");
    process::set_parent_process_death_signal(None).expect("taken away");
    assert_eq!(process::parent_process_death_signal(), Ok(None));
    process::set_parent_process_death_signal(Some(Signal::TERM)).expect("set");
    assert_eq!(
        process::parent_process_death_signal(),
        Ok(Some(Signal::TERM))
    );
    process::set_parent_process_death_signal(None).expect("taken away");
    assert_eq!(process::parent_process_death_signal(), Ok(None));
    // No signal has these numbers.
    for number in [-1, 99] {
        assert_eq!(
            process::set_parent_process_death_signal(Some(Signal::from_raw(number))),
            Err(Errno::INVAL)
        );
    }
    process::set_parent_process_death_signal(started).expect("given back");
    assert_eq!(process::parent_process_death_signal(), Ok(started));
}

/// The ID the heir's one line says: `set `, a positive decimal integer and
/// the line's end, nothing else. Any other line, an empty one at the end of
/// the output among them, fails the claim, naming the line it read.
fn pid_said(line: &str) -> Pid {
    line.strip_prefix("set ")
        .and_then(|id| id.strip_suffix('\n'))
        .filter(|id| id.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|id| id.parse().ok())
        .and_then(Pid::from_raw)
        .unwrap_or_else(|| panic!("the heir said {line:?}, not `set <positive ID>`"))
}

fn an_orphan_is_handed_to_its_reaper_and_hears_its_parent_s_end() {
    process::set_child_subreaper().expect("made the reaper");
    // A shell that starts this program as the heir and waits for it: the
    // heir's parent is the shell, and the heir the one writer of the pipe.
    // The heir is handed the shell's standard input, a pipe this claim
    // holds until it ends, in place of the `/dev/null` a shell gives a
    // command it runs behind it.
    let program = std::env::current_exe().expect("this program");
    let mut shell = atomos_testkit::run::command("/bin/sh")
        .args([
            "-c",
            "exec 3<&0; \"$0\" <&3 3<&- & wait",
            program.to_str().expect("UTF-8"),
        ])
        .env(ROLE, "heir")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("started");
    let _holding = shell.take_input().expect("its input");
    let mut output = BufReader::new(shell.take_output().expect("its output"));
    let mut said = String::new();
    output.read_line(&mut said).expect("read");
    let heir = pid_said(&said);
    // The heir's end, said by the end of its output: the pipe, which the
    // heir alone holds once the shell is gone, read to its end by a thread
    // of its own.
    let (ended, end) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = ended.send(output.lines().count());
    });
    // The shell ended, alone -- not its group, which the heir is of: the
    // heir hears it as `SIGKILL`, and it is handed to this process, which
    // reaps it -- or it runs on, and the deadline fails the claim.
    kill_process(shell.id().expect("running"), Signal::KILL).expect("killed");
    atomos_testkit::run::reaped(&mut shell, Timeout::Answer).expect("reaped");
    assert_eq!(
        waited::received(&end, Timeout::Answer),
        Ok(0),
        "the heir never ended"
    );
    assert_eq!(
        process::waitid(WaitId::All, WaitIdOptions::EXITED),
        Ok(Some(heir)),
        "the orphan was this process's to reap"
    );
    // None is left: no child at all.
    assert_eq!(
        process::waitid(WaitId::All, WaitIdOptions::EXITED),
        Err(Errno::CHILD)
    );
}
