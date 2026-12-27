// SPDX-License-Identifier: Apache-2.0

//! `atomos-init hold-the-console` (decision 0293, rule 2), the program
//! itself, started as systemd starts it in the console's unit: the leader
//! of a session of its own whose controlling terminal is its standard
//! input -- here a pseudo-terminal, which util-linux's `setsid --ctty`
//! makes the program's as systemd's `StandardInput=tty-fail` makes the
//! console. It holds the terminal until it is stopped, ends with a failure
//! where the terminal is hung up under it, and refuses one that is not its
//! session's.

use std::io::{BufRead as _, BufReader, Read as _};
use std::os::fd::{AsFd as _, OwnedFd};
use std::process::{Child, ChildStderr, Stdio};

use atomos_syscall::fs::{Mode, OFlags};
use atomos_syscall::process::{PidfdFlags, pidfd_open};
use atomos_syscall_process::process::{Pid, Signal, kill_process};
use atomos_testkit::run;
use atomos_testkit::timeout::Timeout;

/// The program.
const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-init");

/// What it says once it holds the terminal.
const HELD: &str = "atomos-init: the console (terminal ";

/// A pseudo-terminal: its controlling side, whose close hangs the terminal
/// up, and the side the program is given, opened as no process's terminal.
fn a_terminal() -> (OwnedFd, OwnedFd) {
    let terminal = atomos_syscall::pseudo_terminal::open().expect("a pseudo-terminal");
    let side = atomos_syscall::fs::open(
        terminal.path(),
        OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .expect("its terminal side");
    (terminal.controller, side)
}

/// The program holding `side`, in a session of its own whose terminal
/// `side` is.
fn holding(side: OwnedFd) -> Child {
    leading(side, &["--ctty"])
}

/// The program given `side`, the leader of a session of its own that
/// `setsid` makes with `made`.
fn leading(side: OwnedFd, made: &[&str]) -> Child {
    atomos_testkit::run::command("setsid")
        .args(made)
        .args([PROGRAM, atomos_init::boot::HOLD_THE_CONSOLE])
        .stdin(Stdio::from(side))
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("setsid starts the program")
}

/// The process of `child`, by its ID.
fn process_of(child: &Child) -> Pid {
    Pid::from_child(child.id()).expect("its process")
}

/// What `child` said first, read once it said it within
/// [`Timeout::Start`] -- killed where it did not, which ends the read --
/// and the rest of what it says to come.
fn first_said(child: &mut Child) -> (String, BufReader<ChildStderr>) {
    let mut said = BufReader::new(child.stderr.take().expect("what it says"));
    let process = pidfd_open(process_of(child), PidfdFlags::empty()).expect("its pidfd");
    let mut line = String::new();
    run::watched(process.as_fd(), Timeout::Start, || {
        said.read_line(&mut line)
    })
    .expect("its first line waited for")
    .expect("its first line");
    (line, said)
}

/// What is left of `said` once the program ended within
/// [`Timeout::Answer`], and its exit status.
fn ended(mut child: Child, mut said: BufReader<ChildStderr>) -> (Option<i32>, String) {
    let in_time = run::ended(&child, Timeout::Answer).expect("its end waited for");
    let mut rest = String::new();
    said.read_to_string(&mut rest).expect("the rest");
    // Ended, or killed at the bound: its status at once.
    let status = run::reaped(&mut child, Timeout::Answer)
        .expect("it ended")
        .code();
    assert!(in_time, "it did not end within its wait: {rest}");
    (status, rest)
}

/// Verifies: decision 0293. Technique: scenario (the program run as its unit runs it, stopped as
/// systemd stops it (`SIGTERM`)). Oracle: observation (its exit status and its words).
///
/// Decision 0293, rule 2 -- the console held until the session's unit stops its holder, then let go
/// with success.
#[test]
fn the_console_is_held_until_its_session_s_unit_stops_it() {
    let (_controller, side) = a_terminal();
    let mut child = holding(side);
    let (first, said) = first_said(&mut child);
    assert!(
        first.starts_with(HELD) && first.contains("the controlling terminal of session "),
        "{first}"
    );
    kill_process(process_of(&child), Signal::TERM).expect("stopped as systemd stops it");
    let (status, rest) = ended(child, said);
    assert_eq!(status, Some(0), "{rest}");
    assert_eq!(
        rest,
        "atomos-init: the console is let go: its session ended\n"
    );
}

/// Verifies: decision 0293. Technique: fault-injection (the terminal hung up under the program).
/// Oracle: observation (its exit status and its words).
///
/// Decision 0293, rule 2 -- a holder that holds the console no longer ends with a failure, which
/// ends the session bound to it.
#[test]
fn a_console_hung_up_under_its_holder_ends_the_hold_with_a_failure() {
    let (controller, side) = a_terminal();
    let mut child = holding(side);
    let (first, said) = first_said(&mut child);
    assert!(first.starts_with(HELD), "{first}");
    // The controlling side closed: the kernel hangs the terminal up and
    // tells its session's leader (`SIGHUP`), as a hang-up of the console
    // by root does.
    drop(controller);
    let (status, rest) = ended(child, said);
    assert_eq!(status, Some(1), "{rest}");
    assert_eq!(
        rest,
        "atomos-init: the console was hung up: it is held no longer\n"
    );
}

/// Verifies: decision 0293. Technique: partition (the program started in its parent's session).
/// Oracle: observation (its exit status and its words).
///
/// Decision 0293, rule 2 -- the holder holds only a console that is the controlling terminal of the
/// session it leads.
#[test]
fn a_terminal_that_is_not_its_own_session_s_is_refused() {
    // Started without a session of its own: the terminal is the program's
    // standard input, and the controlling terminal of no session it leads.
    let (_controller, side) = a_terminal();
    let mut child = atomos_testkit::run::command(PROGRAM)
        .arg(atomos_init::boot::HOLD_THE_CONSOLE)
        .stdin(Stdio::from(side))
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the program");
    let (first, said) = first_said(&mut child);
    let (status, rest) = ended(child, said);
    assert_eq!(status, Some(1), "{first}{rest}");
    assert!(
        first.starts_with("atomos-init: the console is not held: it leads no session "),
        "{first}"
    );
}

/// Verifies: decision 0293. Technique: partition (the program the leader of a session that has no
/// controlling terminal, the terminal only its standard input). Oracle: observation (its exit
/// status and its words).
///
/// Decision 0293, rule 2 -- the holder holds only a console that is the controlling terminal of the
/// session it leads.
#[test]
fn a_terminal_that_its_session_does_not_control_is_refused() {
    let (_controller, side) = a_terminal();
    let mut child = leading(side, &[]);
    let (first, said) = first_said(&mut child);
    let (status, rest) = ended(child, said);
    assert_eq!(status, Some(1), "{first}{rest}");
    assert!(
        first.starts_with("atomos-init: the console is not held: its standard input (device ")
            && first.contains("is not the controlling terminal of its session (terminal 0x0)"),
        "{first}"
    );
}
