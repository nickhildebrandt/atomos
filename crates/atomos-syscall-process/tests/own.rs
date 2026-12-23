// SPDX-License-Identifier: Apache-2.0

//! The calls whose effect is the whole process's, each held in a process of
//! its own (§5d rule 36): its signals' handlers, its mask of permissions,
//! the orphans it takes in, and the end of its parent it hears. A test of a
//! harness runs beside others on threads of one process; this is a program
//! of its own, run once, that panics on the first claim that fails.

use std::io::{BufRead as _, BufReader};
use std::process::Stdio;
use std::time::{Duration, Instant};

use atomos_syscall_process::Errno;
use atomos_syscall_process::process::{
    self, Pid, Signal, WaitId, WaitIdOptions, kill_process, note_signals, noted_signal,
};

/// What a child of this program is to be: the role it is started in.
const ROLE: &str = "ATOMOS_SYSCALL_PROCESS_ROLE";

/// How long a process a claim waits for may take: far beyond what it
/// takes, short beside a run's deadline.
const WITHIN: Duration = Duration::from_secs(30);

fn main() {
    if std::env::var_os(ROLE).is_some_and(|role| role == "heir") {
        heir();
        return;
    }
    a_noted_signal_is_kept_rather_than_ending_the_process();
    the_mask_is_set_and_the_one_before_handed_back();
    the_signal_a_parent_s_end_sends_is_set_and_taken_away();
    an_orphan_is_handed_to_its_reaper_and_hears_its_parent_s_end();
}

/// The role of a grandchild: the end of the shell that started it heard as
/// `SIGKILL`, and otherwise a minute's sleep that would fail the claim by its
/// deadline. Once its signal is set it says so with its own ID, `set <pid>`:
/// the one line of a pipe no other process writes, so the first line the
/// claim reads is this one, in one `write` of fewer than `PIPE_BUF` bytes
/// (pipe(7)).
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn heir() {
    process::set_parent_process_death_signal(Some(Signal::KILL)).expect("set");
    println!("set {}", std::process::id());
    std::thread::sleep(Duration::from_secs(60));
    std::process::exit(3);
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
    // What this program was started with: ci/test-programs.py, which runs
    // it in the CI, sets SIGKILL, and an exec keeps it (prctl(2)); a run by
    // hand sets none. Each is given back as it was found.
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
    let program = std::env::current_exe().expect("this program");
    let mut shell = atomos_testkit::run::command("/bin/sh")
        .args(["-c", "\"$0\" & wait", program.to_str().expect("UTF-8")])
        .env(ROLE, "heir")
        .stdout(Stdio::piped())
        .spawn()
        .expect("started");
    let mut said = String::new();
    BufReader::new(shell.stdout.take().expect("its output"))
        .read_line(&mut said)
        .expect("read");
    let heir = pid_said(&said);
    // The shell ended: the heir hears it as `SIGKILL`, and it is handed to
    // this process, which reaps it -- or it sleeps on, and the deadline
    // fails the claim.
    shell.kill().expect("killed");
    shell.wait().expect("reaped");
    let deadline = Instant::now() + WITHIN;
    let ended = loop {
        let at_once = WaitIdOptions::EXITED | WaitIdOptions::NOHANG;
        if let Some(ended) = process::waitid(WaitId::All, at_once).expect("waited for") {
            break ended;
        }
        assert!(Instant::now() < deadline, "the heir never ended");
        std::thread::sleep(Duration::from_millis(10));
    };
    assert_eq!(ended, heir, "the orphan was this process's to reap");
    // None is left: no child at all.
    assert_eq!(
        process::waitid(WaitId::All, WaitIdOptions::EXITED),
        Err(Errno::CHILD)
    );
}
