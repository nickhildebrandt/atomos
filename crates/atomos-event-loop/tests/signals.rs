// SPDX-License-Identifier: Apache-2.0

//! Signals as a source, in a program of its own whose one thread blocks
//! them: a source of signals is made only in a process of one thread, as a
//! signal sent to the process reaches a thread that does not block it, and
//! libtest runs each test on a thread of its own, which would leave its
//! main thread to take the signal's default action -- the end of the
//! process, for `SIGTERM`. The mask a case leaves is the next case's: each
//! says what it finds rather than what it assumes.

use std::process::ExitCode;
use std::time::Duration;

use atomos_event_loop::{EventLoop, Signals};
use atomos_syscall::process;
use atomos_syscall_process::process::{Signal, kill_process};
use atomos_test_harness::{Threads, Trial};
use atomos_testkit::timeout::Timeout;

fn main() -> ExitCode {
    let cases = vec![
        Trial::test(
            "a_signal_sent_to_the_process_is_handed_to_the_callback_and_never_acted_on",
            || {
                a_signal_sent_to_the_process_is_handed_to_the_callback_and_never_acted_on();
                Ok(())
            },
        ),
        Trial::test("a_signal_waited_for_is_the_first_that_arrives", || {
            a_signal_waited_for_is_the_first_that_arrives();
            Ok(())
        }),
        Trial::test(
            "a_signal_that_comes_after_the_last_dispatch_stays_pending_once_the_source_is_dropped",
            || {
                a_signal_that_comes_after_the_last_dispatch_stays_pending_once_the_source_is_dropped();
                Ok(())
            },
        ),
        Trial::test(
            "a_signal_is_read_without_waiting_where_one_arrived_and_none_is_none",
            || {
                a_signal_is_read_without_waiting_where_one_arrived_and_none_is_none();
                Ok(())
            },
        ),
        Trial::test(
            "a_child_started_by_the_standard_library_inherits_the_block",
            || {
                a_child_started_by_the_standard_library_inherits_the_block();
                Ok(())
            },
        ),
    ];
    // Every case on this, the program's one thread (the module's reason).
    atomos_test_harness::main(Threads::Main, |_| cases)
}

/// A mask of `/proc/thread-self/status` as the kernel says it: bit `n - 1`
/// for signal `n`.
fn mask(status: &str, field: &str) -> u64 {
    let mask = status
        .lines()
        .find_map(|line| line.strip_prefix(field))
        .unwrap_or_else(|| panic!("no {field} in {status}"));
    u64::from_str_radix(mask.trim(), 16).expect("a hexadecimal mask")
}

/// The calling thread's status, as the kernel says it.
fn status() -> String {
    std::fs::read_to_string("/proc/thread-self/status").expect("the kernel's /proc")
}

/// The signals the calling thread blocks.
fn blocked() -> u64 {
    mask(&status(), "SigBlk:")
}

/// The signals pending for the whole process, sent to it rather than to a
/// thread.
fn pending() -> u64 {
    mask(&status(), "ShdPnd:")
}

/// The bit of `signal` in a mask.
fn bit(signal: Signal) -> u64 {
    1 << (signal.as_raw() - 1)
}

/// Verifies: decision 0149 §3 (a signal read from a descriptor, never
/// acted on). Technique: scenario. Oracle: observation, the kernel's mask
/// and the process alive after `SIGTERM`.
fn a_signal_sent_to_the_process_is_handed_to_the_callback_and_never_acted_on() {
    let before = blocked();
    let signals = Signals::new(&[Signal::TERM, Signal::INT]).expect("blocked");
    assert_eq!(blocked(), before | bit(Signal::TERM) | bit(Signal::INT));
    assert!(format!("{signals:?}").starts_with("Signals"));
    let mut event_loop = EventLoop::<Vec<Signal>>::new().expect("a loop");
    event_loop
        .handle()
        .insert_source(signals, |signal, seen: &mut Vec<Signal>| seen.push(signal))
        .expect("inserted");
    let mut seen = Vec::new();
    event_loop
        .dispatch(Some(Duration::ZERO), &mut seen)
        .expect("dispatched");
    assert_eq!(seen, []);
    let us = process::getpid().expect("our ID");
    kill_process(us, Signal::TERM).expect("sent");
    kill_process(us, Signal::INT).expect("sent");
    // Both read in one dispatch, the lower number first.
    event_loop
        .dispatch(Some(Timeout::Answer.duration()), &mut seen)
        .expect("dispatched");
    assert_eq!(seen, [Signal::INT, Signal::TERM]);
}

/// Waited for with no loop, a `SIGTERM` sent to the process is the one
/// signal returned, and its default action -- the process's end (signal(7))
/// -- never runs: the source is made first, so the signal stays pending
/// until the wait reads it. Sent from this thread, as no other may run: the
/// source is made only in a process of one thread, and a thread the test
/// started is still counted for a while after it is joined, by the next
/// case's source.
fn a_signal_waited_for_is_the_first_that_arrives() {
    let mut signals = Signals::new(&[Signal::TERM]).expect("blocked");
    let us = process::getpid().expect("our ID");
    kill_process(us, Signal::TERM).expect("sent");
    assert_eq!(signals.waited().expect("waited"), Signal::TERM);
}

/// Verifies: decision 0149 §3, its amendment of 2026-12-23 (the block is
/// never lifted). Technique: state-transition, a signal in the state after
/// the last dispatch and in the state after the drop. Oracle: observation,
/// the process alive and the kernel's pending signals.
fn a_signal_that_comes_after_the_last_dispatch_stays_pending_once_the_source_is_dropped() {
    let mut event_loop = EventLoop::<Vec<Signal>>::new().expect("a loop");
    event_loop
        .handle()
        .insert_source(
            Signals::new(&[Signal::TERM]).expect("blocked"),
            |signal, seen: &mut Vec<Signal>| seen.push(signal),
        )
        .expect("inserted");
    let us = process::getpid().expect("our ID");
    kill_process(us, Signal::TERM).expect("sent");
    let mut seen = Vec::new();
    event_loop
        .dispatch(Some(Timeout::Answer.duration()), &mut seen)
        .expect("dispatched");
    assert_eq!(seen, [Signal::TERM]);
    // A second one after the last dispatch, then the loop and its source
    // dropped: still blocked, it is pending -- lifted, it would have ended
    // this process here.
    kill_process(us, Signal::TERM).expect("sent again");
    drop(event_loop);
    assert_eq!(blocked() & bit(Signal::TERM), bit(Signal::TERM));
    assert_eq!(pending() & bit(Signal::TERM), bit(Signal::TERM));
    // A source made later reads it, and so takes it off the pending ones.
    let mut event_loop = EventLoop::<Vec<Signal>>::new().expect("a loop");
    event_loop
        .handle()
        .insert_source(
            Signals::new(&[Signal::TERM]).expect("blocked"),
            |signal, seen: &mut Vec<Signal>| seen.push(signal),
        )
        .expect("inserted");
    event_loop
        .dispatch(Some(Timeout::Answer.duration()), &mut seen)
        .expect("dispatched");
    assert_eq!(seen, [Signal::TERM, Signal::TERM]);
    assert_eq!(pending() & bit(Signal::TERM), 0);
}

/// Verifies: decision 0149 §3 (signals read from a descriptor, never
/// acted on), read at a point of the program's own rather than in a loop.
/// Technique: state transition -- none pending, one sent, read, none
/// again. Oracle: specification, signalfd(2): a signal sent to the
/// process is pending at once, before `kill` returns, and a read of a
/// non-blocking signalfd with none answers `EAGAIN`.
fn a_signal_is_read_without_waiting_where_one_arrived_and_none_is_none() {
    let signals = Signals::new(&[Signal::TERM]).expect("blocked");
    assert_eq!(signals.pending(), Ok(None));
    let us = process::getpid().expect("our ID");
    kill_process(us, Signal::TERM).expect("sent");
    assert_eq!(signals.pending(), Ok(Some(Signal::TERM)));
    assert_eq!(signals.pending(), Ok(None));
}

/// Verifies: decision 0149 §3, its amendment of 2026-12-23 (a child
/// inherits the mask: the standard library's `Command` leaves it as it
/// is; that `pidfd_spawn` empties it is atomos-syscall's own test,
/// `a_child_starts_with_no_signal_blocked_though_its_parent_blocks_one`).
/// Technique: state transition, the source made before the child starts.
/// Oracle: observation, the child's own word of its mask.
fn a_child_started_by_the_standard_library_inherits_the_block() {
    let _signals = Signals::new(&[Signal::TERM]).expect("blocked");
    let inherited = atomos_testkit::run::command("/bin/cat")
        .arg("/proc/self/status")
        .output()
        .expect("the child's status");
    assert!(inherited.status.success(), "{inherited:?}");
    let inherited = mask(&String::from_utf8_lossy(&inherited.stdout), "SigBlk:");
    assert_eq!(inherited & bit(Signal::TERM), bit(Signal::TERM));
}
