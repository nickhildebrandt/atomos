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

use atomos_event_loop::{Error, EventLoop, ScopedSignals, Signals, Woken};
use atomos_syscall::event::PollFlags;
use atomos_syscall::process;
use atomos_syscall::signal::{Masking, SignalSet};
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
            "a_scope_of_signals_puts_back_exactly_the_mask_it_found",
            || {
                a_scope_of_signals_puts_back_exactly_the_mask_it_found();
                Ok(())
            },
        ),
        Trial::test(
            "a_scope_s_signal_is_read_beside_another_descriptor_and_never_acted_on",
            || {
                a_scope_s_signal_is_read_beside_another_descriptor_and_never_acted_on();
                Ok(())
            },
        ),
        // After the scopes: the test kit's run starts threads of its own,
        // which a scope would find.
        Trial::test(
            "a_child_started_by_the_standard_library_inherits_the_block",
            || {
                a_child_started_by_the_standard_library_inherits_the_block();
                Ok(())
            },
        ),
        // Last: the threads it starts are counted for a while after they
        // are joined.
        Trial::test(
            "a_scope_beside_a_thread_that_does_not_block_its_signals_is_refused",
            || {
                a_scope_beside_a_thread_that_does_not_block_its_signals_is_refused();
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

/// Signals no other case here blocks, sends or leaves pending -- none of
/// them sent by the scope's cases either: `SIGHUP`, `SIGUSR1`, `SIGUSR2`,
/// `SIGALRM`, `SIGURG`, `SIGWINCH`, `SIGIO`.
const SCOPED: [i32; 7] = [1, 10, 12, 14, 23, 28, 29];

/// The set of `signals`.
fn set_of(signals: &[Signal]) -> SignalSet {
    signals
        .iter()
        .try_fold(SignalSet::empty(), |set, &signal| set.with(signal))
        .expect("signals a set holds")
}

/// Verifies: REQ-SYSCALL-127. Technique: property. Oracle: invariant.
/// Whatever the thread blocked before and whatever the scope holds, the
/// thread blocks both while the scope lives and exactly what it blocked
/// before once it is gone: the kernel's word of the thread's mask, over any
/// two subsets of [`SCOPED`].
fn a_scope_of_signals_puts_back_exactly_the_mask_it_found() {
    use proptest::strategy::Strategy as _;
    let pool: Vec<Signal> = SCOPED
        .iter()
        .map(|&number| Signal::from_raw(number))
        .collect();
    let pairs = (
        proptest::sample::subsequence(pool.clone(), 0..=pool.len()),
        proptest::sample::subsequence(pool.clone(), 0..=pool.len()),
    )
        .boxed();
    let mut runner =
        proptest::test_runner::TestRunner::new(atomos_testkit::properties::configuration());
    let held = runner.run(&pairs, |(before, scoped)| {
        let first = blocked();
        let found = atomos_syscall::signal::pthread_sigmask(Masking::Block, set_of(&before))
            .expect("blocked before");
        let had = blocked();
        let scope = ScopedSignals::new(&scoped).expect("held");
        let bits = scoped.iter().fold(0, |bits, &signal| bits | bit(signal));
        proptest::prop_assert_eq!(blocked(), had | bits);
        drop(scope);
        proptest::prop_assert_eq!(blocked(), had);
        atomos_syscall::signal::pthread_sigmask(Masking::Unblock, set_of(&before).without(found))
            .expect("as found");
        proptest::prop_assert_eq!(blocked(), first);
        Ok(())
    });
    assert!(held.is_ok(), "{held:?}");
}

/// Verifies: REQ-SYSCALL-127. Technique: state-transition. Oracle: observation.
/// Held, another descriptor ready, a signal of the scope sent, the scope
/// gone: the descriptor said ready, the signal read and never acted on --
/// the process alive -- and none pending once the scope is gone.
fn a_scope_s_signal_is_read_beside_another_descriptor_and_never_acted_on() {
    use std::io::Write as _;
    use std::os::fd::AsFd as _;
    let usr1 = Signal::from_raw(10);
    let (reader, mut writer) = std::io::pipe().expect("a pipe");
    let scope = ScopedSignals::new(&[usr1]).expect("held");
    writer.write_all(b"x").expect("written");
    assert_eq!(
        scope
            .waited_beside(reader.as_fd(), PollFlags::IN)
            .expect("woken"),
        Woken::Ready
    );
    let us = process::getpid().expect("our ID");
    kill_process(us, usr1).expect("sent");
    assert_eq!(
        scope
            .waited_beside(reader.as_fd(), PollFlags::IN)
            .expect("woken"),
        Woken::Signal(usr1)
    );
    drop(scope);
    assert_eq!(blocked() & bit(usr1), 0);
    assert_eq!(pending() & bit(usr1), 0);
}

/// Verifies: REQ-SYSCALL-127. Technique: partition. Oracle: observation.
/// A breaker: a second thread that does not block the scope's signal, then
/// one that does -- the first refused, naming the thread by its ID and the
/// signal; the second held.
fn a_scope_beside_a_thread_that_does_not_block_its_signals_is_refused() {
    let usr2 = Signal::from_raw(12);
    let beside = |blocking: bool| {
        let (told, heard) = std::sync::mpsc::channel();
        let (ending, ended) = std::sync::mpsc::channel::<()>();
        let thread = std::thread::spawn(move || {
            if blocking {
                atomos_syscall::signal::pthread_sigmask(Masking::Block, set_of(&[usr2]))
                    .expect("blocked in the thread");
            }
            let id = atomos_syscall::thread::gettid().expect("its ID");
            told.send(id.as_raw_nonzero().get()).expect("told");
            ended.recv()
        });
        (heard.recv().expect("its ID"), ending, thread)
    };
    let (id, ending, thread) = beside(false);
    let refused = ScopedSignals::new(&[usr2]);
    drop(ending);
    assert!(thread.join().is_ok());
    let Err(Error::Unblocked { thread, signal }) = refused else {
        panic!("held beside a thread that does not block it: {refused:?}");
    };
    assert_eq!((thread, signal), (id, usr2));
    let (_, ending, thread) = beside(true);
    let held = ScopedSignals::new(&[usr2]);
    drop(ending);
    assert!(thread.join().is_ok());
    assert!(held.is_ok(), "{held:?}");
}
