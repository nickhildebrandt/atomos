// SPDX-License-Identifier: Apache-2.0

//! Signals as a source, in a program of its own whose one thread blocks
//! them: a signal sent to the process reaches a thread that does not block
//! it, and libtest runs each test on a thread of its own, which would leave
//! its main thread to take the signal's default action -- the end of the
//! process, for `SIGTERM`.

use std::time::Duration;

use atomos_event_loop::{Error, EventLoop, Signals};
use atomos_syscall::process::{self, Resource, Rlimit};
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::{Signal, kill_process};
use atomos_testkit::timeout::Timeout;
use libtest_mimic::{Arguments, Trial};

fn main() {
    let mut arguments = Arguments::from_args();
    // Every case on this, the program's one thread (the module's reason).
    arguments.test_threads = Some(1);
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
        Trial::test("a_dropped_source_unblocks_its_signals", || {
            a_dropped_source_unblocks_its_signals();
            Ok(())
        }),
        Trial::test(
            "a_source_whose_descriptor_cannot_be_made_leaves_the_mask_as_it_was",
            || {
                a_source_whose_descriptor_cannot_be_made_leaves_the_mask_as_it_was();
                Ok(())
            },
        ),
    ];
    libtest_mimic::run(&arguments, cases).exit();
}

/// The signals the calling thread blocks, as the kernel says them: bit
/// `n - 1` for signal `n`.
fn blocked() -> u64 {
    let status = std::fs::read_to_string("/proc/thread-self/status").expect("the kernel's /proc");
    let mask = status
        .lines()
        .find_map(|line| line.strip_prefix("SigBlk:"))
        .expect("the blocked signals");
    u64::from_str_radix(mask.trim(), 16).expect("a hexadecimal mask")
}

/// The bit of `signal` in a mask.
fn bit(signal: Signal) -> u64 {
    1 << (signal.as_raw() - 1)
}

fn a_signal_sent_to_the_process_is_handed_to_the_callback_and_never_acted_on() {
    let before = blocked();
    let signals = Signals::new(&[Signal::TERM, Signal::INT]).expect("blocked");
    assert_eq!(blocked(), before | bit(Signal::TERM) | bit(Signal::INT));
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

/// Waited for with no loop, a `SIGTERM` another thread sends the process is
/// the one signal returned, and its default action -- the process's end
/// (signal(7)) -- never runs: the source is made first, so the thread that
/// sends it blocks it too, and whether it arrives before the wait or during
/// it, the wait returns it.
fn a_signal_waited_for_is_the_first_that_arrives() {
    let mut signals = Signals::new(&[Signal::TERM]).expect("blocked");
    let us = process::getpid().expect("our ID");
    let sender = std::thread::spawn(move || kill_process(us, Signal::TERM));
    assert_eq!(signals.waited().expect("waited"), Signal::TERM);
    sender.join().expect("the sender").expect("sent");
}

fn a_dropped_source_unblocks_its_signals() {
    let before = blocked();
    let signals = Signals::new(&[Signal::TERM]).expect("blocked");
    assert_eq!(blocked() & bit(Signal::TERM), bit(Signal::TERM));
    assert!(format!("{signals:?}").starts_with("Signals"));
    drop(signals);
    assert_eq!(blocked() & bit(Signal::TERM), 0);
    assert_eq!(blocked(), before & !bit(Signal::TERM));
}

fn a_source_whose_descriptor_cannot_be_made_leaves_the_mask_as_it_was() {
    let before = blocked();
    let limit = process::getrlimit(Resource::Nofile).expect("the limit");
    let taken = exhausted(limit);
    let refused = Signals::new(&[Signal::TERM]);
    drop(taken);
    process::setrlimit(Resource::Nofile, limit).expect("restored");
    let Err(Error::Kernel { call, errno }) = refused else {
        panic!("made, with no descriptor left: {refused:?}");
    };
    assert_eq!((call, errno), ("signalfd", Errno::MFILE));
    assert_eq!(blocked(), before);
}

/// Every descriptor this process may open, taken: the limit lowered to the
/// highest open one, then each free below it opened.
fn exhausted(limit: Rlimit) -> Vec<std::fs::File> {
    let highest = std::fs::read_dir("/proc/self/fd")
        .expect("our descriptors")
        .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse::<u64>().ok())
        .max()
        .expect("one at least");
    process::setrlimit(
        Resource::Nofile,
        Rlimit {
            current: Some(highest + 1),
            maximum: limit.maximum,
        },
    )
    .expect("lowered");
    let mut taken = Vec::new();
    while let Ok(file) = std::fs::File::open("/dev/null") {
        taken.push(file);
    }
    taken
}
