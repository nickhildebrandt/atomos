// SPDX-License-Identifier: MIT OR Apache-2.0

//! `atomos_syscall::signal` in a process of its own: a signal sent to the
//! process, blocked in its one thread, read from a signalfd -- and acted on
//! once unblocked. In a child, where its one thread is the only one: a
//! signal sent to the process can reach no thread that does not block it.

use atomos_error::said;
use atomos_syscall::io::{FdFlags, fcntl_getfd};
use atomos_syscall::process::{ChildStatus, getpid};
use atomos_syscall::signal::{
    Masking, SignalSet, SignalfdFlags, pthread_sigmask, signalfd, signalfd_read,
};
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::{Signal, kill_process};
use atomos_test_harness::Failed;

use crate::{Part, Start, Test, check, ran};

/// The topic's tests.
pub(crate) const TESTS: &[Test] = &[
    Test {
        name: "a_blocked_signal_is_read_from_the_descriptor_and_not_acted_on",
        body: a_blocked_signal_is_read_from_the_descriptor_and_not_acted_on,
    },
    Test {
        name: "a_signal_unblocked_again_takes_its_default_action",
        body: a_signal_unblocked_again_takes_its_default_action,
    },
];

/// The topic's child parts.
pub(crate) const PARTS: &[Part] = &[
    Part {
        name: "signals_read",
        run: signals_read,
    },
    Part {
        name: "signal_acted_on",
        run: signal_acted_on,
    },
];

/// The process's own ID, or why not.
fn own() -> Result<atomos_syscall_process::process::Pid, String> {
    getpid().map_err(|error| format!("its ID: {}", said(&error)))
}

/// `signal` sent to this process, or why not.
fn sent(signal: Signal) -> Result<(), String> {
    kill_process(own()?, signal).map_err(|error| format!("{signal} sent: {}", said(&error)))
}

/// Technique: state transition (none pending, two sent, both read, none
/// left); oracle: signalfd(2) -- a blocked signal is read from the
/// descriptor instead of acted on, `EAGAIN` where none is pending and it
/// does not wait, `SFD_CLOEXEC` close-on-exec -- and signal(7): standard
/// signals pending are delivered lowest number first.
fn a_blocked_signal_is_read_from_the_descriptor_and_not_acted_on() -> Result<(), Failed> {
    ran("signals_read", Start::bare())?.passed()
}

fn signals_read() -> Result<(), String> {
    let set = SignalSet::empty()
        .with(Signal::TERM)
        .and_then(|set| set.with(Signal::INT))
        .map_err(|error| format!("the set: {}", said(&error)))?;
    pthread_sigmask(Masking::Block, set).map_err(|error| format!("blocked: {}", said(&error)))?;
    let signals = signalfd(set, SignalfdFlags::NONBLOCK | SignalfdFlags::CLOEXEC)
        .map_err(|error| format!("a signalfd: {}", said(&error)))?;
    let nothing = signalfd_read(&signals);
    check(nothing == Err(Errno::AGAIN), || {
        format!("before: {nothing:?}")
    })?;
    sent(Signal::TERM)?;
    sent(Signal::INT)?;
    // Pending signals are read lowest number first.
    for expected in [Ok(Signal::INT), Ok(Signal::TERM), Err(Errno::AGAIN)] {
        let read = signalfd_read(&signals);
        check(read == expected, || format!("{read:?}, not {expected:?}"))?;
    }
    pthread_sigmask(Masking::Unblock, set)
        .map_err(|error| format!("unblocked: {}", said(&error)))?;
    check(
        fcntl_getfd(&signals).is_ok_and(|flags| flags.contains(FdFlags::CLOEXEC)),
        || "the signalfd is not close-on-exec".to_owned(),
    )
}

/// Technique: state transition (blocked and pending, then unblocked);
/// oracle: sigprocmask(2) -- a pending signal unblocked is delivered -- and
/// signal(7): `SIGTERM`'s default action ends the process.
fn a_signal_unblocked_again_takes_its_default_action() -> Result<(), Failed> {
    // Unblocked again, a pending one is acted on: the process ends by it.
    let ended = ran("signal_acted_on", Start::bare())?;
    assert_eq!(
        ended.status,
        ChildStatus::Killed(Signal::TERM),
        "{}",
        ended.said
    );
    Ok(())
}

fn signal_acted_on() -> Result<(), String> {
    let set = SignalSet::empty()
        .with(Signal::TERM)
        .map_err(|error| format!("the set: {}", said(&error)))?;
    pthread_sigmask(Masking::Block, set).map_err(|error| format!("blocked: {}", said(&error)))?;
    sent(Signal::TERM)?;
    let unblocked = pthread_sigmask(Masking::Unblock, set);
    // Not reached: the pending SIGTERM ends the child as it is unblocked.
    Err(format!("the child outlived its SIGTERM: {unblocked:?}"))
}
