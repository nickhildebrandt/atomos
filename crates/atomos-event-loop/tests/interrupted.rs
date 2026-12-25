// SPDX-License-Identifier: Apache-2.0

//! A wait the process's stop and continue interrupt -- `Ctrl-Z` and `fg`, a
//! debugger, a cgroup's freezer -- goes on: `epoll_pwait2(2)` is never
//! restarted after a stop, and fails with `EINTR` with no handler installed
//! (signal(7)).
//!
//! The breaker is a shell of the test's own, started before the wait and
//! told on its standard input to stop the test's process, and let it
//! continue, once its one dispatching thread is seen waiting in the call --
//! so that the stop comes a pipe's wake-up after the wait begins, not a
//! program's start. Stopping the process stops every test running in it, so
//! these are a program of their own, each case after the other.

use std::io::Write;
use std::process::Stdio;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use atomos_event_loop::{EventLoop, TimeoutAction, Timer};
use atomos_testkit::timeout::Timeout;
use libtest_mimic::{Arguments, Trial};

/// The system call a thread waiting on an epoll instance waits in:
/// `epoll_pwait2`, numbered as x86-64 numbers it -- the one architecture
/// atomos builds for (§5).
const EPOLL_PWAIT2: &str = "441";

/// How long the process is held stopped while a timer is pending.
const STOPPED: Duration = Duration::from_millis(200);

/// How long the process is held stopped past a wait's timeout.
const STOPPED_PAST: Duration = Duration::from_millis(2000);

fn main() {
    let mut arguments = Arguments::from_args();
    // Every case on this, the program's one thread (the module's reason).
    arguments.test_threads = Some(1);
    let cases = vec![
        Trial::test(
            "a_wait_a_stop_interrupts_goes_on_for_what_is_left_of_its_timeout",
            || {
                a_wait_a_stop_interrupts_goes_on_for_what_is_left_of_its_timeout();
                Ok(())
            },
        ),
        Trial::test("a_wait_without_a_timeout_a_stop_interrupts_goes_on", || {
            a_wait_without_a_timeout_a_stop_interrupts_goes_on();
            Ok(())
        }),
        Trial::test(
            "a_wait_a_stop_interrupts_past_its_timeout_ends_with_nothing_dispatched",
            || {
                a_wait_a_stop_interrupts_past_its_timeout_ends_with_nothing_dispatched();
                Ok(())
            },
        ),
    ];
    libtest_mimic::run(&arguments, cases).exit();
}

/// Stops the process once the calling thread waits in `epoll_pwait2(2)`, and
/// lets it continue `held` later; joined, it says when it told the shell to
/// stop it.
fn stop_while_waiting(held: Duration) -> JoinHandle<Instant> {
    let task = std::fs::read_link("/proc/thread-self").expect("the kernel's /proc");
    let syscall = std::path::Path::new("/proc").join(task).join("syscall");
    let us = std::process::id();
    let mut stopper = atomos_testkit::run::command("/bin/sh")
        .arg("-c")
        .arg(format!(
            "read go && kill -STOP {us} && sleep {} && kill -CONT {us}",
            held.as_secs_f64()
        ))
        .stdin(Stdio::piped())
        .spawn()
        .expect("the stopper");
    std::thread::spawn(move || {
        let deadline = Instant::now() + Timeout::Answer.duration();
        loop {
            let waiting = std::fs::read_to_string(&syscall).expect("the thread's system call");
            if waiting.split_whitespace().next() == Some(EPOLL_PWAIT2) {
                break;
            }
            assert!(Instant::now() < deadline, "never waited: {waiting}");
            std::thread::yield_now();
        }
        let mut go = stopper.stdin.take().expect("the stopper's input");
        let told = Instant::now();
        go.write_all(b"go\n").expect("the stopper told");
        drop(go);
        let status =
            atomos_testkit::run::reaped(&mut stopper, Timeout::Answer).expect("the stopper");
        assert!(status.success(), "{status}");
        told
    })
}

/// A loop with a timer due at `deadline`, which counts its firing.
fn timed(deadline: Instant) -> EventLoop<u32> {
    let event_loop = EventLoop::<u32>::new().expect("a loop");
    let after = deadline.saturating_duration_since(Instant::now());
    event_loop
        .handle()
        .insert_source(Timer::from_duration(after), |_, fired| {
            *fired += 1;
            TimeoutAction::Drop
        })
        .expect("inserted");
    event_loop
}

fn a_wait_a_stop_interrupts_goes_on_for_what_is_left_of_its_timeout() {
    // Far enough that the stop comes while the timer is pending, however
    // loaded the machine.
    let deadline = Instant::now() + Duration::from_millis(1500);
    let mut event_loop = timed(deadline);
    let stopper = stop_while_waiting(STOPPED);
    let mut fired = 0;
    event_loop
        .dispatch(Some(Timeout::Answer.duration()), &mut fired)
        .expect("dispatched");
    let told = stopper.join().expect("stopped and continued");
    assert!(told < deadline, "the stop came after the timer was due");
    // One dispatch: the interrupted wait went on until the timer was due.
    assert_eq!(fired, 1);
    assert!(Instant::now() >= deadline);
}

fn a_wait_without_a_timeout_a_stop_interrupts_goes_on() {
    let deadline = Instant::now() + Duration::from_millis(1500);
    let mut event_loop = timed(deadline);
    let stopper = stop_while_waiting(STOPPED);
    let mut fired = 0;
    event_loop.dispatch(None, &mut fired).expect("dispatched");
    let told = stopper.join().expect("stopped and continued");
    assert!(told < deadline, "the stop came after the timer was due");
    assert_eq!(fired, 1);
    assert!(Instant::now() >= deadline);
}

fn a_wait_a_stop_interrupts_past_its_timeout_ends_with_nothing_dispatched() {
    // Long enough that the stop comes within it however loaded the
    // machine, and shorter than the stop.
    let timeout = Duration::from_millis(1000);
    // A timer due once the stop has held the process for as long as it
    // holds it, counted from before the wait: the stop begins after the
    // wait does, so the timer is due by the time the process is let
    // continue, however late the shell stops it or lets it go. A wait begun
    // again after the continue, with whatever timeout, finds it due and
    // dispatches it; the interrupted wait, its timeout past, ends with
    // nothing dispatched.
    let mut event_loop = timed(Instant::now() + STOPPED_PAST);
    let stopper = stop_while_waiting(STOPPED_PAST);
    let mut fired = 0;
    let started = Instant::now();
    event_loop
        .dispatch(Some(timeout), &mut fired)
        .expect("dispatched");
    let waited = started.elapsed();
    let told = stopper.join().expect("stopped and continued");
    assert!(
        told < started + timeout,
        "the stop came after the wait's timeout"
    );
    // Held stopped for longer than the timeout: the stop came while it
    // waited, rather than after the timeout ended the wait.
    assert!(waited >= STOPPED_PAST, "{waited:?}");
    // Once continued it did not wait again: the timer due by then was not
    // dispatched.
    assert_eq!(fired, 0, "the wait went on after the continue");
}
