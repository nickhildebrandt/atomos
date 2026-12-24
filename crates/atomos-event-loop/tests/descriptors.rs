// SPDX-License-Identifier: Apache-2.0

//! The loop's descriptors as the process's table holds them, in a program
//! of its own: the kernel gives a new descriptor the lowest number free,
//! and libtest's other tests, each on a thread of its own, would take and
//! free numbers between two lines of a case. Here the program's one thread
//! runs the cases one after the other, so a number freed is the next one
//! given, and the table is the cases' alone.

use std::io::{self, Write as _};
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::time::Duration;

use atomos_event_loop::{EventLoop, Generic, PostAction, Signals, TimeoutAction, Timer};
use atomos_syscall_process::process::Signal;
use libtest_mimic::{Arguments, Trial};

fn main() {
    let mut arguments = Arguments::from_args();
    // Every case on this, the program's one thread (the module's reason).
    arguments.test_threads = Some(1);
    let cases = vec![
        Trial::test(
            "a_descriptor_number_freed_by_a_removed_source_is_the_new_source_s_alone",
            || {
                a_descriptor_number_freed_by_a_removed_source_is_the_new_source_s_alone();
                Ok(())
            },
        ),
        Trial::test(
            "a_loop_dropped_with_a_handle_in_a_callback_closes_every_descriptor_it_held",
            || {
                a_loop_dropped_with_a_handle_in_a_callback_closes_every_descriptor_it_held();
                Ok(())
            },
        ),
    ];
    libtest_mimic::run(&arguments, cases).exit();
}

/// How many descriptors the process holds open, as the kernel lists them;
/// the listing's own counted once, as it is open while it is read.
fn open() -> usize {
    std::fs::read_dir("/proc/self/fd")
        .expect("our descriptors")
        .count()
}

/// Verifies: decision 0149 §4 (a source removed leaves the epoll set).
/// Technique: scenario, the descriptor-reuse hazard of epoll(7): a number
/// closed and given again at once. Oracle: specification, epoll(7) --
/// the set watches a file, and a number given anew is another file.
fn a_descriptor_number_freed_by_a_removed_source_is_the_new_source_s_alone() {
    let mut event_loop = EventLoop::<Vec<&'static str>>::new().expect("a loop");
    let handle = event_loop.handle();
    let (old, mut old_writer) = io::pipe().expect("a pipe");
    let number = old.as_raw_fd();
    let token = handle
        .insert_source(
            Generic::<_, io::Error>::new(OwnedFd::from(old)),
            |(), told: &mut Vec<&'static str>| {
                told.push("old");
                Ok(PostAction::Continue)
            },
        )
        .expect("inserted");
    handle.remove(token).expect("removed");
    // The number the removed source closed is the lowest free: the next
    // pipe's reading end takes it.
    let (new, mut new_writer) = io::pipe().expect("a pipe");
    assert_eq!(new.as_raw_fd(), number);
    handle
        .insert_source(
            Generic::<_, io::Error>::new(OwnedFd::from(new)),
            |(), told: &mut Vec<&'static str>| {
                told.push("new");
                Ok(PostAction::Continue)
            },
        )
        .expect("the number inserted anew");
    let mut told = Vec::new();
    event_loop
        .dispatch(Some(Duration::ZERO), &mut told)
        .expect("dispatched");
    assert_eq!(told, Vec::<&str>::new());
    new_writer.write_all(b"x").expect("written");
    event_loop
        .dispatch(Some(Duration::ZERO), &mut told)
        .expect("dispatched");
    assert_eq!(told, ["new"]);
    // The old file is closed with its source: nothing reads it any more.
    assert_eq!(
        old_writer.write_all(b"x").map_err(|error| error.kind()),
        Err(io::ErrorKind::BrokenPipe)
    );
}

/// Verifies: decision 0149 §4, its amendment of 2026-12-23 (a loop
/// dropped drops its sources). Technique: scenario, the compositor's: a
/// callback that holds a handle of its own loop. Oracle: observation, the
/// kernel's table of the process's descriptors.
fn a_loop_dropped_with_a_handle_in_a_callback_closes_every_descriptor_it_held() {
    let before = open();
    let event_loop = EventLoop::<u32>::new().expect("a loop");
    let handle = event_loop.handle();
    let (reader, writer) = io::pipe().expect("a pipe");
    let inner = handle.clone();
    handle
        .insert_source(
            Generic::<_, io::Error>::new(OwnedFd::from(reader)),
            move |(), _: &mut u32| {
                // A timer inserted at each readiness, as a compositor's
                // device inserts one at each hot plug.
                inner
                    .insert_source(Timer::from_duration(Duration::ZERO), |_, _| {
                        TimeoutAction::Drop
                    })
                    .map_err(io::Error::other)?;
                Ok(PostAction::Continue)
            },
        )
        .expect("inserted");
    handle
        .insert_source(
            Signals::new(&[Signal::USR1]).expect("blocked"),
            |_, _: &mut u32| {},
        )
        .expect("inserted");
    // The loop's epoll instance and timer descriptor, the pipe's ends and
    // the signalfd.
    assert_eq!(open(), before + 5);
    drop(event_loop);
    drop(writer);
    // Only the handle left: it holds the epoll instance and the timer
    // descriptor, and nothing of the sources.
    assert_eq!(open(), before + 2);
    drop(handle);
    assert_eq!(open(), before);
}
