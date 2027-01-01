// SPDX-License-Identifier: Apache-2.0

//! A loop waited on by a wait of another's: its descriptor ready while a
//! source of it has events, its first timer's deadline the bound of that
//! wait, and its dispatch without a wait handing what was ready.

use std::cell::Cell;
use std::convert::Infallible;
use std::fs::File;
use std::io::{self, Read as _, Write as _};
use std::os::fd::{AsFd as _, OwnedFd};
use std::rc::Rc;
use std::time::{Duration, Instant};

use atomos_event_loop::{EventLoop, Generic, PostAction, TimeoutAction, Timer};
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::time::Timespec;
use atomos_testkit::timeout::Timeout;

/// Whether `event_loop`'s descriptor is readable now, as a `poll(2)` of
/// another's sees it.
#[expect(
    clippy::disallowed_methods,
    reason = "a test of the event loop's own, beside the loop it holds to poll(2) (ci/owners.tsv, decision 0149)"
)]
fn polled_ready(event_loop: &EventLoop<u32>) -> bool {
    let descriptor = event_loop.as_fd();
    let mut polled = [PollFd::new(&descriptor, PollFlags::IN)];
    let now = Timespec::from(Duration::ZERO);
    poll(&mut polled, Some(&now)).expect("polled") == 1
}

#[test]
fn a_loop_s_descriptor_is_ready_while_a_source_has_events_and_its_timer_bounds_the_wait() {
    let mut event_loop = EventLoop::<u32>::new().expect("a loop");
    let handle = event_loop.handle();
    let (reader, writer) = io::pipe().expect("a pipe");
    let reader = OwnedFd::from(reader);
    let mut reading = File::from(reader.try_clone().expect("a copy"));
    let mut writer = File::from(OwnedFd::from(writer));
    handle
        .insert_source(
            Generic::<OwnedFd, Infallible>::new(reader),
            move |_, read: &mut u32| {
                let mut byte = [0; 1];
                reading.read_exact(&mut byte).expect("a byte");
                *read += 1;
                Ok(PostAction::Continue)
            },
        )
        .expect("inserted");
    // No timer: nothing bounds the other's wait, and nothing is ready.
    assert_eq!(event_loop.next_deadline(), None);
    assert!(!polled_ready(&event_loop));
    let fired = Rc::new(Cell::new(false));
    let told = Rc::clone(&fired);
    let before = Instant::now();
    let pause = Timeout::Answer.duration();
    handle
        .insert_source(Timer::from_duration(pause), move |_, _: &mut u32| {
            told.set(true);
            TimeoutAction::Drop
        })
        .expect("inserted");
    let deadline = event_loop.next_deadline().expect("the timer's deadline");
    assert!(deadline >= before + pause && deadline <= Instant::now() + pause);
    // A byte to read: the descriptor is ready, and a dispatch without a
    // wait hands it on.
    writer.write_all(b"x").expect("written");
    assert!(polled_ready(&event_loop));
    let mut read = 0;
    event_loop
        .dispatch(Some(Duration::ZERO), &mut read)
        .expect("dispatched");
    assert_eq!(read, 1);
    assert!(!polled_ready(&event_loop));
    assert!(!fired.get());
    assert_eq!(event_loop.next_deadline(), Some(deadline));
}
