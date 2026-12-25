// SPDX-License-Identifier: Apache-2.0

//! A wakeup and values sent to the loop from other threads: a ping's source
//! called once for every ping between two dispatches and gone with the last
//! ping, and a bounded channel's values handed over in order, refused when
//! full, and its end told once everything sent was.

mod common;

use std::num::NonZeroUsize;
use std::path::Path;
use std::time::Instant;

use atomos_event_loop::{EventLoop, Received, Refused, channel, make_ping};
use atomos_testkit::own_time::Within;
use atomos_testkit::timeout::Timeout;

use common::look;

/// The system call a thread waiting on an epoll instance waits in:
/// `epoll_pwait2`, numbered as x86-64 numbers it -- the one architecture
/// atomos builds for (§5).
const EPOLL_PWAIT2: &str = "441";

/// Returns once the thread whose `/proc` directory is `task` waits in
/// `epoll_pwait2(2)`, as its `syscall` file says (`proc_pid_syscall(5)`).
/// The kernel tells no waiter of a thread's entry into a call -- `/proc` is
/// only read, inotify(7) does not serve it, and ptrace(2) refuses a thread
/// of the tracer's own group -- so the file is read again, the processor
/// yielded between reads, as the crate's `interrupted` target waits.
fn waiting_in_epoll(task: &Path) {
    let syscall = task.join("syscall");
    // Bounded on the process's own time, which a loaded machine's run
    // queue does not spend (§5d rule 44).
    let within = Within::new(Timeout::Answer.duration());
    loop {
        let waiting = std::fs::read_to_string(&syscall).expect("the thread's system call");
        if waiting.split_whitespace().next() == Some(EPOLL_PWAIT2) {
            return;
        }
        assert!(!within.passed(), "never waited: {waiting}");
        std::thread::yield_now();
    }
}

/// How many sources the loop holds, as its handle says.
fn sources<Data>(event_loop: &EventLoop<Data>) -> String {
    format!("{:?}", event_loop.handle())
}

#[test]
fn pings_between_two_dispatches_call_the_callback_once_from_any_thread() {
    let mut event_loop = EventLoop::<u32>::new().expect("a loop");
    let (ping, source) = make_ping().expect("a ping");
    event_loop
        .handle()
        .insert_source(source, |(), woken: &mut u32| *woken += 1)
        .expect("inserted");
    let mut woken = 0;
    look(&mut event_loop, &mut woken);
    assert_eq!(woken, 0);
    ping.ping();
    ping.ping();
    ping.ping();
    look(&mut event_loop, &mut woken);
    look(&mut event_loop, &mut woken);
    assert_eq!(woken, 1);
    // From another thread, by a clone, once the loop waits in its
    // dispatch: the wait ends as the ping comes, long before its timeout.
    let sent = ping.clone();
    let task = Path::new("/proc")
        .join(std::fs::read_link("/proc/thread-self").expect("the kernel's /proc"));
    let pinging = std::thread::spawn(move || {
        waiting_in_epoll(&task);
        sent.ping();
    });
    let waited = Instant::now();
    event_loop
        .dispatch(Some(Timeout::Answer.duration()), &mut woken)
        .expect("dispatched");
    assert!(waited.elapsed() < Timeout::Answer.duration());
    pinging.join().expect("pinged");
    assert_eq!(woken, 2);
}

#[test]
fn the_last_ping_dropped_takes_its_source_out_of_the_loop_after_its_pings() {
    let mut event_loop = EventLoop::<u32>::new().expect("a loop");
    let (ping, source) = make_ping().expect("a ping");
    event_loop
        .handle()
        .insert_source(source, |(), woken: &mut u32| *woken += 1)
        .expect("inserted");
    let kept = ping.clone();
    // Pinged, then dropped: the ping is told, and then the end.
    ping.ping();
    drop(ping);
    let mut woken = 0;
    look(&mut event_loop, &mut woken);
    assert_eq!(woken, 1);
    assert_eq!(sources(&event_loop), "LoopHandle { sources: 1, .. }");
    // The last one dropped unpinged: the source leaves without a call.
    drop(kept);
    look(&mut event_loop, &mut woken);
    assert_eq!(woken, 1);
    assert_eq!(sources(&event_loop), "LoopHandle { sources: 0, .. }");
}

#[test]
fn a_channel_hands_over_its_values_in_order_and_refuses_one_past_its_bound() {
    let mut event_loop = EventLoop::<Vec<Received<u32>>>::new().expect("a loop");
    let bound = NonZeroUsize::new(2).expect("not nought");
    let (sender, source) = channel(bound).expect("a channel");
    event_loop
        .handle()
        .insert_source(source, |received, all: &mut Vec<_>| all.push(received))
        .expect("inserted");
    sender.send(1).expect("sent");
    sender.send(2).expect("sent");
    // Full: the value is handed back, nobody waits.
    assert_eq!(sender.send(3), Err(Refused::Full(3)));
    let mut received = Vec::new();
    look(&mut event_loop, &mut received);
    assert_eq!(received, [Received::Value(1), Received::Value(2)]);
    // Room again, and the last sender gone with a value still in it: the
    // value first, then the end, and the source leaves.
    sender.clone().send(3).expect("sent");
    drop(sender);
    look(&mut event_loop, &mut received);
    assert_eq!(received[2..], [Received::Value(3), Received::Closed]);
    assert_eq!(sources(&event_loop), "LoopHandle { sources: 0, .. }");
}

#[test]
fn values_sent_by_another_thread_arrive_whole_and_in_order_then_its_end() {
    let mut event_loop = EventLoop::<Vec<Received<u32>>>::new().expect("a loop");
    let (sender, source) = channel(NonZeroUsize::MIN).expect("a channel");
    event_loop
        .handle()
        .insert_source(source, |received, all: &mut Vec<_>| all.push(received))
        .expect("inserted");
    // A channel of one, so that the thread is refused while the loop has
    // not taken the value before: it sends again until it is taken.
    let sending = std::thread::spawn(move || {
        for value in 0..100 {
            let mut left = value;
            loop {
                match sender.send(left) {
                    Ok(()) => break,
                    Err(Refused::Full(value)) => left = value,
                    Err(Refused::Closed(_)) => panic!("the loop went away"),
                }
                std::thread::yield_now();
            }
        }
    });
    let mut received = Vec::new();
    let until = Instant::now() + Timeout::Answer.duration();
    while received.last() != Some(&Received::Closed) {
        assert!(Instant::now() < until, "the end did not come: {received:?}");
        event_loop
            .dispatch(Some(Timeout::Answer.duration()), &mut received)
            .expect("dispatched");
    }
    sending.join().expect("sent");
    let values: Vec<_> = (0..100)
        .map(Received::Value)
        .chain([Received::Closed])
        .collect();
    assert_eq!(received, values);
}

#[test]
fn a_dispatch_hands_over_at_most_the_bound_though_its_callback_sends_more() {
    // The callback sends into its own channel each value it is handed,
    // ten on: a dispatch that took what came during it would never end.
    let mut event_loop = EventLoop::<Vec<Received<u32>>>::new().expect("a loop");
    let bound = NonZeroUsize::new(2).expect("not nought");
    let (sender, source) = channel(bound).expect("a channel");
    let again = sender.clone();
    event_loop
        .handle()
        .insert_source(source, move |received, all: &mut Vec<_>| {
            if let Received::Value(value) = received
                && value < 10
            {
                again.send(value + 10).expect("room again");
            }
            all.push(received);
        })
        .expect("inserted");
    sender.send(1).expect("sent");
    sender.send(2).expect("sent");
    let mut received = Vec::new();
    look(&mut event_loop, &mut received);
    assert_eq!(received, [Received::Value(1), Received::Value(2)]);
    look(&mut event_loop, &mut received);
    assert_eq!(received[2..], [Received::Value(11), Received::Value(12)]);
}

#[test]
fn a_channel_whose_source_is_gone_refuses_and_hands_the_value_back() {
    let (sender, source) = channel(NonZeroUsize::MIN).expect("a channel");
    drop(source);
    assert_eq!(sender.send("lost"), Err(Refused::Closed("lost")));
}
