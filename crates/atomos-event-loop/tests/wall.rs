// SPDX-License-Identifier: Apache-2.0

//! A moment of the wall clock in the loop, a timer of
//! `TimerClock::Realtime`: silent before its moment, due as the clock reads
//! it, fired again as its callback says, and taken out of the loop as its
//! callback says.

mod common;

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use atomos_event_loop::{EventLoop, Moment, TimeoutAction, Timer, TimerClock};
use atomos_testkit::timeout::Timeout;

use common::{look, sources};

/// Verifies: decision 0149 §4 as amended 2026-12-31 (one timer on a chosen
/// clock, the wall clock among them, its moment absolute). Technique: state
/// transition -- a timer for a moment not yet come, one for a moment the
/// clock has passed, fired again from its callback, then dropped. Oracle:
/// specification, `timerfd_create(2)`: an absolute timer expires once its
/// clock reads its moment, at once where it has passed.
#[test]
fn a_timer_of_the_wall_clock_is_due_at_its_moment_and_leaves_as_told() {
    let mut event_loop = EventLoop::<Vec<Moment>>::new().expect("a loop");
    let handle = event_loop.handle();
    let ahead = SystemTime::now() + Timeout::Answer.duration();
    handle
        .insert_source(
            Timer::at(Moment::Realtime(ahead)),
            |moment, told: &mut Vec<Moment>| {
                told.push(moment);
                TimeoutAction::Drop
            },
        )
        .expect("inserted");
    let mut told = Vec::new();
    look(&mut event_loop, &mut told);
    assert_eq!(told, []);
    // A moment long past: due at once, then again at once from the clock's
    // now, then dropped.
    handle
        .insert_source(
            Timer::at(Moment::Realtime(UNIX_EPOCH)),
            |moment, told: &mut Vec<Moment>| {
                told.push(moment);
                if told.len() > 1 {
                    return TimeoutAction::Drop;
                }
                TimeoutAction::ToDuration(Duration::ZERO)
            },
        )
        .expect("inserted");
    let before = SystemTime::now();
    while told.len() < 2 {
        event_loop
            .dispatch(Some(Timeout::Answer.duration()), &mut told)
            .expect("dispatched");
    }
    assert_eq!(told[0], Moment::Realtime(UNIX_EPOCH));
    let Moment::Realtime(again) = told[1] else {
        panic!("a moment of the wall clock: {told:?}");
    };
    assert!(again >= before && again <= SystemTime::now(), "{told:?}");
    // The one ahead stays, the other left.
    assert_eq!(sources(&event_loop), "LoopHandle { sources: 1, .. }");
}

/// Verifies: decision 0149 §4 as amended 2026-12-31. Technique: equivalence
/// partitioning of how a timer is made -- a length on the wall clock, from
/// its now as it is registered. Oracle: specification: a length after the
/// clock's now is a moment of that clock.
#[test]
fn a_timer_on_the_wall_clock_for_a_length_is_due_that_long_after_its_now() {
    let mut event_loop = EventLoop::<Vec<Moment>>::new().expect("a loop");
    let before = SystemTime::now();
    event_loop
        .handle()
        .insert_source(
            Timer::on(TimerClock::Realtime, Duration::from_millis(20)),
            |moment, told: &mut Vec<Moment>| {
                told.push(moment);
                TimeoutAction::Drop
            },
        )
        .expect("inserted");
    let mut told = Vec::new();
    while told.is_empty() {
        event_loop
            .dispatch(Some(Timeout::Answer.duration()), &mut told)
            .expect("dispatched");
    }
    let Moment::Realtime(at) = told[0] else {
        panic!("a moment of the wall clock: {told:?}");
    };
    assert!(at >= before + Duration::from_millis(20), "{told:?}");
    assert!(SystemTime::now() >= at, "{told:?}");
}
