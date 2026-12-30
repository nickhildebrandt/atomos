// SPDX-License-Identifier: Apache-2.0

//! A moment of the wall clock in the loop: silent while disarmed or before
//! its moment, due as the clock reads it, armed again from its own
//! callback, and taken out of the loop as its callback says.

mod common;

use std::rc::Rc;
use std::time::{SystemTime, UNIX_EPOCH};

use atomos_event_loop::{EventLoop, PostAction, WallTimer, WallWake};
use atomos_testkit::timeout::Timeout;

use common::{look, sources};

/// Verifies: decision 0149 §4 as amended 2026-12-29 (a moment of the wall
/// clock, a source of the one loop, its callback handed what woke it).
/// Technique: state transition -- disarmed, armed for a moment not yet
/// come, for two the clock has passed, the second armed from the
/// callback. Oracle: specification, `timerfd_create(2)`: an absolute timer
/// expires once its clock reads its moment, at once where it has passed.
#[test]
fn a_wall_timer_in_the_loop_is_due_at_each_moment_it_is_armed_for_and_leaves_as_told() {
    let timer = Rc::new(WallTimer::new().expect("a timer"));
    let mut event_loop = EventLoop::<Vec<WallWake>>::new().expect("a loop");
    let again = SystemTime::now();
    let rearmed = Rc::clone(&timer);
    event_loop
        .handle()
        .insert_source(timer.source(), move |wake, woken: &mut Vec<WallWake>| {
            woken.push(wake);
            if woken.len() > 1 {
                return PostAction::Remove;
            }
            rearmed.arm(again).expect("armed again");
            PostAction::Continue
        })
        .expect("inserted");
    let mut woken = Vec::new();
    look(&mut event_loop, &mut woken);
    timer
        .arm(SystemTime::now() + Timeout::Answer.duration())
        .expect("armed");
    look(&mut event_loop, &mut woken);
    assert_eq!(woken, []);
    timer.arm(UNIX_EPOCH).expect("armed");
    for _ in 0..2 {
        event_loop
            .dispatch(Some(Timeout::Answer.duration()), &mut woken)
            .expect("dispatched");
    }
    assert_eq!(woken, [WallWake::Due(UNIX_EPOCH), WallWake::Due(again)]);
    assert_eq!(timer.moment(), None);
    assert_eq!(sources(&event_loop), "LoopHandle { sources: 0, .. }");
}
