// SPDX-License-Identifier: Apache-2.0

//! The loop's timers on a test's clock (`EventLoop::on`): a timer fires
//! once the test has moved the clock past its deadline, at the next
//! dispatch, never before it, and no real time passes for it -- each
//! dispatch here only looks. The loop reads now on its clock alone (§5d
//! rule 28; decision 0149 as amended 2026-12-29).

use std::rc::Rc;
use std::time::{Duration, Instant};

use atomos_event_loop::{EventLoop, TimeoutAction, Timer};
use atomos_monotonic::{Moved, Now as _};

/// What the timers' callbacks told: each its name and the deadline it
/// fired for.
type Told = Vec<(&'static str, Instant)>;

/// A dispatch that waits for nothing, and what it told.
fn looked(event_loop: &mut EventLoop<Told>) -> Told {
    let mut told = Vec::new();
    event_loop
        .dispatch(Some(Duration::ZERO), &mut told)
        .expect("dispatched");
    told
}

/// A loop on a clock of the test's own, and that clock.
fn on_a_moved_clock() -> (EventLoop<Told>, Rc<Moved>) {
    let clock = Rc::new(Moved::new());
    let event_loop = EventLoop::on(Rc::clone(&clock)).expect("a loop");
    (event_loop, clock)
}

/// Verifies: decision 0149 §4 (a timer fires once for its deadline), as
/// amended 2026-12-29 (the loop's now read on its clock). Technique:
/// boundary, the clock a nanosecond before the deadline and at it. Oracle:
/// specification.
///
/// A timer of an hour fires when the clock is moved to its deadline -- not
/// a nanosecond before -- and then never again, though the test takes no
/// hour; its callback is told the deadline it fired for.
#[test]
fn a_timer_fires_once_the_test_s_clock_is_moved_past_it_and_never_before() {
    let started = Instant::now();
    let (mut event_loop, clock) = on_a_moved_clock();
    let deadline = clock.now() + Duration::from_secs(3_600);
    event_loop
        .handle()
        .insert_source(
            Timer::from_duration(Duration::from_secs(3_600)),
            |fired_for, told: &mut Told| {
                told.push(("hour", fired_for));
                TimeoutAction::Drop
            },
        )
        .expect("inserted");
    assert_eq!(looked(&mut event_loop), []);
    clock.advance(Duration::from_secs(3_600) - Duration::from_nanos(1));
    assert_eq!(looked(&mut event_loop), []);
    clock.advance(Duration::from_nanos(1));
    assert_eq!(looked(&mut event_loop), [("hour", deadline)]);
    clock.advance(Duration::from_secs(3_600));
    assert_eq!(looked(&mut event_loop), []);
    assert!(started.elapsed() < Duration::from_secs(3_600));
}

/// Verifies: REQ-SERVING-9. Technique: scenario, the clock moved past four
/// deadlines at once and a timer fired again. Oracle: specification.
///
/// Moved past several deadlines at once, the clock has the timers due
/// told in one dispatch, by their deadlines and, of equal ones, by their
/// insertion; a timer asked to fire again does so a period after the
/// clock's now, when the clock reaches it.
#[test]
fn timers_the_clock_passes_at_once_fire_by_deadline_then_insertion() {
    let (mut event_loop, clock) = on_a_moved_clock();
    let origin = clock.now();
    let handle = event_loop.handle();
    for (name, seconds) in [("three", 3), ("one", 1), ("two", 2), ("two again", 2)] {
        handle
            .insert_source(
                Timer::from_duration(Duration::from_secs(seconds)),
                move |fired_for, told: &mut Told| {
                    told.push((name, fired_for));
                    if name == "one" {
                        TimeoutAction::ToDuration(Duration::from_secs(60))
                    } else {
                        TimeoutAction::Drop
                    }
                },
            )
            .expect("inserted");
    }
    clock.advance(Duration::from_secs(5));
    let at = |seconds| origin + Duration::from_secs(seconds);
    assert_eq!(
        looked(&mut event_loop),
        [
            ("one", at(1)),
            ("two", at(2)),
            ("two again", at(2)),
            ("three", at(3)),
        ]
    );
    // Again a minute after the clock's now as it fired: at 65 s.
    clock.advance(Duration::from_secs(59));
    assert_eq!(looked(&mut event_loop), []);
    clock.advance(Duration::from_secs(1));
    assert_eq!(looked(&mut event_loop), [("one", at(65))]);
}

/// Verifies: decision 0149 §4 as amended 2026-12-31 (a wait's end handed
/// as a moment). Technique: boundary, the moment a nanosecond before the
/// timer's deadline and at it. Oracle: specification.
///
/// A dispatch until a moment the clock has passed only looks, and fires
/// the timers due by that moment alone: not one due a nanosecond after it,
/// though the clock stands an hour past both.
#[test]
fn a_dispatch_until_a_moment_passed_fires_the_timers_due_by_that_moment() {
    let (mut event_loop, clock) = on_a_moved_clock();
    let deadline = clock.now() + Duration::from_secs(3_600);
    event_loop
        .handle()
        .insert_source(
            Timer::from_duration(Duration::from_secs(3_600)),
            |fired_for, told: &mut Told| {
                told.push(("hour", fired_for));
                TimeoutAction::Drop
            },
        )
        .expect("inserted");
    clock.advance(Duration::from_secs(3_600) * 2);
    let mut told = Vec::new();
    event_loop
        .dispatch_until(deadline.checked_sub(Duration::from_nanos(1)), &mut told)
        .expect("dispatched");
    assert_eq!(told, []);
    event_loop
        .dispatch_until(Some(deadline), &mut told)
        .expect("dispatched");
    assert_eq!(told, [("hour", deadline)]);
}
