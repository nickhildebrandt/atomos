// SPDX-License-Identifier: Apache-2.0

//! The loop's timers on a test's clock (`EventLoop::on`): a timer fires
//! once the test has moved the clock past its deadline, at the next
//! dispatch, never before it, and no real time passes for it -- each
//! dispatch here only looks. The loop reads now on its clock alone (§5d
//! rule 28; decision 0149 as amended 2026-12-29), and a timer counts on
//! the clock it chose: a suspend moves the boot clock alone (decision 0149
//! as amended 2026-12-31).

use std::rc::Rc;
use std::time::{Duration, Instant};

use atomos_event_loop::{EventLoop, Moment, TimeoutAction, Timer, TimerClock};
use atomos_monotonic::{Moved, Now as _};
use atomos_testkit::timeout::Timeout;
use proptest::prelude::{Strategy, prop, prop_assert_eq, prop_oneof, proptest};

/// What the timers' callbacks told: each its name and the deadline it
/// fired for.
type Told = Vec<(&'static str, Moment)>;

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
    assert_eq!(
        looked(&mut event_loop),
        [("hour", Moment::Monotonic(deadline))]
    );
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
    let at = |seconds| Moment::Monotonic(origin + Duration::from_secs(seconds));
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
    assert_eq!(told, [("hour", Moment::Monotonic(deadline))]);
}

/// Verifies: decision 0149 §4 as amended 2026-12-31 (a timer counts on the
/// clock it chose). Technique: scenario, a suspend between two looks.
/// Oracle: specification, `clock_gettime(2)`'s clocks (`CLOCK_BOOTTIME`
/// counts the time suspended, `CLOCK_MONOTONIC` does not).
///
/// A suspend past both deadlines makes the boot clock's timer due as the
/// machine wakes, and leaves the monotonic clock's waiting for the time
/// awake it counts; a moment of the boot clock is kept at that moment.
#[test]
fn a_suspend_makes_the_boot_clock_s_timer_due_and_not_the_monotonic_one_s() {
    let (mut event_loop, clock) = on_a_moved_clock();
    let handle = event_loop.handle();
    let minute = Duration::from_mins(1);
    let boot = clock.boot().expect("a moved clock");
    let awake = clock.now();
    for (name, timer) in [
        ("awake", Timer::from_duration(minute)),
        ("boot", Timer::on(TimerClock::Boottime, minute)),
        ("at", Timer::at(Moment::Boottime(boot + minute * 2))),
    ] {
        handle
            .insert_source(timer, move |fired_for, told: &mut Told| {
                told.push((name, fired_for));
                TimeoutAction::Drop
            })
            .expect("inserted");
    }
    assert_eq!(looked(&mut event_loop), []);
    clock.suspend(minute);
    assert_eq!(
        looked(&mut event_loop),
        [("boot", Moment::Boottime(boot + minute))]
    );
    clock.advance(minute);
    assert_eq!(
        looked(&mut event_loop),
        [
            ("awake", Moment::Monotonic(awake + minute)),
            ("at", Moment::Boottime(boot + minute * 2)),
        ]
    );
    assert_eq!(looked(&mut event_loop), []);
}

/// Verifies: decision 0149 §4 as amended 2026-12-31. Technique:
/// state-transition. Oracle: specification.
///
/// A timer of the boot clock that asks to fire again fires that long after
/// the boot clock as the dispatch it fired in read it -- a suspend past its
/// deadline counted --, never from its deadline.
#[test]
fn a_boot_clock_s_timer_fires_again_from_the_clock_its_dispatch_read() {
    let (mut event_loop, clock) = on_a_moved_clock();
    let minute = Duration::from_mins(1);
    let half = minute / 2;
    let boot = clock.boot().expect("a moved clock");
    event_loop
        .handle()
        .insert_source(
            Timer::on(TimerClock::Boottime, minute),
            move |fired_for, told: &mut Told| {
                told.push(("again", fired_for));
                TimeoutAction::ToDuration(minute)
            },
        )
        .expect("inserted");
    clock.suspend(minute + half);
    assert_eq!(
        looked(&mut event_loop),
        [("again", Moment::Boottime(boot + minute))]
    );
    clock.suspend(half);
    assert_eq!(looked(&mut event_loop), []);
    clock.suspend(half);
    assert_eq!(
        looked(&mut event_loop),
        [("again", Moment::Boottime(boot + minute * 2 + half))]
    );
}

/// Verifies: decision 0149 §4 as amended 2026-12-31. Technique: scenario,
/// a dispatch that waits for the boot clock's timer alone. Oracle:
/// specification.
///
/// A dispatch ends at the boot clock's deadline, counted by that clock's
/// own timer descriptor, on the machine's clock: long before its timeout,
/// what is left of [`Timeout::Answer`], which no timer of the monotonic
/// clock's comes before.
#[test]
fn a_wait_ends_at_the_boot_clock_s_deadline_on_the_machine_s_clock() {
    let mut event_loop = EventLoop::<Vec<Moment>>::new().expect("a loop");
    let started = Instant::now();
    let short = Duration::from_millis(50);
    event_loop
        .handle()
        .insert_source(
            Timer::on(TimerClock::Boottime, short),
            |fired_for, told: &mut Vec<Moment>| {
                told.push(fired_for);
                TimeoutAction::Drop
            },
        )
        .expect("inserted");
    let bound = started + Timeout::Answer.duration();
    let mut told = Vec::new();
    while told.is_empty() {
        let left = bound.saturating_duration_since(Instant::now());
        assert!(
            !left.is_zero(),
            "the boot clock's timer did not end a wait within {:?}",
            Timeout::Answer.duration()
        );
        event_loop
            .dispatch(Some(left), &mut told)
            .expect("dispatched");
    }
    assert!(started.elapsed() >= short);
    assert!(matches!(told.as_slice(), [Moment::Boottime(_)]), "{told:?}");
}

/// One happening of the clocks' sequence.
#[derive(Debug, Clone, Copy)]
enum Happening {
    /// A timer inserted on the clock: the monotonic one, or the boot one,
    /// this many seconds from the clock's now.
    Timer { boot: bool, seconds: u64 },
    /// The machine awake this many seconds: both clocks moved.
    Advance(u64),
    /// The machine suspended this many seconds: the boot clock moved alone.
    Suspend(u64),
}

fn clock_steps() -> impl Strategy<Value = Vec<Happening>> {
    let step = prop_oneof![
        3 => (prop::bool::ANY, 0..20_u64).prop_map(|(boot, seconds)| Happening::Timer { boot, seconds }),
        2 => (0..10_u64).prop_map(Happening::Advance),
        2 => (0..10_u64).prop_map(Happening::Suspend),
    ];
    prop::collection::vec(step, 1..40)
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: decision 0149 §4 as amended 2026-12-31 (the order of the
    /// timers due across clocks). Technique: property, sequences of timers
    /// on both clocks and of the machine awake and suspended, drawn at
    /// random. Oracle: model, each clock's reading as the kernel counts it.
    ///
    /// At each look, exactly the timers whose deadline their own clock has
    /// reached fire -- none before -- each once, the one due longest first,
    /// and of timers due as long the monotonic clock's before the boot
    /// clock's, each clock's in the order of its insertions.
    #[test]
    fn timers_on_both_clocks_fire_once_each_in_the_order_they_came_due(steps in clock_steps()) {
        let clock = Rc::new(Moved::new());
        let mut event_loop = EventLoop::<Vec<usize>>::on(Rc::clone(&clock)).expect("a loop");
        let handle = event_loop.handle();
        // The model: each timer's clock -- the boot clock's or not --, its
        // deadline in seconds of that clock since the test's start, and
        // whether it fired.
        let mut model: Vec<(bool, u64, bool)> = Vec::new();
        let (mut awake, mut asleep) = (0_u64, 0_u64);
        for step in steps {
            match step {
                Happening::Timer { boot, seconds } => {
                    let index = model.len();
                    let reading = if boot { awake + asleep } else { awake };
                    model.push((boot, reading + seconds, false));
                    let length = Duration::from_secs(seconds);
                    let timer = if boot {
                        Timer::on(TimerClock::Boottime, length)
                    } else {
                        Timer::from_duration(length)
                    };
                    handle
                        .insert_source(timer, move |_, fired: &mut Vec<usize>| {
                            fired.push(index);
                            TimeoutAction::Drop
                        })
                        .expect("inserted");
                }
                Happening::Advance(seconds) => {
                    clock.advance(Duration::from_secs(seconds));
                    awake += seconds;
                }
                Happening::Suspend(seconds) => {
                    clock.suspend(Duration::from_secs(seconds));
                    asleep += seconds;
                }
            }
            let mut fired = Vec::new();
            event_loop.dispatch(Some(Duration::ZERO), &mut fired).expect("dispatched");
            // Those due now, by how long ago they came due, the longest
            // first; then the monotonic clock's; then their insertion.
            let mut due: Vec<(u64, bool, usize)> = model
                .iter()
                .enumerate()
                .filter_map(|(index, &(boot, deadline, done))| {
                    let now = if boot { awake + asleep } else { awake };
                    (!done && deadline <= now).then(|| (now - deadline, boot, index))
                })
                .collect();
            due.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)).then(a.2.cmp(&b.2)));
            for &(_, _, index) in &due {
                model[index].2 = true;
            }
            let expected: Vec<usize> = due.iter().map(|&(_, _, index)| index).collect();
            prop_assert_eq!(fired, expected);
        }
    }
}
