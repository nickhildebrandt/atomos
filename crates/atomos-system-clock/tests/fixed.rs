// SPDX-License-Identifier: Apache-2.0

//! The fixed clock a test moves: it models the kernel's absolute timers --
//! an instant met once, at its own moment, at once where it is past; a
//! deadline on the time since boot met in its order -- and a setting of
//! the time and a change of zone told as the system's clock tells them.
//! Oracle: `timerfd_create(2)` and `timerfd_settime(2)` for what an absolute
//! timer does; the invariants below for the order of what comes.

use std::cell::RefCell;
use std::rc::Rc;
use std::time::Duration;

use atomos_system_clock::{Event, Period, SystemClock, Wall};
use jiff::tz::TimeZone;
use jiff::{SignedDuration, Timestamp};
use proptest::prelude::*;

/// A second, the unit the tests move their clocks by.
const SECOND: Duration = Duration::from_secs(1);

/// What a clock or its deadlines told, in order.
type Told = Rc<RefCell<Vec<String>>>;

/// A fixed clock at `wall` seconds after the epoch, an hour after boot, in
/// UTC, and what it tells.
fn fixed(wall: i64) -> (SystemClock, Told) {
    let told: Told = Rc::default();
    let kept = Rc::clone(&told);
    let clock = SystemClock::fixed(
        Timestamp::from_second(wall).unwrap_or(Timestamp::UNIX_EPOCH),
        3_600 * SECOND,
        TimeZone::UTC,
        move |event| {
            kept.borrow_mut().push(match event {
                Event::Wall => "wall".to_owned(),
                Event::WallSet => "set".to_owned(),
                Event::Zone => "zone".to_owned(),
                Event::Fault(fault) => format!("fault: {fault}"),
            });
        },
    );
    (clock, told)
}

/// A deadline of `clock`'s at `at` that writes `name` into `told`.
fn deadline(
    clock: &SystemClock,
    told: &Told,
    name: &'static str,
    at: Duration,
) -> atomos_system_clock::Deadline {
    let kept = Rc::clone(told);
    clock
        .deadline(Some(at), move || kept.borrow_mut().push(name.to_owned()))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

#[test]
fn a_fixed_clock_meets_what_is_armed_at_its_own_moment_and_stands_otherwise() {
    let (clock, told) = fixed(0);
    assert!(clock.is_fixed());
    assert_eq!(
        format!("{clock:?}"),
        "SystemClock { source: \"fixed\", zone: Some(\"UTC\"), wall: Off, .. }"
    );
    clock.set_wall(Wall::At(
        Timestamp::from_second(60).unwrap_or(Timestamp::UNIX_EPOCH),
    ));
    let _boot = deadline(&clock, &told, "boot", 3_630 * SECOND);
    clock.pass(10 * SECOND);
    assert!(told.borrow().is_empty());
    clock.pass(25 * SECOND);
    assert_eq!(*told.borrow(), ["boot"], "the boot clock's 3,630 s came");
    assert_eq!(clock.since_boot().ok(), Some(3_635 * SECOND));
    assert_eq!(clock.now().as_second(), 35);
    clock.pass(60 * SECOND);
    assert_eq!(
        *told.borrow(),
        ["boot", "wall"],
        "the wall clock's 60 s came"
    );
    assert_eq!(clock.wall(), Wall::Off, "an instant comes once");
    assert_eq!(clock.now().as_second(), 95);
    // An instant already past comes at once.
    clock.set_wall(Wall::At(Timestamp::UNIX_EPOCH));
    clock.pass(Duration::ZERO);
    assert_eq!(told.borrow().len(), 3);
    // A fixed clock does not tick by itself: its owner ticks it as it moves
    // it.
    clock.set_wall(Wall::Every(Period::Second));
    clock.pass(10 * SECOND);
    assert_eq!(told.borrow().len(), 3);
}

#[test]
fn a_fixed_clock_is_set_moved_to_a_zone_and_refused_as_the_system_s_would_be() {
    let (clock, told) = fixed(100);
    clock.set(Timestamp::from_second(-3_500).unwrap_or(Timestamp::UNIX_EPOCH));
    assert_eq!(clock.now().as_second(), -3_500);
    assert_eq!(
        clock.since_boot().ok(),
        Some(3_600 * SECOND),
        "a setting leaves the boot clock"
    );
    let plus_two = TimeZone::fixed(jiff::tz::offset(2));
    clock.set_zone(plus_two.clone());
    clock.set_zone(plus_two.clone());
    assert_eq!(
        *told.borrow(),
        ["set", "zone"],
        "the same zone again is no change"
    );
    assert_eq!(clock.zone(), plus_two);
    assert_eq!(
        clock.zoned().datetime(),
        jiff::civil::datetime(1970, 1, 1, 1, 1, 40, 0)
    );
    clock.refuse(true);
    let refused = clock.since_boot().map(|_| ()).err();
    assert_eq!(
        refused
            .as_ref()
            .map(|error| atomos_error::said(error))
            .as_deref(),
        Some("the time since boot could not be read: Invalid argument (os error 22)")
    );
    clock.refuse(false);
    assert!(clock.since_boot().is_ok());
    // The fixed clock watches nothing; stopping it does nothing.
    clock.stop();
    assert_eq!(told.borrow().len(), 2);
}

#[test]
fn an_instant_the_wall_clock_is_set_past_comes_at_once_and_one_ahead_waits() {
    let (clock, told) = fixed(0);
    let at = |second| Timestamp::from_second(second).unwrap_or(Timestamp::UNIX_EPOCH);
    clock.set_wall(Wall::At(at(50)));
    clock.set(at(40));
    assert_eq!(*told.borrow(), ["set"], "the instant is still ahead");
    assert_eq!(clock.wall(), Wall::At(at(50)));
    clock.set(at(50));
    assert_eq!(*told.borrow(), ["set", "set", "wall"]);
    assert_eq!(clock.wall(), Wall::Off);
    // A tick is set again by the kernel, not met.
    clock.set_wall(Wall::Every(Period::Minute));
    clock.set(at(120));
    assert_eq!(told.borrow().len(), 4);
    assert_eq!(clock.wall(), Wall::Every(Period::Minute));
}

#[test]
fn deadlines_at_one_moment_come_in_the_order_they_were_made_after_the_wall_clock() {
    let (clock, told) = fixed(0);
    let _second = deadline(&clock, &told, "second", 3_610 * SECOND);
    let _first = deadline(&clock, &told, "first", 3_610 * SECOND);
    let dropped = deadline(&clock, &told, "dropped", 3_605 * SECOND);
    clock.set_wall(Wall::At(
        Timestamp::from_second(10).unwrap_or(Timestamp::UNIX_EPOCH),
    ));
    drop(dropped);
    clock.pass(20 * SECOND);
    assert_eq!(*told.borrow(), ["wall", "second", "first"]);
}

#[test]
fn a_deadline_or_a_listener_may_arm_the_clock_again_while_it_is_told() {
    let told: Told = Rc::default();
    let kept = Rc::clone(&told);
    let clock: Rc<RefCell<Option<SystemClock>>> = Rc::default();
    let again = Rc::clone(&clock);
    let made = SystemClock::fixed(Timestamp::UNIX_EPOCH, SECOND, TimeZone::UTC, move |event| {
        kept.borrow_mut().push(format!("{event:?}"));
        // Every instant arms the next, ten seconds on, three times.
        if kept.borrow().len() < 3
            && let Some(clock) = again.borrow().as_ref()
        {
            clock.set_wall(Wall::At(clock.now() + SignedDuration::from_secs(10)));
        }
    });
    made.set_wall(Wall::At(made.now() + SignedDuration::from_secs(10)));
    clock.replace(Some(made.clone()));
    made.pass(60 * SECOND);
    assert_eq!(*told.borrow(), ["Wall", "Wall", "Wall"]);
    assert_eq!(made.now().as_second(), 60);
    clock.replace(None);
}

#[test]
fn a_deadline_comes_once_until_it_is_set_again_and_a_disarmed_one_never() {
    let (clock, told) = fixed(0);
    let again = deadline(&clock, &told, "again", 3_605 * SECOND);
    let kept = Rc::clone(&told);
    let disarmed = clock
        .deadline(None, move || kept.borrow_mut().push("disarmed".to_owned()))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    clock.pass(10 * SECOND);
    assert_eq!(*told.borrow(), ["again"]);
    clock.pass(10 * SECOND);
    assert_eq!(
        *told.borrow(),
        ["again"],
        "a deadline that came is disarmed"
    );
    // Set again, it comes again; set to a moment past, it comes at once.
    again.set(Some(3_625 * SECOND));
    disarmed.set(Some(3_600 * SECOND));
    clock.pass(5 * SECOND);
    assert_eq!(*told.borrow(), ["again", "disarmed", "again"]);
    // Disarmed, it does not.
    again.set(Some(3_700 * SECOND));
    again.set(None);
    clock.pass(100 * SECOND);
    assert_eq!(told.borrow().len(), 3);
    drop(clock);
    again.set(Some(SECOND));
}

#[test]
fn a_deadline_outlives_its_clock_harmlessly() {
    let (clock, told) = fixed(0);
    let kept = deadline(&clock, &told, "never", 3_601 * SECOND);
    drop(clock);
    drop(kept);
    assert!(told.borrow().is_empty());
}

#[test]
fn a_fixed_clock_stops_at_the_end_of_time() {
    let (clock, _told) = fixed(0);
    clock.set(Timestamp::MAX);
    clock.pass(SECOND);
    assert_eq!(clock.now(), Timestamp::MAX);
    assert_eq!(clock.since_boot().ok(), Some(3_601 * SECOND));
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Moving a clock by two spans is moving it by their sum: the same
    /// deadlines come, in the same order, and the clock stands at the same
    /// time (a metamorphic relation of the kernel's monotonic clocks).
    #[test]
    fn two_passes_are_one_pass_of_their_sum(
        first in 0_u64..100,
        second in 0_u64..100,
        deadlines in proptest::collection::vec(0_u64..250, 0..8),
    ) {
        let run = |spans: &[u64]| {
            let (clock, told) = fixed(0);
            let names = ["a", "b", "c", "d", "e", "f", "g", "h"];
            let _kept: Vec<_> = deadlines
                .iter()
                .zip(names)
                .map(|(at, name)| deadline(&clock, &told, name, 3_600 * SECOND + Duration::from_secs(*at)))
                .collect();
            for span in spans {
                clock.pass(Duration::from_secs(*span));
            }
            let said = told.borrow().clone();
            (said, clock.now(), clock.since_boot().ok())
        };
        prop_assert_eq!(run(&[first, second]), run(&[first + second]));
    }

    /// What comes, comes in the order of its moments.
    #[test]
    fn deadlines_come_in_the_order_of_their_moments(
        deadlines in proptest::collection::vec(0_u64..250, 1..8),
    ) {
        let (clock, told) = fixed(0);
        let names = ["0", "1", "2", "3", "4", "5", "6", "7"];
        let _kept: Vec<_> = deadlines
            .iter()
            .zip(names)
            .map(|(at, name)| deadline(&clock, &told, name, 3_600 * SECOND + Duration::from_secs(*at)))
            .collect();
        clock.pass(300 * SECOND);
        let order: Vec<u64> = told
            .borrow()
            .iter()
            .filter_map(|name| name.parse::<usize>().ok())
            .map(|index| deadlines[index])
            .collect();
        prop_assert_eq!(order.len(), deadlines.len());
        prop_assert!(order.windows(2).all(|pair| pair[0] <= pair[1]), "{:?}", order);
    }
}
