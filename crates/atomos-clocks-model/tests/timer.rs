// SPDX-License-Identifier: GPL-3.0-or-later

//! The timer over the time since boot (F7, F8), and its setup's fields
//! (`src/timer-setup.vala:58-132`, F25): what remains never grows while it
//! runs and is nothing at its deadline, its text changes no sooner than it
//! says, and a field typed beyond 59 carries into the next, 99 hours at
//! most.

mod common;

use atomos_clocks_model::timer::{
    MAXIMUM, QUICK_STARTS, State, Timer, carry_minutes, carry_seconds, setup_duration,
};
use atomos_time_notation::duration::{Precision, running};
use proptest::prelude::*;

use common::identifiers::new_id;
use common::moments::boot;

#[test]
fn a_quick_start_is_minutes_in_upstream_s_order() {
    assert_eq!(QUICK_STARTS, [1, 2, 3, 5, 30, 15, 45, 60]);
    for minutes in QUICK_STARTS {
        assert_eq!(setup_duration(0, i64::from(minutes), 0), minutes * 60);
    }
}

#[test]
fn a_timer_ends_once_and_is_whole_again() {
    let mut timer = Timer::new(new_id(), 2, String::new());
    timer.start(boot(10_000));
    assert!(!timer.ended(boot(11_999)));
    assert!(timer.ended(boot(12_000)));
    assert_eq!(timer.countdown(boot(12_000)), boot(0));
    timer.finish();
    assert!(
        !timer.ended(boot(13_000)),
        "it rang, and rings no more (F23)"
    );
    assert_eq!(timer.state(), State::Stopped);
    assert_eq!(
        running(
            Timer::new(new_id(), 2, String::new()).countdown(boot(0)),
            Precision::Seconds,
            '.'
        ),
        "0\u{2236}02"
    );
}

#[test]
fn the_setup_carries_as_upstream_carries() {
    // timer-setup.vala:98-132.
    assert_eq!(carry_minutes(0, 75), (1, 15));
    assert_eq!(carry_minutes(99, 75), (99, 15));
    assert_eq!(carry_seconds(0, 59, 75), (1, 0, 15));
    assert_eq!(carry_seconds(98, 30, 7_200), (99, 30, 0));
    assert_eq!(setup_duration(99, 59, 59), MAXIMUM);
    assert_eq!(setup_duration(100, 0, 0), MAXIMUM);
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn what_remains_never_grows_while_it_runs(
        duration in 1..=MAXIMUM,
        start in 0_u64..1_000_000_000,
        steps in proptest::collection::vec(0_u64..400_000, 1..30),
    ) {
        let mut timer = Timer::new(new_id(), duration, String::new());
        timer.start(boot(start));
        let deadline = timer.deadline().unwrap_or_default();
        prop_assert_eq!(deadline, boot(start + u64::from(duration) * 1_000));
        let mut now = start;
        let mut before = timer.remaining(boot(now));
        for step in steps {
            now += step;
            let remaining = timer.remaining(boot(now));
            prop_assert!(remaining <= before);
            if let Some(change) = timer.next_change(boot(now)) {
                prop_assert!(change <= deadline);
                prop_assert!(change > boot(now) || timer.ended(boot(now)));
                let shown = timer.countdown(boot(now));
                prop_assert!(change == deadline || timer.countdown(change) != shown);
            }
            before = remaining;
        }
        prop_assert!(timer.remaining(deadline).is_zero());
        prop_assert!(timer.ended(deadline));
    }

    #[test]
    fn a_pause_keeps_what_remains(
        duration in 1..=MAXIMUM,
        run in 0_u64..400_000_000,
        rest in 0_u64..400_000_000,
    ) {
        let mut timer = Timer::new(new_id(), duration, String::new());
        timer.start(boot(0));
        timer.pause(boot(run));
        let kept = timer.remaining(boot(run));
        prop_assert_eq!(timer.remaining(boot(run + rest)), kept);
        timer.start(boot(run + rest));
        prop_assert_eq!(timer.deadline(), Some(boot(run + rest) + kept));
    }

    #[test]
    fn no_field_panics_the_setup(hours: i64, minutes: i64, seconds: i64, entered: u64, held: u32) {
        prop_assert!(setup_duration(hours, minutes, seconds) <= MAXIMUM);
        let (carried, left) = carry_minutes(held, entered);
        prop_assert!(left < 60);
        prop_assert!(carried <= held.max(99));
        let (_, minutes, seconds) = carry_seconds(held, held, entered);
        prop_assert!(seconds < 60);
        prop_assert!(minutes < 60 || entered <= 59);
    }
}
