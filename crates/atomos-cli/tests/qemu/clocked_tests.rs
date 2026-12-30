// SPDX-License-Identifier: Apache-2.0

//! The drift's control and the wait for the time service, judged on
//! the figures of the capture they were made for (atomos-build22,
//! 2026-12-26, setupinstall2's effect stage) and on statuses that never
//! settle -- the samples held back.

use std::cell::Cell;

use super::{Fed, SETTLED, Watched, drift_held, fed, slewed, slewed_away, slewed_over};

/// The first window, read while the 15 ms a claim left were slewed
/// away: 89.3 parts per million, within 0.23.
const KEPT: Watched = Watched {
    moved: 5_395_556,
    logged: 60_400_000_000,
    within: 13_999,
};

/// The second window, the control, after that slew ended: -7.5 parts
/// per million, the drift.
const CONTROL: Watched = Watched {
    moved: -452_290,
    logged: 60_400_000_000,
    within: 16_998,
};

/// The window after the pause: 91.6 parts per million.
const AFTER_THE_PAUSE: Watched = Watched {
    moved: 5_534_000,
    logged: 60_438_031_000,
    within: 13_500,
};

/// A status of the time service's, as `atomos-time status` prints it
/// (`atomos_time_interface::Synchronisation::written`), the hypervisor
/// `offset` from the machine's clock, in nanoseconds.
fn status(offset: i64) -> String {
    format!(
        "# atomos-time status (decision 0207)\nclock synchronised\noffset {offset}\nsource \
         hypervisor kvm agreeing {offset} 261\n"
    )
}

#[test]
fn a_drift_read_while_a_slew_ran_fails_its_control_either_way() {
    // The capture's own figures: the control moved -5.85 ms past the
    // drift, within 31 us.
    let (moved, within) = slewed_over(&KEPT, &CONTROL);
    assert_eq!((moved, within), (-5_847_846, 30_997));
    assert!(!drift_held(moved, within, &CONTROL));
    // The same share the other way fails it as well.
    assert!(!drift_held(-moved, within, &CONTROL));
    // A control 9.9 parts per million off the drift, either way, within
    // its readings and the least a slew is taken for, holds.
    for off in [600_000, -600_000] {
        let near = Watched {
            moved: KEPT.moved + off,
            ..KEPT
        };
        let (moved, within) = slewed_over(&KEPT, &near);
        assert_eq!(moved, off);
        assert!(
            drift_held(moved, within, &near),
            "{moved} ns within {within}"
        );
    }
}

#[test]
fn the_slew_after_the_pause_is_judged_against_the_drift_read_where_none_ran() {
    // Against the drift the control read, the slew after the pause
    // moved the clock some 6 ms in the minute, 99 parts per million.
    let (fell, within) = slewed_over(&CONTROL, &AFTER_THE_PAUSE);
    assert!(
        slewed(fell, within, &AFTER_THE_PAUSE),
        "{fell} ns within {within}"
    );
    assert!((5_900_000..6_100_000).contains(&fell), "{fell}");
    // Against the first window's, which held a slew, it is the
    // capture's verdict: 135 us, no slew.
    let (fell, within) = slewed_over(&KEPT, &AFTER_THE_PAUSE);
    assert_eq!((fell, within), (135_047, 27_507));
    assert!(!slewed(fell, within, &AFTER_THE_PAUSE));
}

#[test]
fn the_wait_ends_at_the_first_status_within_its_bound() {
    let statuses = [15_212_129, 6_000_000, -SETTLED - 1, SETTLED, 4_211];
    let asked = Cell::new(0);
    let paused = Cell::new(0);
    let said = slewed_away(
        || {
            let said = status(statuses[asked.get()]);
            asked.set(asked.get() + 1);
            said
        },
        5,
        || paused.set(paused.get() + 1),
    );
    assert_eq!((asked.get(), paused.get(), said), (4, 3, status(SETTLED)));
}

#[test]
#[should_panic(expected = "the time service had not slewed the clock to within 100000 ns")]
fn the_wait_fails_at_its_bound_where_the_offset_is_never_slewed_away() {
    slewed_away(|| status(15_212_129), 3, || ());
}

#[test]
#[should_panic(expected = "the time service had not slewed the clock to within 100000 ns")]
fn the_wait_fails_at_its_bound_where_the_status_names_no_hypervisor() {
    slewed_away(
        || "# atomos-time status (decision 0207)\nclock unset\n".to_owned(),
        3,
        || (),
    );
}

/// An instance of the feed, as [`super::the_feed_asked`] has the
/// machine say it: `load`, `active` and `result` as systemd says them,
/// `deactivated` the journal's count of its successful ends.
fn feed_said(load: &str, active: &str, result: &str, deactivated: u32) -> String {
    format!("atomos-search-feed@0-992-36398.service {load} {active} {result} {deactivated}")
}

#[test]
fn an_instance_serving_or_ended_successfully_holds() {
    // Verifies: M22.627. Technique: partition, systemd's states of a
    // unit an instance of the feed can be in after the marking.
    // Oracle: specification, `systemd.service(5)` and
    // `org.freedesktop.systemd1(5)` (`Result=success` until a run
    // fails; a unit collected is `not-found`).
    assert_eq!(
        fed(&feed_said("loaded", "active", "success", 0)),
        Ok(Fed::Serving)
    );
    assert_eq!(
        fed(&feed_said("loaded", "deactivating", "success", 0)),
        Ok(Fed::Serving)
    );
    assert_eq!(
        fed(&feed_said("loaded", "inactive", "success", 1)),
        Ok(Fed::Ended)
    );
    assert_eq!(
        fed(&feed_said("not-found", "inactive", "success", 1)),
        Ok(Fed::Ended)
    );
}

#[test]
fn an_instance_whose_program_ended_with_1_is_red() {
    // The breaker: the instance whose program ended with 1, as systemd
    // keeps it, failed and loaded; one collected that the journal never
    // says ended successfully; and a word the ask never meant to say.
    for line in [
        feed_said("loaded", "failed", "exit-code", 0),
        feed_said("loaded", "inactive", "exit-code", 0),
        feed_said("loaded", "active", "exit-code", 0),
        feed_said("not-found", "inactive", "success", 0),
        "atomos-search-feed@0-992-36398.service".to_owned(),
    ] {
        assert_eq!(fed(&line), Err(line.clone()));
    }
}
