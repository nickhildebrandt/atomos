// SPDX-License-Identifier: GPL-3.0-or-later

//! Arrivals and departures settled before anything moves: the quiet, a
//! bounce back, a dark screen, the screens asleep, and the longest wait.

mod common;

use atomos_monitor::set::{Key, Set};
use atomos_monitor::settling::{LONGEST, QUIET_KNOWN, QUIET_UNKNOWN, Settling};

use common::{desk, panel, recognised};

/// The laptop alone, the laptop at the desk with one monitor, and with two.
fn sets() -> (Set, Set, Set, Vec<Key>) {
    let (alone, _) = recognised(&[panel()]);
    let (one, _) = recognised(&[panel(), desk("DP-5", 1, Some("A"))]);
    let (two, _) = recognised(&[
        panel(),
        desk("DP-5", 1, Some("A")),
        desk("DP-6", 2, Some("B")),
    ]);
    let shown = alone.keys.clone();
    (alone.set, one.set, two.set, shown)
}

/// Verifies: REQ-DISPLAY-5. Technique: state-transition, boundary. Oracle: specification.
#[test]
fn a_known_set_is_applied_after_half_a_second_of_quiet() {
    let (alone, one, _, shown) = sets();
    let mut settling = Settling::new(alone, shown);
    assert_eq!(settling.due_at(), None);
    settling.observe(1_000, one.clone(), true);
    assert_eq!(settling.due_at(), Some(1_000 + QUIET_KNOWN));
    assert_eq!(settling.due(1_000 + QUIET_KNOWN - 1), None);
    assert_eq!(settling.due(1_000 + QUIET_KNOWN), Some(one.clone()));
    // Taken: nothing waits until the next word.
    assert_eq!(settling.due(10_000_000), None);
    settling.applied(one.clone(), one.keys().to_vec());
    assert_eq!(settling.due_at(), None);
}

/// Verifies: REQ-DISPLAY-5. Technique: state-transition, boundary. Oracle: specification.
#[test]
fn a_hub_bringing_its_monitors_up_one_by_one_is_applied_once_whole() {
    let (alone, one, two, shown) = sets();
    let mut settling = Settling::new(alone, shown);
    // The first monitor of the hub: a set never seen, so two seconds.
    settling.observe(0, one, false);
    assert_eq!(settling.due_at(), Some(QUIET_UNKNOWN));
    // Its second, a second and a half later: the quiet starts anew.
    settling.observe(1_500_000, two.clone(), false);
    assert_eq!(settling.due(QUIET_UNKNOWN), None);
    assert_eq!(settling.due(1_500_000 + QUIET_UNKNOWN), Some(two));
}

/// Verifies: REQ-DISPLAY-5. Technique: state-transition, boundary. Oracle: specification.
#[test]
fn a_link_that_bounces_back_moves_nothing() {
    let (alone, one, _, shown) = sets();
    let mut settling = Settling::new(alone.clone(), shown);
    settling.observe(0, one, true);
    settling.observe(100_000, alone, true);
    assert_eq!(settling.due_at(), None);
    assert_eq!(settling.due(10_000_000), None);
}

/// Verifies: REQ-DISPLAY-5. Technique: state-transition, boundary. Oracle: specification.
#[test]
fn words_that_never_stop_are_applied_at_the_longest_after_the_first() {
    let (alone, one, two, shown) = sets();
    let mut settling = Settling::new(alone, shown);
    let mut now = 0;
    let mut flip = false;
    while now < LONGEST {
        settling.observe(now, if flip { one.clone() } else { two.clone() }, true);
        assert_eq!(settling.due(now), None);
        flip = !flip;
        now += QUIET_KNOWN / 2;
    }
    assert_eq!(settling.due_at(), Some(LONGEST));
    assert!(settling.due(LONGEST).is_some());
}

/// Verifies: REQ-DISPLAY-5. Technique: state-transition, boundary. Oracle: specification.
#[test]
fn a_screen_left_dark_waits_the_short_quiet_known_or_not() {
    // At the desk with the lid closed: only the monitor shown. Undocked,
    // the panel alone is left, and nothing shown remains: the short quiet,
    // though the machine were never undocked before.
    let (one, _) = recognised(&[desk("DP-5", 1, Some("A"))]);
    let (alone, _) = recognised(&[panel()]);
    let mut settling = Settling::new(one.set.clone(), one.keys.clone());
    settling.observe(5_000, alone.set.clone(), false);
    assert_eq!(settling.due_at(), Some(5_000 + QUIET_KNOWN));
    assert_eq!(settling.due(5_000 + QUIET_KNOWN - 1), None);
    assert_eq!(settling.due(5_000 + QUIET_KNOWN), Some(alone.set));
}

/// Verifies: REQ-DISPLAY-5. Technique: scenario, state-transition. Oracle: specification.
#[test]
fn the_closed_lid_desk_of_one_monitor_never_falls_to_the_panel_for_a_bounce_or_a_sleep() {
    // The lid closed, one monitor: the set counted is the monitor alone,
    // and when its link drops the panel is all that is counted.
    let (docked, _) = recognised(&[desk("DP-5", 1, Some("A"))]);
    let (panel_only, _) = recognised(&[panel()]);
    // Awake: the link bounces and is back within the quiet.
    let mut settling = Settling::new(docked.set.clone(), docked.keys.clone());
    settling.observe(0, panel_only.set.clone(), true);
    assert_eq!(settling.due(QUIET_KNOWN - 1), None);
    settling.observe(QUIET_KNOWN - 1, docked.set.clone(), true);
    assert_eq!(settling.due(10_000_000), None);
    // Asleep: the monitor drops off the link in deep sleep; on waking the
    // quiet counts from the waking, and the monitor wakes back within it.
    settling.set_awake(20_000_000, false);
    settling.observe(35_000_000, panel_only.set.clone(), true);
    assert_eq!(settling.due(60_000_000), None);
    settling.set_awake(90_000_000, true);
    assert_eq!(settling.due_at(), Some(90_000_000 + QUIET_KNOWN));
    assert_eq!(settling.due(90_000_000 + QUIET_KNOWN - 1), None);
    settling.observe(90_300_000, docked.set, true);
    assert_eq!(settling.due(200_000_000), None);
}

/// Verifies: REQ-DISPLAY-5. Technique: state-transition, boundary. Oracle: specification.
#[test]
fn nothing_moves_while_the_screens_sleep_and_the_quiet_starts_when_they_wake() {
    let (alone, one, _, shown) = sets();
    let mut settling = Settling::new(one.clone(), one.keys().to_vec());
    settling.set_awake(0, false);
    // The monitor sleeps deeply and drops off the link.
    settling.observe(1_000_000, alone, true);
    assert_eq!(settling.due_at(), None);
    assert_eq!(settling.due(60_000_000), None);
    // The person comes back: the quiet counts from the waking ...
    settling.set_awake(90_000_000, true);
    assert_eq!(settling.due_at(), Some(90_000_000 + QUIET_KNOWN));
    // ... and the monitor that wakes with the screens is back in time.
    settling.observe(90_200_000, one.clone(), true);
    assert_eq!(settling.due(100_000_000), None);
    // Asleep and awake again with nothing waiting: nothing.
    settling.set_awake(100_000_000, false);
    settling.set_awake(100_000_001, true);
    assert_eq!(settling.due_at(), None);
    // What was applied is said by the caller; a set applied other than the
    // one waiting leaves the one waiting.
    settling.observe(200_000_000, one.clone(), true);
    let (two_alone, _) = recognised(&[desk("DP-6", 2, Some("B"))]);
    settling.observe(200_000_000, two_alone.set.clone(), true);
    settling.applied(one, shown);
    assert!(settling.due_at().is_some());
}

/// Verifies: REQ-DISPLAY-5. Technique: state-transition. Oracle: specification.
#[test]
fn a_twin_whose_link_bounces_waits_its_quiet_and_moves_nothing() {
    // The lid closed at a desk of two monitors of one model without
    // serials: each is known by its connector while the other is there.
    let (pair, _) = recognised(&[desk("DP-5", 7, None), desk("DP-6", 7, None)]);
    let (lone, _) = recognised(&[desk("DP-5", 7, None)]);
    let mut settling = Settling::new(pair.set.clone(), pair.keys.clone());
    // DP-6's link drops: the twin left is still lit, so the set waits.
    settling.observe(0, lone.set.clone(), true);
    assert_eq!(settling.due_at(), Some(QUIET_KNOWN));
    // It comes back before the quiet is over: nothing moves.
    settling.observe(100_000, pair.set.clone(), true);
    assert_eq!(settling.due(10_000_000), None);
    // Shown alone, the twin is lit when its twin arrives, and waits too.
    let mut settling = Settling::new(lone.set.clone(), lone.keys.clone());
    settling.observe(0, pair.set.clone(), false);
    assert_eq!(settling.due_at(), Some(QUIET_UNKNOWN));
    // The dock on another port: the same twins on other connectors are lit.
    let (moved, _) = recognised(&[desk("DP-7", 7, None), desk("DP-8", 7, None)]);
    let mut settling = Settling::new(pair.set, pair.keys);
    settling.observe(0, moved.set, true);
    assert_eq!(settling.due_at(), Some(QUIET_KNOWN));
}

/// Verifies: REQ-DISPLAY-5. Technique: boundary. Oracle: specification.
#[test]
fn a_change_at_the_clock_s_end_is_due_at_its_end_never_before() {
    let (alone, one, _, shown) = sets();
    let mut settling = Settling::new(alone, shown);
    settling.observe(i64::MAX - 1, one.clone(), true);
    assert_eq!(settling.due_at(), Some(i64::MAX));
    assert_eq!(settling.due(i64::MAX), Some(one));
}

/// Verifies: REQ-DISPLAY-5. Technique: state-transition. Oracle: specification.
#[test]
fn the_set_waiting_applied_before_it_was_due_waits_no_more() {
    let (alone, one, _, shown) = sets();
    let mut settling = Settling::new(alone, shown);
    settling.observe(0, one.clone(), true);
    settling.applied(one.clone(), one.keys().to_vec());
    assert_eq!(settling.due_at(), None);
    assert_eq!(settling.due(10_000_000), None);
}
