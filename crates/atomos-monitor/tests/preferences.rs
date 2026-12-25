// SPDX-License-Identifier: GPL-3.0-or-later

//! A person's preferences: a scale that follows its monitor into every set,
//! a primary per set, and the file they are kept in.

mod common;

use atomos_monitor::preference::{MOST_REMEMBERED, Preferences, read};
use atomos_monitor::set::Key;
use proptest::prelude::{any, prop, proptest};

use common::{any_set, desk, held_to_golden, panel, recognised, scale};

/// Verifies: REQ-DISPLAY-3. Technique: partition. Oracle: specification.
#[test]
fn a_scale_set_for_a_monitor_holds_in_every_set_and_on_every_connector() {
    let mut preferences = Preferences::default();
    let (at_home, _) = recognised(&[panel(), desk("DP-5", 1, Some("A"))]);
    let monitor = &at_home.keys[1];
    preferences.remember_scale(monitor, scale(150));
    // The same monitor on another dock's port, beside another monitor.
    let (elsewhere, _) = recognised(&[desk("DP-9", 1, Some("A")), desk("DP-10", 2, None)]);
    assert_eq!(preferences.scale_of(&elsewhere.keys[0]), Some(scale(150)));
    assert_eq!(preferences.scale_of(&elsewhere.keys[1]), None);
    // Set again: the newer holds, remembered once.
    preferences.remember_scale(&elsewhere.keys[0], scale(180));
    assert_eq!(preferences.scale_of(monitor), Some(scale(180)));
    // Twins without serials share one scale: they are one model.
    let (twins, _) = recognised(&[desk("DP-1", 7, None), desk("DP-2", 7, None)]);
    preferences.remember_scale(&twins.keys[0], scale(144));
    assert_eq!(preferences.scale_of(&twins.keys[1]), Some(scale(144)));
}

/// Verifies: REQ-DISPLAY-3. Technique: partition. Oracle: specification.
#[test]
fn each_set_keeps_its_own_primary() {
    let mut preferences = Preferences::default();
    let (desk_set, _) = recognised(&[panel(), desk("DP-5", 1, Some("A"))]);
    let (alone, _) = recognised(&[panel()]);
    assert_eq!(preferences.primary_of(&desk_set.set), None);
    preferences.remember_primary(desk_set.set.clone(), 1);
    preferences.remember_primary(alone.set.clone(), 0);
    assert_eq!(preferences.primary_of(&desk_set.set), Some(1));
    assert_eq!(preferences.primary_of(&alone.set), Some(0));
    // A primary the set does not have is not remembered.
    preferences.remember_primary(alone.set.clone(), 3);
    assert_eq!(preferences.primary_of(&alone.set), Some(0));
    preferences.remember_primary(desk_set.set.clone(), 0);
    assert_eq!(preferences.primary_of(&desk_set.set), Some(0));
}

/// Verifies: REQ-DISPLAY-10. Technique: boundary. Oracle: relation.
#[test]
fn the_preferences_are_written_read_back_and_bounded() {
    let mut preferences = Preferences::default();
    for product in 0..=u16::try_from(MOST_REMEMBERED).expect("small") {
        let (one, _) = recognised(&[desk("DP-1", product, None)]);
        preferences.remember_scale(&one.keys[0], scale(120 + u32::from(product)));
        preferences.remember_primary(one.set, 0);
    }
    let written = preferences.write();
    let again = read(&written).expect("read back");
    assert_eq!(again, preferences);
    // The least recently used went first.
    let (first, _) = recognised(&[desk("DP-1", 0, None)]);
    assert_eq!(again.scale_of(&first.keys[0]), None);
    assert_eq!(again.primary_of(&first.set), None);
    let (last, _) = recognised(&[desk("DP-1", 64, None)]);
    assert_eq!(again.scale_of(&last.keys[0]), Some(scale(184)));
}

/// Verifies: REQ-DISPLAY-10. Technique: partition. Oracle: approved.
#[test]
fn the_preferences_are_written_in_their_one_form() {
    let (at_desk, _) = recognised(&[panel(), desk("DP-5", 1, Some("A"))]);
    let mut preferences = Preferences::default();
    preferences.remember_scale(&at_desk.keys[0], scale(150));
    preferences.remember_primary(at_desk.set, 1);
    held_to_golden(&preferences.write(), "preferences/one-of-each.txt");
}

/// Verifies: REQ-DISPLAY-10, REQ-DISPLAY-12. Technique: boundary. Oracle: specification.
#[test]
fn a_kept_scale_is_read_at_its_bounds_and_refused_beyond_them_never_clamped() {
    // The scales at the bounds, 1 and 4, are read and written back as
    // they were.
    for kept in ["scale\t120\t\t1\t\t\n", "scale\t480\t\t1\t\t\n"] {
        let read = read(kept.as_bytes()).expect("a scale within its bounds");
        assert_eq!(String::from_utf8(read.write()).as_deref(), Ok(kept));
    }
    // One 120th beyond either bound, nought and a number past u32 are
    // refused whole, saying why: never brought into the range.
    let beyond = "line 1 of the monitor preferences: a scale not from 120 to 480 120ths";
    for (bytes, said) in [
        ("scale\t119\t\t1\t\t\n", beyond),
        ("scale\t481\t\t1\t\t\n", beyond),
        ("scale\t0\t\t1\t\t\n", beyond),
    ] {
        let refused = read(bytes.as_bytes()).expect_err(bytes);
        assert_eq!(refused.to_string(), said, "{bytes:?}");
    }
    assert!(read(b"scale\t4294967416\t\t1\t\t\n").is_err());
}

/// Verifies: REQ-DISPLAY-10. Technique: syntax, boundary. Oracle: specification.
#[test]
fn preferences_out_of_their_rules_are_refused_with_why() {
    let cases = [
        (
            "monitor\t\t1\t\t\n",
            "line 1 of the monitor preferences: a line where a scale or a primary begins",
        ),
        (
            "scale\t150\t\t1\t\n",
            "line 1 of the monitor preferences: a line of another number of fields",
        ),
        (
            "scale\t100\t\t1\t\t\n",
            "line 1 of the monitor preferences: a scale not from 120 to 480 120ths",
        ),
        (
            "scale\t481\t\t1\t\t\n",
            "line 1 of the monitor preferences: a scale not from 120 to 480 120ths",
        ),
        (
            "scale\t150\t\t1\t\t\nscale\t120\t\t1\t\t\n",
            "the preferences remember the scale of 0x0001 twice",
        ),
        (
            "scale\t150\t\t1\t\tDP-1\n",
            "the preferences remember the scale of 0x0001 on DP-1 by a connector its EDID makes needless",
        ),
        (
            "primary\t0\nmonitor\t\t1\t\t\nprimary\t0\nmonitor\t\t1\t\t\n",
            "the preferences remember the primary of 0x0001 twice",
        ),
        (
            "primary\t1\nmonitor\t\t1\t\t\n",
            "the primary of 0x0001 is monitor 1, which the set does not have",
        ),
        (
            "primary\t0\nmonitor\t\t2\t\t\nmonitor\t\t1\t\t\n",
            "the monitors of the set at line 1 are out of their order or one is named twice",
        ),
        (
            "primary\t0\t1\n",
            "line 1 of the monitor preferences: a line of another number of fields",
        ),
        (
            "primary\t0\nmonitor\t\t1\t\n",
            "line 2 of the monitor preferences: a line of another number of fields",
        ),
        (
            "primary\t0\nmonitor\t\t1\t\t\nscale\t150\t\t1\t\t\n",
            "line 3 of the monitor preferences: a line where a scale or a primary begins",
        ),
    ];
    for (bytes, said) in cases {
        let refused = read(bytes.as_bytes()).expect_err(bytes);
        assert_eq!(refused.to_string(), said, "{bytes:?}");
    }
    let scales = (0..=MOST_REMEMBERED)
        .map(|product| format!("scale\t120\t\t{product}\t\t\n"))
        .collect::<Vec<_>>()
        .concat();
    let primaries = (0..=MOST_REMEMBERED)
        .map(|product| format!("primary\t0\nmonitor\t\t{product}\t\t\n"))
        .collect::<Vec<_>>()
        .concat();
    for many in [scales, primaries] {
        assert_eq!(
            read(many.as_bytes()).expect_err("too many").to_string(),
            format!(
                "the preferences remember {} entries in one list, more than {MOST_REMEMBERED}",
                MOST_REMEMBERED + 1
            )
        );
    }
    // A monitor without EDID is remembered by its connector.
    let bare = "scale\t240\t\t\t\tHDMI-A-1\n";
    let read = read(bare.as_bytes()).expect("a bare monitor's scale");
    assert_eq!(read.scale_of(&bare_monitor()), Some(scale(240)));
    assert_eq!(read.write(), bare.as_bytes());
}

/// The key of a monitor without EDID on `HDMI-A-1`.
fn bare_monitor() -> Key {
    Key::of(None, None, None, Some("HDMI-A-1"))
}

/// Verifies: REQ-DISPLAY-3, REQ-DISPLAY-2. Technique: scenario. Oracle: specification.
#[test]
fn the_dock_on_another_port_keeps_the_person_s_primary() {
    let mut preferences = Preferences::default();
    let (pair, _) = recognised(&[panel(), desk("DP-5", 7, None), desk("DP-6", 7, None)]);
    let second = pair.set.position(&pair.keys[2]).expect("in the set");
    preferences.remember_primary(pair.set.clone(), second);
    let (moved, _) = recognised(&[panel(), desk("DP-7", 7, None), desk("DP-8", 7, None)]);
    let now = moved.set.position(&moved.keys[2]).expect("in the set");
    assert_eq!(preferences.primary_of(&moved.set), Some(now));
    // Chosen anew on the other port: one desk, one primary, on either port.
    let first = moved.set.position(&moved.keys[1]).expect("in the set");
    preferences.remember_primary(moved.set.clone(), first);
    assert_eq!(preferences.primary_of(&moved.set), Some(first));
    let was_first = pair.set.position(&pair.keys[1]).expect("in the set");
    assert_eq!(preferences.primary_of(&pair.set), Some(was_first));
    let read = read(&preferences.write()).expect("read");
    assert_eq!(read, preferences);
    assert!(preferences.write().starts_with(b"primary\t"));
}

/// Verifies: REQ-DISPLAY-10. Technique: state-transition. Oracle: specification.
#[test]
fn what_a_person_uses_is_the_last_let_go() {
    let mut preferences = Preferences::default();
    let (home, _) = recognised(&[panel(), desk("DP-5", 1, Some("A"))]);
    preferences.remember_scale(&home.keys[1], scale(150));
    preferences.remember_primary(home.set.clone(), 1);
    // Many sets and monitors after it, the home desk used all along.
    for product in 100..100 + u16::try_from(MOST_REMEMBERED).expect("small") {
        let (one, _) = recognised(&[desk("DP-1", product, None)]);
        preferences.remember_scale(&one.keys[0], scale(120));
        preferences.remember_primary(one.set, 0);
        preferences.used(&home.set);
    }
    assert_eq!(preferences.scale_of(&home.keys[1]), Some(scale(150)));
    assert_eq!(preferences.primary_of(&home.set), Some(1));
    // At the dock on another port, the same; a set of nothing remembered
    // changes nothing.
    let (moved, _) = recognised(&[panel(), desk("DP-9", 1, Some("A"))]);
    let before = preferences.clone();
    preferences.used(&moved.set);
    assert_eq!(preferences, before);
    let (unknown, _) = recognised(&[desk("HDMI-A-1", 9, None)]);
    preferences.used(&unknown.set);
    assert_eq!(preferences, before);
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-DISPLAY-10. Technique: property, round trip. Oracle: relation.
    #[test]
    fn any_preferences_written_are_read_back_as_themselves(
        chosen in prop::collection::vec(
            (any_set(), 120_u32..=480, any::<prop::sample::Index>(), any::<bool>()),
            0..8,
        ),
    ) {
        let mut preferences = Preferences::default();
        for (set, scale_chosen, primary, used) in chosen {
            preferences.remember_scale(&set.keys()[0], scale(scale_chosen));
            preferences.remember_primary(set.clone(), primary.index(set.len()));
            if used {
                preferences.used(&set);
            }
        }
        let written = preferences.write();
        let read = read(&written).expect("what is written reads");
        assert_eq!(&read, &preferences);
        assert_eq!(read.write(), written);
    }
}
