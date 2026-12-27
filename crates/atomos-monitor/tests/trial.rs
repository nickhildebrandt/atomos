// SPDX-License-Identifier: GPL-3.0-or-later

//! A change made by hand, kept once confirmed and taken back otherwise.

mod common;

use atomos_monitor::configuration::Parted;
use atomos_monitor::layout::Layouts;
use atomos_monitor::preference::Preferences;
use atomos_monitor::trial::{CONFIRMATION, Ending, Then, Trial};

use common::{desk, panel, recognised, scale};

/// A change asked for the laptop at the desk: its own layout, the panel at
/// 1.5 and the monitor the primary.
fn asked() -> (atomos_monitor::set::Set, Parted) {
    let (at_desk, facts) = recognised(&[panel(), desk("DP-1", 1, Some("A"))]);
    let layout = Layouts::default()
        .choose(&at_desk.set, &facts, &[])
        .expect("a layout")
        .layout;
    let laptop = at_desk.set.position(&at_desk.keys[0]).expect("in the set");
    let monitor = at_desk.set.position(&at_desk.keys[1]).expect("in the set");
    (
        at_desk.set,
        Parted {
            layout,
            scales: vec![(laptop, scale(180)), (monitor, scale(120))],
            primary: monitor,
        },
    )
}

/// Verifies: REQ-DISPLAY-8. Technique: state-transition. Oracle: specification.
#[test]
fn a_change_by_hand_is_kept_only_once_confirmed() {
    let (set, parted) = asked();
    let trial = Trial::begin(
        set.clone(),
        parted.clone(),
        "the configuration before",
        1_000,
    );
    assert_eq!(trial.set(), &set);
    assert_eq!(trial.asked(), &parted);
    assert_eq!(trial.previous(), &"the configuration before");
    assert_eq!(trial.deadline(), 1_000 + CONFIRMATION);
    assert!(!trial.expired(CONFIRMATION));
    assert!(trial.expired(1_000 + CONFIRMATION));
    assert_eq!(
        trial.clone().end(Ending::Confirmed),
        Then::Keep {
            set: set.clone(),
            asked: parted
        }
    );
    // No other ending hands back what was asked: nothing of it can be
    // remembered.
    assert_eq!(
        trial.clone().end(Ending::Expired),
        Then::Restore("the configuration before")
    );
    assert_eq!(
        trial.clone().end(Ending::Refused),
        Then::Restore("the configuration before")
    );
    assert_eq!(trial.end(Ending::Departed), Then::Abandon);
}

/// Verifies: REQ-DISPLAY-8, REQ-DISPLAY-3. Technique: state-transition. Oracle: specification.
#[test]
fn what_a_confirmed_change_keeps_is_the_machine_s_layout_and_the_person_s_scales_and_primary() {
    let (set, parted) = asked();
    let (mut layouts, mut preferences) = (Layouts::default(), Preferences::default());
    let Then::Keep { set: kept, asked } =
        Trial::begin(set.clone(), parted.clone(), (), 0).end(Ending::Confirmed)
    else {
        panic!("a confirmed trial is kept");
    };
    asked.remember(&kept, &mut layouts, &mut preferences);
    assert_eq!(layouts.remembered().len(), 1);
    assert_eq!(
        (
            &layouts.remembered()[0].set,
            &layouts.remembered()[0].layout
        ),
        (&set, &parted.layout)
    );
    for (place, chosen) in &parted.scales {
        assert_eq!(preferences.scale_of(&set.keys()[*place]), Some(*chosen));
    }
    assert_eq!(preferences.primary_of(&set), Some(parted.primary));
    // A scale for a place the set does not have is passed over.
    let primary = parted.primary;
    let stray = Parted {
        scales: vec![(7, scale(150))],
        ..parted
    };
    let mut others = Preferences::default();
    stray.remember(&set, &mut layouts, &mut others);
    assert!(set.keys().iter().all(|key| others.scale_of(key).is_none()));
    assert_eq!(others.primary_of(&set), Some(primary));
}

/// Verifies: REQ-DISPLAY-8. Technique: boundary. Oracle: specification.
#[test]
fn a_trial_begun_at_the_clock_s_end_never_wraps_into_the_past() {
    let (set, parted) = asked();
    let trial = Trial::begin(set, parted, (), i64::MAX - 5);
    assert_eq!(trial.deadline(), i64::MAX);
    assert!(!trial.expired(i64::MAX - 1));
}
