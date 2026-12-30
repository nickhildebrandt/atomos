// SPDX-License-Identifier: GPL-3.0-or-later

//! A change made by hand, kept once confirmed and taken back otherwise.

mod common;

use atomos_monitor::layout::{Layout, Layouts, Source, Whose};
use atomos_monitor::trial::{CONFIRMATION, Ending, Then, Trial};

use common::{desk, own, panel, recognised, scale};

/// A change asked for the laptop at the desk: the panel at 1.5 and the
/// monitor the primary.
fn asked() -> (atomos_monitor::set::Set, Layout) {
    let (at_desk, facts) = recognised(&[panel(), desk("DP-1", 1, Some("A"))]);
    let layout = own(&Layouts::default())
        .choose(&at_desk.set, &facts, &[])
        .expect("a layout")
        .layout;
    let monitor = at_desk.set.position(&at_desk.keys[1]).expect("in the set");
    let mut shown = layout.shown().to_vec();
    shown[0].scale = scale(180);
    let asked = Layout::of(shown, layout.arrangement().clone())
        .expect("a layout")
        .with_primary(monitor)
        .expect("shown");
    (at_desk.set, asked)
}

/// Verifies: REQ-DISPLAY-8. Technique: state-transition. Oracle: specification.
#[test]
fn a_change_by_hand_is_kept_only_once_confirmed() {
    let (set, asked_for) = asked();
    let trial = Trial::begin(
        set.clone(),
        asked_for.clone(),
        "the configuration before",
        1_000,
    );
    assert_eq!(trial.set(), &set);
    assert_eq!(trial.asked(), &asked_for);
    assert_eq!(trial.previous(), &"the configuration before");
    assert_eq!(trial.deadline(), 1_000 + CONFIRMATION);
    assert!(!trial.expired(CONFIRMATION));
    assert!(trial.expired(1_000 + CONFIRMATION));
    assert_eq!(
        trial.clone().end(Ending::Confirmed),
        Then::Keep {
            set: set.clone(),
            asked: asked_for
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
fn a_confirmed_change_is_the_person_s_own_and_the_machine_s_last() {
    let (set, asked_for) = asked();
    let (at_desk, facts) = recognised(&[panel(), desk("DP-1", 1, Some("A"))]);
    // The person met the set as the machine last showed it: the machine's,
    // not yet theirs.
    let mut machine = Layouts::default();
    let mut person = Layouts::default();
    machine.remember(set.clone(), asked_for.clone());
    let known = atomos_monitor::layout::Known {
        person: &person,
        machine: &machine,
    };
    let met = known.choose(&at_desk.set, &facts, &[]).expect("a layout");
    assert_eq!(met.source, Source::Remembered(Whose::Machine));
    // Confirmed -- unchanged, as here --, it is kept as theirs, and as the
    // machine's last.
    let Then::Keep { set: kept, asked } =
        Trial::begin(set.clone(), met.layout, (), 0).end(Ending::Confirmed)
    else {
        panic!("a confirmed trial is kept");
    };
    person.remember(kept.clone(), asked.clone());
    machine.remember(kept, asked);
    assert_eq!(person.remembered().len(), 1);
    assert_eq!(
        (&person.remembered()[0].set, &person.remembered()[0].layout),
        (&set, &asked_for)
    );
    assert_eq!(machine.remembered().len(), 1);
    let known = atomos_monitor::layout::Known {
        person: &person,
        machine: &machine,
    };
    assert_eq!(
        known
            .choose(&at_desk.set, &facts, &[])
            .map(|chosen| chosen.source),
        Some(Source::Remembered(Whose::Person))
    );
}

/// Verifies: REQ-DISPLAY-8. Technique: boundary. Oracle: specification.
#[test]
fn a_trial_begun_at_the_clock_s_end_never_wraps_into_the_past() {
    let (set, asked_for) = asked();
    let trial = Trial::begin(set, asked_for, (), i64::MAX - 5);
    assert_eq!(trial.deadline(), i64::MAX);
    assert!(!trial.expired(i64::MAX - 1));
}
