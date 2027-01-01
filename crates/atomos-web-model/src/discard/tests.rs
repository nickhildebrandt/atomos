// SPDX-License-Identifier: Apache-2.0

//! The freezing and discarding policy, by a test's clock.

use std::collections::BTreeMap;

use super::{Action, Activity, FREEZE_AFTER, Pressure, decide};
use crate::moment::Moment;
use crate::session::{Kind, Life, Session, TabId};

fn at(seconds: i64) -> Moment {
    Moment::from_seconds(seconds).unwrap()
}

/// A window of a visible tab and `background` tabs behind it, each seen
/// at the second its index says.
fn session(background: usize) -> (Session, TabId, Vec<TabId>) {
    let mut session = Session::new();
    let window = session.open_window(Kind::Kept);
    let visible = session.open_tab(window, None, at(0)).unwrap();
    let tabs = (0..background)
        .map(|index| {
            session
                .open_tab(window, None, at(i64::try_from(index).unwrap()))
                .unwrap()
        })
        .collect();
    (session, visible, tabs)
}

#[test]
fn a_tab_unseen_for_five_minutes_is_frozen_and_the_visible_one_never() {
    let (session, _, tabs) = session(2);
    let none = BTreeMap::new();
    assert_eq!(
        decide(&session, &none, Pressure::None, at(0).plus(FREEZE_AFTER)),
        [(tabs[0], Action::Freeze)]
    );
    assert_eq!(
        decide(&session, &none, Pressure::None, at(1).plus(FREEZE_AFTER)),
        [(tabs[0], Action::Freeze), (tabs[1], Action::Freeze)]
    );
    assert_eq!(decide(&session, &none, Pressure::None, at(0)), []);
}

#[test]
fn moderate_pressure_discards_the_tab_seen_longest_ago_and_critical_every_one() {
    let (mut session, _, tabs) = session(3);
    session.set_life(tabs[1], Life::Frozen).unwrap();
    let none = BTreeMap::new();
    assert_eq!(
        decide(&session, &none, Pressure::Moderate, at(3)),
        [(tabs[0], Action::Discard)]
    );
    assert_eq!(
        decide(&session, &none, Pressure::Critical, at(3)),
        [
            (tabs[0], Action::Discard),
            (tabs[1], Action::Discard),
            (tabs[2], Action::Discard)
        ]
    );
    // A frozen tab is not frozen again; a discarded or unloaded one is
    // neither frozen nor discarded.
    session.set_life(tabs[0], Life::Discarded).unwrap();
    session.set_life(tabs[2], Life::Unloaded).unwrap();
    assert_eq!(decide(&session, &none, Pressure::None, at(1000)), []);
}

#[test]
fn pinned_tabs_go_last() {
    let (mut session, _, tabs) = session(2);
    session.pin(tabs[0], true).unwrap();
    let none = BTreeMap::new();
    assert_eq!(
        decide(&session, &none, Pressure::Critical, at(3)),
        [(tabs[1], Action::Discard), (tabs[0], Action::Discard)]
    );
}

#[test]
fn a_tab_playing_recording_in_picture_in_picture_or_with_an_unsent_form_stays() {
    let (session, _, tabs) = session(5);
    let activities: BTreeMap<TabId, Activity> = [
        (
            tabs[0],
            Activity {
                audible: true,
                ..Activity::default()
            },
        ),
        (
            tabs[1],
            Activity {
                capturing: true,
                ..Activity::default()
            },
        ),
        (
            tabs[2],
            Activity {
                picture_in_picture: true,
                ..Activity::default()
            },
        ),
        (
            tabs[3],
            Activity {
                unsent_form: true,
                ..Activity::default()
            },
        ),
        (tabs[4], Activity::default()),
    ]
    .into_iter()
    .collect();
    assert!(!Activity::default().protects());
    assert_eq!(
        decide(&session, &activities, Pressure::Critical, at(1000)),
        [(tabs[4], Action::Discard)]
    );
}
