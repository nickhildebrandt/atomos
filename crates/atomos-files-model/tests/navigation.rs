// SPDX-License-Identifier: GPL-3.0-or-later

//! A tab's history (GNOME Files' Back and Forward, the rulebook's R23.3
//! keeping it with a closed tab). It is held to a browser's history as a
//! list of places with a cursor -- going somewhere lets go of what was
//! after the cursor, and of the oldest place where
//! [`MOST_PLACES_WALKED`] are kept -- by a reference model over every
//! sequence of steps, and at its bound by boundary values. (The closed
//! tabs' store is the kit's, `atomos_desktop_kit::tabs`, tested there.)

use std::path::PathBuf;

use atomos_files_model::location::Location;
use atomos_files_model::navigation::{MOST_PLACES_WALKED, Navigation};
use proptest::prelude::*;

/// The folder `name` below `/home/ann`.
fn folder(name: &str) -> Location {
    Location::Folder(PathBuf::from("/home/ann").join(name))
}

#[test]
fn a_new_history_shows_its_place_with_nothing_before_or_after_it() {
    let navigation = Navigation::new(Location::Recent);
    assert_eq!(navigation.place(), &Location::Recent);
    assert!(!navigation.can_go_back());
    assert!(!navigation.can_go_forward());
}

/// State transitions, each of the four from the states they lead to.
#[test]
fn back_and_forward_walk_the_places_gone_to_and_going_on_lets_go_of_what_was_ahead() {
    let mut navigation = Navigation::new(folder("a"));
    navigation.go(folder("b"));
    navigation.go(folder("c"));
    assert_eq!(navigation.place(), &folder("c"));
    assert!(navigation.can_go_back() && !navigation.can_go_forward());

    assert!(navigation.back());
    assert_eq!(navigation.place(), &folder("b"));
    assert!(navigation.back());
    assert_eq!(navigation.place(), &folder("a"));
    assert!(!navigation.back(), "nothing is before the first place");
    assert_eq!(navigation.place(), &folder("a"));
    assert!(!navigation.can_go_back() && navigation.can_go_forward());

    assert!(navigation.forward());
    assert_eq!(navigation.place(), &folder("b"));
    navigation.go(Location::Trash);
    assert!(!navigation.can_go_forward(), "c was let go");
    assert!(!navigation.forward());
    assert_eq!(navigation.place(), &Location::Trash);
    assert!(navigation.back());
    assert_eq!(navigation.place(), &folder("b"));
}

/// Boundary values: one below, at and one above the bound, the oldest
/// place let go; Back walks to the oldest kept and Forward back again.
#[test]
fn a_history_keeps_the_newest_places_up_to_its_bound() {
    for count in [
        MOST_PLACES_WALKED - 1,
        MOST_PLACES_WALKED,
        MOST_PLACES_WALKED + 1,
    ] {
        let mut navigation = Navigation::new(folder("0"));
        for index in 1..=count {
            navigation.go(folder(&index.to_string()));
        }
        let mut walked = 0;
        while navigation.back() {
            walked += 1;
        }
        let kept = count.min(MOST_PLACES_WALKED);
        assert_eq!(walked, kept, "{count} gone to");
        assert_eq!(
            navigation.place(),
            &folder(&(count - kept).to_string()),
            "{count} gone to: the oldest kept"
        );
        let mut ahead = 0;
        while navigation.forward() {
            ahead += 1;
        }
        assert_eq!(ahead, kept, "{count} gone to: forward again");
        assert_eq!(navigation.place(), &folder(&count.to_string()));
    }
}

/// A transition of a tab's history: a step a person takes in it.
#[derive(Debug, Clone)]
enum Transition {
    /// Goes to a place.
    Go(Location),
    /// Back.
    Back,
    /// Forward.
    Forward,
}

/// A place of a few, so that places repeat.
fn a_place() -> impl Strategy<Value = Location> {
    prop_oneof![
        Just(Location::Recent),
        Just(Location::Starred),
        Just(Location::Trash),
        (0..4_u8).prop_map(|index| folder(&index.to_string())),
    ]
}

/// A step: going somewhere four times as often as Back or Forward, so
/// that a walk of a hundred steps or more passes the bound.
fn a_transition() -> impl Strategy<Value = Transition> {
    prop_oneof![
        4 => a_place().prop_map(Transition::Go),
        1 => Just(Transition::Back),
        1 => Just(Transition::Forward),
    ]
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Property, by a reference model: a browser's history is a list of
    /// places and a cursor; going somewhere truncates the list after the
    /// cursor and appends, letting the first go where the list would hold
    /// more than the place and [`MOST_PLACES_WALKED`] others; Back and
    /// Forward move the cursor where they can; at the end Back walks to the
    /// list's first place and no further. Long enough, and going somewhere
    /// often enough, to cross the bound.
    #[test]
    fn a_history_is_a_list_of_places_and_a_cursor(start in a_place(), steps in prop::collection::vec(a_transition(), 0..200)) {
        let mut navigation = Navigation::new(start.clone());
        let mut list = vec![start];
        let mut cursor = 0_usize;
        for step in steps {
            match step {
                Transition::Go(place) => {
                    navigation.go(place.clone());
                    list.truncate(cursor + 1);
                    list.push(place);
                    cursor += 1;
                    if list.len() > MOST_PLACES_WALKED + 1 {
                        list.remove(0);
                        cursor -= 1;
                    }
                }
                Transition::Back => {
                    prop_assert_eq!(navigation.back(), cursor > 0);
                    cursor = cursor.saturating_sub(1);
                }
                Transition::Forward => {
                    let ahead = cursor + 1 < list.len();
                    prop_assert_eq!(navigation.forward(), ahead);
                    if ahead {
                        cursor += 1;
                    }
                }
            }
            prop_assert_eq!(navigation.place(), &list[cursor]);
            prop_assert_eq!(navigation.can_go_back(), cursor > 0);
            prop_assert_eq!(navigation.can_go_forward(), cursor + 1 < list.len());
        }
        // Back to the oldest place kept, the list's first, and no further.
        while cursor > 0 {
            prop_assert!(navigation.back());
            cursor -= 1;
            prop_assert_eq!(navigation.place(), &list[cursor]);
        }
        prop_assert!(!navigation.back());
    }
}
