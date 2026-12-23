// SPDX-License-Identifier: GPL-3.0-or-later

//! The engine's promises over any input: any sequence of the protocol's
//! events keeps the desktop within its bounds and applies nothing before
//! `done`; any launcher update keeps its values in range, and a sender
//! leaving the bus drops exactly the entries it last updated; every month's
//! grid is six whole weeks of days in a row around it; any list a provider
//! sends is read within its bounds or refused whole, and a count's time
//! never runs backwards.

use atomos_shell_model::calendar;
use atomos_shell_model::desktop::{APP_ID_BYTES, Area, Client, Event, TITLE_BYTES, WINDOWS};
use atomos_shell_model::launcher::{COUNT, Entry, Launchers, Value};
use atomos_shell_model::provided::{self, Action, ITEMS, Item, Time};
use atomos_shell_model::{Date, Weekday};
use proptest::prelude::*;

fn event() -> impl Strategy<Value = Event> {
    prop_oneof![
        (0_u32..8, ".{0,4}", ".{0,4}", 0_u32..4).prop_map(|(window, app_id, title, workspace)| {
            Event::Window {
                window,
                app_id,
                title,
                workspace,
            }
        }),
        (0_u32..8).prop_map(|window| Event::WindowClosed { window }),
        (0_u32..8).prop_map(|window| Event::Focus { window }),
        (0_u32..3).prop_map(|shown| Event::Overview { shown }),
        (0_u32..5, 0_u32..5).prop_map(|(count, active)| Event::Workspaces { count, active }),
        (0_u32..8, -3_i32..3, -3_i32..3, -2_i32..4, -2_i32..4).prop_map(
            |(window, x, y, width, height)| Event::Slot {
                window,
                area: Area {
                    x,
                    y,
                    width,
                    height,
                },
            }
        ),
        (proptest::collection::vec(any::<u8>(), 0..20), 0_u32..6)
            .prop_map(|(windows, chosen)| Event::Switcher { windows, chosen }),
    ]
}

proptest! {
    #[test]
    fn any_events_keep_the_desktop_in_bounds(
        groups in proptest::collection::vec(proptest::collection::vec(event(), 0..12), 0..12)
    ) {
        let mut client = Client::new();
        for group in groups {
            let before = client.desktop().clone();
            let mut refused = false;
            for event in group {
                refused |= client.receive(event).is_err();
            }
            // Nothing heard is applied before done.
            prop_assert_eq!(client.desktop(), &before);
            let changes = client.done();
            prop_assert_eq!(changes.any(), client.desktop() != &before);
            prop_assert!(!refused || client.pending() == 0);
            let desktop = client.desktop();
            prop_assert!(desktop.windows().len() <= WINDOWS);
            prop_assert!(!desktop.windows().contains_key(&0));
            for window in desktop.windows().values() {
                prop_assert!(window.app_id.len() <= APP_ID_BYTES);
                prop_assert!(window.title.len() <= TITLE_BYTES);
            }
            for (window, area) in desktop.slots() {
                prop_assert!(desktop.windows().contains_key(window));
                prop_assert!(area.width > 0 && area.height > 0);
            }
            if let Some(chosen) = desktop.chosen() {
                prop_assert!(chosen < desktop.switcher().len());
            }
            if let Some(focus) = desktop.focus() {
                prop_assert!(desktop.windows().contains_key(&focus));
            }
        }
    }

    #[test]
    fn any_update_keeps_the_entries_in_range(
        sender in "(:1\\.[0-9]{1,3})?",
        uri in "(application://)?[a-z/]{0,6}(\\.desktop)?",
        progress in any::<f64>(),
        count in any::<i64>(),
        flags in any::<(bool, bool, bool)>(),
    ) {
        let mut launchers = Launchers::new();
        let result = launchers.update(&sender, &uri, &[
            ("progress", Value::Double(progress)),
            ("progress-visible", Value::Boolean(flags.0)),
            ("count", Value::Integer(count)),
            ("count-visible", Value::Boolean(flags.1)),
            ("urgent", Value::Boolean(flags.2)),
        ]);
        match result {
            Ok(id) => {
                let entry = launchers.entry(&id);
                if let Some(progress) = entry.progress() {
                    prop_assert!((0.0..=1.0).contains(&progress));
                }
                if let Some(count) = entry.count() {
                    prop_assert!((0..=COUNT).contains(&count));
                }
                prop_assert!(!progress.is_nan());
                prop_assert_eq!(launchers.sender(&id), Some(sender.as_str()));
            }
            Err(_) => prop_assert!(launchers.is_empty()),
        }
    }

    #[test]
    fn a_sender_leaving_drops_exactly_the_entries_it_last_updated(
        updates in proptest::collection::vec((0_u8..4, 0_u8..6), 0..24),
        leaving in 0_u8..5,
    ) {
        let mut launchers = Launchers::new();
        for (sender, app) in &updates {
            let updated = launchers.update(
                &format!(":1.{sender}"),
                &format!("application://{app}.desktop"),
                &[("urgent", Value::Boolean(true))],
            );
            prop_assert!(updated.is_ok(), "{:?}", updated);
        }
        let before = launchers.clone();
        let leaving = format!(":1.{leaving}");
        let gone = launchers.vanished(&leaving);
        for app in 0..6 {
            let id = format!("{app}.desktop");
            let owner = before.sender(&id);
            prop_assert_eq!(gone.contains(&id), owner == Some(leaving.as_str()));
            prop_assert_eq!(launchers.sender(&id), owner.filter(|owner| *owner != leaving));
            prop_assert_eq!(launchers.entry(&id), if gone.contains(&id) {
                Entry::default()
            } else {
                before.entry(&id)
            });
        }
        prop_assert_eq!(launchers.len() + gone.len(), before.len());
    }

    #[test]
    fn every_grid_is_six_weeks_in_a_row_around_its_month(
        year in 1_i16..9000,
        month in 1_i8..=12,
        start in 0_i64..7,
    ) {
        let shown = Date::new(year, month, 1).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let start = Weekday::Sunday.wrapping_add(start);
        let grid = calendar::month(shown, start, shown, &[]);
        prop_assert_eq!(grid.days.len(), 42);
        prop_assert_eq!(grid.days[0].date.weekday(), start);
        prop_assert!(grid.days[0].date < shown);
        prop_assert!(grid.days[41].date > shown.last_of_month());
        for pair in grid.days.windows(2) {
            prop_assert_eq!(pair[0].date.tomorrow().ok(), Some(pair[1].date));
        }
        prop_assert_eq!(grid.days.iter().filter(|day| day.today).count(), 1);
        prop_assert!(grid.weeks.iter().all(|week| (1..=53).contains(week)));
    }

    #[test]
    fn any_list_a_provider_sends_is_read_within_its_bounds_or_refused_whole(
        list in proptest::collection::vec(
            proptest::collection::vec((key(), provided_value()), 0..8),
            0..20,
        )
    ) {
        if let Ok(items) = provided::read(&list) {
            prop_assert!(items.len() <= ITEMS);
            prop_assert_eq!(items.len(), list.len());
            for (item, entries) in items.iter().zip(&list) {
                prop_assert!(!item.id.is_empty());
                // An item's colour is the one its last `colour` said, by its
                // word; none where it said none.
                let said = entries.iter().rev().find_map(|(key, value)| match value {
                    provided::Value::Text(word) if key == "colour" => Some(word.as_str()),
                    _ => None,
                });
                prop_assert_eq!(item.colour.map(atomos_label_colour::Colour::word), said);
                for action in item.buttons.iter().map(|button| &button.action).chain(item.action.as_ref()) {
                    let read = Action::read(&action.detailed());
                    prop_assert_eq!(read.as_ref(), Ok(action));
                }
            }
        }
    }

    #[test]
    fn a_running_count_never_runs_backwards_and_a_countdown_never_up(
        moment in -1_000_000_000_000_i64..1_000_000_000_000,
        earlier in 0_i64..100_000_000_000,
        later in 0_i64..100_000_000_000,
    ) {
        let (first, second) = (earlier.min(later), earlier.max(later));
        for (time, rising) in [(Time::CountsUpFrom(moment), true), (Time::CountsDownTo(moment), false)] {
            let item = Item { id: "a".to_owned(), time: Some(time), ..Item::default() };
            let (before, after) = (item.counted(first), item.counted(second));
            prop_assert!(before.is_some() && after.is_some());
            if rising {
                prop_assert!(before <= after);
            } else {
                prop_assert!(before >= after);
            }
        }
    }
}

/// A key of an item, of a description, or of none.
fn key() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("id"),
        Just("title"),
        Just("subtitle"),
        Just("icon"),
        Just("counts-down-to"),
        Just("counts-up-from"),
        Just("stands-at"),
        Just("zone"),
        Just("at"),
        Just("colour"),
        Just("urgent"),
        Just("action"),
        Just("buttons"),
        Just("other"),
    ]
    .prop_map(str::to_owned)
}

/// A value of any of the types an item's dictionary holds.
fn provided_value() -> impl Strategy<Value = provided::Value> {
    prop_oneof![
        prop_oneof![
            ".{0,6}".prop_map(String::from),
            Just("app.pause-timer::t1".to_owned()),
            Just("Europe/Berlin".to_owned()),
            Just("teal".to_owned()),
        ]
        .prop_map(provided::Value::Text),
        any::<i64>().prop_map(provided::Value::Integer),
        any::<bool>().prop_map(provided::Value::Boolean),
        proptest::collection::vec(
            (
                ".{0,4}",
                prop_oneof![
                    Just("app.stop-alarm::a".to_owned()),
                    ".{0,6}".prop_map(String::from)
                ]
            ),
            0..5
        )
        .prop_map(provided::Value::Pairs),
        Just(provided::Value::Other),
    ]
}
