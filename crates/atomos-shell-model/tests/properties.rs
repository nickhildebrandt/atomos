// SPDX-License-Identifier: GPL-3.0-or-later

//! The engine's promises over any input: any sequence of the protocol's
//! events keeps the desktop within its bounds and applies nothing before
//! `done`; any launcher update keeps its values in range, and a sender
//! leaving the bus drops exactly the entries it last updated; every month's
//! grid is six whole weeks of days in a row around it; any list a provider
//! sends is read within its bounds or refused whole, and a count's time
//! never runs backwards; the quick settings' grid holds every item shown
//! once, in the menu's order, within its columns, the brightness slider
//! asks back what the settings daemon shows without moving the panel, and
//! the volume's icon rises with its level as a scroll moves it within its
//! range.

use atomos_settingsd::backlight::{Backlight, Kind, STEPS, Scale};
use atomos_shell_model::calendar;
use atomos_shell_model::desktop::{APP_ID_BYTES, Area, Client, Event, TITLE_BYTES, WINDOWS};
use atomos_shell_model::launcher::{COUNT, Entry, Launchers, Value};
use atomos_shell_model::provided::{self, Action, ITEMS, Item, Time};
use atomos_shell_model::quick_settings::{self, COLUMNS, Direction, Span, level_icon};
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

proptest! {
    #[test]
    fn the_grid_holds_every_item_shown_once_in_order_within_its_columns(
        shown in proptest::collection::vec(
            proptest::sample::select(quick_settings::Item::ALL.to_vec()),
            0..8,
        ),
    ) {
        // Requirement: M22.12, gnome-shell's grid. Technique: property.
        // Oracle: QuickSettingsLayout._getRows -- the items in the menu's
        // order, each once; no row wider than the grid; a whole-width item
        // alone; a row ended only where the next item does not fit it.
        let rows = quick_settings::rows(&shown);
        let mut expected = shown.clone();
        expected.sort_unstable();
        expected.dedup();
        prop_assert_eq!(rows.concat(), expected);
        for (index, row) in rows.iter().enumerate() {
            let taken: u8 = row.iter().map(|item| item.span().columns()).sum();
            prop_assert!(taken <= COLUMNS);
            if row.iter().any(|item| item.span() == Span::Whole) {
                prop_assert_eq!(row.len(), 1);
            }
            if let Some(next) = rows.get(index + 1) {
                prop_assert!(taken + next[0].span().columns() > COLUMNS);
            }
        }
    }

    #[test]
    fn a_brightness_shown_is_asked_back_without_moving_the_panel(
        kind in prop_oneof![Just(Kind::Firmware), Just(Kind::Platform), Just(Kind::Raw)],
        scale in prop_oneof![Just(Scale::Linear), Just(Scale::NonLinear), Just(Scale::Unknown)],
        max in 1_u32..200_000,
        dragged in 0_u8..=100,
        steps in 0_u32..(2 * STEPS),
    ) {
        // Requirement: decision 0215, the slider written as the person
        // drags and stepped by the daemon's twenty steps. Technique:
        // property. Oracle: the settings daemon's own mapping
        // (backlight.rs): the percent it publishes for the level a drag or
        // a step reached, shown on the slider and asked back, is the same
        // percent and takes the panel to the same level -- the slider
        // drifts neither the value nor the light.
        // A range with no step above its floor is no backlight: rejected,
        // as prop_assume! rejects.
        let Some(backlight) = Backlight::new("panel", kind, max, scale) else {
            return Err(TestCaseError::reject("a range with no step above its floor"));
        };
        let mut reached = vec![backlight.level(dragged)];
        let mut level = backlight.floor();
        for _ in 0..steps {
            level = backlight.step_up(level);
            reached.push(level);
        }
        for level in reached {
            let shown = backlight.percent(level);
            let asked = quick_settings::written(f64::from(shown));
            prop_assert_eq!(asked, shown);
            prop_assert_eq!(quick_settings::percent(i32::from(shown)), Some(shown));
            prop_assert_eq!(backlight.percent(backlight.level(asked)), shown);
        }
    }

    #[test]
    fn the_volume_s_icon_rises_with_its_level_and_a_scroll_keeps_its_range(
        level in 0_u8..=100,
        other in 0_u8..=100,
        steps in -60_i32..=60,
    ) {
        // Requirement: M22.12, the volume shown and scrolled as GNOME does.
        // Technique: property. Oracle: StreamSlider.getIcon -- a louder
        // level never a quieter icon, muted the quietest --, slider.js's
        // scroll -- SLIDER_SCROLL_STEP a step, within the range.
        let (low, high) = (level.min(other), level.max(other));
        for direction in Direction::ALL {
            let rank = |volume, muted| loudness(level_icon(direction, volume, muted));
            prop_assert!(rank(low, false) <= rank(high, false));
            prop_assert_eq!(rank(level, true), 0);
            prop_assert_eq!(rank(level, false) == 0, level == 0);
        }
        let reached = quick_settings::scrolled(level, f64::from(steps));
        let expected = (i32::from(level) - 2 * steps).clamp(0, 100);
        prop_assert_eq!(i32::from(reached), expected);
    }
}

/// How loud a level's icon says it is, from 0 for muted to 3 for high.
fn loudness(icon: &str) -> usize {
    ["-muted-", "-low-", "-medium-", "-high-"]
        .iter()
        .position(|word| icon.contains(word))
        .unwrap_or_else(|| panic!("{icon} is no level's icon"))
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
