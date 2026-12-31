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
//! range; any file action's declaration is read within its bounds or
//! refused, and what a menu offers of any actions for any selection keeps
//! the menu's rule, whatever order the actions came in; what an app answers
//! the shell's search with over any commands lists only those that run and
//! match, and describes and runs exactly those; and the overview's search
//! asks a provider within its own last results alone, and takes no answer
//! of a text typed over; the overview's parts keep their order and
//! gnome-shell's spaces at any size, and the dash draws the largest icons
//! that fit.

use atomos_matching::{Candidate, Pattern};
use atomos_settingsd::backlight::{Backlight, Kind, STEPS, Scale};
use atomos_shell_model::calendar;
use atomos_shell_model::commands::{self, Command};
use atomos_shell_model::desktop::{APP_ID_BYTES, Area, Client, Event, TITLE_BYTES, WINDOWS};
use atomos_shell_model::file_action::{
    self, ANY_FILE, Declared, FOLDER, FileAction, MOST_FILES, NAME_CHARACTERS, SHOWN, TYPES,
};
use atomos_shell_model::launcher::{COUNT, Entry, Heard, Identity, Launchers, Refused, Value};
use atomos_shell_model::overview;
use atomos_shell_model::provided::{self, Action, ITEMS, Item, Time};
use atomos_shell_model::quick_settings::{self, COLUMNS, Direction, Span, level_icon};
use atomos_shell_model::search::{Question, Search};
use atomos_shell_model::{Date, Weekday};
use proptest::prelude::*;

fn event() -> impl Strategy<Value = Event> {
    prop_oneof![
        (0_u32..8, ".{0,4}", ".{0,4}", 0_u32..4, 0_u32..3, 0_u32..3).prop_map(
            |(window, app_id, title, workspace, attention, program)| Event::Window {
                window,
                app_id,
                title,
                workspace,
                attention,
                program,
            }
        ),
        (0_u32..8).prop_map(|window| Event::WindowClosed { window }),
        (0_u32..8).prop_map(|window| Event::Focus { window }),
        (0_u32..4, -64_i32..320).prop_map(|(shown, progress)| Event::Overview { shown, progress }),
        (0_u32..5, 0_u32..5, 0_i32..1280).prop_map(|(count, active, position)| {
            Event::Workspaces {
                count,
                active,
                position,
            }
        }),
        (proptest::collection::vec(any::<u8>(), 0..20), 0_u32..6)
            .prop_map(|(windows, chosen)| Event::Switcher { windows, chosen }),
        (0_u32..8).prop_map(|window| Event::CloseDialog { window }),
        proptest::collection::vec(any::<u8>(), 0..24)
            .prop_map(|windows| Event::Captions { windows }),
    ]
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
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
            if let Some(chosen) = desktop.chosen() {
                prop_assert!(chosen < desktop.switcher().len());
            }
            if let Some(focus) = desktop.focus() {
                prop_assert!(desktop.windows().contains_key(&focus));
            }
            if let Some((number, window)) = desktop.close_dialog() {
                prop_assert_eq!(desktop.windows().get(&number), Some(window));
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
        // The sender told as the app the URI names, where it names one.
        let app = uri
            .strip_prefix("application://")
            .and_then(|id| id.strip_suffix(".desktop"))
            .unwrap_or("org.example.Other")
            .to_owned();
        let heard = launchers.heard(&sender, &uri, &[
            ("progress", Value::Double(progress)),
            ("progress-visible", Value::Boolean(flags.0)),
            ("count", Value::Integer(count)),
            ("count-visible", Value::Boolean(flags.1)),
            ("urgent", Value::Boolean(flags.2)),
        ]);
        let result = match heard {
            Heard::Ask => launchers
                .told(&sender, Identity::App(app))
                .pop()
                .unwrap_or_else(|| panic!("the update waited and was not merged")),
            Heard::Merged(result) => result,
            Heard::Waiting => panic!("a first update waits"),
        };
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
        // Each sender is told as the app of its first update, and merges
        // that app's entry alone.
        let mut told_as = std::collections::BTreeMap::new();
        for (sender, app) in &updates {
            let sender = format!(":1.{sender}");
            let heard = launchers.heard(
                &sender,
                &format!("application://{app}.desktop"),
                &[("urgent", Value::Boolean(true))],
            );
            let first = *told_as.entry(sender.clone()).or_insert(*app);
            let merged = match heard {
                Heard::Ask => launchers
                    .told(&sender, Identity::App(app.to_string()))
                    .pop()
                    .unwrap_or_else(|| panic!("the update waited and was not merged")),
                Heard::Merged(merged) => merged,
                Heard::Waiting => panic!("a told sender's update waits"),
            };
            if first == *app {
                prop_assert_eq!(merged, Ok(format!("{app}.desktop")));
            } else {
                prop_assert!(
                    matches!(merged, Err(Refused::AnotherApp { .. })),
                    "{:?}",
                    merged
                );
            }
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
                prop_assert_eq!(item.colour.map(atomos_palette::Accent::word), said);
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
    #![proptest_config(atomos_testkit::properties::configuration())]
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

/// GIO's answer for the types the properties use: a type is its own, a
/// type of a media type is of its `/*`, and every file but a folder is of
/// [`ANY_FILE`].
fn is_a(content_type: &str, other: &str) -> bool {
    content_type == other
        || other
            .strip_suffix("/*")
            .is_some_and(|media| content_type.split('/').next() == Some(media))
        || (other == ANY_FILE && !content_type.starts_with("inode/"))
}

/// A key of a file action's group, or another.
fn file_action_key() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("Name"),
        Just("Icon"),
        Just("Action"),
        Just("MimeType"),
        Just("Count"),
        Just("Changes"),
        Just("Exec"),
    ]
    .prop_map(str::to_owned)
}

/// A value of any of a file action's keys, or near one.
fn file_action_value() -> impl Strategy<Value = String> {
    prop_oneof![
        ".{0,80}".prop_map(String::from),
        "[a-z]{1,4}/[a-z*]{1,4}(;[a-z]{1,4}/[a-z*]{1,4}){0,40};?".prop_map(String::from),
        "[0-9]{1,5}(-[0-9]{0,5})?".prop_map(String::from),
        "[a-z.-]{0,8}".prop_map(String::from),
        Just("true".to_owned()),
    ]
}

/// A declared action of `app`, named `name`, for one of a few types.
fn declared() -> impl Strategy<Value = Declared> {
    (
        "[a-c]\\.desktop",
        prop_oneof![
            Just("Open"),
            Just("open"),
            Just("Share"),
            Just("Zip"),
            Just("Print"),
            Just("Edit")
        ],
        prop::sample::select(vec!["text/plain", "text/*", ANY_FILE, FOLDER, "image/png"]),
        prop::sample::select(vec!["1", "1-", "2-3"]),
    )
        .prop_map(|(app, name, types, count)| {
            let group: Vec<(String, String)> = [
                ("Name", name),
                ("Action", "act"),
                ("MimeType", types),
                ("Count", count),
            ]
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect();
            Declared {
                app,
                action: FileAction::read(&group)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            }
        })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: R14.3, R18.2. Technique: property, any group of keys.
    /// Oracle: invariant (read within the bounds, or refused).
    #[test]
    fn any_declaration_is_read_within_its_bounds_or_refused(
        group in proptest::collection::vec((file_action_key(), file_action_value()), 0..8),
    ) {
        if let Ok(action) = FileAction::read(&group) {
            prop_assert!(!action.name().is_empty());
            prop_assert!(action.name().chars().count() <= NAME_CHARACTERS);
            prop_assert!(action.name().chars().all(|character| !character.is_control()));
            prop_assert!(!action.types().is_empty() && action.types().len() <= TYPES);
            let count = action.count();
            prop_assert!(1 <= count.least() && count.least() <= count.most());
            prop_assert!(count.most() <= MOST_FILES);
            prop_assert!(!action.action().is_empty());
        }
    }

    /// Verifies: R23.17. Technique: property, any actions and any
    /// selection, in any order. Oracle: invariant (the menu's rule, each
    /// action withheld for a name of the menu's own or of another) and
    /// relation (the same offer for every order of the actions).
    #[test]
    fn what_a_menu_offers_keeps_its_rule_in_any_order_of_the_actions(
        (all, shuffled) in proptest::collection::vec(declared(), 0..12)
            .prop_flat_map(|all| (Just(all.clone()), Just(all).prop_shuffle())),
        chosen in proptest::collection::vec(
            prop::sample::select(vec!["text/plain", "image/png", FOLDER]), 0..4),
        own in proptest::collection::vec(prop::sample::select(vec!["_Open", "_Copy", "Zip"]), 0..3),
    ) {
        let offer = file_action::offer(&all, &chosen, &own, is_a);
        prop_assert!(offer.shown.len() <= SHOWN);
        prop_assert!(offer.more.is_empty() || offer.shown.len() == SHOWN);
        let offered: Vec<&Declared> = offer.shown.iter().chain(&offer.more).copied().collect();
        let mut names: Vec<String> = own.iter().map(|label| file_action::folded(label)).collect();
        for declared in &offered {
            prop_assert!(declared.action.takes(&chosen, &is_a).is_some());
            let name = file_action::folded(declared.action.name());
            prop_assert!(!names.contains(&name));
            names.push(name);
        }
        let taking = all
            .iter()
            .filter(|declared| declared.action.takes(&chosen, &is_a).is_some())
            .count();
        prop_assert_eq!(offered.len() + offer.withheld.len(), taking);
        let own_names: Vec<String> = own.iter().map(|label| file_action::folded(label)).collect();
        for declared in &offer.withheld {
            let name = file_action::folded(declared.action.name());
            let namesakes = all
                .iter()
                .filter(|other| {
                    other.action.takes(&chosen, &is_a).is_some()
                        && file_action::folded(other.action.name()) == name
                })
                .count();
            prop_assert!(own_names.contains(&name) || namesakes > 1);
        }
        let again = file_action::offer(&shuffled, &chosen, &own, is_a);
        let apps = |list: &[&Declared]| -> Vec<(String, String)> {
            list.iter()
                .map(|declared| (declared.app.clone(), declared.action.name().to_owned()))
                .collect()
        };
        prop_assert_eq!(apps(&offer.shown), apps(&again.shown));
        prop_assert_eq!(apps(&offer.more), apps(&again.more));
    }
}

/// A window's commands: their titles of a few letters, so that typed words
/// match some, each with an identifier of its own and some that cannot
/// run.
fn window_commands() -> impl Strategy<Value = Vec<Command>> {
    proptest::collection::vec(("[a-dA-D ]{0,8}", any::<bool>()), 0..80).prop_map(|commands| {
        commands
            .into_iter()
            .enumerate()
            .map(|(index, (title, runs))| Command {
                identifier: format!("win.command::{index}"),
                title,
                place: if index % 2 == 0 {
                    "View".to_owned()
                } else {
                    String::new()
                },
                keys: if index % 3 == 0 {
                    "Ctrl+K".to_owned()
                } else {
                    String::new()
                },
                runs,
            })
            .collect()
    })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: R7.5, R21.6. Technique: property, any commands, any
    /// words and any narrower words. Oracle: invariant (every one found
    /// runs and matches; as many as run and match, up to the bound; a
    /// narrower search finds only among the last results) and relation
    /// (each found is described by its title and chosen).
    #[test]
    fn the_commands_found_run_and_match_and_are_described_and_chosen(
        window in window_commands(),
        typed in "[a-d ]{0,6}",
        further in "[a-d]{0,3}",
    ) {
        let terms = provided::terms(&typed);
        let found = commands::result_set(&window, &terms);
        let matching = |command: &Command| {
            Pattern::new(&typed)
                .is_some_and(|pattern| pattern.fuzzy(&Candidate::new(&command.title)).is_some())
        };
        let expected = window.iter().filter(|command| command.runs && matching(command)).count();
        prop_assert_eq!(found.len(), expected.min(provided::RESULTS));
        let metas = commands::metas(&window, &found);
        prop_assert_eq!(metas.len(), found.len());
        for (identifier, meta) in found.iter().zip(&metas) {
            let command = commands::chosen(&window, identifier);
            prop_assert!(command.is_some_and(|command| command.runs && matching(command)));
            prop_assert_eq!(&meta.id, identifier);
            prop_assert_eq!(Some(&meta.name), command.map(|command| &command.title));
        }
        let narrower = format!("{typed}{further}");
        let within = commands::subsearch(&window, &found, &provided::terms(&narrower));
        let matching_narrower = |command: &Command| {
            Pattern::new(&narrower)
                .is_some_and(|pattern| pattern.fuzzy(&Candidate::new(&command.title)).is_some())
        };
        let among = window
            .iter()
            .filter(|command| command.runs && found.contains(&command.identifier) && matching_narrower(command))
            .count();
        prop_assert_eq!(within.len(), among.min(provided::RESULTS));
        for identifier in &within {
            prop_assert!(found.contains(identifier));
            prop_assert!(commands::chosen(&window, identifier).is_some_and(matching_narrower));
        }
    }

    /// Verifies: R21.6. Technique: property, any two texts and answers.
    /// Oracle: specification (decision 0262 point 6: within the last
    /// results where the terms narrow, an answer of a text typed over
    /// passed over).
    #[test]
    fn a_provider_is_asked_within_its_last_results_only_where_the_text_narrows(
        first in "[a-c ]{0,5}",
        second in "[a-c ]{0,5}",
        answer in proptest::collection::vec("[a-z]{1,4}", 0..8),
    ) {
        let files = provided::Provider::of(provided::Kind::Search, "de.ts13.atomos.Files", "/de/ts13/atomos/Files");
        let commands = provided::Provider::of(provided::Kind::Commands, "de.ts13.atomos.Files", "/de/ts13/atomos/Files");
        let mut search = Search::default();
        let asked = search.begin(&first);
        let kept = search.answered(&asked, &files, answer.clone());
        prop_assert_eq!(kept, Some(answer.iter().take(provided::SHOWN).cloned().collect::<Vec<_>>()));
        let next = search.begin(&second);
        prop_assert_eq!(search.answered(&asked, &files, answer.clone()), None);
        let terms = provided::terms(&second);
        let narrows = !terms.is_empty() && provided::narrows(&provided::terms(&first), &terms);
        let expected = if narrows {
            Question::Within { results: answer, terms: terms.clone() }
        } else {
            Question::Initial { terms: terms.clone() }
        };
        prop_assert_eq!(search.question(&files, &next), expected);
        prop_assert_eq!(search.question(&commands, &next), Question::Initial { terms });
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: R21.7. Technique: property, any output below the top bar
    /// from a phone's to an 8K display's, logically, and any heights the
    /// parts ask for. Oracle: invariant (every part within the area, none
    /// overlapping another, in their order from the top: search, strip,
    /// workspace, dash) and specification (gnome-shell 51.0's
    /// `ControlsManagerLayout`: where the area has room, the space between
    /// the parts is two hundredths of its height, shared 0.6 and 0.4 around
    /// the strip, a whole one above the dash; the dash at most 16 % of it,
    /// the strip at most 5 %; the results a whole space under the search
    /// and above the dash).
    #[test]
    fn the_overview_s_parts_keep_their_order_and_gnome_s_spaces_at_any_size(
        width in 0_i32..8_000,
        height in 0_i32..5_000,
        search in 0_i32..120,
        strip in proptest::option::of((0_i32..200, 0_i32..200)),
        dash in (0_i32..250, 0_i32..250),
    ) {
        let asked = |(one, other): (i32, i32)| overview::Asked {
            least: one.min(other),
            natural: one.max(other),
        };
        let (strip, dash) = (strip.map(asked), asked(dash));
        let laid = overview::layout(width, height, overview::Wanted { search, strip, dash });
        let bottom = |area: Area| area.y + area.height;
        let mut parts = vec![laid.search];
        if strip.is_some() {
            parts.push(laid.strip);
        } else {
            prop_assert_eq!(laid.strip, Area::default());
        }
        parts.extend([laid.workspace, laid.dash]);
        for part in parts.iter().chain([&laid.results]) {
            prop_assert!(part.height >= 0 && part.y >= 0 && bottom(*part) <= height, "{:?}", laid);
            prop_assert_eq!((part.x, part.width), (0, width));
        }
        for pair in parts.windows(2) {
            prop_assert!(bottom(pair[0]) <= pair[1].y, "{:?}", laid);
        }
        prop_assert!(bottom(laid.search) <= laid.results.y && bottom(laid.results) <= laid.dash.y);
        let share = |ratio: f64| f64::from(height) * ratio;
        let dash_max = overview::dash_max_height(height);
        prop_assert!((f64::from(dash_max) - share(overview::DASH_MAX_HEIGHT_RATIO)).abs() <= 0.5);
        prop_assert!((f64::from(laid.spacing) - share(overview::VERTICAL_SPACING_RATIO)).abs() <= 0.5);
        // Upstream's `Math.min(natural, cap)`, never below the least.
        let held = |asked: overview::Asked, cap: i32| asked.natural.min(cap).max(asked.least);
        prop_assert!(laid.dash.height <= held(dash, dash_max));
        let space = laid.spacing;
        let room = height
            - search
            - held(dash, dash_max)
            - 2 * space
            - strip.map_or(0, |strip| strip.natural.max(strip.least));
        if room >= 0 {
            // Room for every part: the distances are the rule's.
            prop_assert_eq!(laid.search.height, search);
            prop_assert_eq!(laid.dash.height, held(dash, dash_max));
            prop_assert_eq!(laid.dash.y - bottom(laid.workspace), space);
            prop_assert_eq!(laid.dash.y - bottom(laid.results), space);
            prop_assert_eq!(laid.results.y - bottom(laid.search), space);
            let near = |length: i32, ratio: f64| {
                (f64::from(length) - f64::from(space) * ratio).abs() <= 0.5
            };
            if let Some(asked) = strip {
                    let above = laid.strip.y - bottom(laid.search);
                    let below = laid.workspace.y - bottom(laid.strip);
                    prop_assert!(near(above, overview::THUMBNAILS_SPACING_ADJUSTMENT_TOP), "{:?}", laid);
                    prop_assert!(near(below, overview::THUMBNAILS_SPACING_ADJUSTMENT_BOTTOM), "{:?}", laid);
                    prop_assert_eq!(above + below, space);
                    // As tall as it asks, or capped at its share, but never
                    // below its least.
                    let capped = (f64::from(laid.strip.height) - share(overview::MAX_THUMBNAIL_SCALE)).abs() <= 0.5;
                    let tall = laid.strip.height;
                    prop_assert!(
                        tall == asked.natural || tall == asked.least || (tall < asked.natural && capped),
                        "{:?}", laid
                    );
                    prop_assert!(tall >= asked.least && tall <= asked.natural.max(asked.least), "{:?}", laid);
            } else {
                    let above = laid.workspace.y - bottom(laid.search);
                    prop_assert!(near(above, overview::THUMBNAILS_SPACING_ADJUSTMENT_TOP), "{:?}", laid);
            }
        }
    }

    /// Verifies: R21.7. Technique: property, any room for the dash and any
    /// count of apps. Oracle: specification (`Dash._adjustIconSize`: the
    /// largest of the dash's sizes that fits the height and an app's share
    /// of the width, the smallest where none fits) and relation (more
    /// height never shrinks the icons, more apps never grow them).
    #[test]
    fn the_dash_s_icons_are_the_largest_that_fit_and_follow_the_room(
        width in 0_i32..8_000,
        max_height in 0_i32..400,
        items in 0_u32..200,
        room_height in 0_i32..80,
        room_width in 0_i32..200,
    ) {
        let room = overview::DashRoom { height: room_height, width: room_width };
        let size = overview::dash_icon_size(width, max_height, items, room);
        prop_assert!(overview::DASH_ICON_SIZES.contains(&size));
        let fits = |size: i32| {
            size + room_height <= max_height
                && (items == 0 || i64::from(size) * i64::from(items) + i64::from(room_width) <= i64::from(width))
        };
        if size > overview::DASH_ICON_SIZES[0] {
            prop_assert!(fits(size));
        }
        for larger in overview::DASH_ICON_SIZES.into_iter().filter(|larger| *larger > size) {
            prop_assert!(!fits(larger));
        }
        prop_assert!(overview::dash_icon_size(width, max_height + 1, items, room) >= size);
        prop_assert!(overview::dash_icon_size(width, max_height, items + 1, room) <= size);
    }
}
