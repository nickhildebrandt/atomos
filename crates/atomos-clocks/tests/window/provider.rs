// SPDX-License-Identifier: GPL-3.0-or-later

//! The Clocks as the shell's provider (decision 0262), asked over the
//! harness's bus as the shell asks them: their stopwatches as live items,
//! each in the colour the person gave it, whose buttons are the
//! application's actions, a window closed while one runs hidden rather
//! than gone, and their world clocks as the date menu's entries, followed
//! as the settings change.

use std::cell::RefCell;
use std::rc::Rc;

use adw::prelude::*;
use atomos_clocks::provider::{self, PAUSE_ACTION, RESET_ACTION, START_ACTION};
use atomos_clocks::settings::keys as setting;
use atomos_clocks::stopwatch_item::StopwatchItem;
use atomos_clocks::window::Window;
use atomos_clocks_model::stopwatch::State;
use atomos_desktop_kit::program;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::journal::{self, Sought};
use atomos_journal::Priority;
use atomos_journal::message::clocks::CLOCKS_SHELL_LISTS_NOT_SERVED;
use atomos_palette::Accent;
use atomos_shell_interface::interface::GET_ITEMS;
use atomos_shell_model::provided::{DATE_MENU, Item, LIVE_ITEMS, Time};
use atomos_testkit::timeout::Timeout;

use crate::{
    BOOT, SECOND, advance, bus_drained, clock, fresh_settings, registered, said, test,
    until_undrained, window_with,
};

/// The object the Clocks serve at: their application's.
const PATH: &str = "/de/ts13/atomos/Clocks";

/// Their name on the bus.
const NAME: &str = "de.ts13.atomos.Clocks";

/// Berlin's identifier.
const BERLIN: &str = "DE/Berlin/Berlin";

/// Sao Paulo's, the city's in the state of its name.
const SAO_PAULO: &str = "BR/S\u{e3}o Paulo/S\u{e3}o Paulo";

/// The tests of the Clocks as a provider.
pub(crate) fn provider_tests() -> Vec<Test> {
    vec![
        test(
            "the_clocks_serve_their_running_and_paused_stopwatches_as_live_items",
            stopwatches,
        ),
        test(
            "a_window_closed_while_a_stopwatch_runs_is_hidden_and_shown_again",
            hidden,
        ),
        test(
            "the_clocks_serve_their_world_clocks_to_the_date_menu",
            world,
        ),
        test(
            "clocks_are_served_once_on_a_bus_from_the_settings_they_are_handed",
            refused,
        ),
    ]
}

/// The items the Clocks serve for `interface`, asked over the bus.
fn asked(interface: &str) -> Vec<Item> {
    asked_of(NAME, PATH, interface)
}

/// The items the provider named `name` on the bus serves at `path` for
/// `interface`, asked as the shell asks them.
pub(crate) fn asked_of(name: &str, path: &str, interface: &str) -> Vec<Item> {
    let connection = gio::bus_get_sync(gio::BusType::Session, gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let answer = Rc::new(RefCell::new(None));
    let kept = answer.clone();
    connection.call(
        Some(name),
        path,
        interface,
        GET_ITEMS,
        None,
        None,
        gio::DBusCallFlags::NONE,
        i32::try_from(Timeout::Answer.duration().as_millis()).unwrap_or(i32::MAX),
        gio::Cancellable::NONE,
        move |result| {
            kept.replace(Some(result));
        },
    );
    until_undrained(GET_ITEMS, || answer.borrow().is_some());
    let answered = answer
        .take()
        .unwrap_or_else(|| panic!("answered"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let list = atomos_desktop_kit::carried::value(&answered.child_value(0))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    atomos_shell_interface::items::read(&list).unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// A window alone in the application -- every other test's destroyed --
/// on a fresh fixed clock, showing the stopwatches.
fn only_window() -> (Window, atomos_clocks::clock::Clock) {
    for window in registered().windows() {
        window.destroy();
    }
    bus_drained();
    let clock = clock();
    let settings = fresh_settings();
    settings
        .set_string(setting::PANEL, "stopwatch")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    (window_with(&clock, &settings), clock)
}

/// The first stopwatch of a window.
fn first_stopwatch(window: &Window) -> StopwatchItem {
    window
        .stopwatch()
        .stopwatches()
        .into_iter()
        .next()
        .unwrap_or_else(|| panic!("no stopwatch"))
}

/// The nanoseconds of `duration`.
fn nanoseconds(duration: std::time::Duration) -> i64 {
    i64::try_from(duration.as_nanos()).unwrap_or(i64::MAX)
}

/// A stopwatch at nought is none; started, its item counts up from the
/// moment on the boot clock it started; its Pause, Start and Reset are the
/// application's actions, run as the shell runs them, by its identifier.
fn stopwatches() {
    let (window, clock) = only_window();
    let application = registered();
    assert!(asked(LIVE_ITEMS.word()).is_empty(), "a stopwatch at nought");
    let stopwatch = first_stopwatch(&window);
    let id = stopwatch.identifier();
    stopwatch.primary();
    bus_drained();
    let started = asked(LIVE_ITEMS.word());
    assert_eq!(started.len(), 1, "{started:?}");
    assert_eq!(started[0].id, format!("stopwatch-{id}"));
    assert_eq!(started[0].title, "Stopwatch");
    assert_eq!(started[0].icon.as_deref(), Some(provider::STOPWATCH_ICON));
    assert_eq!(started[0].time, Some(Time::CountsUpFrom(nanoseconds(BOOT))));
    assert_eq!(started[0].buttons.len(), 1);
    assert_eq!(started[0].buttons[0].label, "Pause");
    assert_eq!(started[0].buttons[0].action.name, PAUSE_ACTION);
    assert_eq!(
        started[0].buttons[0].action.target.as_deref(),
        Some(id.as_str())
    );
    // Its count goes on by the clock, and the item says nothing new.
    advance(&clock, 5 * SECOND);
    assert_eq!(asked(LIVE_ITEMS.word()), started);
    application.activate_action(PAUSE_ACTION, Some(&id.to_variant()));
    bus_drained();
    assert_eq!(stopwatch.state(), State::Stopped);
    let paused = asked(LIVE_ITEMS.word());
    assert_eq!(
        paused[0].time,
        Some(Time::StandsAt(nanoseconds(5 * SECOND)))
    );
    let actions: Vec<&str> = paused[0]
        .buttons
        .iter()
        .map(|button| button.action.name.as_str())
        .collect();
    assert_eq!(actions, [START_ACTION, RESET_ACTION]);
    // Start and Reset of a running stopwatch, or of none, change nothing.
    application.activate_action(START_ACTION, Some(&id.to_variant()));
    bus_drained();
    assert_eq!(stopwatch.state(), State::Running);
    application.activate_action(START_ACTION, Some(&id.to_variant()));
    application.activate_action(RESET_ACTION, Some(&id.to_variant()));
    application.activate_action(PAUSE_ACTION, Some(&"no-such-stopwatch".to_variant()));
    bus_drained();
    assert_eq!(stopwatch.state(), State::Running);
    stopwatch.primary();
    application.activate_action(RESET_ACTION, Some(&id.to_variant()));
    bus_drained();
    assert_eq!(stopwatch.state(), State::Reset);
    assert!(asked(LIVE_ITEMS.word()).is_empty(), "reset");
    // Renamed while it runs: its item's title follows.
    stopwatch.primary();
    stopwatch.set_name("Run");
    bus_drained();
    assert_eq!(asked(LIVE_ITEMS.word())[0].title, "Run");
    // Coloured, as its dialog colours it: its item carries the colour,
    // and none once it is taken away.
    assert_eq!(asked(LIVE_ITEMS.word())[0].colour, None);
    stopwatch.set_colour(Accent::Orange.word());
    bus_drained();
    assert_eq!(asked(LIVE_ITEMS.word())[0].colour, Some(Accent::Orange));
    stopwatch.set_colour("");
    bus_drained();
    assert_eq!(asked(LIVE_ITEMS.word())[0].colour, None);
    stopwatch.primary();
    window.destroy();
    bus_drained();
    assert!(asked(LIVE_ITEMS.word()).is_empty(), "its window gone");
}

/// Closed while a stopwatch runs, the window is hidden, not gone: the
/// application and the shell's item stay, and an activation shows the
/// window again. Paused, the next close is the usual one.
fn hidden() {
    let (window, _clock) = only_window();
    let application = registered();
    let stopwatch = first_stopwatch(&window);
    stopwatch.primary();
    bus_drained();
    assert!(window.hides_on_close());
    window.close();
    bus_drained();
    assert!(!window.is_visible());
    assert_eq!(application.windows().len(), 1, "the window is kept");
    assert_eq!(asked(LIVE_ITEMS.word()).len(), 1, "the item stays");
    application.activate();
    bus_drained();
    assert!(window.is_visible(), "shown again");
    stopwatch.primary();
    bus_drained();
    assert!(
        window.hides_on_close(),
        "paused, the window still only hides"
    );
    window.destroy();
    bus_drained();
}

/// The world clocks the settings keep are the date menu's entries -- each
/// its place's name, its state where it has one, and its zone; a place the
/// table does not know and one kept twice left out -- and they follow the
/// settings as they change.
fn world() {
    let _ = registered();
    let settings = fresh_settings();
    bus_drained();
    assert!(asked(DATE_MENU.word()).is_empty(), "no world clock kept");
    settings
        .set_strv(
            setting::WORLD_CLOCKS,
            ["XX/Nowhere/Atlantis", BERLIN, SAO_PAULO, BERLIN],
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    bus_drained();
    let entries = asked(DATE_MENU.word());
    let shown: Vec<(&str, &str, Option<&Time>)> = entries
        .iter()
        .map(|entry| (entry.id.as_str(), entry.title.as_str(), entry.time.as_ref()))
        .collect();
    assert_eq!(
        shown,
        [
            (
                BERLIN,
                "Berlin, Berlin",
                Some(&Time::Zone("Europe/Berlin".to_owned()))
            ),
            (
                SAO_PAULO,
                "S\u{e3}o Paulo, S\u{e3}o Paulo",
                Some(&Time::Zone("America/Sao_Paulo".to_owned()))
            ),
        ]
    );
    assert_eq!(entries[0].icon.as_deref(), Some(provider::WORLD_ICON));
    // More than a list holds: the first that fit.
    let many: Vec<&str> = atomos_clocks::places::table()
        .unwrap_or_else(|| panic!("the table"))
        .places()
        .iter()
        .take(40)
        .map(|place| place.identifier)
        .collect();
    settings
        .set_strv(setting::WORLD_CLOCKS, many)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    bus_drained();
    assert_eq!(
        asked(DATE_MENU.word()).len(),
        atomos_shell_model::provided::ITEMS
    );
    fresh_settings();
    bus_drained();
    assert_eq!(asked(DATE_MENU.word()), Vec::new());
}

/// The Clocks' lists cannot be served a second time at their object, and
/// say so, in the journal as an error; and an application's lists follow
/// the settings they are handed -- the launch's, here of a memory backend
/// of the test's own -- not settings opened anew.
fn refused() {
    let application = registered();
    let launched = program::settings(&application)
        .unwrap_or_else(|| panic!("the tests' application holds no settings"));
    let (connection, path) = exported(&application);
    assert!(
        provider::provided_on(&application, &connection, &path, &launched).is_none(),
        "served already, at startup"
    );
    let own = gio::Settings::with_backend(
        atomos_clocks::settings::SCHEMA.word(),
        &gio::memory_settings_backend_new(),
    );
    own.set_strv(setting::WORLD_CLOCKS, [BERLIN])
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let unserved = journal::awaited(Sought::Message(&CLOCKS_SHELL_LISTS_NOT_SERVED));
    assert_eq!(unserved.priority, Priority::Error);
    let other = adw::Application::new(
        Some("de.ts13.atomos.Clocks.Provided"),
        gio::ApplicationFlags::empty(),
    );
    other
        .register(gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let (connection, path) = exported(&other);
    let served = provider::provided_on(&other, &connection, &path, &own)
        .unwrap_or_else(|| panic!("not served on its own connection"));
    assert_eq!(
        served
            .entries()
            .iter()
            .map(|entry| entry.id.as_str())
            .collect::<Vec<_>>(),
        [BERLIN],
        "the world clock of the settings it was handed"
    );
    assert!(served.live_items().is_empty(), "no window");
    // Not finalised while it is registered, as a program's application is
    // not either.
    std::mem::forget(other);
}

/// The connection and the object path of `application`, registered.
fn exported(application: &adw::Application) -> (gio::DBusConnection, String) {
    let connection = application
        .dbus_connection()
        .unwrap_or_else(|| panic!("the application is on no bus"));
    let path = application
        .dbus_object_path()
        .unwrap_or_else(|| panic!("the application has no object path"));
    (connection, path.to_string())
}
