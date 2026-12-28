// SPDX-License-Identifier: GPL-3.0-or-later

//! The Weather on a headless display and a private bus: the welcome page,
//! a place's page with its hourly and daily views, the places popover, the
//! banner, the popover of a day's parts, as a person and a screen reader
//! meet them; the places kept, shown and removed; the forecast service as
//! a fake one answers on a socket of the tests' own; the current location
//! as a fake portal says it; the search provider and the date menu's entry
//! as the shell asks them; the settings, the translations and the command
//! line.
//!
//! Every test runs on a fixed clock: Monday, 21 December 2026, 11:00 UTC,
//! noon in Oslo, the forecast the fake service answers fetched five minutes
//! before -- so that every picture shows the same hours. The reference
//! pictures and the accessibility trees are under `tests/golden/<topic>/`;
//! `ATOMOS_BLESS=1` writes them anew.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use adw::prelude::*;
use atomos_desktop_kit::layout as widths;
use atomos_desktop_kit::program;
use atomos_desktop_testkit::harness::{Harness, Test};
// The app's tests read the state a wait ended on, before what else was
// ready by then is run.
use atomos_desktop_testkit::{accessibility, layout, picture};
use atomos_weather::application::{self, Sources};
use atomos_weather::clock::Clock;
use atomos_weather::forecasts::Service;
use atomos_weather::settings::{self, keys as setting};
use atomos_weather::window::{Location, Window};
use jiff::Timestamp;

pub(crate) use atomos_desktop_testkit::wait::{drained, until_undrained};

#[path = "window/application.rs"]
mod application_run;
#[path = "window/behaviour.rs"]
mod behaviour;
#[path = "window/date_menu.rs"]
mod date_menu;
#[path = "window/portal.rs"]
mod portal;
#[path = "window/provider.rs"]
mod provider;
#[path = "window/service.rs"]
mod service;
#[path = "window/views.rs"]
mod views;

fn main() -> ExitCode {
    let mut tests = Vec::new();
    tests.extend(application_run::unlaunched_tests());
    tests.extend(views::view_tests());
    tests.extend(behaviour::behaviour_tests());
    tests.extend(portal::portal_tests());
    tests.extend(provider::provider_tests());
    tests.extend(date_menu::date_menu_tests());
    tests.extend(application_run::application_tests());
    tests.extend(views::last_tests());
    Harness::new(tests)
        .language(|directory| atomos_weather::application::PROGRAM.translate_from(directory))
        .schemas(fixture("settings"))
        // The app's icons, which the welcome page and the about dialog show.
        .data(concat!(env!("CARGO_MANIFEST_DIR"), "/data"))
        // The system's zone, whose city the welcome page offers: Oslo's,
        // whatever the machine's.
        .environment("TZ", "Europe/Oslo")
        .run()
        .unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// The instant every test's clock is at: Monday, 21 December 2026, 11:00
/// UTC, noon in Oslo.
pub(crate) const NOW: i64 = 1_797_850_800;

/// The place of the pictures: Oslo, whose forecast the fake service holds.
pub(crate) const OSLO: &str = "NO/Oslo";

/// The time now, as the tests' clock has it.
pub(crate) fn now() -> Timestamp {
    Timestamp::from_second(NOW).unwrap_or_else(|error| panic!("{}", said(&error)))
}

thread_local! {
    /// The clock of every window of the tests.
    static CLOCK: Clock = Clock::fixed(now());

    /// The Weather: one per process, as `GApplication` exports one object
    /// per identifier on the bus.
    static APPLICATION: adw::Application = {
        let application = application::application(&sources());
        // The settings a launch opens, which the tests' application, never
        // launched, is given as the launch would give them, before its
        // start-up serves the search provider and the date menu on them.
        program::set_settings(&application, &gio::Settings::new(settings::SCHEMA.word()));
        application
    };
}

/// The fake service of the process, and the tests' clock.
pub(crate) fn sources() -> Sources {
    sources_of(service::fake())
}

/// The fake service `fake`, and the tests' clock.
pub(crate) fn sources_of(fake: &service::Fake) -> Sources {
    Sources {
        forecasts: Service::at(fake.path()),
        clock: CLOCK.with(Clone::clone),
    }
}

/// A fixture directory of this target's.
pub(crate) fn fixture(topic: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(topic)
}

/// A golden of this target's.
pub(crate) fn golden(topic: &str, file: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(topic)
        .join(file)
}

/// An error said whole.
pub(crate) fn said(error: &dyn std::error::Error) -> String {
    atomos_error::said(error)
}

/// The Weather, registered: its startup has run, and its search provider
/// is served.
pub(crate) fn registered() -> adw::Application {
    let application = APPLICATION.with(Clone::clone);
    application
        .register(gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    application
}

/// The settings the tests' application holds, as a launch hands them.
pub(crate) fn launched() -> gio::Settings {
    program::settings(&APPLICATION.with(Clone::clone))
        .unwrap_or_else(|| panic!("the tests' application holds no settings"))
}

/// The settings, reset to their defaults.
pub(crate) fn fresh_settings() -> gio::Settings {
    let settings = gio::Settings::new(settings::SCHEMA.word());
    if let Some(schema) = settings.settings_schema() {
        for key in schema.list_keys() {
            settings.reset(&key);
        }
    }
    settings
}

/// The settings with Oslo kept and shown, in `view`.
pub(crate) fn in_oslo(view: &str) -> gio::Settings {
    let settings = fresh_settings();
    let set = |result: Result<(), glib::BoolError>| {
        result.unwrap_or_else(|error| panic!("{}", said(&error)));
    };
    set(settings.set_strv(setting::PLACES, [OSLO]));
    set(settings.set_string(setting::SHOWN, OSLO));
    set(settings.set_string(setting::VIEW, view));
    settings
}

/// A window on the tests' sources with `settings`, presented, drawn and
/// done with its first work.
pub(crate) fn window_with(settings: &gio::Settings) -> Window {
    window_on(settings, &sources())
}

/// A window on `sources` with `settings`, presented, drawn and done with
/// its first work. The settings are the application's too, as a launch
/// opens them: the kit keeps the window's size in them.
pub(crate) fn window_on(settings: &gio::Settings, sources: &Sources) -> Window {
    let application = registered();
    program::set_settings(&application, settings);
    let window = Window::new(&application, settings, sources);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    until_undrained("the window's first work", || !window.busy());
    drained();
    window
}

/// A window showing Oslo in `view`.
pub(crate) fn window(view: &str) -> Window {
    window_with(&in_oslo(view))
}

/// Runs the main context until the portal `window` asks has answered: the
/// tests' bus has none, and its failure comes back from the bus, the one
/// answer it gives -- so the wait is for `Unavailable` itself, which no
/// window here holds before it asks, not for the end of `Locating`, which
/// also holds before the setting's change has reached the window. A
/// position the test hands the window before then is cleared by that
/// failure when it comes.
pub(crate) fn answered_by_the_portal(window: &Window) {
    until_undrained("the portal's answer", || {
        window.location() == Location::Unavailable
    });
}

/// Activates an action of a widget, by its detailed name.
pub(crate) fn act(widget: &impl IsA<gtk::Widget>, action: &str, target: Option<&glib::Variant>) {
    widget
        .activate_action(action, target)
        .unwrap_or_else(|error| panic!("{action}: {}", said(&error)));
    drained();
}

/// Compares a widget's picture and accessibility tree with the goldens of
/// `topic`, and finds no control unnamed.
pub(crate) fn looks(widget: &(impl IsA<gtk::Widget> + IsA<gtk::Accessible>), topic: &str) {
    if let Some(window) = widget
        .upcast_ref::<gtk::Widget>()
        .root()
        .and_downcast::<gtk::Window>()
    {
        picture::presented(&window).unwrap_or_else(|error| panic!("{topic}: {}", said(&error)));
    }
    let drawn = picture::rendered(widget).unwrap_or_else(|error| panic!("{}", said(&error)));
    picture::compare(&drawn, &golden(topic, "window.png"))
        .unwrap_or_else(|error| panic!("{topic}: {}", said(&error)));
    let tree = accessibility::tree(widget);
    accessibility::compare(&tree, &golden(topic, "tree.txt"))
        .unwrap_or_else(|error| panic!("{topic}: {}", said(&error)));
    assert_eq!(
        accessibility::unnamed(widget),
        Vec::<String>::new(),
        "{topic}"
    );
}

/// Holds the window to the rulebook's smallest size (R23.7): given 360 by
/// 294 pixels, it is drawn no larger and nothing warns of content wider
/// than it, and its picture is the golden `<topic>/narrowest.png`.
pub(crate) fn narrowest(window: &Window, topic: &str) {
    assert_eq!(
        layout::fits(window, widths::MINIMUM_WIDTH, widths::MINIMUM_HEIGHT),
        Vec::<String>::new(),
        "{topic}"
    );
    let drawn = picture::rendered(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    picture::compare(&drawn, &golden(topic, "narrowest.png"))
        .unwrap_or_else(|error| panic!("{topic}: {}", said(&error)));
}

/// A test, by its name and body.
pub(crate) const fn test(name: &'static str, body: fn()) -> Test {
    Test::new(name, body)
}

/// A directory of the target's own, removed when dropped.
pub(crate) fn scratch(prefix: &str) -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix(prefix)
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// Every widget under `root`, `root` first.
pub(crate) fn descendants(root: &gtk::Widget) -> Vec<gtk::Widget> {
    let mut found = vec![root.clone()];
    let mut child = root.first_child();
    while let Some(widget) = child {
        found.extend(descendants(&widget));
        child = widget.next_sibling();
    }
    found
}

/// Every widget of the type `T` under `root`, `root` included, in the
/// order of the tree.
pub(crate) fn of_type<T: IsA<gtk::Widget>>(root: &impl IsA<gtk::Widget>) -> Vec<T> {
    descendants(root.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<T>().ok())
        .collect()
}

/// The widget under `root`, `root` included, its template names `id`.
pub(crate) fn part<T: IsA<gtk::Widget>>(root: &impl IsA<gtk::Widget>, id: &str) -> T {
    descendants(root.upcast_ref())
        .into_iter()
        .find(|widget| widget.buildable_id().as_deref() == Some(id))
        .and_downcast::<T>()
        .unwrap_or_else(|| panic!("no {id} of the type {}", T::static_type().name()))
}

/// Runs the main context until a toast of the window says `words`.
pub(crate) fn toasted(window: &Window, words: &str) {
    until_undrained(&format!("a toast saying {words:?}"), || {
        descendants(window.upcast_ref())
            .into_iter()
            .filter(|widget| widget.ancestor(adw::ToastOverlay::static_type()).is_some())
            .filter_map(|widget| widget.downcast::<gtk::Label>().ok())
            .any(|label| label.label().contains(words))
    });
}
