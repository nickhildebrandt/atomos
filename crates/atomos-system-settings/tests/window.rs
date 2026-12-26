// SPDX-License-Identifier: GPL-3.0-or-later

//! The Settings on a headless display: the window held to the rulebook's
//! interaction patterns (§23), every page as a person and a screen reader
//! meet it, each fed by its service played in the tests' process -- the
//! power service, the Network Manager and the settings daemon's Bluetooth
//! on Varlink sockets of the test's own, PipeWire's `PulseAudio` server as
//! a daemon of the test's own, localed, timedated and accountsservice on
//! the run's own system bus, where their names and no others may be owned,
//! as on a machine -- the changes a person makes asked of those services, the search, the keys, the
//! dialogs, the styles, the translations and the command line.
//!
//! The reference pictures and the accessibility trees are under
//! `tests/golden/<topic>/`; `ATOMOS_BLESS=1` writes them anew.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicI64, Ordering};

use adw::prelude::*;
use atomos_desktop_kit::program;
use atomos_desktop_testkit::harness::Harness;
use atomos_desktop_testkit::{accessibility, picture};
use atomos_system_settings::application;
use atomos_system_settings::settings;
use atomos_system_settings::sources::Sources;
use atomos_system_settings::window::Window;
use atomos_system_settings_model::system::Release;
use atomos_testkit::bus::Configuration;
use atomos_testkit::timeout::Timeout;

pub(crate) use atomos_desktop_testkit::wait::{drained, until};
pub(crate) use services::{Buses, Place, Service};

#[path = "window/application.rs"]
mod application_run;
#[path = "window/bluetooth.rs"]
mod bluetooth;
#[path = "window/daemon.rs"]
mod daemon;
#[path = "window/pages.rs"]
mod pages;
#[path = "window/search.rs"]
mod search;
#[path = "window/services.rs"]
mod services;
#[path = "window/sound.rs"]
mod sound;
#[path = "window/sound_streams.rs"]
mod sound_streams;
#[path = "window/users.rs"]
mod users;

fn main() -> ExitCode {
    let mut tests = Vec::new();
    tests.extend(pages::pages_tests());
    tests.extend(bluetooth::bluetooth_tests());
    tests.extend(sound::sound_tests());
    tests.extend(sound_streams::sound_streams_tests());
    tests.extend(users::users_tests());
    tests.extend(search::search_tests());
    tests.extend(application_run::application_tests());
    // The app's own data first, where its icons are found.
    Harness::new(tests)
        .language(|directory| {
            atomos_system_settings::application::PROGRAM.translate_from(directory);
        })
        .schemas(fixture("settings"))
        .data(concat!(env!("CARGO_MANIFEST_DIR"), "/data"))
        .system_bus(
            Configuration::system()
                .owning(services::LOCALE)
                .owning(services::TIMEDATE)
                .owning(services::ACCOUNTS),
        )
        .run()
        .unwrap_or_else(|error| panic!("{}", said(&error)))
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

thread_local! {
    /// The Settings: one per process, as `GApplication` exports one object
    /// per identifier on the bus.
    static APPLICATION: adw::Application = application::application(Sources::machine());
}

/// The Settings, registered: its startup has run.
pub(crate) fn registered() -> adw::Application {
    let application = APPLICATION.with(Clone::clone);
    application
        .register(gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    application
}

/// The settings, reset to their defaults.
pub(crate) fn fresh_settings() -> gio::Settings {
    reset(gio::Settings::new(settings::SCHEMA))
}

/// The desktop's clock settings, reset to their defaults.
pub(crate) fn fresh_interface() -> gio::Settings {
    reset(gio::Settings::new(settings::DESKTOP_INTERFACE))
}

/// `settings`, every key reset.
fn reset(settings: gio::Settings) -> gio::Settings {
    if let Some(schema) = settings.settings_schema() {
        for key in schema.list_keys() {
            settings.reset(&key);
        }
    }
    settings
}

/// A directory of the test's own under the target directory, removed
/// when it ends (CONTRIBUTING.md section 5d, rule 31).
pub(crate) fn scratch(prefix: &str) -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix(prefix)
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// A window of the Settings on `sources`, presented.
pub(crate) fn window_on(sources: Sources) -> Window {
    let application = registered();
    let settings = fresh_settings();
    // The settings a launch opens, which the kit keeps the window's size in
    // and hands an activation.
    program::set_settings(&application, &settings);
    let window = Window::new(&application, &settings, &fresh_interface(), sources);
    window.set_default_size(980, 640);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    window
}

/// Sources no service answers on: sockets in `directory` nobody listens
/// on, the run's system bus, and the fixture's list of layouts.
pub(crate) fn nowhere(directory: &Path) -> Sources {
    Sources {
        power: directory.join("power"),
        network: directory.join("network"),
        bluetooth: directory.join("bluetooth"),
        sound: directory.join("sound"),
        bus: gio::BusType::System,
        layouts: fixture("xkb").join("evdev.lst"),
        answer: Timeout::Answer.duration(),
        // Longer than any of a test's waits: the Sound page's streams,
        // which the test's daemon never starts, are given up only where a
        // test sets a bound of its own to see it.
        linked: Timeout::Start.duration(),
        clock,
        zone,
        release,
    }
}

/// The image version About states in the tests: one of their own, as the
/// machine's changes with every image.
pub(crate) const BUILD: &str = "20261221T0930Z";

/// What the tests' machine says of itself.
fn release() -> Release {
    Release {
        name: Some(String::from("atomos")),
        version: Some(String::from(BUILD)),
    }
}

/// The tests' machine's time zone, whatever the machine running them has.
fn zone() -> String {
    String::from("Europe/Berlin")
}

/// The moment the tests' clock first says: 2026-12-21, 09:30:59 UTC, a
/// second before a minute begins.
pub(crate) const MOMENT: i64 = 1_797_845_459;

/// The time the tests' clock says, in seconds since 1970: [`MOMENT`]
/// until a test moves it.
pub(crate) static NOW: AtomicI64 = AtomicI64::new(MOMENT);

/// The tests' clock: [`NOW`], in UTC.
fn clock() -> Result<glib::DateTime, glib::BoolError> {
    glib::DateTime::from_unix_utc(NOW.load(Ordering::SeqCst))
}

/// Every widget under `root`, depth first.
pub(crate) fn descendants(root: &gtk::Widget) -> Vec<gtk::Widget> {
    let mut found = Vec::new();
    let mut child = root.first_child();
    while let Some(widget) = child {
        child = widget.next_sibling();
        found.extend(descendants(&widget));
        found.push(widget);
    }
    found
}

/// A part of a widget's template, by its identifier.
pub(crate) fn part<T: IsA<gtk::Widget>>(root: &impl IsA<gtk::Widget>, identifier: &str) -> T {
    descendants(root.upcast_ref())
        .into_iter()
        .find(|widget| widget.buildable_id().as_deref() == Some(identifier))
        .and_then(|widget| widget.downcast::<T>().ok())
        .unwrap_or_else(|| panic!("no {identifier}"))
}

/// The texts of the labels shown under `root`, in order.
pub(crate) fn texts(root: &impl IsA<gtk::Widget>) -> Vec<String> {
    descendants(root.upcast_ref())
        .into_iter()
        .filter(gtk::prelude::WidgetExt::is_drawable)
        .filter_map(|widget| widget.downcast::<gtk::Label>().ok())
        .map(|label| label.text().to_string())
        .filter(|text| !text.is_empty())
        .collect()
}

/// Activates `action` on `widget`, as its key or button does.
pub(crate) fn act(widget: &impl IsA<gtk::Widget>, action: &str, target: Option<&glib::Variant>) {
    WidgetExt::activate_action(widget, action, target)
        .unwrap_or_else(|error| panic!("{action}: {}", said(&error)));
    drained();
}

/// The window's picture and tree compared with the goldens of `topic`, and
/// no control unnamed.
pub(crate) fn drawn_and_named(window: &Window, topic: &str) {
    picture::presented(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    let drawn = picture::rendered(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    picture::compare(&drawn, &golden(topic, "window.png"))
        .unwrap_or_else(|error| panic!("{topic}: {}", said(&error)));
    let tree = accessibility::tree(window);
    accessibility::compare(&tree, &golden(topic, "tree.txt"))
        .unwrap_or_else(|error| panic!("{topic}: {}", said(&error)));
    assert_eq!(
        accessibility::unnamed(window),
        Vec::<String>::new(),
        "{topic}"
    );
}
