// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-weather`: `src/app/application.ts`, `src/app/main.ts`, `src/app/window.ts`;
//! ported to Rust on the desktop kit's skeleton, the search provider and the date-menu entry served
//! by the application itself, D-Bus-activated.
//!
//! The application: what the Weather is, its command line, its actions
//! `show-place` and `show-search`, its search provider and its date-menu
//! entry, and the window
//! (GNOME Weather's `src/app/application.ts` and `src/app/main.ts`).
//!
//! The application is unique, as upstream: a second launch shows the
//! window of the first. It is D-Bus-activatable (its desktop entry's
//! `DBusActivatable`, its `.service` file): the bus starts it for the
//! shell's call to its search provider or its date-menu entry, which it
//! serves itself at its own path (decision 0206 point 8, decision 0262)
//! where upstream ran a second process; the shell only calls. A
//! service-only instance holds itself while it answers a call and ends
//! [`INACTIVITY`] after the last, as `GApplication`'s inactivity timeout
//! ends it. The kit opens the settings as it is launched, so that a missing
//! schema is said on the command line and the program ends, rather than
//! GLib aborting it.

use adw::prelude::*;
use atomos_desktop_kit::program::{self, Keyboard, Licence, Origin, Program, Source};
use atomos_journal::Priority;
use atomos_journal::message::desktop::APP_RESOURCES_NOT_REGISTERED;
use atomos_weather_model::search::Found;

use crate::clock::Clock;
use crate::date_menu;
use crate::forecasts::Service;
use crate::keys;
use crate::messages::{self, DOMAIN};
use crate::resources;
use crate::search_provider;
use crate::settings::SCHEMA;
use crate::window::Window;

/// The Weather.
pub static PROGRAM: Program = Program {
    identifier: SCHEMA,
    name: messages::WEATHER.identifier,
    summary: messages::SUMMARY.identifier,
    about: messages::ABOUT,
    domain: DOMAIN,
    stylesheet: include_str!("../data/style.css"),
    licence: Licence::Gpl3OrLater,
    origin: Origin {
        project: "GNOME Weather",
        version: "50.0",
        copyright: UPSTREAM_COPYRIGHT,
        authors: &UPSTREAM_AUTHORS,
        licence: Licence::Gpl2OrLater,
    },
    sources: &SOURCES,
    manual: "desktop/weather",
    // The Weather has no preferences: its units are the system's (D1, the
    // rulebook, R23.10).
    preferences: None,
    close: program::CLOSE_WINDOW,
    keys: &keys::TABLE,
    keyboard: Keyboard::Application,
    command_line: &atomos_weather_model::command_line::COMMAND_LINE,
};

/// GNOME Weather's copyright, as its about dialog states it
/// (`src/app/window.ts`, `showAbout`).
const UPSTREAM_COPYRIGHT: &str = "Copyright 2013-2015 The Weather Developers";

/// GNOME Weather's developers and designers, as its about dialog lists
/// them, in its order (`src/app/window.ts`, `showAbout`), without their
/// addresses.
const UPSTREAM_AUTHORS: [&str; 9] = [
    "Giovanni Campagna",
    "Jakub Steiner",
    "Pink Sherbet Photography (D. Sharon Pruitt)",
    "Elliott Brown",
    "Analogick",
    "DBduo Photography (Daniel R. Blume)",
    "davharuk",
    "Tech Haven Ministries",
    "Jim Pennucci",
];

/// Where the forecasts come from, credited in the about dialog as CC BY
/// 4.0 asks (decision 0206 point 6).
const SOURCES: [Source; 1] = [Source {
    name: "MET Norway",
    notice: messages::SOURCE_NOTICE.identifier,
    licence: "CC-BY-4.0",
}];

/// How long a service-only instance runs after its last call, in
/// milliseconds: upstream's background service's minute.
pub const INACTIVITY: u32 = 60_000;

/// What the program reads: the forecast service and the time. A run reads
/// the machine's; a test hands its own.
#[derive(Debug, Clone)]
pub struct Sources {
    /// The forecast service.
    pub forecasts: Service,
    /// The time.
    pub clock: Clock,
}

impl Sources {
    /// The machine's forecast service and time.
    #[must_use]
    pub fn system() -> Self {
        Self {
            forecasts: Service::system(),
            clock: Clock::system(),
        }
    }
}

/// Runs the Weather with the process's arguments, and returns its exit
/// code.
#[must_use]
pub fn run() -> glib::ExitCode {
    PROGRAM.run(|| application(&Sources::system()))
}

/// The Weather's application -- the kit's, which says the version and
/// opens the settings as it is launched -- its actions and search provider
/// in place, reading `sources`.
#[must_use]
pub fn application(sources: &Sources) -> adw::Application {
    let application = program::application(&PROGRAM, gio::ApplicationFlags::empty());
    application.set_inactivity_timeout(INACTIVITY);
    application.connect_startup(|_| started(resources::register()));
    // Served as the application registers on the bus, before its name is
    // asked for, so that the shell's first call, which the bus starts
    // Weather for, finds them (`program::on_registration`): on the settings
    // the launch opened, and none where it opened none.
    program::on_registration(&application, {
        let sources = sources.clone();
        move |application, connection, _| {
            let Some(settings) = program::settings(application) else {
                return;
            };
            // The object is served as long as the connection lasts: nothing
            // unregisters it.
            let _ = search_provider::registered(
                Some(connection),
                application,
                &sources,
                search_provider::Places::of(&settings),
            );
            // The entry lives as long as the application: the handlers
            // that work it out again hold it.
            let _ = date_menu::registered(
                Some(connection),
                application,
                &sources,
                search_provider::Places::of(&settings),
            );
        }
    });
    program::connect_activate(&application, {
        let sources = sources.clone();
        move |application, settings| {
            window_of(application, settings, &sources).present();
        }
    });
    actions(&application, sources);
    application
}

/// The program's icons, registered as the application starts; without
/// them the window shows no pictures of the weather, which the journal
/// says.
pub fn started(registered: Result<(), glib::Error>) {
    match registered {
        Ok(()) => resources::icons(),
        Err(error) => atomos_journal::say(
            Priority::Error,
            &APP_RESOURCES_NOT_REGISTERED,
            format_args!(
                "the icons could not be registered: {}",
                atomos_error::said(&error)
            ),
        ),
    }
}

/// The Weather's window: the one open, or one made with `settings`.
fn window_of(
    application: &adw::Application,
    settings: &gio::Settings,
    sources: &Sources,
) -> Window {
    open_window(application).unwrap_or_else(|| Window::new(application, settings, sources))
}

/// The Weather's window, as [`window_of`] gives it, with the settings the
/// launch opened; none before a launch has opened them.
fn launched_window(application: &adw::Application, sources: &Sources) -> Option<Window> {
    program::settings(application).map(|settings| window_of(application, &settings, sources))
}

/// The Weather's window, where it is open.
#[must_use]
pub fn open_window(application: &adw::Application) -> Option<Window> {
    application
        .windows()
        .into_iter()
        .find_map(|window| window.downcast::<Window>().ok())
}

/// The actions the search provider activates (upstream's `show-location`
/// and `show-search`): a result's place shown, by the result's name
/// ([`Found`]); the
/// places search opened with the shell's text, which upstream dropped (F6).
fn actions(application: &adw::Application, sources: &Sources) {
    let place = gio::ActionEntry::builder("show-place")
        .parameter_type(Some(glib::VariantTy::STRING))
        .activate({
            let sources = sources.clone();
            move |application: &adw::Application, _, parameter| {
                let window = launched_window(application, &sources);
                let found = parameter
                    .and_then(glib::Variant::str)
                    .and_then(|word| word.parse::<Found>().ok());
                if let (Some(window), Some(found)) = (window, found) {
                    window.show(match &found {
                        Found::Current => "",
                        Found::Place(identifier) => identifier,
                    });
                    window.present();
                }
            }
        })
        .build();
    let search = gio::ActionEntry::builder("show-search")
        .parameter_type(Some(glib::VariantTy::STRING))
        .activate({
            let sources = sources.clone();
            move |application: &adw::Application, _, parameter| {
                let window = launched_window(application, &sources);
                if let (Some(window), Some(text)) = (window, parameter.and_then(glib::Variant::str))
                {
                    window.present();
                    window.search(text);
                }
            }
        })
        .build();
    application.add_action_entries([place, search]);
}
