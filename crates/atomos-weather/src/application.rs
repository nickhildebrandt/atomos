// SPDX-License-Identifier: GPL-3.0-or-later

//! The application: what the Weather is, its command line, its actions
//! `show-place` and `show-search`, its search provider and its date-menu
//! entry, and the window
//! (GNOME Weather 50.0's `src/app/application.ts` and `src/app/main.ts`).
//!
//! The application is unique, as upstream: a second launch shows the
//! window of the first. It is D-Bus-activatable (its desktop entry's
//! `DBusActivatable`, its `.service` file): the shell starts it with
//! `--gapplication-service` to ask its search provider and its date-menu
//! entry, which it serves itself at its own path (decision 0206 point 8,
//! decision 0262) where upstream ran a second process. A
//! service-only instance holds itself while it answers a call and ends
//! [`INACTIVITY`] after the last, as `GApplication`'s inactivity timeout
//! ends it. The settings are opened before anything else, so that a missing
//! schema is said on the command line and the program ends, rather than
//! GLib aborting it.

use std::cell::RefCell;
use std::ops::ControlFlow;
use std::path::Path;
use std::rc::Rc;

use adw::prelude::*;
use atomos_desktop_kit::program::{self, Keyboard, Licence, Origin, Program, Source};
use atomos_desktop_kit::{settings, translation};
use atomos_journal::Priority;
use atomos_journal::message::desktop::{APP_RESOURCES_NOT_REGISTERED, APP_TRANSLATIONS_NOT_BOUND};
use atomos_weather_model::search::Found;

use crate::clock::Clock;
use crate::date_menu;
use crate::forecasts::Service;
use crate::keys;
use crate::messages::{self, DOMAIN, translated};
use crate::resources;
use crate::search_provider;
use crate::settings::SCHEMA;
use crate::window::Window;

/// The Weather.
pub static PROGRAM: Program = Program {
    identifier: SCHEMA,
    name: messages::WEATHER.identifier,
    summary: messages::SUMMARY.identifier,
    about: messages::ABOUT.identifier,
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
    // The program links GTK, libadwaita and GLib alone.
    libraries: &[],
    sources: &SOURCES,
    manual: "desktop/weather",
    // The Weather has no preferences: its units are the system's (D1, the
    // rulebook, R23.10).
    preferences: None,
    close: program::CLOSE_WINDOW,
    keys: &keys::TABLE,
    keyboard: Keyboard::Application,
};

/// GNOME Weather 50.0's copyright, as its about dialog states it
/// (`src/app/window.ts`, `showAbout`).
const UPSTREAM_COPYRIGHT: &str = "Copyright 2013-2015 The Weather Developers";

/// GNOME Weather 50.0's developers and designers, as its about dialog lists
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
    translate_from(Path::new(program::LOCALE_DIRECTORY));
    application(&Sources::system()).run()
}

/// Binds the Weather's messages to the catalogues under `directory`. Where
/// the binding is refused, the journal says so and the messages stay
/// English.
pub fn translate_from(directory: &Path) {
    if let Err(error) = translation::bind(DOMAIN, directory) {
        // The kit's error says what could not be bound, and why.
        atomos_journal::say(
            Priority::Warning,
            &APP_TRANSLATIONS_NOT_BOUND,
            atomos_error::said(&error),
        );
    }
}

/// The Weather's application, its options, actions and search provider in
/// place, reading `sources`.
#[must_use]
pub fn application(sources: &Sources) -> adw::Application {
    let application = program::application(&PROGRAM, gio::ApplicationFlags::empty());
    application.set_inactivity_timeout(INACTIVITY);
    let opened = Rc::new(RefCell::new(None::<gio::Settings>));
    application.add_main_option(
        "version",
        glib::Char::from(b'v'),
        glib::OptionFlags::NONE,
        glib::OptionArg::None,
        &translated(messages::OPTION_VERSION),
        None,
    );
    application.connect_handle_local_options({
        let opened = opened.clone();
        move |_, options| {
            let settings = local_options(options)?;
            opened.replace(Some(settings));
            ControlFlow::Continue(())
        }
    });
    application.connect_startup({
        let sources = sources.clone();
        move |application| {
            started(resources::register());
            // The object is served as long as the connection lasts: nothing
            // unregisters it.
            let connection = application.dbus_connection();
            let _ = search_provider::registered(
                connection.as_ref(),
                application,
                &sources,
                search_provider::Places::system(),
            );
            // The entry lives as long as the application: the handlers
            // that work it out again hold it.
            let _ = date_menu::registered(
                connection.as_ref(),
                application,
                &sources,
                search_provider::Places::system(),
            );
        }
    });
    application.connect_activate({
        let (opened, sources) = (opened.clone(), sources.clone());
        move |application| {
            if let Some(window) = window_of(application, opened.borrow().as_ref(), &sources) {
                window.present();
            }
        }
    });
    actions(&application, &opened, sources);
    application
}

/// What the options ask before the application starts: the version, or a
/// window, for which the settings are opened now.
fn local_options(options: &glib::VariantDict) -> ControlFlow<glib::ExitCode, gio::Settings> {
    if options.contains("version") {
        glib::g_print!("atomos-weather {}\n", atomos_version::STATED);
        return ControlFlow::Break(glib::ExitCode::SUCCESS);
    }
    match settings::open(SCHEMA) {
        Ok(opened) => ControlFlow::Continue(opened),
        Err(error) => {
            glib::g_printerr!("{}\n", atomos_error::said(&error));
            ControlFlow::Break(glib::ExitCode::FAILURE)
        }
    }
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

/// The Weather's window: the one open, or one made with `settings`; none
/// before the command line has opened the settings.
fn window_of(
    application: &adw::Application,
    settings: Option<&gio::Settings>,
    sources: &Sources,
) -> Option<Window> {
    if let Some(window) = open_window(application) {
        return Some(window);
    }
    settings.map(|settings| Window::new(application, settings, sources))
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
fn actions(
    application: &adw::Application,
    opened: &Rc<RefCell<Option<gio::Settings>>>,
    sources: &Sources,
) {
    let place = gio::ActionEntry::builder("show-place")
        .parameter_type(Some(glib::VariantTy::STRING))
        .activate({
            let (opened, sources) = (opened.clone(), sources.clone());
            move |application: &adw::Application, _, parameter| {
                let window = window_of(application, opened.borrow().as_ref(), &sources);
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
            let (opened, sources) = (opened.clone(), sources.clone());
            move |application: &adw::Application, _, parameter| {
                let window = window_of(application, opened.borrow().as_ref(), &sources);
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
