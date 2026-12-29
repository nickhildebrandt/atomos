// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/application.vala`, `src/window.vala`; ported to Rust on the
//! kit, the alarms the alarm service's and the Shell's world clocks service replaced by the
//! desktop shell's interfaces.
//!
//! The application: what the Clocks are, their command line, the actions
//! of the ringing page's Stop and Snooze, and the window (GNOME Clocks'
//! `src/application.vala`).
//!
//! The application is unique, as upstream: a second launch shows the
//! window of the first. Its alarms and timers are the alarm service's,
//! which rings them, and sends their notifications, whether Clocks runs or
//! not (D31, decision 0138). The kit opens the settings as it is
//! launched, so that a missing schema is said on the command line and the
//! program ends, rather than GLib aborting it. Upstream's service for
//! GNOME Shell's world clocks is not ported (the porting specification's
//! section 8): the Clocks are the desktop shell's provider of their
//! stopwatches and world clocks instead (decision 0262,
//! [`crate::provider`]), and the actions of a stopwatch's live item are the
//! application's. Its search provider is served by the shell's interface
//! ([`crate::search_provider`]), and the actions its results run are the
//! application's too: `add-location`, upstream's, and `show-world`.

use adw::prelude::*;
use atomos_clocks_interface::files;
use atomos_desktop_kit::program::{self, Keyboard, Licence, Origin, Program};
use atomos_journal::Priority;
use atomos_journal::message::clocks::CLOCKS_WINDOW_NOT_OPENED;
use atomos_journal::message::desktop::APP_RESOURCES_NOT_REGISTERED;

use crate::clock::{Clock, Unstarted};
use crate::keys;
use crate::locale;
use crate::messages::{self, DOMAIN};
use crate::provider;
use crate::resources;
use crate::search_provider::{self, ADD_LOCATION, SHOW_WORLD};
use crate::settings::{SCHEMA, desktop_interface};
use crate::stopwatch_item::StopwatchItem;
use crate::stopwatches;
use crate::window::Window;

/// The Clocks.
pub static PROGRAM: Program = Program {
    identifier: SCHEMA,
    name: messages::CLOCKS.identifier,
    summary: messages::SUMMARY.identifier,
    about: messages::ABOUT,
    domain: DOMAIN,
    stylesheet: include_str!("../data/style.css"),
    licence: Licence::Gpl3OrLater,
    origin: Origin {
        project: "GNOME Clocks",
        version: "51.0",
        copyright: UPSTREAM_COPYRIGHT,
        authors: &UPSTREAM_AUTHORS,
        licence: Licence::Gpl2OrLater,
    },
    sources: &[],
    manual: "desktop/clocks",
    // The Clocks have no preferences: the clock format is the desktop's
    // (the rulebook, R23.10).
    preferences: None,
    close: program::CLOSE_WINDOW,
    keys: &keys::TABLE,
    keyboard: Keyboard::Application,
    command_line: &atomos_clocks_model::command_line::COMMAND_LINE,
};

/// GNOME Clocks' copyright, as its about dialog states it
/// (`src/window.vala`, `on_about_activate`), as text: the kit escapes it
/// for the about dialog, which reads it as markup.
const UPSTREAM_COPYRIGHT: &str = "\u{a9} 2011 Collabora Ltd.\n\
     \u{a9} 2012-2013 Collabora Ltd., Seif Lotfy, Emily Gonyer, Eslam Mostafa, Paolo Borelli, Volker Sobek\n\
     \u{a9} 2019-2020 Bilal Elmoussaoui & Zander Brown et al";

/// GNOME Clocks' developers, as its about dialog lists them, in its
/// order (`src/window.vala`, `on_about_activate`).
const UPSTREAM_AUTHORS: [&str; 15] = [
    "Alex Anthony",
    "Paolo Borelli",
    "Allan Day",
    "Piotr Dr\u{105}g",
    "Emily Gonyer",
    "Evgeny Bobkin",
    "Ma\u{eb}l Lavault",
    "Seif Lotfy",
    "William Jon McCann",
    "Eslam Mostafa",
    "Bastien Nocera",
    "Volker Sobek",
    "Jakub Steiner",
    "Bilal Elmoussaoui",
    "Zander Brown",
];

/// Runs the Clocks with the process's arguments, and returns its exit
/// code; `GStreamer`, which its bells ring through by GTK's media files,
/// started first, which is what it takes (`atomos_gstreamer`).
#[must_use]
pub fn run(_gstreamer: atomos_gstreamer::Start) -> glib::ExitCode {
    PROGRAM.run(application)
}

/// The Clocks' application: the kit's, which says the version and opens
/// the settings as it is launched, with the Clocks' actions and window.
#[must_use]
pub fn application() -> adw::Application {
    let application = program::application(&PROGRAM, gio::ApplicationFlags::empty());
    // The shell's lists and its search, served as the application
    // registers on the bus, before its name is asked for, so that the
    // shell's first call, which the bus starts the Clocks for, finds them
    // (`program::on_registration`): the lists on the settings the launch
    // opened, and none where it opened none. The lists are held by the
    // handlers they connect to the application, which lasts as long as the
    // process; nothing unregisters the search.
    program::on_registration(&application, |application, connection, path| {
        if let Some(settings) = program::settings(application) {
            let _ = provider::provided_on(application, connection, path, &settings);
        }
        let _ = search_provider::registered(
            Some(connection),
            path,
            application,
            search_provider::Times::system(),
        );
    });
    program::ends_idle_as_a_service(&application, search_provider::IDLE);
    application.connect_startup(|_| started(resources::register()));
    application.connect_shutdown(|application| {
        for window in windows_of(application) {
            // The stopwatches' last change, which would wait half a second
            // to settle, is written before the program ends.
            window.stopwatch().flush();
        }
    });
    program::connect_activate(&application, activated);
    actions(&application);
    application
}

/// The program's icons and sounds, registered as the application starts;
/// without them the window shows no icons of its own and the bells are
/// silent, which the journal says.
pub fn started(registered: Result<(), glib::Error>) {
    match registered {
        Ok(()) => resources::icons(),
        Err(error) => atomos_journal::say(
            Priority::Error,
            &APP_RESOURCES_NOT_REGISTERED,
            format_args!(
                "the icons and sounds could not be registered: {}",
                atomos_error::said(&error)
            ),
        ),
    }
}

/// Shows the window, made the first time with the system's clock.
fn activated(application: &adw::Application, settings: &gio::Settings) {
    if let Some(window) = window_of(application) {
        window.present();
        return;
    }
    opened(application, settings, Clock::system(locale::words()));
}

/// The window, shown at the face `page`: the one open, or one opened on
/// the settings the launch opened; none where none is open and the launch
/// opened none, or where it could not be opened, which the journal says.
fn shown(application: &adw::Application, page: &str) -> Option<Window> {
    if window_of(application).is_none() {
        activated(application, &program::settings(application)?);
    }
    let window = window_of(application)?;
    window.set_page(page);
    window.present();
    Some(window)
}

/// Shows the window of `application` on `clock`; none, said to the
/// journal, where the system's clock could not be watched.
pub fn opened(
    application: &adw::Application,
    settings: &gio::Settings,
    clock: Result<Clock, Unstarted>,
) {
    match clock {
        Ok(clock) => {
            let window = Window::new(application, settings, &clock, desktop_interface());
            window.present();
            // Read after the window is shown, so that it shows at once; the
            // reading runs on by itself, its end waited for by nobody.
            let _reading = window
                .stopwatch()
                .keep_in(stopwatches::file(), gio::File::for_path(files::BOOT_ID));
        }
        Err(error) => atomos_journal::say(
            Priority::Error,
            &CLOCKS_WINDOW_NOT_OPENED,
            format_args!(
                "the clock could not be started: {}",
                atomos_error::said(&error)
            ),
        ),
    }
}

/// The Clocks' window, where it is open.
fn window_of(application: &adw::Application) -> Option<Window> {
    windows_of(application).next()
}

/// The Clocks windows of the application.
fn windows_of(application: &adw::Application) -> impl Iterator<Item = Window> {
    application
        .windows()
        .into_iter()
        .filter_map(|window| window.downcast::<Window>().ok())
}

/// The actions of a ringing alarm's notification and page -- stop and
/// snooze, with the alarm's identifier --, of a stopwatch's live item in
/// the shell -- pause, start again and reset, with the stopwatch's -- and
/// of the shell's search: a place's clock shown, added where it is not
/// kept, with the place's identifier, and the world clocks shown; the
/// window opened where it is not, with the settings the launch opened.
fn actions(application: &adw::Application) {
    let located = gio::ActionEntry::builder(ADD_LOCATION)
        .parameter_type(Some(glib::VariantTy::STRING))
        .activate(|application: &adw::Application, _, place| {
            // The world clocks shown; the place located on them where the
            // action names one.
            let window = shown(application, "world");
            window
                .zip(place.and_then(glib::Variant::str))
                .map_or_default(|(window, place)| window.world().locate(place));
        })
        .build();
    let world = gio::ActionEntry::builder(SHOW_WORLD)
        .activate(|application: &adw::Application, _, _| {
            let _ = shown(application, "world");
        })
        .build();
    application.add_action_entries([located, world]);
    let stop = gio::ActionEntry::builder("stop-alarm")
        .parameter_type(Some(glib::VariantTy::STRING))
        .activate(|application: &adw::Application, _, alarm| {
            answered(application, alarm, |window, alarm| {
                window.alarm().stop(alarm);
            });
        })
        .build();
    let snooze = gio::ActionEntry::builder("snooze-alarm")
        .parameter_type(Some(glib::VariantTy::STRING))
        .activate(|application: &adw::Application, _, alarm| {
            answered(application, alarm, |window, alarm| {
                window.alarm().snooze(alarm);
            });
        })
        .build();
    application.add_action_entries([stop, snooze]);
    for (name, act) in [
        (
            provider::PAUSE_ACTION,
            (|stopwatch: &StopwatchItem| {
                let _ = stopwatch.pause();
            }) as fn(&StopwatchItem),
        ),
        (provider::START_ACTION, StopwatchItem::resume),
        (provider::RESET_ACTION, StopwatchItem::clear),
    ] {
        let action = gio::ActionEntry::builder(name)
            .parameter_type(Some(glib::VariantTy::STRING))
            .activate(move |application: &adw::Application, _, stopwatch| {
                answered(application, stopwatch, |window, stopwatch| {
                    if let Some(item) = window
                        .stopwatch()
                        .stopwatches()
                        .into_iter()
                        .find(|item| item.identifier() == stopwatch)
                    {
                        act(&item);
                    }
                });
            })
            .build();
        application.add_action_entries([action]);
    }
}

/// Answers the alarm or the stopwatch `target` names in the window.
fn answered(
    application: &adw::Application,
    target: Option<&glib::Variant>,
    answer: impl Fn(&Window, &str),
) {
    if let (Some(window), Some(target)) =
        (window_of(application), target.and_then(glib::Variant::str))
    {
        answer(&window, target);
    }
}
