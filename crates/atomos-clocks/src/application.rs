// SPDX-License-Identifier: GPL-3.0-or-later

//! The application: what the Clocks are, their command line, the actions
//! of the ringing page's Stop and Snooze, and the window (GNOME Clocks
//! 51.0's `src/application.vala`).
//!
//! The application is unique, as upstream: a second launch shows the
//! window of the first. Its alarms and timers are the alarm service's,
//! which rings them, and sends their notifications, whether Clocks runs or
//! not (D31, decision 0138). The settings are opened before anything
//! else, so that a missing schema is said on the command line and the
//! program ends, rather than GLib aborting it. Upstream's service for
//! GNOME Shell's world clocks is not ported (the porting specification's
//! section 8): the Clocks are the atomos shell's provider of their
//! stopwatches and world clocks instead (decision 0262,
//! [`crate::provider`]), and the actions of a stopwatch's live item are the
//! application's. Its search provider is served by the shell's interface
//! ([`crate::search_provider`]), and the actions its results run are the
//! application's too: `add-location`, upstream's, and `show-world`.

use std::cell::RefCell;
use std::ops::ControlFlow;
use std::path::Path;
use std::rc::Rc;

use adw::prelude::*;
use atomos_clocks_interface::files;
use atomos_desktop_kit::program::{self, Keyboard, Licence, Origin, Program};
use atomos_desktop_kit::{journal, settings, translation};
use atomos_journal::Priority;

use crate::clock::{self, Clock};
use crate::keys;
use crate::locale;
use crate::messages::{self, DOMAIN, translated};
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
    about: messages::ABOUT.identifier,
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
    // The program links GTK, libadwaita and GLib alone (`readelf -d`): the
    // bells play through GTK's media backend, GStreamer, which GTK loads
    // as its own module.
    libraries: &[],
    sources: &[],
    manual: "desktop/clocks",
    // The Clocks have no preferences: the clock format is the desktop's
    // (the rulebook, R23.10).
    preferences: None,
    close: program::CLOSE_WINDOW,
    keys: &keys::TABLE,
    keyboard: Keyboard::Application,
};

/// GNOME Clocks 51.0's copyright, as its about dialog states it
/// (`src/window.vala`, `on_about_activate`), as text: the kit escapes it
/// for the about dialog, which reads it as markup.
const UPSTREAM_COPYRIGHT: &str = "\u{a9} 2011 Collabora Ltd.\n\
     \u{a9} 2012-2013 Collabora Ltd., Seif Lotfy, Emily Gonyer, Eslam Mostafa, Paolo Borelli, Volker Sobek\n\
     \u{a9} 2019-2020 Bilal Elmoussaoui & Zander Brown et al";

/// GNOME Clocks 51.0's developers, as its about dialog lists them, in its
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
/// code.
#[must_use]
pub fn run() -> glib::ExitCode {
    translate_from(Path::new(program::LOCALE_DIRECTORY));
    application().run()
}

/// Binds the Clocks' messages to the catalogues under `directory`. Where
/// the binding is refused, the journal says so and the messages stay
/// English.
pub fn translate_from(directory: &Path) {
    if let Err(error) = translation::bind(DOMAIN, directory) {
        journal::failed(
            Priority::Warning,
            "the translations could not be bound",
            &error,
        );
    }
}

/// The Clocks' application, its options and actions in place.
#[must_use]
pub fn application() -> adw::Application {
    let application = program::application(&PROGRAM, gio::ApplicationFlags::empty());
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
    // The shell's lists and its search, served as the application
    // registers on the bus, before its name is asked for, so that the
    // shell's first call, which the bus starts the Clocks for, finds them
    // (`program::on_registration`). The lists are held by the handlers
    // they connect to the application, which lasts as long as the process;
    // nothing unregisters the search.
    program::on_registration(&application, |application, connection, path| {
        let _ = provider::provided_on(application, connection, path, settings::open(SCHEMA));
        let _ = search_provider::registered(
            Some(connection),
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
        gio::Settings::sync();
    });
    actions(&application, &opened);
    application.connect_activate(move |application| {
        activated(application, opened.borrow().as_ref());
    });
    application
}

/// What the options ask before the application starts: the version, or a
/// window, for which the settings are opened now.
fn local_options(options: &glib::VariantDict) -> ControlFlow<glib::ExitCode, gio::Settings> {
    if options.contains("version") {
        glib::g_print!("atomos-clocks {}\n", atomos_version::STATED);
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

/// The program's icons and sounds, registered as the application starts;
/// without them the window shows no icons of its own and the bells are
/// silent, which the journal says.
pub fn started(registered: Result<(), glib::Error>) {
    match registered {
        Ok(()) => resources::icons(),
        Err(error) => journal::failed(
            Priority::Error,
            "the icons and sounds could not be registered",
            &error,
        ),
    }
}

/// Shows the window, made the first time with the system's clock.
fn activated(application: &adw::Application, settings: Option<&gio::Settings>) {
    if let Some(window) = window_of(application) {
        window.present();
        return;
    }
    if let Some(settings) = settings {
        opened(application, settings, Clock::system(locale::words()));
    }
}

/// The window, opened where it is not and shown at the face `page`; none
/// where it could not be opened, which the journal says.
fn shown(
    application: &adw::Application,
    settings: Option<&gio::Settings>,
    page: &str,
) -> Option<Window> {
    activated(application, settings);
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
    clock: Result<Clock, clock::Error>,
) {
    match clock {
        Ok(clock) => {
            let window = Window::new(application, settings, &clock, desktop_interface());
            window.present();
            // Read after the window is shown, so that it shows at once.
            window
                .stopwatch()
                .keep_in(stopwatches::file(), gio::File::for_path(files::BOOT_ID));
        }
        Err(error) => journal::failed(Priority::Error, "the clock could not be started", &error),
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
/// window opened where it is not, with the settings `opened` holds.
fn actions(application: &adw::Application, opened: &Rc<RefCell<Option<gio::Settings>>>) {
    let located = gio::ActionEntry::builder(ADD_LOCATION)
        .parameter_type(Some(glib::VariantTy::STRING))
        .activate({
            let opened = opened.clone();
            move |application: &adw::Application, _, place| {
                // The world clocks shown; the place located on them where
                // the action names one.
                let window = shown(application, opened.borrow().as_ref(), "world");
                window
                    .zip(place.and_then(glib::Variant::str))
                    .map_or_default(|(window, place)| window.world().locate(place));
            }
        })
        .build();
    let world = gio::ActionEntry::builder(SHOW_WORLD)
        .activate({
            let opened = opened.clone();
            move |application: &adw::Application, _, _| {
                let _ = shown(application, opened.borrow().as_ref(), "world");
            }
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
