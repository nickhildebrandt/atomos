// SPDX-License-Identifier: GPL-3.0-or-later

//! The application: what the Calculator is, its command line, its actions
//! beyond the kit's, and its windows (GNOME Calculator 51.1's
//! `src/gnome-calculator.vala`). The kit gives it the actions every app has
//! -- the about dialog, the shortcuts, the manual, the preferences -- and
//! the Calculator replaces one of them, `app.quit`, which asks first where
//! several windows are open (the rulebook, R7.1's exception) and then quits
//! as the kit's does, through `program::quit`.
//!
//! Every launch is a process of its own (`NON_UNIQUE`, as upstream), and
//! `app.new-window` opens a second window in it, which shares the person's
//! names with the first. The settings are opened before anything else, so
//! that a missing schema is said on the command line and the program ends,
//! rather than GLib aborting it, and written through as the program ends.
//! `--solve` answers without a window, and without a display.

use std::cell::RefCell;
use std::ops::ControlFlow;
use std::path::Path;
use std::rc::Rc;

use adw::prelude::*;
use atomos_desktop_kit::program::{self, Keyboard, Library, Licence, Origin, Program};
use atomos_desktop_kit::{journal, settings, translation};
use atomos_journal::Priority;

use crate::command_line;
use crate::keys;
use crate::messages::{self, DOMAIN, translated};
use crate::names::{self, Names};
use crate::settings::{Mode, SCHEMA};
use crate::window::Window;

/// The Calculator.
pub static PROGRAM: Program = Program {
    identifier: SCHEMA,
    name: messages::CALCULATOR.identifier,
    summary: messages::SUMMARY.identifier,
    about: messages::ABOUT.identifier,
    domain: DOMAIN,
    stylesheet: include_str!("../data/style.css"),
    licence: Licence::Gpl3OrLater,
    origin: Origin {
        project: "GNOME Calculator",
        version: "51.1",
        copyright: "\u{a9} 1986\u{2013}2026 The Calculator authors",
        // The developers of upstream's about dialog, by name
        // (`src/gnome-calculator.vala`, `about_cb`).
        authors: &[
            "Robert Roth",
            "Robert Ancell",
            "Klaus Niederkr\u{fc}ger",
            "Robin Sonefors",
            "Rich Burridge",
        ],
        // Upstream conveys it as GPL-3.0-or-later: it links MPFR and MPC,
        // which are LGPL-3.0-or-later (`COPYING`, and its about dialog).
        licence: Licence::Gpl3OrLater,
    },
    libraries: &LIBRARIES,
    sources: &[],
    manual: "desktop/calculator",
    preferences: Some(preferences),
    close: program::CLOSE_WINDOW,
    keys: &keys::TABLE,
    keyboard: Keyboard::Application,
};

/// The libraries the Calculator links beyond the toolkit, as its program's
/// dynamic section names them: the numbers' (GMP, MPFR, MPC) and the
/// display's (GtkSourceView).
pub const LIBRARIES: [Library; 4] = [
    Library {
        name: "GMP",
        package: "libgmp10",
    },
    Library {
        name: "MPFR",
        package: "libmpfr6",
    },
    Library {
        name: "MPC",
        package: "libmpc3",
    },
    Library {
        name: "GtkSourceView",
        package: "libgtksourceview-5-0",
    },
];

/// Shows the preferences over `window`, where it is a Calculator's: the
/// dialog binds that window's settings and equation.
pub fn preferences(window: &gtk::Window) {
    if let Some(window) = window.downcast_ref::<Window>() {
        window.show_preferences();
    }
}

/// What the command line asked of the window, and the settings opened for
/// it before the application started.
#[derive(Debug, Default)]
struct Launch {
    /// The settings, once opened.
    settings: Option<gio::Settings>,
    /// The mode `--mode` named.
    mode: Option<Mode>,
    /// The equations `--equation` gave.
    equation: Option<String>,
}

/// Runs the Calculator with the process's arguments, and returns its exit
/// code.
#[must_use]
pub fn run() -> glib::ExitCode {
    translate_from(Path::new(program::LOCALE_DIRECTORY));
    application().run()
}

/// Binds the Calculator's messages to the catalogues under `directory`.
/// Where the binding is refused, the journal says so and the messages
/// stay English.
pub fn translate_from(directory: &Path) {
    if let Err(error) = translation::bind(DOMAIN, directory) {
        journal::failed(
            Priority::Warning,
            "the translations could not be bound",
            &error,
        );
    }
}

/// The Calculator's application, its options and actions in place.
#[must_use]
pub fn application() -> adw::Application {
    let application = program::application(&PROGRAM, gio::ApplicationFlags::NON_UNIQUE);
    let launch = Rc::new(RefCell::new(Launch::default()));
    let names = Names::kept_in(&names::directory(), &application);
    options(&application);
    application.connect_handle_local_options({
        let launch = launch.clone();
        move |_, options| local_options(options, &mut launch.borrow_mut())
    });
    application.connect_startup(|_| {
        sourceview5::init();
        // GTK's own startup, before this, ends the program where there is
        // no display: there is always the one.
        gtk::gdk::Display::default()
            .iter()
            .for_each(crate::style::follow);
    });
    application.connect_shutdown(|_| gio::Settings::sync());
    application.connect_activate({
        let names = names.clone();
        move |application| activated(application, &launch.borrow(), &names)
    });
    actions(&application, &names);
    application
}

/// The command line's options, described in the user's language.
fn options(application: &adw::Application) {
    let option =
        |name: &str, short: u8, argument: glib::OptionArg, message, value: Option<&str>| {
            application.add_main_option(
                name,
                glib::Char::from(short),
                glib::OptionFlags::NONE,
                argument,
                &translated(message),
                value,
            );
        };
    option(
        "mode",
        b'm',
        glib::OptionArg::String,
        messages::OPTION_MODE,
        Some("mode"),
    );
    option(
        "solve",
        b's',
        glib::OptionArg::String,
        messages::OPTION_SOLVE,
        Some("equation"),
    );
    option(
        "equation",
        b'e',
        glib::OptionArg::String,
        messages::OPTION_EQUATION,
        Some("equation"),
    );
    option(
        "version",
        b'v',
        glib::OptionArg::None,
        messages::OPTION_VERSION,
        None,
    );
}

/// What the options ask before the application starts: the version, an
/// answer, or a window to open, for which the settings are opened now.
fn local_options(options: &glib::VariantDict, launch: &mut Launch) -> ControlFlow<glib::ExitCode> {
    if options.contains("version") {
        glib::g_print!("atomos-calculator {}\n", atomos_version::STATED);
        return ControlFlow::Break(glib::ExitCode::SUCCESS);
    }
    let opened = match settings::open(SCHEMA) {
        Ok(opened) => opened,
        Err(error) => {
            glib::g_printerr!("{}\n", atomos_error::said(&error));
            return ControlFlow::Break(glib::ExitCode::FAILURE);
        }
    };
    if let Ok(Some(expression)) = options.lookup::<String>("solve") {
        return ControlFlow::Break(command_line::answered(&expression, &opened));
    }
    launch.mode = options
        .lookup::<String>("mode")
        .ok()
        .flatten()
        .map(|word| Mode::of_word(&word).unwrap_or_default());
    launch.equation = options.lookup::<String>("equation").ok().flatten();
    launch.settings = Some(opened);
    ControlFlow::Continue(())
}

/// The application's first window, shown with what the command line asked
/// of it; a later activation shows the newest window again.
fn activated(application: &adw::Application, launch: &Launch, names: &Names) {
    if let Some(window) = application.active_window() {
        window.present();
        return;
    }
    if let Some(settings) = &launch.settings {
        let window = Window::new(application, settings, names);
        window.present();
        window.enter(launch.equation.as_deref());
        window.show_mode(launch.mode);
    }
}

/// The application's actions beyond the kit's: a new window, and quitting,
/// which asks first where more than one window is open. The kit installed
/// its own `app.quit` as the application was made; this one replaces it.
fn actions(application: &adw::Application, names: &Names) {
    let names = names.clone();
    let new_window = gio::ActionEntry::builder("new-window")
        .activate(move |application: &adw::Application, _, _| {
            if let Some(window) = application.active_window().and_downcast::<Window>() {
                Window::new(application, &window.settings(), &names).present();
            }
        })
        .build();
    let quit = gio::ActionEntry::builder("quit")
        .activate(|application: &adw::Application, _, _| quit(application))
        .build();
    application.add_action_entries([new_window, quit]);
}

/// Quits, after asking where more than one window is open (upstream's
/// "Close All?"): the kit's quit closes every window's dialogs and then the
/// window, so that it saves what it keeps, and ends the application.
fn quit(application: &adw::Application) {
    if application.windows().len() < 2 {
        program::quit(application);
        return;
    }
    let dialog = adw::AlertDialog::new(
        Some(&translated(messages::CLOSE_ALL)),
        Some(&translated(messages::CLOSE_ALL_QUESTION)),
    );
    dialog.add_responses(&[
        ("cancel", &translated(messages::CANCEL)),
        ("close-all", &translated(messages::CLOSE_ALL_RESPONSE)),
    ]);
    dialog.set_response_appearance("close-all", adw::ResponseAppearance::Destructive);
    dialog.set_default_response(Some("cancel"));
    dialog.set_close_response("cancel");
    // The response comes while the question is closing: the kit's quit
    // runs once it has.
    dialog.connect_response(
        Some("close-all"),
        glib::clone!(
            #[weak]
            application,
            move |_, _| {
                glib::idle_add_local_once(move || program::quit(&application));
            }
        ),
    );
    dialog.present(application.active_window().as_ref());
}
