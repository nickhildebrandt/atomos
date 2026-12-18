// SPDX-License-Identifier: GPL-3.0-or-later

//! The application: what the Calculator is, its command line, its actions
//! beyond the kit's, and its windows (GNOME Calculator 51.1's
//! `src/gnome-calculator.vala`).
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
use atomos_desktop_kit::program::{self, Origin, Program};
use atomos_desktop_kit::{journal, settings, translation};
use atomos_journal::Priority;

use crate::command_line;
use crate::keys;
use crate::messages::{self, DOMAIN, translated};
use crate::names::{self, Names};
use crate::settings::{Mode, SCHEMA};
use crate::window::Window;

/// Where the manual's page of the Calculator is (upstream opened
/// `help:gnome-calculator`, the Mallard pages, which are not ported yet).
pub const MANUAL: &str = "https://atomos.ts13.de/manual/calculator/";

/// The Calculator.
pub static PROGRAM: Program = Program {
    identifier: SCHEMA,
    name: messages::CALCULATOR.identifier,
    summary: messages::SUMMARY.identifier,
    domain: DOMAIN,
    stylesheet: include_str!("../data/style.css"),
    licence: gtk::License::Gpl30,
    origin: Origin {
        project: "GNOME Calculator",
        version: "51.1",
        website: "https://apps.gnome.org/Calculator/",
        copyright: "\u{a9} 1986\u{2013}2026 The Calculator authors",
        licence: gtk::License::Gpl30,
    },
};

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
    let application =
        program::application(&PROGRAM, gio::ApplicationFlags::NON_UNIQUE, keys::sections);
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
    keys::set(&application);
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
            glib::g_printerr!("{}\n", atomos_journal::said(&error));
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

/// The application's actions beyond the kit's: a new window, the manual,
/// and quitting, which asks first where more than one window is open.
fn actions(application: &adw::Application, names: &Names) {
    let names = names.clone();
    let new_window = gio::ActionEntry::builder("new-window")
        .activate(move |application: &adw::Application, _, _| {
            if let Some(window) = application.active_window().and_downcast::<Window>() {
                Window::new(application, &window.settings(), &names).present();
            }
        })
        .build();
    let help = gio::ActionEntry::builder("help")
        .activate(|application: &adw::Application, _, _| {
            if let Some(window) = application.active_window().and_downcast::<Window>() {
                window.open_manual();
            }
        })
        .build();
    let quit = gio::ActionEntry::builder("quit")
        .activate(|application: &adw::Application, _, _| quit(application))
        .build();
    application.add_action_entries([new_window, help, quit]);
}

/// Quits, after asking where more than one window is open (upstream's
/// "Close All?"): each window is closed, so that it saves what it keeps.
fn quit(application: &adw::Application) {
    if application.windows().len() < 2 {
        close_all(application);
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
    // The response comes as the dialog closes, and the window under it
    // refuses to close until it is gone: the windows close after.
    dialog.connect_response(
        Some("close-all"),
        glib::clone!(
            #[weak]
            application,
            move |_, _| {
                glib::idle_add_local_once(move || close_all(&application));
            }
        ),
    );
    dialog.present(application.active_window().as_ref());
}

/// Closes every window, the application ending with the last.
fn close_all(application: &adw::Application) {
    for window in application.windows() {
        window.close();
    }
}
