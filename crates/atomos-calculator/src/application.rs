// SPDX-License-Identifier: GPL-3.0-or-later

//! The application: what the Calculator is, its command line, its actions
//! beyond the kit's, and its windows (GNOME Calculator 51.1's
//! `src/gnome-calculator.vala`). The kit gives it the actions every app has
//! -- the about dialog, the shortcuts, the manual, the preferences -- and
//! the Calculator replaces one of them, `app.quit`, which has the session
//! keep every window before it quits as the kit's does, through
//! `program::quit`.
//!
//! One process keeps the person's windows, and with them the session
//! ([`Session`]): a later launch hands its command line to it, as the Text
//! Editor's does (upstream started a process per launch, each with one
//! window). The first launch opens the windows the session kept, or a new
//! one; a later launch shows the newest window. `--view` and `--equation`
//! open a tab with the view and the equation, in the new window where the
//! session kept none. `app.new-window` opens a window of one new tab, where
//! the windows hold fewer tabs than the session keeps
//! ([`Session::has_room`]); each tab is a workspace of its own (roadmap
//! M12.54). The settings are opened before anything else, so that a
//! missing schema is said on the command line and the program ends, rather
//! than GLib aborting it, and written
//! through as the program ends. `--solve` answers in the launching process,
//! without a window, and without a display.

use std::cell::OnceCell;
use std::ops::ControlFlow;
use std::path::Path;
use std::rc::Rc;

use adw::prelude::*;
use atomos_calculator_model::text::Text;
use atomos_calculator_model::workspace::worksheet::Worksheet;
use atomos_desktop_kit::program::{self, Keyboard, Library, Licence, Origin, Program};
use atomos_desktop_kit::{journal, settings, translation};
use atomos_journal::Priority;

use crate::command_line;
use crate::keys;
use crate::messages::{self, DOMAIN, translated};
use crate::search_provider::{self, SHOW_EQUATION};
use crate::session::{self, Restored, Session};
use crate::settings::{SCHEMA, View};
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
    close: "win.close-tab",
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

/// Shows the preferences over `window`, where it is a Calculator's.
pub fn preferences(window: &gtk::Window) {
    if let Some(window) = window.downcast_ref::<Window>() {
        window.show_preferences();
    }
}

/// What the application keeps beside its windows: the settings, opened
/// before it starts, and the session.
#[derive(Debug)]
struct Launch {
    /// The settings, once opened.
    settings: OnceCell<gio::Settings>,
    /// The session of the windows.
    session: Session,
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

/// The Calculator's application, its options and actions in place: one
/// process for every launch, its session kept in [`session::file`].
#[must_use]
pub fn application() -> adw::Application {
    made(
        gio::ApplicationFlags::HANDLES_COMMAND_LINE,
        Session::kept_in(session::file()),
    )
}

/// The Calculator's application for a caller that runs it in its own
/// process, as the window tests do: a process of its own, its windows kept
/// in `session`.
#[must_use]
pub fn prepared(session: &Session) -> adw::Application {
    made(
        gio::ApplicationFlags::HANDLES_COMMAND_LINE | gio::ApplicationFlags::NON_UNIQUE,
        session.clone(),
    )
}

/// The application of `flags`, its windows kept in `session`.
fn made(flags: gio::ApplicationFlags, session: Session) -> adw::Application {
    let application = program::application(&PROGRAM, flags);
    let launch = Rc::new(Launch {
        settings: OnceCell::new(),
        session,
    });
    options(&application);
    application.connect_handle_local_options({
        let launch = launch.clone();
        move |_, options| local_options(options, &launch)
    });
    // Served as the application registers on the bus, before its name is
    // asked for, so that the search the bus starts it for finds it
    // (`program::on_registration`); nothing unregisters it.
    program::on_registration(&application, |application, connection, _| {
        let _ = search_provider::registered(
            Some(connection),
            application,
            search_provider::Answers::system(),
        );
    });
    program::ends_idle_as_a_service(&application, search_provider::IDLE);
    application.connect_startup(|_| {
        sourceview5::init();
        crate::resources::loaded(crate::resources::register());
        // GTK's own startup, before this, ends the program where there is
        // no display: there is always the one.
        for display in gtk::gdk::DisplayManager::get().list_displays() {
            crate::style::follow(&display);
            crate::resources::icons(&display);
        }
    });
    application.connect_shutdown(|_| gio::Settings::sync());
    application.connect_command_line({
        let launch = launch.clone();
        move |application, line| commanded(application, line, &launch)
    });
    application.connect_activate({
        let launch = launch.clone();
        move |application| {
            if let Some(window) = shown(application, &launch, false) {
                window.present();
            }
        }
    });
    actions(&application, &launch);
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
        "view",
        b'm',
        glib::OptionArg::String,
        messages::OPTION_VIEW,
        Some("view"),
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

/// What the options ask in the launching process: the version, or an
/// answer; otherwise the settings are opened, and the command line goes
/// to the process that keeps the windows.
fn local_options(options: &glib::VariantDict, launch: &Launch) -> ControlFlow<glib::ExitCode> {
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
    let _ = launch.settings.set(opened);
    ControlFlow::Continue(())
}

/// A command line handed to the process that keeps the windows, its own
/// or a later launch's: the windows shown, and where it names a view or an
/// equation, a tab with them.
fn commanded(
    application: &adw::Application,
    line: &gio::ApplicationCommandLine,
    launch: &Launch,
) -> glib::ExitCode {
    let options = line.options_dict();
    let view = options
        .lookup::<String>("view")
        .ok()
        .flatten()
        .map(|word| View::of_word(&word).unwrap_or_default());
    let equation = options.lookup::<String>("equation").ok().flatten();
    let asked = view.is_some() || equation.is_some();
    shown(application, launch, asked).map_or(glib::ExitCode::FAILURE, |window| {
        window.show_view(view);
        window.enter(equation.as_deref());
        window.present();
        glib::ExitCode::SUCCESS
    })
}

/// The window a launch shows ([`launched`]); none before the settings are
/// open.
fn shown(application: &adw::Application, launch: &Launch, asked: bool) -> Option<Window> {
    let settings = launch.settings.get()?;
    Some(launched(application, settings, &launch.session, asked))
}

/// The window a launch shows, `asked` to show a view or an equation: the
/// active window, with a new tab where asked; where none is open, the
/// windows the session kept, the newest with a new tab where asked, or a
/// new window.
#[must_use]
pub fn launched(
    application: &adw::Application,
    settings: &gio::Settings,
    session: &Session,
    asked: bool,
) -> Window {
    if let Some(window) = application.active_window().and_downcast::<Window>() {
        if asked {
            window.open_tab(&Worksheet::default());
        }
        return window;
    }
    let (window, kept) = reopened(application, settings, session);
    if asked && kept {
        window.open_tab(&Worksheet::default());
    }
    window
}

/// Opens the windows `session` kept, or a new one where it kept none, and
/// says where its file could not be read; the newest window, and whether
/// the session kept it.
pub fn reopened(
    application: &adw::Application,
    settings: &gio::Settings,
    session: &Session,
) -> (Window, bool) {
    let (kept, said) = match session.restore() {
        Restored::Windows(kept) => (kept, None),
        Restored::SetAside(name) => (
            Vec::new(),
            Some(messages::text(&Text::with(
                messages::SESSION_SET_ASIDE,
                &[&name],
            ))),
        ),
        Restored::Refused => (Vec::new(), Some(translated(messages::SESSION_REFUSED))),
    };
    let mut opened: Vec<Window> = kept
        .iter()
        .map(|kept| Window::restored(application, settings, session, kept))
        .collect();
    let newest = opened.pop();
    let was_kept = newest.is_some();
    let newest = newest.unwrap_or_else(|| Window::new(application, settings, session));
    opened.iter().for_each(GtkWindowExt::present);
    newest.present();
    if let Some(said) = said {
        newest.toast(&said);
    }
    (newest, was_kept)
}

/// The application's actions beyond the kit's: a new window; an
/// expression opened in a tab of its own, what the shell's search opens
/// (`show-equation`, as `--equation` does); and quitting, which has the
/// session keep every window first. The kit installed its own `app.quit`
/// as the application was made; this one replaces it.
fn actions(application: &adw::Application, launch: &Rc<Launch>) {
    let entering = launch.clone();
    let equation = gio::ActionEntry::builder(SHOW_EQUATION)
        .parameter_type(Some(glib::VariantTy::STRING))
        .activate(move |application: &adw::Application, _, expression| {
            // No window where none can be shown: the settings did not open.
            shown(application, &entering, true).map_or_default(|window| {
                window.enter(expression.and_then(glib::Variant::str));
                window.present();
            });
        })
        .build();
    application.add_action_entries([equation]);
    let opening = launch.clone();
    let new_window = gio::ActionEntry::builder("new-window")
        .activate(move |application: &adw::Application, _, _| {
            if let Some(settings) = opening.settings.get() {
                Window::added(application, settings, &opening.session)
                    .iter()
                    .for_each(GtkWindowExt::present);
            }
        })
        .build();
    let quitting = launch.clone();
    let quit = gio::ActionEntry::builder("quit")
        .activate(move |application: &adw::Application, _, _| {
            quit(application, &quitting.session);
        })
        .build();
    application.add_action_entries([new_window, quit]);
}

/// Quits: the session keeps every window, and the kit's quit closes every
/// window's dialogs and then the window, and ends the application. Upstream
/// asked first where several windows were open ("Close All?"), which lost
/// them; the session opens them again, and so quitting asks nothing (the
/// rulebook, R7.1).
fn quit(application: &adw::Application, session: &Session) {
    session.quitting();
    program::quit(application);
}
