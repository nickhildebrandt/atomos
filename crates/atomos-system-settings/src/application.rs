// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-control-center`: `shell/cc-application.c`; ported to Rust on the kit's
//! program, a panel it does not know said on the command line.
//!
//! The application: what the Settings are, their command line and their
//! window (upstream's `CcApplication`, `shell/cc-application.c`). Its
//! actions are the kit's: `app.quit`, `app.about`, `app.shortcuts` and
//! `app.help`, with their keys and the primary menu's standard group (the
//! rulebook, R7.1 and R23.2); and the two the shell's search runs
//! (decision 0262 point 5): `app.show-panel`, a page by its word, and
//! `app.show-search`, the window searching a text (upstream's
//! `launch-panel` and `--search`), the search provider's
//! ([`crate::search_provider`]).
//!
//! The Settings are unique, as upstream: a second launch shows the window
//! of the first, at the panel its command line names -- the way the shell's
//! quick settings open a panel, as `gnome-control-center wifi` does.
//!
//! The command line is upstream's, less what the port has no use for:
//! the kit's `--version`, `--list` (the panels' names), `--search` and the
//! panel to show. Upstream's `--verbose` raises its own log levels; atomos's
//! programs say what they say to the journal at its levels, and the
//! journal filters (CONTRIBUTING §12d). A panel it does not know is said on
//! the command line, where upstream logged a warning and showed the last
//! panel.

use std::ops::ControlFlow;
use std::path::Path;

use adw::prelude::*;
use atomos_desktop_kit::program::{self, Keyboard, Licence, Origin, Program};
use atomos_desktop_kit::{settings, translation};
use atomos_journal::Priority;
use atomos_journal::message::system_settings::SYSTEM_SETTINGS_NOT_SHOWN;
use atomos_system_settings_model::keyboard;
use atomos_system_settings_model::panel::{ALL, Panel};

use crate::keys;
use crate::messages::{self, DOMAIN, translated};
use crate::resources;
use crate::search_provider::{self, SHOW_PANEL, SHOW_SEARCH};
use crate::settings::{DESKTOP_INTERFACE, SCHEMA, keys as settings_keys};
use crate::sources::Sources;
use crate::window::Window;

/// The Settings.
pub static PROGRAM: Program = Program {
    identifier: SCHEMA,
    name: messages::SETTINGS.identifier,
    summary: messages::SUMMARY.identifier,
    about: messages::ABOUT,
    domain: DOMAIN,
    stylesheet: include_str!("../data/style.css"),
    licence: Licence::Gpl3OrLater,
    origin: Origin {
        project: "GNOME Settings",
        version: "52.alpha (6363126)",
        // As upstream's about dialog (`shell/cc-application.c`) states it:
        // "© 1998", and the metainfo's developer, "The GNOME Project",
        // whom it names as its authors.
        copyright: "Copyright 1998 The GNOME Project",
        authors: &["The GNOME Project"],
        licence: Licence::Gpl2OrLater,
    },
    sources: &[],
    manual: "desktop/settings",
    preferences: None,
    close: program::CLOSE_WINDOW,
    keys: &keys::TABLE,
    keyboard: Keyboard::Application,
    command_line: &atomos_system_settings_model::command_line::COMMAND_LINE,
};

/// Runs the Settings with the process's arguments, and returns its exit
/// code.
#[must_use]
pub fn run() -> glib::ExitCode {
    layouts_from(Path::new(program::LOCALE_DIRECTORY));
    PROGRAM.run(|| application(Sources::machine()))
}

/// Binds xkeyboard-config's names of the keyboard layouts to the
/// catalogues under `directory`, where xkb-data installs its own beside
/// every other package's, as the kit binds the Settings' own messages
/// (`Program::translate_from`): where the binding is refused, the journal
/// says so and the names stay English.
pub fn layouts_from(directory: &Path) {
    translation::bind_or_warn(keyboard::DOMAIN, directory);
}

/// The Settings' application -- the kit's, which says the version and
/// opens the settings as it is launched -- its options in place, its pages
/// fed from `sources`.
#[must_use]
pub fn application(sources: Sources) -> adw::Application {
    let application = program::application(&PROGRAM, gio::ApplicationFlags::HANDLES_COMMAND_LINE);
    application.add_main_option(
        "list",
        glib::Char::from(b'l'),
        glib::OptionFlags::NONE,
        glib::OptionArg::None,
        &translated(messages::OPTION_LIST),
        None,
    );
    application.add_main_option(
        "search",
        glib::Char::from(b's'),
        glib::OptionFlags::NONE,
        glib::OptionArg::String,
        &translated(messages::OPTION_SEARCH),
        Some("SEARCH"),
    );
    application.add_main_option(
        glib::OPTION_REMAINING,
        glib::Char::from(0),
        glib::OptionFlags::NONE,
        glib::OptionArg::StringArray,
        &translated(messages::OPTION_PANEL),
        Some("[PANEL]"),
    );
    program::connect_local_options(&application, |_, options, _| local_options(options));
    application.connect_startup(|_| {
        resources::registered(resources::register(), &mut atomos_journal::Process);
        resources::icons();
    });
    // Served as the application registers on the bus, before its name is
    // asked for, so that the search the bus starts it for finds it
    // (`program::on_registration`); nothing unregisters it.
    program::on_registration(&application, |application, connection, _| {
        let _ = search_provider::registered(Some(connection), application);
    });
    program::ends_idle_as_a_service(&application, search_provider::IDLE);
    actions(&application, &sources);
    program::connect_activate(&application, {
        let sources = sources.clone();
        move |application, settings| {
            shown(
                window(application, settings, &sources),
                &mut atomos_journal::Process,
            );
        }
    });
    program::connect_command_line(&application, move |application, settings, line| {
        commanded(application, settings, line, &sources)
    });
    application
}

/// What an activation -- a launcher's `Activate` on the bus, the dock's
/// (decision 0239) -- shows: the `window`, made where none was open,
/// presented, as upstream's activation presents it; where the settings a
/// window needs are not installed, which of them is missing, said to
/// `journal`.
pub fn shown(window: Result<Window, settings::Error>, journal: &mut dyn atomos_journal::Journal) {
    match window {
        Ok(window) => window.present(),
        Err(error) => journal.say(
            Priority::Error,
            &SYSTEM_SETTINGS_NOT_SHOWN,
            format_args!(
                "the Settings could not be shown: {}",
                atomos_desktop_kit::journal::said(&error)
            ),
        ),
    }
}

/// The actions the shell's search runs: `show-panel`, the window at the
/// page a word names -- a word that names none shows nothing, which the
/// journal says ([`search_provider::panel_of`]) -- and `show-search`, the
/// window searching a text; each window presented, on the settings the
/// launch opened, and none before it opened them.
fn actions(application: &adw::Application, sources: &Sources) {
    let panel = gio::ActionEntry::builder(SHOW_PANEL)
        .parameter_type(Some(glib::VariantTy::STRING))
        .activate({
            let sources = sources.clone();
            move |application: &adw::Application, _, parameter| {
                let Some(panel) = parameter
                    .and_then(glib::Variant::str)
                    .and_then(search_provider::panel_of)
                else {
                    return;
                };
                if let Some(own) = program::settings(application) {
                    shown(
                        window(application, &own, &sources)
                            .inspect(|window| window.show_panel(panel)),
                        &mut atomos_journal::Process,
                    );
                }
            }
        })
        .build();
    let search = gio::ActionEntry::builder(SHOW_SEARCH)
        .parameter_type(Some(glib::VariantTy::STRING))
        .activate({
            let sources = sources.clone();
            move |application: &adw::Application, _, parameter| {
                // The action's parameter is a string: GIO refuses any other.
                let text = parameter.and_then(glib::Variant::str).unwrap_or_default();
                if let Some(own) = program::settings(application) {
                    shown(
                        window(application, &own, &sources).inspect(|window| window.search(text)),
                        &mut atomos_journal::Process,
                    );
                }
            }
        })
        .build();
    application.add_action_entries([panel, search]);
}

/// What the options ask before the application starts, once the kit has
/// said the version or opened the settings: the panels' names; or a window,
/// for which the panel named is checked here, so that a word the program
/// does not know is said where the command was given.
fn local_options(options: &glib::VariantDict) -> ControlFlow<glib::ExitCode> {
    if options.contains("list") {
        for panel in ALL {
            program::print_literal(&format!("{}\n", panel.word()));
        }
        return ControlFlow::Break(glib::ExitCode::SUCCESS);
    }
    if let Some(word) = named(options).filter(|word| Panel::named(word).is_none()) {
        program::printerr_literal(&format!(
            "{}\n",
            atomos_gettext::filled(&translated(messages::UNKNOWN_PANEL), &[word])
        ));
        return ControlFlow::Break(glib::ExitCode::FAILURE);
    }
    ControlFlow::Continue(())
}

/// The panel the command line names, where it names one.
fn named(options: &glib::VariantDict) -> Option<String> {
    options
        .lookup::<Vec<String>>(glib::OPTION_REMAINING)
        .ok()
        .flatten()
        .and_then(|words| words.into_iter().next())
}

/// The command line, in the primary instance: the window shown, at the
/// panel it names, searching what it asks; or, where the settings a window
/// needs are not installed, which of them is missing, said on the command
/// line it came from.
fn commanded(
    application: &adw::Application,
    settings: &gio::Settings,
    line: &gio::ApplicationCommandLine,
    sources: &Sources,
) -> glib::ExitCode {
    let window = match window(application, settings, sources) {
        Ok(window) => window,
        Err(error) => {
            line.printerr_literal(&format!("{}\n", atomos_error::said(&error)));
            return glib::ExitCode::FAILURE;
        }
    };
    let options = line.options_dict();
    if let Some(panel) = named(&options).as_deref().and_then(Panel::named) {
        window.show_panel(panel);
    }
    if let Ok(Some(query)) = options.lookup::<String>("search") {
        window.search(&query);
    }
    window.present();
    glib::ExitCode::SUCCESS
}

/// The window, made where none is open: at the panel shown last, with the
/// Settings' `own` settings and the desktop's interface settings, whose
/// clock format the Date & Time page chooses -- installed with the
/// desktop.
///
/// # Errors
///
/// [`settings::Error`] where the interface settings are not installed.
fn window(
    application: &adw::Application,
    own: &gio::Settings,
    sources: &Sources,
) -> Result<Window, settings::Error> {
    if let Some(window) = application.active_window().and_downcast::<Window>() {
        return Ok(window);
    }
    let interface = settings::open(DESKTOP_INTERFACE)?;
    let window = Window::new(application, own, &interface, sources.clone());
    // Upstream opens at Wi-Fi where no panel was shown before; here at the
    // first panel that shows the machine, Network where it answers.
    match Panel::named(&own.string(settings_keys::LAST_PANEL)) {
        Some(last) => window.opened_at(last),
        None => window.opened_at_first(),
    }
    Ok(window)
}
