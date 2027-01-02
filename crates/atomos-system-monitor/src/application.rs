// SPDX-License-Identifier: GPL-3.0-or-later

//! The application: what the System Monitor is, its command line and its
//! window (upstream's `GsmApplication`, `src/application.cpp`). Its actions
//! are the kit's: `app.quit`, `app.about`, `app.shortcuts` and `app.help`,
//! with their keys and the primary menu's standard group (the rulebook,
//! R7.1 and R23.2).
//!
//! The System Monitor is unique, as upstream: a second launch shows the
//! window of the first, at the page its command line names (upstream's
//! `-p`, `-r` and `-f`), which is shown but not kept as the page to open
//! at next (the rulebook, R8.3). The kit opens the settings as it is
//! launched, so that a missing schema is said on the command line and the
//! program ends, rather than GLib aborting it. The system is read by the model's reader
//! over the machine's own `/proc`, `/sys` and `/etc`
//! ([`atomos_system_monitor_model::reader::Reader`]); where it cannot be
//! opened the window says so and stays empty.

use std::path::Path;

use adw::prelude::*;
use atomos_desktop_kit::program::{self, Keyboard, Licence, Origin, Program};
use atomos_gettext::Message;
use atomos_journal::Priority;
use atomos_system_monitor_model::command_line::switches;
use atomos_system_monitor_model::reader::Reader;
use atomos_system_monitor_model::sample::Source;

use crate::keys;
use crate::messages::{self, DOMAIN, translated};
use crate::settings::SCHEMA;
use crate::window::Window;

/// The System Monitor.
pub static PROGRAM: Program = Program {
    identifier: SCHEMA,
    name: messages::SYSTEM_MONITOR.identifier,
    summary: messages::SUMMARY.identifier,
    about: messages::ABOUT,
    domain: DOMAIN,
    stylesheet: include_str!("../data/style.css"),
    licence: Licence::Gpl3OrLater,
    origin: Origin {
        project: "GNOME System Monitor",
        version: "51.1",
        // Upstream's about dialog's (`src/interface.cpp`).
        copyright: "Copyright \u{a9} 2001-2004 Kevin Vandersloot\nCopyright \u{a9} 2005-2007 Beno\u{ee}t Dejean\nCopyright \u{a9} 2011 Chris K\u{fc}hl",
        // Upstream's about dialog, its developers and then its artist.
        authors: &[
            "Kevin Vandersloot",
            "Erik Johnsson",
            "Jorgen Scheibengruber",
            "Beno\u{ee}t Dejean",
            "Paolo Borelli",
            "Karl Lattimer",
            "Chris K\u{fc}hl",
            "Robert Roth",
            "Stefano Facchini",
            "Jacob Barkdull",
            "Ond\u{159}ej M\u{ed}chal",
            "Baptiste Mille-Mathias",
        ],
        licence: Licence::Gpl2OrLater,
    },
    sources: &[],
    manual: "desktop/system-monitor",
    preferences: Some(crate::preferences::present),
    close: program::CLOSE_WINDOW,
    keys: &keys::TABLE,
    keyboard: Keyboard::Application,
    command_line: &atomos_system_monitor_model::command_line::COMMAND_LINE,
};

/// Runs the System Monitor with the process's arguments, and returns its
/// exit code.
#[must_use]
pub fn run() -> glib::ExitCode {
    PROGRAM.run(|| application(|| machine(Path::new("/"))))
}

/// The state of the machine whose root is `root` -- the machine's own,
/// `/` -- read: none where its `/proc` or `/etc/passwd` cannot be read,
/// which the journal says, as it says a firmware's word on the memory
/// installed that does not read.
#[must_use]
pub fn machine(root: &Path) -> Option<Box<dyn Source>> {
    match Reader::open(root) {
        Ok(reader) => {
            if let Some(unread) = reader.installed_unread() {
                crate::journal::system_unread(
                    Priority::Warning,
                    format_args!(
                        "the memory installed could not be read, so the memory the system can \
                         use is said: {}",
                        atomos_desktop_kit::journal::said(unread)
                    ),
                );
            }
            Some(Box::new(reader))
        }
        Err(error) => {
            crate::journal::system_unread(
                Priority::Error,
                format_args!(
                    "the system could not be read: {}",
                    atomos_desktop_kit::journal::said(&error)
                ),
            );
            None
        }
    }
}

/// The System Monitor's application -- the kit's, which says the version
/// and opens the settings as it is launched -- its options in place, its
/// window fed by what `source` makes when it opens.
#[must_use]
pub fn application(source: fn() -> Option<Box<dyn Source>>) -> adw::Application {
    let application = program::application(&PROGRAM, gio::ApplicationFlags::HANDLES_COMMAND_LINE);
    for (name, short, description) in options() {
        application.add_main_option(
            name,
            glib::Char::from(short),
            glib::OptionFlags::NONE,
            glib::OptionArg::None,
            &translated(description),
            None,
        );
    }
    program::connect_activate(&application, move |application, settings| {
        activated(application, settings, source);
    });
    program::connect_command_line(&application, move |application, settings, line| {
        commanded(application, settings, line, source)
    });
    application
}

/// The command line, in the primary instance -- this launch's or the one
/// already running: the window shown, at the page it names.
fn commanded(
    application: &adw::Application,
    settings: &gio::Settings,
    line: &gio::ApplicationCommandLine,
    source: fn() -> Option<Box<dyn Source>>,
) -> glib::ExitCode {
    let window = activated(application, settings, source);
    if let Some(name) = page(&line.options_dict()) {
        window.show_page_once(name);
    }
    glib::ExitCode::SUCCESS
}

/// The options GLib's parser reads until the own application library
/// reads the model's tree (05-uiapplication1): each page's switch by the
/// name and letter the model's tree gives it ([`switches`]), so that the
/// two readers take one set of switches -- the version is the kit's
/// (`program::VERSION_OPTION`). Each with its letter (0 for none) and its
/// help.
#[must_use]
pub fn options() -> Vec<(&'static str, u8, Message)> {
    switches()
        .map(|(long, short, page)| {
            (
                long,
                short,
                match page {
                    "processes" => messages::OPTION_PROCESSES,
                    "resources" => messages::OPTION_RESOURCES,
                    _ => messages::OPTION_FILE_SYSTEMS,
                },
            )
        })
        .collect()
}

/// The page the options name, as upstream reads them: the first of the
/// model's [`switches`] -- Processes before Resources before File Systems
/// -- that they hold.
#[must_use]
pub fn page(options: &glib::VariantDict) -> Option<&'static str> {
    switches()
        .find(|(long, _, _)| options.contains(long))
        .map(|(_, _, page)| page)
}

/// The window, shown again where it is open; made and fed by `source`
/// where it is not.
fn activated(
    application: &adw::Application,
    settings: &gio::Settings,
    source: fn() -> Option<Box<dyn Source>>,
) -> Window {
    if let Some(window) = application.active_window().and_downcast::<Window>() {
        window.present();
        return window;
    }
    let window = Window::new(application, settings, source());
    window.present();
    window.start();
    window
}
