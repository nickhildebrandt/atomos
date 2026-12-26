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
//! at next (the rulebook, R8.3). The settings are opened before anything else, so
//! that a missing schema is said on the command line and the program ends,
//! rather than GLib aborting it. The system is read by the model's reader
//! over the machine's own `/proc`, `/sys` and `/etc`
//! ([`atomos_system_monitor_model::reader::Reader`]); where it cannot be
//! opened the window says so and stays empty.

use std::cell::RefCell;
use std::ops::ControlFlow;
use std::path::Path;
use std::rc::Rc;

use adw::prelude::*;
use atomos_desktop_kit::program::{self, Keyboard, Licence, Origin, Program};
use atomos_desktop_kit::{settings, translation};
use atomos_journal::Priority;
use atomos_journal::message::desktop::APP_TRANSLATIONS_NOT_BOUND;
use atomos_journal::message::system_monitor::SYSTEM_MONITOR_SYSTEM_UNREAD;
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
    about: messages::ABOUT.identifier,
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
    libraries: &[],
    sources: &[],
    manual: "desktop/system-monitor",
    preferences: Some(crate::preferences::present),
    close: program::CLOSE_WINDOW,
    keys: &keys::TABLE,
    keyboard: Keyboard::Application,
};

/// The settings, opened before the application starts.
type Launch = Rc<RefCell<Option<gio::Settings>>>;

/// Runs the System Monitor with the process's arguments, and returns its
/// exit code.
#[must_use]
pub fn run() -> glib::ExitCode {
    translate_from(Path::new(program::LOCALE_DIRECTORY));
    application(|| machine(Path::new("/"))).run()
}

/// Binds the System Monitor's messages to the catalogues under
/// `directory`. Where the binding is refused, the journal says so and the
/// messages stay English.
pub fn translate_from(directory: &Path) {
    if let Err(error) = translation::bind(DOMAIN, directory) {
        atomos_journal::say(
            Priority::Warning,
            &APP_TRANSLATIONS_NOT_BOUND,
            atomos_error::said(&error),
        );
    }
}

/// The state of the machine whose root is `root` -- the machine's own,
/// `/` -- read: none where its `/proc` or `/etc/passwd` cannot be read,
/// which the journal says.
#[must_use]
pub fn machine(root: &Path) -> Option<Box<dyn Source>> {
    match Reader::open(root) {
        Ok(reader) => Some(Box::new(reader)),
        Err(error) => {
            atomos_journal::say(
                Priority::Error,
                &SYSTEM_MONITOR_SYSTEM_UNREAD,
                format_args!(
                    "the system under {} could not be read: {}",
                    root.display(),
                    atomos_error::said(&error)
                ),
            );
            None
        }
    }
}

/// The System Monitor's application, its options and actions in place,
/// its window fed by what `source` makes when it opens.
#[must_use]
pub fn application(source: fn() -> Option<Box<dyn Source>>) -> adw::Application {
    let application = program::application(&PROGRAM, gio::ApplicationFlags::HANDLES_COMMAND_LINE);
    let launch = Launch::default();
    let options = [
        ("version", b'v', messages::OPTION_VERSION),
        ("show-processes-tab", b'p', messages::OPTION_PROCESSES),
        ("show-resources-tab", b'r', messages::OPTION_RESOURCES),
        ("show-file-systems-tab", b'f', messages::OPTION_FILE_SYSTEMS),
    ];
    for (name, short, description) in options {
        application.add_main_option(
            name,
            glib::Char::from(short),
            glib::OptionFlags::NONE,
            glib::OptionArg::None,
            &translated(description),
            None,
        );
    }
    application.connect_handle_local_options({
        let launch = launch.clone();
        move |_, options| local_options(options, &launch)
    });
    application.connect_activate({
        let launch = launch.clone();
        move |application| {
            activated(application, &launch, source);
        }
    });
    application.connect_command_line(move |application, line| {
        commanded(application, line, &launch, source)
    });
    application
}

/// What the options ask before the application starts: the version, or a
/// window, for which the settings are opened now.
fn local_options(options: &glib::VariantDict, launch: &Launch) -> ControlFlow<glib::ExitCode> {
    if options.contains("version") {
        glib::g_print!("atomos-system-monitor {}\n", atomos_version::STATED);
        return ControlFlow::Break(glib::ExitCode::SUCCESS);
    }
    let opened = match settings::open(SCHEMA) {
        Ok(opened) => opened,
        Err(error) => {
            glib::g_printerr!("{}\n", atomos_error::said(&error));
            return ControlFlow::Break(glib::ExitCode::FAILURE);
        }
    };
    launch.replace(Some(opened));
    ControlFlow::Continue(())
}

/// The command line, in the primary instance -- this launch's or the one
/// already running: the window shown, at the page it names.
fn commanded(
    application: &adw::Application,
    line: &gio::ApplicationCommandLine,
    launch: &Launch,
    source: fn() -> Option<Box<dyn Source>>,
) -> glib::ExitCode {
    let window = activated(application, launch, source);
    if let (Some(window), Some(name)) = (window, page(&line.options_dict())) {
        window.show_page_once(name);
    }
    glib::ExitCode::SUCCESS
}

/// The page the options name, as upstream reads them: Processes before
/// Resources before File Systems.
#[must_use]
pub fn page(options: &glib::VariantDict) -> Option<&'static str> {
    [
        ("show-processes-tab", "processes"),
        ("show-resources-tab", "resources"),
        ("show-file-systems-tab", "disks"),
    ]
    .into_iter()
    .find(|(option, _)| options.contains(option))
    .map(|(_, name)| name)
}

/// The window, shown again where it is open; made and fed by `source`
/// where it is not.
fn activated(
    application: &adw::Application,
    launch: &Launch,
    source: fn() -> Option<Box<dyn Source>>,
) -> Option<Window> {
    if let Some(window) = application.active_window().and_downcast::<Window>() {
        window.present();
        return Some(window);
    }
    let settings = launch.borrow().clone()?;
    let window = Window::new(application, &settings, source());
    window.present();
    window.start();
    Some(window)
}
