// SPDX-License-Identifier: GPL-3.0-or-later

//! The application: what the Document Scanner is, its command line and
//! its window (upstream's `SimpleScan`, `src/simple-scan.vala`). Its
//! actions are the kit's: `app.quit`, `app.about`, `app.shortcuts` and
//! `app.help`, with their keys and the primary menu's standard group (the
//! rulebook, R7.1 and R23.2).
//!
//! The Document Scanner is unique, as upstream: a second launch shows the
//! window of the first. The settings are opened before anything else, so
//! that a missing schema is said on the command line and the program ends,
//! rather than GLib aborting it. It scans through the scan service at its
//! socket ([`atomos_scanner_interface::service::SOCKET`]) and nothing
//! else: upstream's `--debug`, `--fix-pdf` and device argument are not
//! taken, as the service is the one way to a scanner.

use std::cell::RefCell;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use adw::prelude::*;
use atomos_desktop_kit::program::{self, Keyboard, Licence, Origin, Program};
use atomos_desktop_kit::{journal, settings, translation};
use atomos_journal::Priority;
use atomos_scanner_interface::service::SOCKET;

use crate::keys;
use crate::messages::{self, DOMAIN, translated};
use crate::preferences;
use crate::scanning::Scanning;
use crate::settings::SCHEMA;
use crate::window::{self, Window};

/// The Document Scanner.
pub static PROGRAM: Program = Program {
    identifier: SCHEMA,
    name: messages::DOCUMENT_SCANNER.identifier,
    summary: messages::SUMMARY.identifier,
    about: messages::ABOUT.identifier,
    domain: DOMAIN,
    stylesheet: include_str!("../data/style.css"),
    licence: Licence::Gpl3OrLater,
    origin: Origin {
        project: "GNOME Document Scanner",
        version: "50.0",
        // Upstream's about dialog's (`src/app-window.vala`).
        copyright: "Copyright \u{a9} 2009-2018 Canonical Ltd.",
        // Upstream's about dialog's developers.
        authors: &["Robert Ancell"],
        licence: Licence::Gpl3OrLater,
    },
    libraries: &[],
    sources: &[],
    manual: "desktop/document-scanner",
    preferences: Some(preferences::present),
    close: program::CLOSE_WINDOW,
    keys: &keys::TABLE,
    keyboard: Keyboard::Application,
    command_line: &atomos_document_scanner_model::command_line::COMMAND_LINE,
};

/// The settings, opened before the application starts.
type Launch = Rc<RefCell<Option<gio::Settings>>>;

/// Runs the Document Scanner with the process's arguments, and returns its
/// exit code.
#[must_use]
pub fn run() -> glib::ExitCode {
    translate_from(Path::new(program::LOCALE_DIRECTORY));
    let mut scanning = Scanning::at(Path::new(SOCKET));
    if let Some(directory) = draft_directory() {
        scanning = scanning.drafting_in(directory);
    }
    let code = application(scanning.clone()).run();
    scanning.finish();
    code
}

/// Where the document's draft is kept: the person's state directory
/// (`$XDG_STATE_HOME`), where it is an absolute path.
fn draft_directory() -> Option<PathBuf> {
    let state = glib::user_state_dir();
    state
        .is_absolute()
        .then(|| state.join(DOMAIN).join("draft"))
}

/// Binds the Document Scanner's messages to the catalogues under
/// `directory`. Where the binding is refused, the journal says so and the
/// messages stay English.
pub fn translate_from(directory: &Path) {
    if let Err(error) = translation::bind(DOMAIN, directory) {
        journal::failed(
            Priority::Warning,
            "the translations could not be bound",
            &error,
        );
    }
}

/// The Document Scanner's application, its options and actions in place,
/// its window scanning through `scanning`.
#[must_use]
pub fn application(scanning: Scanning) -> adw::Application {
    let application = program::application(&PROGRAM, gio::ApplicationFlags::empty());
    let launch = Launch::default();
    application.add_main_option(
        "version",
        glib::Char::from(b'v'),
        glib::OptionFlags::NONE,
        glib::OptionArg::None,
        &translated(messages::OPTION_VERSION),
        None,
    );
    application.connect_handle_local_options({
        let launch = launch.clone();
        move |_, options| local_options(options, &launch)
    });
    application.connect_activate(move |application| activated(application, &launch, &scanning));
    application
}

/// What the options ask before the application starts: the version, or a
/// window, for which the settings are opened now.
fn local_options(options: &glib::VariantDict, launch: &Launch) -> ControlFlow<glib::ExitCode> {
    if options.contains("version") {
        glib::g_print!("atomos-document-scanner {}\n", atomos_version::STATED);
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

/// The window, shown again where it is open; made in the size it last
/// closed in where it is not.
fn activated(application: &adw::Application, launch: &Launch, scanning: &Scanning) {
    if let Some(window) = application.active_window() {
        window.present();
        return;
    }
    if let Some(settings) = launch.borrow().as_ref() {
        let window = Window::new(application, settings, scanning.clone());
        window::remembered(&window, settings);
        window.present();
    }
}
