// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `simple-scan`: `src/simple-scan.vala`; ported to Rust on the kit's application, scanning
//! through the scan service alone, without upstream's `--debug`, `--fix-pdf` and device argument.
//!
//! The application: what the Document Scanner is, its command line and
//! its window (upstream's `SimpleScan`, `src/simple-scan.vala`). Its
//! actions are the kit's: `app.quit`, `app.about`, `app.shortcuts` and
//! `app.help`, with their keys and the primary menu's standard group (the
//! rulebook, R7.1 and R23.2).
//!
//! The Document Scanner is unique, as upstream: a second launch shows the
//! window of the first. The kit opens the settings as it is launched, so
//! that a missing schema is said on the command line and the program ends,
//! rather than GLib aborting it. It scans through the scan service at its
//! socket ([`atomos_scanner_interface::service::SOCKET`]) and nothing
//! else: upstream's `--debug`, `--fix-pdf` and device argument are not
//! taken, as the service is the one way to a scanner.

use std::path::{Path, PathBuf};

use adw::prelude::*;
use atomos_desktop_kit::program::{self, Keyboard, Licence, Origin, Program};
use atomos_scanner_interface::service::SOCKET;

use crate::keys;
use crate::messages::{self, DOMAIN};
use crate::preferences;
use crate::scanning::Scanning;
use crate::settings::SCHEMA;
use crate::window::Window;

/// The Document Scanner.
pub static PROGRAM: Program = Program {
    identifier: SCHEMA,
    name: messages::DOCUMENT_SCANNER.identifier,
    summary: messages::SUMMARY.identifier,
    about: messages::ABOUT,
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
    sources: &[],
    manual: "desktop/document-scanner",
    preferences: Some(preferences::present),
    close: program::CLOSE_WINDOW,
    keys: &keys::TABLE,
    keyboard: Keyboard::Application,
};

/// Runs the Document Scanner with the process's arguments, and returns its
/// exit code.
#[must_use]
pub fn run() -> glib::ExitCode {
    let mut scanning = Scanning::at(Path::new(SOCKET));
    if let Some(directory) = draft_directory() {
        scanning = scanning.drafting_in(directory);
    }
    let code = PROGRAM.run(|| application(scanning.clone()));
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

/// The Document Scanner's application, its window scanning through
/// `scanning`. The kit says the version and opens the settings as it is
/// launched.
#[must_use]
pub fn application(scanning: Scanning) -> adw::Application {
    let application = program::application(&PROGRAM, gio::ApplicationFlags::empty());
    program::connect_activate(&application, move |application, settings| {
        activated(application, settings, &scanning);
    });
    application
}

/// The window, shown again where it is open; made where it is not.
fn activated(application: &adw::Application, settings: &gio::Settings, scanning: &Scanning) {
    if let Some(window) = application.active_window() {
        window.present();
        return;
    }
    Window::new(application, settings, scanning.clone()).present();
}
