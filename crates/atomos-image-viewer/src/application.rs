// SPDX-License-Identifier: GPL-3.0-or-later

//! The application: what the Image Viewer is, and its windows (Loupe
//! 48.1's `LpApplication`, `src/application.rs`). Its actions are the
//! kit's: `app.quit`, `app.about`, `app.shortcuts` and `app.help`, with
//! their keys and the primary menu's standard group (the rulebook, R7.1
//! and R23.2).
//!
//! One process serves every launch, reached by its name on the session bus
//! as every app is (decision 0239). A launch without files presents the
//! window shown last, or an empty one; the files of a launch or a
//! launcher's `Open` are shown in a window -- the empty one where there is
//! one, else a new one, as upstream opens a new window for them -- the
//! first file shown and its folder's pictures a step away. The kit opens
//! the settings as the program is launched, so that a missing schema is
//! said on the command line and the program ends, rather than GLib
//! aborting it.

use std::path::{Path, PathBuf};

use adw::prelude::*;
use atomos_desktop_kit::program::{self, Keyboard, Licence, Origin, Program, WindowState};

use crate::decoding;
use crate::keys;
use crate::messages::{self, DOMAIN};
use crate::settings::SCHEMA;
use crate::window::Window;

/// The Image Viewer.
pub static PROGRAM: Program = Program {
    identifier: SCHEMA,
    name: messages::IMAGE_VIEWER.identifier,
    summary: messages::SUMMARY.identifier,
    about: messages::ABOUT.identifier,
    domain: DOMAIN,
    stylesheet: include_str!("../data/style.css"),
    licence: Licence::Gpl3OrLater,
    origin: Origin {
        project: "Loupe",
        version: "48.1",
        // Upstream's about dialog's (`src/about.rs`).
        copyright: "Copyright \u{a9} 2020\u{2013}2024 Christopher Davis et al.",
        // Upstream's about dialog's developers.
        authors: &["Christopher Davis", "Sophie Herold"],
        licence: Licence::Gpl3OrLater,
    },
    libraries: &[],
    sources: &[],
    manual: "desktop/image-viewer",
    preferences: None,
    close: program::CLOSE_WINDOW,
    keys: &keys::TABLE,
    keyboard: Keyboard::Application,
    window_state: WindowState::Settings,
};

/// Runs the Image Viewer with the process's arguments, and returns its exit
/// code.
#[must_use]
pub fn run() -> glib::ExitCode {
    run_with(decoding::installed())
}

/// Runs the Image Viewer with the process's arguments, its pictures decoded
/// by the helper at `helper`, and returns its exit code: the program's run,
/// with the installed helper, and its tests', with the helper they built.
#[must_use]
pub fn run_with(helper: &Path) -> glib::ExitCode {
    PROGRAM.run(|| application(helper))
}

/// The Image Viewer's application, its windows decoding by the helper at
/// `helper`: the one instance a launcher reaches on the bus, and asks to
/// open pictures (decision 0239). The kit says the version and opens the
/// settings as it is launched.
#[must_use]
pub fn application(helper: &Path) -> adw::Application {
    let application = program::application(&PROGRAM, gio::ApplicationFlags::HANDLES_OPEN);
    let activated_helper = helper.to_path_buf();
    program::connect_activate(&application, move |application, _| {
        activated(application, &activated_helper, &[]);
    });
    let opened_helper = helper.to_path_buf();
    program::connect_open(&application, move |application, _, files, _| {
        let paths: Vec<PathBuf> = files.iter().filter_map(gio::File::path).collect();
        activated(application, &opened_helper, &paths);
    });
    application
}

/// A window for what a launch asked: the first of `paths` shown in the
/// application's empty window, or in a new one; asked for none, the window
/// shown last presented again, as upstream's activation presents it, or an
/// empty one.
fn activated(application: &adw::Application, helper: &Path, paths: &[PathBuf]) {
    let Some(first) = paths.first() else {
        match application.active_window() {
            Some(window) => window.present(),
            None => Window::new(application, helper).present(),
        }
        return;
    };
    let window = application
        .windows()
        .into_iter()
        .filter_map(|window| window.downcast::<Window>().ok())
        .find(Window::is_empty)
        .unwrap_or_else(|| Window::new(application, helper));
    window.present();
    window.open(first);
}
