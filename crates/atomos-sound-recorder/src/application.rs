// SPDX-License-Identifier: GPL-3.0-or-later

//! The application: what the Sound Recorder is, its command line and its
//! window (upstream's `Application`, `src/application.ts`). Its actions are
//! the kit's: `app.quit`, `app.about`, `app.shortcuts`, `app.help` and
//! `app.preferences`, with their keys and the primary menu's standard group
//! (the rulebook, R7.1 and R23.2).
//!
//! The Sound Recorder is unique, as upstream: a second launch shows the
//! window of the first. `GStreamer` is started first in `main`, before the
//! application (`atomos_gstreamer`, the rulebook's R12.4 as amended), and
//! the kit opens the settings as it is launched, so that a missing schema
//! is said on the command line and the program ends, rather than GLib
//! aborting it. The list of recordings is read after the window's first
//! frame.
//!
//! What upstream did not: quitting closes the window through its close
//! request, as the kit's `app.quit` closes every app's, and so finishes a
//! recording in progress and carries out the deletions still pending,
//! rather than ending the process under them; the window's size is
//! remembered, as the kit remembers every app's; and the microphone's stream is described to the sound server
//! by the element's own properties, not by the environment.

use adw::prelude::*;
use atomos_desktop_kit::program::{self, Keyboard, Library, Licence, Origin, Program, WindowState};

use crate::devices;
use crate::keys;
use crate::messages::{self, DOMAIN};
use crate::places::Places;
use crate::preferences;
use crate::settings::{self as recorder_settings, SCHEMA};
use crate::window::Window;

/// The Sound Recorder.
pub static PROGRAM: Program = Program {
    identifier: SCHEMA,
    name: messages::SOUND_RECORDER.identifier,
    summary: messages::SUMMARY.identifier,
    about: messages::ABOUT.identifier,
    domain: DOMAIN,
    stylesheet: include_str!("../data/style.css"),
    licence: Licence::Gpl3OrLater,
    origin: Origin {
        project: "GNOME Sound Recorder",
        version: "902c7ee",
        // Upstream's about dialog's, as it shows it: upstream hands the
        // dialog its `&` as markup, the legal section takes it as text.
        copyright: "Copyright 2013-2019 Meg Ford\nCopyright 2019-2020 Bilal Elmoussaoui & Felipe Borges\nCopyright 2024 Christopher Davis",
        // Upstream's about dialog (`src/application.ts`), its developers
        // and then its artists, without their addresses.
        authors: &[
            "Christopher Davis",
            "Meg Ford",
            "Bilal Elmoussaoui",
            "Felipe Borges",
            "Kavan Mevada",
            "Reda Lazri",
            "Garrett LeSage",
            "Hylke Bons",
            "Sam Hewitt",
        ],
        licence: Licence::Gpl2OrLater,
    },
    libraries: &[
        Library {
            name: "GStreamer",
            package: "libgstreamer1.0-0",
        },
        Library {
            name: "GStreamer Base Plugins",
            package: "libgstreamer-plugins-base1.0-0",
        },
    ],
    sources: &[],
    manual: "desktop/sound-recorder",
    preferences: Some(preferences::present),
    close: program::CLOSE_WINDOW,
    keys: &keys::TABLE,
    keyboard: Keyboard::Application,
    window_state: WindowState::Settings,
};

/// Runs the Sound Recorder with the process's arguments, and returns its
/// exit code; `GStreamer` started first, which is what it takes
/// (`atomos_gstreamer`).
#[must_use]
pub fn run(_gstreamer: atomos_gstreamer::Start) -> glib::ExitCode {
    PROGRAM.run(application)
}

/// The Sound Recorder's application: the kit's, which says the version and
/// opens the settings as it is launched, with the Sound Recorder's window.
#[must_use]
pub fn application() -> adw::Application {
    let application = program::application(&PROGRAM, gio::ApplicationFlags::empty());
    program::connect_activate(&application, activated);
    application
}

/// The window, shown again where it is open; made, shown and its list read
/// after its first frame where it is not. The kit gives it the size it
/// last closed in.
fn activated(application: &adw::Application, settings: &gio::Settings) {
    if let Some(window) = application.active_window() {
        window.present();
        return;
    }
    let places = Places::of_user(recorder_settings::recordings_folder(settings));
    let window = Window::new(application, settings, &places, devices::SESSION);
    window.present();
    glib::idle_add_local_once(glib::clone!(
        #[weak]
        window,
        move || window.load()
    ));
}
