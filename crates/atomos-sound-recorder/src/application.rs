// SPDX-License-Identifier: GPL-3.0-or-later

//! The application: what the Sound Recorder is, its command line, its
//! actions beyond the kit's, and its window (upstream's `Application`,
//! `src/application.ts`).
//!
//! The Sound Recorder is unique, as upstream: a second launch shows the
//! window of the first. The settings are opened before anything else, so
//! that a missing schema is said on the command line and the program ends,
//! rather than GLib aborting it. The list of recordings is read after the
//! window's first frame, and `GStreamer` started then, on a worker thread:
//! its registry is a file read (the rulebook, R12.4).
//!
//! What upstream did not: quitting closes the window, as upstream's did,
//! and so finishes a recording in progress and carries out the deletions
//! still pending, rather than ending the process under them; and the
//! microphone's stream is described to the sound server by the element's
//! own properties, not by the environment.

use std::cell::RefCell;
use std::ops::ControlFlow;
use std::path::Path;
use std::rc::Rc;

use adw::prelude::*;
use atomos_desktop_kit::program::{self, Origin, Program};
use atomos_desktop_kit::{journal, settings, translation};
use atomos_journal::Priority;

use crate::devices;
use crate::keys;
use crate::messages::{self, DOMAIN, translated};
use crate::places::Places;
use crate::settings::SCHEMA;
use crate::window::Window;

/// The Sound Recorder.
pub static PROGRAM: Program = Program {
    identifier: SCHEMA,
    name: messages::SOUND_RECORDER.identifier,
    summary: messages::SUMMARY.identifier,
    domain: DOMAIN,
    stylesheet: include_str!("../data/style.css"),
    licence: gtk::License::Gpl30,
    origin: Origin {
        project: "GNOME Sound Recorder",
        version: "902c7ee",
        website: "https://gitlab.gnome.org/World/vocalis",
        copyright: "\u{a9} 2013\u{2013}2026 The Sound Recorder authors",
        licence: gtk::License::Gpl20,
    },
};

/// The settings, opened before the application starts.
type Launch = Rc<RefCell<Option<gio::Settings>>>;

/// Runs the Sound Recorder with the process's arguments, and returns its
/// exit code.
#[must_use]
pub fn run() -> glib::ExitCode {
    translate_from(Path::new(program::LOCALE_DIRECTORY));
    application().run()
}

/// Binds the Sound Recorder's messages to the catalogues under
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

/// The Sound Recorder's application, its options and actions in place.
#[must_use]
pub fn application() -> adw::Application {
    let application =
        program::application(&PROGRAM, gio::ApplicationFlags::empty(), keys::sections);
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
    application.connect_activate(move |application| activated(application, &launch));
    let quit = gio::ActionEntry::builder("quit")
        .activate(|application: &adw::Application, _, _| close_all(application))
        .build();
    application.add_action_entries([quit]);
    keys::set(&application);
    application
}

/// What the options ask before the application starts: the version, or a
/// window, for which the settings are opened now.
fn local_options(options: &glib::VariantDict, launch: &Launch) -> ControlFlow<glib::ExitCode> {
    if options.contains("version") {
        glib::g_print!("atomos-sound-recorder {}\n", atomos_version::STATED);
        return ControlFlow::Break(glib::ExitCode::SUCCESS);
    }
    let opened = match settings::open(SCHEMA) {
        Ok(opened) => opened,
        Err(error) => {
            glib::g_printerr!("{}\n", atomos_journal::said(&error));
            return ControlFlow::Break(glib::ExitCode::FAILURE);
        }
    };
    launch.replace(Some(opened));
    ControlFlow::Continue(())
}

/// The window, shown again where it is open; made, shown and its list read
/// after its first frame where it is not.
fn activated(application: &adw::Application, launch: &Launch) {
    if let Some(window) = application.active_window() {
        window.present();
        return;
    }
    if let Some(settings) = launch.borrow().as_ref() {
        let window = Window::new(application, settings, &Places::of_user(), devices::SESSION);
        window.present();
        glib::idle_add_local_once(glib::clone!(
            #[weak]
            window,
            move || window.load()
        ));
    }
}

/// Closes every window, each finishing what it holds, the application
/// ending with the last.
fn close_all(application: &adw::Application) {
    for window in application.windows() {
        window.close();
    }
}
