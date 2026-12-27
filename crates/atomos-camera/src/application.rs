// SPDX-License-Identifier: GPL-3.0-or-later

//! The application: what the Camera is, its command line and its window
//! (upstream's `Application`, `src/application.rs`). Its actions are the
//! kit's: `app.quit`, `app.about`, `app.shortcuts`, `app.help` and
//! `app.preferences`, with their keys and the primary menu's standard group
//! (the rulebook, R7.1 and R23.2).
//!
//! The Camera is unique, as upstream: a second launch shows the window of
//! the first. `GStreamer` is started first in `main`, before the
//! application (`atomos_gstreamer`, the rulebook's R12.4 as amended), and
//! the settings are opened next, so that a missing schema is said on the
//! command line and the program ends. The portal is asked after the
//! window's first frame, and the cameras' device provider started then, on
//! a worker thread (R12.4). Upstream forces the dark style, as a viewfinder
//! is shown best on black; so does the port.

use std::cell::RefCell;
use std::ops::ControlFlow;
use std::path::Path;
use std::rc::Rc;

use adw::prelude::*;
use atomos_desktop_kit::program::{self, Keyboard, Library, Licence, Origin, Program};
use atomos_desktop_kit::{journal, settings, translation};
use atomos_journal::Priority;

use crate::devices;
use crate::keys;
use crate::messages::{self, DOMAIN, translated};
use crate::places::Places;
use crate::settings::SCHEMA;
use crate::window::Window;

/// The Camera.
pub static PROGRAM: Program = Program {
    identifier: SCHEMA,
    name: messages::CAMERA.identifier,
    summary: messages::SUMMARY.identifier,
    about: messages::ABOUT.identifier,
    domain: DOMAIN,
    stylesheet: include_str!("../data/style.css"),
    licence: Licence::Gpl3OrLater,
    origin: Origin {
        project: "GNOME Camera",
        version: "6a81ba8",
        // Upstream's source files' notices, as they carry them.
        copyright: "Copyright 2023 Sophie Herold\nCopyright 2023 Christopher Davis\nCopyright 2023 Lubosz Sarnecki",
        // Upstream's about dialog (`src/widgets/window.rs`), its developers
        // and then its designer, without their addresses.
        authors: &["Maximiliano Sandoval", "Jamie Murphy", "Tobias Bernard"],
        licence: Licence::Gpl3OrLater,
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
    manual: "desktop/camera",
    preferences: Some(crate::preferences::present),
    close: program::CLOSE_WINDOW,
    keys: &keys::TABLE,
    keyboard: Keyboard::Application,
    command_line: &atomos_camera_model::command_line::COMMAND_LINE,
};

/// The settings, opened before the application starts.
type Launch = Rc<RefCell<Option<gio::Settings>>>;

/// Runs the Camera with the process's arguments, and returns its exit code;
/// `GStreamer` started first, which is what it takes (`atomos_gstreamer`).
#[must_use]
pub fn run(_gstreamer: atomos_gstreamer::Start) -> glib::ExitCode {
    translate_from(Path::new(program::LOCALE_DIRECTORY));
    application().run()
}

/// Binds the Camera's messages to the catalogues under `directory`. Where
/// the binding is refused, the journal says so and the messages stay
/// English.
pub fn translate_from(directory: &Path) {
    if let Err(error) = translation::bind(DOMAIN, directory) {
        journal::failed(
            Priority::Warning,
            "the translations could not be bound",
            &error,
        );
    }
}

/// The Camera's application, its options and actions in place.
#[must_use]
pub fn application() -> adw::Application {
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
    application.connect_startup(|_| {
        adw::StyleManager::default().set_color_scheme(adw::ColorScheme::ForceDark);
    });
    application.connect_activate(move |application| activated(application, &launch));
    application
}

/// What the options ask before the application starts: the version, or a
/// window, for which the settings are opened now.
fn local_options(options: &glib::VariantDict, launch: &Launch) -> ControlFlow<glib::ExitCode> {
    if options.contains("version") {
        glib::g_print!("atomos-camera {}\n", atomos_version::STATED);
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
/// closed in, shown, and the camera asked for after its first frame where
/// it is not.
fn activated(application: &adw::Application, launch: &Launch) {
    if let Some(window) = application.active_window() {
        window.present();
        return;
    }
    if let Some(settings) = launch.borrow().as_ref() {
        let window = Window::new(application, settings, Places::of_user(), devices::SESSION);
        remembered(&window, settings);
        window.present();
        glib::idle_add_local_once(glib::clone!(
            #[weak]
            window,
            move || window.open()
        ));
    }
}

/// Gives `window` the size it last closed in, and writes it as it closes.
pub fn remembered(window: &impl IsA<gtk::Window>, settings: &gio::Settings) {
    if let Err(error) = atomos_desktop_kit::window_state::remember(window, settings) {
        journal::failed(
            Priority::Error,
            "the window's size cannot be remembered",
            &error,
        );
    }
}
