// SPDX-License-Identifier: GPL-3.0-or-later

//! The application: what Files is, its command line, its actions beyond the
//! kit's -- a new window, and a window searching the home folder, which the
//! shell's search opens --, its search provider and its windows (GNOME
//! Files 52.alpha's `src/nautilus-application.c`).
//!
//! One process serves every window, as upstream's: a second start hands
//! its folders to the first over the session bus. A folder named on the
//! command line opens in a window of its own, and so does each folder a
//! launcher's `Open` asks. Started by the bus, Files runs as a
//! `GApplication` service (its unit's `--gapplication-service`, decision
//! 0239): it shows the window its first call asks and no other -- the
//! home folder's for `Activate`, the folder's for `Open` -- as upstream's
//! service does. The kit opens the settings as Files is launched, so that
//! a missing schema is said on the command line and the program ends,
//! rather than GLib aborting it, and gives every main window the size the
//! last one closed at (R23.13).

use std::path::PathBuf;

use adw::prelude::*;
use atomos_desktop_kit::program::{self, Keyboard, Licence, Origin, Program, WindowState};
use atomos_files_model::location::Location;

use crate::history::History;
use crate::keys;
use crate::messages::{self, DOMAIN, translated};
use crate::search_provider;
use crate::settings::SCHEMA;
use crate::window::Window;

/// Where the thumbnailer is installed (decision 0139: a helper is a
/// program of the image's own, started by its absolute path): its role's
/// place, a helper's (`atomos_programs`).
pub const THUMBNAILER: &str = atomos_programs::FILES_THUMBNAILER.path;

/// The files of the machine Files reads beyond a person's: the
/// thumbnailer it starts and the mount table its drives come from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Machine {
    /// The thumbnailer's program.
    pub thumbnailer: PathBuf,
    /// The kernel's mount table.
    pub mount_table: PathBuf,
    /// Where the apps whose entries declare actions on files are installed:
    /// the image's read-only `/usr` (decision 0329).
    pub installed: PathBuf,
}

impl Machine {
    /// The running system's: the installed thumbnailer, the kernel's
    /// table.
    #[must_use]
    pub fn installed() -> Self {
        Self {
            thumbnailer: PathBuf::from(THUMBNAILER),
            mount_table: PathBuf::from(atomos_files_model::drives::MOUNT_TABLE),
            installed: PathBuf::from(atomos_shell_interface::declaration::INSTALLED),
        }
    }
}

/// Files.
pub static PROGRAM: Program = Program {
    identifier: SCHEMA,
    name: messages::FILES.identifier,
    summary: messages::SUMMARY.identifier,
    about: messages::ABOUT.identifier,
    domain: DOMAIN,
    stylesheet: include_str!("../data/style.css"),
    licence: Licence::Gpl3OrLater,
    origin: Origin {
        project: "GNOME Files",
        version: "52.alpha",
        copyright: "\u{a9} 1999\u{2013}2026 The Files Authors",
        // Its about dialog's developers (`src/nautilus-application.c`,
        // `action_about`): The GNOME Project.
        authors: &["The GNOME Project"],
        licence: Licence::Gpl3OrLater,
    },
    // The thumbnailer decodes with Rust decoders compiled in (decision
    // 0235): Files links no library of its own beside the desktop's.
    libraries: &[],
    sources: &[],
    manual: "desktop/files",
    preferences: None,
    close: program::CLOSE_WINDOW,
    keys: &keys::TABLE,
    keyboard: Keyboard::Application,
    window_state: WindowState::Settings,
};

/// Runs Files with the process's arguments, and returns its exit code.
#[must_use]
pub fn run() -> glib::ExitCode {
    PROGRAM.run(|| application(&Machine::installed()))
}

/// Files's application, its options and actions in place, reading the
/// files of `machine`. The kit says the version and opens the settings as
/// it is launched.
#[must_use]
pub fn application(machine: &Machine) -> adw::Application {
    let application = program::application(&PROGRAM, gio::ApplicationFlags::HANDLES_OPEN);
    let history = History::new();
    let machine = machine.clone();
    application.set_option_context_parameter_string(Some(&translated(messages::OPTION_URIS)));
    let opened = {
        let history = history.clone();
        let machine = machine.clone();
        move |application: &adw::Application, settings: &gio::Settings, places: Vec<Location>| {
            for place in places {
                Window::new(application, settings, &history, &machine, place).present();
            }
        }
    };
    starts(&application, opened);
    let new_window = gio::ActionEntry::builder("new-window")
        .activate(glib::clone!(
            #[strong]
            history,
            #[strong]
            machine,
            move |application: &adw::Application, _, _| {
                let Some(settings) = program::settings(application) else {
                    return;
                };
                let place = application
                    .active_window()
                    .and_downcast::<Window>()
                    .map_or_else(
                        || Location::Folder(glib::home_dir()),
                        |window| window.browser().place(),
                    );
                Window::new(application, &settings, &history, &machine, place).present();
            }
        ))
        .build();
    let search = gio::ActionEntry::builder(search_provider::SEARCH)
        .parameter_type(Some(glib::VariantTy::STRING))
        .activate(glib::clone!(
            #[strong]
            history,
            #[strong]
            machine,
            move |application: &adw::Application, _, parameter| {
                let (Some(settings), Some(text)) = (
                    program::settings(application),
                    parameter.and_then(glib::Variant::str),
                ) else {
                    return;
                };
                let window = Window::new(
                    application,
                    &settings,
                    &history,
                    &machine,
                    Location::Folder(glib::home_dir()),
                );
                window.browser().set_query(text);
                window.present();
            }
        ))
        .build();
    application.add_action_entries([new_window, search]);
    // The shell's search, served from the start, so that a search asked
    // of Files while it runs is answered (decision 0262); starting Files
    // by the bus to ask waits for its bus file (M22.134).
    application.connect_startup(|application| {
        let _ = search_provider::registered(
            application.dbus_connection().as_ref(),
            application,
            &glib::home_dir(),
        );
    });
    application
}

/// Serves Files's starts on `application`: an activation opens the home
/// folder, an Open each folder it asks, each in a window of its own, by
/// `opened`.
fn starts(
    application: &adw::Application,
    opened: impl Fn(&adw::Application, &gio::Settings, Vec<Location>) + Clone + 'static,
) {
    let activated = opened.clone();
    program::connect_activate(application, move |application, settings| {
        activated(
            application,
            settings,
            vec![Location::Folder(glib::home_dir())],
        );
    });
    program::connect_open(application, move |application, settings, files, _| {
        let places: Vec<Location> = files
            .iter()
            .filter_map(gio::File::path)
            .map(Location::Folder)
            .collect();
        opened(application, settings, places);
    });
}
