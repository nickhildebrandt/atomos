// SPDX-License-Identifier: GPL-3.0-or-later

//! The application: what Files is, its command line, its actions beyond the
//! kit's -- a new window, and a window searching the home folder, which the
//! shell's search opens --, its search provider and its windows (GNOME
//! Files 52.alpha's `src/nautilus-application.c`).
//!
//! One process serves every window, as upstream's: a second start hands
//! its folders to the first over the session bus. A folder named on the
//! command line opens in a window of its own. Started by the bus for a
//! launcher's `Open`, Files activates first, as every start does (decision
//! 0239), and the home window that makes takes the first folder asked
//! while it has gone nowhere: one window, at the folder, as upstream's
//! service shows -- an Open within a launcher's wait of the start alone,
//! so that a window the person has before them later is never taken. The
//! kit opens the settings as Files is launched, so that a missing schema
//! is said on the command line and the program ends, rather than GLib
//! aborting it, and gives every main window the size the last one closed
//! at (R23.13).

use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;
use std::time::{Duration, Instant};

use adw::prelude::*;
use atomos_desktop_kit::program::{self, Keyboard, Licence, Origin, Program, WindowState};
use atomos_files_model::location::Location;

use crate::history::History;
use crate::keys;
use crate::messages::{self, DOMAIN, translated};
use crate::search_provider;
use crate::settings::SCHEMA;
use crate::window::Window;

/// The home window an activation made where Files showed none, and when.
type Started = (glib::WeakRef<Window>, Instant);

/// How long a launcher waits for an app it asked to answer, GDBus's
/// default for a call: an Open later than this after Files started is no
/// launcher's that started it, and never goes to the window the start made
/// -- one the person may have before them.
pub const LAUNCHER_WAIT: Duration = Duration::from_secs(25);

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
    // Ctrl+W closes the tab shown, and the window with its last (R23.3).
    close: "win.close-tab",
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
            places
                .into_iter()
                .map(|place| {
                    let window = Window::new(application, settings, &history, &machine, place);
                    window.present();
                    window
                })
                .collect::<Vec<_>>()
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
                    .and_then(|window| window.browser())
                    .map_or_else(
                        || Location::Folder(glib::home_dir()),
                        |browser| browser.place(),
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
                if let Some(browser) = window.browser() {
                    browser.set_query(text);
                }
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
/// folder, an Open each folder it asks, by `opened`; the home window an
/// activation made where none was shown, and when, takes the first folder
/// an Open asks within a launcher's wait while it has gone nowhere.
fn starts(
    application: &adw::Application,
    opened: impl Fn(&adw::Application, &gio::Settings, Vec<Location>) -> Vec<Window> + Clone + 'static,
) {
    let started: Rc<RefCell<Option<Started>>> = Rc::default();
    let activated = opened.clone();
    program::connect_activate(
        application,
        glib::clone!(
            #[strong]
            started,
            move |application, settings| {
                let first = application.windows().is_empty();
                let made = activated(
                    application,
                    settings,
                    vec![Location::Folder(glib::home_dir())],
                );
                if let (true, Some(window)) = (first, made.first()) {
                    started.replace(Some((window.downgrade(), Instant::now())));
                }
            }
        ),
    );
    program::connect_open(application, move |application, settings, files, _| {
        let mut places: Vec<Location> = files
            .iter()
            .filter_map(gio::File::path)
            .map(Location::Folder)
            .collect();
        let fresh = started
            .take()
            .filter(|(_, at)| at.elapsed() < LAUNCHER_WAIT)
            .and_then(|(window, _)| window.upgrade());
        if let Some((window, browser)) = fresh
            .and_then(|window| window.browser().map(|browser| (window, browser)))
            .filter(|(window, browser)| window.slots().len() == 1 && browser.untouched())
            && !places.is_empty()
        {
            browser.go(places.remove(0));
            window.present();
        }
        let _ = opened(application, settings, places);
    });
}
