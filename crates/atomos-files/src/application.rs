// SPDX-License-Identifier: GPL-3.0-or-later

//! The application: what Files is, its command line, its actions beyond the
//! kit's -- a new window; and the two the person's search service
//! (`atomos-search serve`, roadmap M22.48) activates over the session bus
//! with `org.freedesktop.Application.ActivateAction`, a window searching
//! the home folder and a file opened -- and its windows (GNOME Files
//! 52.alpha's `src/nautilus-application.c`). Files serves no search
//! provider of its own: the shell's one provider of file names is the
//! search service (searchserve, 2026-12-24).
//!
//! One process serves every window, as upstream's: a second start hands
//! its folders to the first over the session bus. A folder named on the
//! command line opens in a window of its own. Started by the bus for a
//! launcher's `Open`, Files activates first, as every start does (decision
//! 0239), and the home window that makes takes the first folder asked
//! while it has gone nowhere: one window, at the folder, as upstream's
//! service shows -- an Open within a launcher's wait of the start alone,
//! so that a window the person has before them later is never taken. The
//! settings are opened before anything else, so that a missing schema is
//! said on the command line and the program ends, rather than GLib
//! aborting it.

use std::cell::RefCell;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, Instant};

use adw::prelude::*;
use atomos_desktop_kit::program::{self, Keyboard, Licence, Origin, Program};
use atomos_desktop_kit::{settings, translation};
use atomos_files_model::location::Location;
use atomos_journal::Priority;
use atomos_journal::message::desktop::APP_TRANSLATIONS_NOT_BOUND;

use crate::history::History;
use crate::keys;
use crate::launcher;
use crate::messages::{self, DOMAIN, translated};
use crate::settings::SCHEMA;
use crate::window::Window;

/// The home window an activation made where Files showed none, and when.
type Started = (glib::WeakRef<Window>, Instant);

/// How long a launcher waits for an app it asked to answer, GDBus's
/// default for a call: an Open later than this after Files started is no
/// launcher's that started it, and never goes to the window the start made
/// -- one the person may have before them.
pub const LAUNCHER_WAIT: Duration = Duration::from_secs(25);

/// The application's action that opens a window of the home folder
/// searching for its string, the terms of the shell's search the person's
/// search service hands over (`LaunchSearch`).
pub const SEARCH: &str = "search";

/// The application's action that opens the file its string, a `file:`
/// URI, names: the result of the shell's search the person's search
/// service hands over (`ActivateResult`), opened by
/// [`launcher::open_uri`].
pub const OPEN_FILE: &str = "open-file";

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
};

/// What the launch knows: the settings opened before the application
/// started.
#[derive(Debug, Default)]
struct Launch {
    /// The settings, once opened.
    settings: Option<gio::Settings>,
}

/// Runs Files with the process's arguments, and returns its exit code.
#[must_use]
pub fn run() -> glib::ExitCode {
    translate_from(Path::new(program::LOCALE_DIRECTORY));
    application(&Machine::installed()).run()
}

/// Binds Files's messages to the catalogues under `directory`. Where the
/// binding is refused, the journal says so and the messages stay English.
pub fn translate_from(directory: &Path) {
    if let Err(error) = translation::bind(DOMAIN, directory) {
        atomos_journal::say(
            Priority::Warning,
            &APP_TRANSLATIONS_NOT_BOUND,
            atomos_error::said(&error),
        );
    }
}

/// Files's application, its options and actions in place, reading the
/// files of `machine`.
#[must_use]
pub fn application(machine: &Machine) -> adw::Application {
    let application = program::application(&PROGRAM, gio::ApplicationFlags::HANDLES_OPEN);
    let launch = Rc::new(RefCell::new(Launch::default()));
    let history = History::new();
    let machine = machine.clone();
    options(&application);
    application.connect_handle_local_options(glib::clone!(
        #[strong]
        launch,
        move |_, options| local_options(options, &mut launch.borrow_mut())
    ));
    let opened = {
        let launch = Rc::clone(&launch);
        let history = history.clone();
        let machine = machine.clone();
        move |application: &adw::Application, places: Vec<Location>| {
            let launch = launch.borrow();
            let Some(settings) = launch.settings.as_ref() else {
                return Vec::new();
            };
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
            launch,
            #[strong]
            history,
            #[strong]
            machine,
            move |application: &adw::Application, _, _| {
                let launch = launch.borrow();
                let Some(settings) = launch.settings.as_ref() else {
                    return;
                };
                let place = application
                    .active_window()
                    .and_downcast::<Window>()
                    .map_or_else(
                        || Location::Folder(glib::home_dir()),
                        |window| window.browser().place(),
                    );
                Window::new(application, settings, &history, &machine, place).present();
            }
        ))
        .build();
    let search = gio::ActionEntry::builder(SEARCH)
        .parameter_type(Some(glib::VariantTy::STRING))
        .activate(glib::clone!(
            #[strong]
            launch,
            #[strong]
            history,
            #[strong]
            machine,
            move |application: &adw::Application, _, parameter| {
                let launch = launch.borrow();
                let (Some(settings), Some(text)) = (
                    launch.settings.as_ref(),
                    parameter.and_then(glib::Variant::str),
                ) else {
                    return;
                };
                let window = Window::new(
                    application,
                    settings,
                    &history,
                    &machine,
                    Location::Folder(glib::home_dir()),
                );
                window.browser().set_query(text);
                window.present();
            }
        ))
        .build();
    application.add_action_entries([new_window, search, open_file()]);
    application.connect_shutdown(|_| gio::Settings::sync());
    application
}

/// The action [`OPEN_FILE`]: the file its URI names opened beneath the
/// home folder ([`launcher::open_uri`]). The application holds itself
/// while it opens, so that an instance the bus started for the action
/// alone does not end in the middle.
fn open_file() -> gio::ActionEntry<adw::Application> {
    gio::ActionEntry::builder(OPEN_FILE)
        .parameter_type(Some(glib::VariantTy::STRING))
        .activate(|application: &adw::Application, _, parameter| {
            let held = application.hold();
            let application = application.clone();
            let uri = parameter
                .and_then(glib::Variant::str)
                .unwrap_or_default()
                .to_owned();
            glib::spawn_future_local(async move {
                launcher::open_uri(&application, &glib::home_dir(), &uri).await;
                drop(held);
            });
        })
        .build()
}

/// Serves Files's starts on `application`: an activation opens the home
/// folder, an Open each folder it asks, by `opened`; the home window an
/// activation made where none was shown, and when, takes the first folder
/// an Open asks within a launcher's wait while it has gone nowhere.
fn starts(
    application: &adw::Application,
    opened: impl Fn(&adw::Application, Vec<Location>) -> Vec<Window> + Clone + 'static,
) {
    let started: Rc<RefCell<Option<Started>>> = Rc::default();
    let activated = opened.clone();
    application.connect_activate(glib::clone!(
        #[strong]
        started,
        move |application| {
            let first = application.windows().is_empty();
            let made = activated(application, vec![Location::Folder(glib::home_dir())]);
            if let (true, Some(window)) = (first, made.first()) {
                started.replace(Some((window.downgrade(), Instant::now())));
            }
        }
    ));
    application.connect_open(move |application, files, _| {
        let mut places: Vec<Location> = files
            .iter()
            .filter_map(gio::File::path)
            .map(Location::Folder)
            .collect();
        let fresh = started
            .take()
            .filter(|(_, at)| at.elapsed() < LAUNCHER_WAIT)
            .and_then(|(window, _)| window.upgrade());
        if let Some(window) = fresh.filter(|window| window.browser().untouched())
            && !places.is_empty()
        {
            window.browser().go(places.remove(0));
            window.present();
        }
        let _ = opened(application, places);
    });
}

/// The command line's options, described in the user's language.
fn options(application: &adw::Application) {
    let option = |name: &str, message| {
        application.add_main_option(
            name,
            glib::Char::from(0),
            glib::OptionFlags::NONE,
            glib::OptionArg::None,
            &translated(message),
            None,
        );
    };
    option("version", messages::OPTION_VERSION);
    application.set_option_context_parameter_string(Some(&translated(messages::OPTION_URIS)));
}

/// What the options ask before the application starts: the version, or
/// the settings, opened now.
fn local_options(options: &glib::VariantDict, launch: &mut Launch) -> ControlFlow<glib::ExitCode> {
    if options.contains("version") {
        glib::g_print!("atomos-files {}\n", atomos_version::STATED);
        return ControlFlow::Break(glib::ExitCode::SUCCESS);
    }
    match settings::open(SCHEMA) {
        Ok(opened) => launch.settings = Some(opened),
        Err(error) => {
            glib::g_printerr!("{}\n", atomos_error::said(&error));
            return ControlFlow::Break(glib::ExitCode::FAILURE);
        }
    }
    ControlFlow::Continue(())
}

#[cfg(test)]
mod tests {
    use super::{OPEN_FILE, SEARCH};
    use crate::settings::SCHEMA;

    /// Requirement: what the person's search service asks Files for --
    /// Files by its identifier, a result opened and the search launched,
    /// each an action of Files' -- is what Files answers to, so that a
    /// name changed on one side alone fails here, not on a person's
    /// screen (decision 0205 point 8; review of M22.48, finding 7).
    /// Technique: equivalence of the two sides' names. Oracle: Files' own.
    #[test]
    fn the_names_the_search_asks_files_by_are_files_own() {
        assert_eq!(atomos_search::interface::FILES, SCHEMA);
        // GApplication's object, its identifier's dots made slashes.
        assert_eq!(
            atomos_search::interface::FILES_PATH,
            format!("/{}", SCHEMA.replace('.', "/"))
        );
        assert_eq!(atomos_search::interface::OPEN_FILE, OPEN_FILE);
        assert_eq!(atomos_search::interface::SEARCH, SEARCH);
    }
}
