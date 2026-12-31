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
//! command line opens in a window of its own, and so does each folder a
//! launcher's `Open` asks. Started by the bus, Files runs as a
//! `GApplication` service (its unit's `--gapplication-service`, decision
//! 0239): it shows the window its first call asks and no other -- the
//! home folder's for `Activate`, the folder's for `Open` -- as upstream's
//! service does. The kit opens the settings as Files is launched, so that
//! a missing schema is said on the command line and the program ends,
//! rather than GLib aborting it; where and how large a window opens is the
//! compositor's (R23.13).

use std::path::PathBuf;

use adw::prelude::*;
use atomos_activation::Activation;
use atomos_desktop_kit::program::{self, Keyboard, Licence, Origin, Program};
use atomos_files_model::location::Location;

use crate::history::History;
use crate::keys;
use crate::launcher;
use crate::messages::{self, DOMAIN, translated};
use crate::settings::SCHEMA;
use crate::window::Window;

/// The application's action that opens a window of the home folder
/// searching for its string, the terms of the shell's search the person's
/// search service hands over (`LaunchSearch`).
pub const SEARCH: &str = "search";

/// The application's action that opens the file its first string, a
/// `file:` URI, names, handing on the activation token its second holds
/// -- empty for none --: the result of the shell's search the person's
/// search service hands over (`ActivateResult`), opened by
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
    /// Where the backup's files say what it keeps of the machine's datasets
    /// (`atomos_backup_moment::keeping`): how often a place's earlier
    /// versions are taken and how long each stays.
    pub backup: PathBuf,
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
            backup: PathBuf::from(atomos_backup_moment::keeping::DIRECTORY),
        }
    }
}

/// Files.
pub static PROGRAM: Program = Program {
    identifier: SCHEMA,
    name: messages::FILES.identifier,
    summary: messages::SUMMARY.identifier,
    about: messages::ABOUT,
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
    sources: &[],
    manual: "desktop/files",
    preferences: None,
    // Ctrl+W closes the tab shown, and the window with its last (R23.3).
    close: "win.close-tab",
    keys: &keys::TABLE,
    keyboard: Keyboard::Application,
    command_line: &atomos_files_model::command_line::COMMAND_LINE,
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
                    .and_then(|window| window.browser())
                    .map_or_else(
                        || Location::Folder(glib::home_dir()),
                        |browser| browser.place(),
                    );
                Window::new(application, &settings, &history, &machine, place).present();
            }
        ))
        .build();
    let search = gio::ActionEntry::builder(SEARCH)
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
                // The person types on in the search the shell began.
                window.search_on();
            }
        ))
        .build();
    application.add_action_entries([new_window, search, open_file()]);
    application
}

/// The action [`OPEN_FILE`]: the file its URI names opened beneath the
/// home folder ([`launcher::open_uri`]) for the person's act, its token
/// handed on. The application holds itself while it opens, so that an
/// instance the bus started for the action alone does not end in the
/// middle.
fn open_file() -> gio::ActionEntry<adw::Application> {
    gio::ActionEntry::builder(OPEN_FILE)
        .parameter_type(Some(&<(String, String)>::static_variant_type()))
        .activate(|application: &adw::Application, _, parameter| {
            let held = application.hold();
            let (uri, token) = parameter
                .and_then(glib::Variant::get::<(String, String)>)
                .unwrap_or_default();
            glib::spawn_future_local(async move {
                let activation = Activation::of_act(Some(&token));
                launcher::open_uri(&glib::home_dir(), &uri, activation).await;
                drop(held);
            });
        })
        .build()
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
        assert_eq!(atomos_search_interface::FILES, SCHEMA);
        // GApplication's object, its identifier's dots made slashes.
        assert_eq!(
            atomos_search_interface::FILES_PATH,
            format!("/{}", SCHEMA.word().replace('.', "/"))
        );
        assert_eq!(atomos_search_interface::OPEN_FILE, OPEN_FILE);
        assert_eq!(atomos_search_interface::SEARCH, SEARCH);
    }

    /// Verifies: R18.2. Technique: boundary. Oracle: specification.
    ///
    /// What Files asks the search with is within what the service reads
    /// (roadmap M22.54): the longest query Files makes is the longest text
    /// `Find` takes. Inputs: equivalence of the two sides' bounds. Judged by:
    /// the interface's bound.
    #[test]
    fn the_longest_query_files_asks_with_is_the_longest_the_search_reads() {
        assert_eq!(
            atomos_files_model::search::LONGEST_QUERY,
            atomos_search_interface::TERM_BYTES
        );
    }

    /// Requirement: what the search service hands Files with a result --
    /// its URI and the token of the person's act -- is of the type Files'
    /// action takes, and the keys it hands a search's token under are
    /// those every launcher writes, so that the token reaches the window
    /// the person asked for (the rulebook's R22.88; the brief searchfocus).
    /// Technique: equivalence of the two sides. Oracle: Files' own action
    /// and the one launcher's keys.
    #[test]
    fn what_the_search_hands_files_is_of_the_types_files_takes() {
        use glib::prelude::StaticVariantType;
        let opening = atomos_search_interface::provider::opened_by_files(
            "file:///home/ada/a".to_owned(),
            atomos_search_interface::provider::Token::given("t1"),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let body = opening
            .body()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let parameter = body[1]
            .array()
            .and_then(|parameters| parameters.items().first()?.variant())
            .unwrap_or_else(|| panic!("no parameter"));
        assert_eq!(
            parameter.type_of().to_string(),
            <(String, String)>::static_variant_type().as_str()
        );
        assert_eq!(
            atomos_search_interface::provider::TOKEN_KEYS,
            [
                atomos_activation::ACTIVATION_TOKEN,
                atomos_activation::STARTUP_ID
            ]
        );
    }
}
