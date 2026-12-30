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

use std::cell::OnceCell;
use std::path::PathBuf;
use std::rc::Rc;

use adw::prelude::*;
use atomos_desktop_kit::program::{self, Keyboard, Licence, Origin, Program};
use atomos_files_model::location::Location;
use atomos_journal::message::files::{
    FILES_KERNEL_CLOCK_REFUSED, FILES_ZONE_CHANGED, FILES_ZONE_NOT_FOLLOWED,
};
use atomos_journal::{Journal, Priority};
use atomos_system_clock::{Event, Fault, SystemClock};
use jiff::tz::TimeZone;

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
/// thumbnailer it starts and the mount table its drives come from; and its
/// clock.
#[derive(Debug, Clone)]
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
    /// The clock the views date files by, in the machine's zone: the
    /// desktop's one system clock (decision 0331), which tells Files when
    /// the zone changes ([`told`]).
    pub clock: SystemClock,
}

/// A clock at the epoch in UTC that tells no one: what a window and a
/// browser hold between their object's construction and the moment they
/// are given the machine's, which comes before anything reads it -- as the
/// Clocks' faces and the shell's clock hold theirs. Its own, so that the
/// window and its tabs are never without a clock and no reader of one has
/// an absent case.
#[must_use]
pub(crate) fn unset_clock() -> SystemClock {
    SystemClock::fixed(
        jiff::Timestamp::UNIX_EPOCH,
        std::time::Duration::ZERO,
        TimeZone::UTC,
        drop,
    )
}

impl Machine {
    /// The running system's: the installed thumbnailer, the kernel's
    /// table, the system's clock -- in `zone` from the start, the machine's
    /// as the program read it before its first window (`TimeZone::system`),
    /// so that the first folder listed is dated in it, and then in the zone
    /// its file names, read again off the main thread and followed.
    ///
    /// # Errors
    ///
    /// [`atomos_system_clock::Error::Timer`] where the kernel refuses the
    /// clock's timer.
    pub fn installed(zone: TimeZone) -> Result<Self, atomos_system_clock::Error> {
        let own = Rc::default();
        let clock = SystemClock::system(zone, told(Rc::clone(&own)))?;
        let _ = own.set(clock.clone());
        drop(clock.reread_zone());
        Ok(Self {
            thumbnailer: PathBuf::from(THUMBNAILER),
            mount_table: PathBuf::from(atomos_files_model::drives::MOUNT_TABLE),
            installed: PathBuf::from(atomos_shell_interface::declaration::INSTALLED),
            backup: PathBuf::from(atomos_backup_moment::keeping::DIRECTORY),
            clock,
        })
    }
}

/// What Files's clock, held in `own` once it is made, tells it: a change
/// of the zone is said to the journal as the Clocks say it, and a fault as
/// the message of what failed, with its cause; a folder listed from then on
/// is dated in the new zone.
/// That a window open writes its dates again at once is the UI library's
/// requirement (roadmap M22.352).
pub fn told(own: Rc<OnceCell<SystemClock>>) -> impl Fn(Event) + 'static {
    move |event| match event {
        Event::Fault(fault) => fault_said(&mut atomos_journal::Process, &fault),
        Event::Zone => {
            if let Some(clock) = own.get() {
                atomos_journal::say(
                    Priority::Info,
                    &FILES_ZONE_CHANGED,
                    atomos_system_clock::zone_change_said(&clock.zone()),
                );
            }
        }
        Event::Wall | Event::WallSet => {}
    }
}

/// Says `fault` of Files's clock to `journal` as the message of what
/// failed, with its cause: a timer or a reading refused and the zone not
/// followed at a warning, the zone's reader's panic as every app's work's,
/// at an error -- as the Clocks say theirs.
fn fault_said(journal: &mut dyn Journal, fault: &Fault) {
    let text = atomos_desktop_kit::journal::said(fault);
    match fault {
        Fault::Arm(_) | Fault::Read(_) => refused(journal, Priority::Warning, text),
        Fault::Unwatched(_) | Fault::Zone(_) => {
            journal.say(Priority::Warning, &FILES_ZONE_NOT_FOLLOWED, text);
        }
        Fault::Panicked => atomos_journal::desktop::work_panicked(journal, text),
    }
}

/// Says `text` to `journal` at `priority` as the message that the kernel
/// refused the clock -- the one place it is raised, whether the clock
/// could not be watched at all or a timer or a reading of it failed, said
/// from the line that calls it.
#[track_caller]
fn refused(journal: &mut dyn Journal, priority: Priority, text: String) {
    journal.say(priority, &FILES_KERNEL_CLOCK_REFUSED, text);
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

/// Runs Files with the process's arguments, and returns its exit code:
/// 1 where the machine's clock could not be watched ([`watched`]).
#[must_use]
pub fn run() -> glib::ExitCode {
    watched(Machine::installed(TimeZone::system())).map_or(glib::ExitCode::FAILURE, |machine| {
        PROGRAM.run(|| application(&machine))
    })
}

/// The machine Files runs on; none, said to the journal, where its clock
/// could not be watched.
#[must_use]
pub fn watched(machine: Result<Machine, atomos_system_clock::Error>) -> Option<Machine> {
    machine
        .inspect_err(|error| {
            refused(
                &mut atomos_journal::Process,
                Priority::Error,
                format!(
                    "the clock could not be watched: {}",
                    atomos_desktop_kit::journal::said(error)
                ),
            );
        })
        .ok()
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
            }
        ))
        .build();
    application.add_action_entries([new_window, search, open_file()]);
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
    use atomos_journal::message::desktop::APP_WORK_PANICKED;
    use atomos_journal::message::files::{FILES_KERNEL_CLOCK_REFUSED, FILES_ZONE_NOT_FOLLOWED};
    use atomos_journal::{Priority, Recording};
    use atomos_system_clock::Fault;

    use super::{OPEN_FILE, SEARCH, fault_said};
    use crate::settings::SCHEMA;

    /// Requirement: each fault of Files's clock is said as the message of
    /// what failed, with its cause: a timer or a reading refused and the
    /// zone not followed at a warning, the zone's reader's panic as every
    /// app's work's, at an error (decision 0331, roadmap M22.352).
    /// Technique: one fault of each kind said to a recording. Oracle: Files'
    /// catalogue.
    #[test]
    fn each_fault_of_the_clock_is_said_as_the_message_of_what_failed() {
        let refused = || std::io::Error::from_raw_os_error(22);
        let unread = || {
            "no zone"
                .parse::<jiff::Timestamp>()
                .expect_err("no instant")
        };
        let mut journal = Recording::default();
        for fault in [
            Fault::Arm(refused()),
            Fault::Read(refused()),
            Fault::Zone(unread()),
            Fault::Unwatched(glib::Error::new(gio::IOErrorEnum::NotFound, "no file")),
            Fault::Panicked,
        ] {
            fault_said(&mut journal, &fault);
        }
        assert_eq!(
            journal.said(),
            [
                FILES_KERNEL_CLOCK_REFUSED.id,
                FILES_KERNEL_CLOCK_REFUSED.id,
                FILES_ZONE_NOT_FOLLOWED.id,
                FILES_ZONE_NOT_FOLLOWED.id,
                APP_WORK_PANICKED.id
            ]
        );
        let cause = refused().to_string();
        for entry in journal.of(&FILES_KERNEL_CLOCK_REFUSED) {
            assert_eq!(entry.priority, Priority::Warning);
            assert!(entry.text.contains(&cause), "{}", entry.text);
        }
        let zone = &journal.of(&FILES_ZONE_NOT_FOLLOWED);
        assert_eq!(zone[0].priority, Priority::Warning);
        assert!(
            zone[0].text.contains(&unread().to_string()),
            "{}",
            zone[0].text
        );
        // GLib's own text is withheld, its code said (C-JOURNAL-3).
        assert!(!zone[1].text.contains("no file"), "{}", zone[1].text);
        assert_eq!(journal.of(&APP_WORK_PANICKED)[0].priority, Priority::Error);
    }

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
}
