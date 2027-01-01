// SPDX-License-Identifier: GPL-3.0-or-later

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
//! taken, as the service is the one way to a scanner. The window dates a
//! document saved by the desktop's one system clock (decision 0331), made
//! before the application in the machine's zone; a machine whose clock
//! cannot be watched starts no Document Scanner.

use std::path::Path;

use adw::prelude::*;
use atomos_desktop_kit::program::{self, Keyboard, Licence, Origin, Program};
use atomos_directories::Directories;
use atomos_drafts::{App, Store};
use atomos_journal::message::document_scanner::{
    DOCUMENT_SCANNER_KERNEL_CLOCK_REFUSED, DOCUMENT_SCANNER_ZONE_NOT_FOLLOWED,
};
use atomos_journal::{Journal, Priority};
use atomos_scanner_interface::service::SOCKET;
use atomos_system_clock::{Event, Fault, SystemClock};
use jiff::tz::TimeZone;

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
    command_line: &atomos_document_scanner_model::command_line::COMMAND_LINE,
};

/// Runs the Document Scanner with the process's arguments, and returns its
/// exit code: 1 where the machine's clock could not be watched
/// ([`watched`]).
#[must_use]
pub fn run() -> glib::ExitCode {
    watched(clock(TimeZone::system())).map_or(glib::ExitCode::FAILURE, |clock| {
        let scanning = Scanning::at(Path::new(SOCKET)).drafting_in(draft_store());
        let code = PROGRAM.run(|| application(scanning.clone(), &clock));
        scanning.finish();
        code
    })
}

/// The machine's clock, in `zone` from the start -- the machine's, as the
/// program read it before its window, so that the first document saved is
/// dated in it -- and then in the zone its file names, read again off the
/// main thread and followed; what it tells said ([`told`]).
///
/// # Errors
///
/// [`atomos_system_clock::Error::Timer`] where the kernel refuses the
/// clock's timer.
pub fn clock(zone: TimeZone) -> Result<SystemClock, atomos_system_clock::Error> {
    let clock = SystemClock::system(zone, told)?;
    drop(clock.reread_zone());
    Ok(clock)
}

/// The machine's clock the Document Scanner runs by; none, said to the
/// journal, where it could not be watched.
#[must_use]
pub fn watched(clock: Result<SystemClock, atomos_system_clock::Error>) -> Option<SystemClock> {
    clock
        .inspect_err(|error| {
            kernel_clock_refused(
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

/// What the Document Scanner's clock tells it: a fault is said to the
/// journal as the message of what failed, with its cause; a tick, a
/// setting of the time and a change of zone ask nothing of it, as each
/// document saved reads the clock anew.
pub fn told(event: Event) {
    if let Event::Fault(fault) = event {
        fault_said(&mut atomos_journal::Process, &fault);
    }
}

/// Says `document-scanner-kernel-clock-refused` to `journal` at
/// `priority`, `text` what the kernel refused: the one place the message is
/// said (C-WARNINGS-2).
#[track_caller]
fn kernel_clock_refused(
    journal: &mut dyn Journal,
    priority: Priority,
    text: impl std::fmt::Display,
) {
    journal.say(priority, &DOCUMENT_SCANNER_KERNEL_CLOCK_REFUSED, text);
}

/// Says `fault` of the Document Scanner's clock to `journal` as the
/// message of what failed, with its cause: a timer or a reading refused
/// and the zone not followed at a warning, the zone's reader's panic as
/// every app's work's, at an error -- as Files says its clock's.
fn fault_said(journal: &mut dyn Journal, fault: &Fault) {
    let text = atomos_desktop_kit::journal::said(fault);
    match fault {
        Fault::Arm(_) | Fault::Read(_) => kernel_clock_refused(journal, Priority::Warning, text),
        Fault::Unwatched(_) | Fault::Zone(_) => {
            journal.say(Priority::Warning, &DOCUMENT_SCANNER_ZONE_NOT_FOLLOWED, text);
        }
        Fault::Panicked => atomos_journal::desktop::work_panicked(journal, text),
    }
}

/// Where the document's draft is kept: the app's store of unsaved work in
/// the person's state directory
/// (`$XDG_STATE_HOME/atomos/document-scanner/drafts`); where the person
/// has none, the store of no place, which keeps nothing
/// ([`Store::nowhere`]), the reason said to the journal. The window then
/// says that the scanned pages are not kept, and why -- the store's one
/// rule for every app.
fn draft_store() -> Store {
    let placed = || -> Result<Store, Box<dyn std::error::Error>> {
        Ok(Store::of(
            &App::of_domain(DOMAIN)?,
            &Directories::of_this_process(),
        )?)
    };
    placed().unwrap_or_else(|error| {
        atomos_journal::say(
            atomos_journal::Priority::Warning,
            &atomos_journal::message::document_scanner::DOCUMENT_SCANNER_DRAFT_UNPLACED,
            format_args!(
                "the draft could not be placed: {}",
                atomos_desktop_kit::journal::said(&*error)
            ),
        );
        Store::nowhere()
    })
}

/// The Document Scanner's application, its window scanning through
/// `scanning` and dating a document saved by `clock`. The kit says the
/// version and opens the settings as it is launched.
#[must_use]
pub fn application(scanning: Scanning, clock: &SystemClock) -> adw::Application {
    let application = program::application(&PROGRAM, gio::ApplicationFlags::empty());
    let clock = clock.clone();
    program::connect_activate(&application, move |application, settings| {
        activated(application, settings, &scanning, &clock);
    });
    application
}

/// The window, shown again where it is open; made where it is not.
fn activated(
    application: &adw::Application,
    settings: &gio::Settings,
    scanning: &Scanning,
    clock: &SystemClock,
) {
    if let Some(window) = application.active_window() {
        window.present();
        return;
    }
    Window::new(application, settings, scanning.clone(), clock.clone()).present();
}

#[cfg(test)]
mod tests {
    use atomos_journal::message::desktop::APP_WORK_PANICKED;
    use atomos_journal::message::document_scanner::{
        DOCUMENT_SCANNER_KERNEL_CLOCK_REFUSED, DOCUMENT_SCANNER_ZONE_NOT_FOLLOWED,
    };
    use atomos_journal::{Priority, Recording};
    use atomos_system_clock::Fault;

    use super::fault_said;

    /// Requirement: each fault of the Document Scanner's clock is said as
    /// the message of what failed, with its cause: a timer or a reading
    /// refused and the zone not followed at a warning, the zone's reader's
    /// panic as every app's work's, at an error (decision 0331, clarity
    /// round 56, N56-1). Technique: one fault of each kind said to a
    /// recording. Oracle: the Document Scanner's catalogue.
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
                DOCUMENT_SCANNER_KERNEL_CLOCK_REFUSED.id,
                DOCUMENT_SCANNER_KERNEL_CLOCK_REFUSED.id,
                DOCUMENT_SCANNER_ZONE_NOT_FOLLOWED.id,
                DOCUMENT_SCANNER_ZONE_NOT_FOLLOWED.id,
                APP_WORK_PANICKED.id
            ]
        );
        let cause = refused().to_string();
        for entry in journal.of(&DOCUMENT_SCANNER_KERNEL_CLOCK_REFUSED) {
            assert_eq!(entry.priority, Priority::Warning);
            assert!(entry.text.contains(&cause), "{}", entry.text);
        }
        let zone = &journal.of(&DOCUMENT_SCANNER_ZONE_NOT_FOLLOWED);
        assert_eq!(zone[0].priority, Priority::Warning);
        assert!(
            zone[0].text.contains(&unread().to_string()),
            "{}",
            zone[0].text
        );
        // GLib's error by its code alone, its text withheld (C-JOURNAL-3).
        assert!(
            zone[1].text.contains("G_IO_ERROR_NOT_FOUND") && !zone[1].text.contains("no file"),
            "{}",
            zone[1].text
        );
        assert_eq!(journal.of(&APP_WORK_PANICKED)[0].priority, Priority::Error);
    }
}
