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
//! the kit opens the settings as it is launched, so that a missing schema
//! is said on the command line and the program ends. The portal is asked
//! after the window's first frame, and the cameras' device provider
//! started then, on a worker thread (R12.4). Upstream forces the dark
//! style, as a viewfinder is shown best on black; so does the port. The
//! window names a capture by the desktop's one system clock (decision
//! 0331), made before the application in the machine's zone; a machine
//! whose clock cannot be watched starts no Camera.

use adw::prelude::*;
use atomos_desktop_kit::program::{self, Keyboard, Licence, Origin, Program};
use atomos_journal::message::camera::{CAMERA_KERNEL_CLOCK_REFUSED, CAMERA_ZONE_NOT_FOLLOWED};
use atomos_journal::{Journal, Priority};
use atomos_system_clock::{Event, Fault, SystemClock};
use jiff::tz::TimeZone;

use crate::devices;
use crate::keys;
use crate::messages::{self, DOMAIN};
use crate::places::Places;
use crate::settings::SCHEMA;
use crate::window::Window;

/// The Camera.
pub static PROGRAM: Program = Program {
    identifier: SCHEMA,
    name: messages::CAMERA.identifier,
    summary: messages::SUMMARY.identifier,
    about: messages::ABOUT,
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
    sources: &[],
    manual: "desktop/camera",
    preferences: Some(crate::preferences::present),
    close: program::CLOSE_WINDOW,
    keys: &keys::TABLE,
    keyboard: Keyboard::Application,
    command_line: &atomos_camera_model::command_line::COMMAND_LINE,
};

/// Runs the Camera with the process's arguments, and returns its exit code;
/// `GStreamer` started first, which is what it takes (`atomos_gstreamer`);
/// 1 where the machine's clock could not be watched ([`watched`]).
#[must_use]
pub fn run(_gstreamer: atomos_gstreamer::Start) -> glib::ExitCode {
    watched(clock(TimeZone::system())).map_or(glib::ExitCode::FAILURE, |clock| {
        PROGRAM.run(|| application(&clock))
    })
}

/// The machine's clock, in `zone` from the start -- the machine's, as the
/// program read it before its window, so that the first capture is named in
/// it -- and then in the zone its file names, read again off the main
/// thread and followed; what it tells said ([`told`]).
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

/// The machine's clock the Camera runs by; none, said to the journal,
/// where it could not be watched.
#[must_use]
pub fn watched(clock: Result<SystemClock, atomos_system_clock::Error>) -> Option<SystemClock> {
    clock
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

/// What the Camera's clock tells it: a fault is said to the journal as the
/// message of what failed, with its cause; a tick, a setting of the time
/// and a change of zone ask nothing of it, as each capture reads the clock
/// anew.
pub fn told(event: Event) {
    if let Event::Fault(fault) = event {
        fault_said(&mut atomos_journal::Process, &fault);
    }
}

/// Says `fault` of the Camera's clock to `journal` as the message of what
/// failed, with its cause: a timer or a reading refused and the zone not
/// followed at a warning, the zone's reader's panic as every app's work's,
/// at an error -- as Files says its clock's.
fn fault_said(journal: &mut dyn Journal, fault: &Fault) {
    let text = atomos_desktop_kit::journal::said(fault);
    match fault {
        Fault::Arm(_) | Fault::Read(_) => refused(journal, Priority::Warning, text),
        Fault::Unwatched(_) | Fault::Zone(_) => {
            journal.say(Priority::Warning, &CAMERA_ZONE_NOT_FOLLOWED, text);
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
    journal.say(priority, &CAMERA_KERNEL_CLOCK_REFUSED, text);
}

/// The Camera's application: the kit's, which says the version and opens
/// the settings as it is launched, with the Camera's style and window,
/// which names its captures by `clock`.
#[must_use]
pub fn application(clock: &SystemClock) -> adw::Application {
    let application = program::application(&PROGRAM, gio::ApplicationFlags::empty());
    application.connect_startup(|_| {
        adw::StyleManager::default().set_color_scheme(adw::ColorScheme::ForceDark);
    });
    let clock = clock.clone();
    program::connect_activate(&application, move |application, settings| {
        activated(application, settings, &clock);
    });
    application
}

/// The window, shown again where it is open; made, shown, and the camera
/// asked for after its first frame where it is not.
fn activated(application: &adw::Application, settings: &gio::Settings, clock: &SystemClock) {
    if let Some(window) = application.active_window() {
        window.present();
        return;
    }
    let window = Window::new(
        application,
        settings,
        Places::of_user(),
        devices::SESSION,
        clock.clone(),
    );
    window.present();
    glib::idle_add_local_once(glib::clone!(
        #[weak]
        window,
        move || window.open()
    ));
}

#[cfg(test)]
mod tests {
    use atomos_journal::message::camera::{CAMERA_KERNEL_CLOCK_REFUSED, CAMERA_ZONE_NOT_FOLLOWED};
    use atomos_journal::message::desktop::APP_WORK_PANICKED;
    use atomos_journal::{Priority, Recording};
    use atomos_system_clock::Fault;

    use super::fault_said;

    /// Requirement: each fault of the Camera's clock is said as the message
    /// of what failed, with its cause: a timer or a reading refused and the
    /// zone not followed at a warning, the zone's reader's panic as every
    /// app's work's, at an error (decision 0331, clarity round 56, N56-1).
    /// Technique: one fault of each kind said to a recording. Oracle: the
    /// Camera's catalogue.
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
                CAMERA_KERNEL_CLOCK_REFUSED.id,
                CAMERA_KERNEL_CLOCK_REFUSED.id,
                CAMERA_ZONE_NOT_FOLLOWED.id,
                CAMERA_ZONE_NOT_FOLLOWED.id,
                APP_WORK_PANICKED.id
            ]
        );
        let cause = refused().to_string();
        for entry in journal.of(&CAMERA_KERNEL_CLOCK_REFUSED) {
            assert_eq!(entry.priority, Priority::Warning);
            assert!(entry.text.contains(&cause), "{}", entry.text);
        }
        let zone = &journal.of(&CAMERA_ZONE_NOT_FOLLOWED);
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
}
