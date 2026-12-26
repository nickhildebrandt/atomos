// SPDX-License-Identifier: GPL-3.0-or-later

//! The program `atomos-clocks-alarms` (decision 0138): its version asked,
//! its translations bound, its clocks and zone read, and the service run
//! on the session bus until it is idle.

use std::path::Path;

use atomos_clocks_interface::{files, interface, messages};
use atomos_directories::{Base, Directories};
use atomos_error::said;
use atomos_journal::Priority;
use atomos_journal::message::clocks_alarms::{
    ALARMS_SERVICE_NOT_STARTED, ALARMS_ZONE_NOT_FOLLOWED,
};
use atomos_journal::message::desktop::APP_TRANSLATIONS_NOT_BOUND;
use gio::prelude::*;
use jiff::tz::TimeZone;

use crate::bell::Sink;
use crate::clocks::{self, Clocks};
use crate::journal;
use crate::service::{Service, Setup};
use crate::wake;

/// The directory the Clocks' catalogues are under, as Clocks binds them.
pub const LOCALE_DIRECTORY: &str = "/usr/share/locale";

/// Runs the program with the process's arguments: its version where
/// `--version` asks it, the service otherwise; `GStreamer`, which its bells
/// ring through, started first, which is what it takes (`atomos_gstreamer`).
#[must_use]
pub fn run(_gstreamer: atomos_gstreamer::Start) -> glib::ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&arguments, "atomos-clocks-alarms") {
        return glib::ExitCode::from(status);
    }
    translate_from(Path::new(LOCALE_DIRECTORY));
    let zone = zone_or_utc(TimeZone::try_system());
    served(clocks::boot().and_then(|boot| Clocks::system(boot, zone)))
}

/// Binds the service's messages to the Clocks' catalogues under
/// `directory`. Where the binding is refused, the journal says so and the
/// messages stay English.
pub fn translate_from(directory: &Path) {
    if let Err(error) = atomos_textdomain::bind(messages::DOMAIN, directory) {
        atomos_journal::say(
            Priority::Warning,
            &APP_TRANSLATIONS_NOT_BOUND,
            format_args!("the translations could not be bound: {}", said(&error)),
        );
    }
}

/// The machine's zone as `read`; UTC, said to the journal, where it could
/// not be.
#[must_use]
pub fn zone_or_utc(read: Result<TimeZone, jiff::Error>) -> TimeZone {
    read.unwrap_or_else(|error| {
        atomos_journal::say(
            Priority::Warning,
            &ALARMS_ZONE_NOT_FOLLOWED,
            format_args!(
                "the machine's zone could not be read, so UTC is taken: {}",
                said(&error)
            ),
        );
        TimeZone::UTC
    })
}

/// Serves on the system's `clocks`: the service run until it is idle, and
/// its exit code; a failure, said to the journal, where the clocks could
/// not be watched or the service could not start.
#[must_use]
pub fn served(clocks: Result<Clocks, clocks::Error>) -> glib::ExitCode {
    let clocks = match clocks {
        Ok(clocks) => clocks,
        Err(error) => {
            atomos_journal::say(
                Priority::Error,
                &ALARMS_SERVICE_NOT_STARTED,
                format_args!("the clocks could not be watched: {}", said(&error)),
            );
            return glib::ExitCode::FAILURE;
        }
    };
    let directories = Directories::of_this_process();
    let state = match directories.base(Base::State) {
        Ok(state) => state,
        Err(error) => {
            atomos_journal::say(
                Priority::Error,
                &ALARMS_SERVICE_NOT_STARTED,
                format_args!(
                    "there is no place to keep the alarms and timers: {}",
                    said(&error)
                ),
            );
            return glib::ExitCode::FAILURE;
        }
    };
    let setup = Setup {
        clocks,
        sink: Sink::Speakers,
        wake: Some(atomos_wake_interface::SOCKET.into()),
        file: Some(files::path(state, files::ALARMS)),
    };
    let service = Service::new(interface::NAME.word(), setup);
    let mut code = service.run_with_args(&[] as &[&str]);
    if service.has_failed() {
        code = glib::ExitCode::FAILURE;
    }
    // Not finalised: GApplication withdraws its registration on the bus as
    // it is finalised, through a virtual function gio's subclassing reaches
    // the object for after its last reference is gone. The process ends
    // here, and the bus withdraws everything with it.
    std::mem::forget(service);
    code
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use jiff::tz::TimeZone;

    use super::{served, translate_from, zone_or_utc};
    use crate::clocks;

    #[test]
    fn a_zone_that_cannot_be_read_is_utc() {
        let read = jiff::tz::db().get("Nowhere/Never");
        assert!(read.is_err());
        assert_eq!(zone_or_utc(read), TimeZone::UTC);
        let berlin = jiff::tz::db()
            .get("Europe/Berlin")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(zone_or_utc(Ok(berlin.clone())), berlin);
    }

    #[test]
    fn clocks_that_cannot_be_watched_end_the_program_failed() {
        assert_eq!(served(Err(clocks::Error::NotBoot)), glib::ExitCode::FAILURE);
    }

    #[test]
    fn a_directory_the_c_library_cannot_take_leaves_the_messages_as_written() {
        translate_from(Path::new("in\0valid"));
        assert_eq!(
            crate::messages::translated(atomos_clocks_interface::messages::ALARM),
            "Alarm"
        );
        translate_from(Path::new(super::LOCALE_DIRECTORY));
    }
}
