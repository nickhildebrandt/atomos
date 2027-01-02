// SPDX-License-Identifier: Apache-2.0

//! The desktop's units that systemd watches (`WatchdogSec=`), named for a
//! test of a booted desktop that holds each to its rest (REQ-OBSERVE-392,
//! roadmap M22.762).

use super::drawing::drawing_unit;
use super::login::{greeter_session, login_screen};
use super::{
    broker, consoles, realtime, scans, search_feed, session_manager, session_services, unit,
};
use crate::systemd;

/// Each unit of the system manager this module writes for `person`'s
/// desktop that systemd watches (`WatchdogSec=`): its file's name and its
/// time as the unit writes it. The module's golden case holds it to every
/// unit the module writes with a watchdog, so that a unit watched anew is
/// never left out of it.
#[must_use]
pub fn watched_units(person: &str) -> Vec<(String, String)> {
    vec![
        unit(person, None, false),
        session_manager(person, None),
        consoles(),
        broker(),
        realtime(),
        drawing_unit(),
        search_feed(),
        greeter_session(false),
        login_screen(None, false),
        scans::scan_service(),
    ]
    .into_iter()
    .chain(session_services(person, None))
    .filter_map(|service| {
        let time = service.program.watchdog.clone()?;
        Some((systemd::file_of(&service), time))
    })
    .collect()
}
