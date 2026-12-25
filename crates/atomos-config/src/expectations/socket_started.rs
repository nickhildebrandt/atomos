// SPDX-License-Identifier: Apache-2.0

//! The units held under a ceiling that a socket starts, claimed by their
//! sockets: such a unit runs only while it is asked, so a running machine
//! is asked whether its socket is active and listens where it is to, not
//! whether the unit runs (decision 0224). The scan service and the print
//! service are those.

use super::{Breaker, Check, Expectation, Level, Origin, Section, dropped_in, quoted};
use crate::printing::{PRINTD_SOCKET, PRINTD_UNIT};
use crate::schema::desktop::{SCAND_SOCKET, SCAND_UNIT};

/// A socket that starts a unit held under a ceiling, at its first
/// connection: the unit runs only while it is asked, and ends once nobody
/// asked for a while. Its own unit has the unit's name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Starting {
    /// The unit it starts, a service.
    unit: &'static str,
    /// Where it listens.
    path: &'static str,
    /// Its type, as `systemctl show` names it: `Stream`.
    kind: &'static str,
}

impl Starting {
    /// Its own unit: the service's name, a socket.
    fn socket(&self) -> String {
        format!("{}.socket", self.unit.trim_end_matches(".service"))
    }
}

/// Every unit held under a ceiling that its socket starts: the scan
/// service (decision 0224) and the print service (decision 0249), each
/// whose socket is a stream.
const STARTED_BY_A_SOCKET: [Starting; 2] = [
    Starting {
        unit: SCAND_UNIT,
        path: SCAND_SOCKET,
        kind: "Stream",
    },
    Starting {
        unit: PRINTD_UNIT,
        path: PRINTD_SOCKET,
        kind: "Stream",
    },
];

/// The socket that starts `unit`, where a socket does.
pub(super) fn started_by(unit: &str) -> Option<Starting> {
    STARTED_BY_A_SOCKET
        .into_iter()
        .find(|starting| starting.unit == unit)
}

/// That `starting`'s socket is active, and listens where it is to, as its
/// type: what is claimed of a unit its socket starts on a running machine,
/// where the unit itself runs only while it is asked -- two claims, each
/// naming the one property it holds, and neither a shell.
pub(super) fn listening(starting: &Starting) -> [Expectation; 2] {
    let socket = starting.socket();
    let named = quoted(&socket);
    let shown = |property: &str| {
        vec![
            "systemctl".to_owned(),
            "show".to_owned(),
            format!("--property={property}"),
            socket.clone(),
        ]
    };
    [
        Expectation {
            // The socket stopped, which nothing then starts the unit by.
            breaker: Breaker::Commands {
                breaks: format!("systemctl stop {named}"),
                mends: format!("systemctl start {named}"),
            },
            id: format!("hardening:listening/{socket}"),
            level: Level::Three,
            origin: Origin::defaulted("hardening"),
            // Active: listening while nothing asks, running while the unit
            // it started serves. `ActiveState=active` rather than
            // `is-active`: the word is inside "inactive".
            check: Check::CommandOutputContains {
                argv: shown("ActiveState"),
                needle: "ActiveState=active".to_owned(),
            },
        },
        Expectation {
            // Its listening said elsewhere: what systemd shows of the
            // socket after a reload is the unit as it now reads.
            breaker: dropped_in(
                &socket,
                Section::Socket,
                &format!("ListenStream=\nListenStream={}.elsewhere\n", starting.path),
            ),
            id: format!("hardening:listening_at/{socket}"),
            level: Level::Three,
            origin: Origin::defaulted("hardening"),
            // Where, as systemd shows a socket's `Listen=`: the path, and
            // its type in parentheses (systemd 257).
            check: Check::CommandOutputContains {
                argv: shown("Listen"),
                needle: format!("Listen={} ({})", starting.path, starting.kind),
            },
        },
    ]
}
