// SPDX-License-Identifier: Apache-2.0

//! The claims about the system bus every image has (Q-165): its daemon runs,
//! and it answers -- asked over the bus itself, as every service on it asks.

use super::{Breaker, Check, Expectation, Level, Origin, Outcome, Why};

/// What every image claims about its bus.
pub(super) fn derive() -> Vec<Expectation> {
    vec![
        Expectation {
            breaker: Breaker::Unbreakable(
                Why::StoodOn,
                "the bus every service on the machine talks over: stopped to break the claim, \
                 NetworkManager, logind and the keyring would lose it with it",
            ),
            id: "bus:running".to_owned(),
            level: Level::Three,
            origin: Origin::defaulted("bus"),
            // `ActiveState=active` rather than `is-active` and "active": the
            // word is inside "inactive".
            check: Check::CommandOutputContains {
                argv: [
                    "systemctl",
                    "show",
                    "--property=ActiveState",
                    "dbus.service",
                ]
                .map(str::to_owned)
                .to_vec(),
                needle: "ActiveState=active".to_owned(),
            },
        },
        Expectation {
            // The daemon held still for a moment, which every caller waits
            // out, and let go: it answers nobody meanwhile.
            breaker: Breaker::Commands {
                breaks: "systemctl kill --signal=SIGSTOP dbus.service".to_owned(),
                mends: "systemctl kill --signal=SIGCONT dbus.service".to_owned(),
                outcome: Outcome::Otherwise,
            },
            id: "bus:answers".to_owned(),
            level: Level::Three,
            origin: Origin::defaulted("bus"),
            // The bus's own id, asked of the bus: a string, which nothing
            // but an answer prints. Within five seconds in all: busctl's own
            // timeout is the call's, and a bus held still holds the call up
            // before it is made -- the daemon's minute, every breaking run
            // (measurement 0073).
            check: Check::CommandOutputContains {
                argv: [
                    "timeout",
                    "5",
                    "busctl",
                    "--system",
                    "--timeout=3",
                    "call",
                    "org.freedesktop.DBus",
                    "/org/freedesktop/DBus",
                    "org.freedesktop.DBus",
                    "GetId",
                ]
                .map(str::to_owned)
                .to_vec(),
                needle: "s \"".to_owned(),
            },
        },
    ]
}
