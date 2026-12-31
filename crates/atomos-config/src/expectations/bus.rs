// SPDX-License-Identifier: Apache-2.0

//! The claims about the system bus every image has (Q-165): its daemon runs,
//! and it answers -- asked over the bus itself, as every service on it asks.

use super::{Breaker, Check, Expectation, Level, Origin, Outcome, Why};
use crate::expectations::subjects::Id;

/// The bus daemon's unit.
pub(super) const BUS: &str = "dbus.service";

/// What every image claims about its bus.
pub(super) fn derive() -> Vec<Expectation> {
    vec![
        Expectation {
            breaker: Breaker::Unbreakable(
                Why::StoodOn,
                "the bus every service on the machine talks over: stopped to break the claim, \
                 NetworkManager, logind and the keyring would lose it with it",
            ),
            id: Id::of("bus:running"),
            level: Level::Three,
            origin: Origin::defaulted("bus"),
            check: Check::unit_active(BUS),
        },
        Expectation {
            // The daemon held still for a moment, which every caller waits
            // out, and let go: it answers nobody meanwhile.
            breaker: Breaker::Commands {
                breaks: format!("systemctl kill --signal=SIGSTOP {BUS}"),
                mends: format!("systemctl kill --signal=SIGCONT {BUS}"),
                outcome: Outcome::Otherwise,
            },
            id: Id::of("bus:answers"),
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
