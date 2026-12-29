// SPDX-License-Identifier: Apache-2.0

//! The claims about the system bus every image has (Q-165): its daemon runs,
//! and it answers -- asked over the bus itself, as every service on it asks;
//! and it lets no account take the control of a session but from inside it
//! (decision 0365, amended 2026-12-28).

use super::{Breaker, Check, Expectation, Level, Origin, Why};

/// Where the system bus is told who may take control of a session
/// (`atomos_peer::session::control_policy`, decision 0365 as amended
/// 2026-12-28, roadmap M22.109): after logind's own file, which lets
/// everyone ask (`/usr/share/dbus-1/system.d/` is read before
/// `/etc/dbus-1/system.d/`, by `dbus-daemon`'s `system.conf` and by
/// atomos's broker alike, decision 0228), as the last rule that matches
/// decides. The `bus` module writes it; the claim `bus:session_control`
/// asks it.
pub const SESSION_CONTROL_POLICY: &str = "/etc/dbus-1/system.d/atomos-session-control.conf";

/// Where [`session_control`]'s breaker moves [`SESSION_CONTROL_POLICY`]
/// meanwhile: beside the directory the bus reads, so that the bus reads it
/// no more and the mend moves it back whole.
const SESSION_CONTROL_AWAY: &str = "/etc/dbus-1/atomos-session-control.conf.broken";

/// A session's object no session of logind's has: logind counts its own
/// sessions from `c1`, and gives the kernel's audit sessions their numbers.
const NO_SESSION: &str = "/org/freedesktop/login1/session/c0";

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
        session_control(),
    ]
}

/// No account takes the control of a session it is not in (decision 0365,
/// amended 2026-12-28; REQ-LOGIN-170): an account's process asks logind's
/// `TakeControl` on a session's object other than its own, `self`, and the
/// bus refuses it by [`SESSION_CONTROL_POLICY`] before logind hears of it
/// -- which `busctl` says of any refusal of the bus's as `Access denied`,
/// on its standard error ([`Check::CommandRefused`]). Asked as nobody's,
/// in no session, on [`NO_SESSION`]: logind refuses a real session's
/// control to anybody but its person in the same words, so only an object
/// no session has tells the bus's refusal apart -- logind answers it as an
/// unknown object, and the bus judges by the path alone. Broken by the
/// file moved out of the bus's directory and the bus told to read its
/// configuration again, where logind answers the call; mended by the file
/// moved back and read again.
fn session_control() -> Expectation {
    let reloaded = "systemctl reload dbus.service";
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!("mv {SESSION_CONTROL_POLICY} {SESSION_CONTROL_AWAY} && {reloaded}"),
            mends: format!("mv {SESSION_CONTROL_AWAY} {SESSION_CONTROL_POLICY} && {reloaded}"),
        },
        id: "bus:session_control".to_owned(),
        level: Level::Three,
        origin: Origin::defaulted("bus"),
        check: Check::CommandRefused {
            argv: [
                "setpriv",
                "--reuid=65534",
                "--regid=65534",
                "--clear-groups",
                "busctl",
                "--system",
                "--timeout=5",
                "call",
                "org.freedesktop.login1",
                NO_SESSION,
                "org.freedesktop.login1.Session",
                "TakeControl",
                "b",
                "false",
            ]
            .map(str::to_owned)
            .to_vec(),
            needle: "Call failed: Access denied".to_owned(),
        },
    }
}
