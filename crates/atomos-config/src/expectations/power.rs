// SPDX-License-Identifier: Apache-2.0

//! The power service, claimed on every machine (decision 0202, roadmap
//! M12.104): power is managed by what the hardware has, never by a
//! machine's role (Q-631), so a kiosk, a router, a server and a desktop each
//! run it, and each answers alike.
//!
//! **It answers on systemd's socket**: `de.ts13.atomos.Power` says its
//! state to a call on [`POWER_SOCKET`], the socket systemd holds from
//! `sockets.target` on and starts the service for, so that a caller's first
//! call -- a desktop's Settings' and settings daemon's among them -- is
//! answered whenever it comes. What the state says is the hardware's: a
//! machine without a battery that nobody switched says `defaults`, which
//! the claim does not ask, as the machine it runs on decides it.

use super::{Breaker, Check, Expectation, Level, Origin};
use crate::expectations::subjects::Id;

/// The power service's socket, `atomos-power.socket`'s (decision 0202),
/// which the power service's own crate names as its program's; the power
/// module's tests hold the two equal.
pub const POWER_SOCKET: &str = "/run/atomos-power/de.ts13.atomos.Power";

/// The units the power service is, as systemd names them: its socket and
/// the service itself.
const UNITS: &str = "atomos-power.socket atomos-power.service";

/// What every machine claims of its power service.
pub(super) fn derive() -> Vec<Expectation> {
    vec![answers()]
}

/// The power service says its state to a call on its socket: Varlink's
/// `GetState`, asked by systemd's own client, its answer the state's
/// profile. Broken by stopping the socket and the service with it, which
/// leaves the socket's file with nothing listening, so that the call is
/// refused.
fn answers() -> Expectation {
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!("systemctl stop {UNITS}"),
            mends: format!("systemctl start {UNITS}"),
            outcome: atomos_test_world::answer::Outcome::Otherwise,
        },
        id: Id::of("power:answers"),
        level: Level::Three,
        origin: Origin::defaulted("power"),
        check: Check::CommandOutputContains {
            argv: [
                "varlinkctl",
                "call",
                POWER_SOCKET,
                "de.ts13.atomos.Power.GetState",
                "{}",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
            needle: "\"profile\"".to_owned(),
        },
    }
}
