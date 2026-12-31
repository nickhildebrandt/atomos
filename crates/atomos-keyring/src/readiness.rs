// SPDX-License-Identifier: Apache-2.0

//! How the keyring's units tell systemd they are ready: once, by one
//! function, and before any of them ends with the status declared its
//! success -- which systemd takes for a failure of a notify unit, `protocol`,
//! where the main process said nothing before it (attack-r20-1).

use std::process::ExitCode;

use atomos_journal::notify::Supervisor;
use atomos_keyring::state::MEASURED_STATE_CHANGED;

/// Tells `systemd` the unit is ready, its status `status`: the one way the
/// keyring says it -- the early unit once its key is offered, the keyring
/// proper once it holds the vault or the cause it is shut, and before
/// either ends with the status declared its success ([`declared`]).
pub(crate) fn ready(systemd: &mut dyn Supervisor, status: &str) {
    systemd.tell(&format!("READY=1\nSTATUS={status}"));
}

/// The one way out with the status declared a unit's success,
/// [`MEASURED_STATE_CHANGED`]: ready said first, its status
/// `status` ([`ready`]), so that systemd takes the end of a notify unit for
/// the success its unit declares it -- a notify unit whose main process
/// ends before it said it was ready fails `protocol` whatever its status
/// (systemd.service(5), `Type=notify`; measured 2026-12-30, attack-r20-1),
/// and the early unit's halted the machine so. A oneshot, the vault's
/// gate, is told nothing: systemd names it no socket.
pub(crate) fn declared(systemd: &mut dyn Supervisor, status: &str) -> ExitCode {
    ready(systemd, status);
    ExitCode::from(MEASURED_STATE_CHANGED)
}

/// The early unit as atomos-modules writes it (its golden,
/// `encrypted-first.txt`): a notify unit whose main process tells
/// systemd, the status [`MEASURED_STATE_CHANGED`] declared its success,
/// not active once it ended.
#[cfg(test)]
pub(crate) const EARLY_UNIT: atomos_journal::notify::Unit = atomos_journal::notify::Unit {
    started: atomos_journal::notify::Started::Notify,
    declared: Some(MEASURED_STATE_CHANGED),
    remains: false,
};

#[cfg(test)]
mod tests {
    use std::process::ExitCode;

    use atomos_journal::notify::{Judged, Told};
    use atomos_keyring::state::MEASURED_STATE_CHANGED;

    use super::{EARLY_UNIT, declared, ready};

    /// Verifies: M7.34. Technique: decision table, over what was said.
    /// Oracle: measurement (systemd's judgement as measured on systemd 257,
    /// `atomos_journal::notify::Told::judged`): the keyring's one way out
    /// with the status declared its success says ready first, with its
    /// status, so that a notify unit ending with it succeeds (Q-499,
    /// attack-r20-1 (a)). The breaker is the end the early unit had before:
    /// the status alone, which systemd fails `protocol`.
    #[test]
    fn the_declared_status_is_said_ready_first_and_judged_a_success() {
        let told = Told::default();
        assert_eq!(
            declared(&mut told.clone(), "shut"),
            ExitCode::from(MEASURED_STATE_CHANGED)
        );
        assert_eq!(told.states(), ["READY=1\nSTATUS=shut"]);
        assert_eq!(
            told.judged(EARLY_UNIT, MEASURED_STATE_CHANGED),
            Judged::Success { active: false }
        );
        assert_eq!(
            Told::default().judged(EARLY_UNIT, MEASURED_STATE_CHANGED),
            Judged::Protocol
        );
        let open = Told::default();
        ready(&mut open.clone(), "open");
        assert_eq!(open.states(), ["READY=1\nSTATUS=open"]);
    }
}
