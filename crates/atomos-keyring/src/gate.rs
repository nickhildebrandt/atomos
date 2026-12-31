// SPDX-License-Identifier: Apache-2.0

//! The two gates of the keyring: the vault's, `atomos-vault-opened.service`
//! ([`opened`]), and the device vault's, `atomos-device-vault-kept.service`
//! (D-20261225-0413-3): whether the keyring keeps the device vault at this
//! start, as its answer over [`decided`] says, and the status the unit ends
//! with for it.

use std::path::Path;
use std::process::ExitCode;

use atomos_journal::message::keyring::{
    KEYRING_DEVICE_VAULT_GATE_OPEN, KEYRING_DEVICE_VAULT_GATE_SHUT,
    KEYRING_DEVICE_VAULT_GATE_UNANSWERED, KEYRING_GATE_OPEN, KEYRING_GATE_SHUT,
    KEYRING_GATE_SHUT_BY_THE_MACHINE,
};
use atomos_journal::notify::{Supervisor, Systemd};
use atomos_journal::{Journal, Priority};
use atomos_keyring::state::{self, Gate};
use atomos_keyring::{decided, give};

use crate::readiness::declared;

/// What the device vault's gate, `atomos-device-vault-kept.service`, runs:
/// whether the keyring at `socket` keeps the device vault at this start
/// ([`decided`]) -- success where it does, [`decided::REFUSED`], said,
/// where it refused it -- the unit declares it its success, and what needs
/// the device vault then is not started, by its condition -- and failure
/// where the keyring did not answer. What it finds is said in `journal`.
pub(crate) fn kept_said(socket: &Path, journal: &mut dyn Journal) -> ExitCode {
    match decided::ask(socket, decided::KEPT) {
        Ok(Ok(_)) => {
            journal.say(
                Priority::Info,
                &KEYRING_DEVICE_VAULT_GATE_OPEN,
                "the device vault is kept: what takes from it starts",
            );
            ExitCode::SUCCESS
        }
        Ok(Err(refused)) => {
            journal.say(
                Priority::Notice,
                &KEYRING_DEVICE_VAULT_GATE_SHUT,
                format_args!(
                    "the device vault is refused at this start -- the keyring says why -- so \
                     nothing that takes from it or keeps in it starts, and nothing failed: {}",
                    atomos_error::said(&refused)
                ),
            );
            // The machine's state, never the version's: declared the unit's
            // success, what needs the device vault skipped by its condition.
            ExitCode::from(decided::REFUSED)
        }
        Err(error) => {
            journal.say(
                Priority::Error,
                &KEYRING_DEVICE_VAULT_GATE_UNANSWERED,
                format_args!(
                    "the keyring at {} did not answer: {}",
                    socket.display(),
                    atomos_error::said(&error)
                ),
            );
            ExitCode::FAILURE
        }
    }
}

/// [`opened`] as `atomos-vault-opened.service` runs it: the keyring's
/// socket that gives secrets and its mark of the measured state at the
/// image's places, and systemd as the unit names it -- told through this
/// one value alone.
pub(crate) fn opened_at_boot(journal: &mut dyn Journal) -> ExitCode {
    opened(
        (Path::new(give::SOCKET), Path::new(state::MEASURED)),
        &mut Systemd::of_the_process(),
        journal,
    )
}

/// What `atomos-vault-opened.service` runs: what the vault's gate finds at
/// `give`, the keyring's socket that gives secrets, and `measured`, its mark
/// of the machine's measured state ([`state::gate`]) -- success where the
/// vault is open, the status declared the unit's success where the
/// machine's measured state keeps it shut, and failure otherwise; what
/// needs a secret starts in the first case alone. What it finds is said in
/// `journal`.
pub(crate) fn opened(
    (give, measured): (&Path, &Path),
    systemd: &mut dyn Supervisor,
    journal: &mut dyn Journal,
) -> ExitCode {
    match state::gate(give, measured) {
        Gate::Open => {
            journal.say(
                Priority::Info,
                &KEYRING_GATE_OPEN,
                "the vault is open: what needs a secret of it starts",
            );
            ExitCode::SUCCESS
        }
        Gate::MeasuredStateChanged => {
            journal.say(
                Priority::Notice,
                &KEYRING_GATE_SHUT_BY_THE_MACHINE,
                "the vault is shut at this start because this machine's Secure Boot state is not \
                 the one it was sealed in -- the keyring says how it changed --, so nothing that \
                 needs a secret of it starts; and nothing failed",
            );
            declared(
                systemd,
                "The vault is shut at this start by this machine's measured state",
            )
        }
        Gate::Shut => {
            journal.say(
                Priority::Notice,
                &KEYRING_GATE_SHUT,
                format_args!(
                    "the vault is not open at this start -- the keyring gives no secret at {} -- \
                     so nothing that needs a secret of it starts: the keyring says why",
                    give.display()
                ),
            );
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixListener;
    use std::process::ExitCode;

    use atomos_journal::Recording;
    use atomos_journal::notify::Systemd;

    use super::opened;
    use crate::tests::directory;

    /// Verifies: REQ-VAULT-367. Requirement: Q-499, M7.34 and the
    /// coordinator's ruling of 2026-12-24 -- `atomos-vault-opened.service`
    /// succeeds exactly where the keyring holds the vault open, ends with
    /// the status declared its success where the machine's measured state
    /// keeps it shut, and fails otherwise, a keyring that failed among
    /// them. Technique: decision table, fault-injection -- the keyring's
    /// socket that gives secrets absent (the keyring failed) and there, and
    /// its mark of the measured state. Oracle: the unit's exit status as
    /// systemd reads it under `SuccessExitStatus=69`.
    #[test]
    fn the_gate_opens_where_the_keyring_gives_secrets_and_fails_where_the_version_may_be_at_fault()
    {
        let at = directory();
        let (give, measured) = (at.path().join("give"), at.path().join("measured"));
        assert_eq!(
            opened(
                (&give, &measured),
                &mut Systemd::default(),
                &mut Recording::default()
            ),
            ExitCode::FAILURE
        );
        std::fs::write(&measured, b"").expect("the mark");
        assert_eq!(
            opened(
                (&give, &measured),
                &mut Systemd::default(),
                &mut Recording::default()
            ),
            ExitCode::from(atomos_keyring::state::MEASURED_STATE_CHANGED)
        );
        let _giving = UnixListener::bind(&give).expect("bound");
        assert_eq!(
            opened(
                (&give, &measured),
                &mut Systemd::default(),
                &mut Recording::default()
            ),
            ExitCode::SUCCESS
        );
    }
}
