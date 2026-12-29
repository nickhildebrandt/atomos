// SPDX-License-Identifier: Apache-2.0

//! The device vault's gate, `atomos-device-vault-kept.service`
//! (D-20261225-0413-3): whether the keyring keeps the device vault at this
//! start, as its answer over [`decided`] says, and the status the unit ends
//! with for it.

use std::path::Path;
use std::process::ExitCode;

use atomos_journal::message::keyring::{
    KEYRING_DEVICE_VAULT_GATE_OPEN, KEYRING_DEVICE_VAULT_GATE_SHUT,
    KEYRING_DEVICE_VAULT_GATE_UNANSWERED,
};
use atomos_journal::{Journal, Priority};
use atomos_keyring::decided;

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
