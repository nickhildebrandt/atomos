// SPDX-License-Identifier: Apache-2.0

//! The device vault's gate, `atomos-device-vault-kept.service`
//! (D-20261225-0413-3): whether the keyring keeps the device vault at this
//! start, as its answer over [`decided`] says, and the status the unit ends
//! with for it -- and where the keyring keeps it, or why it refuses it
//! ([`place`]).

use std::path::Path;
use std::process::ExitCode;

use atomos_journal::message::keyring::{
    KEYRING_DEVICE_VAULT_GATE_OPEN, KEYRING_DEVICE_VAULT_GATE_SHUT,
    KEYRING_DEVICE_VAULT_GATE_UNANSWERED, KEYRING_DEVICE_VAULT_IN_MEMORY,
};
use atomos_journal::{Journal, Priority};
use atomos_keyring::decided;
use atomos_keyring::device_vault::{self, Place, Refusal};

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

/// Where the device vault is kept: in `kept_in`, where that is on a pool
/// as `pooled` finds, and in memory on a machine with no pool at all, said
/// in `journal` (Q-114) -- or why it is refused: `kept_in` not on its pool
/// at this start, not open, where it is never kept in memory in its place
/// (D-20261225-0413-3; the coordinator's ruling of 2026-12-29).
pub(crate) fn place(
    kept_in: Option<&Path>,
    pooled: impl Fn(&Path) -> bool,
    journal: &mut dyn Journal,
) -> Result<Place, Refusal> {
    match kept_in {
        // A machine with no pool keeps nothing, as it is meant to (Q-114).
        None => {
            journal.say(
                Priority::Info,
                &KEYRING_DEVICE_VAULT_IN_MEMORY,
                "this machine has no pool: what it keeps -- its SSH host key -- is kept in \
                 memory, and is gone when it stops (Q-114)",
            );
            Ok(Place::Memory)
        }
        Some(directory) if pooled(directory) => Ok(Place::File(directory.join(device_vault::FILE))),
        Some(directory) => Err(Refusal::NotOpen {
            directory: directory.to_owned(),
        }),
    }
}
