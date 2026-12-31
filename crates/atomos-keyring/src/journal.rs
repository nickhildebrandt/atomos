// SPDX-License-Identifier: Apache-2.0

//! The keyring's messages it says from more than one place, each said here
//! once, side by side (C-WARNINGS-2, CONTRIBUTING §6a): every other line
//! calls them.

use std::fmt::Display;

use atomos_journal::message::keyring::{
    KEYRING_DEVICE_KEY, KEYRING_DEVICE_VAULT_WRITE_UNFINISHED, KEYRING_DIAL_NOT_LET,
    KEYRING_INTERMEDIATE_NOT_ISSUED, KEYRING_NETWORK_SECRET_REFUSED, KEYRING_NOT_HANDED_OVER,
    KEYRING_PAIR_CERTIFICATE_FROM_BEFORE, KEYRING_PAIR_CERTIFICATE_NOT_KEPT,
    KEYRING_PASSPHRASE_REFUSED,
};
use atomos_journal::{Journal, Priority, Said};

/// Says to `journal` that what a unit made was not handed over to the
/// keyring, for the reason `text`: an error.
#[track_caller]
pub fn not_handed_over(journal: &mut dyn Journal, text: impl Display) {
    journal.say(Priority::Error, &KEYRING_NOT_HANDED_OVER, text);
}

/// Says to `journal` that NetworkManager was not let dial a PPPoE session
/// whose password is there, `text` saying which and why: an error.
#[track_caller]
pub fn dial_not_let(journal: &mut dyn Journal, text: impl Display) {
    journal.say(Priority::Error, &KEYRING_DIAL_NOT_LET, text);
}

/// Says to `journal` that the vault is opened with this device's own key,
/// `text` naming its fingerprint: information.
#[track_caller]
pub fn device_key(journal: &mut dyn Journal, text: impl Display) {
    journal.say(Priority::Info, &KEYRING_DEVICE_KEY, text);
}

/// Says to `journal` that a network's secret is not given to the atomos
/// Network Manager, `text` saying which and why, at `priority`: an error
/// where the socket cannot serve at all, a warning for one answer refused.
#[track_caller]
pub fn network_secret_refused(journal: &mut dyn Journal, priority: Priority, text: impl Display) {
    journal.say(priority, &KEYRING_NETWORK_SECRET_REFUSED, text);
}

/// Says to `journal` that a passphrase a person typed does not open the
/// vault, `text` saying which and that it is asked again: a warning.
#[track_caller]
pub fn passphrase_refused(journal: &mut dyn Journal, text: impl Display) {
    journal.say(Priority::Warning, &KEYRING_PASSPHRASE_REFUSED, text);
}

/// What to say where the internal CA's servers' intermediate could not be
/// issued, at `priority` -- an error at the start, critical where the one
/// given ends -- `text` saying why.
pub(crate) fn intermediate_not_issued(priority: Priority, text: String) -> Said {
    (priority, &KEYRING_INTERMEDIATE_NOT_ISSUED, text)
}

/// What to say where the device vault was written with something left
/// undone -- its directory's flush or a mark -- `text` saying what: a
/// warning.
pub(crate) fn device_vault_write_unfinished(text: String) -> Said {
    (
        Priority::Warning,
        &KEYRING_DEVICE_VAULT_WRITE_UNFINISHED,
        text,
    )
}

/// What to say where a router pair member's certificate was issued and
/// could not be kept, `text` saying whose and why: a warning.
pub(crate) fn pair_certificate_not_kept(text: String) -> Said {
    (Priority::Warning, &KEYRING_PAIR_CERTIFICATE_NOT_KEPT, text)
}

/// What to say where a router pair member is given the certificate kept
/// from before, as another could not be issued, `text` saying whose and
/// why: critical.
pub(crate) fn pair_certificate_from_before(text: String) -> Said {
    (
        Priority::Critical,
        &KEYRING_PAIR_CERTIFICATE_FROM_BEFORE,
        text,
    )
}
