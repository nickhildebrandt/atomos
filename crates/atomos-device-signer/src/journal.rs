// SPDX-License-Identifier: Apache-2.0

//! The signer's messages it says from more than one place, each said here
//! once, side by side (C-WARNINGS-2, CONTRIBUTING §6a): every other line
//! calls them.

use std::fmt::Display;

use atomos_journal::message::device_signer::{
    DEVICE_SIGNER_CALLER_REFUSED, DEVICE_SIGNER_NOT_SERVING,
};
use atomos_journal::{Journal, Priority};

use crate::serving::Served;

/// Says to `journal` that the signer does not serve, for the reason
/// `text`: its admissions unread, systemd's socket missing, the socket not
/// waited on.
#[track_caller]
pub(crate) fn not_serving(journal: &mut dyn Journal, text: impl Display) {
    journal.say(Priority::Error, &DEVICE_SIGNER_NOT_SERVING, text);
}

/// A connection whose caller was refused, `line` saying who and why, as
/// the journal is told it: a warning.
pub(crate) fn caller_refused(line: String) -> Served {
    Served {
        priority: Priority::Warning,
        message: &DEVICE_SIGNER_CALLER_REFUSED,
        line,
    }
}
