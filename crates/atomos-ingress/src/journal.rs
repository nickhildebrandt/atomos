// SPDX-License-Identifier: Apache-2.0

//! The program's messages that more than one of its runs says, each said by one
//! function here, side by side (C-WARNINGS-2): the one use of its constant,
//! from the line that calls it, so that a message's `CODE_FILE` and `CODE_LINE`
//! stay the caller's.

use std::fmt::Display;

use atomos_journal::message::ingress::{
    INGRESS_ASKED_WRONGLY, INGRESS_NOT_LOADED, LEASES_NOT_WATCHED,
};
use atomos_journal::{Journal, Priority};

/// Says that a run was asked otherwise than its unit asks it, an error:
/// `text` what was wrong.
#[track_caller]
pub(crate) fn asked_wrongly(journal: &mut dyn Journal, text: impl Display) {
    journal.say(Priority::Error, &INGRESS_ASKED_WRONGLY, text);
}

/// Says that the ingress program is not loaded, an error: `text` why.
#[track_caller]
pub(crate) fn not_loaded(journal: &mut dyn Journal, text: impl Display) {
    journal.say(Priority::Error, &INGRESS_NOT_LOADED, text);
}

/// Says that Kea's leases cannot be watched, or no longer, an error: `text`
/// where and why.
#[track_caller]
pub(crate) fn leases_not_watched(journal: &mut dyn Journal, text: impl Display) {
    journal.say(Priority::Error, &LEASES_NOT_WATCHED, text);
}
