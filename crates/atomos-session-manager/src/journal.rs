// SPDX-License-Identifier: Apache-2.0

//! The session manager's messages it says from more than one place, each
//! said here once, side by side (C-WARNINGS-2, CONTRIBUTING §6a): every
//! other line calls them.

use std::fmt::Display;

use atomos_journal::message::session_manager::{SESSION_END_NOT_CONFIRMED, SESSION_END_NOT_MADE};
use atomos_journal::{Journal, Priority};

/// Says to `journal` that the person did not confirm an end of the session,
/// `text` saying which and how: the session goes on, a notice.
#[track_caller]
pub(crate) fn end_not_confirmed(journal: &mut dyn Journal, text: impl Display) {
    journal.say(Priority::Notice, &SESSION_END_NOT_CONFIRMED, text);
}

/// Says to `journal` at `priority` that an end of the session was not made,
/// `text` saying which and why.
#[track_caller]
pub(crate) fn end_not_made(journal: &mut dyn Journal, priority: Priority, text: impl Display) {
    journal.say(priority, &SESSION_END_NOT_MADE, text);
}
