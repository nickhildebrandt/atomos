// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! What the Console say in the journal at more than one place, each message said
//! by its one function here, side by side (C-WARNINGS-2, CONTRIBUTING
//! §6a, after Kea's check of its messages): the one place its catalogue
//! entry is named, which every place that says it calls, the caller's line
//! kept as the entry's own (`#[track_caller]`). Each takes the journal it
//! says to -- [`atomos_journal::Process`] for the process's, or the one a
//! test hands through the code --, the priority and the text.

use std::fmt::Display;

use atomos_journal::message::console::{CONSOLE_LAUNCH_FAILED, CONSOLE_SHELL_END_PASSED_OVER};
use atomos_journal::{Journal, Priority};

/// Says to `journal`, at `priority`, that a shell's end said by another than the host service was passed over: `text`.
#[track_caller]
pub fn shell_end_passed_over(journal: &mut dyn Journal, priority: Priority, text: impl Display) {
    journal.say(priority, &CONSOLE_SHELL_END_PASSED_OVER, text);
}

/// Says to `journal`, at `priority`, that a link or a folder could not be opened: `text`.
#[track_caller]
pub fn launch_failed(journal: &mut dyn Journal, priority: Priority, text: impl Display) {
    journal.say(priority, &CONSOLE_LAUNCH_FAILED, text);
}
