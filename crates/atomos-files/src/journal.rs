// SPDX-License-Identifier: GPL-3.0-or-later

//! The program's journal messages that more than one place says, each said
//! here alone (C-WARNINGS-2, CONTRIBUTING §6a): one function a message, side
//! by side, that the places call. Each is `#[track_caller]`, so that the
//! entry's `CODE_FILE` and `CODE_LINE` stay the caller's.

use std::fmt::Display;

use atomos_journal::message::files::{FILES_KERNEL_CLOCK_REFUSED, FILES_SEARCH_RESULT_NOT_OPENED};
use atomos_journal::{Journal, Priority};

/// Says that a file the person's search service asked to open was not
/// opened, `text` naming it and saying why: a warning.
#[track_caller]
pub fn search_result_not_opened(text: impl Display) {
    atomos_journal::say(Priority::Warning, &FILES_SEARCH_RESULT_NOT_OPENED, text);
}

/// Says to `journal`, at `priority`, that the kernel refused Files a clock
/// or a timer: `text`.
#[track_caller]
pub fn kernel_clock_refused(journal: &mut dyn Journal, priority: Priority, text: impl Display) {
    journal.say(priority, &FILES_KERNEL_CLOCK_REFUSED, text);
}
