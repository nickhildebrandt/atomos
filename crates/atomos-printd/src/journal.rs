// SPDX-License-Identifier: Apache-2.0

//! The print service's messages that more than one of its places says, each
//! said by one function here, side by side (C-WARNINGS-2): the one use of its
//! constant, from the line that calls it, so that a message's `CODE_FILE` and
//! `CODE_LINE` stay the caller's.

use std::fmt::Display;

use atomos_journal::message::printd::{
    PRINT_DOCUMENT_NOT_REMOVED, PRINT_JOB_WAITING, PRINT_REQUEST_FAILED, PRINT_SERVICE_NOT_STARTED,
    PRINT_SOCKET_LOST,
};
use atomos_journal::{Journal, Priority};

/// Says on the process's journal that the service could not be started, an
/// error, `text` why.
#[track_caller]
pub fn not_started(text: impl Display) {
    atomos_journal::say(Priority::Error, &PRINT_SERVICE_NOT_STARTED, text);
}

/// Says that systemd's socket was lost, an error, `text` how.
#[track_caller]
pub fn socket_lost(journal: &mut dyn Journal, text: impl Display) {
    journal.say(Priority::Error, &PRINT_SOCKET_LOST, text);
}

/// Says that a request could not be answered as it should, an error, `text`
/// what failed.
#[track_caller]
pub fn request_failed(journal: &mut dyn Journal, text: impl Display) {
    journal.say(Priority::Error, &PRINT_REQUEST_FAILED, text);
}

/// Says that a job's document could not be removed, a warning, `text` which
/// and why.
#[track_caller]
pub fn document_not_removed(journal: &mut dyn Journal, text: impl Display) {
    journal.say(Priority::Warning, &PRINT_DOCUMENT_NOT_REMOVED, text);
}

/// Says that a job waits for its printer, at `priority` -- information
/// where the printer asked it to, a warning where the service could start
/// nothing to send it -- `text` which and why.
#[track_caller]
pub fn job_waiting(journal: &mut dyn Journal, priority: Priority, text: impl Display) {
    journal.say(priority, &PRINT_JOB_WAITING, text);
}
