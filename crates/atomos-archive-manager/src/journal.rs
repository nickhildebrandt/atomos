// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The program's journal messages that more than one place says, each said
//! here alone (C-WARNINGS-2, CONTRIBUTING §6a): one function a message, side
//! by side, that the places call. Each is `#[track_caller]`, so that the
//! entry's `CODE_FILE` and `CODE_LINE` stay the caller's.

use std::fmt::Display;

use atomos_journal::Priority;
use atomos_journal::message::archive_manager::{
    ARCHIVE_MANAGER_LEFTOVERS_NOT_REMOVED, ARCHIVE_MANAGER_NOT_OPENED,
    ARCHIVE_MANAGER_OPENING_FOLDER_NOT_MADE, ARCHIVE_MANAGER_OPERATION_FAILED,
};

/// Says that an operation on an archive failed, `text` saying which and
/// why: a warning.
#[track_caller]
pub fn operation_failed(text: impl Display) {
    atomos_journal::say(Priority::Warning, &ARCHIVE_MANAGER_OPERATION_FAILED, text);
}

/// Says that a file, a member or a folder could not be opened, `text`
/// saying which and why, at `priority`: a warning, or information where
/// what was asked for is simply not there.
#[track_caller]
pub fn not_opened(priority: Priority, text: impl Display) {
    atomos_journal::say(priority, &ARCHIVE_MANAGER_NOT_OPENED, text);
}

/// Says that the folder members are opened from could not be made, `text`
/// saying why: a warning.
#[track_caller]
pub fn opening_folder_not_made(text: impl Display) {
    atomos_journal::say(
        Priority::Warning,
        &ARCHIVE_MANAGER_OPENING_FOLDER_NOT_MADE,
        text,
    );
}

/// Says that what ended processes left could not be looked for or
/// removed, `text` saying which and why: a warning.
#[track_caller]
pub fn leftovers_not_removed(text: impl Display) {
    atomos_journal::say(
        Priority::Warning,
        &ARCHIVE_MANAGER_LEFTOVERS_NOT_REMOVED,
        text,
    );
}
