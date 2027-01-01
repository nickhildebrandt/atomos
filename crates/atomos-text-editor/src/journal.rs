// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The program's journal messages that more than one place says, each said
//! here alone (C-WARNINGS-2, CONTRIBUTING §6a): one function a message, side
//! by side, that the places call. Each is `#[track_caller]`, so that the
//! entry's `CODE_FILE` and `CODE_LINE` stay the caller's. A message a part
//! says through the journal it is handed takes that journal; the process's
//! is [`atomos_journal::Process`].

use std::fmt::Display;

use atomos_journal::message::text_editor::{
    TEXT_EDITOR_DOCUMENT_NOT_READ, TEXT_EDITOR_DOCUMENT_NOT_SAVED, TEXT_EDITOR_DRAFT_NOT_LISTED,
    TEXT_EDITOR_DRAFT_NOT_WRITTEN, TEXT_EDITOR_DRAFTS_NOT_SWEPT, TEXT_EDITOR_EDITORCONFIG_NOT_READ,
    TEXT_EDITOR_FOLDER_NOT_SHOWN, TEXT_EDITOR_IGNORE_RULES_NOT_READ,
    TEXT_EDITOR_REPLACEMENT_REFUSED, TEXT_EDITOR_SESSION_NOT_WRITTEN,
};
use atomos_journal::{Journal, Priority};

/// Says that a document, or standard input, could not be read, `text`
/// saying which and why: a warning.
#[track_caller]
pub fn document_not_read(text: impl Display) {
    atomos_journal::say(Priority::Warning, &TEXT_EDITOR_DOCUMENT_NOT_READ, text);
}

/// Says that a document could not be saved, by the person or by itself,
/// `text` saying which and why: a warning.
#[track_caller]
pub fn document_not_saved(text: impl Display) {
    atomos_journal::say(Priority::Warning, &TEXT_EDITOR_DOCUMENT_NOT_SAVED, text);
}

/// Says that a document's draft could not be written, `text` saying which
/// and why: a warning.
#[track_caller]
pub fn draft_not_written(text: impl Display) {
    atomos_journal::say(Priority::Warning, &TEXT_EDITOR_DRAFT_NOT_WRITTEN, text);
}

/// Says that drafts are not listed in the session, `text` saying which and
/// why: a warning.
#[track_caller]
pub fn draft_not_listed(text: impl Display) {
    atomos_journal::say(Priority::Warning, &TEXT_EDITOR_DRAFT_NOT_LISTED, text);
}

/// Says that the store of unsaved work could not be swept or listed, or a
/// draft of it not swept, `text` saying which and why: a warning.
#[track_caller]
pub fn drafts_not_swept(text: impl Display) {
    atomos_journal::say(Priority::Warning, &TEXT_EDITOR_DRAFTS_NOT_SWEPT, text);
}

/// Says that the session could not be written, `text` saying when and why,
/// at `priority`: an error as the program quits, when nothing writes it
/// again, else a warning.
#[track_caller]
pub fn session_not_written(priority: Priority, text: impl Display) {
    atomos_journal::say(priority, &TEXT_EDITOR_SESSION_NOT_WRITTEN, text);
}

/// Says in `journal` that a folder's `.gitignore` file was not read as
/// rules, `text` saying which and why: a warning.
#[track_caller]
pub fn ignore_rules_not_read(journal: &mut dyn Journal, text: impl Display) {
    journal.say(Priority::Warning, &TEXT_EDITOR_IGNORE_RULES_NOT_READ, text);
}

/// Says in `journal` that `.editorconfig` files, or one of their parts,
/// were not read, `text` saying which and why: a warning.
#[track_caller]
pub fn editorconfig_not_read(journal: &mut dyn Journal, text: impl Display) {
    journal.say(Priority::Warning, &TEXT_EDITOR_EDITORCONFIG_NOT_READ, text);
}

/// Says that a folder could not be shown in Files, `text` saying which and
/// why: a warning.
#[track_caller]
pub fn folder_not_shown(text: impl Display) {
    atomos_journal::say(Priority::Warning, &TEXT_EDITOR_FOLDER_NOT_SHOWN, text);
}

/// Says that a match, or every match, could not be replaced, `text` saying
/// which and why: a warning.
#[track_caller]
pub fn replacement_refused(text: impl Display) {
    atomos_journal::say(Priority::Warning, &TEXT_EDITOR_REPLACEMENT_REFUSED, text);
}
