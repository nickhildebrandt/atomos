// SPDX-License-Identifier: Apache-2.0

//! The endpoint's journal messages that more than one place says, each said
//! here alone (C-WARNINGS-2, CONTRIBUTING §6a): one function a message, side
//! by side, that the places call. Each is `#[track_caller]`, so that the
//! entry's `CODE_FILE` and `CODE_LINE` stay the caller's.

use std::fmt::Display;

use atomos_journal::Priority;
use atomos_journal::entry::Entry;
use atomos_journal::field::Field;
use atomos_journal::message::backup_endpoint::{
    ASK_FAILED, ASK_REFUSED, CONNECTION_REFUSED, ENDPOINT_FAILED, REQUEST_REFUSED,
};

/// Says that the endpoint could not serve a connection for a fault of the
/// machine's, `failed` saying which: an error.
#[track_caller]
pub(crate) fn endpoint_failed(failed: impl Display) {
    atomos_journal::say(Priority::Error, &ENDPOINT_FAILED, failed);
}

/// Says that the client could not ask, or was not given whole what it
/// asked, `failed` saying what and why: an error.
#[track_caller]
pub(crate) fn ask_failed(failed: impl Display) {
    atomos_journal::say(Priority::Error, &ASK_FAILED, failed);
}

/// Says that what the client was to ask was refused, `text` saying by whom,
/// `fields` what was asked and the words it was refused in where an
/// endpoint refused it: an error.
#[track_caller]
pub(crate) fn ask_refused(text: &str, fields: &[Field]) {
    atomos_journal::record(&Entry::new(Priority::Error, &ASK_REFUSED, text).with(fields));
}

/// Says that a connection was refused before any request was read, `text`
/// saying whose and why: a warning.
#[track_caller]
pub(crate) fn connection_refused(text: impl Display) {
    atomos_journal::say(Priority::Warning, &CONNECTION_REFUSED, text);
}

/// Says that an admitted client's request was refused, `text` saying whose
/// and why, `fields` what was asked and the words it was refused in where
/// it asked a line: a notice.
#[track_caller]
pub(crate) fn request_refused(text: &str, fields: &[Field]) {
    atomos_journal::record(&Entry::new(Priority::Notice, &REQUEST_REFUSED, text).with(fields));
}
