// SPDX-License-Identifier: Apache-2.0

//! The engine's messages it says from more than one place, each said here
//! once, side by side (C-WARNINGS-2, CONTRIBUTING §6a): every other line
//! calls them.

use std::fmt::Display;

use atomos_journal::message::intrusion_detection::{
    INTRUSION_DETECTION_CONNECTION_FAILED, INTRUSION_DETECTION_UNHEARD,
    INTRUSION_DETECTION_UNSERVED,
};
use atomos_journal::{Journal, Priority};

/// Says to `journal` that the engine cannot serve the reconciler's call,
/// for the reason `text`: an error.
#[track_caller]
pub(crate) fn unserved(journal: &mut dyn Journal, text: impl Display) {
    journal.say(Priority::Error, &INTRUSION_DETECTION_UNSERVED, text);
}

/// Says to `journal` that the engine's connection to the reconciler
/// failed, `text` saying how: an error.
#[track_caller]
pub(crate) fn connection_failed(journal: &mut dyn Journal, text: impl Display) {
    journal.say(
        Priority::Error,
        &INTRUSION_DETECTION_CONNECTION_FAILED,
        text,
    );
}

/// Says to `journal` that the engine's entries go unheard -- the
/// journal's socket it was handed cannot be taken, or journald refused
/// them for good -- `text` saying how: an error.
#[track_caller]
pub(crate) fn unheard(journal: &mut dyn Journal, text: impl Display) {
    journal.say(Priority::Error, &INTRUSION_DETECTION_UNHEARD, text);
}
