// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! What Settings say in the journal at more than one place, each message said
//! by its one function here, side by side (C-WARNINGS-2, CONTRIBUTING
//! §6a, after Kea's check of its messages): the one place its catalogue
//! entry is named, which every place that says it calls, the caller's line
//! kept as the entry's own (`#[track_caller]`). Each takes the journal it
//! says to -- [`atomos_journal::Process`] for the process's, or the one a
//! test hands through the code --, the priority and the text.

use std::fmt::Display;

use atomos_journal::message::system_settings::{
    SYSTEM_SETTINGS_LAYOUTS_NOT_READ, SYSTEM_SETTINGS_LEVEL_FOLLOWED,
    SYSTEM_SETTINGS_SERVICE_NOT_REACHED, SYSTEM_SETTINGS_SPEAKER_TEST_NOT_PLAYED,
};
use atomos_journal::{Journal, Priority};

/// Says to `journal`, at `priority`, that a service a page shows could not be reached: `text`.
#[track_caller]
pub fn service_not_reached(journal: &mut dyn Journal, priority: Priority, text: impl Display) {
    journal.say(priority, &SYSTEM_SETTINGS_SERVICE_NOT_REACHED, text);
}

/// Says to `journal`, at `priority`, that XKB's list of keyboard layouts could not be read: `text`.
#[track_caller]
pub fn layouts_not_read(journal: &mut dyn Journal, priority: Priority, text: impl Display) {
    journal.say(priority, &SYSTEM_SETTINGS_LAYOUTS_NOT_READ, text);
}

/// Says to `journal`, at `priority`, that Settings follows a sound device's level: `text`.
#[track_caller]
pub fn level_followed(journal: &mut dyn Journal, priority: Priority, text: impl Display) {
    journal.say(priority, &SYSTEM_SETTINGS_LEVEL_FOLLOWED, text);
}

/// Says to `journal`, at `priority`, that the speaker test's sound could not be played: `text`.
#[track_caller]
pub fn speaker_test_not_played(journal: &mut dyn Journal, priority: Priority, text: impl Display) {
    journal.say(priority, &SYSTEM_SETTINGS_SPEAKER_TEST_NOT_PLAYED, text);
}
