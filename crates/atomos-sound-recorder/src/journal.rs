// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! What the Sound Recorder say in the journal at more than one place, each message said
//! by its one function here, side by side (C-WARNINGS-2, CONTRIBUTING
//! §6a, after Kea's check of its messages): the one place its catalogue
//! entry is named, which every place that says it calls, the caller's line
//! kept as the entry's own (`#[track_caller]`). Each takes the journal it
//! says to -- [`atomos_journal::Process`] for the process's, or the one a
//! test hands through the code --, the priority and the text.

use std::fmt::Display;

use atomos_journal::message::sound_recorder::{
    SOUND_RECORDER_FILE_NOT_CHANGED, SOUND_RECORDER_LEVEL_NOT_MEASURED,
    SOUND_RECORDER_PLAYBACK_FAILED, SOUND_RECORDER_RECORDING_FAILED,
    SOUND_RECORDER_RECORDINGS_NOT_LISTED, SOUND_RECORDER_WAVEFORM_CACHE_NOT_WRITTEN,
    SOUND_RECORDER_WAVEFORM_NOT_DECODED,
};
use atomos_journal::{Journal, Priority};

/// Says to `journal`, at `priority`, that a recording failed: `text`.
#[track_caller]
pub fn recording_failed(journal: &mut dyn Journal, priority: Priority, text: impl Display) {
    journal.say(priority, &SOUND_RECORDER_RECORDING_FAILED, text);
}

/// Says to `journal`, at `priority`, that a recording could not be played: `text`.
#[track_caller]
pub fn playback_failed(journal: &mut dyn Journal, priority: Priority, text: impl Display) {
    journal.say(priority, &SOUND_RECORDER_PLAYBACK_FAILED, text);
}

/// Says to `journal`, at `priority`, that a recording's file could not be renamed, exported or deleted: `text`.
#[track_caller]
pub fn file_not_changed(journal: &mut dyn Journal, priority: Priority, text: impl Display) {
    journal.say(priority, &SOUND_RECORDER_FILE_NOT_CHANGED, text);
}

/// Says to `journal`, at `priority`, that the recordings could not be listed: `text`.
#[track_caller]
pub fn recordings_not_listed(journal: &mut dyn Journal, priority: Priority, text: impl Display) {
    journal.say(priority, &SOUND_RECORDER_RECORDINGS_NOT_LISTED, text);
}

/// Says to `journal`, at `priority`, that a recording's waveform could not be decoded: `text`.
#[track_caller]
pub fn waveform_not_decoded(journal: &mut dyn Journal, priority: Priority, text: impl Display) {
    journal.say(priority, &SOUND_RECORDER_WAVEFORM_NOT_DECODED, text);
}

/// Says to `journal`, at `priority`, that a recording's waveform cache could not be written, moved or deleted: `text`.
#[track_caller]
pub fn waveform_cache_not_written(
    journal: &mut dyn Journal,
    priority: Priority,
    text: impl Display,
) {
    journal.say(priority, &SOUND_RECORDER_WAVEFORM_CACHE_NOT_WRITTEN, text);
}

/// Says to `journal`, at `priority`, that a microphone's level could not be measured: `text`.
#[track_caller]
pub fn level_not_measured(journal: &mut dyn Journal, priority: Priority, text: impl Display) {
    journal.say(priority, &SOUND_RECORDER_LEVEL_NOT_MEASURED, text);
}
