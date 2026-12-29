// SPDX-License-Identifier: Apache-2.0

//! The service's messages that more than one of its places says, each said by
//! one function here, side by side (C-WARNINGS-2): the one use of its constant,
//! said to the service's [`Journal`] from the line that calls it, so that a
//! message's `CODE_FILE` and `CODE_LINE` stay the caller's.

use std::fmt::Display;

use atomos_journal::Priority;
use atomos_journal::message::forecasts::{
    FORECASTS_CACHE_NOT_SWEPT, FORECASTS_CONNECTION_TURNED_AWAY, FORECASTS_FETCH_REFUSED,
    FORECASTS_FETCHED, FORECASTS_FORECAST_NOT_WRITTEN, FORECASTS_FORECAST_UNREAD,
    FORECASTS_NOT_FETCHED, FORECASTS_SERVICE_NOT_STARTED, FORECASTS_SWEPT,
};

use crate::service::Journal;

/// Says that the service did not start, an error: `text` says what it
/// lacked.
#[track_caller]
pub fn not_started(journal: &Journal, text: impl Display) {
    journal
        .lock()
        .say(Priority::Error, &FORECASTS_SERVICE_NOT_STARTED, text);
}

/// Says as a warning that a connection was turned away, `text` why.
#[track_caller]
pub fn turned_away(journal: &Journal, text: impl Display) {
    journal
        .lock()
        .say(Priority::Warning, &FORECASTS_CONNECTION_TURNED_AWAY, text);
}

/// Says that forecasts no longer asked for were taken from the cache,
/// `text` how many.
#[track_caller]
pub fn swept(journal: &Journal, text: impl Display) {
    journal.lock().say(Priority::Info, &FORECASTS_SWEPT, text);
}

/// Says that the cache, or an entry of it, could not be swept, an error:
/// `text` what and why.
#[track_caller]
pub fn cache_not_swept(journal: &Journal, text: impl Display) {
    journal
        .lock()
        .say(Priority::Error, &FORECASTS_CACHE_NOT_SWEPT, text);
}

/// Says as a warning that a forecast held could not be read, `text` why
/// and what came of it.
#[track_caller]
pub fn forecast_unread(journal: &Journal, text: impl Display) {
    journal
        .lock()
        .say(Priority::Warning, &FORECASTS_FORECAST_UNREAD, text);
}

/// Says at `priority` that a forecast could not be written -- kept, an
/// error, or marked asked, a warning --, `text` what and why.
#[track_caller]
pub fn forecast_not_written(journal: &Journal, priority: Priority, text: impl Display) {
    journal
        .lock()
        .say(priority, &FORECASTS_FORECAST_NOT_WRITTEN, text);
}

/// Says as a notice that a forecast was not fetched for a caller past a
/// bound, `text` which.
#[track_caller]
pub fn fetch_refused(journal: &Journal, text: impl Display) {
    journal
        .lock()
        .say(Priority::Notice, &FORECASTS_FETCH_REFUSED, text);
}

/// Says that MET answered a forecast, `text` how and for how long it is
/// current.
#[track_caller]
pub fn fetched(journal: &Journal, text: impl Display) {
    journal.lock().say(Priority::Info, &FORECASTS_FETCHED, text);
}

/// Says as a warning that a forecast could not be fetched, `text` why and
/// when it is asked again.
#[track_caller]
pub fn not_fetched(journal: &Journal, text: impl Display) {
    journal
        .lock()
        .say(Priority::Warning, &FORECASTS_NOT_FETCHED, text);
}
