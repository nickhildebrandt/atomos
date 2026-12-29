// SPDX-License-Identifier: Apache-2.0

//! The program's messages that more than one of its places says, each said by
//! one function here, side by side (C-WARNINGS-2): the one use of its constant,
//! from the line that calls it, so that a message's `CODE_FILE` and `CODE_LINE`
//! stay the caller's.

use std::fmt::Display;

use atomos_journal::message::exchange_rates::{
    EXCHANGE_RATES_HELD_UNREADABLE, EXCHANGE_RATES_NO_CACHE, EXCHANGE_RATES_NOT_FETCHED,
    EXCHANGE_RATES_NOT_PUBLISHED,
};
use atomos_journal::{Journal, Priority};

/// Says that systemd named no cache directory, an error: `text` says what
/// the run keeps or reads there.
#[track_caller]
pub(crate) fn no_cache(journal: &mut dyn Journal, text: impl Display) {
    journal.say(Priority::Error, &EXCHANGE_RATES_NO_CACHE, text);
}

/// Says at `priority` that a document held does not read, `text` why and
/// what came of it: a warning where the fetcher finds it, a debug line
/// where a caller is answered.
#[track_caller]
pub(crate) fn held_unreadable(journal: &mut dyn Journal, priority: Priority, text: impl Display) {
    journal.say(priority, &EXCHANGE_RATES_HELD_UNREADABLE, text);
}

/// Says that the ECB has not yet published the rates of a day, `text`.
#[track_caller]
pub(crate) fn not_published(journal: &mut dyn Journal, text: impl Display) {
    journal.say(Priority::Info, &EXCHANGE_RATES_NOT_PUBLISHED, text);
}

/// Says at `priority` -- a warning where a fetch failed, an error where
/// none could be asked -- that the ECB's rates could not be fetched, `text`
/// why, the rates held staying.
#[track_caller]
pub fn not_fetched(journal: &mut dyn Journal, priority: Priority, text: impl Display) {
    journal.say(priority, &EXCHANGE_RATES_NOT_FETCHED, text);
}
