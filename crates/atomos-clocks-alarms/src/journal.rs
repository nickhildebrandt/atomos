// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The service's messages that more than one place says, each said by its
//! one function here (C-WARNINGS-2, CONTRIBUTING §6a: every message of the
//! journal is said at one place), from the line that calls it: each takes
//! the journal it is said in -- [`atomos_journal::Process`] for the
//! process's own --, its priority where the places differ in it, and its
//! text.

use std::fmt::Display;

use atomos_journal::message::clocks_alarms::{
    ALARMS_BELL_SILENT, ALARMS_CLOCKS_REFUSED, ALARMS_KEPT_LEFT_OUT, ALARMS_SERVICE_NOT_STARTED,
    ALARMS_WAKE_NOT_HELD, ALARMS_ZONE_NOT_FOLLOWED,
};
use atomos_journal::{Journal, Priority};

/// Says that the service could not start, `why`: the clocks not watched, no
/// place to keep what it keeps, the service not made.
#[track_caller]
pub fn not_started(journal: &mut dyn Journal, why: impl Display) {
    journal.say(Priority::Error, &ALARMS_SERVICE_NOT_STARTED, why);
}

/// Says that the clocks refused, at `priority`: a timer the kernel refused,
/// the clocks not read.
#[track_caller]
pub fn clocks_refused(journal: &mut dyn Journal, priority: Priority, why: impl Display) {
    journal.say(priority, &ALARMS_CLOCKS_REFUSED, why);
}

/// Says that the machine's zone is not followed, `why`.
#[track_caller]
pub fn zone_not_followed(journal: &mut dyn Journal, why: impl Display) {
    journal.say(Priority::Warning, &ALARMS_ZONE_NOT_FOLLOWED, why);
}

/// Says that what was kept was left out, at `priority`: the whole file
/// written anew, or one record refused.
#[track_caller]
pub fn kept_left_out(journal: &mut dyn Journal, priority: Priority, why: impl Display) {
    journal.say(priority, &ALARMS_KEPT_LEFT_OUT, why);
}

/// Says that the bell fell silent or could not ring, `why`.
#[track_caller]
pub fn bell_silent(journal: &mut dyn Journal, why: impl Display) {
    journal.say(Priority::Warning, &ALARMS_BELL_SILENT, why);
}

/// Says that the wake asked for is not held, at `priority`: the broker not
/// reached, the wake not asked for or refused, the connection ended.
#[track_caller]
pub fn wake_not_held(journal: &mut dyn Journal, priority: Priority, why: impl Display) {
    journal.say(priority, &ALARMS_WAKE_NOT_HELD, why);
}
