// SPDX-License-Identifier: Apache-2.0

//! The service's messages that more than one place says, each said by its
//! one function here (C-WARNINGS-2, CONTRIBUTING §6a: every message of the
//! journal is said at one place), from the line that calls it.

use std::fmt::Display;

use atomos_journal::message::location::LOCATION_SERVICE_NOT_STARTED;
use atomos_journal::{Journal, Priority};

/// Says that the service could not start, `why`: words it does not take,
/// no socket handed, its settings or its key unread, its offset not kept.
#[track_caller]
pub fn not_started(journal: &mut dyn Journal, why: impl Display) {
    journal.say(Priority::Error, &LOCATION_SERVICE_NOT_STARTED, why);
}
