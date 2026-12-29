// SPDX-License-Identifier: Apache-2.0

//! The portal's messages that more than one place says, each said by its
//! one function here (C-WARNINGS-2, CONTRIBUTING §6a: every message of the
//! journal is said at one place), from the line that calls it.

use std::fmt::Display;

use atomos_journal::message::portal::PORTAL_ENDED;
use atomos_journal::{Journal, Priority};

/// Says that the portal ended, `why`: no bus named or reached, no place for
/// the person's files, dconf not followed, its name not taken, the bus
/// failed.
#[track_caller]
pub fn ended(journal: &mut dyn Journal, why: impl Display) {
    journal.say(Priority::Error, &PORTAL_ENDED, why);
}
