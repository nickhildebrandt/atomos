// SPDX-License-Identifier: Apache-2.0

//! The portal's messages that more than one place says, each said by its
//! one function here (C-WARNINGS-2, CONTRIBUTING §6a: every message of the
//! journal is said at one place), from the line that calls it.

use std::fmt::Display;

use atomos_journal::message::portal::{
    PORTAL_ENDED, PORTAL_MEMORY_UNWATCHED, PORTAL_NETWORK_UNREAD, PORTAL_POWER_UNFOLLOWED,
};
use atomos_journal::{Journal, Priority};

/// Says that the portal ended, `why`: no bus named or reached, no place for
/// the person's files, dconf not followed, its name not taken, the bus
/// failed.
#[track_caller]
pub fn ended(journal: &mut dyn Journal, why: impl Display) {
    journal.say(Priority::Error, &PORTAL_ENDED, why);
}

/// Says that the portal could not read the machine's network, `why`: its
/// kernel's notices not followed, a route not told, or the network told as
/// it was last read -- a warning.
#[track_caller]
pub fn network_unread(journal: &mut dyn Journal, why: impl Display) {
    journal.say(Priority::Warning, &PORTAL_NETWORK_UNREAD, why);
}

/// Says that the portal does not follow the machine's memory pressure, or
/// one level of it, `why`: a descriptor the unit handed that names no
/// level or a level twice, or a level that cannot be watched -- a warning.
#[track_caller]
pub fn memory_unwatched(journal: &mut dyn Journal, why: impl Display) {
    journal.say(Priority::Warning, &PORTAL_MEMORY_UNWATCHED, why);
}

/// Says that the portal does not follow the power service's profile, `why`:
/// the subscription not made, or ended -- a warning.
#[track_caller]
pub fn power_unfollowed(journal: &mut dyn Journal, why: impl Display) {
    journal.say(Priority::Warning, &PORTAL_POWER_UNFOLLOWED, why);
}
