// SPDX-License-Identifier: Apache-2.0

//! The provider's messages it says from more than one place, each said
//! here once, side by side (C-WARNINGS-2, CONTRIBUTING §6a): every other
//! line calls them.

use std::fmt::Display;

use atomos_journal::message::secret_service::{SECRET_SERVICE_ENDED, SECRET_SERVICE_NOT_STARTED};
use atomos_journal::{Journal, Priority};

/// Says to `journal` that the provider could not start, for the reason
/// `text`: its session's places unread, or the store, the bus or its socket
/// not had.
#[track_caller]
pub fn not_started(journal: &mut dyn Journal, text: impl Display) {
    journal.say(Priority::Error, &SECRET_SERVICE_NOT_STARTED, text);
}

/// Says to `journal` that the provider ends, at `priority`, for the reason
/// `text`: a stop signal asked it, at notice; the session bus gone or its
/// loop failed, an error.
#[track_caller]
pub fn ended(journal: &mut dyn Journal, priority: Priority, text: impl Display) {
    journal.say(priority, &SECRET_SERVICE_ENDED, text);
}
