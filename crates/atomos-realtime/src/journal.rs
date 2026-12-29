// SPDX-License-Identifier: Apache-2.0

//! The service's messages that more than one place says, each said by its
//! one function here (C-WARNINGS-2, CONTRIBUTING §6a: every message of the
//! journal is said at one place), from the line that calls it, with the
//! fields that name the caller where it is known.

use atomos_journal::entry::{Entry, FieldName};
use atomos_journal::message::realtime::{
    REALTIME_CALLS_LIMITED, REALTIME_REFUSED, REALTIME_SERVICE_FAILED,
};
use atomos_journal::{Journal, Priority};

/// Says that realtime scheduling was refused, `why`, with `fields`: as
/// `own`, the refusal's own message where it has one -- a caller that may
/// not ask, one away from its seat --, else as a refusal.
#[track_caller]
pub fn refused(
    journal: &mut dyn Journal,
    own: Option<&'static atomos_catalogue::Entry>,
    fields: &[(FieldName, &str)],
    why: &str,
) {
    let message = own.unwrap_or(&REALTIME_REFUSED);
    journal.record(&Entry::new(Priority::Notice, message, why).with(fields));
}

/// Says that the calls of a caller, or of callers the bus could not tell,
/// are limited until the window ends, `why`, with `fields`.
#[track_caller]
pub fn calls_limited(journal: &mut dyn Journal, fields: &[(FieldName, &str)], why: &str) {
    journal.record(&Entry::new(Priority::Notice, &REALTIME_CALLS_LIMITED, why).with(fields));
}

/// Says that the service failed and ends, `why`: its bus was not named,
/// or its serving ended in an error.
#[track_caller]
pub fn service_failed(why: impl std::fmt::Display) {
    atomos_journal::say(Priority::Error, &REALTIME_SERVICE_FAILED, why);
}
