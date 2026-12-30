// SPDX-License-Identifier: Apache-2.0

//! The time service's messages that more than one place says, each said by
//! its one function here (C-WARNINGS-2, CONTRIBUTING §6a: every message of
//! the journal is said at one place), from the line that calls it.

use std::fmt::Display;

use atomos_journal::message::time::{
    CLOCK_NOT_SYNCHRONISED, CLOCK_STATE_UNREADABLE, CLOCK_SYNCHRONISED, HYPERVISOR_CLOCK_UNREAD,
    JOURNAL_RETENTION_DEFERRED, JOURNAL_UNREAD, NTS_KEYS_AGREED_AGAIN, NTS_KEYS_NOT_AGREED,
    RUNNING_BOOT_CLOCK_SET, RUNNING_BOOT_UNDATED, SAVED_TIME_FAILED, STEERING_REQUEST_FAILED,
    TIME_CLOCK_JUMPED, TIME_CONFIGURATION_UNREADABLE, TIME_MEMORY_UNWRITTEN,
    TIME_SERVER_CERTIFICATE_UNFOLLOWED, TIME_SERVICE_ENDED, TIME_SERVICE_NOT_STARTED,
    TIME_SERVING_STARTED,
};
use atomos_journal::{Journal, Priority};

use crate::synchronise::said_of_server;

/// Says that the configuration, or the suffixes it names, could not be
/// read, `why`.
#[track_caller]
pub fn configuration_unreadable(journal: &mut dyn Journal, why: impl Display) {
    journal.say(Priority::Error, &TIME_CONFIGURATION_UNREADABLE, why);
}

/// Says that a role of the service could not start, `why`: a socket not
/// handed, a client not made, nothing to wait on.
#[track_caller]
pub fn not_started(journal: &mut dyn Journal, why: impl Display) {
    journal.say(Priority::Error, &TIME_SERVICE_NOT_STARTED, why);
}

/// Says that a role of the service that ran ends, `why`.
#[track_caller]
pub fn ended(journal: &mut dyn Journal, why: impl Display) {
    journal.say(Priority::Error, &TIME_SERVICE_ENDED, why);
}

/// Says that the NTS server's own chain is not followed, `why`, a warning:
/// where it cannot be followed at all, where a look at how it stands could
/// not judge it, and where the wait for its next change failed.
#[track_caller]
pub fn server_certificate_unfollowed(journal: &mut dyn Journal, why: impl Display) {
    journal.say(Priority::Warning, &TIME_SERVER_CERTIFICATE_UNFOLLOWED, why);
}

/// Says what the server serves, `what`, as it starts serving it.
#[track_caller]
pub fn serving_started(journal: &mut dyn Journal, what: impl Display) {
    journal.say(Priority::Info, &TIME_SERVING_STARTED, what);
}

/// Says that a request to the steerer, or its reply, failed, `why`.
#[track_caller]
pub fn steering_request_failed(journal: &mut dyn Journal, why: impl Display) {
    journal.say(Priority::Warning, &STEERING_REQUEST_FAILED, why);
}

/// Says that the kernel would not say how the clock stands, `why`.
#[track_caller]
pub fn clock_state_unreadable(journal: &mut dyn Journal, why: impl Display) {
    journal.say(Priority::Error, &CLOCK_STATE_UNREADABLE, why);
}

/// Says that the journal's removals wait, `why`.
#[track_caller]
pub fn retention_deferred(journal: &mut dyn Journal, why: impl Display) {
    journal.say(Priority::Notice, &JOURNAL_RETENTION_DEFERRED, why);
}

/// Says what of the journal could not be read, `why`.
#[track_caller]
pub fn journal_unread(journal: &mut dyn Journal, why: impl Display) {
    journal.say(Priority::Warning, &JOURNAL_UNREAD, why);
}

/// Says how the time service set the running boot's clock, `how`.
#[track_caller]
pub fn running_boot_clock_set(journal: &mut dyn Journal, how: impl Display) {
    journal.say(Priority::Info, &RUNNING_BOOT_CLOCK_SET, how);
}

/// Says at `priority` why the running boot is not dated yet, `why`.
#[track_caller]
pub fn running_boot_undated(journal: &mut dyn Journal, priority: Priority, why: impl Display) {
    journal.say(priority, &RUNNING_BOOT_UNDATED, why);
}

/// Says that no keys were agreed with `server`, `why`.
#[track_caller]
pub fn keys_not_agreed(journal: &mut dyn Journal, server: &str, why: impl Display) {
    said_of_server(
        journal,
        (Priority::Warning, &NTS_KEYS_NOT_AGREED),
        server,
        why,
    );
}

/// Says that keys are agreed with `server` again, `why`.
#[track_caller]
pub fn keys_agreed_again(journal: &mut dyn Journal, server: &str, why: impl Display) {
    said_of_server(
        journal,
        (Priority::Info, &NTS_KEYS_AGREED_AGAIN),
        server,
        why,
    );
}

/// Says that the hypervisor's clock could not be read, `why`.
#[track_caller]
pub fn hypervisor_clock_unread(journal: &mut dyn Journal, why: impl Display) {
    journal.say(Priority::Warning, &HYPERVISOR_CLOCK_UNREAD, why);
}

/// Says that the clock ran ahead of the time since this boot's last trusted
/// moment, `what`, a warning: as the synchroniser first finds it, and as a
/// role that destroys by the clock asks.
#[track_caller]
pub fn clock_jumped(journal: &mut dyn Journal, what: impl Display) {
    journal.say(Priority::Warning, &TIME_CLOCK_JUMPED, what);
}

/// Says that the time the clock was saved at could not be saved, or read,
/// `why`.
#[track_caller]
pub fn saved_time_failed(journal: &mut dyn Journal, why: impl Display) {
    journal.say(Priority::Warning, &SAVED_TIME_FAILED, why);
}

/// Says that the clock is synchronised, `how`: a wait for it that ended
/// well, bounded or not.
#[track_caller]
pub fn clock_synchronised(journal: &mut dyn Journal, how: impl Display) {
    journal.say(Priority::Info, &CLOCK_SYNCHRONISED, how);
}

/// Says that a wait for the clock ended with it not synchronised, `why`, a
/// warning: the time ran out, or nothing can set it.
#[track_caller]
pub fn clock_not_synchronised(journal: &mut dyn Journal, why: impl Display) {
    journal.say(Priority::Warning, &CLOCK_NOT_SYNCHRONISED, why);
}

/// Says that what the synchronising process keeps of the boot in its
/// runtime directory could not be written, `why`, a warning.
#[track_caller]
pub fn memory_unwritten(journal: &mut dyn Journal, why: impl Display) {
    journal.say(Priority::Warning, &TIME_MEMORY_UNWRITTEN, why);
}
